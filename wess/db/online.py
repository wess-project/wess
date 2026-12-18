"""Online CVE lookup: query the live feeds directly for one scan.

``wess scan`` resolves CVEs online by default: every fingerprinted
product and inventoried library is queried against the live feeds —
server products query all three feeds (NVD ``virtualMatchString``, an
unversioned GitHub ``affects`` query, and an OSV name+version query
spanning every ecosystem, filtered to package registries), packages
query OSV and GitHub Advisory for npm — and the returned rows seed a
throwaway in-memory :class:`~wess.db.models.CveDatabase`.  The
vulnerability matcher then reads that cache exactly like the synced
file cache: same ``resolve_candidates`` / ``lookup_cves`` /
``lookup_product`` semantics, same range rules, same
:meth:`~wess.db.models.CveDatabase.upsert_cves` merge on
``(cve_id, product)`` collisions.  ``wess scan --offline`` restores
the synced ``~/.wess/cve_cache.db`` lookups.

This is the query-side counterpart of :mod:`wess.db.sync` (which
downloads whole feeds into the persistent cache): same endpoints,
same payload mappers, same fetch/backoff path
(:func:`wess.db.sync.base.fetch_with_backoff`), but scoped to the
handful of products and packages one scan fingerprinted.  Every query
runs under a deadline (:attr:`CacheEngine.online_query_timeout_seconds`)
and every failure degrades to a warning — an unreachable or rate-limited
feed costs that query's rows, never the scan.

NVD allows 5 requests per rolling 30 s unauthenticated (50 with an API
key); the queries for distinct tokens run concurrently and the shared
backoff schedule absorbs the bursts.  GitHub serves 60 requests per
hour unauthenticated; one unversioned ``affects`` query per distinct
product token or package keeps a scan well inside it.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Coroutine, Sequence
from dataclasses import dataclass
from typing import Any

import httpx

from wess.config.engine_models import SyncFeedSettings
from wess.db.aliases import REGISTRY_ECOSYSTEMS, curated_server_token_products
from wess.db.models import CveDatabase, CveRow
from wess.db.sync.base import _json_and_link, _json_body, fetch_with_backoff
from wess.db.sync.github import map_github_advisory
from wess.db.sync.nvd import map_nvd_vuln
from wess.db.sync.osv import map_osv_vuln
from wess.db.sync.parsing import parse_link_next
from wess.utils.logging import get_logger

log = get_logger("db.online")

__all__ = ["OnlineCveLookup", "PackageQuery", "ProductQuery"]

#: Safety caps for the online pagination loops: a package with more
#: advisories than this is pathological (or a misbehaving feed), and a
#: scan must not spin on one — the rows gathered so far still count.
#: GitHub: 20 pages of ``page_size`` (100) advisories per package; OSV:
#: 50 pages of the API's 100-per-page default.
_GITHUB_MAX_PAGES = 20
_OSV_MAX_PAGES = 50


@dataclass(frozen=True)
class ProductQuery:
    """One header-fingerprinted product to resolve online.

    *token* is the raw header product token (``Jetty``).  The NVD query
    is built from it alone (NVD rejects wildcard CPE versions); *version*
    scopes the OSV cross-ecosystem query and the range check the seeded
    cache performs.
    """

    token: str
    version: str


@dataclass(frozen=True)
class PackageQuery:
    """One inventoried JS package to resolve online.

    The ecosystem is always npm — the library fingerprinter only ever
    produces npm names, exactly like :meth:`VulnMatcher.match_libraries
    <wess.core.scanner.vuln.VulnMatcher.match_libraries>` keys its
    lookups (``npm/<name>``).
    """

    name: str
    version: str


def _cpe_for_token(token: str) -> str | None:
    """The NVD ``virtualMatchString`` CPE for a header token, or ``None``.

    Mirrors the offline resolution chain as far as it goes without a
    cache to query behind it (:mod:`wess.db.aliases`):
    the curated token pair first, then a multi-word token split vendor /
    product on the first word (``Adobe ColdFusion`` → ``adobe:coldfusion``;
    further words join with the CPE underscore convention), then the
    token as its own vendor's flagship product (``Jenkins`` →
    ``jenkins:jenkins`` — the ``product_for_pair(vendor, vendor)`` rule).
    NVD matches the string literally: a token whose CPE does not exist
    simply returns no CVEs.
    """
    t = token.lower().strip()
    if not t:
        return None
    curated = curated_server_token_products().get(t)
    if curated is not None:
        vendor, product = curated
    else:
        words = t.split()
        vendor = words[0]
        product = "_".join(words[1:]) if len(words) > 1 else words[0]
    if not vendor or not product:
        return None
    return f"cpe:2.3:a:{vendor}:{product}"


def _normalized_name(name: str) -> str:
    """Case- and separator-normalised package name (PEP 503-ish).

    ``Django``, ``django`` and ``DJANGO`` normalise to ``django``;
    ``django-rest-framework`` to ``django-rest-framework`` — registries
    treat ``-``, ``_`` and ``.`` as one separator class, so advisory
    package names spelling the token differently still answer it.
    """
    return re.sub(r"[-_.]+", "-", name.lower())


def _product_row_matches(row: CveRow, token: str) -> bool:
    """Whether a product-feed row belongs to *token*'s registry package.

    Registry ecosystem — distro rows are dropped, their advisories key
    on distro package versions (RPM EVR, epoch, backport suffixes) no
    header ever carries — and a package name matching the token up to
    case and separators, so a ``pip/Django`` advisory answers a
    ``django`` header token.  Rows for other packages of a multi-package
    advisory fail the name half and are dropped too: they are unreachable
    from this token.
    """
    if row.ecosystem not in REGISTRY_ECOSYSTEMS:
        return False
    return _normalized_name(row.package_name or "") == _normalized_name(token)


class OnlineCveLookup:
    """Queries the live feeds for one scan's products and packages.

    Rows land in :attr:`cache`, a throwaway in-memory
    :class:`~wess.db.models.CveDatabase` the scan's
    :class:`~wess.core.scanner.vuln.VulnMatcher` reads exactly like the
    synced file cache.  The two stage passes are the entry points:
    :meth:`add_products` (the ``vuln_match`` stage, before the match
    pass) and :meth:`add_packages` (the ``libraries`` stage, before the
    library CVE pass).  The HTTP client is injected — tests substitute
    a ``MockTransport``, the orchestrator owns the lifecycle — every
    query is bounded by *query_timeout*, and every failure degrades to
    a warning with no rows.
    """

    def __init__(
        self,
        client: httpx.AsyncClient,
        feed: SyncFeedSettings,
        *,
        api_key: str = "",
        max_references: int,
        osv_details_cap: int,
        query_timeout: float,
    ) -> None:
        self._client = client
        self._feed = feed
        self._api_key = api_key
        self._max_references = max_references
        self._osv_details_cap = osv_details_cap
        self._query_timeout = query_timeout
        # The throwaway cache: ``:memory:`` is SQLite's in-memory database
        # name, so the matcher reads it exactly like the synced file cache
        # (same range rules, merge and alias resolution) without touching
        # the user's cache file.
        self._cache = CveDatabase(":memory:")

    @property
    def cache(self) -> CveDatabase:
        """The in-memory cache the queried rows are seeded into."""
        return self._cache

    # -- entry points ---------------------------------------------------------

    async def add_products(self, queries: Sequence[ProductQuery]) -> None:
        """Query the three feeds for the fingerprinted products and upsert the rows.

        Per distinct token: one NVD ``virtualMatchString`` request (the
        query carries no version component — NVD rejects wildcards — so
        two records fingerprinting the same product cost one request)
        and one unversioned GitHub ``affects`` request spanning every
        ecosystem; per ``(token, version)`` pair: one OSV
        ``/v1/query`` request spanning every ecosystem.  The GitHub and
        OSV product rows are filtered to upstream package registries
        (:data:`~wess.db.aliases.REGISTRY_ECOSYSTEMS`) and to the token's
        own package name (:func:`_product_row_matches`); the version
        scopes the range check the seeded cache performs.
        """
        cpes = {cpe for cpe in (_cpe_for_token(q.token) for q in queries) if cpe is not None}
        tokens = list(dict.fromkeys(q.token for q in queries))
        pairs = list(dict.fromkeys((q.token, q.version) for q in queries if q.version))
        results = await asyncio.gather(
            *(self._bounded(self._nvd_rows(cpe), f"NVD {cpe}") for cpe in sorted(cpes)),
            *(self._bounded(self._product_github_rows(token), f"GitHub Advisory {token}") for token in tokens),
            *(self._bounded(self._osv_cross_rows(token, version), f"OSV {token}@{version}") for token, version in pairs),
        )
        rows = [row for result in results for row in result]
        if rows:
            self._cache.upsert_cves(rows)

    async def add_packages(self, queries: Sequence[PackageQuery]) -> None:
        """Query OSV and GitHub Advisory for the inventoried packages.

        OSV is queried per ``(name, version)`` — the API range-matches
        the version server-side — and GitHub per name (unversioned
        ``affects``: the seeded cache range-checks locally, exactly like
        the offline cache does, instead of trusting GitHub's own version
        parsing).  Both feeds key npm advisories by ``npm/<name>``, so
        the same advisory arriving from both upserts into one row with
        the sources accumulated — the merge the file cache performs.
        """
        osv_pairs = list(dict.fromkeys((q.name, q.version) for q in queries))
        github_names = list(dict.fromkeys(q.name for q in queries))
        results = await asyncio.gather(
            *(self._bounded(self._osv_rows(name, version), f"OSV {name}@{version}") for name, version in osv_pairs),
            *(self._bounded(self._github_rows(name), f"GitHub Advisory {name}") for name in github_names),
        )
        rows = [row for result in results for row in result]
        if rows:
            self._cache.upsert_cves(rows)

    # -- per-query bounded execution -------------------------------------------

    async def _bounded(self, coro: Coroutine[Any, Any, list[CveRow]], what: str) -> list[CveRow]:
        """Run one feed query under the deadline; degrade to no rows.

        A scan must never fail or stall on a CVE lookup: a timeout, an
        HTTP failure past the backoff budget, or an unexpected error
        costs that query's rows — with a warning — and the scan proceeds
        without them (mirroring the offline mode's "missing cache → scan
        proceeds" degradation).
        """
        try:
            return await asyncio.wait_for(coro, timeout=self._query_timeout)
        except TimeoutError:
            log.warning("online %s query timed out after %.0fs; continuing without it", what, self._query_timeout)
        except Exception:
            log.warning("online %s query failed; continuing without it", what, exc_info=True)
        return []

    # -- feed queries ------------------------------------------------------------

    async def _nvd_rows(self, cpe: str) -> list[CveRow]:
        """One NVD ``virtualMatchString`` query: every CVE carrying the CPE.

        The payload is the sync feed's own shape (``vulnerabilities`` →
        :func:`~wess.db.sync.nvd.map_nvd_vuln`), so the rows are the ones
        a synced cache would hold for the product.  A single page
        (``resultsPerPage`` = the sync feed's page size): a product with
        more CVEs than that is logged and truncated — realistic server
        products fit, and a scan must not burn the rate budget paging.
        """
        params: dict[str, str | int] = {"virtualMatchString": cpe, "resultsPerPage": self._feed.nvd.page_size}
        headers = {"apiKey": self._api_key} if self._api_key else None
        data = await fetch_with_backoff(
            self._client, self._feed, self._feed.nvd.base_url, params=params, headers=headers, sink=_json_body
        )
        if not isinstance(data, dict):
            log.warning("NVD returned non-object JSON for %s; no rows", cpe)
            return []
        vulns = data.get("vulnerabilities") or []
        total = data.get("totalResults")
        if isinstance(total, int) and total > len(vulns):
            log.warning("NVD returned %d of %d CVEs for %s (single-page query cap)", len(vulns), total, cpe)
        rows: list[CveRow] = []
        for entry in vulns:
            if not isinstance(entry, dict):
                continue
            # One malformed entry must cost one record, not the whole
            # query — the same per-entry guard the sync loop runs.
            try:
                rows.extend(map_nvd_vuln(entry, self._max_references))
            except Exception:
                log.warning("skipping malformed NVD entry", exc_info=True)
        return rows

    async def _product_github_rows(self, token: str) -> list[CveRow]:
        """GitHub ``affects`` query for one product token, registry rows only.

        The unversioned query spans every ecosystem GitHub serves; the
        rows are filtered by :func:`_product_row_matches` before they
        reach the cache.
        """
        rows = await self._github_rows(token, ecosystem=None)
        return [row for row in rows if _product_row_matches(row, token)]

    async def _github_rows(self, name: str, ecosystem: str | None = "npm") -> list[CveRow]:
        """GitHub Advisory query for one package or product token.

        The ``affects`` filter takes the bare package name; *ecosystem*
        scopes the query (``npm`` for library packages) or is omitted for
        product tokens, whose package name is then matched across every
        ecosystem GitHub serves.  Pagination follows the ``Link`` header's
        ``rel="next"`` (the same cursor the sync uses) up to a safety cap.
        """
        rows: list[CveRow] = []
        url = self._feed.github.base_url
        first_params: dict[str, str | int] = {"affects": name, "per_page": self._feed.github.page_size}
        if ecosystem is not None:
            first_params["ecosystem"] = ecosystem
        params: dict[str, str | int] | None = first_params
        for _ in range(_GITHUB_MAX_PAGES):
            body, link = await fetch_with_backoff(self._client, self._feed, url, params=params, sink=_json_and_link)
            if not isinstance(body, list):
                log.warning("GitHub Advisory returned non-list JSON for %s; no rows", name)
                break
            for adv in body:
                if not isinstance(adv, dict):
                    continue
                try:
                    rows.extend(map_github_advisory(adv))
                except Exception:
                    log.warning("skipping malformed GitHub advisory", exc_info=True)
            url = parse_link_next(link) or ""
            if not url:
                break
            params = None  # the next-page URL carries its own query string
        else:
            log.warning("GitHub Advisory pagination hit the %d-page cap for %s", _GITHUB_MAX_PAGES, name)
        return rows

    async def _osv_rows(self, name: str, version: str) -> list[CveRow]:
        """OSV query API for one package version.

        ``POST /v1/query`` range-matches the version server-side and
        returns OSV-schema records — the same schema the dump bucket
        serves, so :func:`~wess.db.sync.osv.map_osv_vuln` maps them
        unchanged.  Follows ``next_page_token`` up to a safety cap.
        """
        rows: list[CveRow] = []
        body: dict[str, Any] = {"package": {"name": name, "ecosystem": "npm"}, "version": version}
        url = f"{self._feed.osv.api_base_url}/v1/query"
        for _ in range(_OSV_MAX_PAGES):
            data = await fetch_with_backoff(self._client, self._feed, url, method="POST", json_body=body, sink=_json_body)
            if not isinstance(data, dict):
                log.warning("OSV returned non-object JSON for %s@%s; no rows", name, version)
                break
            for rec in data.get("vulns") or []:
                if not isinstance(rec, dict):
                    continue
                try:
                    rows.extend(map_osv_vuln(rec, self._max_references, self._osv_details_cap))
                except Exception:
                    log.warning("skipping malformed OSV record", exc_info=True)
            page_token = data.get("next_page_token")
            if not page_token:
                break
            body = {**body, "page_token": page_token}
        else:
            log.warning("OSV pagination hit the %d-page cap for %s@%s", _OSV_MAX_PAGES, name, version)
        return rows

    async def _osv_cross_rows(self, token: str, version: str) -> list[CveRow]:
        """OSV cross-ecosystem query for one server-product token and version.

        ``POST /v1/query`` with the package name but no ecosystem: the
        endpoint range-matches the version against the advisories of
        every ecosystem carrying that name (the documented shape pairs
        the name with an ecosystem; the unscoped form works today, and a
        rejection degrades to no rows like any other feed failure).  The
        result spans distro advisories as well as package-registry ones,
        so the rows are filtered by :func:`_product_row_matches` before
        they reach the cache.  Follows ``next_page_token`` up to a safety
        cap, like :meth:`_osv_rows`.
        """
        rows: list[CveRow] = []
        body: dict[str, Any] = {"package": {"name": token}, "version": version}
        url = f"{self._feed.osv.api_base_url}/v1/query"
        for _ in range(_OSV_MAX_PAGES):
            data = await fetch_with_backoff(self._client, self._feed, url, method="POST", json_body=body, sink=_json_body)
            if not isinstance(data, dict):
                log.warning("OSV returned non-object JSON for %s@%s; no rows", token, version)
                break
            for rec in data.get("vulns") or []:
                if not isinstance(rec, dict):
                    continue
                try:
                    rows.extend(map_osv_vuln(rec, self._max_references, self._osv_details_cap))
                except Exception:
                    log.warning("skipping malformed OSV record", exc_info=True)
            page_token = data.get("next_page_token")
            if not page_token:
                break
            body = {**body, "page_token": page_token}
        else:
            log.warning("OSV pagination hit the %d-page cap for %s@%s", _OSV_MAX_PAGES, token, version)
        return [row for row in rows if _product_row_matches(row, token)]
