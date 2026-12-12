"""Remote CVE feed sync: NVD + GitHub Advisory + OSV → local SQLite cache.

All network access goes through ``httpx.AsyncClient`` so tests can substitute
a ``MockTransport``.  Endpoints, page sizes, inter-page delays and the two
retry schedules are configuration, not code: they are declared by
:class:`wess.config.models.SyncFeedSettings` and their shipped values are
written down only in ``wess/config/engine.yaml`` under ``cache.sync``.

Rate limits are enforced client-side by the configured inter-page delays;
rate-limit and server-side responses (429, any 5xx, and GitHub's 403 that
carries an exhausted-quota signal) trigger exponential backoff
(``backoff_base_seconds`` doubling, up to ``backoff_max_retries`` retries),
yielding to a server-indicated wait (``Retry-After`` / ``x-ratelimit-reset``)
when the feed sends one.  Each wait — the schedule value, a server-indicated
one, or a quota-reset wall-clock time — is announced on the console before
the retry sleeps; when the retries are exhausted the source is aborted with
an error in :class:`SyncResult`.

NVD and GitHub Advisory are paged REST APIs; OSV distributes per-ecosystem
ZIP dumps on a public bucket — one dump is one sync page.

With ``source="all"`` the three feeds run concurrently: each keeps its own
rate-limit budget and checkpoint row, every database write serializes on the
single connection, and the run takes as long as its slowest feed rather than
the sum of the three.

Transient connection failures (connection errors, timeouts) are retried per
page on a gentler schedule (``retry_base_delay_seconds`` doubling, up to
``retry_max`` retries).  When the retries are exhausted the source is aborted
with a descriptive error in :class:`SyncResult` and the failure is logged at
WARNING level with the failing URL, the HTTP status (if any), and the
underlying exception — the per-page checkpoint then lets the next run resume
from the last successfully written page.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import re
import tempfile
import zipfile
import zlib
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, Protocol
from urllib.parse import quote

import httpx

from wess.config.models import SyncEngine, SyncFeedSettings
from wess.db.models import CveDatabase, CveRow

log = logging.getLogger("wess.db.sync")


class ProgressCallback(Protocol):
    """The progress callback the sync hands to its caller.

    Invoked once per page: ``source`` names the feed, ``page`` the page
    number, ``total`` the page count when the feed reports one (``None``
    for the GitHub Advisory and OSV feeds), and ``done`` — always passed
    as a keyword — flips once the page is upserted.
    """

    def __call__(self, source: str, page: int, total: int | None, *, done: bool) -> None: ...


_RETRYABLE_STATUS = frozenset(range(500, 600))


def _is_rate_limited(resp: httpx.Response) -> bool:
    """Whether *resp* signals a rate limit worth retrying.

    429 and any 5xx always are.  GitHub additionally signals an exhausted
    primary rate limit with a 403 carrying ``x-ratelimit-remaining: 0``
    (and secondary limits may carry ``Retry-After``); a 403 without such
    a signal is a ban or block, which stays fatal — hammering it risks
    deepening the ban.
    """
    if resp.status_code == 429 or resp.status_code in _RETRYABLE_STATUS:
        return True
    return resp.status_code == 403 and (resp.headers.get("x-ratelimit-remaining") == "0" or "retry-after" in resp.headers)


def _indicated_wait(resp: httpx.Response) -> tuple[float, str] | None:
    """The wait the feed itself prescribes before the next attempt.

    Returns ``(seconds, log_clause)`` or None when no usable header is
    present.  GitHub: on an exhausted quota (``x-ratelimit-remaining: 0``)
    do not retry before ``x-ratelimit-reset`` (UTC epoch seconds); on a
    secondary limit do not retry before ``Retry-After`` (delta seconds).
    When both are present the later of the two wins; the clause renders the
    wait for the console (quota-reset wall-clock time, or the header name).
    Unparseable headers fall through to the caller's exponential schedule.
    """
    candidates: list[tuple[float, str, float | None]] = []
    if resp.headers.get("x-ratelimit-remaining") == "0":
        reset = resp.headers.get("x-ratelimit-reset")
        if reset is not None:
            with contextlib.suppress(ValueError):
                reset_epoch = float(reset)
                delta = max(0.0, reset_epoch - datetime.now(UTC).timestamp())
                candidates.append((delta, "x-ratelimit-reset", reset_epoch))
    retry_after = resp.headers.get("retry-after")
    if retry_after is not None:
        with contextlib.suppress(ValueError):
            candidates.append((max(0.0, float(retry_after)), "Retry-After", None))
    if not candidates:
        return None
    seconds, header, reset_at = max(candidates, key=lambda c: c[0])
    if reset_at is not None:
        at = datetime.fromtimestamp(reset_at, UTC)
        return seconds, f"quota resets at {at:%H:%M} UTC — next attempt in {_humanize_wait(seconds)}"
    return seconds, f"server-indicated wait {_humanize_wait(seconds)} ({header})"


def _humanize_wait(seconds: float) -> str:
    """Render a wait for the console: seconds under 90, minutes under 90 min, hours beyond."""
    if seconds < 90:
        return f"{seconds:.1f}s"
    if seconds < 5400:
        return f"{seconds / 60:.1f}m"
    return f"{seconds / 3600:.1f}h"


SyncSource = Literal["nvd", "github-advisory", "osv", "all"]

#: Feed order for ``source="all"``: the feeds fan out concurrently, results
#: aggregate in this order regardless of completion order, and it is the
#: same order in which :meth:`CveDatabase.upsert_cves` accumulates
#: ``source`` tokens.
_SYNC_ORDER = ("nvd", "github-advisory", "osv")


async def _sleep(seconds: float) -> None:
    """The single await point for feed rate-limit/backoff delays.

    Tests no-op this (``tests/conftest.py``) so paging and backoff paths can
    be exercised without real delays; production always sleeps.
    """
    if seconds > 0:
        await asyncio.sleep(seconds)


@dataclass
class SyncResult:
    """Outcome of one or more source syncs."""

    source: str
    fetched: int = 0
    inserted: int = 0
    updated: int = 0
    error: str | None = None
    pages: int = 0
    rows: list[CveRow] = field(default_factory=list, repr=False)


class CveSync:
    """Fetches CVE data from remote feeds and upserts it into a :class:`CveDatabase`."""

    def __init__(
        self,
        db: CveDatabase,
        *,
        api_key: str | None,
        timeout: float,
        feed: SyncFeedSettings,
        sync_engine: SyncEngine,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        """Every knob is explicit; there is no silent read of the default config.

        ``wess sync-cache`` hands over the values from its
        :class:`wess.config.models.EngineConfig`: the cache location and feed
        settings (``engine.cache.*``) and the reference cap (``engine.sync``);
        library callers get the same values the same way — load the tree once
        (:func:`wess.config.loading.load_engine_config`) and pass the sections
        through.
        """
        self._db = db
        self._external_client = client
        self._feed = feed
        self._max_feed_references = sync_engine.max_feed_references
        self._api_key = api_key
        self._timeout = timeout

    async def sync(
        self,
        source: SyncSource,
        *,
        progress: ProgressCallback | None = None,
        resume: bool = True,
    ) -> SyncResult:
        """Sync one or all sources.  *progress* is an optional
        :class:`ProgressCallback` used for CLI output.  It is invoked once
        per page: with ``done=False`` before the page is downloaded and
        with ``done=True`` after the page has been fetched and upserted.
        For OSV a page is one ecosystem dump.

        With *source* ``"all"`` the feeds fan out concurrently: their rate
        limits, checkpoints and upserts are independent, so the run takes as
        long as its slowest feed rather than the sum of the three.  Results
        aggregate in :data:`_SYNC_ORDER` regardless of completion order; a
        source that exhausts its retries — or crashes unexpectedly — reports
        its error there while the other feeds still finish.

        When *resume* is true, a checkpoint stored by a previously
        interrupted run (see :meth:`CveDatabase.get_resume_point`) is
        honored and the run continues from the last successfully
        downloaded page.  ``resume=False`` starts every source from the
        first page and clears any stored checkpoint.
        """
        client = self._external_client or httpx.AsyncClient(timeout=self._timeout)
        try:
            names = [name for name in _SYNC_ORDER if source in (name, "all")]
            results: list[SyncResult | BaseException] = await asyncio.gather(
                *(self._sync_source(client, name, progress, resume=resume) for name in names),
                return_exceptions=True,
            )
            combined = SyncResult(source=source)
            for name, result in zip(names, results, strict=True):
                if isinstance(result, BaseException):
                    log.error("%s sync crashed", name, exc_info=result)
                    message: str | None = f"{name} sync crashed: {result!r}"
                else:
                    combined.fetched += result.fetched
                    combined.inserted += result.inserted
                    combined.updated += result.updated
                    combined.pages += result.pages
                    combined.rows.extend(result.rows)
                    message = result.error
                if combined.error is None:
                    combined.error = message
            return combined
        finally:
            if self._external_client is None:
                await client.aclose()

    async def _sync_source(
        self, client: httpx.AsyncClient, name: str, progress: ProgressCallback | None, *, resume: bool
    ) -> SyncResult:
        """Run one named feed — the dispatcher :meth:`sync` fans out over."""
        if name == "nvd":
            return await self._sync_nvd(client, progress, resume=resume)
        if name == "github-advisory":
            return await self._sync_github(client, progress, resume=resume)
        return await self._sync_osv(client, progress, resume=resume)

    # -- NVD -----------------------------------------------------------------

    async def _sync_nvd(self, client: httpx.AsyncClient, progress: ProgressCallback | None, *, resume: bool = True) -> SyncResult:
        result = SyncResult(source="nvd")
        feed = self._feed
        page_size = feed.nvd.page_size
        headers: dict[str, str] = {}
        if self._api_key:
            headers["apiKey"] = self._api_key

        state = self._db.get_sync_state("nvd")
        last_mod_date = state[1] if state else ""

        # A resume point is only valid for the pass that wrote it.  The
        # checkpoint is written by full passes only (see below), and a full
        # pass is one without a lastModDate filter.  If this run is
        # incremental (last_mod_date set), a stored checkpoint refers to a
        # different result set and must be discarded.
        start_index = 0
        if resume and not last_mod_date:
            point = self._db.get_resume_point("nvd")
            if point is not None and point[0] is not None:
                start_index = point[0]
                log.info("resuming NVD from startIndex=%d (page %d)", start_index, start_index // page_size + 1)
        elif resume and last_mod_date:
            self._db.clear_resume_point("nvd")

        total_results: int | None = None
        sleep = feed.nvd.sleep_with_key_seconds if self._api_key else feed.nvd.sleep_no_key_seconds
        max_last_modified = last_mod_date
        # Bound before the try so the error handler can always report the page.
        page = start_index // page_size + 1

        try:
            while True:
                params: dict[str, str | int] = {
                    "resultsPerPage": page_size,
                    "startIndex": start_index,
                }
                if last_mod_date:
                    params["lastModDate"] = last_mod_date

                page = start_index // page_size + 1
                if progress:
                    progress("nvd", page, total_results, done=False)

                resp = await self._get_with_backoff(client, feed.nvd.base_url, params=params, headers=headers)
                data = resp.json()
                if not isinstance(data, dict):
                    result.error = "NVD returned non-object JSON"
                    return result

                vulns = data.get("vulnerabilities", [])
                total_results = data.get("totalResults")

                rows: list[CveRow] = []
                for v in vulns:
                    rows.extend(self._map_nvd_vuln(v, self._max_feed_references))
                    # The API wraps each CVE's fields (including lastModified)
                    # in a "cve" object.
                    cve = v.get("cve")
                    mod = cve.get("lastModified", "") if isinstance(cve, dict) else ""
                    if mod and mod > max_last_modified:
                        max_last_modified = mod

                if rows:
                    result.inserted += self._db.upsert_cves(rows)
                result.fetched += len(vulns)
                result.pages += 1
                result.rows.extend(rows)
                if progress:
                    progress("nvd", page, total_results, done=True)

                start_index += page_size
                if total_results is None or start_index >= total_results:
                    break
                # Checkpoint after every successfully upserted page so an
                # interrupted full pass can resume from here.  Full passes
                # only: an incremental pass is short and its result set
                # changes shape, so it never writes a checkpoint.
                if not last_mod_date:
                    self._db.set_resume_point("nvd", start_index, None)
                await _sleep(sleep)

            now = datetime.now(UTC).isoformat()
            self._db.set_sync_state("nvd", now, max_last_modified)
        except httpx.HTTPError as exc:
            status = ""
            if isinstance(exc, httpx.HTTPStatusError):
                status = f" (HTTP {exc.response.status_code})"
            result.error = f"NVD sync failed on page {page}{status}: {exc}"
            log.warning(
                "NVD sync error on page %d%s: %s: %s — re-run `wess sync-cache` to resume from the last checkpoint",
                page,
                status,
                type(exc).__name__,
                exc,
            )
        return result

    @staticmethod
    def _map_nvd_vuln(vuln: dict[str, Any], max_references: int) -> list[CveRow]:
        """Map one NVD 2.0 ``vulnerabilities[]`` entry to :class:`CveRow` rows.

        The API wraps each CVE's fields in a ``"cve"`` object; this method
        unwraps it so the rest of the mapping works on the inner dict.

        Returns one row per distinct ``(product, range)`` CPE entry, so a
        CVE affecting several products (or the same product in several
        ranges) is represented completely.  Returns an empty list for
        rejected CVEs or when the entry has no usable CPE.
        """
        cve = vuln.get("cve")
        if not isinstance(cve, dict):
            return []

        cve_id = cve.get("id", "")
        if not cve_id:
            return []
        if cve.get("vulnStatus") == "Rejected":
            # Rejected CVEs are placeholders (duplicates / withdrawn
            # entries); their description is a rejection notice.
            return []

        description = ""
        for desc in cve.get("descriptions", []):
            if desc.get("lang") == "en":
                description = desc.get("value", "")
                break

        cvss_score, severity_label, cvss_vector = _pick_nvd_cvss(cve.get("metrics", {}))
        cwe_id = _first_nvd_cwe(cve.get("weaknesses", []))
        references = _ranked_reference_urls(cve.get("references", []), max_references)

        published = cve.get("published", "")

        rows: list[CveRow] = []
        for (
            product,
            version_min,
            version_max,
            version_max_inclusive,
            cpe_uri,
            vendor,
            product_name,
        ) in CveSync._extract_cpe_ranges(cve):
            rows.append(
                CveRow(
                    cve_id=cve_id,
                    product=product,
                    version_min=version_min,
                    version_max=version_max,
                    cvss_score=cvss_score,
                    description=description,
                    published_date=published,
                    source="nvd",
                    vendor=vendor,
                    product_name=product_name,
                    cpe_uri=cpe_uri,
                    version_max_inclusive=version_max_inclusive,
                    severity_label=severity_label,
                    cvss_vector=cvss_vector,
                    cwe_id=cwe_id,
                    references=references,
                )
            )
        return rows

    @staticmethod
    def _extract_cpe_ranges(
        vuln: dict[str, Any],
    ) -> list[tuple[str, str, str, bool, str, str, str]]:
        """Extract all ``(product, version_min, version_max, version_max_inclusive,
        cpe_uri, vendor, product_name)`` tuples from NVD CPE configs.

        Every vulnerable CPE entry with a usable vendor/product is emitted
        (deduplicated by ``(product, vmin, vmax)``), so multi-product CVEs
        keep full coverage.  The CPE identifier is read from ``cpe23Uri`` or,
        when that is absent, from the legacy ``criteria`` field (the real NVD
        2.0 API returns ``criteria`` on every ``cpeMatch`` entry).

        Range convention:
        - ``versionStartIncluding`` / ``versionEndExcluding`` are used when
          present (upper bound exclusive).
        - ``versionEndIncluding`` (no ``versionEndExcluding``) sets the upper
          bound with ``version_max_inclusive=True``.
        - A CPE with no start/end range and a concrete version is an exact
          match: ``version_min == version_max == <version>``.
        - A wildcard version (``*``/``-``) with no range is unbounded.
        """
        results: list[tuple[str, str, str, bool, str, str, str]] = []
        seen: set[tuple[str, str, str]] = set()
        for config in vuln.get("configurations", []):
            for node in config.get("nodes", []):
                for cpe in node.get("cpeMatch", []):
                    if not cpe.get("vulnerable", False):
                        continue
                    uri = cpe.get("cpe23Uri", "") or cpe.get("criteria", "")
                    parts = uri.split(":")
                    if len(parts) < 6:
                        continue
                    vendor, product_name, version = parts[3], parts[4], parts[5]
                    if product_name in ("*", "-") or vendor in ("*", "-"):
                        continue
                    product = f"{vendor} {product_name}"

                    vmin = cpe.get("versionStartIncluding", "")
                    vmax = cpe.get("versionEndExcluding", "")
                    vmax_inc = cpe.get("versionEndIncluding", "")
                    max_inclusive = False
                    if not vmin and not vmax and not vmax_inc:
                        # No range: exact match on a concrete version,
                        # unbounded on a wildcard.
                        if version in ("*", "-"):
                            vmin, vmax = "", ""
                        else:
                            vmin, vmax = version, version
                    elif not vmax:
                        # versionEndIncluding (no EndExcluding): inclusive upper.
                        if vmax_inc:
                            vmax = vmax_inc
                            max_inclusive = True
                        else:
                            # versionStartIncluding only: unbounded upper.
                            vmin = vmin or (version if version not in ("*", "-") else "")
                    key = (product, vmin, vmax)
                    if key not in seen:
                        seen.add(key)
                        results.append((product, vmin, vmax, max_inclusive, uri, vendor, product_name))
        return results

    # -- GitHub Advisory -------------------------------------------------------

    async def _sync_github(
        self, client: httpx.AsyncClient, progress: ProgressCallback | None, *, resume: bool = True
    ) -> SyncResult:
        result = SyncResult(source="github-advisory")
        feed = self._feed
        # Resume: continue from the stored rel="next" cursor of the last
        # successfully upserted page.  The cursor is a stable pagination
        # token, so it remains valid across interruptions.
        seed_url = f"{feed.github.base_url}?per_page={feed.github.page_size}"
        next_url: str | None = seed_url
        if resume:
            point = self._db.get_resume_point("github-advisory")
            if point is not None and point[1]:
                next_url = point[1]
                log.info("resuming GitHub Advisory from stored cursor")
        else:
            self._db.clear_resume_point("github-advisory")
        # Seed the page counter from the persisted completed-page count so
        # progress and error reporting name the real page number, not a
        # fresh run's.  The loop increments before reporting, so the seed
        # is one less than the first page to fetch.
        #
        # The checkpoint stores the *next* URL to fetch plus the number of
        # pages already completed (``resume_start_index``).  The live API
        # paginates with ``after=`` tokens that carry no page number, so
        # the count must be persisted rather than derived from the cursor.
        page = 0
        if resume and next_url and next_url != seed_url:
            point = self._db.get_resume_point("github-advisory")
            if point is not None and point[0] is not None:
                # point[0] is the number of pages already completed.  The
                # loop increments before reporting, so the seed is the
                # completed count itself (the next page is count + 1).
                page = point[0]
            else:
                # Legacy checkpoint without a persisted page count: fall
                # back to parsing the cursor.  ``page=N`` cursors carry the
                # next page number; ``after=`` tokens do not (seed to 1).
                m = re.search(r"[?&]page=(\d+)", next_url)
                page = int(m.group(1)) - 1 if m else 1

        try:
            while next_url:
                page += 1
                if progress:
                    progress("github-advisory", page, None, done=False)

                resp = await self._get_with_backoff(client, next_url)
                advisories = resp.json()
                if not isinstance(advisories, list):
                    result.error = "GitHub Advisory returned unexpected JSON"
                    return result

                rows: list[CveRow] = []
                for adv in advisories:
                    if not isinstance(adv, dict):
                        continue
                    rows.extend(self._map_github_advisory(adv))
                if rows:
                    result.inserted += self._db.upsert_cves(rows)
                result.fetched += len(advisories)
                result.pages += 1
                result.rows.extend(rows)
                if progress:
                    progress("github-advisory", page, None, done=True)

                next_url = _parse_link_next(resp.headers.get("Link", ""))
                # Checkpoint after every successfully upserted page so an
                # interrupted run can resume from the stored cursor.  The
                # completed page count is persisted alongside the cursor so
                # the resumed run's page counter is exact.
                self._db.set_resume_point("github-advisory", page, next_url)
                if next_url:
                    await _sleep(feed.github.sleep_seconds)

            now = datetime.now(UTC).isoformat()
            self._db.set_sync_state("github-advisory", now)
            self._db.clear_resume_point("github-advisory")
        except httpx.HTTPError as exc:
            status = ""
            if isinstance(exc, httpx.HTTPStatusError):
                status = f" (HTTP {exc.response.status_code})"
            result.error = f"GitHub Advisory sync failed on page {page}{status}: {exc}"
            log.warning(
                "GitHub Advisory sync error on page %d%s: %s: %s — re-run `wess sync-cache` to resume from the last checkpoint",
                page,
                status,
                type(exc).__name__,
                exc,
            )
        return result

    @staticmethod
    def _map_github_advisory(adv: dict[str, Any]) -> list[CveRow]:
        """Map one GitHub Advisory API object to :class:`CveRow` rows.

        The REST endpoint returns a flat object: ``cve_id`` is a plain
        string (or ``null`` when the advisory has no CVE), the CVSS score
        lives under ``cvss_severities.cvss_v3.score`` (which may be ``0.0``
        when the advisory is scored only with CVSS v4 or carries just a
        severity label), ``cwes[]`` / ``epss`` carry enrichment, and each
        entry of ``vulnerabilities[]`` carries ``package``,
        ``vulnerable_version_range`` and ``first_patched_version``.

        Returns one row per ``vulnerabilities[]`` entry, so an advisory
        affecting several packages keeps full coverage.  Withdrawn
        advisories are skipped; an advisory without a CVE id is cached
        under its ``ghsa_id`` (it still describes a real vulnerability),
        and the result is empty only when neither id or no usable package
        is present.
        """
        if adv.get("withdrawn_at"):
            # Withdrawn advisories were retracted by their curator
            # (false positive / duplicate); they must not produce findings.
            return []

        cve_id = adv.get("cve_id") or ""
        if not cve_id:
            # Some advisories have no CVE id; fall back to the identifiers
            # list, then to the GHSA id itself as cache key.
            for ident in adv.get("identifiers", []):
                if ident.get("type") == "CVE":
                    cve_id = ident.get("value", "")
                    break
        ghsa_id = adv.get("ghsa_id") or None
        if not cve_id:
            cve_id = ghsa_id or ""
        if not cve_id:
            return []

        vulnerabilities = adv.get("vulnerabilities", [])
        if not vulnerabilities:
            return []

        cvss_score: float | None = None
        cvss_vector: str | None = None
        cvss = adv.get("cvss_severities") or {}
        for key in ("cvss_v3", "cvss_v4"):
            entry = cvss.get(key) or {}
            score = entry.get("score")
            if isinstance(score, (int, float)) and score > 0:
                cvss_score = float(score)
                vector = entry.get("vector_string")
                cvss_vector = vector if isinstance(vector, str) and vector else None
                break
        if cvss_score is None:
            cvss_score = _severity_to_score(adv.get("severity", ""))

        cwe_id: str | None = None
        cwe_name: str | None = None
        cwes = adv.get("cwes") or []
        if cwes:
            first_cwe = cwes[0] or {}
            cwe_id = first_cwe.get("cwe_id") or None
            cwe_name = first_cwe.get("name") or None

        epss = adv.get("epss") or {}
        epss_score = epss.get("percentage") if isinstance(epss.get("percentage"), (int, float)) else None
        epss_percentile = epss.get("percentile") if isinstance(epss.get("percentile"), (int, float)) else None

        references: tuple[str, ...] = ()
        html_url = adv.get("html_url")
        if isinstance(html_url, str) and html_url:
            references = (html_url,)

        severity_label = (adv.get("severity") or "").upper() or None
        description = adv.get("summary", "") or adv.get("description", "")
        published = adv.get("published_at", "") or adv.get("created_at", "")

        rows: list[CveRow] = []
        for vuln in vulnerabilities:
            package = vuln.get("package", {})
            ecosystem = package.get("ecosystem", "")
            name = package.get("name", "")
            if not name:
                continue
            product = f"{ecosystem}/{name}" if ecosystem else name
            version_min, version_max, version_max_inclusive = _parse_github_range(vuln.get("vulnerable_version_range", ""))
            rows.append(
                CveRow(
                    cve_id=cve_id,
                    product=product,
                    version_min=version_min,
                    version_max=version_max,
                    cvss_score=cvss_score,
                    description=description,
                    published_date=published,
                    source="github-advisory",
                    ghsa_id=ghsa_id,
                    ecosystem=ecosystem or None,
                    package_name=name,
                    version_max_inclusive=version_max_inclusive,
                    severity_label=severity_label,
                    cvss_vector=cvss_vector,
                    cwe_id=cwe_id,
                    cwe_name=cwe_name,
                    fixed_version=vuln.get("first_patched_version") or None,
                    epss_score=epss_score,
                    epss_percentile=epss_percentile,
                    references=references,
                )
            )
        return rows

    # -- OSV -----------------------------------------------------------------

    async def _sync_osv(self, client: httpx.AsyncClient, progress: ProgressCallback | None, *, resume: bool = True) -> SyncResult:
        """Sync the OSV (Open Source Vulnerabilities) database.

        OSV distributes its data as per-ecosystem ZIP dumps under
        ``feed.osv.base_url``: ``ecosystems.txt`` lists the ecosystem
        directories and each one carries an ``all.zip`` of its records.
        One page is one ecosystem dump: it is streamed to a temporary
        file (dumps run to hundreds of megabytes, so the bytes never sit
        in memory), every record inside is mapped and upserted, and the
        count of completed ecosystems is checkpointed.  An interrupted
        run resumes with the next ecosystem — the interrupted dump
        itself is re-downloaded and re-processed.
        """
        result = SyncResult(source="osv")
        feed = self._feed
        page = 0
        try:
            ecosystems = await self._fetch_osv_ecosystems(client)
            if not ecosystems:
                # An empty listing means the configured base URL does not
                # serve a usable dump; syncing "nothing" would still stamp
                # the run as completed.
                result.error = "OSV dump lists no ecosystems"
                return result
            if resume:
                point = self._db.get_resume_point("osv")
                if point is not None and point[0] is not None:
                    page = point[0]
                    log.info("resuming OSV from ecosystem %d", page + 1)
            else:
                self._db.clear_resume_point("osv")

            total = len(ecosystems)
            for ecosystem in ecosystems[page:]:
                page += 1
                if progress:
                    progress("osv", page, total, done=False)
                fetched, rows = await self._sync_osv_ecosystem(client, ecosystem)
                result.fetched += fetched
                if rows:
                    result.inserted += self._db.upsert_cves(rows)
                result.rows.extend(rows)
                result.pages += 1
                # Checkpoint after every successfully upserted ecosystem so
                # an interrupted run can resume from the next one.
                self._db.set_resume_point("osv", page, None)
                if progress:
                    progress("osv", page, total, done=True)
                if page < total:
                    await _sleep(feed.osv.sleep_seconds)

            now = datetime.now(UTC).isoformat()
            self._db.set_sync_state("osv", now)
            self._db.clear_resume_point("osv")
        except (httpx.HTTPError, zipfile.BadZipFile, OSError) as exc:
            status = ""
            if isinstance(exc, httpx.HTTPStatusError):
                status = f" (HTTP {exc.response.status_code})"
            where = f"page {page}" if page > 0 else "the ecosystem list"
            result.error = f"OSV sync failed on {where}{status}: {exc}"
            log.warning(
                "OSV sync error on %s%s: %s: %s — re-run `wess sync-cache` to resume from the last checkpoint",
                where,
                status,
                type(exc).__name__,
                exc,
            )
        return result

    async def _fetch_osv_ecosystems(self, client: httpx.AsyncClient) -> list[str]:
        """Fetch the OSV dump's ecosystem list (``ecosystems.txt``).

        One ecosystem directory name per line; blank lines are dropped and
        the result sorted, so page numbering — and the resume checkpoint —
        is deterministic across runs.
        """
        resp = await self._get_with_backoff(client, f"{self._feed.osv.base_url}/ecosystems.txt")
        return sorted(name.strip() for name in resp.text.splitlines() if name.strip())

    async def _sync_osv_ecosystem(self, client: httpx.AsyncClient, ecosystem: str) -> tuple[int, list[CveRow]]:
        """Download one ecosystem's ``all.zip`` and map every record inside.

        Returns ``(records, rows)``: the number of OSV records parsed and
        the rows they produced.  The dump is streamed to a temporary file
        (deleted afterwards); a dump that cannot be read as a ZIP aborts
        the source in :meth:`_sync_osv`, an unreadable single record is
        skipped with a warning.
        """
        url = f"{self._feed.osv.base_url}/{quote(ecosystem, safe='')}/all.zip"
        with tempfile.NamedTemporaryFile(prefix="wess-osv-", suffix=".zip", delete=False) as tmp:
            tmp_path = Path(tmp.name)
        try:
            await self._stream_with_backoff(client, url, tmp_path)
            fetched = 0
            rows: list[CveRow] = []
            with zipfile.ZipFile(tmp_path) as zf:
                for member in sorted(zf.namelist()):
                    if not member.endswith(".json"):
                        continue
                    try:
                        rec = json.loads(zf.read(member))
                    except (json.JSONDecodeError, UnicodeDecodeError, zlib.error):
                        log.warning("skipping unreadable OSV record %s/%s", ecosystem, member)
                        continue
                    if not isinstance(rec, dict):
                        continue
                    fetched += 1
                    rows.extend(self._map_osv_vuln(rec, self._max_feed_references))
            return fetched, rows
        finally:
            # Deliberately synchronous: an awaited offload here could be skipped by
            # a re-delivered CancelledError (leaking the temp file), and the unlink
            # is a sub-millisecond syscall — the dump parse above is this function's
            # real blocking weight, and zipfile/json are outside ASYNC240's scope.
            tmp_path.unlink(missing_ok=True)  # noqa: ASYNC240

    @staticmethod
    def _map_osv_vuln(rec: dict[str, Any], max_references: int) -> list[CveRow]:
        """Map one OSV record (a ``.json`` member of an ecosystem dump) to rows.

        One row per ``affected`` entry whose package name and version-shaped
        range are both present; entries with discrete ``versions`` only (or
        commit-only ``GIT`` ranges) carry no bounds the cache's range model
        can represent and are dropped.  ``product`` is ``"ecosystem/name"``
        for ecosystem-keyed records (the same spelling GitHub rows use) or
        the bare package name when the record carries no ecosystem.
        ``cve_id`` is the record's own id when it is CVE-shaped, otherwise
        its first ``CVE-`` alias, otherwise the record id itself
        (``GHSA-…``/``PYSEC-…``/``GO-…``) — the same "advisory keyed by its
        own id" convention GitHub rows use for advisories without a CVE.
        Records withdrawn upstream are skipped entirely.  CVSS arrives only
        as vector strings (``severity[]``), never as a numeric score: the
        numeric score falls back to the ``database_specific.severity`` label
        mapping, mirroring :meth:`_map_github_advisory`.
        """
        if rec.get("withdrawn"):
            # Withdrawn records were retracted upstream (duplicates / false
            # positives); like withdrawn GitHub advisories they must not
            # produce findings.
            return []

        rec_id = rec.get("id") or ""
        aliases = [a for a in (rec.get("aliases") or []) if isinstance(a, str)]
        cve_id = rec_id if rec_id.startswith("CVE-") else ""
        ghsa_id = rec_id if rec_id.startswith("GHSA-") else ""
        for alias in aliases:
            if not cve_id and alias.startswith("CVE-"):
                cve_id = alias
            if not ghsa_id and alias.startswith("GHSA-"):
                ghsa_id = alias
        if not cve_id:
            # No CVE alias: cache under the record's own id (GHSA-, PYSEC-,
            # GO-, ...), exactly like a GitHub advisory without a CVE.
            cve_id = rec_id
        if not cve_id:
            return []

        db_specific_raw = rec.get("database_specific")
        db_specific: dict[str, Any] = {}
        if isinstance(db_specific_raw, dict):
            db_specific = db_specific_raw

        severity_label: str | None = None
        label = db_specific.get("severity")
        if isinstance(label, str) and label:
            severity_label = label.upper()

        # OSV carries CVSS only as vector strings (severity[].score), never
        # as a numeric base score: prefer the V3 vector, fall back to V4,
        # and map the severity label to a representative score.
        cvss_vector: str | None = None
        severity_entries = [e for e in (rec.get("severity") or []) if isinstance(e, dict)]
        for want in ("CVSS_V3", "CVSS_V4"):
            for entry in severity_entries:
                score = entry.get("score")
                if entry.get("type") == want and isinstance(score, str) and score:
                    cvss_vector = score
                    break
            if cvss_vector:
                break
        cvss_score = _severity_to_score(severity_label or "")

        cwe_id = _first_osv_cwe(db_specific)
        references = _osv_reference_urls(rec.get("references") or [], max_references)
        description = rec.get("summary") or rec.get("details") or ""
        published = rec.get("published") or rec.get("modified") or ""

        rows: list[CveRow] = []
        for affected in rec.get("affected") or []:
            if not isinstance(affected, dict):
                continue
            package_raw = affected.get("package")
            package: dict[str, Any] = {}
            if isinstance(package_raw, dict):
                package = package_raw
            name = package.get("name") or ""
            if not name:
                continue
            bounds = _osv_range_bounds(affected.get("ranges") or [])
            if bounds is None:
                continue
            version_min, version_max, version_max_inclusive, fixed_version = bounds
            ecosystem = package.get("ecosystem") or ""
            product = f"{ecosystem}/{name}" if ecosystem else name
            rows.append(
                CveRow(
                    cve_id=cve_id,
                    product=product,
                    version_min=version_min,
                    version_max=version_max,
                    cvss_score=cvss_score,
                    description=description,
                    published_date=published,
                    source="osv",
                    ghsa_id=ghsa_id or None,
                    ecosystem=ecosystem or None,
                    package_name=name,
                    version_max_inclusive=version_max_inclusive,
                    severity_label=severity_label,
                    cvss_vector=cvss_vector,
                    cwe_id=cwe_id,
                    fixed_version=fixed_version or None,
                    references=references,
                )
            )
        return rows

    # -- HTTP helper -----------------------------------------------------------

    async def _get_with_backoff(
        self,
        client: httpx.AsyncClient,
        url: str,
        *,
        params: dict[str, str | int] | None = None,
        headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        """GET *url* with exponential backoff on rate-limit and 5xx responses.

        Returns the successful :class:`httpx.Response` (the caller parses
        the JSON body and reads headers, e.g. GitHub's ``Link`` pagination
        header).

        Rate-limit and server-side responses (429, any 5xx, and GitHub's
        403 carrying an exhausted-quota signal) are retried with exponential
        backoff (base ``backoff_base_seconds`` seconds, up to
        ``backoff_max_retries`` retries), yielding to a server-indicated
        wait (``Retry-After`` / ``x-ratelimit-reset``) when present.
        Connection errors and timeouts are retried with a gentler schedule
        (base ``retry_base_delay_seconds`` seconds, up to ``retry_max``
        retries).
        When the retries are exhausted the last error is re-raised; the
        caller logs it with full context (URL, status, exception).
        """
        feed = self._feed
        backoff_delay = feed.backoff_base_seconds
        retry_delay = feed.retry_base_delay_seconds
        last_error: Exception | None = None
        for attempt in range(feed.backoff_max_retries + 1):
            try:
                resp = await client.get(url, params=params, headers=headers)
            except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout, httpx.PoolTimeout) as exc:
                last_error = exc
                if attempt >= feed.retry_max:
                    raise
                log.warning(
                    "connection error for %s (attempt %d/%d): %s; retrying in %.1fs",
                    url,
                    attempt + 1,
                    feed.retry_max,
                    exc,
                    retry_delay,
                )
                await _sleep(retry_delay)
                retry_delay *= 2
                continue
            if _is_rate_limited(resp):
                last_error = httpx.HTTPStatusError(f"HTTP {resp.status_code}", request=resp.request, response=resp)
                if attempt >= feed.backoff_max_retries:
                    break
                indicated = _indicated_wait(resp)
                if indicated is None:
                    wait = backoff_delay
                    backoff_delay *= 2
                    note = f"backing off {_humanize_wait(wait)}"
                else:
                    wait, note = indicated
                log.warning(
                    "HTTP %d from %s (attempt %d/%d); %s",
                    resp.status_code,
                    url,
                    attempt + 1,
                    feed.backoff_max_retries,
                    note,
                )
                await _sleep(wait)
                continue
            resp.raise_for_status()
            return resp
        if last_error is not None:
            raise last_error
        raise httpx.HTTPError("unreachable")

    async def _stream_with_backoff(self, client: httpx.AsyncClient, url: str, dest: Path) -> None:
        """GET *url* and stream the response body into the file *dest*.

        Mirrors :meth:`_get_with_backoff` statement for statement — same
        retry schedule (rate-limit/5xx: ``backoff_base_seconds`` doubling up
        to ``backoff_max_retries``, yielding to a server-indicated wait when
        present; connection errors: ``retry_base_delay_seconds`` doubling up
        to ``retry_max``) — but
        the body is streamed to disk instead of buffered in memory, which
        the OSV dump sizes (hundreds of megabytes) require.  Each attempt
        truncates *dest*; on exhaustion the last error is re-raised and
        the caller deletes the partial file.
        """
        feed = self._feed
        backoff_delay = feed.backoff_base_seconds
        retry_delay = feed.retry_base_delay_seconds
        last_error: Exception | None = None
        for attempt in range(feed.backoff_max_retries + 1):
            try:
                async with client.stream("GET", url) as resp:
                    if _is_rate_limited(resp):
                        last_error = httpx.HTTPStatusError(f"HTTP {resp.status_code}", request=resp.request, response=resp)
                        if attempt >= feed.backoff_max_retries:
                            break
                        indicated = _indicated_wait(resp)
                        if indicated is None:
                            wait = backoff_delay
                            backoff_delay *= 2
                            note = f"backing off {_humanize_wait(wait)}"
                        else:
                            wait, note = indicated
                        log.warning(
                            "HTTP %d from %s (attempt %d/%d); %s",
                            resp.status_code,
                            url,
                            attempt + 1,
                            feed.backoff_max_retries,
                            note,
                        )
                        await _sleep(wait)
                        continue
                    resp.raise_for_status()
                    with dest.open("wb") as fh:
                        async for chunk in resp.aiter_bytes():
                            fh.write(chunk)
            except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout, httpx.PoolTimeout) as exc:
                last_error = exc
                if attempt >= feed.retry_max:
                    raise
                log.warning(
                    "connection error for %s (attempt %d/%d): %s; retrying in %.1fs",
                    url,
                    attempt + 1,
                    feed.retry_max,
                    exc,
                    retry_delay,
                )
                await _sleep(retry_delay)
                retry_delay *= 2
                continue
            else:
                return
        if last_error is not None:
            raise last_error


def _parse_link_next(link_header: str) -> str | None:
    """Extract the ``rel="next"`` URL from a GitHub ``Link`` header."""
    if not link_header:
        return None
    for part in link_header.split(","):
        if 'rel="next"' in part:
            url = part.split(";")[0].strip()
            return url.removeprefix("<").removesuffix(">")
    return None


def _parse_github_range(raw: str) -> tuple[str, str, bool]:
    """Parse a GitHub ``vulnerable_version_range`` string.

    Returns ``(version_min, version_max, version_max_inclusive)``.  The
    upper bound is exclusive by default; ``version_max_inclusive`` is set
    when the bound came from a ``<=`` or ``=`` constraint.

    Supported forms:
      - ``*``                → ("", "", False)  (all versions)
      - ``= 1.2.3``          → ("1.2.3", "1.2.3", True)  (exact)
      - ``>= 1.2.3 < 2.0.0`` → ("1.2.3", "2.0.0", False)
      - ``>= 1.2.3, < 2.0.0`` → ("1.2.3", "2.0.0", False)  (comma-separated,
        as returned by the GitHub Advisory API)
      - ``>= 1.2.3, <= 2.0.0`` → ("1.2.3", "2.0.0", True)
      - ``>= 1.2.3``         → ("1.2.3", "", False)
      - ``< 2.0.0``          → ("", "2.0.0", False)
      - ``<= 2.0.0``         → ("", "2.0.0", True)
    """
    raw = raw.strip()
    if raw in ("", "*"):
        return "", "", False

    # The API separates multiple constraints with ", " — drop the commas so
    # they don't stick to version tokens ("0.4.4,").
    tokens = raw.replace(",", " ").split()
    version_min = ""
    version_max = ""
    version_max_inclusive = False
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in (">=", ">", "<=", "<", "="):
            if i + 1 < len(tokens):
                ver = tokens[i + 1]
                if tok == ">=" or tok == ">":
                    version_min = ver
                elif tok == "<=":
                    version_max = ver
                    version_max_inclusive = True
                elif tok == "<":
                    version_max = ver
                    version_max_inclusive = False
                elif tok == "=":
                    version_min = ver
                    version_max = ver
                    version_max_inclusive = True
                i += 2
                continue
        elif re.match(r"^\d", tok):
            version_min = tok
            version_max = tok
            version_max_inclusive = True
        i += 1

    return version_min, version_max, version_max_inclusive


def _osv_range_bounds(ranges: list[Any]) -> tuple[str, str, bool, str] | None:
    """Extract ``(version_min, version_max, version_max_inclusive, fixed_version)``
    from an OSV affected entry's ``ranges``.

    The first range carrying version events decides — ranges of type
    ``GIT`` name commits rather than versions and are skipped: its first
    ``introduced`` event is the inclusive lower bound (``"0"``, the OSV
    spelling of "since the beginning of the ecosystem", means unbounded
    below), its first ``fixed`` event the exclusive upper bound (also
    returned as ``fixed_version``), or its first ``last_affected`` event
    an inclusive upper bound when no fix exists.  Later events of the same
    range (re-opened or branched versions) do not widen the single range
    the cache stores per row.

    Returns ``None`` when no range carries version events — discrete
    ``versions``-only or commit-only records, which the cache's range
    model cannot represent.
    """
    for rng in ranges:
        if not isinstance(rng, dict) or rng.get("type") == "GIT":
            continue
        version_min = ""
        version_max = ""
        version_max_inclusive = False
        fixed_version = ""
        has_min = False
        has_max = False
        for event in rng.get("events") or []:
            if not isinstance(event, dict):
                continue
            introduced = event.get("introduced")
            if isinstance(introduced, str) and introduced and not has_min:
                version_min = "" if introduced == "0" else introduced
                has_min = True
            fixed = event.get("fixed")
            if isinstance(fixed, str) and fixed and not has_max:
                version_max = fixed
                fixed_version = fixed
                has_max = True
            last_affected = event.get("last_affected")
            if isinstance(last_affected, str) and last_affected and not has_max:
                version_max = last_affected
                version_max_inclusive = True
                has_max = True
        if has_min or has_max:
            return version_min, version_max, version_max_inclusive, fixed_version
    return None


def _severity_to_score(severity: str) -> float | None:
    """Map a feed severity label (GitHub / OSV ``database_specific``) to a
    representative CVSS score.
    """
    mapping = {
        "CRITICAL": 9.0,
        "HIGH": 7.5,
        "MODERATE": 5.0,
        "MEDIUM": 5.0,
        "LOW": 3.0,
    }
    return mapping.get(severity.upper())


def _pick_nvd_cvss(metrics: dict[str, Any]) -> tuple[float | None, str | None, str | None]:
    """Pull ``(score, severity, vector)`` out of an NVD ``metrics`` object.

    The API 2.0 metric entries carry ``baseScore`` / ``baseSeverity`` /
    ``vectorString`` inside ``cvssData`` (for CVSS v2 the severity sits on
    the wrapper instead).  A ``type: "Primary"`` entry wins over other
    analysts' submissions; the newest CVSS version the CVE carries wins
    overall.
    """
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        entry = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        data = entry.get("cvssData") or {}
        score = data.get("baseScore")
        severity = data.get("baseSeverity") or entry.get("baseSeverity")
        vector = data.get("vectorString")
        return (
            float(score) if isinstance(score, (int, float)) else None,
            severity if isinstance(severity, str) else None,
            vector if isinstance(vector, str) else None,
        )
    return None, None, None


#: A real CWE id (``NVD-CWE-Other`` / ``NVD-CWE-noinfo`` do not match).
_CWE_ID_RE = re.compile(r"CWE-\d+")


def _first_nvd_cwe(weaknesses: list[dict[str, Any]]) -> str | None:
    """First ``CWE-<n>`` id from an NVD ``weaknesses`` list, if any."""
    for weakness in weaknesses:
        for desc in weakness.get("description", []):
            value: str = desc.get("value", "")
            if _CWE_ID_RE.fullmatch(value):
                return value
    return None


def _first_osv_cwe(database_specific: dict[str, Any]) -> str | None:
    """First real ``CWE-<n>`` id from an OSV record's ``database_specific``.

    GHSA-sourced records carry ``cwe_ids`` (a list); other ecosystems use
    a singular ``cwe`` string.  Values that do not match ``CWE-<n>``
    are placeholders and ignored (same rule as :func:`_first_nvd_cwe`).
    """
    cwes = database_specific.get("cwe_ids")
    if isinstance(cwes, list):
        for cwe in cwes:
            if isinstance(cwe, str) and _CWE_ID_RE.fullmatch(cwe):
                return cwe
    cwe = database_specific.get("cwe")
    if isinstance(cwe, str) and _CWE_ID_RE.fullmatch(cwe):
        return cwe
    return None


#: Reference URLs kept per cached CVE are capped by the engine config
#: (``sync.max_feed_references``), injected by :class:`CveSync`.  NVD lists
#: every submitting source's copy of a URL (dozens for some CVEs); exploit /
#: patch / vendor-advisory links are ranked first and the rest trimmed to
#: the cap so the cache stays compact.
_RANKED_REFERENCE_TAGS = frozenset({"Exploit", "Patch", "Vendor Advisory"})


def _ranked_reference_urls(references: list[dict[str, Any]], max_references: int) -> tuple[str, ...]:
    """Dedupe NVD reference URLs (first occurrence wins), ranked URLs first, capped."""
    ranked: list[str] = []
    plain: list[str] = []
    seen: set[str] = set()
    for ref in references:
        url = ref.get("url", "")
        if not url or url in seen:
            continue
        seen.add(url)
        if _RANKED_REFERENCE_TAGS & set(ref.get("tags") or []):
            ranked.append(url)
        else:
            plain.append(url)
    return tuple((ranked + plain)[:max_references])


#: Reference types ranked ahead of the rest for OSV records (patch and
#: advisory links first — the OSV counterpart of NVD's
#: Exploit/Patch/Vendor-Advisory ranking).
_RANKED_OSV_REFERENCE_TYPES = frozenset({"FIX", "ADVISORY"})


def _osv_reference_urls(references: list[Any], max_references: int) -> tuple[str, ...]:
    """Dedupe OSV reference URLs (first occurrence wins), FIX/ADVISORY first, capped.

    Mirrors :func:`_ranked_reference_urls`: the same *max_references* cap,
    ranked links first, the rest in
    feed order.
    """
    ranked: list[str] = []
    plain: list[str] = []
    seen: set[str] = set()
    for ref in references:
        if not isinstance(ref, dict):
            continue
        url = ref.get("url", "")
        if not isinstance(url, str) or not url or url in seen:
            continue
        seen.add(url)
        if ref.get("type") in _RANKED_OSV_REFERENCE_TYPES:
            ranked.append(url)
        else:
            plain.append(url)
    return tuple((ranked + plain)[:max_references])
