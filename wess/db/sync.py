"""Remote CVE feed sync: NVD + GitHub Advisory → local SQLite cache.

All network access goes through ``httpx.AsyncClient`` so tests can substitute
a ``MockTransport``.  Endpoints, page sizes, inter-page delays and the two
retry schedules are configuration, not code: they are declared by
:class:`wess.config.models.SyncFeedSettings` and their shipped values are
written down only in ``wess/config/default.yaml`` under ``cache.sync``.

Rate limits are enforced client-side by the configured inter-page delays; a
429 (or any 5xx) triggers exponential backoff
(``backoff_base_seconds`` doubling, up to ``backoff_max_retries`` retries)
before the source is aborted with an error in :class:`SyncResult`.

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
import logging
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

import httpx

from wess.config.models import SyncFeedSettings
from wess.db.models import CveDatabase, CveRow

log = logging.getLogger("wess.db.sync")

_RETRYABLE_STATUS = frozenset(range(500, 600))

SyncSource = Literal["nvd", "github-advisory", "all"]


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
        client: httpx.AsyncClient | None = None,
    ) -> None:
        """Every knob is explicit; there is no silent read of the default config.

        ``wess sync-cache`` hands over the values from its
        :class:`wess.config.models.ScanConfig` (``cfg.cache.*``); library
        callers get the same merged values the same way — load the tree once
        (``wess.config.loading.load_config``) and pass ``cfg.cache`` /
        :meth:`cfg.section <wess.config.models.ScanConfig.section>` through.
        """
        self._db = db
        self._external_client = client
        self._feed = feed
        self._api_key = api_key
        self._timeout = timeout

    async def sync(
        self,
        source: SyncSource,
        *,
        progress: Any = None,
        resume: bool = True,
    ) -> SyncResult:
        """Sync one or both sources.  *progress* is an optional callable
        ``fn(source: str, page: int, total: int | None, done: bool)`` used for
        CLI output.  It is invoked once per page: with ``done=False`` before
        the page is downloaded and with ``done=True`` after the page has been
        fetched and upserted.

        When *resume* is true, a checkpoint stored by a previously
        interrupted run (see :meth:`CveDatabase.get_resume_point`) is
        honored and the run continues from the last successfully
        downloaded page.  ``resume=False`` starts every source from the
        first page and clears any stored checkpoint.
        """
        client = self._external_client or httpx.AsyncClient(timeout=self._timeout)
        try:
            if source in ("nvd", "all"):
                result = await self._sync_nvd(client, progress, resume=resume)
                if source == "nvd":
                    return result
            elif source == "github-advisory":
                result = await self._sync_github(client, progress, resume=resume)
                return result
            else:
                result = SyncResult(source=source)
            if source == "all":
                gh = await self._sync_github(client, progress, resume=resume)
                result.fetched += gh.fetched
                result.inserted += gh.inserted
                result.updated += gh.updated
                result.pages += gh.pages
                result.rows.extend(gh.rows)
                if result.error is None:
                    result.error = gh.error
                result.source = "all"
            return result
        finally:
            if self._external_client is None:
                await client.aclose()

    # -- NVD -----------------------------------------------------------------

    async def _sync_nvd(self, client: httpx.AsyncClient, progress: Any, *, resume: bool = True) -> SyncResult:
        result = SyncResult(source="nvd")
        feed = self._feed
        page_size = feed.nvd_page_size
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
        sleep = feed.nvd_sleep_with_key_seconds if self._api_key else feed.nvd_sleep_no_key_seconds
        max_last_modified = last_mod_date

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

                resp = await self._get_with_backoff(client, feed.nvd_base_url, params=params, headers=headers)
                data = resp.json()
                if not isinstance(data, dict):
                    result.error = "NVD returned non-object JSON"
                    return result

                vulns = data.get("vulnerabilities", [])
                total_results = data.get("totalResults")

                rows: list[CveRow] = []
                for v in vulns:
                    rows.extend(self._map_nvd_vuln(v))
                    mod = v.get("lastModified", "")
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
            return result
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
    def _map_nvd_vuln(vuln: dict[str, Any]) -> list[CveRow]:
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
        references = _ranked_reference_urls(cve.get("references", []))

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

    async def _sync_github(self, client: httpx.AsyncClient, progress: Any, *, resume: bool = True) -> SyncResult:
        result = SyncResult(source="github-advisory")
        feed = self._feed
        # Resume: continue from the stored rel="next" cursor of the last
        # successfully upserted page.  The cursor is a stable pagination
        # token, so it remains valid across interruptions.
        seed_url = f"{feed.github_base_url}?per_page={feed.github_page_size}"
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
                    await _sleep(feed.github_sleep_seconds)

            now = datetime.now(UTC).isoformat()
            self._db.set_sync_state("github-advisory", now)
            self._db.clear_resume_point("github-advisory")
            return result
        except httpx.HTTPError as exc:
            status = ""
            if isinstance(exc, httpx.HTTPStatusError):
                status = f" (HTTP {exc.response.status_code})"
            result.error = f"GitHub Advisory sync failed on page {page}{status}: {exc}"
            log.warning(
                "GitHub Advisory sync error on page %d%s: %s: %s — "
                "re-run `wess sync-cache` to resume from the last checkpoint",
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
            version_min, version_max, version_max_inclusive = _parse_github_range(
                vuln.get("vulnerable_version_range", "")
            )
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

    # -- HTTP helper -----------------------------------------------------------

    async def _get_with_backoff(
        self,
        client: httpx.AsyncClient,
        url: str,
        *,
        params: dict[str, str | int] | None = None,
        headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        """GET *url* with exponential backoff on 429 and 5xx.

        Returns the successful :class:`httpx.Response` (the caller parses
        the JSON body and reads headers, e.g. GitHub's ``Link`` pagination
        header).

        429 (rate limit) and 5xx (server-side) responses are retried with
        exponential backoff (base ``backoff_base_seconds`` seconds, up to
        ``backoff_max_retries`` retries).  Connection errors and timeouts
        are retried with a gentler schedule (base
        ``retry_base_delay_seconds`` seconds, up to ``retry_max`` retries).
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
            if resp.status_code in (429, *_RETRYABLE_STATUS):
                last_error = httpx.HTTPStatusError(f"HTTP {resp.status_code}", request=resp.request, response=resp)
                if attempt >= feed.backoff_max_retries:
                    break
                log.warning(
                    "HTTP %d from %s (attempt %d/%d); backing off %.1fs",
                    resp.status_code,
                    url,
                    attempt + 1,
                    feed.backoff_max_retries,
                    backoff_delay,
                )
                await _sleep(backoff_delay)
                backoff_delay *= 2
                continue
            resp.raise_for_status()
            return resp
        if last_error is not None:
            raise last_error
        raise httpx.HTTPError("unreachable")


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


def _severity_to_score(severity: str) -> float | None:
    """Map GitHub severity labels to representative CVSS scores."""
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


#: Reference URLs kept per cached CVE.  NVD lists every submitting
#: source's copy of a URL (dozens for some CVEs); exploit / patch /
#: vendor-advisory links are ranked first and the rest trimmed to this
#: cap so the cache stays compact.
_MAX_FEED_REFERENCES = 10
_RANKED_REFERENCE_TAGS = frozenset({"Exploit", "Patch", "Vendor Advisory"})


def _ranked_reference_urls(references: list[dict[str, Any]]) -> tuple[str, ...]:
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
    return tuple((ranked + plain)[:_MAX_FEED_REFERENCES])
