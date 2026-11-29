"""Remote CVE feed sync: NVD + GitHub Advisory → local SQLite cache.

All network access goes through ``httpx.AsyncClient`` so tests can substitute
a ``MockTransport``.  Rate limits are enforced client-side; a 429 triggers
exponential backoff (6 s, 12 s, …; max 5 retries) before the source is
aborted with an error in :class:`SyncResult`.

Transient failures (HTTP 5xx, connection errors, timeouts) are retried per
page with exponential backoff (2 s, 4 s, 8 s; max 3 retries).  When the
retries are exhausted the source is aborted with a descriptive error in
:class:`SyncResult` and the failure is logged at WARNING level with the
failing URL, the HTTP status (if any), and the underlying exception —
the per-page checkpoint then lets the next run resume from the last
successfully written page.
"""

from __future__ import annotations

import asyncio
import logging
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

import httpx

from wess.db.models import CveDatabase, CveRow

log = logging.getLogger("wess.db.sync")

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
GITHUB_BASE = "https://api.github.com/advisories"

NVD_PAGE_SIZE = 2000
GITHUB_PAGE_SIZE = 100

# Sleep between pages (seconds).  NVD: 5 req/5 s unauthenticated, 50/5 s with key.
_NVD_SLEEP_NO_KEY = 2.5
_NVD_SLEEP_WITH_KEY = 0.15
_GITHUB_SLEEP = 2.5

_BACKOFF_BASE = 6
_BACKOFF_MAX_RETRIES = 5

# Retry policy for transient failures (5xx, connection errors, timeouts).
_RETRY_MAX = 3
_RETRY_BASE_DELAY = 2.0
_RETRYABLE_STATUS = frozenset(range(500, 600))

SyncSource = Literal["nvd", "github-advisory", "all"]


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
        api_key: str = "",
        timeout: float = 60.0,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._db = db
        self._api_key = api_key
        self._timeout = timeout
        self._external_client = client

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
                log.info("resuming NVD from startIndex=%d (page %d)", start_index, start_index // NVD_PAGE_SIZE + 1)
        elif resume and last_mod_date:
            self._db.clear_resume_point("nvd")

        total_results: int | None = None
        sleep = _NVD_SLEEP_WITH_KEY if self._api_key else _NVD_SLEEP_NO_KEY
        max_last_modified = last_mod_date

        try:
            while True:
                params: dict[str, str | int] = {
                    "resultsPerPage": NVD_PAGE_SIZE,
                    "startIndex": start_index,
                }
                if last_mod_date:
                    params["lastModDate"] = last_mod_date

                page = start_index // NVD_PAGE_SIZE + 1
                if progress:
                    progress("nvd", page, total_results, done=False)

                resp = await self._get_with_backoff(client, NVD_BASE, params=params, headers=headers)
                data = resp.json()
                if not isinstance(data, dict):
                    result.error = "NVD returned non-object JSON"
                    return result

                vulns = data.get("vulnerabilities", [])
                total_results = data.get("totalResults")

                rows: list[CveRow] = []
                for v in vulns:
                    row = self._map_nvd_vuln(v)
                    if row is not None:
                        rows.append(row)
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

                start_index += NVD_PAGE_SIZE
                if total_results is None or start_index >= total_results:
                    break
                # Checkpoint after every successfully upserted page so an
                # interrupted full pass can resume from here.  Full passes
                # only: an incremental pass is short and its result set
                # changes shape, so it never writes a checkpoint.
                if not last_mod_date:
                    self._db.set_resume_point("nvd", start_index, None)
                await asyncio.sleep(sleep)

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
    def _map_nvd_vuln(vuln: dict[str, Any]) -> CveRow | None:
        """Map one NVD 2.0 ``vulnerabilities[]`` entry to a :class:`CveRow`.

        The API wraps each CVE's fields in a ``"cve"`` object; this method
        unwraps it so the rest of the mapping works on the inner dict.
        """
        cve = vuln.get("cve")
        if not isinstance(cve, dict):
            return None

        cve_id = cve.get("id", "")
        if not cve_id:
            return None

        description = ""
        for desc in cve.get("descriptions", []):
            if desc.get("lang") == "en":
                description = desc.get("value", "")
                break

        cvss_score: float | None = None
        metrics = cve.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30"):
            entries = metrics.get(key, [])
            if entries:
                cvss_score = entries[0].get("cvssData", {}).get("score")
                break

        published = cve.get("published", "")

        product, version_min, version_max = CveSync._extract_cpe_range(cve)
        if not product:
            return None

        return CveRow(
            cve_id=cve_id,
            product=product,
            version_min=version_min,
            version_max=version_max,
            cvss_score=cvss_score,
            description=description,
            published_date=published,
            source="nvd",
        )

    @staticmethod
    def _extract_cpe_range(vuln: dict[str, Any]) -> tuple[str, str, str]:
        """Extract ``(product, version_min, version_max)`` from NVD CPE configs.

        Prefers ``versionStartIncluding`` / ``versionEndExcluding`` when the
        CPE entry carries them; falls back to a degenerate exact-match range
        (``min == max == <version>``).

        The CPE identifier is read from ``cpe23Uri`` or, when that is absent,
        from the legacy ``criteria`` field (the real NVD 2.0 API returns
        ``criteria`` on every ``cpeMatch`` entry).
        """
        configurations = vuln.get("configurations", [])
        for config in configurations:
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
                    if not vmin and not vmax:
                        vmin = version if version not in ("*", "-") else ""
                        vmax = ""
                    elif not vmax:
                        vmax_inc = cpe.get("versionEndIncluding", "")
                        if vmax_inc:
                            vmax = vmax_inc + ".0"
                    return product, vmin, vmax
        return "", "", ""

    # -- GitHub Advisory -------------------------------------------------------

    async def _sync_github(self, client: httpx.AsyncClient, progress: Any, *, resume: bool = True) -> SyncResult:
        result = SyncResult(source="github-advisory")
        # Resume: continue from the stored rel="next" cursor of the last
        # successfully upserted page.  The cursor is a stable pagination
        # token, so it remains valid across interruptions.
        next_url: str | None = f"{GITHUB_BASE}?per_page={GITHUB_PAGE_SIZE}"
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
        if resume and next_url and next_url != f"{GITHUB_BASE}?per_page={GITHUB_PAGE_SIZE}":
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
                    row = self._map_github_advisory(adv)
                    if row is not None:
                        rows.append(row)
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
                    await asyncio.sleep(_GITHUB_SLEEP)

            now = datetime.now(UTC).isoformat()
            self._db.set_sync_state("github-advisory", now)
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
    def _map_github_advisory(adv: dict[str, Any]) -> CveRow | None:
        """Map one GitHub Advisory API object to a :class:`CveRow`.

        The REST endpoint returns a flat object: ``cve_id`` is a plain
        string (or ``null`` when the advisory has no CVE), the CVSS score
        lives under ``cvss_severities.cvss_v3.score`` (which may be ``0.0``
        when only a severity label is available), and each entry of
        ``vulnerabilities[]`` carries ``package`` plus
        ``vulnerable_version_range``.
        """
        cve_id = adv.get("cve_id") or ""
        if not cve_id:
            # Some advisories have no CVE id; fall back to the identifiers
            # list before giving up.
            for ident in adv.get("identifiers", []):
                if ident.get("type") == "CVE":
                    cve_id = ident.get("value", "")
                    break
        if not cve_id:
            return None

        vulnerabilities = adv.get("vulnerabilities", [])
        if not vulnerabilities:
            return None

        vuln = vulnerabilities[0]
        package = vuln.get("package", {})
        ecosystem = package.get("ecosystem", "")
        name = package.get("name", "")
        if not name:
            return None
        product = f"{ecosystem}/{name}" if ecosystem else name

        version_min, version_max = _parse_github_range(vuln.get("vulnerable_version_range", ""))

        cvss_score: float | None = None
        cvss_v3 = (adv.get("cvss_severities") or {}).get("cvss_v3") or {}
        score = cvss_v3.get("score")
        if isinstance(score, (int, float)) and score > 0:
            cvss_score = float(score)
        else:
            cvss_score = _severity_to_score(adv.get("severity", ""))

        description = adv.get("summary", "") or adv.get("description", "")
        published = adv.get("published_at", "") or adv.get("created_at", "")
        ghsa_id = adv.get("ghsa_id") or None

        return CveRow(
            cve_id=cve_id,
            product=product,
            version_min=version_min,
            version_max=version_max,
            cvss_score=cvss_score,
            description=description,
            published_date=published,
            source="github-advisory",
            ghsa_id=ghsa_id,
        )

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
        exponential backoff (base ``_BACKOFF_BASE`` seconds, up to
        ``_BACKOFF_MAX_RETRIES`` retries).  Connection errors and timeouts
        are retried with a gentler schedule (base ``_RETRY_BASE_DELAY``
        seconds, up to ``_RETRY_MAX`` retries).  When the retries are
        exhausted the last error is re-raised; the caller logs it with
        full context (URL, status, exception).
        """
        backoff_delay = _BACKOFF_BASE
        retry_delay = _RETRY_BASE_DELAY
        last_error: Exception | None = None
        for attempt in range(_BACKOFF_MAX_RETRIES + 1):
            try:
                resp = await client.get(url, params=params, headers=headers)
            except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout, httpx.PoolTimeout) as exc:
                last_error = exc
                if attempt >= _RETRY_MAX:
                    raise
                log.warning(
                    "connection error for %s (attempt %d/%d): %s; retrying in %.1fs",
                    url,
                    attempt + 1,
                    _RETRY_MAX,
                    exc,
                    retry_delay,
                )
                await asyncio.sleep(retry_delay)
                retry_delay *= 2
                continue
            if resp.status_code in (429, *_RETRYABLE_STATUS):
                last_error = httpx.HTTPStatusError(f"HTTP {resp.status_code}", request=resp.request, response=resp)
                if attempt >= _BACKOFF_MAX_RETRIES:
                    break
                log.warning(
                    "HTTP %d from %s (attempt %d/%d); backing off %.1fs",
                    resp.status_code,
                    url,
                    attempt + 1,
                    _BACKOFF_MAX_RETRIES,
                    backoff_delay,
                )
                await asyncio.sleep(backoff_delay)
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


def _parse_github_range(raw: str) -> tuple[str, str]:
    """Parse a GitHub ``vulnerable_version_range`` string.

    Supported forms:
      - ``*``                → ("", "")  (all versions)
      - ``= 1.2.3``          → ("1.2.3", "1.2.3.0")  (exact, max made exclusive)
      - ``>= 1.2.3 < 2.0.0`` → ("1.2.3", "2.0.0")
      - ``>= 1.2.3, < 2.0.0`` → ("1.2.3", "2.0.0")  (comma-separated, as
        returned by the GitHub Advisory API)
      - ``>= 1.2.3``         → ("1.2.3", "")
      - ``< 2.0.0``          → ("", "2.0.0")
    """
    raw = raw.strip()
    if raw in ("", "*"):
        return "", ""

    # The API separates multiple constraints with ", " — drop the commas so
    # they don't stick to version tokens ("0.4.4,").
    tokens = raw.replace(",", " ").split()
    version_min = ""
    version_max = ""
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in (">=", ">", "<=", "<", "="):
            if i + 1 < len(tokens):
                ver = tokens[i + 1]
                if tok == ">=" or tok == ">":
                    version_min = ver
                elif tok == "<=":
                    version_max = ver + ".0"
                elif tok == "<":
                    version_max = ver
                elif tok == "=":
                    version_min = ver
                    version_max = ver + ".0"
                i += 2
                continue
        elif re.match(r"^\d", tok):
            version_min = tok
            version_max = tok + ".0"
        i += 1

    return version_min, version_max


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
