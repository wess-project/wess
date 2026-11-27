"""Remote CVE feed sync: NVD + GitHub Advisory → local SQLite cache.

All network access goes through ``httpx.AsyncClient`` so tests can substitute
a ``MockTransport``.  Rate limits are enforced client-side; a 429 triggers
exponential backoff (1 s, 2 s, 4 s; max 3 retries) before the source is
aborted with an error in :class:`SyncResult`.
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
_NVD_SLEEP_NO_KEY = 0.6
_NVD_SLEEP_WITH_KEY = 0.15
_GITHUB_SLEEP = 0.2

_BACKOFF_BASE = 1.0
_BACKOFF_MAX_RETRIES = 3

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
    ) -> SyncResult:
        """Sync one or both sources.  *progress* is an optional callable
        ``fn(source: str, page: int, total: int | None)`` used for CLI output."""
        client = self._external_client or httpx.AsyncClient(timeout=self._timeout)
        try:
            if source in ("nvd", "all"):
                result = await self._sync_nvd(client, progress)
                if source == "nvd":
                    return result
            elif source == "github-advisory":
                result = await self._sync_github(client, progress)
                return result
            else:
                result = SyncResult(source=source)
            if source == "all":
                gh = await self._sync_github(client, progress)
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

    async def _sync_nvd(self, client: httpx.AsyncClient, progress: Any) -> SyncResult:
        result = SyncResult(source="nvd")
        headers: dict[str, str] = {}
        if self._api_key:
            headers["apiKey"] = self._api_key

        state = self._db.get_sync_state("nvd")
        last_mod_date = state[1] if state else ""

        start_index = 0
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

                data = await self._get_with_backoff(client, NVD_BASE, params=params, headers=headers)
                if not isinstance(data, dict):
                    result.error = "NVD returned non-object JSON"
                    return result

                vulns = data.get("vulnerabilities", [])
                total_results = data.get("totalResults")
                page = start_index // NVD_PAGE_SIZE + 1
                if progress:
                    progress("nvd", page, total_results)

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

                start_index += NVD_PAGE_SIZE
                if total_results is None or start_index >= total_results:
                    break
                await asyncio.sleep(sleep)

            now = datetime.now(UTC).isoformat()
            self._db.set_sync_state("nvd", now, max_last_modified)
            return result
        except httpx.HTTPError as exc:
            result.error = f"NVD sync failed: {exc}"
            log.warning("NVD sync error: %s", exc)
            return result

    @staticmethod
    def _map_nvd_vuln(vuln: dict[str, Any]) -> CveRow | None:
        """Map one NVD 2.0 ``vulnerabilities[]`` entry to a :class:`CveRow`."""
        cve_id = vuln.get("id", "")
        if not cve_id:
            return None

        description = ""
        for desc in vuln.get("descriptions", []):
            if desc.get("lang") == "en":
                description = desc.get("value", "")
                break

        cvss_score: float | None = None
        metrics = vuln.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30"):
            entries = metrics.get(key, [])
            if entries:
                cvss_score = entries[0].get("cvssData", {}).get("score")
                break

        published = vuln.get("published", "")

        product, version_min, version_max = CveSync._extract_cpe_range(vuln)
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
        """
        configurations = vuln.get("configurations", [])
        for config in configurations:
            for node in config.get("nodes", []):
                for cpe in node.get("cpeMatch", []):
                    if not cpe.get("vulnerable", False):
                        continue
                    uri = cpe.get("cpe23Uri", "")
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

    async def _sync_github(self, client: httpx.AsyncClient, progress: Any) -> SyncResult:
        result = SyncResult(source="github-advisory")
        next_url: str | None = f"{GITHUB_BASE}?per_page={GITHUB_PAGE_SIZE}"
        page = 0

        try:
            while next_url:
                page += 1
                if progress:
                    progress("github-advisory", page, None)

                resp = await self._get_with_backoff(client, next_url)
                if not isinstance(resp, dict):
                    result.error = "GitHub Advisory returned unexpected JSON"
                    return result

                advisories = resp.get("advisories", [])
                if not isinstance(advisories, list):
                    result.error = "GitHub Advisory 'advisories' is not a list"
                    return result

                rows: list[CveRow] = []
                for adv in advisories:
                    row = self._map_github_advisory(adv)
                    if row is not None:
                        rows.append(row)
                if rows:
                    result.inserted += self._db.upsert_cves(rows)
                result.fetched += len(advisories)
                result.pages += 1
                result.rows.extend(rows)

                next_url = _parse_link_next(resp.get("link", ""))
                if next_url:
                    await asyncio.sleep(_GITHUB_SLEEP)

            now = datetime.now(UTC).isoformat()
            self._db.set_sync_state("github-advisory", now)
            return result
        except httpx.HTTPError as exc:
            result.error = f"GitHub Advisory sync failed: {exc}"
            log.warning("GitHub Advisory sync error: %s", exc)
            return result

    @staticmethod
    def _map_github_advisory(adv: dict[str, Any]) -> CveRow | None:
        """Map one GitHub Advisory API object to a :class:`CveRow`."""
        cve = adv.get("cve") or {}
        cve_id = cve.get("id", "")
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
        cvss_obj = cve.get("cvss") or {}
        if cvss_obj.get("score") is not None:
            cvss_score = cvss_obj["score"]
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
    ) -> Any:
        """GET *url* with exponential backoff on 429.  Returns parsed JSON."""
        delay = _BACKOFF_BASE
        for attempt in range(_BACKOFF_MAX_RETRIES + 1):
            resp = await client.get(url, params=params, headers=headers)
            if resp.status_code == 429:
                if attempt >= _BACKOFF_MAX_RETRIES:
                    resp.raise_for_status()
                log.warning("429 from %s; backing off %.1fs", url, delay)
                await asyncio.sleep(delay)
                delay *= 2
                continue
            resp.raise_for_status()
            return resp.json()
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
      - ``>= 1.2.3``         → ("1.2.3", "")
      - ``< 2.0.0``          → ("", "2.0.0")
    """
    raw = raw.strip()
    if raw in ("", "*"):
        return "", ""

    tokens = raw.split()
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
