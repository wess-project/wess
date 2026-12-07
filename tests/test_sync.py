"""Unit tests for the CVE sync layer (wess/db/sync.py).

All network access is mocked via ``httpx.MockTransport`` — no real HTTP calls.
"""

from __future__ import annotations

import asyncio
import io
import json
import logging
import zipfile
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest

from wess.config.defaults import ConfigError, load_default_config_data
from wess.config.models import CacheConfig, SyncFeedSettings
from wess.db.models import CveDatabase, CveRow
from wess.db.sync import (
    CveSync,
    _first_osv_cwe,
    _osv_range_bounds,
    _osv_reference_urls,
    _parse_github_range,
    _parse_link_next,
    _severity_to_score,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def db(tmp_path: Path) -> CveDatabase:
    d = CveDatabase(tmp_path / "sync_test.db")
    yield d
    d.close()


@pytest.fixture
def sync_logs() -> list[str]:
    """Capture ``wess.db.sync`` log records regardless of root logging config.

    ``setup_logging`` (called by CLI tests) leaves the ``wess`` logger with
    ``propagate=False``, so pytest's ``caplog`` (root-attached) can miss
    these records depending on test order; a handler on the logger itself
    always sees them.
    """
    records: list[str] = []

    class _Collector(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record.getMessage())

    logger = logging.getLogger("wess.db.sync")
    handler = _Collector()
    logger.addHandler(handler)
    try:
        yield records
    finally:
        logger.removeHandler(handler)


def make_sync(
    db: CveDatabase,
    client: httpx.AsyncClient,
    *,
    api_key: str | None = None,
    timeout: float | None = None,
    feed: SyncFeedSettings | None = None,
) -> CveSync:
    """Build a CveSync with everything injected (mirrors the CLI wiring).

    The uninteresting knobs come from the shipped ``default.yaml`` (same
    accessor library code uses); tests override only what they assert on.
    """
    cache = CacheConfig._from_default_config()
    return CveSync(
        db,
        api_key=cache.nvd_api_key if api_key is None else api_key,
        timeout=timeout if timeout is not None else float(cache.sync_timeout_seconds),
        feed=cache.sync if feed is None else feed,
        client=client,
    )


def _nvd_page(vulns: list[dict[str, Any]], total: int) -> dict[str, Any]:
    return {"totalResults": total, "vulnerabilities": vulns}


def _nvd_vuln(
    cve_id: str,
    vendor: str,
    product: str,
    version: str,
    score: float | None = None,
    desc: str = "Test vuln",
    last_modified: str = "2024-06-01T00:00:00",
    published: str = "2024-01-01T00:00:00",
) -> dict[str, Any]:
    """Build one NVD 2.0 ``vulnerabilities[]`` entry (real API shape)."""
    cve: dict[str, Any] = {
        "id": cve_id,
        "published": published,
        "lastModified": last_modified,
        "descriptions": [{"lang": "en", "value": desc}],
        "metrics": {},
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": f"cpe:2.3:a:{vendor}:{product}:{version}:-:*:*:*:*:*:*",
                            }
                        ]
                    }
                ]
            }
        ],
    }
    if score is not None:
        cve["metrics"] = {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": score}}]}
    return {"cve": cve}


def _nvd_vuln_multi_product(
    cve_id: str = "CVE-2024-0001",
    score: float | None = 9.8,
    desc: str = "RCE in multiple products",
    last_modified: str = "2024-06-01T00:00:00",
    published: str = "2024-01-01T00:00:00",
) -> dict[str, Any]:
    """Build an NVD entry with two vulnerable CPEs (different products)."""
    cve: dict[str, Any] = {
        "id": cve_id,
        "published": published,
        "lastModified": last_modified,
        "descriptions": [{"lang": "en", "value": desc}],
        "metrics": {},
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:apache:http-server:2.4.49:-:*:*:*:*:*:*",
                            },
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:tomcat:tomcat:9.0.50:-:*:*:*:*:*:*",
                            },
                        ]
                    }
                ]
            }
        ],
    }
    if score is not None:
        cve["metrics"] = {
            "cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": score, "baseSeverity": "CRITICAL"}}]
        }
    return {"cve": cve}


def _gh_advisory(
    cve_id: str,
    name: str,
    ecosystem: str,
    range_str: str,
    severity: str = "high",
    score: float | None = None,
    summary: str = "Test advisory",
    ghsa_id: str | None = "GHSA-xxxx-xxxx-xxxx",
) -> dict[str, Any]:
    """Build one GitHub Advisory API object (real REST shape: flat fields)."""
    adv: dict[str, Any] = {
        "cve_id": cve_id,
        "ghsa_id": ghsa_id,
        "vulnerabilities": [
            {
                "package": {"ecosystem": ecosystem, "name": name},
                "vulnerable_version_range": range_str,
            }
        ],
        "severity": severity,
        "summary": summary,
        "published_at": "2024-03-01T00:00:00Z",
    }
    if score is not None:
        adv["cvss_severities"] = {"cvss_v3": {"vector_string": None, "score": score}}
    return adv


def _osv_record(
    rec_id: str = "PYSEC-2024-0001",
    *,
    aliases: list[str] | None = None,
    ecosystem: str = "PyPI",
    name: str = "requests",
    ranges: list[dict[str, Any]] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    """Build one OSV record (the shape of an ecosystem dump's ``.json`` members)."""
    if ranges is None:
        ranges = [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.31.0"}]}]
    rec: dict[str, Any] = {
        "id": rec_id,
        "published": "2024-01-15T00:00:00Z",
        "modified": "2024-02-01T00:00:00Z",
        "summary": "Test OSV vulnerability",
        "affected": [{"package": {"name": name, "ecosystem": ecosystem}, "ranges": ranges}],
    }
    if aliases is not None:
        rec["aliases"] = aliases
    rec.update(extra)
    return rec


def _osv_zip(*records: dict[str, Any]) -> bytes:
    """Build an in-memory OSV ecosystem dump (``all.zip``) from records."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for rec in records:
            zf.writestr(f"{rec.get('id', 'rec')}.json", json.dumps(rec))
    return buf.getvalue()


# ---------------------------------------------------------------------------
# NVD sync tests
# ---------------------------------------------------------------------------


class TestNvdSync:
    async def test_single_page(self, db: CveDatabase) -> None:
        vulns = [_nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49", 9.8, "RCE")]
        page = _nvd_page(vulns, total=1)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is None
        assert result.fetched == 1
        assert result.inserted == 1
        assert result.pages == 1
        assert db.count_cves() == 1
        assert db.get_sync_state("nvd") is not None
        rows = db.lookup_cves("apache http-server", "2.4.49")
        assert len(rows) == 1
        assert rows[0].source == "nvd"
        assert rows[0].ghsa_id is None

    async def test_multiple_pages(self, db: CveDatabase) -> None:
        # A small configured page size exercises pagination with a few items.
        page1 = _nvd_page(
            [_nvd_vuln(f"CVE-2024-{i:04d}", "apache", "http-server", "2.4.49") for i in range(3)],
            total=5,
        )
        page2 = _nvd_page(
            [_nvd_vuln(f"CVE-2024-{i:04d}", "apache", "http-server", "2.4.49") for i in range(3, 5)],
            total=5,
        )

        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            return httpx.Response(200, json=page1 if calls["n"] == 1 else page2)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client, feed=SyncFeedSettings._from_default_config({"nvd": {"page_size": 3}}))
        result = await sync.sync("nvd")

        assert result.error is None
        assert result.fetched == 5
        assert result.inserted == 5
        assert result.pages == 2
        assert db.count_cves() == 5

    async def test_cve_without_cpe_skipped(self, db: CveDatabase) -> None:
        vuln_no_cpe = {
            "cve": {
                "id": "CVE-2024-9999",
                "published": "2024-01-01",
                "lastModified": "2024-01-01",
                "descriptions": [{"lang": "en", "value": "No CPE"}],
                "metrics": {},
                "configurations": [],
            }
        }
        page = _nvd_page([vuln_no_cpe], total=1)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.fetched == 1
        assert result.inserted == 0
        assert db.count_cves() == 0

    async def test_cpe_with_version_range(self, db: CveDatabase) -> None:
        vuln = {
            "cve": {
                "id": "CVE-2024-0002",
                "published": "2024-01-01",
                "lastModified": "2024-01-01",
                "descriptions": [{"lang": "en", "value": "Range vuln"}],
                "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 7.5}}]},
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:a:apache:http-server:2.4.0:-:*:*:*:*:*:*",
                                        "versionStartIncluding": "2.4.0",
                                        "versionEndExcluding": "2.4.50",
                                    }
                                ]
                            }
                        ]
                    }
                ],
            }
        }
        page = _nvd_page([vuln], total=1)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.inserted == 1
        rows = db.lookup_cves("apache http-server", "2.4.49")
        assert len(rows) == 1
        assert rows[0].version_min == "2.4.0"
        assert rows[0].version_max == "2.4.50"

    async def test_cpe_criteria_field_parsed(self, db: CveDatabase) -> None:
        """The real NVD API returns ``criteria`` (not ``cpe23Uri``) on cpeMatch entries."""
        vuln = {
            "cve": {
                "id": "CVE-2024-0003",
                "published": "2024-01-01",
                "lastModified": "2024-01-01",
                "descriptions": [{"lang": "en", "value": "Criteria vuln"}],
                "metrics": {},
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:a:eric_allman:sendmail:5.58:*:*:*:*:*:*:*",
                                    }
                                ]
                            }
                        ]
                    }
                ],
            }
        }
        page = _nvd_page([vuln], total=1)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.inserted == 1
        rows = db.lookup_cves("eric_allman sendmail", "5.58")
        assert len(rows) == 1
        # Exact CPE (no range) → vmin == vmax (exact-match convention).
        assert rows[0].version_min == "5.58"
        assert rows[0].version_max == "5.58"
        # A newer version does NOT match an exact-match row.
        assert db.lookup_cves("eric_allman sendmail", "5.59") == []

    async def test_http_error_sets_error_field(self, db: CveDatabase) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(500, text="Internal Server Error")

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is not None
        # The error message names the failing page and the HTTP status.
        assert "NVD sync failed on page 1 (HTTP 500)" in result.error
        assert db.count_cves() == 0

    async def test_progress_callback(self, db: CveDatabase) -> None:
        calls: list[tuple[str, int, int | None, bool]] = []

        def progress(src: str, page: int, total: int | None, done: bool) -> None:
            calls.append((src, page, total, done))

        vulns = [_nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")]
        page = _nvd_page(vulns, total=1)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        await sync.sync("nvd", progress=progress)

        # One call before the download (done=False, total unknown) and one
        # after the page is fetched and upserted (done=True, total known).
        assert calls == [
            ("nvd", 1, None, False),
            ("nvd", 1, 1, True),
        ]

    async def test_real_api_cvss_cwe_and_references_extracted(self, db: CveDatabase) -> None:
        """API 2.0 ships ``baseScore``/``baseSeverity``/``vectorString`` (not ``score``).

        A Secondary metric must not override the Primary one; the CWE id and
        the ranked, deduped reference URLs must be stored.
        """
        vuln = _nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49", 6.1)
        vuln["cve"]["metrics"] = {
            "cvssMetricV31": [
                {
                    "type": "Secondary",
                    "cvssData": {"baseScore": 9.9, "baseSeverity": "CRITICAL", "vectorString": "SECONDARY"},
                },
                {
                    "type": "Primary",
                    "cvssData": {
                        "baseScore": 6.1,
                        "baseSeverity": "MEDIUM",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                    },
                },
            ]
        }
        vuln["cve"]["weaknesses"] = [
            {"source": "nvd@nist.gov", "type": "Primary", "description": [{"lang": "en", "value": "CWE-79"}]}
        ]
        vuln["cve"]["references"] = [
            {"source": "someone@example.com", "url": "https://bug.example/1"},
            {"source": "nvd@nist.gov", "url": "https://bug.example/1", "tags": ["Exploit"]},
            {"source": "cert@example.com", "url": "https://cert.example/advisory", "tags": ["Vendor Advisory"]},
        ]
        page = _nvd_page([vuln], total=1)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.inserted == 1
        rows = db.lookup_cves("apache http-server", "2.4.49")
        assert len(rows) == 1
        # Primary wins over the Secondary entry that came first.
        assert rows[0].cvss_score == 6.1
        assert rows[0].severity_label == "MEDIUM"
        assert rows[0].cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
        assert rows[0].cwe_id == "CWE-79"
        # Tagged URLs rank first; the duplicate untagged copy is dropped.
        assert rows[0].references == ("https://cert.example/advisory", "https://bug.example/1")

    async def test_cvss_v2_fallback_uses_wrapper_severity(self, db: CveDatabase) -> None:
        """V2 metrics carry ``baseSeverity`` on the wrapper, not inside cvssData."""
        vuln = _nvd_vuln("CVE-2024-0002", "apache", "http-server", "2.4.49", 6.8)
        vuln["cve"]["metrics"] = {"cvssMetricV2": [{"baseSeverity": "HIGH", "cvssData": {"baseScore": 6.8}}]}
        page = _nvd_page([vuln], total=1)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.inserted == 1
        rows = db.lookup_cves("apache http-server", "2.4.49")
        assert rows[0].cvss_score == 6.8
        assert rows[0].severity_label == "HIGH"

    async def test_rejected_cve_skipped(self, db: CveDatabase) -> None:
        """Rejected CVEs are noise; they must not enter the cache."""
        vuln = _nvd_vuln("CVE-2024-0003", "apache", "http-server", "2.4.49", 5.0)
        vuln["cve"]["vulnStatus"] = "Rejected"
        page = _nvd_page([vuln], total=1)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.fetched == 1
        assert result.inserted == 0
        assert db.count_cves() == 0

    async def test_cwe_placeholder_values_not_stored(self, db: CveDatabase) -> None:
        """``NVD-CWE-Other`` / ``NVD-CWE-noinfo`` are placeholders, not CWE ids."""
        vuln = _nvd_vuln("CVE-2024-0004", "apache", "http-server", "2.4.49", 5.0)
        vuln["cve"]["weaknesses"] = [
            {"source": "nvd@nist.gov", "type": "Secondary", "description": [{"lang": "en", "value": "NVD-CWE-noinfo"}]}
        ]
        page = _nvd_page([vuln], total=1)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.inserted == 1
        rows = db.lookup_cves("apache http-server", "2.4.49")
        assert rows[0].cwe_id is None

    async def test_references_capped_and_deduped(self, db: CveDatabase) -> None:
        """NVD lists dozens of duplicate-laden URLs; keep the cap and dedupe."""
        vuln = _nvd_vuln("CVE-2024-0005", "apache", "http-server", "2.4.49", 5.0)
        refs = [{"source": f"s{i}@example.com", "url": f"https://src{i}.example.com/x"} for i in range(30)]
        refs.append({"source": "dup@example.com", "url": "https://src0.example.com/x"})
        vuln["cve"]["references"] = refs
        page = _nvd_page([vuln], total=1)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.inserted == 1
        rows = db.lookup_cves("apache http-server", "2.4.49")
        assert rows[0].references == tuple(f"https://src{i}.example.com/x" for i in range(10))


# ---------------------------------------------------------------------------
# GitHub Advisory sync tests
# ---------------------------------------------------------------------------


class TestGithubSync:
    async def test_single_page(self, db: CveDatabase) -> None:
        advs = [_gh_advisory("CVE-2024-0001", "express", "npm", ">= 4.0.0, < 4.18.0", "high", 7.5)]

        def handler(request: httpx.Request) -> httpx.Response:
            # The real API returns a bare top-level JSON array.
            return httpx.Response(200, json=advs)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("github-advisory")

        assert result.error is None
        assert result.fetched == 1
        assert result.inserted == 1
        assert db.count_cves() == 1
        assert db.get_sync_state("github-advisory") is not None
        rows = db.lookup_cves("npm/express", "4.17.0")
        assert len(rows) == 1
        assert rows[0].source == "github-advisory"
        assert rows[0].ghsa_id == "GHSA-xxxx-xxxx-xxxx"
        assert rows[0].github_advisory_url() == "https://github.com/advisories/GHSA-xxxx-xxxx-xxxx"

    async def test_pagination_via_link_header(self, db: CveDatabase) -> None:
        page1 = [_gh_advisory("CVE-2024-0001", "express", "npm", "*")]
        page2 = [_gh_advisory("CVE-2024-0002", "lodash", "npm", "*")]

        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                # Pagination cursor arrives via the HTTP Link header, not the body.
                return httpx.Response(
                    200,
                    json=page1,
                    headers={"Link": '<https://api.github.com/advisories?page=2>; rel="next"'},
                )
            return httpx.Response(200, json=page2)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("github-advisory")

        assert result.fetched == 2
        assert result.pages == 2
        assert db.count_cves() == 2

    async def test_advisory_without_cve_cached_under_ghsa_id(self, db: CveDatabase) -> None:
        """Advisories with no CVE id yet are still useful; cache them by GHSA id."""
        adv = {
            "cve_id": None,
            "ghsa_id": "GHSA-yyyy-yyyy-yyyy",
            "identifiers": [{"value": "GHSA-yyyy-yyyy-yyyy", "type": "GHSA"}],
            "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "x"}, "vulnerable_version_range": "*"}],
            "severity": "low",
            "summary": "No CVE",
        }

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=[adv])

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("github-advisory")

        assert result.fetched == 1
        assert result.inserted == 1
        row = db._conn.execute("SELECT cve_id, ghsa_id FROM server_cves").fetchone()
        assert row["cve_id"] == "GHSA-yyyy-yyyy-yyyy"
        assert row["ghsa_id"] == "GHSA-yyyy-yyyy-yyyy"

    async def test_cvss_score_falls_back_to_severity(self, db: CveDatabase) -> None:
        # cvss_v3.score of 0.0 means "no score" — the severity label must be used.
        adv = _gh_advisory("CVE-2024-0001", "express", "npm", "*", "high")
        adv["cvss_severities"] = {"cvss_v3": {"vector_string": None, "score": 0.0}}

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=[adv])

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("github-advisory")

        assert result.inserted == 1
        rows = db.lookup_cves("npm/express", "1.0.0")
        assert len(rows) == 1
        assert rows[0].cvss_score == 7.5

    async def test_advisory_enrichment_fields(self, db: CveDatabase) -> None:
        """CWE pair, EPSS pair, first patched version and html_url are captured."""
        adv = _gh_advisory("CVE-2024-0001", "express", "npm", ">= 4.0.0, < 4.18.0", "high", 7.5)
        adv["cwes"] = [{"cwe_id": "CWE-79", "name": "Cross-site Scripting"}]
        adv["epss"] = {"percentage": 0.94, "percentile": 0.99}
        adv["html_url"] = "https://github.com/advisories/GHSA-xxxx-xxxx-xxxx"
        adv["vulnerabilities"][0]["first_patched_version"] = "4.18.2"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=[adv])

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("github-advisory")

        assert result.inserted == 1
        rows = db.lookup_cves("npm/express", "4.17.0")
        assert len(rows) == 1
        assert rows[0].cwe_id == "CWE-79"
        assert rows[0].cwe_name == "Cross-site Scripting"
        assert rows[0].epss_score == 0.94
        assert rows[0].epss_percentile == 0.99
        assert rows[0].fixed_version == "4.18.2"
        assert rows[0].references == ("https://github.com/advisories/GHSA-xxxx-xxxx-xxxx",)

    async def test_cvss_v4_used_when_v3_score_zero(self, db: CveDatabase) -> None:
        """GHSA ships a zeroed cvss_v3 for some advisories with a real cvss_v4."""
        adv = _gh_advisory("CVE-2024-0001", "express", "npm", "*", "high")
        adv["cvss_severities"] = {
            "cvss_v3": {"vector_string": None, "score": 0.0},
            "cvss_v4": {
                "vector_string": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
                "score": 6.9,
            },
        }

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=[adv])

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("github-advisory")

        assert result.inserted == 1
        rows = db.lookup_cves("npm/express", "1.0.0")
        assert len(rows) == 1
        assert rows[0].cvss_score == 6.9
        assert rows[0].cvss_vector == "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"

    async def test_withdrawn_advisory_skipped(self, db: CveDatabase) -> None:
        """Withdrawn advisories were retracted upstream; keep them out of the cache."""
        adv = _gh_advisory("CVE-2024-0001", "express", "npm", "*", "high", 7.5)
        adv["withdrawn_at"] = "2024-06-01T00:00:00Z"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=[adv])

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("github-advisory")

        assert result.fetched == 1
        assert result.inserted == 0
        assert db.count_cves() == 0

    async def test_http_error(self, db: CveDatabase) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(500, text="error")

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("github-advisory")

        assert result.error is not None
        assert "GitHub Advisory sync failed on page 1 (HTTP 500)" in result.error

    async def test_resume_from_stored_cursor(self, db: CveDatabase) -> None:
        """A stored rel="next" cursor continues the run; the page counter
        is seeded from the cursor so progress reports the real page number."""
        url1 = "https://api.github.com/advisories?per_page=100"
        url2 = "https://api.github.com/advisories?per_page=100&page=2"
        db.set_resume_point("github-advisory", None, url2)

        seen: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(str(request.url))
            return httpx.Response(
                200,
                json=[_gh_advisory("CVE-2024-0002", "lodash", "npm", "*")],
                headers={"Link": f'<{url1}>; rel="prev"'},
            )

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        calls: list[tuple[str, int, int | None, bool]] = []

        def progress(src: str, page: int, total: int | None, done: bool) -> None:
            calls.append((src, page, total, done))

        result = await sync.sync("github-advisory", progress=progress)

        assert result.error is None
        assert seen == [url2]  # first request is the stored cursor, not page 1
        # The resumed run's first fetched page is page 2, not page 1.
        assert calls == [
            ("github-advisory", 2, None, False),
            ("github-advisory", 2, None, True),
        ]
        assert db.count_cves() == 1
        assert db.get_resume_point("github-advisory") is None  # cleared on completion

    async def test_resume_error_names_real_page(self, db: CveDatabase) -> None:
        """After a resume, a failing page is reported with its real number."""
        url2 = "https://api.github.com/advisories?per_page=100&page=2"
        db.set_resume_point("github-advisory", None, url2)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(500, text="error")

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("github-advisory")

        assert result.error is not None
        assert "GitHub Advisory sync failed on page 2 (HTTP 500)" in result.error

    async def test_resume_from_after_token_cursor(self, db: CveDatabase) -> None:
        """The live API paginates with ``after=`` tokens, not ``page=N``.
        A resumed run must continue from the stored token and report the
        first fetched page with its real number, not a fresh run's.

        The page counter is seeded from the persisted completed-page count
        (``resume_start_index``), so successive resumes report the correct
        page number rather than always restarting at page 2."""
        url1 = "https://api.github.com/advisories?per_page=100"
        # Checkpoint written after page 1 completed: next URL is page 2,
        # completed count is 1.
        url2 = "https://api.github.com/advisories?per_page=100&after=TOKEN_PAGE2"
        db.set_resume_point("github-advisory", 1, url2)

        seen: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(str(request.url))
            return httpx.Response(
                200,
                json=[_gh_advisory("CVE-2024-0002", "lodash", "npm", "*")],
                headers={"Link": f'<{url1}>; rel="prev"'},
            )

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        calls: list[tuple[str, int, int | None, bool]] = []

        def progress(src: str, page: int, total: int | None, done: bool) -> None:
            calls.append((src, page, total, done))

        result = await sync.sync("github-advisory", progress=progress)

        assert result.error is None
        assert seen == [url2]  # first request is the stored token, not page 1
        # The persisted completed count is 1, so the resumed run's first
        # fetched page is reported as page 2.
        assert calls == [
            ("github-advisory", 2, None, False),
            ("github-advisory", 2, None, True),
        ]
        assert db.count_cves() == 1
        assert db.get_resume_point("github-advisory") is None

    async def test_resume_after_token_page_counter_advances(self, db: CveDatabase) -> None:
        """Successive interrupted runs with ``after=`` cursors must report
        the correct page number on each resume, not always page 2.

        Simulates: run 1 completes pages 1-5, is interrupted; run 2 resumes
        and must report page 6 (not page 2) for its first fetched page."""
        url1 = "https://api.github.com/advisories?per_page=100"
        # Checkpoint written after page 5 completed: next URL is page 6,
        # completed count is 5.
        url6 = "https://api.github.com/advisories?per_page=100&after=TOKEN_PAGE6"
        db.set_resume_point("github-advisory", 5, url6)

        seen: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(str(request.url))
            return httpx.Response(
                200,
                json=[_gh_advisory("CVE-2024-0006", "requests", "npm", "*")],
                headers={"Link": f'<{url1}>; rel="prev"'},
            )

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        calls: list[tuple[str, int, int | None, bool]] = []

        def progress(src: str, page: int, total: int | None, done: bool) -> None:
            calls.append((src, page, total, done))

        result = await sync.sync("github-advisory", progress=progress)

        assert result.error is None
        assert seen == [url6]  # first request is the stored token, not page 1
        # The persisted completed count is 5, so the resumed run's first
        # fetched page is reported as page 6, not page 2.
        assert calls == [
            ("github-advisory", 6, None, False),
            ("github-advisory", 6, None, True),
        ]
        assert db.count_cves() == 1
        assert db.get_resume_point("github-advisory") is None


# ---------------------------------------------------------------------------
# OSV sync tests
# ---------------------------------------------------------------------------


class TestOsvSync:
    """OSV per-ecosystem dump sync (``ecosystems.txt`` + ``all.zip`` files)."""

    async def test_single_ecosystem_maps_record(self, db: CveDatabase) -> None:
        rec = _osv_record(
            "GHSA-aaaa-bbbb-cccc",
            aliases=["CVE-2024-0001"],
            ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "4.0.0"}, {"fixed": "4.6.5"}]}],
            severity=[{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
            database_specific={"severity": "HIGH", "cwe_ids": ["CWE-770"]},
            references=[
                {"type": "WEB", "url": "https://example.com/web"},
                {"type": "FIX", "url": "https://example.com/fix"},
                {"type": "ADVISORY", "url": "https://example.com/advisory"},
            ],
        )
        urls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            urls.append(url)
            if url.endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            return httpx.Response(200, content=_osv_zip(rec))

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("osv")

        assert result.error is None
        assert result.fetched == 1
        assert result.inserted == 1
        assert result.pages == 1
        assert urls == [
            "https://storage.googleapis.com/osv-vulnerabilities/ecosystems.txt",
            "https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip",
        ]
        rows = db.lookup_cves("PyPI/requests", "4.6.4")
        assert len(rows) == 1
        row = rows[0]
        assert row.cve_id == "CVE-2024-0001"  # the CVE alias wins over the record id
        assert row.ghsa_id == "GHSA-aaaa-bbbb-cccc"
        assert row.source == "osv"
        assert row.ecosystem == "PyPI"
        assert row.package_name == "requests"
        assert (row.version_min, row.version_max) == ("4.0.0", "4.6.5")
        assert row.version_max_inclusive is False
        assert row.fixed_version == "4.6.5"
        assert row.severity_label == "HIGH"
        # OSV carries no numeric score: the severity label maps to 7.5 (HIGH).
        assert row.cvss_score == 7.5
        assert row.cvss_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        assert row.cwe_id == "CWE-770"
        assert row.description == "Test OSV vulnerability"
        assert row.published_date == "2024-01-15T00:00:00Z"
        # FIX/ADVISORY links rank ahead of the rest.
        assert row.references == (
            "https://example.com/fix",
            "https://example.com/advisory",
            "https://example.com/web",
        )

    async def test_ecosystem_list_sorted_and_url_quoted(self, db: CveDatabase) -> None:
        urls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            urls.append(url)
            if url.endswith("ecosystems.txt"):
                return httpx.Response(200, text="crates.io\n\n  Azure Linux  \nPyPI\n")
            return httpx.Response(200, content=_osv_zip())

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("osv")

        assert result.error is None
        assert result.pages == 3
        base = "https://storage.googleapis.com/osv-vulnerabilities"
        # Sorted (blank lines dropped, names trimmed); spaces are URL-quoted.
        assert urls == [
            f"{base}/ecosystems.txt",
            f"{base}/Azure%20Linux/all.zip",
            f"{base}/PyPI/all.zip",
            f"{base}/crates.io/all.zip",
        ]

    async def test_record_without_cve_alias_cached_under_own_id(self, db: CveDatabase) -> None:
        rec = _osv_record("PYSEC-2024-999")

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            return httpx.Response(200, content=_osv_zip(rec))

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("osv")

        assert result.error is None
        rows = db.lookup_cves("PyPI/requests", "2.0")
        assert len(rows) == 1
        assert rows[0].cve_id == "PYSEC-2024-999"
        assert rows[0].ghsa_id is None

    async def test_ghsa_record_without_cve_keyed_by_ghsa(self, db: CveDatabase) -> None:
        rec = _osv_record("GHSA-xxxx-xxxx-xxxx", ecosystem="npm", name="lodash")

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="npm\n")
            return httpx.Response(200, content=_osv_zip(rec))

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("osv")

        assert result.error is None
        rows = db.lookup_cves("npm/lodash", "2.0")
        assert len(rows) == 1
        assert rows[0].cve_id == "GHSA-xxxx-xxxx-xxxx"
        assert rows[0].ghsa_id == "GHSA-xxxx-xxxx-xxxx"
        assert rows[0].osv_url() == "https://osv.dev/vulnerability/GHSA-xxxx-xxxx-xxxx"

    async def test_withdrawn_record_skipped(self, db: CveDatabase) -> None:
        rec = _osv_record("PYSEC-2024-0001", withdrawn="2024-06-01T00:00:00Z")

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            return httpx.Response(200, content=_osv_zip(rec))

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("osv")

        assert result.error is None
        assert result.fetched == 1  # counted as fetched, but produces no rows
        assert result.inserted == 0
        assert db.count_cves() == 0

    async def test_versions_only_entry_dropped(self, db: CveDatabase) -> None:
        # Discrete ``versions`` with no ranges: no bounds the cache's range
        # model can represent, so the record produces no rows.
        rec = {
            "id": "GO-2024-0001",
            "affected": [
                {
                    "package": {"name": "example.com/pkg", "ecosystem": "Go"},
                    "versions": ["1.0.0", "1.0.1"],
                }
            ],
        }

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="Go\n")
            return httpx.Response(200, content=_osv_zip(rec))

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("osv")

        assert result.error is None
        assert result.fetched == 1
        assert result.inserted == 0
        assert db.count_cves() == 0

    async def test_git_range_only_dropped(self, db: CveDatabase) -> None:
        rec = _osv_record("PYSEC-2024-0002", ranges=[{"type": "GIT", "events": [{"introduced": "0"}]}])

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            return httpx.Response(200, content=_osv_zip(rec))

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("osv")

        assert result.error is None
        assert result.fetched == 1
        assert db.count_cves() == 0

    async def test_introduced_zero_is_unbounded(self, db: CveDatabase) -> None:
        rec = _osv_record(
            "CVE-2024-0002",
            ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2.3"}]}],
        )

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            return httpx.Response(200, content=_osv_zip(rec))

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("osv")

        assert result.error is None
        rows = db.lookup_cves("PyPI/requests", "0.1")
        assert len(rows) == 1
        assert rows[0].version_min == ""
        assert rows[0].version_max == "1.2.3"

    async def test_last_affected_is_inclusive_upper(self, db: CveDatabase) -> None:
        rec = _osv_record(
            "CVE-2024-0003",
            ranges=[{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"last_affected": "1.4"}]}],
        )

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            return httpx.Response(200, content=_osv_zip(rec))

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("osv")

        assert result.error is None
        rows = db.lookup_cves("PyPI/requests", "1.4")
        assert len(rows) == 1  # inclusive upper bound: 1.4 IS affected
        assert rows[0].version_max_inclusive is True
        assert rows[0].fixed_version is None
        assert db.lookup_cves("PyPI/requests", "1.5") == []

    async def test_multiple_affected_entries(self, db: CveDatabase) -> None:
        # The same CVE appears in two ecosystems' dumps, each carrying its
        # own affected entry (the real dumps are partitioned per ecosystem).
        def rec(name: str, ecosystem: str, fixed: str) -> dict[str, Any]:
            return {
                "id": "PYSEC-2024-0005",
                "aliases": ["CVE-2024-0004"],
                "affected": [
                    {
                        "package": {"name": name, "ecosystem": ecosystem},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": fixed}]}],
                    }
                ],
            }

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if url.endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\nnpm\n")
            if url.endswith("PyPI/all.zip"):
                return httpx.Response(200, content=_osv_zip(rec("a", "PyPI", "2.0")))
            return httpx.Response(200, content=_osv_zip(rec("b", "npm", "3.0")))

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("osv")

        assert result.error is None
        assert result.fetched == 2
        assert result.inserted == 2
        assert len(db.lookup_cves("PyPI/a", "1.0")) == 1
        assert len(db.lookup_cves("npm/b", "2.0")) == 1

    async def test_resume_skips_completed_ecosystems(self, db: CveDatabase) -> None:
        db.set_resume_point("osv", 1, None)  # ecosystem 1 already completed
        zips: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if url.endswith("ecosystems.txt"):
                return httpx.Response(200, text="Alpha\nBeta\nGamma\n")
            zips.append(url)
            return httpx.Response(200, content=_osv_zip())

        calls: list[tuple[str, int, int | None, bool]] = []

        def progress(src: str, page: int, total: int | None, done: bool) -> None:
            calls.append((src, page, total, done))

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("osv", progress=progress)

        assert result.error is None
        base = "https://storage.googleapis.com/osv-vulnerabilities"
        assert zips == [f"{base}/Beta/all.zip", f"{base}/Gamma/all.zip"]
        # Page numbers continue from the checkpoint (ecosystems 2 and 3).
        assert calls == [
            ("osv", 2, 3, False),
            ("osv", 2, 3, True),
            ("osv", 3, 3, False),
            ("osv", 3, 3, True),
        ]
        assert db.get_resume_point("osv") is None  # cleared on completion
        assert db.get_sync_state("osv") is not None

    async def test_fresh_ignores_checkpoint(self, db: CveDatabase) -> None:
        db.set_resume_point("osv", 2, None)
        zips: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if url.endswith("ecosystems.txt"):
                return httpx.Response(200, text="Alpha\nBeta\nGamma\n")
            zips.append(url)
            return httpx.Response(200, content=_osv_zip())

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("osv", resume=False)

        assert result.error is None
        assert len(zips) == 3  # every ecosystem re-downloaded
        assert db.get_resume_point("osv") is None

    async def test_http_error_on_ecosystem_list(self, db: CveDatabase) -> None:
        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            return httpx.Response(500, text="error")

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("osv")

        assert result.error is not None
        assert "OSV sync failed on the ecosystem list (HTTP 500)" in result.error
        assert calls["n"] == 6  # 1 initial + 5 backoff retries

    async def test_empty_ecosystem_list_is_error(self, db: CveDatabase) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text="\n\n")

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("osv")

        assert result.error == "OSV dump lists no ecosystems"
        assert db.get_sync_state("osv") is None  # not stamped completed

    async def test_corrupt_zip_aborts_source(self, db: CveDatabase) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            return httpx.Response(200, content=b"this is not a zip")

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("osv")

        assert result.error is not None
        assert "OSV sync failed on page 1" in result.error
        assert "File is not a zip file" in result.error

    async def test_429_on_zip_retries_then_succeeds(self, db: CveDatabase) -> None:
        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(429, text="rate limited")
            return httpx.Response(200, content=_osv_zip(_osv_record("CVE-2024-0001")))

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("osv")

        assert result.error is None
        assert calls["n"] == 2
        assert db.count_cves() == 1

    async def test_connection_error_on_zip_retried(self, db: CveDatabase) -> None:
        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            calls["n"] += 1
            if calls["n"] == 1:
                raise httpx.ConnectError("connection refused")
            return httpx.Response(200, content=_osv_zip())

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("osv")

        assert result.error is None
        assert calls["n"] == 2

    async def test_osv_base_url_override_is_requested(self, db: CveDatabase) -> None:
        urls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            urls.append(str(request.url))
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="PyPI\n")
            return httpx.Response(200, content=_osv_zip())

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        feed = SyncFeedSettings._from_default_config({"osv": {"base_url": "https://osv.internal.example.test/dumps"}})
        sync = make_sync(db, client, feed=feed)
        result = await sync.sync("osv")

        assert result.error is None
        assert urls == [
            "https://osv.internal.example.test/dumps/ecosystems.txt",
            "https://osv.internal.example.test/dumps/PyPI/all.zip",
        ]

    async def test_sleep_between_ecosystems(self, db: CveDatabase, monkeypatch: pytest.MonkeyPatch) -> None:
        slept: list[float] = []

        async def record(seconds: float) -> None:
            slept.append(seconds)

        monkeypatch.setattr("wess.db.sync._sleep", record)

        def handler(request: httpx.Request) -> httpx.Response:
            if str(request.url).endswith("ecosystems.txt"):
                return httpx.Response(200, text="Alpha\nBeta\n")
            return httpx.Response(200, content=_osv_zip())

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        feed = SyncFeedSettings._from_default_config({"osv": {"sleep_seconds": 4.25}})
        sync = make_sync(db, client, feed=feed)
        result = await sync.sync("osv")

        assert result.error is None
        # One pause between the two ecosystems, at the configured length.
        assert slept == [4.25]


# ---------------------------------------------------------------------------
# Combined "all" source
# ---------------------------------------------------------------------------


class TestAllSource:
    async def test_all_combines_results(self, db: CveDatabase) -> None:
        nvd_page = _nvd_page(
            [_nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")],
            total=1,
        )
        gh_body = [_gh_advisory("CVE-2024-0002", "express", "npm", "*")]
        osv_rec = _osv_record("PYSEC-2024-0003", aliases=["CVE-2024-0003"])

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "nvd.nist.gov" in url:
                return httpx.Response(200, json=nvd_page)
            if "osv-vulnerabilities" in url:
                if url.endswith("ecosystems.txt"):
                    return httpx.Response(200, text="PyPI\n")
                return httpx.Response(200, content=_osv_zip(osv_rec))
            return httpx.Response(200, json=gh_body)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("all")

        assert result.error is None
        assert result.fetched == 3
        assert result.inserted == 3
        assert db.count_cves() == 3

    async def test_all_resumes_github_from_stored_cursor(self, db: CveDatabase) -> None:
        """With a stored GitHub cursor, ``sync("all")`` continues GitHub from
        the cursor while NVD runs its normal pass."""
        nvd_page = _nvd_page(
            [_nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")],
            total=1,
        )
        url2 = "https://api.github.com/advisories?per_page=100&page=2"
        db.set_resume_point("github-advisory", None, url2)

        seen: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "nvd.nist.gov" in url:
                return httpx.Response(200, json=nvd_page)
            if "osv-vulnerabilities" in url:
                if url.endswith("ecosystems.txt"):
                    return httpx.Response(200, text="PyPI\n")
                return httpx.Response(200, content=_osv_zip())
            seen.append(url)
            return httpx.Response(200, json=[_gh_advisory("CVE-2024-0002", "express", "npm", "*")])

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("all")

        assert result.error is None
        assert result.fetched == 2
        assert seen == [url2]  # GitHub starts from the cursor, not page 1
        assert db.count_cves() == 2
        assert db.get_resume_point("github-advisory") is None  # cleared on completion

    async def test_all_dual_source_same_cve(self, db: CveDatabase) -> None:
        """The same CVE id reported by both feeds with the same product merges
        into one dual-source row."""
        nvd_page = _nvd_page(
            [_nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")],
            total=1,
        )
        # GitHub reports the same product (apache/http-server) for the same CVE.
        gh_body = [
            {
                "cve_id": "CVE-2024-0001",
                "ghsa_id": "GHSA-aaaa-bbbb-cccc",
                "severity": "high",
                "summary": "Test",
                "cvss_severities": {"cvss_v3": {"score": 7.5}},
                "vulnerabilities": [
                    {
                        "package": {"ecosystem": "", "name": "apache http-server"},
                        "vulnerable_version_range": "2.4.49",
                    }
                ],
            }
        ]

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "nvd.nist.gov" in url:
                return httpx.Response(200, json=nvd_page)
            if "osv-vulnerabilities" in url:
                if url.endswith("ecosystems.txt"):
                    return httpx.Response(200, text="PyPI\n")
                return httpx.Response(200, content=_osv_zip())
            return httpx.Response(200, json=gh_body)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("all")

        assert result.error is None
        assert db.count_cves() == 1
        rows = db.lookup_cves("apache http-server", "2.4.49")
        assert len(rows) == 1
        assert rows[0].source == "nvd+github-advisory"
        assert rows[0].ghsa_id == "GHSA-aaaa-bbbb-cccc"
        assert rows[0].nvd_url() == "https://nvd.nist.gov/vuln/detail/CVE-2024-0001"
        assert rows[0].github_advisory_url() == "https://github.com/advisories/GHSA-aaaa-bbbb-cccc"


class _BarrierTransport(httpx.AsyncBaseTransport):
    """Gate every source's first request until all sources have started.

    Sequential source execution can never open the gate; only true
    concurrency lets all three feeds reach their first page together.  A
    regression to sequential execution fails through the gate timeout
    instead of hanging the suite.
    """

    def __init__(self, handler: Callable[[httpx.Request], httpx.Response], expected: int) -> None:
        self._handler = handler
        self._expected = expected
        self._arrived: set[str] = set()
        self._gate = asyncio.Event()

    @staticmethod
    def _source_of(url: str) -> str:
        if "nvd.nist.gov" in url:
            return "nvd"
        if "osv-vulnerabilities" in url:
            return "osv"
        return "github-advisory"

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self._arrived.add(self._source_of(str(request.url)))
        if len(self._arrived) >= self._expected:
            self._gate.set()
        await asyncio.wait_for(self._gate.wait(), timeout=5.0)
        return self._handler(request)


class TestParallelSources:
    """``sync("all")`` fans the feeds out concurrently and aggregates in feed order."""

    async def test_sources_run_concurrently(self, db: CveDatabase) -> None:
        """The barrier opens only once all three feeds have a request in
        flight — sequential execution can never reach that state."""
        nvd_page = _nvd_page([_nvd_vuln("CVE-2024-0001", "apache", "http-server", "2.4.49")], total=1)
        gh_body = [_gh_advisory("CVE-2024-0002", "express", "npm", "*")]
        osv_rec = _osv_record("PYSEC-2024-0003", aliases=["CVE-2024-0003"])

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "nvd.nist.gov" in url:
                return httpx.Response(200, json=nvd_page)
            if "osv-vulnerabilities" in url:
                if url.endswith("ecosystems.txt"):
                    return httpx.Response(200, text="PyPI\n")
                return httpx.Response(200, content=_osv_zip(osv_rec))
            return httpx.Response(200, json=gh_body)

        client = httpx.AsyncClient(transport=_BarrierTransport(handler, expected=3))
        sync = make_sync(db, client)
        result = await sync.sync("all")

        assert result.error is None
        assert result.fetched == 3
        assert db.count_cves() == 3

    async def test_error_precedence_follows_feed_order(self, db: CveDatabase) -> None:
        """NVD and GitHub Advisory both fail; the reported error is NVD's
        (feed order, not completion order) and the healthy OSV feed still
        contributes its data."""

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "nvd.nist.gov" in url:
                return httpx.Response(500, text="boom")
            if "osv-vulnerabilities" in url:
                if url.endswith("ecosystems.txt"):
                    return httpx.Response(200, text="PyPI\n")
                return httpx.Response(200, content=_osv_zip(_osv_record("PYSEC-2024-0003")))
            return httpx.Response(403, text="forbidden")

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("all")

        assert result.error is not None
        assert result.error.startswith("NVD sync failed")
        assert result.fetched == 1  # only the OSV record landed
        assert db.count_cves() == 1

    async def test_unexpected_error_is_contained_per_source(self, db: CveDatabase) -> None:
        """A non-HTTP failure (undecodable JSON body) in one feed is contained:
        the crash becomes that feed's error and the other feeds still finish."""

        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if "nvd.nist.gov" in url:
                return httpx.Response(200, text="not json")
            if "osv-vulnerabilities" in url:
                if url.endswith("ecosystems.txt"):
                    return httpx.Response(200, text="PyPI\n")
                return httpx.Response(200, content=_osv_zip())
            return httpx.Response(200, json=[_gh_advisory("CVE-2024-0002", "express", "npm", "*")])

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("all")

        assert result.error is not None
        assert result.error.startswith("nvd sync crashed")
        assert result.fetched == 1  # GitHub landed; the OSV dump is empty
        assert db.count_cves() == 1


# ---------------------------------------------------------------------------
# Backoff on 429
# ---------------------------------------------------------------------------


class TestBackoff:
    async def test_429_then_success(self, db: CveDatabase) -> None:
        calls = {"n": 0}
        page = _nvd_page([], total=0)

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(429, text="rate limited")
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is None
        assert calls["n"] == 2

    async def test_429_exhausted_retries(self, db: CveDatabase) -> None:
        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            return httpx.Response(429, text="rate limited")

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is not None
        # 1 initial + 5 retries = 6 calls
        assert calls["n"] == 6

    async def test_5xx_then_success(self, db: CveDatabase) -> None:
        calls = {"n": 0}
        page = _nvd_page([], total=0)

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(503, text="Service Unavailable")
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is None
        assert calls["n"] == 2

    async def test_5xx_exhausted_retries(self, db: CveDatabase) -> None:
        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            return httpx.Response(500, text="Internal Server Error")

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is not None
        assert "NVD sync failed on page 1 (HTTP 500)" in result.error
        # 1 initial + 5 retries = 6 calls
        assert calls["n"] == 6

    async def test_connection_error_retried_then_success(self, db: CveDatabase) -> None:
        calls = {"n": 0}
        page = _nvd_page([], total=0)

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                raise httpx.ConnectError("connection refused")
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is None
        assert calls["n"] == 2

    async def test_connection_error_exhausted_retries(self, db: CveDatabase) -> None:
        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            raise httpx.ConnectError("connection refused")

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is not None
        assert "NVD sync failed on page 1" in result.error
        assert "connection refused" in result.error
        # 1 initial + 3 retries = 4 attempts
        assert calls["n"] == 4


# ---------------------------------------------------------------------------
# Rate-limit 403 and server-indicated waits
# ---------------------------------------------------------------------------


class TestRateLimitWaits:
    """GitHub's 403 quota signal is retried; server-indicated waits win."""

    async def test_403_quota_signal_retried_then_succeeds(self, db: CveDatabase) -> None:
        """GitHub's primary rate limit: 403 + x-ratelimit-remaining: 0 is retried."""
        calls = {"n": 0}
        page = _nvd_page([], total=0)
        reset = int(datetime.now(UTC).timestamp()) + 120

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(
                    403,
                    text="rate limited",
                    headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": str(reset)},
                )
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is None
        assert calls["n"] == 2

    async def test_plain_403_stays_fatal(self, db: CveDatabase) -> None:
        """A 403 without a rate-limit signal (a ban or block) is not retried."""
        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            return httpx.Response(403, text="Forbidden")

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is not None
        assert "HTTP 403" in result.error
        assert calls["n"] == 1

    async def test_403_quota_signal_exhausted_retries(self, db: CveDatabase) -> None:
        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            return httpx.Response(403, text="rate limited", headers={"x-ratelimit-remaining": "0"})

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is not None
        # 1 initial + 5 retries = 6 calls
        assert calls["n"] == 6

    async def test_403_with_retry_after_retried(self, db: CveDatabase) -> None:
        """A secondary-limit 403 carrying Retry-After (no quota signal) is retried."""
        calls = {"n": 0}
        page = _nvd_page([], total=0)

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(403, text="secondary limit", headers={"retry-after": "5"})
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is None
        assert calls["n"] == 2

    async def test_retry_after_replaces_schedule(self, db: CveDatabase, monkeypatch: pytest.MonkeyPatch) -> None:
        waits: list[float] = []

        async def _record(seconds: float) -> None:
            waits.append(seconds)

        monkeypatch.setattr("wess.db.sync._sleep", _record)
        calls = {"n": 0}
        page = _nvd_page([], total=0)

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(429, text="rate limited", headers={"retry-after": "30"})
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is None
        assert calls["n"] == 2
        # The server-indicated wait wins over the 6 s exponential schedule.
        assert waits[0] == 30.0

    async def test_quota_reset_replaces_schedule(self, db: CveDatabase, monkeypatch: pytest.MonkeyPatch) -> None:
        waits: list[float] = []

        async def _record(seconds: float) -> None:
            waits.append(seconds)

        monkeypatch.setattr("wess.db.sync._sleep", _record)
        calls = {"n": 0}
        page = _nvd_page([], total=0)
        reset = int(datetime.now(UTC).timestamp()) + 90

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(
                    429,
                    text="rate limited",
                    headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": str(reset)},
                )
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is None
        assert calls["n"] == 2
        # Waiting out the reset (≈90 s) beats the 6 s exponential schedule.
        assert 85.0 <= waits[0] <= 90.0

    async def test_schedule_wait_announced(self, db: CveDatabase, sync_logs: list[str]) -> None:
        calls = {"n": 0}
        page = _nvd_page([], total=0)

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(429, text="rate limited")
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is None
        assert any("backing off 6.0s" in msg for msg in sync_logs)

    async def test_retry_after_wait_announced(self, db: CveDatabase, sync_logs: list[str]) -> None:
        calls = {"n": 0}
        page = _nvd_page([], total=0)

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(429, text="rate limited", headers={"retry-after": "30"})
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is None
        assert any("server-indicated wait 30.0s (Retry-After)" in msg for msg in sync_logs)

    async def test_quota_reset_announced_with_wall_clock(self, db: CveDatabase, sync_logs: list[str]) -> None:
        calls = {"n": 0}
        page = _nvd_page([], total=0)
        reset = int(datetime.now(UTC).timestamp()) + 2700

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(
                    429,
                    text="rate limited",
                    headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": str(reset)},
                )
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is None
        at = datetime.fromtimestamp(reset, UTC).strftime("%H:%M")
        assert any(f"quota resets at {at} UTC — next attempt in 45.0m" in msg for msg in sync_logs)


# ---------------------------------------------------------------------------
# Feed settings (config cache.sync) wiring
# ---------------------------------------------------------------------------


class TestFeedSettings:
    """Every ``cache.sync`` knob must change what the sync actually does."""

    async def test_nvd_page_size_sets_the_request_window(self, db: CveDatabase) -> None:
        windows: list[tuple[str, str]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            q = httpx.QueryParams(request.url.query)
            windows.append((q["startIndex"], q["resultsPerPage"]))
            start = int(q["startIndex"])
            vulns = [
                _nvd_vuln(f"CVE-2024-{start + i:04d}", "apache", "http-server", "2.4.49")
                for i in range(min(2, 5 - start))
            ]
            return httpx.Response(200, json=_nvd_page(vulns, total=5))

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client, feed=SyncFeedSettings._from_default_config({"nvd": {"page_size": 2}}))
        result = await sync.sync("nvd")

        assert result.error is None
        # The window steps by the configured size, not by the shipped default.
        assert windows == [("0", "2"), ("2", "2"), ("4", "2")]
        assert result.fetched == 5

    async def test_nvd_base_url_override_is_requested(self, db: CveDatabase) -> None:
        urls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            urls.append(str(request.url).split("?")[0])
            return httpx.Response(200, json=_nvd_page([], total=0))

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        feed = SyncFeedSettings._from_default_config(
            {"nvd": {"base_url": "https://nvd.internal.example.test/rest/json/cves/2.0"}},
        )
        sync = make_sync(db, client, feed=feed)
        result = await sync.sync("nvd")

        assert result.error is None
        assert urls == ["https://nvd.internal.example.test/rest/json/cves/2.0"]

    async def test_github_seed_url_uses_configured_endpoint_and_page_size(self, db: CveDatabase) -> None:
        urls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            urls.append(str(request.url))
            return httpx.Response(200, json=[])

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        feed = SyncFeedSettings._from_default_config(
            {"github": {"base_url": "https://gh.example.test/advisories", "page_size": 25}},
        )
        sync = make_sync(db, client, feed=feed)
        result = await sync.sync("github-advisory")

        assert result.error is None
        assert urls == ["https://gh.example.test/advisories?per_page=25"]

    async def test_inter_page_delay_between_nvd_pages_is_configured(
        self, db: CveDatabase, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        slept: list[float] = []

        async def record(seconds: float) -> None:
            slept.append(seconds)

        monkeypatch.setattr("wess.db.sync._sleep", record)

        def handler(request: httpx.Request) -> httpx.Response:
            q = httpx.QueryParams(request.url.query)
            start = int(q["startIndex"])
            vulns = [
                _nvd_vuln(f"CVE-2024-{start + i:04d}", "apache", "http-server", "2.4.49")
                for i in range(min(2, 5 - start))
            ]
            return httpx.Response(200, json=_nvd_page(vulns, total=5))

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        feed = SyncFeedSettings._from_default_config({"nvd": {"page_size": 2, "sleep_no_key_seconds": 4.25}})
        sync = make_sync(db, client, feed=feed)
        result = await sync.sync("nvd")

        assert result.error is None
        assert result.pages == 3
        # One pause between each of the three pages, at the configured length.
        assert slept == [4.25, 4.25]

    async def test_api_key_selects_the_configured_fast_delay(
        self, db: CveDatabase, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        slept: list[float] = []

        async def record(seconds: float) -> None:
            slept.append(seconds)

        monkeypatch.setattr("wess.db.sync._sleep", record)

        def handler(request: httpx.Request) -> httpx.Response:
            q = httpx.QueryParams(request.url.query)
            start = int(q["startIndex"])
            vulns = [
                _nvd_vuln(f"CVE-2024-{start + i:04d}", "apache", "http-server", "2.4.49")
                for i in range(min(2, 5 - start))
            ]
            return httpx.Response(200, json=_nvd_page(vulns, total=5))

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        feed = SyncFeedSettings._from_default_config(
            {"nvd": {"page_size": 2, "sleep_no_key_seconds": 4.25, "sleep_with_key_seconds": 0.2}},
        )
        sync = make_sync(db, client, api_key="test-key", feed=feed)
        result = await sync.sync("nvd")

        assert result.error is None
        assert slept == [0.2, 0.2]

    async def test_github_inter_page_delay_is_configured(
        self, db: CveDatabase, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        slept: list[float] = []

        async def record(seconds: float) -> None:
            slept.append(seconds)

        monkeypatch.setattr("wess.db.sync._sleep", record)

        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(
                    200,
                    json=[_gh_advisory("CVE-2024-0001", "express", "npm", "*")],
                    headers={"Link": '<https://gh.example.test/advisories?per_page=25&page=2>; rel="next"'},
                )
            return httpx.Response(200, json=[_gh_advisory("CVE-2024-0002", "lodash", "npm", "*")])

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        feed = SyncFeedSettings._from_default_config(
            {"github": {"base_url": "https://gh.example.test/advisories", "sleep_seconds": 7.5}},
        )
        sync = make_sync(db, client, feed=feed)
        result = await sync.sync("github-advisory")

        assert result.error is None
        assert result.pages == 2
        assert slept == [7.5]

    async def test_backoff_budget_is_configurable(self, db: CveDatabase) -> None:
        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            return httpx.Response(429, text="rate limited")

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client, feed=SyncFeedSettings._from_default_config({"backoff_max_retries": 1}))
        result = await sync.sync("nvd")

        assert result.error is not None
        # 1 initial + 1 retry: the shipped budget of 5 retries is not used.
        assert calls["n"] == 2

    async def test_connection_retry_budget_is_configurable(self, db: CveDatabase) -> None:
        calls = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            raise httpx.ConnectError("connection refused")

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client, feed=SyncFeedSettings._from_default_config({"retry_max": 1}))
        result = await sync.sync("nvd")

        assert result.error is not None
        assert calls["n"] == 2

    async def test_shipped_values_come_from_the_default_config_file(
        self, db: CveDatabase, write_default_config
    ) -> None:
        # CveSync takes every knob as an argument, so the wiring that hands it
        # the values from the shipped default.yaml (CacheConfig.from_default_config,
        # as the CLI does) must actually carry a changed file through.
        raw = load_default_config_data()
        raw["cache"]["sync"]["nvd"]["base_url"] = "https://nvd.from-config.test/rest/json/cves/2.0"
        raw["cache"]["sync"]["nvd"]["page_size"] = 1234
        write_default_config(raw)

        urls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            urls.append(str(request.url))
            return httpx.Response(200, json=_nvd_page([], total=0))

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        cache = CacheConfig._from_default_config()
        sync = CveSync(
            db,
            api_key=cache.nvd_api_key,
            timeout=float(cache.sync_timeout_seconds),
            feed=cache.sync,
            client=client,
        )
        result = await sync.sync("nvd")

        assert result.error is None
        assert urls == ["https://nvd.from-config.test/rest/json/cves/2.0?resultsPerPage=1234&startIndex=0"]

    def test_out_of_range_values_are_rejected(self) -> None:
        with pytest.raises(ConfigError, match=r"nvd\.page_size"):
            SyncFeedSettings._from_default_config({"nvd": {"page_size": 0}})
        with pytest.raises(ConfigError, match=r"github\.page_size"):
            SyncFeedSettings._from_default_config({"github": {"page_size": -1}})
        with pytest.raises(ConfigError, match="backoff_base_seconds"):
            SyncFeedSettings._from_default_config({"backoff_base_seconds": -0.5})
        with pytest.raises(ConfigError, match="retry_max"):
            SyncFeedSettings._from_default_config({"retry_max": -1})
        # Zero is allowed: it disables the pause/retries instead of hiding them.
        zero = SyncFeedSettings._from_default_config(
            {"nvd": {"sleep_no_key_seconds": 0}, "backoff_max_retries": 0, "retry_max": 0}
        )
        assert zero.retry_max == 0

    def test_unknown_keys_are_rejected(self) -> None:
        with pytest.raises(ConfigError, match="nvd_pagesize"):
            SyncFeedSettings._from_default_config({"nvd_pagesize": 10})


# ---------------------------------------------------------------------------
# Helper function tests
# ---------------------------------------------------------------------------


class TestParseGithubRange:
    def test_wildcard(self) -> None:
        assert _parse_github_range("*") == ("", "", False)
        assert _parse_github_range("") == ("", "", False)

    def test_exact(self) -> None:
        assert _parse_github_range("= 1.2.3") == ("1.2.3", "1.2.3", True)

    def test_range(self) -> None:
        assert _parse_github_range(">= 1.2.3 < 2.0.0") == ("1.2.3", "2.0.0", False)

    def test_open_ended(self) -> None:
        assert _parse_github_range(">= 1.2.3") == ("1.2.3", "", False)
        assert _parse_github_range("< 2.0.0") == ("", "2.0.0", False)

    def test_bare_version(self) -> None:
        assert _parse_github_range("1.2.3") == ("1.2.3", "1.2.3", True)

    def test_less_equal(self) -> None:
        assert _parse_github_range("<= 1.2.3") == ("", "1.2.3", True)

    def test_comma_separated(self) -> None:
        # The real API separates constraints with ", " (e.g. ">= 0.4.4, < 0.28.0").
        assert _parse_github_range(">= 0.4.4, < 0.28.0") == ("0.4.4", "0.28.0", False)
        assert _parse_github_range(">= 2.0.0, <= 2.7.5") == ("2.0.0", "2.7.5", True)
        assert _parse_github_range(">= 4.0.0, < 4.3.1") == ("4.0.0", "4.3.1", False)


class TestParseLinkNext:
    def test_no_link(self) -> None:
        assert _parse_link_next("") is None

    def test_next(self) -> None:
        link = '<https://api.github.com/advisories?page=2>; rel="next"'
        assert _parse_link_next(link) == "https://api.github.com/advisories?page=2"

    def test_prev_and_next(self) -> None:
        link = (
            '<https://api.github.com/advisories?page=1>; rel="prev", '
            '<https://api.github.com/advisories?page=3>; rel="next"'
        )
        assert _parse_link_next(link) == "https://api.github.com/advisories?page=3"

    def test_no_next(self) -> None:
        link = '<https://api.github.com/advisories?page=1>; rel="prev"'
        assert _parse_link_next(link) is None


class TestSeverityToScore:
    def test_critical(self) -> None:
        assert _severity_to_score("CRITICAL") == 9.0

    def test_high(self) -> None:
        assert _severity_to_score("HIGH") == 7.5

    def test_low(self) -> None:
        assert _severity_to_score("LOW") == 3.0

    def test_unknown(self) -> None:
        assert _severity_to_score("UNKNOWN") is None

    def test_case_insensitive(self) -> None:
        assert _severity_to_score("critical") == 9.0


class TestOsvRangeBounds:
    def test_introduced_and_fixed(self) -> None:
        ranges = [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"fixed": "2.0"}]}]
        assert _osv_range_bounds(ranges) == ("1.0", "2.0", False, "2.0")

    def test_introduced_zero_is_unbounded(self) -> None:
        ranges = [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]}]
        assert _osv_range_bounds(ranges) == ("", "2.0", False, "2.0")

    def test_last_affected_is_inclusive(self) -> None:
        ranges = [{"type": "SEMVER", "events": [{"introduced": "1.0"}, {"last_affected": "1.4"}]}]
        assert _osv_range_bounds(ranges) == ("1.0", "1.4", True, "")

    def test_first_bound_event_wins(self) -> None:
        ranges = [{"type": "ECOSYSTEM", "events": [{"fixed": "2.0"}, {"last_affected": "3.0"}]}]
        assert _osv_range_bounds(ranges) == ("", "2.0", False, "2.0")

    def test_git_range_is_skipped(self) -> None:
        ranges = [{"type": "GIT", "events": [{"introduced": "0"}]}]
        assert _osv_range_bounds(ranges) is None

    def test_first_range_with_events_wins(self) -> None:
        ranges = [
            {"type": "SEMVER", "events": []},
            {"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}]},
        ]
        assert _osv_range_bounds(ranges) == ("1.0", "", False, "")

    def test_no_version_events_is_none(self) -> None:
        assert _osv_range_bounds([]) is None
        assert _osv_range_bounds([{"type": "ECOSYSTEM"}]) is None


class TestOsvReferenceUrls:
    def test_ranked_first_and_deduped(self) -> None:
        refs = [
            {"type": "WEB", "url": "https://a.example/1"},
            {"type": "FIX", "url": "https://a.example/fix"},
            {"type": "WEB", "url": "https://a.example/1"},
            {"type": "ADVISORY", "url": "https://a.example/advisory"},
        ]
        assert _osv_reference_urls(refs) == (
            "https://a.example/fix",
            "https://a.example/advisory",
            "https://a.example/1",
        )

    def test_capped_at_max_feed_references(self) -> None:
        refs = [{"type": "WEB", "url": f"https://src{i}.example.com/x"} for i in range(15)]
        assert _osv_reference_urls(refs) == tuple(f"https://src{i}.example.com/x" for i in range(10))

    def test_malformed_entries_ignored(self) -> None:
        refs = ["not-a-dict", {"type": "WEB", "url": ""}, {"type": "WEB"}, {"type": "WEB", "url": 42}]
        assert _osv_reference_urls(refs) == ()


class TestFirstOsvCwe:
    def test_cwe_ids_list(self) -> None:
        assert _first_osv_cwe({"cwe_ids": ["CWE-352", "CWE-79"]}) == "CWE-352"

    def test_singular_cwe_string(self) -> None:
        assert _first_osv_cwe({"cwe": "CWE-89"}) == "CWE-89"

    def test_placeholders_and_empty_ignored(self) -> None:
        assert _first_osv_cwe({"cwe_ids": ["General"], "cwe": "n/a"}) is None
        assert _first_osv_cwe({}) is None


# ---------------------------------------------------------------------------
# Gap-closure tests (CVE-CACHE-GAP-ANALYSIS.md §6.2)
# ---------------------------------------------------------------------------


class TestMultiProductNvd:
    """Gap 2: one CVE with multiple vulnerable CPEs → multiple rows."""

    async def test_multi_product_cve_creates_multiple_rows(self, db: CveDatabase) -> None:
        vulns = [_nvd_vuln_multi_product("CVE-2024-0001")]
        page = _nvd_page(vulns, total=1)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.inserted == 2
        assert db.count_cves() == 2
        # Both products are independently lookupable.
        apache = db.lookup_cves("apache http-server", "2.4.49")
        tomcat = db.lookup_cves("tomcat tomcat", "9.0.50")
        assert len(apache) == 1
        assert len(tomcat) == 1
        assert apache[0].vendor == "apache"
        assert tomcat[0].vendor == "tomcat"
        # severity_label stored from baseSeverity.
        assert apache[0].severity_label == "CRITICAL"


class TestGithubMultiPackage:
    """Gap 8: one advisory with multiple vulnerabilities[] → multiple rows."""

    async def test_multi_package_advisory(self, db: CveDatabase) -> None:
        adv = {
            "cve_id": "CVE-2024-0001",
            "ghsa_id": "GHSA-1111-2222-3333",
            "severity": "high",
            "summary": "Multi-package",
            "cvss_severities": {"cvss_v3": {"score": 7.5}},
            "vulnerabilities": [
                {
                    "package": {"ecosystem": "npm", "name": "express"},
                    "vulnerable_version_range": ">= 4.0.0, < 4.18.0",
                },
                {
                    "package": {"ecosystem": "pip", "name": "requests"},
                    "vulnerable_version_range": "< 2.28.0",
                },
            ],
        }

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=[adv])

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        result = await sync.sync("github-advisory")

        assert result.inserted == 2
        assert db.count_cves() == 2
        express = db.lookup_cves("npm/express", "4.17.0")
        requests = db.lookup_cves("pip/requests", "2.27.0")
        assert len(express) == 1
        assert len(requests) == 1
        assert express[0].ecosystem == "npm"
        assert requests[0].ecosystem == "pip"
        assert express[0].severity_label == "HIGH"


class TestVersionEndIncluding:
    """Gap 5: versionEndIncluding sets the inclusive flag."""

    async def test_inclusive_upper_bound(self, db: CveDatabase) -> None:
        vuln = {
            "cve": {
                "id": "CVE-2024-0002",
                "published": "2024-01-01",
                "lastModified": "2024-01-01",
                "descriptions": [{"lang": "en", "value": "Inclusive range"}],
                "metrics": {},
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:a:apache:http-server:2.4.0:-:*:*:*:*:*:*",
                                        "versionStartIncluding": "2.4.0",
                                        "versionEndIncluding": "2.4.50",
                                    }
                                ]
                            }
                        ]
                    }
                ],
            }
        }
        page = _nvd_page([vuln], total=1)

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=page)

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        sync = make_sync(db, client)
        await sync.sync("nvd")

        # 2.4.50 IS vulnerable (inclusive upper bound).
        assert len(db.lookup_cves("apache http-server", "2.4.50")) == 1
        # 2.4.51 is NOT.
        assert db.lookup_cves("apache http-server", "2.4.51") == []


class TestVersionComparison:
    """Gap 3: packaging-based version comparison."""

    async def test_zero_padding_equivalence(self, db: CveDatabase) -> None:
        """1.0 and 1.0.0 are the same version under packaging."""
        row = CveRow(
            cve_id="CVE-2024-0001",
            product="test product",
            version_min="1.0",
            version_max="2.0",
            cvss_score=7.5,
            description="d",
            published_date="2024-01-01",
            source="nvd",
        )
        db.upsert_cves([row])
        # 1.0.0 matches [1.0, 2.0) because 1.0 == 1.0.0.
        assert len(db.lookup_cves("test product", "1.0.0")) == 1
        # 2.0 does NOT match (exclusive upper bound).
        assert db.lookup_cves("test product", "2.0") == []

    async def test_prerelease_below_release(self, db: CveDatabase) -> None:
        """1.2.3-beta < 1.2.3, so it does NOT match [1.2.3, 2.0)."""
        row = CveRow(
            cve_id="CVE-2024-0002",
            product="test product",
            version_min="1.2.3",
            version_max="2.0",
            cvss_score=7.5,
            description="d",
            published_date="2024-01-01",
            source="nvd",
        )
        db.upsert_cves([row])
        assert db.lookup_cves("test product", "1.2.3-beta") == []
        assert len(db.lookup_cves("test product", "1.2.3")) == 1
