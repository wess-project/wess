"""API payload builders shared by the sync test modules.

The shapes mirror the real upstream APIs (NVD 2.0 ``vulnerabilities[]``,
GitHub REST advisory objects, OSV ecosystem-dump records).  The ``test_sync_*``
modules and ``test_cli_sync`` import them from here so the two sides of the
sync surface can never drift apart again.
"""

from __future__ import annotations

import io
import json
import zipfile
from typing import Any


def nvd_page(vulns: list[dict[str, Any]], total: int) -> dict[str, Any]:
    """One NVD 2.0 response page."""
    return {"totalResults": total, "vulnerabilities": vulns}


def nvd_vuln(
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


def nvd_vuln_multi_product(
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


def gh_advisory(
    cve_id: str,
    name: str,
    ecosystem: str = "pip",
    range_str: str = ">= 1.0.0",
    severity: str = "high",
    score: float | None = None,
    summary: str = "Test advisory",
    ghsa_id: str = "GHSA-xxxx-xxxx-xxxx",
    published_at: str = "2024-03-01T00:00:00Z",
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
        "published_at": published_at,
    }
    if score is not None:
        adv["cvss_severities"] = {"cvss_v3": {"vector_string": None, "score": score}}
    return adv


def osv_record(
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


def osv_zip(*records: dict[str, Any]) -> bytes:
    """Build an in-memory OSV ecosystem dump (``all.zip``) from records."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for rec in records:
            zf.writestr(f"{rec.get('id', 'rec')}.json", json.dumps(rec))
    return buf.getvalue()
