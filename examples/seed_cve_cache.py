"""Seed the wess CVE cache with the advisories the example server triggers.

The example serves ``Server: gunicorn/19.4.5`` (see ``examples/serve.py``).
gunicorn is one of the few server products that is also a registry package,
so the banner's ``gunicorn`` token resolves — via
:meth:`wess.db.models.CveDatabase.resolve_candidates` — to candidates in
all three CVE sources: the NVD CPE pair ``gunicorn gunicorn``, the GitHub
Advisory rows for the PyPI package, and the OSV records (the same PyPI
advisories plus the npm ``gunicorn`` typosquat malware record).  This
script adds the five real advisory rows the feeds carry for this exact
version, so the example's four ``cve_match`` findings fire in an offline
scan without waiting for a full feed sync:

- ``CVE-2018-1000164`` — CRLF header injection, NVD + GitHub + OSV
  (CVSS 7.5 HIGH; its two rows merge into one finding);
- ``CVE-2024-6827`` / ``CVE-2024-1135`` — request smuggling, fixed in
  22.0.0 (GitHub + OSV);
- ``MAL-2025-4832`` — malicious npm package (OSV).

    uv run python examples/seed_cve_cache.py

The rows mirror what a live scan queries for this version and are keyed
the way a synced cache keys them (CPE-shaped ``gunicorn gunicorn`` plus
vendor/product name for NVD, ``<ecosystem>/<package>`` rows for the
registry feeds), so the offline report matches the online one.  The
script is idempotent and non-destructive: when the cache already carries
a row's CVE for that product (a synced ``uv run wess sync-cache`` cache
normally does), the existing row is left untouched.

After the demo, to get back to a fully feed-synced cache, re-sync from
scratch: ``uv run wess sync-cache --source all --fresh`` — the full pass
upserts the feeds' own records over these rows (same composite keys),
and this script then reports them as already present.
"""

from __future__ import annotations

import sys

from wess.config.loading import load_engine_config
from wess.db.models import CveDatabase, CveRow

#: The banner the example server advertises: ``Server: gunicorn/19.4.5``.
_BANNER_TOKEN = "gunicorn"
_BANNER_VERSION = "19.4.5"

#: The cve_ids the banner must match at ``_BANNER_VERSION`` — the five
#: rows below yield four findings (the two CVE-2018-1000164 rows merge).
_EXPECTED_IDS = frozenset({"CVE-2018-1000164", "CVE-2024-6827", "CVE-2024-1135", "MAL-2025-4832"})

#: The five real rows the live feeds carry for gunicorn 19.4.5, keyed the
#: way a synced cache keys them.  Bounds follow the cache convention: min
#: inclusive, max exclusive (``19.5.0`` / ``22.0.0`` are the fixed
#: releases), ``version_min == version_max`` is the NVD's exact-match CPE
#: row, empty bounds are unbounded (the npm malware record).
_ROWS: tuple[CveRow, ...] = (
    # NVD CPE: CVE-2018-1000164 affects exactly 19.4.5 (fixed in 19.5.0).
    CveRow(
        "CVE-2018-1000164",
        "gunicorn gunicorn",
        "19.4.5",
        "19.4.5",
        7.5,
        "gunicorn version 19.4.5 contains a CWE-113: Improper Neutralization "
        'of CRLF Sequences in HTTP Headers vulnerability in "process_headers" '
        'function in "gunicorn/http/wsgi.py" that can result in an attacker '
        "causing the server to return arbitrary HTTP headers. This vulnerability "
        "appears to have been fixed in 19.5.0.",
        "2018-04-18T19:29:00.707",
        "nvd",
        vendor="gunicorn",
        product_name="gunicorn",
        severity_label="HIGH",  # raw feed spelling, as the NVD/GHSA feeds write it
        cvss_vector="CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
        cwe_id="CWE-93",
        cpe_uri="cpe:2.3:a:gunicorn:gunicorn:19.4.5:*:*:*:*:*:*:*",
        references=(
            "https://epadillas.github.io/2018/04/02/http-header-splitting-in-gunicorn-19.4.5",
            "https://github.com/benoitc/gunicorn/issues/1227",
            "https://usn.ubuntu.com/4022-1/",
        ),
    ),
    # GitHub Advisory (+ OSV mirror): the PyPI package, affected below 19.5.0.
    CveRow(
        "CVE-2018-1000164",
        "PyPI/gunicorn",
        "",
        "19.5.0",
        None,
        "gunicorn version 19.4.5 contains a CWE-113: Improper Neutralization "
        'of CRLF Sequences in HTTP Headers vulnerability in "process_headers" '
        'function in "gunicorn/http/wsgi.py" that can result in an attacker '
        "causing the server to return arbitrary HTTP headers. This vulnerability "
        "appears to have been fixed in 19.5.0.",
        "2018-04-18T19:29:00Z",
        "github-advisory+osv",
        ecosystem="PyPI",
        package_name="gunicorn",
        ghsa_id="GHSA-32pc-xphx-q4f6",
        cvss_vector="CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
        cwe_id="CWE-93",
        cwe_name="Improper Neutralization of CRLF Sequences",
        fixed_version="19.5.0",
        references=(
            "https://github.com/advisories/GHSA-32pc-xphx-q4f6",
            "https://github.com/benoitc/gunicorn/issues/1227",
            "https://epadillas.github.io/2018/04/02/http-header-splitting-in-gunicorn-19.4.5",
            "https://usn.ubuntu.com/4022-1/",
        ),
    ),
    # GitHub Advisory (+ OSV mirror): HTTP request/response smuggling,
    # fixed in 22.0.0.
    CveRow(
        "CVE-2024-6827",
        "PyPI/gunicorn",
        "",
        "22.0.0",
        None,
        "Gunicorn HTTP Request/Response Smuggling vulnerability",
        "2026-07-07T14:34:55.125128Z",
        "github-advisory+osv",
        ecosystem="PyPI",
        package_name="gunicorn",
        ghsa_id="GHSA-hc5x-x2vx-497g",
        cvss_vector="CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        cwe_id="CWE-444",
        cwe_name="Inconsistent Interpretation of HTTP Requests",
        fixed_version="22.0.0",
        references=(
            "https://github.com/advisories/GHSA-hc5x-x2vx-497g",
            "https://github.com/benoitc/gunicorn/issues/3087",
            "https://github.com/benoitc/gunicorn/pull/3113",
            "https://github.com/benoitc/gunicorn/releases/tag/22.0.0",
        ),
    ),
    # GitHub Advisory (+ OSV mirror): request smuggling bypassing endpoint
    # restrictions, fixed in 22.0.0.
    CveRow(
        "CVE-2024-1135",
        "PyPI/gunicorn",
        "",
        "22.0.0",
        None,
        "Request smuggling leading to endpoint restriction bypass in Gunicorn",
        "2026-07-07T11:45:38.679382Z",
        "github-advisory+osv",
        ecosystem="PyPI",
        package_name="gunicorn",
        ghsa_id="GHSA-w3h3-4rj7-4ph4",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N",
        cwe_id="CWE-444",
        cwe_name="Inconsistent Interpretation of HTTP Requests",
        fixed_version="22.0.0",
        references=(
            "https://github.com/advisories/GHSA-w3h3-4rj7-4ph4",
            "https://github.com/benoitc/gunicorn/issues/3091",
            "https://github.com/benoitc/gunicorn/commit/ac29c9b0a758d21f1e0fb3b3457239e523fa9f1d",
            "https://github.com/benoitc/gunicorn/releases/tag/22.0.0",
        ),
    ),
    # OSV: the npm "gunicorn" typosquat — a malicious-package record with
    # no version bounds (every version of the npm package is affected).
    CveRow(
        "MAL-2025-4832",
        "npm/gunicorn",
        "",
        "",
        None,
        "Malicious code in gunicorn (npm)",
        "2025-06-10T02:58:27Z",
        "osv",
        ecosystem="npm",
        package_name="gunicorn",
        ghsa_id="GHSA-vc52-4cmq-ffrw",
        references=(
            "https://github.com/advisories/GHSA-vc52-4cmq-ffrw",
            "https://security.snyk.io/vuln/SNYK-JS-GUNICORN-10335828",
            "https://npmjs.com/package/gunicorn",
        ),
    ),
)


def main() -> None:
    path = load_engine_config().cache.db_path
    with CveDatabase(path) as db:
        for row in _ROWS:
            existing = {known.cve_id for known in db.lookup_product(row.product)}
            if row.cve_id in existing:
                status = "already present — left untouched"
            else:
                db.upsert_cves([row])
                status = "seeded"
            sys.stdout.write(f"{path}: {row.cve_id} [{row.product}] {status}\n")
        # Verify through the same path the scan takes: resolve the banner
        # token, then look up the version (vuln.py header match).
        candidates = db.resolve_candidates(_BANNER_TOKEN)
        hits = {row.cve_id for product in candidates for row in db.lookup_cves(product, _BANNER_VERSION)}
    missing = sorted(_EXPECTED_IDS - hits)
    sys.stdout.write(
        f"resolve '{_BANNER_TOKEN}' -> {candidates!r}; "
        f"lookup @ {_BANNER_VERSION}: {len(hits)}/{len(_EXPECTED_IDS)} CVE id(s) matched\n"
    )
    if missing:
        sys.stdout.write(f"MISS: no match for {missing}\n")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
