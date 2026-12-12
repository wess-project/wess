"""Seed the wess CVE cache with the advisory the example server triggers.

The example serves ``Server: Jetty(12.0.9)`` (see ``examples/serve.py``);
wess resolves the banner's ``Jetty`` token to a canonical product via
:meth:`wess.db.models.CveDatabase.resolve_product` and looks up affected
versions in the CVE cache at ``engine.cache.db_path`` (normally
``~/.wess/cve_cache.db``).  This script adds the real CVE-2025-1948 row —
Eclipse Jetty 12.0.x HTTP/2 settings exhaustion (CVSS 7.5) — so the
example's ``cve_match`` finding fires without waiting for a full feed
sync.

    uv run python examples/seed_cve_cache.py

The row mirrors the advisory's published range and the NVD's CPE-shaped
keys (product ``eclipse jetty``, vendor ``eclipse``, product name
``jetty``) so the resolver finds it through the same curated
vendor/product pair a synced cache uses.  The script is idempotent and
non-destructive: when the cache already carries the CVE for that product
(a synced ``uv run wess sync-cache`` cache normally does), the existing
row is left untouched.

After the demo, to get back to a fully feed-synced cache, re-sync from
scratch: ``uv run wess sync-cache --source all --fresh`` — the full NVD
pass upserts the feeds' own record of CVE-2025-1948 over this row (same
composite key), and this script then reports it as already present.
"""

from __future__ import annotations

import sys

from wess.config.loading import load_engine_config
from wess.db.models import CveDatabase, CveRow

#: The row the example server's banner matches: CVE-2025-1948 affects
#: Jetty 12.0.0 through 12.0.16 (max exclusive), and the example serves
#: ``Jetty(12.0.9)`` — exactly one real match in a full NVD sync, so the
#: demo report stays readable.
_ROW: CveRow = CveRow(
    "CVE-2025-1948",
    "eclipse jetty",
    "12.0.0",
    "12.0.17",
    7.5,
    "In Eclipse Jetty versions 12.0.0 to 12.0.16 included, an HTTP/2 "
    "client can specify a very large value for the HTTP/2 settings "
    "parameter SETTINGS_MAX_HEADER_LIST_SIZE. The Jetty HTTP/2 server "
    "does not perform validation on this setting, and tries to allocate "
    "a ByteBuffer of the specified capacity to encode HTTP responses, "
    "likely resulting in OutOfMemoryError being thrown, or even the JVM "
    "process exiting.",
    "2025-05-08",
    "nvd",
    vendor="eclipse",
    product_name="jetty",
    severity_label="HIGH",  # raw feed spelling, as the NVD/GHSA feeds write it
    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
    cwe_id="CWE-400",
    references=(
        "https://github.com/jetty/jetty.project/security/advisories/GHSA-889j-63jv-qhr8",
        "https://gitlab.eclipse.org/security/cve-assignement/-/issues/56",
    ),
)

#: The banner version the example server advertises.
_BANNER_VERSION = "12.0.9"


def main() -> None:
    path = load_engine_config().cache.db_path
    with CveDatabase(path) as db:
        existing = {row.cve_id for row in db.lookup_product(_ROW.product)}
        if _ROW.cve_id in existing:
            status = "already present — left untouched"
        else:
            db.upsert_cves([_ROW])
            status = "seeded"
        # Verify through the same path the scan takes: resolve the
        # banner token, then look up the version (vuln.py header match).
        product = db.resolve_product("Jetty")
        hits = db.lookup_cves(product, _BANNER_VERSION) if product else []
    matched = any(row.cve_id == _ROW.cve_id for row in hits)
    sys.stdout.write(f"{path}: CVE-2025-1948 {status}\n")
    sys.stdout.write(f"resolve 'Jetty' -> {product!r}; lookup @ {_BANNER_VERSION}: {'hit' if matched else 'MISS'}\n")
    if not matched:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
