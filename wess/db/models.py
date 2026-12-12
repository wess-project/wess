"""SQLite CVE cache: schema, row mapping, and lookup.

The cache stores one row per ``(cve_id, product)`` pair so that a CVE
affecting several products (or the same product in several version
ranges) is represented completely.  Product identity is normalised:
NVD rows carry the CPE ``vendor``/``product_name`` (product string
``"vendor product_name"``), GitHub and OSV rows carry ``ecosystem``/
``package_name`` (product string ``"ecosystem/name"``), and
:meth:`CveDatabase.resolve_product` maps a header token (e.g. ``Apache``)
to the canonical product string with a targeted query per token against
the ``idx_alias_*`` expression indexes (results memoised for the life of
the connection).  A bare
vendor token is only mapped when unambiguous (flagship product or the
vendor's single product); ambiguous vendors such as ``apache`` resolve
through curated server-header tokens instead of an arbitrary product.
Rows carry their feed provenance in ``source`` (``nvd``,
``github-advisory``, ``osv``, or a ``+``-joined accumulation of the
feeds that reported the same ``(cve_id, product)``).

Version-range convention (applied in :meth:`CveDatabase.lookup_cves`):

- ``version_min`` is inclusive;
- ``version_max`` is exclusive unless ``version_max_inclusive`` is set,
  in which case it is inclusive (the bound came from NVD
  ``versionEndIncluding`` or a GitHub ``<=`` constraint);
- ``version_min == version_max`` (both non-empty and equal) is an exact
  match: only that version is affected;
- an empty bound is unbounded on that side.

Version comparison uses :mod:`packaging`'s ``Version`` when the string
parses (so ``1.0 == 1.0.0`` and ``1.2.3-beta < 1.2.3``); unparseable
strings (CPE wildcards, Go pseudo-versions) fall back to a digit tuple.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from packaging.version import InvalidVersion, Version

_SCHEMA = """
CREATE TABLE IF NOT EXISTS server_cves (
    cve_id                TEXT NOT NULL,
    product               TEXT NOT NULL,
    vendor                TEXT,
    product_name          TEXT,
    ecosystem             TEXT,
    package_name          TEXT,
    cpe_uri               TEXT,
    version_min           TEXT,
    version_max           TEXT,
    version_max_inclusive INTEGER DEFAULT 0,
    cvss_score            REAL,
    severity_label        TEXT,
    description           TEXT,
    published_date        TEXT,
    source                TEXT NOT NULL,
    ghsa_id               TEXT,
    cvss_vector           TEXT,
    cwe_id                TEXT,
    cwe_name              TEXT,
    fixed_version         TEXT,
    epss_score            REAL,
    epss_percentile       REAL,
    "references"          TEXT,
    synced_at             TEXT DEFAULT (datetime('now')),
    PRIMARY KEY (cve_id, product)
);
CREATE INDEX IF NOT EXISTS idx_cve_product ON server_cves(product);
CREATE INDEX IF NOT EXISTS idx_cve_vendor ON server_cves(vendor, product_name);
-- Header-token alias lookups (CveDatabase.resolve_product) key on the
-- lowercased vendor/product_name/package_name, which the plain indexes
-- above cannot serve; without these the only way to build the alias
-- mapping is a full-table DISTINCT scan (seconds on a full NVD cache).
CREATE INDEX IF NOT EXISTS idx_alias_vendor ON server_cves(lower(vendor), lower(product_name), product);
CREATE INDEX IF NOT EXISTS idx_alias_pkg ON server_cves(lower(package_name), ecosystem, product);

CREATE TABLE IF NOT EXISTS sync_state (
    source             TEXT PRIMARY KEY,
    last_synced        TEXT,
    last_mod_date      TEXT,
    resume_start_index INTEGER,
    resume_next_url    TEXT
);
"""

# Bumped when the schema shape changes in a way that requires a rebuild
_SCHEMA_VERSION = 0


#: Bare header tokens whose canonical product cannot be derived from
#: the CPE vendor alone, mapped to the lowercased ``(vendor,
#: product_name)`` pair naming that product.  ``Apache`` in a ``Server``
#: header means Apache HTTP Server, not one of the vendor's hundreds of
#: other CPE products; ``Microsoft-IIS`` and ``nginx`` carry pre-rename
#: header names (the CPE vendor moved to ``microsoft`` / ``f5``).  The
#: rest name products whose bare token would otherwise resolve to the
#: wrong CPE product (``Jetty`` -> the 3-CVE mortbay line instead of
#: ``eclipse jetty``; ``Microsoft-OWA`` / ``Microsoft-SharePoint`` ->
#: the Exchange / SharePoint products behind those service versions;
#: ``Liferay-Portal`` -> the 319-CVE portal, not the 1-CVE flagship;
#: ``Apache-Coyote`` -> Tomcat, whose connector Tomcat's ``Server``
#: header historically reports; ``Resin`` -> the Caucho CPE vendor).
_SERVER_TOKEN_PRODUCTS: dict[str, tuple[str, str]] = {
    "apache": ("apache", "http_server"),
    "microsoft-iis": ("microsoft", "internet_information_server"),
    "nginx": ("f5", "nginx_open_source"),
    "jetty": ("eclipse", "jetty"),
    "apache-coyote": ("apache", "tomcat"),
    "microsoft-owa": ("microsoft", "exchange_server"),
    "microsoft-sharepoint": ("microsoft", "sharepoint_server"),
    "liferay-portal": ("liferay", "liferay_portal"),
    "resin": ("caucho_technology", "resin"),
}


@dataclass(frozen=True)
class CveRow:
    """One cached CVE entry (one product/range per row)."""

    cve_id: str
    product: str
    version_min: str
    version_max: str
    cvss_score: float | None
    description: str
    published_date: str
    source: str
    ghsa_id: str | None = None
    vendor: str | None = None
    product_name: str | None = None
    ecosystem: str | None = None
    package_name: str | None = None
    cpe_uri: str | None = None
    version_max_inclusive: bool = False
    severity_label: str | None = None
    cvss_vector: str | None = None
    cwe_id: str | None = None
    cwe_name: str | None = None
    fixed_version: str | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    references: tuple[str, ...] = ()

    @property
    def is_cve(self) -> bool:
        """True when :attr:`cve_id` is a real CVE id.

        Advisories that exist only under an ecosystem id (no CVE was ever
        assigned — a GitHub Advisory ``GHSA-…`` or an OSV record
        ``PYSEC-…`` / ``GO-…`` / ``GHSA-…``) are cached under that id, so
        ``cve_id`` is not always CVE-shaped; feed URLs keyed on the CVE id
        (the NVD detail page) must not be built for those rows.
        """
        return self.cve_id.startswith("CVE-")

    def nvd_url(self) -> str:
        """Canonical NVD detail URL for this CVE."""
        return f"https://nvd.nist.gov/vuln/detail/{self.cve_id}"

    def github_advisory_url(self) -> str | None:
        """GitHub advisory URL, or ``None`` when no ``ghsa_id`` is stored."""
        if not self.ghsa_id:
            return None
        return f"https://github.com/advisories/{self.ghsa_id}"

    def osv_url(self) -> str | None:
        """OSV detail URL, or ``None`` when no OSV id is derivable.

        OSV keys records by their ecosystem id (``GHSA-…``, ``PYSEC-…``,
        ``GO-…``) or by a bare ``CVE-…`` for converted NVD records, and the
        derivable id is the stored ``ghsa_id`` or — for rows cached under
        an advisory id rather than a CVE — the ``cve_id`` itself.  A
        CVE-shaped id with no GHSA id names no OSV record.
        """
        if self.ghsa_id:
            return f"https://osv.dev/vulnerability/{self.ghsa_id}"
        if not self.is_cve:
            return f"https://osv.dev/vulnerability/{self.cve_id}"
        return None


def _parse_version(version: str) -> Any:
    """Return a comparable key for *version*.

    Uses :class:`packaging.version.Version` when the string parses, so
    ``1.0 == 1.0.0`` and pre-releases order before their release.
    Unparseable strings (CPE wildcards, Go pseudo-versions, letter
    suffixes) fall back to a digit tuple built the same way the old
    comparator did, so they still order sensibly among themselves.
    """
    try:
        return Version(version)
    except InvalidVersion:
        parts: list[int] = []
        for seg in version.split("."):
            digits = "".join(ch for ch in seg if ch.isdigit())
            if digits:
                parts.append(int(digits))
        return tuple(parts)


class CveDatabase:
    """Thin wrapper around the ``server_cves`` SQLite table."""

    def __init__(self, path: Path | str) -> None:
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self._path)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        self._conn.commit()
        self._alias_cache: dict[str, str | None] = {}

    # -- alias resolution ------------------------------------------------------

    def resolve_product(self, header_token: str) -> str | None:
        """Map a header token (e.g. ``Apache``) to a canonical product string.

        Returns ``None`` when the token is unknown.  Case-insensitive
        within ASCII: the comparison uses SQL ``lower()`` (see the
        ``idx_alias_*`` indexes), which folds ASCII only, while NVD CPE
        vendors/products and GitHub ecosystem/package identifiers are
        ASCII.

        A token is resolved by a handful of indexed queries and the answer
        memoised for the life of the connection, so opening a cache with
        near a million rows costs nothing until a fingerprint header is
        actually matched.  Candidates are tried in the precedence order of
        the keys the cache can carry: curated
        :data:`_SERVER_TOKEN_PRODUCTS` pair, then the
        ``"vendor product_name"`` pair, then the GitHub package name, then
        the bare vendor (:meth:`_canonical_for_vendor`).
        """
        token = header_token.lower()
        if not token:
            return None
        if token not in self._alias_cache:
            self._alias_cache[token] = self._resolve_token(token)
        return self._alias_cache[token]

    def _resolve_token(self, token: str) -> str | None:
        """Resolve one lowercased, non-empty header token."""
        curated = _SERVER_TOKEN_PRODUCTS.get(token)
        if curated is not None:
            product = self._product_for_pair(curated[0], curated[1])
            if product is not None:
                return product
        words = token.split(" ")
        for split in range(1, len(words)):
            vendor = " ".join(words[:split])
            product_name = " ".join(words[split:])
            if not vendor or not product_name:
                continue
            product = self._product_for_pair(vendor, product_name)
            if product is not None:
                return product
        row = self._conn.execute(
            "SELECT product FROM server_cves WHERE lower(package_name) = ? AND ecosystem IS NOT NULL AND ecosystem <> '' LIMIT 1",
            (token,),
        ).fetchone()
        if row is not None:
            return str(row["product"])
        return self._canonical_for_vendor(token)

    def _product_for_pair(self, vendor: str, product_name: str) -> str | None:
        """Product stored for the CPE *vendor* / *product_name* pair."""
        row = self._conn.execute(
            "SELECT product FROM server_cves WHERE lower(vendor) = ? AND lower(product_name) = ? LIMIT 1",
            (vendor, product_name),
        ).fetchone()
        return None if row is None else str(row["product"])

    def _canonical_for_vendor(self, vendor: str) -> str | None:
        """Canonical product for a bare vendor token, ``None`` when ambiguous.

        A bare vendor token is ambiguous when the vendor ships many
        products (CPE vendor ``apache`` covers ``http_server``, ``roller``,
        ...); it then resolves to the flagship product (``product_name``
        equal to the vendor) or, when the vendor has exactly one product,
        to that product, and stays unmapped otherwise — an ambiguous token
        must never match an arbitrary product of its vendor.
        """
        flagship = self._product_for_pair(vendor, vendor)
        if flagship is not None:
            return flagship
        rows = self._conn.execute(
            "SELECT DISTINCT product FROM server_cves"
            " WHERE lower(vendor) = ? AND lower(product_name) IS NOT NULL AND lower(product_name) <> ''"
            " LIMIT 2",
            (vendor,),
        ).fetchall()
        if len(rows) == 1:
            return str(rows[0]["product"])
        return None

    # -- upsert ----------------------------------------------------------------

    def upsert_cves(self, rows: list[CveRow]) -> int:
        """Insert or update *rows*; returns the number of rows written.

        Conflicts are on ``(cve_id, product)``.  When the same row arrives
        from several feeds, ``source`` accumulates them in feed order
        (``nvd``, ``github-advisory``, ``osv``): two feeds give
        ``nvd+github-advisory`` / ``nvd+osv`` / ``github-advisory+osv``,
        all three give ``nvd+github-advisory+osv``; a feed whose token is
        already in the stored value keeps it unchanged, and ``ghsa_id`` is
        retained from whichever feed supplied it.  Feed-specific enrichment
        (``cwe_id``, ``cwe_name``, ``fixed_version``, EPSS) is merged with
        ``COALESCE`` so a re-sync from the feed that lacks the field does
        not blank the value the other feed provided.
        """
        if not rows:
            return 0
        self._conn.executemany(
            """
            INSERT INTO server_cves
                (cve_id, product, vendor, product_name, ecosystem, package_name,
                 cpe_uri, version_min, version_max, version_max_inclusive,
                 cvss_score, severity_label, description, published_date,
                 source, ghsa_id, cvss_vector, cwe_id, cwe_name, fixed_version,
                 epss_score, epss_percentile, "references")
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(cve_id, product) DO UPDATE SET
                version_min = excluded.version_min,
                version_max = excluded.version_max,
                version_max_inclusive = excluded.version_max_inclusive,
                cvss_score = excluded.cvss_score,
                severity_label = excluded.severity_label,
                description = excluded.description,
                published_date = excluded.published_date,
                cvss_vector = COALESCE(excluded.cvss_vector, server_cves.cvss_vector),
                cwe_id = COALESCE(excluded.cwe_id, server_cves.cwe_id),
                cwe_name = COALESCE(excluded.cwe_name, server_cves.cwe_name),
                fixed_version = COALESCE(excluded.fixed_version, server_cves.fixed_version),
                epss_score = COALESCE(excluded.epss_score, server_cves.epss_score),
                epss_percentile = COALESCE(excluded.epss_percentile, server_cves.epss_percentile),
                "references" = COALESCE(excluded."references", server_cves."references"),
                source = CASE
                    WHEN server_cves.source = excluded.source THEN server_cves.source
                    WHEN instr('+' || server_cves.source || '+',
                                '+' || excluded.source || '+') > 0 THEN server_cves.source
                    WHEN instr(server_cves.source, '+') > 0 THEN 'nvd+github-advisory+osv'
                    WHEN server_cves.source = 'nvd' AND excluded.source = 'github-advisory' THEN 'nvd+github-advisory'
                    WHEN server_cves.source = 'github-advisory' AND excluded.source = 'nvd' THEN 'nvd+github-advisory'
                    WHEN server_cves.source = 'nvd' AND excluded.source = 'osv' THEN 'nvd+osv'
                    WHEN server_cves.source = 'osv' AND excluded.source = 'nvd' THEN 'nvd+osv'
                    WHEN server_cves.source = 'github-advisory' AND excluded.source = 'osv' THEN 'github-advisory+osv'
                    WHEN server_cves.source = 'osv' AND excluded.source = 'github-advisory' THEN 'github-advisory+osv'
                    ELSE excluded.source
                END,
                ghsa_id = COALESCE(excluded.ghsa_id, server_cves.ghsa_id)
            """,
            [
                (
                    r.cve_id,
                    r.product,
                    r.vendor,
                    r.product_name,
                    r.ecosystem,
                    r.package_name,
                    r.cpe_uri,
                    r.version_min,
                    r.version_max,
                    int(r.version_max_inclusive),
                    r.cvss_score,
                    r.severity_label,
                    r.description,
                    r.published_date,
                    r.source,
                    r.ghsa_id,
                    r.cvss_vector,
                    r.cwe_id,
                    r.cwe_name,
                    r.fixed_version,
                    r.epss_score,
                    r.epss_percentile,
                    "\n".join(r.references) if r.references else None,
                )
                for r in rows
            ],
        )
        self._conn.commit()
        self._alias_cache.clear()
        return len(rows)

    # -- lookup ----------------------------------------------------------------

    def _row_to_cve(self, row: sqlite3.Row) -> CveRow:
        return CveRow(
            cve_id=row["cve_id"],
            product=row["product"],
            version_min=row["version_min"] or "",
            version_max=row["version_max"] or "",
            cvss_score=row["cvss_score"],
            description=row["description"] or "",
            published_date=row["published_date"] or "",
            source=row["source"],
            ghsa_id=row["ghsa_id"],
            vendor=row["vendor"],
            product_name=row["product_name"],
            ecosystem=row["ecosystem"],
            package_name=row["package_name"],
            cpe_uri=row["cpe_uri"],
            version_max_inclusive=bool(row["version_max_inclusive"]),
            severity_label=row["severity_label"],
            cvss_vector=row["cvss_vector"],
            cwe_id=row["cwe_id"],
            cwe_name=row["cwe_name"],
            fixed_version=row["fixed_version"],
            epss_score=row["epss_score"],
            epss_percentile=row["epss_percentile"],
            references=tuple(row["references"].split("\n")) if row["references"] else (),
        )

    def lookup_cves(self, product: str, version: str) -> list[CveRow]:
        """Return all CVEs affecting *product* at *version*.

        Applies the range convention documented at module level: min
        inclusive, max exclusive unless ``version_max_inclusive`` is set,
        ``version_min == version_max`` is an exact match, empty bounds are
        unbounded.
        """
        cursor = self._conn.execute("SELECT * FROM server_cves WHERE product = ?", (product,))
        target = _parse_version(version) if version else None
        result: list[CveRow] = []
        for row in cursor.fetchall():
            vmin_raw = row["version_min"] or ""
            vmax_raw = row["version_max"] or ""
            if vmin_raw and vmax_raw and vmin_raw == vmax_raw:
                # Exact match: only the stored version is affected.
                if target is not None and target != _parse_version(vmin_raw):
                    continue
            else:
                if vmin_raw and target is not None and target < _parse_version(vmin_raw):
                    continue
                if vmax_raw and target is not None:
                    vmax = _parse_version(vmax_raw)
                    if row["version_max_inclusive"]:
                        if target > vmax:
                            continue
                    else:
                        if target >= vmax:
                            continue
            result.append(self._row_to_cve(row))
        return result

    def lookup_product(self, product: str) -> list[CveRow]:
        """Return all CVEs for *product* regardless of version."""
        cursor = self._conn.execute("SELECT * FROM server_cves WHERE product = ?", (product,))
        return [self._row_to_cve(row) for row in cursor.fetchall()]

    # -- bookkeeping -----------------------------------------------------------

    def count_cves(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) AS n FROM server_cves").fetchone()
        return row["n"] if row else 0

    def count_by_source(self) -> dict[str, int]:
        """Row count per stored ``source`` token (feed provenance)."""
        rows = self._conn.execute("SELECT source, COUNT(*) AS n FROM server_cves GROUP BY source").fetchall()
        return {str(row["source"]): int(row["n"]) for row in rows}

    def sample_row(self) -> CveRow | None:
        """One cached row — the lowest ``cve_id`` — or ``None`` when the cache is empty."""
        row = self._conn.execute("SELECT * FROM server_cves ORDER BY cve_id LIMIT 1").fetchone()
        return None if row is None else self._row_to_cve(row)

    def get_sync_state(self, source: str) -> tuple[str, str] | None:
        row = self._conn.execute("SELECT last_synced, last_mod_date FROM sync_state WHERE source = ?", (source,)).fetchone()
        if row is None:
            return None
        return (row["last_synced"] or "", row["last_mod_date"] or "")

    def set_sync_state(self, source: str, last_synced: str, last_mod_date: str = "") -> None:
        """Mark a source as fully synced; clears any pending resume point."""
        self._conn.execute(
            """
            INSERT INTO sync_state (source, last_synced, last_mod_date, resume_start_index, resume_next_url)
            VALUES (?, ?, ?, NULL, NULL)
            ON CONFLICT(source) DO UPDATE SET
                last_synced        = excluded.last_synced,
                last_mod_date      = excluded.last_mod_date,
                resume_start_index = NULL,
                resume_next_url    = NULL
            """,
            (source, last_synced, last_mod_date),
        )
        self._conn.commit()

    def get_resume_point(self, source: str) -> tuple[int | None, str | None] | None:
        """Return the stored resume checkpoint for *source*, if any.

        The tuple is ``(resume_start_index, resume_next_url)``.  For NVD,
        ``resume_start_index`` is the ``startIndex`` of the next page to
        fetch; for GitHub Advisory and OSV it is the number of pages (OSV:
        ecosystem dumps) already completed.  ``resume_next_url`` is the
        GitHub ``rel="next"`` cursor.  Returns ``None`` when no checkpoint
        is stored.
        """
        row = self._conn.execute(
            "SELECT resume_start_index, resume_next_url FROM sync_state WHERE source = ?", (source,)
        ).fetchone()
        if row is None:
            return None
        start_index = row["resume_start_index"]
        next_url = row["resume_next_url"]
        if start_index is None and not next_url:
            return None
        return start_index, next_url or None

    def set_resume_point(self, source: str, start_index: int | None, next_url: str | None) -> None:
        """Store a resume checkpoint for *source* (upsert)."""
        self._conn.execute(
            """
            INSERT INTO sync_state (source, resume_start_index, resume_next_url)
            VALUES (?, ?, ?)
            ON CONFLICT(source) DO UPDATE SET
                resume_start_index = excluded.resume_start_index,
                resume_next_url = excluded.resume_next_url
            """,
            (source, start_index, next_url),
        )
        self._conn.commit()

    def clear_resume_point(self, source: str) -> None:
        """Clear the resume checkpoint for *source* (e.g. after a full sync)."""
        self._conn.execute(
            "UPDATE sync_state SET resume_start_index = NULL, resume_next_url = NULL WHERE source = ?",
            (source,),
        )
        self._conn.commit()

    # -- lifecycle -------------------------------------------------------------

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> CveDatabase:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
