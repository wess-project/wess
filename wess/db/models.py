"""SQLite CVE cache: schema and access layer.

DB access is synchronous (fast local I/O); callers in the async orchestrator
accept the tiny blocking cost.  A locked or corrupt database must never kill a
scan — callers catch ``sqlite3.Error`` and fall back to an empty cache.

Provenance: every row records which feed it came from (``source``:
``"nvd"``, ``"github-advisory"``, or ``"nvd+github-advisory"`` when both
feeds reported the CVE) and, for GitHub rows, the GHSA identifier.  Source
URLs are never stored; they are reconstructed from ``cve_id`` / ``ghsa_id``
by :meth:`CveRow.nvd_url` and :meth:`CveRow.github_advisory_url`.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from pathlib import Path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS server_cves (
    cve_id         TEXT PRIMARY KEY,
    product        TEXT NOT NULL,
    version_min    TEXT,
    version_max    TEXT,
    cvss_score     REAL,
    description    TEXT,
    published_date TEXT,
    source         TEXT NOT NULL,
    ghsa_id        TEXT,
    synced_at      TEXT DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_cve_product ON server_cves(product);

CREATE TABLE IF NOT EXISTS sync_state (
    source             TEXT PRIMARY KEY,
    last_synced        TEXT,
    last_mod_date      TEXT,
    resume_start_index INTEGER,
    resume_next_url    TEXT
);
"""


@dataclass(frozen=True)
class CveRow:
    """One row in ``server_cves``.

    ``source`` is the feed the row was fetched from (``"nvd"`` or
    ``"github-advisory"``).  ``ghsa_id`` holds the GitHub Security Advisory
    identifier (e.g. ``GHSA-xxxx-xxxx-xxxx``) when the row came from the
    GitHub Advisory feed; ``None`` for NVD rows.  Source URLs are not stored
    — they are reconstructed from these identifiers at the application layer
    (see :meth:`nvd_url` and :meth:`github_advisory_url`).
    """

    cve_id: str
    product: str
    version_min: str
    version_max: str
    cvss_score: float | None
    description: str
    published_date: str
    source: str
    ghsa_id: str | None = None

    def nvd_url(self) -> str:
        """Canonical NVD detail page for this CVE."""
        return f"https://nvd.nist.gov/vuln/detail/{self.cve_id}"

    def github_advisory_url(self) -> str | None:
        """GitHub Security Advisory page, when a GHSA id is present."""
        if self.ghsa_id is None:
            return None
        return f"https://github.com/advisories/{self.ghsa_id}"


def _parse_version(version: str) -> tuple[int, ...]:
    """Split a dotted version string into a comparable digit tuple.

    Non-numeric segments are dropped (``1.2.3-beta`` → ``(1, 2, 3)``).
    An empty string sorts before any real version.
    """
    parts: list[int] = []
    for seg in version.split("."):
        digits = "".join(ch for ch in seg if ch.isdigit())
        if digits:
            parts.append(int(digits))
    return tuple(parts)


class CveDatabase:
    """Thin synchronous wrapper around the CVE cache SQLite file."""

    def __init__(self, path: Path) -> None:
        path = path.expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        self._path = path
        self._conn = sqlite3.connect(path)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    # -- lifecycle ----------------------------------------------------------

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> CveDatabase:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- CVE rows ------------------------------------------------------------

    def upsert_cves(self, rows: list[CveRow]) -> int:
        """Insert or update CVE rows; returns the number of rows written."""
        if not rows:
            return 0
        self._conn.executemany(
            """
            INSERT INTO server_cves
                (cve_id, product, version_min, version_max,
                 cvss_score, description, published_date, source, ghsa_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(cve_id) DO UPDATE SET
                product        = excluded.product,
                version_min    = excluded.version_min,
                version_max    = excluded.version_max,
                cvss_score     = excluded.cvss_score,
                description    = excluded.description,
                published_date = excluded.published_date,
                source         = CASE
                                     WHEN server_cves.source = 'nvd+github-advisory'
                                          THEN 'nvd+github-advisory'
                                     WHEN server_cves.source = 'nvd' AND excluded.source = 'github-advisory'
                                          THEN 'nvd+github-advisory'
                                     WHEN server_cves.source = 'github-advisory' AND excluded.source = 'nvd'
                                          THEN 'nvd+github-advisory'
                                     ELSE excluded.source
                                 END,
                ghsa_id        = COALESCE(excluded.ghsa_id, server_cves.ghsa_id),
                synced_at      = datetime('now')
            """,
            [
                (
                    r.cve_id,
                    r.product,
                    r.version_min,
                    r.version_max,
                    r.cvss_score,
                    r.description,
                    r.published_date,
                    r.source,
                    r.ghsa_id,
                )
                for r in rows
            ],
        )
        self._conn.commit()
        return len(rows)

    def lookup_cves(self, product: str, version: str) -> list[CveRow]:
        """Return CVEs for *product* whose version range covers *version*.

        Convention: ``version_min`` is inclusive, ``version_max`` is
        exclusive; an empty ``version_max`` means "no upper bound".
        Comparison is done in Python (semantic digit-tuple order) because
        SQLite text comparison is lexicographic.
        """
        cursor = self._conn.execute("SELECT * FROM server_cves WHERE product = ?", (product,))
        target = _parse_version(version)
        result: list[CveRow] = []
        for row in cursor.fetchall():
            vmin = _parse_version(row["version_min"]) if row["version_min"] else ()
            vmax = _parse_version(row["version_max"]) if row["version_max"] else None
            if vmin and target < vmin:
                continue
            if vmax is not None and target >= vmax:
                continue
            result.append(
                CveRow(
                    cve_id=row["cve_id"],
                    product=row["product"],
                    version_min=row["version_min"] or "",
                    version_max=row["version_max"] or "",
                    cvss_score=row["cvss_score"],
                    description=row["description"] or "",
                    published_date=row["published_date"] or "",
                    source=row["source"],
                    ghsa_id=row["ghsa_id"],
                )
            )
        return result

    def count_cves(self) -> int:
        cursor = self._conn.execute("SELECT COUNT(*) FROM server_cves")
        return cursor.fetchone()[0]  # type: ignore[no-any-return]

    # -- sync state -----------------------------------------------------------

    def get_sync_state(self, source: str) -> tuple[str, str] | None:
        """Return ``(last_synced, last_mod_date)`` or ``None`` if never synced."""
        cursor = self._conn.execute("SELECT last_synced, last_mod_date FROM sync_state WHERE source = ?", (source,))
        row = cursor.fetchone()
        if row is None:
            return None
        return row["last_synced"] or "", row["last_mod_date"] or ""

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
        """Return ``(resume_start_index, resume_next_url)`` or ``None`` if
        no checkpoint is stored (never synced, or the last run completed)."""
        cursor = self._conn.execute(
            "SELECT resume_start_index, resume_next_url FROM sync_state WHERE source = ?", (source,)
        )
        row = cursor.fetchone()
        if row is None:
            return None
        start_index = row["resume_start_index"]
        next_url = row["resume_next_url"]
        if start_index is None and not next_url:
            return None
        return start_index, next_url or None

    def set_resume_point(self, source: str, start_index: int | None, next_url: str | None) -> None:
        """Persist a per-page checkpoint for *source*.

        For NVD, ``start_index`` is the ``startIndex`` of the next page to
        fetch.  For GitHub Advisory, ``start_index`` is the number of pages
        already completed (so a resumed run can seed its page counter
        exactly); ``next_url`` is the ``rel="next"`` cursor of the next page
        to fetch.  Pass ``None`` for whichever the source does not use.
        """
        self._conn.execute(
            """
            INSERT INTO sync_state (source, resume_start_index, resume_next_url)
            VALUES (?, ?, ?)
            ON CONFLICT(source) DO UPDATE SET
                resume_start_index = excluded.resume_start_index,
                resume_next_url    = excluded.resume_next_url
            """,
            (source, start_index, next_url),
        )
        self._conn.commit()

    def clear_resume_point(self, source: str) -> None:
        self._conn.execute(
            "UPDATE sync_state SET resume_start_index = NULL, resume_next_url = NULL WHERE source = ?",
            (source,),
        )
        self._conn.commit()
