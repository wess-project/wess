"""The CVE feed sync package — NVD + GitHub Advisory + OSV → local SQLite cache.

- :mod:`wess.db.sync.base` — the :class:`CveSync` engine: the feed loops,
  the backoff/retry helpers, the checkpoint/resume protocol, and the shared
  result shapes (:class:`SyncResult`, :data:`SyncSource`,
  :class:`ProgressCallback`).
- :mod:`wess.db.sync.nvd` / :mod:`wess.db.sync.github` /
  :mod:`wess.db.sync.osv` — the per-feed payload mappers (pure functions).
- :mod:`wess.db.sync.parsing` — the shared parsing helpers (ranges, CVSS,
  CWE, references).

This module is the re-export layer: the public surface (``CveSync``,
``SyncResult``, ``SyncSource``, ``ProgressCallback``, ``SYNC_ORDER``) is
imported from :mod:`~wess.db.sync.base`, so ``wess.db.sync`` stays the one
import path.
"""

from wess.db.sync.base import SYNC_ORDER, CveSync, ProgressCallback, SyncResult, SyncSource

__all__ = ["SYNC_ORDER", "CveSync", "ProgressCallback", "SyncResult", "SyncSource"]
