"""The client-side storage audit — shipped surfaces: cookies, Web Storage,
IndexedDB, Cache API, OPFS, Service Workers, Push, Posture, Quota inventory
and the escape surfaces (beacon, cross-tab, wildcard postMessage).

The audit inspects what the site leaves in the scan's own browser context,
with the same matching engine that covers the JS object graph.  This module
is the re-export layer: every public name is imported from its
implementation module, so ``wess.core.scanner.storage`` stays the one import
path.

- :mod:`~wess.core.scanner.storage.cookies` — the Python-side cookie audit
  (secret matching, JWT analysis, flag checks) and the script-cookie
  cross-check.  The raw-finding → Finding conversion is the shared
  :class:`~wess.core.scanner.adapter.SecretScanner` adapter.
- :mod:`~wess.core.scanner.storage.assets` — the shipped probe assets'
  paths and script builders; the matcher-splice contract lives in
  :mod:`wess.core.scanner.probe_assets`.
- :mod:`~wess.core.scanner.storage.runners` — the per-frame probe runner
  (one ``frame.evaluate`` per distinct origin), the probe entry points, the
  escape-surface gating, and the value-bearing surface set.
- :mod:`~wess.core.scanner.storage.inventory` — the quota/persistence
  inventory probe.
- :mod:`~wess.core.scanner.storage.lazy` — the lazy/SPA second-probe pass
  and its snapshot diff.

Privacy policy carries over from the walker: values cross (from the browser
to Python, and into findings) only as ≤ preview_limit-char previews.  The audit is
read-only: no probe writes, expires or deletes anything it inspects.  A
surface over its cap is reported truncated, never silently dropped — the
walk bounds and instrumentation caps live in ``EngineConfig.probe_limits``
(injected into each probe as
:class:`~wess.config.engine_models.ProbeLimits`); they are engine operational
limits, not user knobs.

The per-module docstrings carry the finding-type catalogue: eleven types leave
the package as raw finding dicts — ``storage_secret``, ``secret_placeholder``,
``token_analysis``, ``cookie_flags``, ``storage_quota``, ``vuln_path``,
``service_worker``, ``push_subscription``, ``beacon_exposure``,
``cross_tab_leak`` and ``wildcard_postmessage`` — each surface's docstring
saying which it emits and whether the runner passes it through.
"""

from wess.core.scanner.storage.assets import (
    build_cache_probe_script,
    build_escapes_init_script,
    build_escapes_probe_script,
    build_indexeddb_probe_script,
    build_opfs_probe_script,
    build_posture_probe_script,
    build_quota_probe_script,
    build_storage_probe_script,
    build_sw_probe_script,
)
from wess.core.scanner.storage.cookies import (
    SetCookieObservations,
    audit_cookies,
    inspect_set_cookie_headers,
    script_cookie_names,
)
from wess.core.scanner.storage.inventory import InventoryResult, probe_inventory
from wess.core.scanner.storage.lazy import diff_lazy_findings, probe_lazy_storage
from wess.core.scanner.storage.runners import (
    ESCAPE_SURFACES,
    VALUE_BEARING_SURFACES,
    escape_probe_enabled,
    probe_cache_api,
    probe_escapes,
    probe_indexeddb,
    probe_opfs,
    probe_posture,
    probe_push,
    probe_service_worker,
    probe_web_storage,
)

__all__ = [
    "ESCAPE_SURFACES",
    "VALUE_BEARING_SURFACES",
    "InventoryResult",
    "SetCookieObservations",
    "audit_cookies",
    "build_cache_probe_script",
    "build_escapes_init_script",
    "build_escapes_probe_script",
    "build_indexeddb_probe_script",
    "build_opfs_probe_script",
    "build_posture_probe_script",
    "build_quota_probe_script",
    "build_storage_probe_script",
    "build_sw_probe_script",
    "diff_lazy_findings",
    "escape_probe_enabled",
    "inspect_set_cookie_headers",
    "probe_cache_api",
    "probe_escapes",
    "probe_indexeddb",
    "probe_inventory",
    "probe_lazy_storage",
    "probe_opfs",
    "probe_posture",
    "probe_push",
    "probe_service_worker",
    "probe_web_storage",
    "script_cookie_names",
]
