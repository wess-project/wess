"""The config vocabulary: the closed name sets the config layer enforces.

Each constant is the single list of accepted values for one knob — the CLI
models validate against them (:class:`~wess.config.user_models.CliScanSettings`,
:class:`~wess.config.user_models.CliSyncCacheSettings`,
:class:`~wess.config.user_models.StorageConfig`), and the validators that
enforce them live with the models that carry the field.  Declared here (not
in the modules that render or act on the names) so a new value is declared
once and every enforcement point sees it.

The models live in the config package so no layer has to import
configuration from another layer's package (``wess.core`` and ``wess.db``
never import from ``wess.cli``, and vice versa).
"""

from __future__ import annotations

#: Accepted ``--output-format`` values, in report-renderer order.  Declared
#: here (not in :mod:`wess.core.report`, which renders them) so the CLI's
#: ``cli.scan`` model can enforce them like every other knob.
OUTPUT_FORMATS = ("console", "csv", "json", "html")

#: Canonical severity scale, most severe first.  Declared here (not in
#: :mod:`wess.core.scanner.adapter`, which ranks with it) so the CLI's
#: ``cli.scan`` model can enforce ``--min-severity`` like every other knob.
SEVERITY_LEVELS = ("critical", "high", "medium", "low", "info")

#: Accepted ``sync-cache --source`` values: which CVE feeds to pull.
CVE_SOURCES = ("nvd", "github-advisory", "osv", "all")

#: Storage surfaces the client-side storage audit ships: ``cookies``,
#: ``web_storage`` (localStorage/sessionStorage, probed in-browser per
#: frame), ``indexeddb`` (bounded per-store cursor walk), ``cache``
#: (keys-first Cache API enumeration), ``opfs`` (the origin-private file
#: system), ``service_worker`` + ``push`` (SW registrations/scripts/
#: controlled pages + push subscription endpoints), ``posture`` (permission
#: grants via ``navigator.permissions.query()``, feature-policy blocks, and
#: the security-context state), ``quota`` (the quota/persistence inventory:
#: ``navigator.storage.estimate()`` usage-vs-quota and
#: ``navigator.storage.persisted()``), and the escape surfaces ``beacon`` +
#: ``cross_tab`` + ``postmessage`` (``navigator.sendBeacon`` endpoints,
#: BroadcastChannel / storage-event cross-tab propagation, and
#: wildcard-``*`` ``postMessage``); a ``--config`` file may only name
#: surfaces that exist.
STORAGE_SURFACES = (
    "cookies",
    "web_storage",
    "indexeddb",
    "cache",
    "opfs",
    "service_worker",
    "push",
    "posture",
    "quota",
    "beacon",
    "cross_tab",
    "postmessage",
)
