"""Typed configuration models: field and constraint declarations.

This module is the neutral home for every configuration model, so no layer
has to import configuration from another layer's package (``wess.core`` and
``wess.db`` never import from ``wess.cli``, and vice versa).

The models declare fields, types and constraint ranges only — never values:
shipped values live in ``wess/config/default.yaml`` (user config) and
``wess/config/engine.yaml`` (engine data) — each the single source of truth
for its layer, read through :mod:`wess.config.defaults`.  Every field is
required and ``extra="forbid"`` is set everywhere, so the YAML file must
supply exactly the declared fields and the models' validators reject any
value out of range, from whatever source (file, CLI flag, direct
construction).

Whole-config validation and the merge/loading layer live in
:mod:`wess.config.loading`, on top of :func:`wess.config.defaults.validate_data`;
every section model declares its shipped section through :class:`SectionModel`,
and the one loading path for callers — CLI and library alike — is
:func:`wess.config.loading.load_config`: components receive their section from
the loaded :class:`ScanConfig` (attribute access or
:meth:`ScanConfig.section`), never a second read of the shipped file.
"""

from __future__ import annotations

import re as _re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, ClassVar, Self
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator

from wess.config.defaults import ConfigError, default_section_model

#: Accepted ``--output-format`` values, in report-renderer order.  Declared
#: here (not in :mod:`wess.core.report`, which renders them) so the CLI's
#: ``cli.scan`` model can enforce them like every other knob.
OUTPUT_FORMATS = ("console", "csv", "json", "html")

#: Canonical severity scale, most severe first.  Declared here (not in
#: :mod:`wess.core.scanner.secret`, which ranks with it) so the CLI's
#: ``cli.scan`` model can enforce ``--min-severity`` like every other knob.
SEVERITY_LEVELS = ("critical", "high", "medium", "low", "info")

#: Accepted ``sync-cache --source`` values: which CVE feeds to pull.
CVE_SOURCES = ("nvd", "github-advisory", "osv", "all")

#: Storage surfaces the client-side storage audit ships.  ``cookies`` was the
#: first slice, ``web_storage`` (localStorage/sessionStorage, probed
#: in-browser per frame) the second, ``indexeddb`` (bounded per-store
#: cursor walk) the third, ``cache`` (keys-first Cache API enumeration) the
#: fourth, ``opfs`` (the origin-private file system) the fifth, and
#: ``service_worker`` + ``push`` (SW registrations/scripts/controlled pages
#: + push subscription endpoints) the sixth, ``posture`` (permission grants
#: via ``navigator.permissions.query()``, feature-policy blocks, and the
#: security-context state) the seventh, and ``quota`` (the quota/persistence
#: inventory: ``navigator.storage.estimate()`` usage-vs-quota and
#: ``navigator.storage.persisted()``) the eighth; and ``beacon`` + ``cross_tab``
#: + ``postmessage`` — the escape surfaces (the plan's "where stored data
#: escapes" scope: ``navigator.sendBeacon`` endpoints, BroadcastChannel /
#: storage-event cross-tab propagation, and wildcard-``*`` ``postMessage``)
#: the ninth through eleventh; a ``--config`` file may only name surfaces
#: that exist.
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

# ---------------------------------------------------------------------------
# JS pattern validation
# ---------------------------------------------------------------------------

_PYTHON_NAMED_GROUP = _re.compile(r"\(\?P<")
_PYTHON_ONLY_FLAGS = ("(?m)", "(?s)", "(?x)")
# JS named-group syntax (?<name>), which Python's re cannot compile.
_JS_NAMED_GROUP = _re.compile(r"\(\?<[A-Za-z][A-Za-z0-9_]*>")


def validate_js_pattern(pattern: str, field: str) -> None:
    """Check that a pattern is constructible as a JS RegExp.

    Raises ``ValueError`` with a clear message identifying the offending
    construct and the config field it came from.
    """
    p = pattern.removeprefix("(?i)")
    if _PYTHON_NAMED_GROUP.search(p):
        raise ValueError(
            f"Pattern in '{field}' uses Python-only named groups (?P<name>). Use JS-compatible syntax instead: (?<name>...)."
        )
    for flag in _PYTHON_ONLY_FLAGS:
        if flag in p:
            raise ValueError(
                f"Pattern in '{field}' uses flag '{flag}' which has different semantics in JS. Use the JS flag instead."
            )
    if _JS_NAMED_GROUP.search(p):
        # Valid in the browser's JS engine; Python's re can't compile it,
        # so skip the structural check.
        return
    # Lightweight structural check: balanced groups and valid escapes.
    try:
        _re.compile(p)
    except _re.error as e:
        raise ValueError(f"Pattern in '{field}' is not a valid regex: {e}") from e


# ---------------------------------------------------------------------------
# Scan config models
# ---------------------------------------------------------------------------


class SectionModel(BaseModel):
    """Base for models whose shipped values are one named section of the default config.

    Each subclass declares ``SECTION``, the dotted path in
    ``wess/config/default.yaml`` whose values fill its fields.  There is one
    loading path: :func:`wess.config.loading.load_config` builds the whole
    tree, and components take their section from the loaded
    :class:`ScanConfig` (attribute access or :meth:`ScanConfig.section`).
    :meth:`_from_default_config` is the single exception, for tests that need
    one section in isolation.
    """

    model_config = ConfigDict(extra="forbid")

    #: Dotted path of this model's section in the shipped default config.
    SECTION: ClassVar[str]

    @classmethod
    def _from_default_config(cls, overrides: Mapping[str, Any] | None = None) -> Self:
        """Build from this model's :attr:`SECTION` of the shipped file alone (tests only).

        Production code always goes through
        :func:`wess.config.loading.load_config`, so a ``--config`` layer can
        never be silently skipped.  *overrides* (a partial mapping of knobs,
        deep-merged) keeps the values of the fields it does not name.
        """
        return default_section_model(cls.SECTION, cls, overrides=overrides)


class WalkerConfig(SectionModel):
    SECTION: ClassVar[str] = "walker"

    max_depth: int = Field(gt=0, le=32)
    max_properties_per_level: int = Field(gt=0)
    skip_prototypes: bool
    follow_iframes: bool
    follow_shadow_dom: bool


class StorageConfig(SectionModel):
    """Client-side storage audit (shipped surfaces: cookies, Web Storage, IndexedDB, Cache API, OPFS,
    Service Workers, Push subscriptions, Posture, Quota inventory and the escape surfaces).

    The audit reads the scan's own browser context after the page has
    settled: every cookie the browser would send to the scanned URL
    (``context.cookies([url])``, HttpOnly ones included) is matched with
    the same ``secrets`` patterns and then checked for flag hygiene; Web
    Storage (``localStorage``/``sessionStorage``), IndexedDB, the Cache API,
    OPFS, Service Workers and Push subscriptions are probed in-browser in
    every frame's own context with the spliced JS matcher.
    ``surfaces`` gates which surfaces are probed; ``posture_enabled`` and
    ``quota_enabled`` additionally switch the Posture probe and the
    quota/persistence inventory probe (usage-vs-quota and persistent-bucket
    state as ``storage_quota`` findings); ``lazy_probe_enabled`` switches
    the lazy/SPA second-probe pass — after ``lazy_probe_settle_ms`` the
    value-bearing surfaces are re-probed and diffed against the initial
    snapshot, so storage an SPA wrote after first paint is still caught.

    The escape surfaces (``beacon``, ``cross_tab``, ``postmessage`` — the
    plan's "where stored data escapes" scope) complement the at-rest
    audit: an instrumentation init script installed before navigation
    records what the page's own code sends out — ``navigator.sendBeacon``
    endpoints (URL query parameters and payload), BroadcastChannel
    messages and storage-event listeners, and wildcard-``*``
    ``postMessage`` calls — and the escape probe matches the recordings
    with the spliced JS matcher.
    """

    SECTION: ClassVar[str] = "storage"

    enabled: bool
    surfaces: list[str]
    posture_enabled: bool
    quota_enabled: bool
    quota_usage_threshold: float = Field(ge=0, le=1)
    cookie_check_flags: bool
    cookie_max_lifetime_days: int = Field(gt=0)
    lazy_probe_enabled: bool
    lazy_probe_settle_ms: int = Field(ge=0)

    @field_validator("surfaces")
    @classmethod
    def _validate_surfaces(cls, value: list[str]) -> list[str]:
        for name in value:
            if name not in STORAGE_SURFACES:
                raise ValueError(f"must be one of {', '.join(STORAGE_SURFACES)}, got: {name!r}")
        return value


class CliScanSettings(SectionModel):
    """Knobs the ``wess scan`` command applies to a run.

    Their values come from ``cli.scan`` in ``default.yaml``, so ``wess
    show-config`` prints them; a command-line option left ungiven takes the
    value from here (the option is deferred in :mod:`wess.cli.app`, and
    whatever the user did give is layered over the file as an override).
    """

    SECTION: ClassVar[str] = "cli.scan"

    output_format: str
    min_confidence: str
    min_severity: str

    @field_validator("output_format")
    @classmethod
    def _validate_output_format(cls, value: str) -> str:
        if value not in OUTPUT_FORMATS:
            raise ValueError(f"must be one of {', '.join(OUTPUT_FORMATS)}, got: {value!r}")
        return value

    @field_validator("min_confidence", mode="before")
    @classmethod
    def _validate_min_confidence(cls, value: object) -> str:
        # The knob takes an engine confidence_bands label; a leftover numeric
        # threshold (the pre-band format) fails here with a migration-clear
        # message.  ValueError is required: pydantic only converts it (and
        # AssertionError) into a validation error — any other exception type
        # propagates raw and would break the exit-2 contract.
        if not isinstance(value, str):
            raise ValueError(f"must be a confidence band label, not {type(value).__name__}")  # noqa: TRY004
        return value

    @field_validator("min_severity")
    @classmethod
    def _validate_min_severity(cls, value: str) -> str:
        if value not in SEVERITY_LEVELS:
            raise ValueError(f"must be one of {', '.join(SEVERITY_LEVELS)}, got: {value!r}")
        return value


class CliSyncCacheSettings(SectionModel):
    """Knobs the ``wess sync-cache`` command applies to a sync.

    Same rule as :class:`CliScanSettings`: values come from ``cli.sync_cache``
    in ``default.yaml``, an ungiven option takes them from there, and a given
    one is layered over it.  ``source`` selects *CVE feeds*, which is a
    different question from anything the scan command does.
    """

    SECTION: ClassVar[str] = "cli.sync_cache"

    source: str
    fresh: bool

    @field_validator("source")
    @classmethod
    def _validate_source(cls, value: str) -> str:
        if value not in CVE_SOURCES:
            raise ValueError(f"must be one of {', '.join(CVE_SOURCES)}, got: {value!r}")
        return value


class CliSettings(SectionModel):
    """Per-command defaults, one subsection per command.

    These are configuration, not ephemeral flags: they are part of
    :class:`ScanConfig`, so ``wess show-config`` reveals them and a
    ``--config`` file can set them.  Options that stay per-run only
    (``--verbose``, ``--fail-on``, ``--force``, ``--json``) have no field
    here because they are meaningless outside a single invocation.
    """

    SECTION: ClassVar[str] = "cli"

    scan: CliScanSettings
    sync_cache: CliSyncCacheSettings


class ScanConfig(BaseModel):
    """Top-level scan configuration."""

    model_config = ConfigDict(extra="forbid")

    #: Empty means "not set": the shipped default.yaml ships ``target_url: ""``
    #: and ``show-config`` prints the config without a URL.  The ``scan``
    #: command requires a non-empty URL at its own boundary.
    target_url: str = ""
    timeout_seconds: int = Field(gt=0)

    @field_validator("target_url")
    @classmethod
    def _validate_target_url(cls, url: str) -> str:
        # Empty passes (see the field comment); any non-empty value must be a
        # usable absolute http(s) URL.
        if not url:
            return url
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"must be an absolute http(s) URL, got: {url!r}")
        return url

    headless: bool
    output_dir: Path
    user_agent: str = Field(min_length=1)
    walker: WalkerConfig
    storage: StorageConfig

    #: Command defaults (output format, sources, cache freshness), so
    #: ``show-config`` reveals them too.
    cli: CliSettings

    def section[T: BaseModel](self, dotted: str, model_cls: type[T]) -> T:
        """Typed view of the already-loaded section *dotted* (e.g. ``"cli.scan"``).

        Walks the validated model tree and returns the child model itself --
        the very instance :func:`wess.config.loading.load_config` built and
        validated once -- so a library caller hands its components exactly the
        merged values the CLI used (shipped defaults, ``--config`` file and
        overrides included) with no second validation pass and no reach-back
        to the shipped file.  Unknown dotted paths and mismatched model
        classes are a :class:`wess.config.defaults.ConfigError`.
        """
        node: BaseModel = self
        for part in dotted.split(".") if dotted else []:
            child = getattr(node, part, None)
            if not isinstance(child, BaseModel):
                raise ConfigError(f"Config has no modelled section '{dotted}' (no model field '{part}')")
            node = child
        if not isinstance(node, model_cls):
            raise ConfigError(f"Config section '{dotted}' is a {type(node).__name__}, not a {model_cls.__name__}")
        return node


# ---------------------------------------------------------------------------
# Engine configuration (engine.yaml — maintainer-managed, not user-facing)
# ---------------------------------------------------------------------------
#
# These models describe the engine-only config: operational bounds, name
# lists, secret-detection patterns and curated knowledge that live in
# ``wess/config/engine.yaml`` rather than the user-facing ``default.yaml``.  They are deliberately NOT
# ``SectionModel`` subclasses: a section model's shipped values are a section
# of ``default.yaml`` (merged with user ``--config`` layers), whereas engine
# values are loaded once from ``engine.yaml`` by
# :func:`wess.config.loading.load_engine_config` and never merged with the
# user config.  ``extra="forbid"`` still applies, and because ``engine`` is
# not a ``ScanConfig`` field a user config naming an engine key is a hard
# error rather than a silent override.


class SecretPatterns(BaseModel):
    """Secret-detection patterns and entropy tuning (``secrets``).

    Maintainer-managed engine data from ``wess/config/engine.yaml``: every
    matcher — the JS object-graph walk, the storage surfaces, the cookie
    audit, the network-token and URL-query passes — is built from these
    values, and no user ``--config`` layer or CLI flag can reword them.

    NOTE: All patterns are evaluated in-browser via JS RegExp.
    They must be JS-compatible: use the `i` flag (not `(?i)`), avoid
    Python-only syntax like `(?P<name>)`.

    ``placeholder_patterns`` is the guard: a value (or decoded view) that
    exactly matches one is a vendor-documented dummy — reported as
    ``secret_placeholder`` (info, 0.3) instead of firing the value or
    entropy tiers.
    """

    model_config = ConfigDict(extra="forbid")

    key_patterns: list[str]
    value_patterns: list[str]
    placeholder_patterns: list[str]
    entropy_threshold: float = Field(gt=0.0, le=8.0)
    entropy_min_length: int = Field(gt=0)
    exclusions: list[str]

    @field_validator("key_patterns", "value_patterns", "placeholder_patterns", "exclusions")
    @classmethod
    def _validate_patterns(cls, patterns: list[str], info: Any) -> list[str]:
        for pattern in patterns:
            validate_js_pattern(pattern, info.field_name)
        return patterns


class ProbeLimits(BaseModel):
    """Storage probe walk bounds and escape-instrumentation caps (``probe_limits``).

    These bound per-page scan cost and memory: how much of each storage
    surface the read-only probes walk before truncating, and how much the
    escape instrumentation records.  Engine operational limits, not user
    knobs — they are injected into the browser probes as options.
    """

    model_config = ConfigDict(extra="forbid")

    max_keys_per_store: int = Field(gt=0)
    max_records_per_store: int = Field(gt=0)
    max_blob_bytes: int = Field(gt=0)
    max_record_depth: int = Field(gt=0)
    max_cache_entries: int = Field(gt=0)
    max_body_bytes: int = Field(gt=0)
    max_opfs_entries: int = Field(gt=0)
    max_opfs_depth: int = Field(gt=0)
    max_opfs_file_bytes: int = Field(gt=0)
    max_sw_registrations: int = Field(gt=0)
    max_sw_script_bytes: int = Field(gt=0)
    max_escape_records: int = Field(gt=0)
    max_escape_text: int = Field(gt=0)
    max_escape_form_entries: int = Field(gt=0)


class PostureEngine(BaseModel):
    """Posture probe name lists (``posture``).

    The permissions queried via ``navigator.permissions.query()`` and the
    features read from the document feature policy.  Arbitrary names: the
    Permissions API accepts any registered name, so extending a list needs no
    code change.  Injected into the posture probe as options.
    """

    model_config = ConfigDict(extra="forbid")

    permissions: list[str] = Field(min_length=1)
    features: list[str] = Field(min_length=1)


class NetworkEngine(BaseModel):
    """Network detection and body-capture config (``network``).

    The passive network layer's engine data: the response header names
    fingerprinted for product/version leaks (``vuln_header`` findings), the
    sensitive-path regexes a request URL is matched against (``vuln_path``
    findings), the body-preview byte cap, and the Content-Type gating that
    records a captured response whose type matches as a binary placeholder
    instead of decoding it as text (prefixes match the type before any ``;``
    parameter; exact matches are the whole type).  Maintainer-managed data,
    not user knobs.
    """

    model_config = ConfigDict(extra="forbid")

    fingerprint_headers: list[str]
    suspicious_paths: list[str]
    capture_body_preview_bytes: int = Field(gt=0)
    binary_content_type_prefixes: list[str]
    binary_content_type_exact: list[str]


class SyncEngine(BaseModel):
    """CVE feed reference tuning (``sync``)."""

    model_config = ConfigDict(extra="forbid")

    max_feed_references: int = Field(gt=0)


class GlobalSignatureSpec(BaseModel):
    """One curated runtime-global library signature (``libraries.signatures``).

    *name* is the canonical package name reported on a match; *global_path*
    the dot-separated window-global chain to read (a segment ending in ``()``
    is called before the walk continues); *version_parts* the accessors from
    that global to the version — one part is the version string itself,
    several compose as ``<part>.<part>...`` from numeric values.
    """

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    global_path: str = Field(min_length=1)
    version_parts: list[str] = Field(min_length=1)


class LibrariesEngine(BaseModel):
    """Curated JS library fingerprint knowledge (``libraries``).

    Maintainer-curated data: the name aliases folded onto canonical npm
    packages, the runtime-global version signatures the in-browser probe
    reads, and the high-value self-hosted filename names.  The generic
    CDN/banner grammar stays in code (:mod:`wess.core.scanner.libraries`).
    """

    model_config = ConfigDict(extra="forbid")

    aliases: dict[str, str]
    signatures: list[GlobalSignatureSpec] = Field(min_length=1)
    filename_extra_names: list[str]


class RiskMapping(BaseModel):
    """Finding type -> human risk description, one field per known type (``risk_mapping``).

    Values come only from the ``risk_mapping`` section of
    ``wess/config/engine.yaml``; ``default`` is the wording for a finding
    type the section does not name, so a new scanner never reports an empty
    risk.  Maintainer-managed report wording, never merged with the user
    config: a ``--config`` file cannot reword findings and ``show-config``
    does not print it.
    """

    model_config = ConfigDict(extra="forbid")

    secret_key: str = Field(min_length=1)
    secret_value: str = Field(min_length=1)
    secret_placeholder: str = Field(min_length=1)
    vuln_header: str = Field(min_length=1)
    vuln_path: str = Field(min_length=1)
    cve_match: str = Field(min_length=1)
    storage_secret: str = Field(min_length=1)
    cookie_flags: str = Field(min_length=1)
    service_worker: str = Field(min_length=1)
    push_subscription: str = Field(min_length=1)
    token_analysis: str = Field(min_length=1)
    storage_quota: str = Field(min_length=1)
    beacon_exposure: str = Field(min_length=1)
    cross_tab_leak: str = Field(min_length=1)
    wildcard_postmessage: str = Field(min_length=1)
    url_secret: str = Field(min_length=1)
    default: str = Field(min_length=1)

    def describe(self, finding_type: str) -> str:
        """Return the description for *finding_type*, or ``default`` if unknown."""
        return getattr(self, finding_type, self.default)


class NvdFeedSettings(BaseModel):
    """NVD feed endpoint and pacing (``cache.sync.nvd``).

    Declares the fields and their ranges; the shipped values live only in
    ``wess/config/engine.yaml`` under ``cache.sync.nvd``.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    base_url: str = Field(min_length=1)
    page_size: int = Field(gt=0)

    # Sleep between pages (seconds).  NVD: 5 req / rolling 30 s unauthenticated, 50 / 30 s with key.
    sleep_no_key_seconds: float = Field(ge=0)
    sleep_with_key_seconds: float = Field(ge=0)


class GithubFeedSettings(BaseModel):
    """GitHub Advisory feed endpoint and pacing (``cache.sync.github``).

    Declares the fields and their ranges; the shipped values live only in
    ``wess/config/engine.yaml`` under ``cache.sync.github``.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    base_url: str = Field(min_length=1)
    page_size: int = Field(gt=0)

    # Sleep between pages (seconds): the unauthenticated quota is 60 req/h per IP.
    sleep_seconds: float = Field(ge=0)


class OsvFeedSettings(BaseModel):
    """OSV dump-bucket endpoint and pacing (``cache.sync.osv``).

    Declares the fields and their ranges; the shipped values live only in
    ``wess/config/engine.yaml`` under ``cache.sync.osv``.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    base_url: str = Field(min_length=1)

    # Sleep between ecosystem-dump downloads (each dump is a large file).
    sleep_seconds: float = Field(ge=0)


class SyncFeedSettings(BaseModel):
    """Feed endpoints and rate-limit/retry tuning for :class:`wess.db.sync.CveSync` (``cache.sync``).

    Values come only from the ``cache.sync`` section of
    ``wess/config/engine.yaml``; every field is required.  Maintainer-managed
    feed data: no ``--config`` layer or CLI flag can reach it.

    Each feed's endpoint, page size and inter-page sleep live in its own
    subsection (:class:`NvdFeedSettings`, :class:`GithubFeedSettings`,
    :class:`OsvFeedSettings`); the retry schedules are shared.  ``backoff_*``
    covers rate-limit and server-side responses (429, 5xx and GitHub's
    quota-signal 403); ``retry_*`` covers connection errors and timeouts.
    Ranges are enforced here so a bad value is rejected when the engine config
    loads — a page size of 0 would spin forever.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    #: Per-feed subsections: endpoint, page size and inter-page sleep.
    nvd: NvdFeedSettings
    github: GithubFeedSettings
    osv: OsvFeedSettings

    backoff_base_seconds: float = Field(ge=0)
    backoff_max_retries: int = Field(ge=0)

    # Retry policy for transient failures (connection errors, timeouts).
    retry_max: int = Field(ge=0)
    retry_base_delay_seconds: float = Field(ge=0)


class CacheEngine(BaseModel):
    """CVE cache location and feed tuning (``cache``).

    Values come only from the ``cache`` section of ``wess/config/engine.yaml``
    (every field is required).  Maintainer-managed engine data: a ``--config``
    file or CLI flag cannot reach these values and ``wess show-config`` does
    not print them.  ``wess sync-cache`` and the scan's offline CVE lookup
    read them from the engine config.
    """

    model_config = ConfigDict(extra="forbid")

    db_path: Path
    nvd_api_key: str
    sync_timeout_seconds: int = Field(gt=0)

    #: Nested section: :class:`SyncFeedSettings` declares the fields and their
    #: ranges, the values come only from ``cache.sync``.
    sync: SyncFeedSettings

    @field_validator("db_path")
    @classmethod
    def _expand_db_path(cls, value: Path) -> Path:
        """Resolve ``~`` so scan and sync always open the same file."""
        return value.expanduser()


class EngineConfig(BaseModel):
    """The engine-only config: bounds, name lists, secret-detection patterns, confidence band labels and curated knowledge.

    Values come only from ``wess/config/engine.yaml``, loaded by
    :func:`wess.config.loading.load_engine_config`.  Never merged with the
    user config: :attr:`AppConfig.engine` is not a ``ScanConfig`` field, so a
    user ``--config`` file or CLI flag cannot reach these values, and
    ``wess show-config`` does not print them.  Every field is required.
    """

    model_config = ConfigDict(extra="forbid")

    secrets: SecretPatterns
    probe_limits: ProbeLimits
    posture: PostureEngine
    network: NetworkEngine
    sync: SyncEngine
    cache: CacheEngine
    libraries: LibrariesEngine
    risk_mapping: RiskMapping
    #: Label -> floor: the band table the human-facing reports (console,
    #: HTML) render each finding's confidence score as.  The float score
    #: stays the source of truth — ranking, dedup and ``--min-confidence``
    #: compare scores, and CSV/JSON carry them.  Mapping order in the file
    #: is irrelevant: bands match by floor, highest first (see
    #: :func:`wess.core.report.confidence_label`).
    confidence_bands: dict[str, float]

    @field_validator("confidence_bands")
    @classmethod
    def _validate_confidence_bands(cls, bands: dict[str, float]) -> dict[str, float]:
        """Bands are non-empty, labelled, uniquely floored, and within 0.0-1.0."""
        if not bands:
            raise ValueError("must name at least one band")
        for label, floor in bands.items():
            if not label.strip():
                raise ValueError(f"band label {label!r} must not be blank")
            if not 0.0 <= floor <= 1.0:
                raise ValueError(f"floor for band {label!r} must be within 0.0-1.0, got {floor}")
        floors = list(bands.values())
        if len(set(floors)) != len(floors):
            raise ValueError("band floors must be unique")
        return bands


class AppConfig(BaseModel):
    """The one config object the application loads: user config + engine config.

    Composed by the CLI (``wess.cli.app``) from
    :func:`wess.config.loading.load_config` and
    :func:`wess.config.loading.load_engine_config` — the layers load
    separately so the CLI can render each one's errors its own way.
    ``scan`` is the user-facing contract (``default.yaml`` < ``--config``
    file < CLI overrides,
    printed by ``show-config``); ``engine`` is maintainer-managed data from
    ``engine.yaml``, isolated from the user layers.  Components receive the
    section they need (``config.scan.storage`` / ``config.engine.probe_limits``).
    """

    model_config = ConfigDict(extra="forbid")

    scan: ScanConfig
    engine: EngineConfig
