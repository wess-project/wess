"""User-facing configuration models: the declared fields of ``default.yaml``.

Every model here is reachable by a user — through ``default.yaml``, a
``--config`` layer, or a CLI flag — so every field is required,
``extra="forbid"`` applies everywhere, and the validators reject out-of-range
values from whatever source they came (file, CLI flag, direct construction).
The models declare fields, types and constraint ranges only, never values:
shipped values live in ``wess/config/default.yaml`` (the user config), read
through :mod:`wess.config.defaults`.

The engine-only half — bounds, matchers and curated knowledge from the
engine config (``wess/config/engine/``) — lives in :mod:`wess.config.engine_models` and is
deliberately NOT :class:`SectionModel` subclasses, so a user ``--config``
layer can never reach them.  The closed name sets the validators enforce
live in :mod:`wess.config.vocabulary`.

The models live in the config package so no layer has to import
configuration from another layer's package (``wess.core`` and ``wess.db``
never import from ``wess.cli``, and vice versa).

Whole-config validation and the merge/loading layer live in
:mod:`wess.config.loading`, on top of :func:`wess.config.defaults.validate_data`;
every section model declares its shipped section through :class:`SectionModel`,
and the one loading path for callers — CLI and library alike — is
:func:`wess.config.loading.load_config`: components receive their section from
the loaded :class:`ScanConfig` (attribute access or
:meth:`ScanConfig.section`), never a second read of the shipped file.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any, ClassVar, Self
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator

from wess.config.defaults import ConfigError, default_section_model
from wess.config.vocabulary import CVE_SOURCES, FAIL_ON_CHOICES, OUTPUT_FORMATS, SEVERITY_LEVELS, STORAGE_SURFACES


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

    #: The CI gate: ``none`` (the default) disables it; a severity level
    #: makes the scan exit 1 when the reported findings include one at or
    #: above that level.  Flag: ``scan --fail-on``.
    fail_on: str

    #: ``true`` resolves CVE findings from the local cache populated by
    #: ``wess sync-cache``; ``false`` (the default) queries the live feeds
    #: (NVD, GitHub Advisory, OSV) for every fingerprinted product and
    #: inventoried library.  Flag: ``scan --offline``.
    offline: bool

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

    @field_validator("fail_on")
    @classmethod
    def _validate_fail_on(cls, value: str) -> str:
        if value not in FAIL_ON_CHOICES:
            raise ValueError(f"must be one of {', '.join(FAIL_ON_CHOICES)}, got: {value!r}")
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
    ``--config`` file can set them.  The one option that stays per-run only
    (``--verbose``) has no field here because it is meaningless outside a
    single invocation.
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

    #: Browser viewport in px — the rendering half of the browser identity
    #: (``user_agent``, ``headless``).
    viewport_width: int = Field(gt=0)
    viewport_height: int = Field(gt=0)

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
