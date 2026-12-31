"""Engine-only configuration models: the declared fields of the shipped
engine config (``wess/config/engine/``).

Maintainer-managed data — operational bounds, name lists, secret-detection
patterns and curated knowledge — that no user ``--config`` layer or CLI flag
can reword.  These models are deliberately NOT ``SectionModel`` subclasses: a
section model's shipped values are a section of ``default.yaml`` (merged with
user layers), whereas engine values are loaded once from the engine config by
:func:`wess.config.loading.load_engine_config` and never merged with the user
config.  ``extra="forbid"`` still applies, and because ``engine`` is not a
``ScanConfig`` field a user config naming an engine key is a hard error
rather than a silent override.

The user-facing half (walker, storage, CLI knobs, the ``default.yaml``
sections) lives in :mod:`wess.config.user_models`; :class:`AppConfig`
composes the two halves.  The models live in the config package so no layer
has to import configuration from another layer's package (``wess.core`` and
``wess.db`` never import from ``wess.cli``, and vice versa).
"""

from __future__ import annotations

import re as _re
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from wess.config.user_models import ScanConfig
from wess.config.vocabulary import SEVERITY_LEVELS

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


# Engine configuration (wess/config/engine/ — maintainer-managed, not user-facing)
# ---------------------------------------------------------------------------


class SecretPatterns(BaseModel):
    """Secret-detection patterns and entropy tuning (``secrets``).

    Maintainer-managed engine data from ``wess/config/engine/``: every
    matcher — the JS object-graph walk, the storage surfaces, the cookie
    audit, the network-token and URL-query passes — is built from these
    values, and no user ``--config`` layer or CLI flag can reword them.

    NOTE: All patterns are evaluated in-browser via JS RegExp.
    They must be JS-compatible: case-insensitivity uses the `(?i)` prefix,
    which both matchers strip into the JS `i` flag; avoid Python-only
    syntax like `(?P<name>)`.

    ``placeholder_patterns`` is the guard: a value (or decoded view) that
    exactly matches one is a vendor-documented dummy — reported as
    ``secret_placeholder`` (info, 0.3) instead of firing the value or
    entropy tiers.

    ``preview_limit`` is the value-preview cap: only that many leading
    characters of a matched value reach a finding — in both languages.

    ``entropy_strong_margin`` and the two ``*_confidence`` pairs are the
    entropy tiers' scoring policy: a finding at or above
    ``entropy_threshold + entropy_strong_margin`` carries its tier's
    ceiling confidence (the pair's second element), below it the floor.
    """

    model_config = ConfigDict(extra="forbid")

    key_patterns: list[str]
    value_patterns: list[str]
    placeholder_patterns: list[str]
    entropy_threshold: float = Field(gt=0.0, le=8.0)
    entropy_min_length: int = Field(gt=0)
    entropy_strong_margin: float = Field(gt=0.0)
    gated_confidence: tuple[float, float]
    opaque_confidence: tuple[float, float]
    preview_limit: int = Field(gt=0)
    exclusions: list[str]

    @field_validator("key_patterns", "value_patterns", "placeholder_patterns", "exclusions")
    @classmethod
    def _validate_patterns(cls, patterns: list[str], info: Any) -> list[str]:
        for pattern in patterns:
            validate_js_pattern(pattern, info.field_name)
        return patterns

    @model_validator(mode="after")
    def _validate_confidence_pairs(self) -> SecretPatterns:
        for name in ("gated_confidence", "opaque_confidence"):
            floor, ceiling = getattr(self, name)
            if not 0.0 <= floor <= ceiling <= 1.0:
                raise ValueError(f"{name} must be [floor, ceiling] within 0..1, floor <= ceiling")
        return self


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
    header-name→product map for headers whose name — not their value —
    picks the product (``header_products``), the case-insensitive
    sensitive-path regexes a request URL is matched against (``vuln_path``
    findings), the IDOR surface tables a request URL and body are checked
    against (``idor_parameter_names`` / ``idor_path_segment_exclusions`` /
    ``idor_max_reference_length`` — ``idor_reference`` findings), the
    request-header names the secret scan skips
    (``request_header_scan_exclusions``), the body-preview byte cap (a
    response preview truncates at it; a request body is captured whole
    only when it fits), and the Content-Type gating that keeps binary
    types out of text captures — a matching response is recorded as a
    binary placeholder, a matching request body is not captured at all
    (prefixes match the type before any ``;`` parameter; exact matches are
    the whole type).  Maintainer-managed data, not user knobs.
    """

    model_config = ConfigDict(extra="forbid")

    fingerprint_headers: list[str]
    header_products: dict[str, str]
    suspicious_paths: list[str]
    idor_parameter_names: list[str]
    idor_path_segment_exclusions: list[str]
    idor_max_reference_length: int = Field(gt=0)
    request_header_scan_exclusions: list[str]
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
    ``wess/config/engine/risk_mapping.yaml``; ``default`` is the wording for a finding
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
    idor_reference: str = Field(min_length=1)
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
    header_secret: str = Field(min_length=1)
    body_secret: str = Field(min_length=1)
    default: str = Field(min_length=1)

    def describe(self, finding_type: str) -> str:
        """Return the description for *finding_type*, or ``default`` if unknown."""
        return getattr(self, finding_type, self.default)


class FindingScore(BaseModel):
    """Fixed ``(severity, confidence)`` — the scoring policy of a finding type
    whose severity never varies (one ``finding_scoring`` entry).

    *severity* must sit on the canonical scale
    (:data:`wess.config.vocabulary.SEVERITY_LEVELS`); *confidence* is the
    score every finding of the type carries, and it is the number report
    ranking, dedup folding and ``--min-confidence`` compare.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    severity: str
    confidence: float = Field(ge=0.0, le=1.0)

    @field_validator("severity")
    @classmethod
    def _severity_on_canonical_scale(cls, value: str) -> str:
        if value not in SEVERITY_LEVELS:
            raise ValueError(f"severity {value!r} is not one of {', '.join(SEVERITY_LEVELS)}")
        return value


class CveMatchScore(BaseModel):
    """The ``cve_match`` policy: the one fixed confidence whose severity is
    not fixed — every ``cve_match`` finding carries the CVE feed's own
    label, normalised onto the canonical scale by the producer
    (:func:`wess.core.findings.normalize_severity`).  *severity* is always
    ``null``: the table fixes the confidence only.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    severity: None = None
    confidence: float = Field(ge=0.0, le=1.0)


class FindingScoring(BaseModel):
    """Finding type -> fixed scoring policy (``finding_scoring``).

    One field per probe-native finding type — the required-per-type shape
    :class:`RiskMapping` uses for wording, applied to the numbers: a probe
    that stamps a finding type the section does not name fails config load
    instead of shipping an unranked finding.  Both languages consume this
    one table — the Python producers read it through their engines, the JS
    probes receive it as their ``scoring`` option — so a policy cannot
    desynchronise into two copies.  Maintainer-managed engine data: no
    ``--config`` layer can re-score findings.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    vuln_header: FindingScore
    cve_match: CveMatchScore
    #: The low-confidence contextual variant of ``cve_match``: an adjacent
    #: version mention, not a direct match.
    cve_match_adjacent: FindingScore
    vuln_path: FindingScore
    idor_reference: FindingScore
    cookie_flags: FindingScore
    service_worker: FindingScore
    push_subscription: FindingScore
    beacon_exposure: FindingScore
    cross_tab_leak: FindingScore
    wildcard_postmessage: FindingScore
    storage_quota: FindingScore
    #: The CryptoKey-presence ``storage_secret`` the IndexedDB probe
    #: reports; the secret matcher's own ``storage_secret`` scores come
    #: from its value tiers, not this table.
    storage_secret: FindingScore


class NvdFeedSettings(BaseModel):
    """NVD feed endpoint and pacing (``cache.sync.nvd``).

    Declares the fields and their ranges; the shipped values live only in
    ``wess/config/engine/cache.yaml`` under ``cache.sync.nvd``.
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
    ``wess/config/engine/cache.yaml`` under ``cache.sync.github``.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    base_url: str = Field(min_length=1)
    page_size: int = Field(gt=0)

    # Sleep between pages (seconds): the unauthenticated quota is 60 req/h per IP.
    sleep_seconds: float = Field(ge=0)


class OsvFeedSettings(BaseModel):
    """OSV dump-bucket endpoint, query API endpoint and pacing (``cache.sync.osv``).

    Declares the fields and their ranges; the shipped values live only in
    ``wess/config/engine/cache.yaml`` under ``cache.sync.osv``.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    base_url: str = Field(min_length=1)

    #: The OSV query API (``api.osv.dev``) — what an online scan queries per
    #: package (``POST /v1/query``).  Distinct from :attr:`base_url`, the
    #: bulk dump bucket ``wess sync-cache`` downloads.
    api_base_url: str = Field(min_length=1)

    # Sleep between ecosystem-dump downloads (each dump is a large file).
    sleep_seconds: float = Field(ge=0)

    # OSV "details" markdown fallback cap: blocks longer than this are
    # truncated with an ellipsis before they reach the cache.
    details_cap: int = Field(gt=0)


class SyncFeedSettings(BaseModel):
    """Feed endpoints and rate-limit/retry tuning for :class:`wess.db.sync.CveSync` (``cache.sync``).

    Values come only from the ``cache.sync`` section of
    ``wess/config/engine/cache.yaml``; every field is required.  Maintainer-managed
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

    Values come only from the ``cache`` section of ``wess/config/engine/cache.yaml``
    (every field is required).  Maintainer-managed engine data: a ``--config``
    file or CLI flag cannot reach these values and ``wess show-config`` does
    not print them.  ``wess sync-cache``, the scan's offline CVE lookup
    (``--offline``) and the online feed queries of a default scan
    (:mod:`wess.db.online`) read them from the engine config.
    """

    model_config = ConfigDict(extra="forbid")

    db_path: Path
    nvd_api_key: str
    sync_timeout_seconds: int = Field(gt=0)

    #: Per-query deadline for the online scan lookups: each NVD / GitHub
    #: Advisory / OSV query one scan runs is cancelled after this many
    #: seconds and degrades to "no CVE findings" for that query, so a
    #: rate-limited feed never stalls a scan.
    online_query_timeout_seconds: int = Field(gt=0)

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

    Values come only from ``wess/config/engine/``, loaded by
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
    #: Fixed ``(severity, confidence)`` policy per probe-native finding
    #: type: the single scoring table both languages consume
    #: (:class:`FindingScoring`).
    finding_scoring: FindingScoring
    #: Label -> floor: the band table every report format renders each
    #: finding's confidence as.  The float score stays the source of
    #: truth — ranking, dedup and ``--min-confidence`` compare scores.
    #: Mapping order in the file is irrelevant: bands match by floor,
    #: highest first (see :func:`wess.core.report.confidence_label`).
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
    the engine config, isolated from the user layers.  Components receive the
    section they need (``config.scan.storage`` / ``config.engine.probe_limits``).
    """

    model_config = ConfigDict(extra="forbid")

    scan: ScanConfig
    engine: EngineConfig
