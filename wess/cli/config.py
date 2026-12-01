"""Configuration models and loading.

Pydantic v2 models for the scan configuration, YAML loading, and
JS-constructibility validation of secret patterns (patterns run in the
browser's JS engine, so Python-only regex syntax must be rejected at
config-load time).

``wess/config/default.yaml`` is the single source of truth for all
default values. It is loaded at startup and validated: a missing file
or a missing/unknown field (top-level or nested) is a hard error.

``validate_config()`` checks every configuration value against its
constraints (types, ranges, pattern syntax) and returns all violations
at once; the ``scan`` command uses it to reject an invalid configuration
before any scan work starts.
"""

from __future__ import annotations

import re as _re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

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
    p = pattern
    if p.startswith("(?i)"):
        p = p[4:]
    if _PYTHON_NAMED_GROUP.search(p):
        raise ValueError(
            f"Pattern in '{field}' uses Python-only named groups (?P<name>). "
            f"Use JS-compatible syntax instead: (?<name>...)."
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
# Config models
# ---------------------------------------------------------------------------


class SecretPatterns(BaseModel):
    """Secret detection patterns.

    NOTE: All patterns are evaluated in-browser via JS RegExp.
    They must be JS-compatible: use the `i` flag (not `(?i)`), avoid
    Python-only syntax like `(?P<name>)`.
    """

    model_config = ConfigDict(extra="forbid")

    key_patterns: list[str] = Field(default_factory=list)  # sentinel: real value in default.yaml
    value_patterns: list[str] = Field(default_factory=list)  # sentinel: real value in default.yaml
    entropy_threshold: float = Field(default=0.1, gt=0.0, le=8.0)  # sentinel: real value in default.yaml
    entropy_min_length: int = Field(default=1, gt=0)  # sentinel: real value in default.yaml
    exclusions: list[str] = Field(default_factory=list)  # sentinel: real value in default.yaml

    @field_validator("key_patterns", "value_patterns", "exclusions")
    @classmethod
    def _validate_patterns(cls, patterns: list[str], info: Any) -> list[str]:
        for pattern in patterns:
            validate_js_pattern(pattern, info.field_name)
        return patterns


class NetworkConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fingerprint_headers: list[str] = Field(default_factory=list)  # sentinel: real value in default.yaml
    suspicious_paths: list[str] = Field(default_factory=list)  # sentinel: real value in default.yaml
    capture_body_preview_bytes: int = Field(default=1, gt=0)  # sentinel: real value in default.yaml


class WalkerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_depth: int = Field(default=1, gt=0, le=32)  # sentinel: real value in default.yaml
    max_properties_per_level: int = Field(default=1, gt=0)  # sentinel: real value in default.yaml
    skip_prototypes: bool = False  # sentinel: real value in default.yaml
    follow_iframes: bool = False  # sentinel: real value in default.yaml
    follow_shadow_dom: bool = False  # sentinel: real value in default.yaml


class CacheConfig(BaseModel):
    """CVE cache settings (v0.2)."""

    model_config = ConfigDict(extra="forbid")

    db_path: Path = Path("./DO_NOT_USE")  # sentinel: real value in default.yaml
    nvd_api_key: str = ""
    sync_timeout_seconds: int = Field(default=1, gt=0)  # sentinel: real value in default.yaml

    @field_validator("db_path")
    @classmethod
    def _expand_db_path(cls, value: Path) -> Path:
        """Resolve ``~`` so scan and sync always open the same file."""
        return value.expanduser()


class ScanConfig(BaseModel):
    """Top-level scan configuration."""

    model_config = ConfigDict(extra="forbid")

    target_url: str
    timeout_seconds: int = Field(default=1, gt=0)  # sentinel: real value in default.yaml

    @field_validator("target_url")
    @classmethod
    def _validate_target_url(cls, url: str) -> str:
        # Empty is allowed: the shipped default.yaml ships target_url: "" and
        # load_config() synthesizes a placeholder before validating.
        if not url:
            return url
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"must be an absolute http(s) URL, got: {url!r}")
        return url

    request_delay_ms: int = Field(default=1, ge=0)  # sentinel: real value in default.yaml
    headless: bool = False  # sentinel: real value in default.yaml
    active: bool = True  # sentinel: real value in default.yaml
    output_dir: Path = Path("./DO_NOT_USE")  # sentinel: real value in default.yaml
    user_agent: str = Field(default="DO_NOT_USE", min_length=1)  # sentinel: real value in default.yaml
    secrets: SecretPatterns = SecretPatterns()  # sentinel: real value in default.yaml
    network: NetworkConfig = NetworkConfig()  # sentinel: real value in default.yaml
    walker: WalkerConfig = WalkerConfig()  # sentinel: real value in default.yaml
    cache: CacheConfig = CacheConfig()  # sentinel: real value in default.yaml


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------


class ConfigError(Exception):
    """Raised for any configuration problem (missing file, bad YAML, validation)."""


#: Shipped default configuration; this file is the single source of truth
#: for default values.
DEFAULT_CONFIG_PATH = Path(__file__).parent.parent / "config" / "default.yaml"


def _check_section(yaml_section: dict[str, Any], model_cls: type[BaseModel], name: str) -> None:
    """Verify a nested section has exactly the model's fields (no drift)."""
    model_fields = set(model_cls.model_fields)
    yaml_fields = set(yaml_section)
    unknown = sorted(yaml_fields - model_fields)
    missing = sorted(model_fields - yaml_fields)
    if unknown:
        raise ConfigError(f"Default config section '{name}' has unknown fields: {', '.join(unknown)}")
    if missing:
        raise ConfigError(f"Default config section '{name}' is missing mandatory fields: {', '.join(missing)}")


def _load_default_config() -> dict[str, Any]:
    """Parse the shipped default config file and verify all mandatory fields.

    Every field present in ``default.yaml`` (including nested ones) is
    mandatory: a missing file, a missing field, or a field that no longer
    exists in the model is a startup error.
    """
    try:
        raw = yaml.safe_load(DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ConfigError(f"Default config file not found: {DEFAULT_CONFIG_PATH}") from None
    except yaml.YAMLError as e:
        raise ConfigError(f"Invalid YAML in {DEFAULT_CONFIG_PATH}: {e}") from e
    if not isinstance(raw, dict):
        raise ConfigError(f"Default config root must be a mapping, got {type(raw).__name__}")

    # Top-level field check.
    _check_section(raw, ScanConfig, "root")

    # Nested section field checks.
    for section, model_cls in (
        ("secrets", SecretPatterns),
        ("network", NetworkConfig),
        ("walker", WalkerConfig),
        ("cache", CacheConfig),
    ):
        yaml_section = raw.get(section)
        if not isinstance(yaml_section, dict):
            raise ConfigError(
                f"Default config section '{section}' must be a mapping, got {type(yaml_section).__name__}"
            )
        _check_section(yaml_section, model_cls, section)

    # Full validation (types, ranges, JS pattern syntax).
    try:
        ScanConfig.model_validate(raw)
    except Exception as e:  # pydantic.ValidationError
        raise ConfigError(f"Default config {DEFAULT_CONFIG_PATH} failed validation: {e}") from e

    return raw


def merge_config_data(path: Path | None, overrides: dict[str, Any] | None) -> dict[str, Any]:
    """Merge shipped defaults, an optional YAML file, and CLI overrides.

    Precedence (low to high): ``wess/config/default.yaml`` < file at
    ``path`` (when given) < ``overrides`` (CLI flags). A missing file is a
    hard error only when a path was explicitly given.
    """
    data = _load_default_config()
    if path is not None:
        if not path.is_file():
            raise ConfigError(f"Config file not found: {path}")
        try:
            raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as e:
            raise ConfigError(f"Invalid YAML in {path}: {e}") from e
        if raw is None:
            raw = {}
        if not isinstance(raw, dict):
            raise ConfigError(f"Config root must be a mapping, got {type(raw).__name__}")
        data = {**data, **raw}
    if overrides:
        for key, value in overrides.items():
            if value is not None:
                data[key] = value
    return data


def validate_config(data: dict[str, Any]) -> list[str]:
    """Validate every configuration value against its constraints.

    Checks the full merged configuration (defaults + file + overrides) and
    returns a list of human-readable violation messages — one per
    constraint violation, covering types, ranges, and pattern syntax.
    An empty list means the configuration is valid.
    """
    try:
        ScanConfig.model_validate(data)
    except Exception as e:  # pydantic.ValidationError and ValueError from validators
        if not isinstance(e, ValidationError):
            return [str(e)]
        violations: list[str] = []
        for err in e.errors():
            field = ".".join(str(part) for part in err["loc"])
            msg = err["msg"]
            if err["type"] == "value_error":
                msg = str(err.get("ctx", {}).get("error", msg))
            violations.append(f"{field}: {msg}")
        return violations
    return []


def load_config(path: Path | None, overrides: dict[str, Any] | None = None) -> ScanConfig:
    """Load config from the shipped defaults, an optional YAML file, and CLI overrides.

    Precedence (low to high): ``wess/config/default.yaml`` < file at
    ``path`` (when given) < ``overrides`` (CLI flags). A missing file is a
    hard error only when a path was explicitly given.
    """
    data = merge_config_data(path, overrides)
    if not data.get("target_url"):
        # Placeholder for show-config (which has no URL argument); scan always
        # supplies target_url via overrides.
        data["target_url"] = "https://example.com"
    violations = validate_config(data)
    if violations:
        raise ConfigError("Config validation failed:\n  - " + "\n  - ".join(violations))
    return ScanConfig.model_validate(data)


def config_to_yaml(config: ScanConfig) -> str:
    """Serialize a ScanConfig back to YAML (for ``wess show-config``)."""
    return yaml.safe_dump(config.model_dump(mode="json"), sort_keys=False, default_flow_style=False)
