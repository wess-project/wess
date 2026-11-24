"""Configuration models and loading.

Pydantic v2 models for the scan configuration, YAML loading with
sensible defaults, and JS-constructibility validation of secret
patterns (patterns run in the browser's JS engine, so Python-only
regex syntax must be rejected at config-load time).
"""

from __future__ import annotations

import re as _re
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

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

    key_patterns: list[str] = [r"(?i)(password|passwd|pwd|api[_-]?key|secret|token|auth)"]
    value_patterns: list[str] = [
        r"-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH) )?PRIVATE KEY-----",
        r"(?i)aws_access_key_id\s*[:=]\s*['\"]?[A-Z0-9]{20}",
        r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40}",
        r"sk-[A-Za-z0-9]{32,}",  # OpenAI-style
        r"ghp_[A-Za-z0-9]{36}",  # GitHub PAT
        r"AKIA[A-Z0-9]{16}",  # AWS access key ID
    ]
    entropy_threshold: float = Field(default=4.0, gt=0.0, le=8.0)
    entropy_min_length: int = Field(default=16, gt=0)
    exclusions: list[str] = []

    @field_validator("key_patterns", "value_patterns", "exclusions")
    @classmethod
    def _validate_patterns(cls, patterns: list[str], info: Any) -> list[str]:
        for pattern in patterns:
            validate_js_pattern(pattern, info.field_name)
        return patterns


class NetworkConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fingerprint_headers: list[str] = ["Server", "X-Powered-By", "X-AspNet-Version"]
    suspicious_paths: list[str] = [
        r"/\.env",
        r"/\.git",
        r"/admin",
        r"/wp-admin",
        r"/config\.php",
        r"/phpmyadmin",
        r"/actuator",
        r"/swagger",
        r"/debug",
    ]
    capture_body_preview_bytes: int = Field(default=4096, gt=0)


class WalkerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_depth: int = Field(default=8, gt=0, le=32)
    max_properties_per_level: int = Field(default=500, gt=0)
    skip_prototypes: bool = True
    follow_iframes: bool = True
    follow_shadow_dom: bool = True


class ScanConfig(BaseModel):
    """Top-level scan configuration."""

    model_config = ConfigDict(extra="forbid")

    target_url: str
    timeout_seconds: int = Field(default=30, gt=0)
    request_delay_ms: int = Field(default=500, ge=0)
    headless: bool = True
    active: bool = False
    output_dir: Path = Path("./reports")
    user_agent: str = "Wess-Audit-Tool/0.1 (+https://github.com/example/wess)"
    secrets: SecretPatterns = SecretPatterns()
    network: NetworkConfig = NetworkConfig()
    walker: WalkerConfig = WalkerConfig()


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------


class ConfigError(Exception):
    """Raised for any configuration problem (missing file, bad YAML, validation)."""


def load_config(path: Path | None, overrides: dict[str, Any] | None = None) -> ScanConfig:
    """Load config from a YAML file (if given) and merge CLI overrides.

    A missing file is a hard error only when a path was explicitly given;
    with ``path=None`` the built-in defaults are used.
    """
    data: dict[str, Any] = {}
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
        data = raw
    if overrides:
        for key, value in overrides.items():
            if value is not None:
                data[key] = value
    if "target_url" not in data:
        # Placeholder for show-config (which has no URL argument); scan always
        # supplies target_url via overrides.
        data["target_url"] = "https://example.com"
    try:
        return ScanConfig.model_validate(data)
    except Exception as e:  # pydantic.ValidationError and ValueError from validators
        raise ConfigError(f"Config validation failed: {e}") from e


def config_to_yaml(config: ScanConfig) -> str:
    """Serialize a ScanConfig back to YAML (for ``wess show-config``)."""
    return yaml.safe_dump(config.model_dump(mode="json"), sort_keys=False, default_flow_style=False)
