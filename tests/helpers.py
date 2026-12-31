"""Shared test helpers: factories, payload constants, and the cross-file
infrastructure several test modules need.

Fixtures live in ``conftest.py``; API payload builders in ``builders.py``.
Import explicitly (``from helpers import make_finding``) — this module is the
single source of truth, so defaults can never drift between files again.
"""

from __future__ import annotations

import base64
import json
from typing import Any

import httpx
from rich.console import Console

from wess.config.defaults import engine_section_model
from wess.config.engine_models import FindingScoring, SecretPatterns, SyncFeedSettings
from wess.config.loading import load_engine_config
from wess.config.user_models import StorageConfig
from wess.core.cve import CveDetail
from wess.core.findings import Finding
from wess.core.network import NetworkRecord
from wess.core.scanner.secret_match import RawFinding
from wess.core.scanner.storage import SetCookieObservations, audit_cookies
from wess.db.models import CveDatabase
from wess.db.sync import CveSync

#: Shipped engine config; the sync/probe wiring tests inject its caps and bounds.
ENGINE_CONFIG = load_engine_config()
SYNC_CAP = ENGINE_CONFIG.sync.max_feed_references

# ---------------------------------------------------------------------------
# Secret / JWT payload constants
# ---------------------------------------------------------------------------

#: 40 distinct-ish chars: Shannon entropy ~4.82 > the shipped 4.0 threshold.
HIGH_ENTROPY = "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0"
#: Matches the shipped AKIA value pattern; entropy ~3.35 < 4.0 (no entropy
#: tier).  Not the shipped AWS example key — that exact value is a
#: placeholder (secrets.placeholder_patterns) and would be demoted.
AKIA = "AKIATESTKEYFORUNITTEST"
#: Known-format secret; base64/percent/JSON wrappers exercise the normalization views.
ENCODED_SECRET = "sk-Zx9Qw7Er4Ty6Ui8Op2As1Df5Gh3Jk9Lz"  # nosec B105 # gitleaks:allow


def b64url(obj: Any) -> str:
    """Base64url without padding — the JWT segment encoding."""
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


#: JWT canaries mirroring the node-side tests: unsigned, expired, sensitive
#: claims, and a clean (signed, future exp) token that must stay silent.
NONE_TOKEN = b64url({"alg": "none", "typ": "JWT"}) + "." + b64url({"sub": "1234567890"}) + "."
EXPIRED_TOKEN = b64url({"alg": "HS256", "typ": "JWT"}) + "." + b64url({"sub": "123", "exp": 1600000000}) + ".c2ln"
#: The ``password`` claim value is routed through a variable because
#: bandit's B105 — documented as noisy — flags any string literal next
#: to a password-like dict key; the claim is deliberate fixture data.
CLAIM_VALUE = "y"
SENSITIVE_TOKEN = (
    b64url({"alg": "HS256", "typ": "JWT"}) + "." + b64url({"sub": "123", "api_key": "x", "password": CLAIM_VALUE}) + ".c2ln"
)
CLEAN_TOKEN = b64url({"alg": "HS256", "typ": "JWT"}) + "." + b64url({"sub": "123", "exp": 4102444800}) + ".c2ln"


# ---------------------------------------------------------------------------
# Factories
# ---------------------------------------------------------------------------


def make_finding(
    finding_type: str = "secret_value",
    severity: str = "high",
    confidence: float = 0.9,
    location: str = "window.apiKey",
    detail: str = "Matched pattern: AWS Access Key",
    value_preview: str = "AKIAIOSFODNN7EXAMPLE",
    matched_pattern: str = r"AKIA[A-Z0-9]{16}",
    source: str = "js_walk",
    risk: str = "A live secret value was exposed in the page's JS object graph.",
    references: tuple[str, ...] = (),
    cve: CveDetail | None = None,
    third_party: bool = False,
) -> Finding:
    """One ``Finding`` with report-renderer defaults; every field overridable."""
    return Finding(
        finding_type=finding_type,
        severity=severity,
        confidence=confidence,
        location=location,
        detail=detail,
        value_preview=value_preview,
        matched_pattern=matched_pattern,
        source=source,
        risk=risk,
        references=references,
        cve=cve,
        third_party=third_party,
    )


def make_record(**overrides: Any) -> NetworkRecord:
    """One ``NetworkRecord`` with neutral defaults; every field overridable."""
    fields: dict[str, Any] = {
        "request_id": "req-0001",
        "method": "GET",
        "url": "http://example.com/",
        "resource_type": "document",
        "request_headers": {},
        "request_body_preview": "",
        "response_status": 200,
        "response_headers": {},
        "response_header_list": [],
        "response_body_preview": "",
        "timestamp_ms": 0.0,
        "initiator_type": "parser",
    }
    fields.update(overrides)
    return NetworkRecord(**fields)


def make_console() -> Console:
    """A recording console (``export_text`` for assertions)."""
    return Console(record=True, file=None)


def make_secrets(**overrides: Any) -> SecretPatterns:
    """The shipped secret patterns with *overrides* deep-applied."""
    return engine_section_model("secrets", SecretPatterns, overrides=overrides)


def make_storage(**overrides: Any) -> StorageConfig:
    """The shipped storage config with *overrides* applied."""
    return StorageConfig._from_default_config(overrides)


def cookie(name: str, value: str, **flags: Any) -> dict[str, Any]:
    """One Playwright ``context.cookies()`` entry with sane Chromium defaults."""
    return {"name": name, "value": value, "domain": ".example.com", "path": "/", "sameSite": "Lax", **flags}


def audit(
    cookies: list[dict[str, Any]],
    *,
    js_names: list[str] | None = None,
    server_set: list[str] | None = None,
    samesite_absent: list[str] | None = None,
    url: str = "http://example.com",
    storage_cfg: StorageConfig | None = None,
    secret_cfg: SecretPatterns | None = None,
    now: float | None = None,
    scoring: FindingScoring | None = None,
) -> list[RawFinding]:
    """Run the cookie audit; by default the script view sees every cookie (nothing is HttpOnly)."""
    names = js_names if js_names is not None else [str(c.get("name", "")) for c in cookies]
    observations = SetCookieObservations(seen=frozenset(server_set or ()), samesite_absent=frozenset(samesite_absent or ()))
    return audit_cookies(
        cookies,
        names,
        observations,
        url,
        storage_cfg or make_storage(),
        secret_cfg or make_secrets(),
        now,
        scoring=scoring or ENGINE_CONFIG.finding_scoring,
    )


# ---------------------------------------------------------------------------
# CVE-sync infrastructure
# ---------------------------------------------------------------------------


def make_sync(
    db: CveDatabase,
    client: httpx.AsyncClient,
    *,
    api_key: str | None = None,
    timeout: float | None = None,
    feed: SyncFeedSettings | None = None,
) -> CveSync:
    """Build a CveSync with everything injected (mirrors the CLI wiring).

    The uninteresting knobs come from the shipped engine config (same
    accessor library code uses); tests override only what they assert on.
    """
    cache = ENGINE_CONFIG.cache
    return CveSync(
        db,
        api_key=cache.nvd_api_key if api_key is None else api_key,
        timeout=timeout if timeout is not None else float(cache.sync_timeout_seconds),
        feed=cache.sync if feed is None else feed,
        client=client,
        sync_engine=ENGINE_CONFIG.sync,
    )


def feed_settings(overrides: dict[str, Any] | None = None) -> SyncFeedSettings:
    """The shipped engine ``cache.sync`` feed settings with *overrides* deep-merged."""
    data = ENGINE_CONFIG.cache.sync.model_dump()
    for key, value in (overrides or {}).items():
        if isinstance(value, dict) and isinstance(data.get(key), dict):
            data[key] = {**data[key], **value}
        else:
            data[key] = value
    return SyncFeedSettings(**data)
