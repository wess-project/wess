"""Python-side secret matching for data that never enters the page.

The JS walker matches inside the browser (``secret_matcher.js``, spliced by
:mod:`wess.core.walker`); the cookie audit reads data Playwright hands to
Python (``context.cookies()``), so it needs the same engine here.  This
module is that engine: a direct Python mirror of ``secret_matcher.js`` —
identical ``(?i)``-flag handling, tiers, severities, confidences, detail
wording, normalization views, and the ``preview_limit`` preview policy — so a
secret matches alike wherever it sits.  (Pattern syntax is validated as
JS-compatible at config load; a pattern Python's ``re`` still cannot
compile is skipped with a debug log rather than failing the audit,
mirroring the matcher's in-browser skip.  ``analyze_jwt`` mirrors ``analyzeJwt`` the same way.)
"""

from __future__ import annotations

import base64
import json
import math
import re
import time
from dataclasses import dataclass
from itertools import islice
from typing import Any, NoReturn, TypedDict
from urllib.parse import unquote

from wess.config.engine_models import SecretPatterns
from wess.utils.logging import get_logger

log = get_logger("secret_match")

# Hard caps on the decode-before-match normalization — engine constants,
# not config knobs; mirrors ``secret_matcher.js``.
MAX_VIEWS = 12
MAX_DECODE_ROUNDS = 3
MAX_JSON_LEAVES = 64
JSON_LEAF_DEPTH = 3

#: Token shape for the opaque entropy tier: alphanumerics plus the base64
#: alphabet and ``_+=-``.  Prose, URLs, and user agents carry spaces or
#: punctuation, so they stay out of the tier.
_TOKEN_SHAPE = re.compile(r"[A-Za-z0-9_+/=-]+")

#: JWT shape for token analysis: three dot-separated base64url segments,
#: the signature segment allowed empty (an alg=none token ends with a bare
#: dot).  Mirrors ``secret_matcher.js``.
_JWT_SHAPE = re.compile(r"[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")

#: Cap on JWT candidates scanned per analyzed value — mirrors
#: ``MAX_JWT_CANDIDATES`` in ``secret_matcher.js``.
MAX_JWT_CANDIDATES = 32

# A percent escape that is not ``%XX`` — mirrors the JS decodeURIComponent
# throw, which invalidates the whole string.
_BAD_PERCENT_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})")

_B64_STANDARD = re.compile(r"([A-Za-z0-9+/]+)={0,2}")
_B64_URLSAFE = re.compile(r"([A-Za-z0-9_-]+)={0,2}")


def patterns_payload(secrets: SecretPatterns) -> dict[str, Any]:
    """The browser-IPC wire format ``buildMatcher()`` in ``secret_matcher.js``
    consumes: the walker and the storage probes serialize a ``SecretPatterns``
    into this dict and pass it into the spliced matcher.
    """
    return {
        "keyPatterns": list(secrets.key_patterns),
        "valuePatterns": list(secrets.value_patterns),
        "placeholderPatterns": list(secrets.placeholder_patterns),
        "exclusions": list(secrets.exclusions),
        "entropyThreshold": secrets.entropy_threshold,
        "entropyMinLength": secrets.entropy_min_length,
        "entropyStrongMargin": secrets.entropy_strong_margin,
        "gatedConfidence": list(secrets.gated_confidence),
        "opaqueConfidence": list(secrets.opaque_confidence),
        "previewLimit": secrets.preview_limit,
    }


class RawFinding(TypedDict, total=False):
    """The browser→Python wire shape of one finding.

    The walker and the storage probes emit these dicts (eight keys); the
    Python-side adapter
    (:class:`~wess.core.scanner.adapter.SecretScanner`) consumes them and
    turns each entry into a :class:`~wess.core.findings.Finding`.

    ``total=False`` mirrors the runtime contract: malformed entries
    (missing keys, wrong types) are skipped by the adapters rather than
    rejected at the boundary, so a partially-formed dict is a valid value
    here.
    """

    finding_type: str
    severity: str
    confidence: float
    location: str
    detail: str
    value_preview: str
    matched_pattern: str
    source: str


def _is_textual(text: str) -> bool:
    """Whether every char is text-like: no C0 controls (tab/CR/LF excepted)
    and no DEL, mirroring the JS ``isTextual`` check."""
    return all((ord(char) >= 0x20 or char in "\t\n\r") and ord(char) != 0x7F for char in text)


def _percent_decode(view: str) -> str | None:
    """Percent-decode one view, or None.

    Mirrors the JS decodeURIComponent throw semantics: any malformed escape
    invalidates the whole string (pre-validated here, because
    :func:`~urllib.parse.unquote` silently passes bad escapes through).
    ``+`` is not treated as a space, like in the JS engine.
    """
    if "%" not in view:
        return None
    if _BAD_PERCENT_ESCAPE.search(view):
        return None
    try:
        decoded = unquote(view, errors="strict")
    except UnicodeDecodeError:
        return None
    return decoded if decoded != view else None


def _reject_json_constant(name: str) -> NoReturn:
    """parse_constant hook: NaN/Infinity are not JSON — reject them so
    Python's json.loads mirrors JSON.parse's throw."""
    raise ValueError(name)


def _collect_json_leaves(node: object) -> list[str]:
    """Bounded leaf walk over a parsed JSON object/array: strings only, at
    most MAX_JSON_LEAVES of them, at most JSON_LEAF_DEPTH levels below the
    root.  Dict insertion order matches JS Object.keys order."""
    leaves: list[str] = []

    def walk(value: object, depth: int) -> None:
        if len(leaves) >= MAX_JSON_LEAVES or depth > JSON_LEAF_DEPTH:
            return
        if isinstance(value, str):
            leaves.append(value)
            return
        if isinstance(value, list):
            for item in value:
                walk(item, depth + 1)
            return
        if isinstance(value, dict):
            for key in value:
                walk(value[key], depth + 1)

    walk(node, 0)
    return leaves


def _json_views(view: str) -> list[str]:
    """JSON views of one string: a quoted JSON string parses to a single
    view; an object/array contributes its leaves.  Numbers, booleans, and
    null parse to nothing."""
    if not view or view[0] not in '{["':
        return []
    try:
        parsed = json.loads(view, parse_constant=_reject_json_constant)
    except (ValueError, RecursionError):
        return []
    if isinstance(parsed, str):
        return [parsed]
    if isinstance(parsed, (dict, list)):
        return _collect_json_leaves(parsed)
    return []


def _base64_decode(view: str) -> str | None:
    """Base64 view of one string, standard or URL-safe alphabet, optional
    padding, or None.

    Shape-gated and length-checked before decoding; the core is re-padded
    to a multiple of 4, so "QUJD" and "QUJD==" decode alike.  Decoded bytes
    must be valid UTF-8 and text-like.
    """
    match = _B64_STANDARD.fullmatch(view)
    core = match.group(1) if match else None
    if core is None:
        match = _B64_URLSAFE.fullmatch(view)
        if match:
            core = match.group(1).replace("-", "+").replace("_", "/")
    # A core that is 1 mod 4 in length can never be canonical base64.
    if core is None or len(core) < 4 or len(core) % 4 == 1:
        return None
    padded = core + "=" * ((4 - len(core) % 4) % 4)
    try:
        data = base64.b64decode(padded, validate=True)
    except ValueError:
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text if _is_textual(text) else None


def _decode_jwt_token(token: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """The ``(header, payload)`` JSON pair of one JWT-shaped token, or
    ``None`` when it fails the decode gate: a segment that doesn't
    base64url-decode to text, either segment that isn't a JSON object, or
    a header without ``alg``.  The acceptance test
    :meth:`SecretMatcher.analyze_jwt` applies before it reports;
    :meth:`SecretMatcher.contains_decodable_jwt` asks the same question
    without the signals.
    """
    parts = token.split(".")
    header_text = _base64_decode(parts[0])
    payload_text = None if header_text is None else _base64_decode(parts[1])
    if header_text is None or payload_text is None:
        return None
    try:
        header = json.loads(header_text)
        payload = json.loads(payload_text)
    except ValueError:
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    if "alg" not in header:
        return None
    return header, payload


def _decode_views(view: str) -> list[str]:
    """Decoded views of one value, in a deterministic order: percent,
    JSON, then base64.  Identity decodes are skipped by the caller's
    seen-set."""
    out: list[str] = []
    percent = _percent_decode(view)
    if percent is not None:
        out.append(percent)
    out.extend(_json_views(view))
    b64 = _base64_decode(view)
    if b64 is not None:
        out.append(b64)
    return out


def _normalized_views(value: str) -> list[str]:
    """All views of a value: the raw value first, then its decoded forms,
    breadth-first, deduplicated, capped at MAX_VIEWS within
    MAX_DECODE_ROUNDS rounds."""
    views = [value]
    seen = {value}
    frontier = [value]
    for _ in range(MAX_DECODE_ROUNDS):
        if not frontier:
            break
        nxt: list[str] = []
        for view in frontier:
            for decoded in _decode_views(view):
                if decoded in seen:
                    continue
                seen.add(decoded)
                views.append(decoded)
                nxt.append(decoded)
                if len(views) >= MAX_VIEWS:
                    return views
        frontier = nxt
    return views


@dataclass(frozen=True)
class _Compiled:
    """One compiled pattern plus the source string reported in findings.

    ``source`` carries the ``(?i)`` prefix stripped off, exactly like the JS
    matcher's ``compile()``, so ``matched_pattern`` reads the same on both
    sides.
    """

    regex: re.Pattern[str]
    source: str


def _compile(patterns: list[str]) -> list[_Compiled]:
    compiled: list[_Compiled] = []
    for pattern in patterns:
        source, flags = pattern, re.NOFLAG
        if source.startswith("(?i)"):
            source = source[4:]
            flags = re.IGNORECASE
        try:
            compiled.append(_Compiled(regex=re.compile(source, flags), source=source))
        except re.error as e:
            # A dropped pattern silently weakens detection — WARNING, matching
            # VulnMatcher's "invalid suspicious_paths pattern" sibling.
            log.warning("skipping pattern %r: %s", pattern, e)
    return compiled


@dataclass(frozen=True)
class SecretMatch:
    """One tier hit for a key/value pair; mirrors a ``matchRecord`` finding."""

    finding_type: str  # "secret_key" | "secret_value" | "token_analysis" | "secret_placeholder"
    severity: str
    confidence: float
    detail: str
    value_preview: str  # <= preview_limit chars, never the full secret
    matched_pattern: str  # pattern source, "entropy", "entropy_opaque", or a placeholder pattern


class SecretMatcher:
    """Compiles a :class:`~wess.config.engine_models.SecretPatterns` once, then matches pairs with it."""

    def __init__(self, secrets: SecretPatterns) -> None:
        self._key_re = _compile(secrets.key_patterns)
        self._value_re = _compile(secrets.value_patterns)
        self._placeholder_re = _compile(secrets.placeholder_patterns)
        self._exclusion_re = _compile(secrets.exclusions)
        self._entropy_threshold = secrets.entropy_threshold
        self._entropy_min_length = secrets.entropy_min_length
        self._strong_margin = secrets.entropy_strong_margin
        self._gated_confidence = secrets.gated_confidence
        self._opaque_confidence = secrets.opaque_confidence
        self._preview_limit = secrets.preview_limit

    @staticmethod
    def entropy(value: str, min_length: int) -> float:
        """Shannon entropy in bits/char; ``0.0`` below *min_length* chars.

        Same computation as ``secret_matcher.js``: per-character frequency,
        ``-sum(p * log2(p))``.
        """
        if len(value) < min_length:
            return 0.0
        freq: dict[str, int] = {}
        for char in value:
            freq[char] = freq.get(char, 0) + 1
        length = len(value)
        return -sum((count / length) * math.log2(count / length) for count in freq.values())

    def _entropy_confidence(self, entropy: float, *, gated: bool) -> float:
        """The confidence bucket for an entropy finding: the tier ceiling at
        or above ``entropy_threshold + entropy_strong_margin`` (both from the
        ``secrets`` config), the floor below.  Gated (credential-shaped key)
        buckets sit at or above the opaque (any key) ones at equal H, and the
        severity-dominant ordering keeps cross-tier ranking intact regardless.
        Two coarse buckets keep the numbers ordinal — the detail already
        prints H, so the score reads as a function of the evidence.  Mirrors
        ``entropyConfidence`` in ``secret_matcher.js``."""
        floor, ceiling = self._gated_confidence if gated else self._opaque_confidence
        return ceiling if entropy >= self._entropy_threshold + self._strong_margin else floor

    def key_matches(self, key: str) -> bool:
        """Whether *key* matches any key pattern (the gated entropy tier's gate, reused by the cookie audit)."""
        return any(compiled.regex.search(key) for compiled in self._key_re)

    def match(self, key: str, value: str) -> list[SecretMatch]:
        """Match one key/value pair; mirrors ``matchRecord`` in ``secret_matcher.js``.

        Exclusions win first (raw key and value); then the key-name tier
        (medium, 0.5), the placeholder guard, the value-format tier (high,
        0.9) over the raw value and its decoded views, and the entropy tiers:
        high-entropy under a credential-like key (high), or an opaque
        token-shaped high-entropy value under any other key (medium) — each
        tier's confidence scales with the measured entropy in two coarse
        buckets around ``entropy_threshold + entropy_strong_margin``.  A
        view matching a ``placeholder_patterns`` entry — a vendor-documented
        dummy — is demoted to ``secret_placeholder`` (info, 0.3) and never
        feeds the value or entropy tiers.  A pair can hit several tiers, like
        in the browser.
        """
        if any(compiled.regex.search(key) or compiled.regex.search(value) for compiled in self._exclusion_re):
            return []
        matches: list[SecretMatch] = [
            SecretMatch(
                finding_type="secret_key",
                severity="medium",
                confidence=0.5,
                detail=f"Key '{key}' matches secret pattern",
                value_preview=value[: self._preview_limit],
                matched_pattern=compiled.source,
            )
            for compiled in self._key_re
            if compiled.regex.search(key)
        ]
        views = _normalized_views(value)
        # Placeholder guard: a view that exactly matches a vendor-documented
        # dummy (placeholder_patterns) is demoted to an info-level finding and
        # never feeds the value or entropy tiers — the string stays visible
        # for review instead of firing at full confidence.
        real_views: list[str] = []
        for view in views:
            placeholder = next((p for p in self._placeholder_re if p.regex.search(view)), None)
            if placeholder is not None:
                matches.append(
                    SecretMatch(
                        finding_type="secret_placeholder",
                        severity="info",
                        confidence=0.3,
                        detail="Value matches a known placeholder pattern — verify it is not a real credential",
                        value_preview=view[: self._preview_limit],
                        matched_pattern=placeholder.source,
                    )
                )
                continue
            real_views.append(view)
        for compiled in self._value_re:
            for view in real_views:
                if compiled.regex.search(view):
                    matches.append(
                        SecretMatch(
                            finding_type="secret_value",
                            severity="high",
                            confidence=0.9,
                            detail="Value matches known secret format",
                            value_preview=view[: self._preview_limit],
                            matched_pattern=compiled.source,
                        )
                    )
                    break
        # Entropy tiers (threshold + min length from config).  The key match
        # gates the tier; the measured entropy picks the confidence bucket
        # within it — a barely-qualified value and a screaming-random one
        # are not equally certain.  At most one entropy finding per pair.
        key_is_secret = self.key_matches(key)
        for view in real_views:
            entropy = self.entropy(view, self._entropy_min_length)
            if entropy < self._entropy_threshold:
                continue
            if key_is_secret:
                matches.append(
                    SecretMatch(
                        finding_type="secret_value",
                        severity="high",
                        confidence=self._entropy_confidence(entropy, gated=True),
                        detail=f"High-entropy value (H={entropy:.2f}) under key '{key}'",
                        value_preview=view[: self._preview_limit],
                        matched_pattern="entropy",
                    )
                )
                break
            if _TOKEN_SHAPE.fullmatch(view):
                matches.append(
                    SecretMatch(
                        finding_type="secret_value",
                        severity="medium",
                        confidence=self._entropy_confidence(entropy, gated=False),
                        detail=f"Opaque high-entropy value (H={entropy:.2f}) under key '{key}'",
                        value_preview=view[: self._preview_limit],
                        matched_pattern="entropy_opaque",
                    )
                )
                break
            # Not token-shaped and the key is not credential-like: keep
            # looking — a decoded view may be token-shaped.
        return matches

    def contains_decodable_jwt(self, value: str) -> bool:
        """Whether *value* carries a JWT that passes the token tier's decode
        gate — the acceptance test :meth:`analyze_jwt` applies before it
        reports.  Consumers that run :meth:`match` and the token tier side
        by side use this to leave decodable JWTs to the token tier: its
        decoded semantics outrank the generic tiers' entropy reading of the
        same string, which would double-report the token.  A JWT-shaped
        value that fails the gate — truncated, corrupted, or never a JWT —
        is not owned by the token tier, and the generic tiers run on it.
        """
        for match in islice(_JWT_SHAPE.finditer(value), MAX_JWT_CANDIDATES):
            if _decode_jwt_token(match.group(0)) is not None:
                return True
        return False

    def analyze_jwt(self, value: str, now: float | None = None) -> list[SecretMatch]:
        """Decode JWT-shaped values; mirrors ``analyzeJwt`` in ``secret_matcher.js``.

        A regex scan finds JWT-shaped substrings in *value* — whole tokens
        and ``Bearer <token>``-style embeds alike — each gated on the first
        segment base64url-decoding to a JSON object carrying ``alg`` and the
        second to a JSON object.  Signals: ``alg=none`` (high, 0.9 — a
        signature-verification bypass), an expired ``exp`` (a number in the
        past; medium, 0.7), and sensitive claims (top-level payload names
        matching the key patterns; medium, 0.7).  A well-formed token with
        none of the signals is not a match.  Exclusions win first, on the
        raw value.  *now* overrides the clock for expiry math (tests);
        ``None`` means ``time.time()``.
        """
        if any(compiled.regex.search(value) for compiled in self._exclusion_re):
            return []
        clock = time.time() if now is None else now
        matches: list[SecretMatch] = []
        seen: set[str] = set()
        scanned = 0
        for match in _JWT_SHAPE.finditer(value):
            if scanned >= MAX_JWT_CANDIDATES:
                break
            scanned += 1
            token = match.group(0)
            if token in seen:
                continue
            seen.add(token)
            decoded = _decode_jwt_token(token)
            if decoded is None:
                continue
            header, payload = decoded
            exp = payload.get("exp")
            alg_none = str(header["alg"]).strip().lower() == "none"
            expired = isinstance(exp, (int, float)) and not isinstance(exp, bool) and exp < clock
            sensitive = [name for name in payload if any(compiled.regex.search(name) for compiled in self._key_re)]
            if not alg_none and not expired and not sensitive:
                continue
            signals = []
            if alg_none:
                signals.append("alg=none")
            if expired:
                signals.append(f"expired (exp={exp})")
            if sensitive:
                claims = ", ".join(sensitive)
                signals.append(f"sensitive claims ({claims})")
            if alg_none:
                matched = "jwt_alg_none"
            elif expired:
                matched = "jwt_expired"
            else:
                matched = "jwt_sensitive_claims"
            matches.append(
                SecretMatch(
                    finding_type="token_analysis",
                    severity="high" if alg_none else "medium",
                    confidence=0.9 if alg_none else 0.7,
                    detail="Decoded JWT: " + "; ".join(signals),
                    value_preview=token[: self._preview_limit],
                    matched_pattern=matched,
                )
            )
        return matches


__all__ = ["SecretMatch", "SecretMatcher", "patterns_payload"]
