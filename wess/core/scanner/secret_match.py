"""Python-side secret matching for data that never enters the page.

The JS walker matches inside the browser (``secret_matcher.js``, spliced by
:mod:`wess.core.walker`); the cookie audit reads data Playwright hands to
Python (``context.cookies()``), so it needs the same engine here.  This
module is that engine: a direct Python mirror of ``secret_matcher.js`` —
identical ``(?i)``-flag handling, tiers, severities, confidences, detail
wording and the ≤ 80-char preview policy — so a secret matches alike
wherever it sits.  (Pattern syntax is validated as JS-compatible at config
load; a pattern Python's ``re`` still cannot compile is skipped with a debug
log rather than failing the audit, mirroring the matcher's in-browser skip.)
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

from wess.config.models import SecretPatterns
from wess.utils.logging import get_logger

log = get_logger("secret_match")

#: Preview policy shared with ``secret_matcher.js``: never a full secret.
PREVIEW_LIMIT = 80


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
            log.debug("skipping pattern %r: %s", pattern, e)
    return compiled


@dataclass(frozen=True)
class SecretMatch:
    """One tier hit for a key/value pair; mirrors a ``matchRecord`` finding."""

    finding_type: str  # "secret_key" | "secret_value"
    severity: str
    confidence: float
    detail: str
    value_preview: str  # <= PREVIEW_LIMIT chars, never the full secret
    matched_pattern: str  # pattern source, or "entropy"


class SecretMatcher:
    """Compiles a :class:`~wess.config.models.SecretPatterns` once, then matches pairs with it."""

    def __init__(self, secrets: SecretPatterns) -> None:
        self._key_re = _compile(secrets.key_patterns)
        self._value_re = _compile(secrets.value_patterns)
        self._exclusion_re = _compile(secrets.exclusions)
        self._entropy_threshold = secrets.entropy_threshold
        self._entropy_min_length = secrets.entropy_min_length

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

    def key_matches(self, key: str) -> bool:
        """Whether *key* matches any key pattern (the entropy check's gate, reused by the cookie audit)."""
        return any(compiled.regex.search(key) for compiled in self._key_re)

    def match(self, key: str, value: str) -> list[SecretMatch]:
        """Match one key/value pair; mirrors ``matchRecord`` in ``secret_matcher.js``.

        Exclusions win first; then the key-name tier (medium, 0.5), the
        value-format tier (high, 0.9) and the high-entropy-under-a-secret-key
        tier (high, 0.7).  A pair can hit several tiers, like in the browser.
        """
        if any(compiled.regex.search(key) or compiled.regex.search(value) for compiled in self._exclusion_re):
            return []
        preview = value[:PREVIEW_LIMIT]
        matches: list[SecretMatch] = []
        for compiled in self._key_re:
            if compiled.regex.search(key):
                matches.append(
                    SecretMatch(
                        finding_type="secret_key",
                        severity="medium",
                        confidence=0.5,
                        detail=f"Key '{key}' matches secret pattern",
                        value_preview=preview,
                        matched_pattern=compiled.source,
                    )
                )
        for compiled in self._value_re:
            if compiled.regex.search(value):
                matches.append(
                    SecretMatch(
                        finding_type="secret_value",
                        severity="high",
                        confidence=0.9,
                        detail="Value matches known secret format",
                        value_preview=preview,
                        matched_pattern=compiled.source,
                    )
                )
        entropy = self.entropy(value, self._entropy_min_length)
        if entropy >= self._entropy_threshold and self.key_matches(key):
            matches.append(
                SecretMatch(
                    finding_type="secret_value",
                    severity="high",
                    confidence=0.7,
                    detail=f"High-entropy value (H={entropy:.2f}) under key '{key}'",
                    value_preview=preview,
                    matched_pattern="entropy",
                )
            )
        return matches


__all__ = ["PREVIEW_LIMIT", "SecretMatch", "SecretMatcher"]
