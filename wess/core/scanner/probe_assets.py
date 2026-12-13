"""The shared matcher-splice contract for the in-browser probe assets.

``secret_matcher.js`` is a plain module ending in its export line
(``module.exports = { buildMatcher };``).  Every in-browser asset that
matches values in the page splices the matcher in: the export line is
stripped and the body — the function declarations plus ``buildMatcher`` —
is inlined at the asset's ``__MATCHER_BODY__`` marker, landing in the
walker script's top-level scope or the probe's arrow-function scope.

The two consumers — :func:`wess.core.walker.build_walker_script` and
:func:`wess.core.scanner.storage.assets._splice_matcher` — take the export line
and the marker from here, so the contract lives in one place: a prettier
reformat or an export-list change to the JS file fails fast with an error
naming the asset, instead of silently shipping a probe that matches
nothing.

The node-side suites assemble the same artifact through
``tests/node/load_asset.js`` — the JS twin of this contract — so a marker
or export-line change fails in both languages' tests at once.
"""

from __future__ import annotations

from pathlib import Path

from wess.config.defaults import ConfigError, read_text

#: The matcher asset, read through the cached shipped-asset reader.
_MATCHER_JS_PATH = Path(__file__).parent / "secret_matcher.js"

#: The matcher module's export line — the single point of contact with
#: ``secret_matcher.js``: stripped before the body is inlined.
_MATCHER_EXPORT_LINE = "module.exports = { buildMatcher };"

#: The marker every spliced asset carries, replaced by the matcher body.
_MATCHER_MARKER = "__MATCHER_BODY__"


def matcher_body() -> str:
    """The matcher's inlineable body: the asset source with the export line stripped.

    The source is read through the cached shipped-asset reader, so a
    missing file is a :class:`~wess.config.defaults.ConfigError` and later
    splices reuse the memoized text.  A missing export line fails fast
    here, naming ``secret_matcher.js``.
    """
    matcher_js = read_text(_MATCHER_JS_PATH, label="Matcher script", cached=True)
    if _MATCHER_EXPORT_LINE not in matcher_js:
        raise ConfigError(
            f"secret_matcher.js no longer contains its export line {_MATCHER_EXPORT_LINE!r}; "
            "the matcher splice contract is broken (reformatted, or the export list changed?) — fix the asset"
        )
    return matcher_js.replace(_MATCHER_EXPORT_LINE, "").strip()


def splice(probe_js: str, *, asset: str) -> str:
    """Inline the matcher body into *probe_js* at its ``__MATCHER_BODY__`` marker.

    *asset* names the asset in the fail-fast error when the marker is
    missing — an asset that carries no marker would otherwise ship with
    the marker line left in place and no ``buildMatcher`` to call.
    """
    if _MATCHER_MARKER not in probe_js:
        raise ConfigError(f"{asset} has no {_MATCHER_MARKER} marker; the matcher splice contract is broken")
    return probe_js.replace(_MATCHER_MARKER, matcher_body())


__all__ = ["matcher_body", "splice"]
