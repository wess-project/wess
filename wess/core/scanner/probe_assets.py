"""The shared splice contract for the in-browser probe assets.

Two assets are spliced, both plain modules ending in their export line:

* ``secret_matcher.js`` (``module.exports = { buildMatcher };``) — every
  in-browser asset that matches values in the page splices the matcher
  in: the export line is stripped and the body — the function
  declarations plus ``buildMatcher`` — is inlined at the asset's
  ``__MATCHER_BODY__`` marker.
* ``probe_helpers.js`` — the shared privacy-critical reading, stamping,
  and envelope code.  Every value-bearing probe splices the helpers in
  the same way, at its ``__PROBE_HELPERS__`` marker — narrowed to the
  declarations the probe source references, so no bundle ships an
  unreachable helper; the walker (which matches but does not read bodies
  or attach finding lists) splices the matcher only.

The consumers — :func:`wess.core.walker.build_walker_script` and
:func:`wess.core.scanner.storage.assets._splice_probe` — take the export
lines and the markers from here, so the contract lives in one place: a
prettier reformat or an export-list change to a JS file fails fast with
an error naming the asset, instead of silently shipping a probe that
matches nothing or reads bodies uncapped.

The node-side suites assemble the same artifact through
``tests/node/load_asset.js`` — the JS twin of this contract — so a marker
or export-line change fails in both languages' tests at once.
"""

from __future__ import annotations

import re
from pathlib import Path

from wess.config.defaults import ConfigError, read_text

#: The matcher asset, read through the cached shipped-asset reader.
_MATCHER_JS_PATH = Path(__file__).parent / "secret_matcher.js"

#: The matcher module's export line — the single point of contact with
#: ``secret_matcher.js``: stripped before the body is inlined.
_MATCHER_EXPORT_LINE = "module.exports = { buildMatcher };"

#: The marker every spliced asset carries, replaced by the matcher body.
_MATCHER_MARKER = "__MATCHER_BODY__"

#: The helpers asset, read through the cached shipped-asset reader.
_HELPERS_JS_PATH = Path(__file__).parent / "probe_helpers.js"

#: The helpers module's export line — the single point of contact with
#: ``probe_helpers.js``: stripped before the body is inlined.
_HELPERS_EXPORT_LINE = "module.exports = { compilePattern, envelope, pushAt, readBlobSlice, readBodyExcerpt };"

#: The marker every value-bearing probe carries, replaced by the helpers body.
_HELPERS_MARKER = "__PROBE_HELPERS__"

#: A top-level helper declaration in the helpers asset — optionally with
#: its ``//`` doc comment directly above — the unit that usage-based
#: pruning keeps or drops.
_HELPER_DECL_RE = re.compile(r"(?m)^((?://[^\n]*\n)+)?^((?:async\s+)?function\s+(\w+)\s*\()")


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


def helpers_body() -> str:
    """The helpers' inlineable body: the asset source with the export line stripped.

    The source is read through the cached shipped-asset reader, so a
    missing file is a :class:`~wess.config.defaults.ConfigError` and later
    splices reuse the memoized text.  A missing export line fails fast
    here, naming ``probe_helpers.js``.
    """
    helpers_js = read_text(_HELPERS_JS_PATH, label="Probe helpers script", cached=True)
    if _HELPERS_EXPORT_LINE not in helpers_js:
        raise ConfigError(
            f"probe_helpers.js no longer contains its export line {_HELPERS_EXPORT_LINE!r}; "
            "the helpers splice contract is broken (reformatted, or the export list changed?) — fix the asset"
        )
    return helpers_js.replace(_HELPERS_EXPORT_LINE, "").strip()


def prune_helpers(probe_js: str) -> str:
    """The helpers body narrowed to the declarations *probe_js* references.

    Splicing the whole helpers asset into every value-bearing probe ships
    dead declarations into each browser bundle: a probe that calls only
    ``pushAt`` and ``envelope`` would carry ``compilePattern`` and the
    blob/body readers as unreachable weight.  Keeps, in source order, the
    declarations whose names appear in *probe_js*, plus any helper they
    reference in turn (transitively — a kept helper never loses a callee),
    ahead of the asset's header comment, which is kept verbatim.
    """
    body = helpers_body()
    matches = list(_HELPER_DECL_RE.finditer(body))
    if not matches:
        return body
    header = body[: matches[0].start()]
    names = [match.group(3) for match in matches]
    ends = [match.start() for match in matches[1:]] + [len(body)]
    segments = {name: body[match.start() : end] for name, match, end in zip(names, matches, ends, strict=True)}
    words = {name: re.compile(rf"\b{name}\b") for name in names}
    kept = {name for name in names if words[name].search(probe_js)}
    changed = True
    while changed:
        changed = False
        for name in list(kept):
            for other in names:
                if other not in kept and words[other].search(segments[name]):
                    kept.add(other)
                    changed = True
    return header + "".join(segment for name, segment in segments.items() if name in kept)


def splice(probe_js: str, *, asset: str, helpers: bool = False) -> str:
    """Inline the matcher body into *probe_js* at its ``__MATCHER_BODY__`` marker.

    With *helpers* set, the helpers body — narrowed by :func:`prune_helpers`
    to the declarations *probe_js* references — is inlined at the asset's
    ``__PROBE_HELPERS__`` marker too: every value-bearing probe asks for
    it, the walker does not, and each bundle ships only the helpers it
    calls.  *asset* names the asset in the fail-fast
    errors: an asset that carries no marker would otherwise ship with the
    marker line left in place and no ``buildMatcher`` (or no
    ``pushAt``/``readBodyExcerpt``) to call, and an asset that carries a
    helpers marker its builder does not honour would ship the marker as a
    bare identifier.
    """
    if _MATCHER_MARKER not in probe_js:
        raise ConfigError(f"{asset} has no {_MATCHER_MARKER} marker; the matcher splice contract is broken")
    out = probe_js.replace(_MATCHER_MARKER, matcher_body())
    if helpers:
        if _HELPERS_MARKER not in out:
            raise ConfigError(f"{asset} has no {_HELPERS_MARKER} marker; the helpers splice contract is broken")
        out = out.replace(_HELPERS_MARKER, prune_helpers(probe_js))
    elif _HELPERS_MARKER in out:
        raise ConfigError(f"{asset} carries a {_HELPERS_MARKER} marker but its builder does not splice the helpers")
    return out


__all__ = ["helpers_body", "matcher_body", "prune_helpers", "splice"]
