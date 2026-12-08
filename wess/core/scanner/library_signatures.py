"""Curated per-library signatures for JS library fingerprinting.

The curated knowledge :mod:`wess.core.scanner.libraries` applies on top of
its generic CDN-URL and license-banner patterns:

- **Name aliases** (:func:`normalize_name`): as-written names folded onto
  canonical npm package names — a banner reading ``Popper.js`` is reported
  as ``@popperjs/core``; unknown names pass through lowercased.
- **Global probe specs** (:data:`GLOBAL_SIGNATURES`): the window global a
  library is known to expose and where its version lives — ``jQuery`` →
  ``fn.jquery``, ``PIXI`` → ``VERSION``.  Rendered into the runtime probe
  script (:func:`render_probe_script`) and evaluated in every frame by
  :func:`evaluate_library_probe`; every result is version-checked before
  it joins the inventory.
- **Versioned filenames** (:func:`filename_candidate`): self-hosted
  ``<name>-<version>...js`` files (the legacy convention —
  ``jquery-3.6.0.min.js``) whose name one of the tables knows.

Probe-path details: a path segment ending in ``()`` is called before the
walk continues (Angular 2+ keeps its version in a root-element attribute,
reached via ``getAllAngularRootElements()``); a signature with several
version parts composes them as ``<part>.<part>...`` from numeric values
(TinyMCE's ``majorVersion``/``minorVersion``, Dojo's
``version.major``/``version.minor``/``version.patch``).

``_`` is probed as lodash — the far more common occupant of that global.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from playwright.async_api import Page

from wess.config.loading import load_engine_config
from wess.config.models import LibrariesEngine
from wess.utils.logging import get_logger

log = get_logger("library_signatures")

#: The dotted-version grammar, shared with the URL/banner patterns in
#: :mod:`wess.core.scanner.libraries` (single source of truth).
VERSION = r"\d+\.\d+[\w.-]*"

_VERSION_RE = re.compile(VERSION)


def is_version(value: str) -> bool:
    """True when *value* is a whole dotted version (never ``latest``)."""
    return _VERSION_RE.fullmatch(value) is not None


#: The curated library knowledge — name aliases, runtime-global signatures,
#: and filename names — lives in the engine config (the ``libraries`` section
#: of ``wess/config/engine.yaml``), loaded once and cached for the process
#: lifetime.  It is maintainer-curated data, not a user knob, so there is no
#: per-call reload: the shipped table is the table.
_libraries_cache: LibrariesEngine | None = None


def _libraries() -> LibrariesEngine:
    """The engine ``libraries`` section, loaded lazily and cached."""
    global _libraries_cache
    if _libraries_cache is None:
        _libraries_cache = load_engine_config().libraries
    return _libraries_cache


def normalize_name(name: str) -> str:
    """Fold an as-written library name onto its canonical npm package name.

    Lowercased, then mapped through the curated alias table (``Vue.js`` →
    ``vue``, ``Popper.js`` → ``@popperjs/core``); names the table does not
    know pass through lowercased unchanged.
    """
    lower = name.lower()
    return _libraries().aliases.get(lower, lower)


@dataclass(frozen=True)
class GlobalSignature:
    """One curated runtime-global signature.

    *name* is the canonical package name reported when the signature
    matches; *global_path* is the dot-separated window-global chain to
    read (``jQuery.ui``); *version_parts* the dot-separated accessors from
    that global to the version — one part is the version string itself,
    several compose as ``<part>.<part>...`` from numeric values.  A path
    segment ending in ``()`` is called before the walk continues.
    """

    name: str
    global_path: str
    version_parts: tuple[str, ...]


#: Libraries whose distributed builds are known to expose a version on a
#: window global.  Entries are defensive: a missing global, a non-string
#: version, or a failed read simply yields no detection.  The table is
#: engine-curated data (``libraries.signatures``), converted once to the
#: frozen :class:`GlobalSignature` shape and cached.
_global_signatures_cache: tuple[GlobalSignature, ...] | None = None


def _global_signatures() -> tuple[GlobalSignature, ...]:
    """The curated runtime-global signatures, loaded lazily and cached."""
    global _global_signatures_cache
    if _global_signatures_cache is None:
        _global_signatures_cache = tuple(
            GlobalSignature(name=spec.name, global_path=spec.global_path, version_parts=tuple(spec.version_parts))
            for spec in _libraries().signatures
        )
    return _global_signatures_cache


def render_probe_script() -> str:
    """Render the runtime-global probe as a JS function expression.

    One guarded block per curated signature: walk the global chain (a
    ``name()`` segment is called in passing), read the version
    accessor(s), and collect ``{name, version}`` for every value that is a
    string matching the version grammar.  Multi-part signatures compose
    their numeric parts with dots.  Evaluated per frame as ``(<script>)()``;
    the Python side re-validates the results.
    """
    lines = [
        "(() => {",
        "  var out = [];",
        f"  var VERSION = /^{VERSION}$/;",
        "  var pick = function (obj, path) {",
        "    var v = obj;",
        "    for (var i = 0; i < path.length; i++) {",
        "      var k = path[i];",
        '      var call = k.slice(-2) === "()";',
        "      if (call) k = k.slice(0, -2);",
        "      v = v && v[k];",
        "      if (call && v) v = v();",
        "      if (!v) break;",
        "    }",
        "    return v;",
        "  };",
        "  var push = function (name, v) {",
        '    if (typeof v === "string" && VERSION.test(v)) out.push({ name: name, version: v });',
        "  };",
    ]
    for sig in _global_signatures():
        global_chain = json.dumps(sig.global_path.split("."))
        name = json.dumps(sig.name)
        lines.append("  try {")
        lines.append(f"    var g = pick(window, {global_chain});")
        if len(sig.version_parts) == 1:
            version_chain = json.dumps(sig.version_parts[0].split("."))
            lines.append(f"    push({name}, g && pick(g, {version_chain}));")
        else:
            lines.append("    var parts = [];")
            lines.append("    var ok = g != null;")
            for part in sig.version_parts:
                part_chain = json.dumps(part.split("."))
                lines.append(f"    var pv = g && pick(g, {part_chain});")
                lines.append('    if (typeof pv !== "number") ok = false; else parts.push(pv);')
            lines.append(f'    if (ok) push({name}, parts.join("."));')
        lines.append("  } catch (e) {}")
    lines.append("  return out;")
    lines.append("})")
    return "\n".join(lines)


#: The versioned-filename convention is trusted for the curated name sets
#: gathered by :func:`_filename_names` (signature names, alias keys and
#: values, and the engine's ``filename_extra_names``).

#: Characters a filename stem may contain — scoped names (``@scope/pkg``)
#: never appear as a stem and are filtered out.
_FILENAME_SAFE_RE = re.compile(r"[\w.-]+")


def _filename_names() -> frozenset[str]:
    """Every curated name the versioned-filename convention is trusted for."""
    names = {sig.name for sig in _global_signatures()}
    names.update(_libraries().aliases)
    names.update(_libraries().aliases.values())
    names.update(_libraries().filename_extra_names)
    return frozenset(name for name in names if _FILENAME_SAFE_RE.fullmatch(name))


#: ``<curated-name>[-_<version>]`` on the URL basename's stem, with the
#: known minify/build suffixes stripped first.  Built lazily (the curated
#: names come from the engine config) and cached.
_filename_re_cache: re.Pattern[str] | None = None


def _filename_re() -> re.Pattern[str]:
    """The versioned-filename matcher, compiled from the curated names."""
    global _filename_re_cache
    if _filename_re_cache is None:
        _filename_re_cache = re.compile(
            r"(" + "|".join(re.escape(name) for name in sorted(_filename_names(), key=len, reverse=True)) + r")"
            r"[-_](\d+\.\d+[\w.-]*)$"
        )
    return _filename_re_cache


#: Known minify/build suffixes between the version and ``.js``.
_FILENAME_SUFFIX_RE = re.compile(r"(?:\.(?:min|bundle|slim|prod|debug))+$", re.IGNORECASE)


def filename_candidate(url: str) -> tuple[str, str] | None:
    """``(name, version)`` from a self-hosted ``<name>-<version>...js`` URL.

    The legacy self-hosting convention (``jquery-3.6.0.min.js``,
    ``angular-1.8.3.js``): the basename must start with a curated name, so
    the site's own versioned bundles (``app-1.0.0.js``) are not flagged.
    """
    basename = urlsplit(url).path.rsplit("/", 1)[-1]
    stem = _FILENAME_SUFFIX_RE.sub("", re.sub(r"\.js$", "", basename, flags=re.IGNORECASE))
    match = _filename_re().match(stem)
    if match is None:
        return None
    return match.group(1), match.group(2)


async def evaluate_library_probe(page: Page) -> list[tuple[str, str]]:
    """Run the runtime-global probe in every frame; validate its results.

    One ``frame.evaluate`` per frame — each frame has its own window, so a
    library loaded in an iframe is detected too; repeats are folded by the
    ``(name, version)`` dedup in :func:`identify_libraries`.  A frame
    whose probe throws or detaches mid-evaluate is skipped with a debug
    log, never a failure.  Shape and version are checked here; the
    inventory re-validates.
    """
    script = render_probe_script()
    found: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for frame in page.frames:
        try:
            result = await frame.evaluate(f"({script})()")
        except Exception as e:
            # Detached frame, navigation in flight, or an opaque origin.
            log.debug("library probe skipped frame %s: %s", frame.url, e)
            continue
        if not isinstance(result, list):
            continue
        for entry in result:
            if not isinstance(entry, dict):
                continue
            name = entry.get("name")
            version = entry.get("version")
            if not isinstance(name, str) or not isinstance(version, str) or not is_version(version):
                continue
            if (name, version) in seen:
                continue
            seen.add((name, version))
            found.append((name, version))
    return found


def __getattr__(name: str) -> Any:
    """Expose the engine-curated signature table as ``GLOBAL_SIGNATURES``.

    The curated signatures live in the engine config now; this module-level
    ``__getattr__`` (PEP 562) keeps ``GLOBAL_SIGNATURES`` importable — the
    name callers and tests already use — while loading it from the engine on
    first access rather than at import time.
    """
    if name == "GLOBAL_SIGNATURES":
        return _global_signatures()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "GLOBAL_SIGNATURES",  # noqa: F822 — provided lazily by the module __getattr__ above
    "VERSION",
    "GlobalSignature",
    "evaluate_library_probe",
    "filename_candidate",
    "is_version",
    "normalize_name",
    "render_probe_script",
]
