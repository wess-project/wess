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
from urllib.parse import urlsplit

from playwright.async_api import Page

from wess.utils.logging import get_logger

log = get_logger("library_signatures")

#: The dotted-version grammar, shared with the URL/banner patterns in
#: :mod:`wess.core.scanner.libraries` (single source of truth).
VERSION = r"\d+\.\d+[\w.-]*"

_VERSION_RE = re.compile(VERSION)


def is_version(value: str) -> bool:
    """True when *value* is a whole dotted version (never ``latest``)."""
    return _VERSION_RE.fullmatch(value) is not None


#: As-written (lowercased) names folded onto canonical npm package names.
_NAME_ALIASES: dict[str, str] = {
    "a-frame": "aframe",
    "angular.js": "angular",
    "babylon.js": "babylonjs",
    "bootstrap.js": "bootstrap",
    "ember": "ember-source",
    "foundation": "foundation-sites",
    "hammer": "hammerjs",
    "hammer.js": "hammerjs",
    "handlebars.js": "handlebars",
    "howler.js": "howler",
    "interact.js": "interactjs",
    "jquery.js": "jquery",
    "jquery.ui": "jquery-ui",
    "lodash.js": "lodash",
    "moment.js": "moment",
    "paper.js": "paper",
    "pixi": "pixi.js",
    "popper": "@popperjs/core",
    "popper.js": "@popperjs/core",
    "react.js": "react",
    "sortable.js": "sortablejs",
    "three.js": "three",
    "tone.js": "tone",
    "vue.js": "vue",
    "vuejs": "vue",
}


def normalize_name(name: str) -> str:
    """Fold an as-written library name onto its canonical npm package name.

    Lowercased, then mapped through the curated alias table (``Vue.js`` →
    ``vue``, ``Popper.js`` → ``@popperjs/core``); names the table does not
    know pass through lowercased unchanged.
    """
    lower = name.lower()
    return _NAME_ALIASES.get(lower, lower)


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
#: version, or a failed read simply yields no detection.
GLOBAL_SIGNATURES: tuple[GlobalSignature, ...] = (
    GlobalSignature("@angular/core", "getAllAngularRootElements()", ("0.attributes.ng-version.value",)),
    GlobalSignature("ace-builds", "ace", ("version",)),
    GlobalSignature("aframe", "AFRAME", ("version",)),
    GlobalSignature("alpinejs", "Alpine", ("version",)),
    GlobalSignature("angular", "angular", ("version.full",)),
    GlobalSignature("babylonjs", "BABYLON", ("Engine.Version",)),
    GlobalSignature("backbone", "Backbone", ("VERSION",)),
    GlobalSignature("bootstrap", "jQuery", ("fn.tooltip.Constructor.VERSION",)),
    GlobalSignature("chart.js", "Chart", ("version",)),
    GlobalSignature("codemirror", "CodeMirror", ("version",)),
    GlobalSignature("d3", "d3", ("version",)),
    GlobalSignature("datatables", "jQuery", ("fn.DataTable.version",)),
    GlobalSignature("dojo", "dojo", ("version.major", "version.minor", "version.patch")),
    GlobalSignature("dompurify", "DOMPurify", ("version",)),
    GlobalSignature("dropzone", "Dropzone", ("version",)),
    GlobalSignature("echarts", "echarts", ("version",)),
    GlobalSignature("ember-source", "Ember", ("VERSION",)),
    GlobalSignature("fabric", "fabric", ("version",)),
    GlobalSignature("fingerprintjs2", "Fingerprint2", ("VERSION",)),
    GlobalSignature("flv.js", "flvjs", ("Version",)),
    GlobalSignature("foundation-sites", "Foundation", ("version",)),
    GlobalSignature("gsap", "gsap", ("version",)),
    GlobalSignature("hammerjs", "Hammer", ("VERSION",)),
    GlobalSignature("handlebars", "Handlebars", ("VERSION",)),
    GlobalSignature("highcharts", "Highcharts", ("version",)),
    GlobalSignature("hls.js", "Hls", ("version",)),
    GlobalSignature("htmx.org", "htmx", ("version",)),
    GlobalSignature("interactjs", "interact", ("version",)),
    GlobalSignature("jquery", "jQuery", ("fn.jquery",)),
    GlobalSignature("jquery-mobile", "jQuery", ("mobile.version",)),
    GlobalSignature("jquery-ui", "jQuery.ui", ("version",)),
    GlobalSignature("katex", "katex", ("version",)),
    GlobalSignature("konva", "Konva", ("version",)),
    GlobalSignature("leaflet", "L", ("version",)),
    GlobalSignature("lodash", "_", ("VERSION",)),
    GlobalSignature("marionette", "Marionette", ("VERSION",)),
    GlobalSignature("mathjax", "MathJax", ("version",)),
    GlobalSignature("modernizr", "Modernizr", ("version",)),
    GlobalSignature("moment", "moment", ("version",)),
    GlobalSignature("mootools", "MooTools", ("version",)),
    GlobalSignature("numbro", "numbro", ("version",)),
    GlobalSignature("paper", "paper", ("version",)),
    GlobalSignature("phaser", "Phaser", ("VERSION",)),
    GlobalSignature("pixi.js", "PIXI", ("VERSION",)),
    GlobalSignature("plotly.js", "Plotly", ("version",)),
    GlobalSignature("plupload", "plupload", ("VERSION",)),
    GlobalSignature("prototype", "Prototype", ("Version",)),
    GlobalSignature("quill", "Quill", ("version",)),
    GlobalSignature("raphael", "Raphael", ("version",)),
    GlobalSignature("react", "React", ("version",)),
    GlobalSignature("requirejs", "requirejs", ("version",)),
    GlobalSignature("snap.svg", "Snap", ("version",)),
    GlobalSignature("sortablejs", "Sortable", ("version",)),
    GlobalSignature("tinymce", "tinymce", ("majorVersion", "minorVersion")),
    GlobalSignature("tone", "Tone", ("version",)),
    GlobalSignature("video.js", "videojs", ("VERSION",)),
    GlobalSignature("vue", "Vue", ("version",)),
    GlobalSignature("vue-router", "VueRouter", ("version",)),
    GlobalSignature("vuex", "Vuex", ("version",)),
    GlobalSignature("xlsx", "XLSX", ("version",)),
)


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
    for sig in GLOBAL_SIGNATURES:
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


#: High-value self-hosted names the probe and alias tables do not already
#: carry (Bootstrap ships no version global; underscore shares ``_`` with
#: lodash, so its filename is the only safe signal).
_FILENAME_EXTRA_NAMES = frozenset({"bootstrap", "underscore"})

#: Characters a filename stem may contain — scoped names (``@scope/pkg``)
#: never appear as a stem and are filtered out.
_FILENAME_SAFE_RE = re.compile(r"[\w.-]+")


def _filename_names() -> frozenset[str]:
    """Every curated name the versioned-filename convention is trusted for."""
    names = {sig.name for sig in GLOBAL_SIGNATURES}
    names.update(_NAME_ALIASES)
    names.update(_NAME_ALIASES.values())
    names.update(_FILENAME_EXTRA_NAMES)
    return frozenset(name for name in names if _FILENAME_SAFE_RE.fullmatch(name))


#: ``<curated-name>[-_<version>]`` on the URL basename's stem, with the
#: known minify/build suffixes stripped first.
_FILENAME_RE = re.compile(
    r"(" + "|".join(re.escape(name) for name in sorted(_filename_names(), key=len, reverse=True)) + r")"
    r"[-_](\d+\.\d+[\w.-]*)$"
)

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
    match = _FILENAME_RE.match(stem)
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


__all__ = [
    "GLOBAL_SIGNATURES",
    "VERSION",
    "GlobalSignature",
    "evaluate_library_probe",
    "filename_candidate",
    "is_version",
    "normalize_name",
    "render_probe_script",
]
