"""The shipped probe assets: paths and script builders.

One builder per in-browser probe asset.  The five value-bearing probes
(Web Storage, IndexedDB, Cache API, OPFS, service worker + push) and the
escape probe splice the JS matcher into the asset at the ``__MATCHER_BODY__``
marker and the shared probe helpers at the ``__PROBE_HELPERS__`` marker
(:func:`wess.core.scanner.probe_assets.splice` — the shared splice
contract :func:`wess.core.walker.build_walker_script` uses for the matcher
alone); the posture, quota/inventory and escape-instrumentation assets
match no secrets and are read straight.

The assets live one directory up (in :mod:`wess.core.scanner`), next to the
walker script and the matcher: the package splits the Python side only —
the shipped JS stays where the scanner package's node suites and the
shipped-asset reader expect it.
"""

from __future__ import annotations

from pathlib import Path

from wess.config.defaults import read_text
from wess.config.engine_models import ProbeLimits
from wess.core.scanner.probe_assets import splice

#: Storage probe walk bounds and escape-instrumentation caps (per-store key
#: and record caps, Blob/body/file byte caps, walk depths, the Service
#: Worker registration and script-byte bounds, and the escape recording
#: caps) live in the engine config — ``EngineConfig.probe_limits`` — and are
#: injected into each probe as a :class:`~wess.config.engine_models.ProbeLimits`.
#: They bound per-page scan cost and memory: a surface over its cap is
#: reported truncated, never silently dropped.  Engine operational limits,
#: not user knobs.

_STORAGE_PROBE_JS_PATH = Path(__file__).parent.parent / "storage_probe.js"
_INDEXEDDB_PROBE_JS_PATH = Path(__file__).parent.parent / "indexeddb_probe.js"
_CACHE_PROBE_JS_PATH = Path(__file__).parent.parent / "cache_probe.js"
_OPFS_PROBE_JS_PATH = Path(__file__).parent.parent / "opfs_probe.js"
_SW_PROBE_JS_PATH = Path(__file__).parent.parent / "sw_probe.js"

#: The Posture probe asset is read straight (no matcher splice: posture
#: findings match no secrets).
_POSTURE_PROBE_JS_PATH = Path(__file__).parent.parent / "posture_probe.js"

#: The quota/persistence inventory asset is read straight too (no matcher
#: splice: inventory findings match no secrets).
_QUOTA_PROBE_JS_PATH = Path(__file__).parent.parent / "quota_probe.js"

#: The escape instrumentation is read straight (no matcher splice: it
#: matches nothing); the escape probe splices the matcher like the value
#: surfaces.
_ESCAPES_INIT_JS_PATH = Path(__file__).parent.parent / "escapes_init.js"
_ESCAPES_PROBE_JS_PATH = Path(__file__).parent.parent / "escapes_probe.js"


def _splice_probe(probe_js_path: Path, probe_label: str) -> str:
    """Splice the matcher and helper bodies into one of the in-browser probe assets.

    The shared splice contract (:mod:`wess.core.scanner.probe_assets`, the
    one :func:`wess.core.walker.build_walker_script` uses for the matcher):
    the asset is read through the cached shipped-asset reader, its trailing
    ``;`` dropped — prettier keeps module-style files in
    expression-statement form — and the matcher body inlined into the
    probe's arrow-function scope at the ``__MATCHER_BODY__`` marker, the
    helpers body at the ``__PROBE_HELPERS__`` marker.  The asset is a bare
    arrow-function expression (the runner splices it as
    ``(<script>)(<args>)``).
    """
    probe_js = read_text(probe_js_path, label=probe_label, cached=True).strip()
    return splice(probe_js.removesuffix(";"), asset=probe_label, helpers=True)


def build_storage_probe_script() -> str:
    """Return the Web Storage probe script with the matcher and helper bodies spliced in."""
    return _splice_probe(_STORAGE_PROBE_JS_PATH, "Storage probe script")


def build_indexeddb_probe_script() -> str:
    """Return the IndexedDB probe script with the matcher and helper bodies spliced in."""
    return _splice_probe(_INDEXEDDB_PROBE_JS_PATH, "IndexedDB probe script")


def build_cache_probe_script() -> str:
    """Return the Cache API probe script with the matcher and helper bodies spliced in."""
    return _splice_probe(_CACHE_PROBE_JS_PATH, "Cache API probe script")


def build_opfs_probe_script() -> str:
    """Return the OPFS probe script with the matcher and helper bodies spliced in."""
    return _splice_probe(_OPFS_PROBE_JS_PATH, "OPFS probe script")


def build_sw_probe_script() -> str:
    """Return the Service Worker + Push probe script with the matcher and helper bodies spliced in."""
    return _splice_probe(_SW_PROBE_JS_PATH, "Service Worker probe script")


def build_posture_probe_script() -> str:
    """Return the Posture probe script — no matcher splice: posture findings
    match no secrets, so the asset is read straight and its trailing ``;``
    stripped, like every other probe asset."""
    script = read_text(_POSTURE_PROBE_JS_PATH, label="Posture probe script", cached=True).strip()
    return script.removesuffix(";")


def build_quota_probe_script() -> str:
    """Return the quota/persistence inventory probe script — no matcher
    splice: inventory findings match no secrets, so the asset is read
    straight and its trailing ``;`` stripped, like every other probe
    asset."""
    script = read_text(_QUOTA_PROBE_JS_PATH, label="Quota probe script", cached=True).strip()
    return script.removesuffix(";")


def build_escapes_init_script(limits: ProbeLimits) -> str:
    """Return the escape instrumentation program — read straight (no
    matcher splice: it matches nothing), like the posture and quota
    assets.  Unlike those it is a plain program (Playwright evaluates it
    as script source at document start, in every frame), so its trailing
    semicolon stays.

    ``add_init_script`` takes no call arguments, so the engine recording
    caps (*limits*) are template-substituted into the asset's placeholder
    constants rather than passed as probe options."""
    script = read_text(_ESCAPES_INIT_JS_PATH, label="Escape instrumentation script", cached=True).strip()
    return (
        script.replace("__MAX_ESCAPE_RECORDS__", str(limits.max_escape_records))
        .replace("__MAX_ESCAPE_TEXT__", str(limits.max_escape_text))
        .replace("__MAX_ESCAPE_FORM_ENTRIES__", str(limits.max_escape_form_entries))
    )


def build_escapes_probe_script() -> str:
    """Return the escape probe script with the matcher and helper bodies spliced in."""
    return _splice_probe(_ESCAPES_PROBE_JS_PATH, "Escape probe script")
