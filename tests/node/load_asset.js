// Shared loader for the browser-asset unit tests — the JS twin of the
// splice contract in wess/core/scanner/probe_assets.py (not a test itself:
// the Makefile's test-js target runs the *.test.js files, which require
// this).  Both sides assemble the same artifact: the matcher body spliced
// into the probe asset's __MATCHER_BODY__ marker and the shared helpers
// body — narrowed to the declarations the probe source references, the
// twin of probe_assets.prune_helpers — into its __PROBE_HELPERS__ marker,
// so the browser evaluates one self-contained arrow function.  A contract change (a renamed export
// line, a new marker) lands here and in probe_assets.py — not in the
// test files, where a forgotten copy would eval a stale assembly and pass
// while production breaks.
'use strict';

const fs = require('node:fs');
const path = require('node:path');

const CORE_DIR = path.join(__dirname, '..', '..', 'wess', 'core');
const SCANNER_DIR = path.join(CORE_DIR, 'scanner');

// Assembled assets are persisted here so V8 coverage offsets (which are
// relative to the *evaluated* source, matcher/helpers spliced in) map onto
// on-disk text that matches them.  The asset files on disk carry splice
// markers, so their line numbers do NOT match the evaluated source and
// c8/v8-to-istanbul would misattribute every offset past a marker.  The
// coverage run starts with `rm -rf coverage`, so this directory is fresh
// per run; it is a build artifact, never a source.
const GENERATED_DIR = path.join(__dirname, '..', '..', 'coverage', 'assembled');

/** Write ``text`` to ``coverage/assembled/<name>`` and return its path. */
function writeGenerated(name, text) {
    fs.mkdirSync(GENERATED_DIR, { recursive: true });
    const generated = path.join(GENERATED_DIR, name);
    fs.writeFileSync(generated, text);
    return generated;
}

const MATCHER_MARKER = '__MATCHER_BODY__';
const MATCHER_EXPORT_LINE = 'module.exports = { buildMatcher };';

const HELPERS_MARKER = '__PROBE_HELPERS__';
const HELPERS_EXPORT_LINE = 'module.exports = { compilePattern, envelope, pushAt, readBlobSlice, readBodyExcerpt };';

/** The matcher source with its CommonJS export line stripped — the splice payload. */
function loadMatcher() {
    return fs.readFileSync(path.join(SCANNER_DIR, 'secret_matcher.js'), 'utf8').replace(MATCHER_EXPORT_LINE, '').trim();
}

/** The helpers source with its CommonJS export line stripped — the second splice payload. */
function loadHelpers() {
    return fs.readFileSync(path.join(SCANNER_DIR, 'probe_helpers.js'), 'utf8').replace(HELPERS_EXPORT_LINE, '').trim();
}

// A top-level helper declaration in the helpers asset — optionally with
// its ``//`` doc comment directly above — the unit that usage-based
// pruning keeps or drops.  Mirrors probe_assets._HELPER_DECL_RE.
const HELPER_DECL_RE = /^((?:\/\/[^\n]*\n)+)?^((?:async\s+)?function\s+(\w+)\s*\()/gm;

/**
 * Narrow the helpers body to the declarations ``source`` references — the
 * JS twin of ``probe_assets.prune_helpers``: keep, in source order, the
 * declarations whose names appear in *source*, plus any helper they
 * reference in turn (transitively — a kept helper never loses a callee),
 * ahead of the asset's header comment, which is kept verbatim.
 */
function pruneHelpers(source, helpersBody) {
    const matches = [...helpersBody.matchAll(HELPER_DECL_RE)];
    if (matches.length === 0) return helpersBody;
    const header = helpersBody.slice(0, matches[0].index);
    const names = matches.map((match) => match[3]);
    const segments = names.map((_, i) =>
        helpersBody.slice(matches[i].index, i + 1 < matches.length ? matches[i + 1].index : helpersBody.length)
    );
    const byName = new Map(names.map((name, i) => [name, segments[i]]));
    const word = (name) => new RegExp(`\\b${name}\\b`);
    const kept = new Set(names.filter((name) => word(name).test(source)));
    for (let changed = true; changed;) {
        changed = false;
        for (const name of [...kept]) {
            for (const other of names) {
                if (!kept.has(other) && word(other).test(byName.get(name))) {
                    kept.add(other);
                    changed = true;
                }
            }
        }
    }
    const parts = [header];
    for (let i = 0; i < names.length; i += 1) if (kept.has(names[i])) parts.push(segments[i]);
    return parts.join('');
}

/**
 * One asset's source as the Python runner assembles it: the
 * ``__MATCHER_BODY__`` marker replaced with the matcher body and the
 * ``__PROBE_HELPERS__`` marker with the helpers body, each when the asset
 * carries it (posture, quota and the escape instrumentation match nothing,
 * so they carry no markers; the walker splices the matcher only), trimmed.
 * ``loadProbeFrom`` drops the statement-terminating semicolon on top of
 * this before evaluating.
 */
function loadSourceFrom(dir, name) {
    const original = fs.readFileSync(path.join(dir, name), 'utf8');
    // replaceAll mirrors the Python side's str.replace: every marker
    // occurrence is spliced, so a stray marker in a comment fails loudly
    // on both sides instead of diverging.  The helpers payload is pruned
    // against the unspliced source: helper references live in the probe's
    // own code, and the matcher body never mentions a helper name.
    let src = original;
    if (src.includes(MATCHER_MARKER)) src = src.replaceAll(MATCHER_MARKER, loadMatcher());
    if (src.includes(HELPERS_MARKER)) src = src.replaceAll(HELPERS_MARKER, pruneHelpers(original, loadHelpers()));
    return src.trim();
}

/** ``loadSourceFrom`` rooted at the scanner directory — the frame probes' home. */
function loadSource(name) {
    return loadSourceFrom(SCANNER_DIR, name);
}

/**
 * Load a probe asset as a callable — the way ``frame.evaluate()`` receives
 * it: a bare arrow function, not a CommonJS module, with the
 * statement-terminating semicolon dropped before it is wrapped as an
 * expression.  The assembled source is persisted to ``coverage/assembled``
 * and named by the ``sourceURL`` comment (stack traces and c8 coverage both
 * resolve to the generated file, whose text matches the evaluated source —
 * see ``GENERATED_DIR``).  *dir* is the asset's directory (``SCANNER_DIR``
 * for the frame probes, ``CORE_DIR`` for the walker).
 */
function loadProbeFrom(dir, name) {
    const evaluated = `(${loadSourceFrom(dir, name).replace(/;$/, '')})\n//# sourceURL=${path.join(GENERATED_DIR, name)}`;
    writeGenerated(name, evaluated);
    return eval(evaluated);
}

/** ``loadProbeFrom`` rooted at the scanner directory. */
function loadProbe(name) {
    return loadProbeFrom(SCANNER_DIR, name);
}

/**
 * Evaluate an instrument source as statements — the way Playwright's
 * ``add_init_script`` hands it to the page (the escape instrumentation
 * installs its wrappers as a side effect, it is not a callable asset).
 * As with ``loadProbeFrom``, the source is persisted to
 * ``coverage/assembled/<name>`` and named by the ``sourceURL`` comment so
 * coverage offsets map onto matching on-disk text.
 */
function evalScript(source, name) {
    const evaluated = `${source}\n//# sourceURL=${path.join(GENERATED_DIR, name)}`;
    writeGenerated(name, evaluated);
    return eval(evaluated);
}

module.exports = {
    CORE_DIR,
    evalScript,
    loadHelpers,
    loadMatcher,
    loadProbe,
    loadProbeFrom,
    loadSource,
    loadSourceFrom,
};
