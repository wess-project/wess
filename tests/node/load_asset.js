// Shared loader for the browser-asset unit tests — the JS twin of the
// splice contract in wess/core/scanner/probe_assets.py (not a test itself:
// the Makefile's test-js target runs the *.test.js files, which require
// this).  Both sides assemble the same artifact: the matcher body spliced
// into the probe asset's __MATCHER_BODY__ marker and the shared helpers
// body into its __PROBE_HELPERS__ marker, so the browser evaluates one
// self-contained arrow function.  A contract change (a renamed export
// line, a new marker) lands here and in probe_assets.py — not in eight
// test files, where a forgotten copy would eval a stale assembly and pass
// while production breaks.
'use strict';

const fs = require('node:fs');
const path = require('node:path');

const CORE_DIR = path.join(__dirname, '..', '..', 'wess', 'core');
const SCANNER_DIR = path.join(CORE_DIR, 'scanner');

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
    let src = fs.readFileSync(path.join(dir, name), 'utf8');
    // replaceAll mirrors the Python side's str.replace: every marker
    // occurrence is spliced, so a stray marker in a comment fails loudly
    // on both sides instead of diverging.
    if (src.includes(MATCHER_MARKER)) src = src.replaceAll(MATCHER_MARKER, loadMatcher());
    if (src.includes(HELPERS_MARKER)) src = src.replaceAll(HELPERS_MARKER, loadHelpers());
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
 * expression.  The ``sourceURL`` comment makes stack traces name the asset
 * file.  *dir* is the asset's directory (``SCANNER_DIR`` for the frame
 * probes, ``CORE_DIR`` for the walker).
 */
function loadProbeFrom(dir, name) {
    const assetPath = path.join(dir, name);
    return eval(`(${loadSourceFrom(dir, name).replace(/;$/, '')})\n//# sourceURL=${assetPath}`);
}

/** ``loadProbeFrom`` rooted at the scanner directory. */
function loadProbe(name) {
    return loadProbeFrom(SCANNER_DIR, name);
}

/**
 * Evaluate an instrument source as statements — the way Playwright's
 * ``add_init_script`` hands it to the page (the escape instrumentation
 * installs its wrappers as a side effect, it is not a callable asset).
 * *source* is the text to run, *name* the asset file it came from, for the
 * ``sourceURL``.
 */
function evalScript(source, name) {
    return eval(`${source}\n//# sourceURL=${path.join(SCANNER_DIR, name)}`);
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
