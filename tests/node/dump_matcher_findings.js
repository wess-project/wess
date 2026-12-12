// Parity harness driven by tests/test_matcher_parity.py (not a test itself):
// runs the in-browser matcher over the corpus the Python side supplies and
// dumps the scoring fields and wire field names of every finding as JSON
// on stdout.
//
// Usage: node dump_matcher_findings.js <cases.json>
//   cases.json: {"config": {...}, "matchCases": [[key, value], ...],
//                "jwtCases": [value, ...]}
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { buildMatcher } = require(path.join(__dirname, '..', '..', 'wess', 'core', 'scanner', 'secret_matcher.js'));

const cases = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const matcher = buildMatcher(cases.config);

function dumpFindings(findings) {
    return {
        scoring: findings.map((f) => [f.finding_type, f.severity, f.confidence]),
        keys: [...new Set(findings.flatMap((f) => Object.keys(f)))].sort(),
    };
}

// The walker hands matchRecord the raw value's precomputed entropy as a
// shortcut; mirror that contract so the raw view's entropy tier reads the
// same number the Python matcher computes for it.
function matchDump(key, value) {
    const ent = matcher.entropy(value, cases.config.entropyMinLength);
    return dumpFindings(matcher.matchRecord(key, value, 'string', ent));
}

const out = {
    match: cases.matchCases.map(([key, value]) => matchDump(key, value)),
    jwt: cases.jwtCases.map((value) => dumpFindings(matcher.analyzeJwt(value))),
};
process.stdout.write(JSON.stringify(out));
