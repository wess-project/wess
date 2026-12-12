// In-browser OPFS probe: walks the calling frame's origin-private file
// system — navigator.storage.getDirectory() roots a recursive walk,
// bounded by an entry budget and a depth cap — and runs the secret
// matcher over the content of text-ish files read under a byte cap. Only
// matched findings cross the IPC boundary (values appear as <= 80-char
// previews), mirroring the walker's privacy invariant. The probe is
// read-only: it never writes, removes or renames anything.
//
// The matcher body (secret_matcher.js) is spliced in at the sole marker in
// the function body below by wess/core/scanner/storage/assets.py:
// build_opfs_probe_script(), so this probe and the JS object-graph walker
// always share one matching engine.
//
// The asset is a single async arrow function taking
// { maxEntries, maxDepth, maxFileBytes, patterns } and returning
// { findings, stats, truncated }:
//
//   - findings: raw finding dicts (the walker's wire shape). The matcher
//     emits its walker-shaped types (secret_key/secret_value), which the
//     Python runner remaps to storage_secret. Locations are
//     'opfs:<relative-path>' — the file the content came from. File names
//     are never matched: the surface is scoped to file content (the same
//     information class as a cached body excerpt).
//   - stats: { files, directories } — how many file entries were
//     inspected and how many directories were visited. Counts only;
//     values never cross.
//   - truncated: { entries: bool, depth: bool } — whether the walk hit
//     the entry budget or the depth cap; the rest is skipped, not
//     silently dropped.
//
// Read-only by construction: the walk only lists (entries()) and reads
// (getFile()), and a file is read as a slice under the byte cap, so a
// huge file is never fully buffered. The text-ish gate has two layers:
// the file name's extension must be on the text list, then a NUL-byte
// sniff and a fatal UTF-8 decode reject the binary that slipped past.
// OPFS is a secure-context API: on plain http:// targets (other than
// localhost) navigator.storage.getDirectory is missing and the probe
// contributes nothing.

async ({ maxEntries, maxDepth, maxFileBytes, patterns }) => {
    // --- inlined from core/scanner/secret_matcher.js ---
    __MATCHER_BODY__;
    const matcher = buildMatcher(patterns);
    const { matchRecord, entropy, analyzeJwt } = matcher;

    const findings = [];
    const stats = { files: 0, directories: 0 };
    const truncated = {};
    // The entry budget: every yielded entry spends one unit — file
    // entries inspected and directories visited alike — so the walk is
    // bounded even inside a directory holding a huge number of entries.
    let budget = maxEntries;

    // File names whose extension marks the file text-ish: the extension
    // gate keeps binary files (images, archives, compiled bundles) out of
    // the read path entirely; the NUL sniff and the fatal UTF-8 decode
    // are the backstop for binary that carries a text-ish extension.
    // Extension-less files are not text-ish by extension and are skipped.
    const TEXT_EXTENSIONS = new Set([
        'txt',
        'text',
        'json',
        'jsonl',
        'js',
        'mjs',
        'cjs',
        'ts',
        'css',
        'html',
        'htm',
        'xml',
        'yaml',
        'yml',
        'md',
        'csv',
        'log',
        'cfg',
        'conf',
        'ini',
        'env',
        'sql',
        'toml',
    ]);

    // Attach one matcher finding list at a location: the matcher leaves
    // location empty (the walker fills it) and stamps its js_walk source;
    // the storage audit rewrites both.
    function pushAt(list, location) {
        for (const f of list) {
            f.location = location;
            f.source = 'storage';
            findings.push(f);
        }
    }

    // One file: extension gate, then the content read as a slice under
    // the byte cap (a huge file is never fully buffered), then the NUL
    // sniff and the fatal UTF-8 decode, then the value-only match. The
    // empty key can never fire the key tier, and the opaque entropy tier
    // stays quiet on prose — not token-shaped. Every step is wrapped: a
    // broken file contributes nothing, never the scan.
    async function inspectFile(handle, name, relPath) {
        const dot = name.lastIndexOf('.');
        const ext = dot === -1 ? '' : name.slice(dot + 1).toLowerCase();
        if (!TEXT_EXTENSIONS.has(ext)) return;
        let file;
        try {
            file = await handle.getFile();
        } catch {
            return;
        }
        let bytes;
        try {
            bytes = new Uint8Array(await file.slice(0, maxFileBytes).arrayBuffer());
        } catch {
            return;
        }
        if (bytes.indexOf(0) !== -1) return; // NUL byte: binary.
        let text;
        try {
            text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
        } catch {
            // Not valid UTF-8: binary that slipped past the sniff, or an
            // excerpt cut mid-character at the byte cap.
            return;
        }
        pushAt(matchRecord('', text, 'string', entropy(text)), 'opfs:' + relPath);
        pushAt(analyzeJwt(text), 'opfs:' + relPath);
    }

    // Recursive walk: a directory at maxDepth is not entered (reported
    // via truncated.depth), and a directory that throws mid-walk
    // contributes the entries it yielded, never the scan.
    async function walk(dir, depth, prefix) {
        let stop = false;
        try {
            for await (const [name, handle] of dir.entries()) {
                if (budget <= 0) {
                    truncated.entries = true;
                    stop = true;
                    break;
                }
                budget -= 1;
                if (handle.kind === 'directory') {
                    stats.directories += 1;
                    if (depth >= maxDepth) {
                        truncated.depth = true;
                        continue;
                    }
                    stop = await walk(handle, depth + 1, prefix + name + '/');
                    if (stop) break;
                } else {
                    stats.files += 1;
                    await inspectFile(handle, name, prefix + name);
                }
            }
        } catch {
            // The directory handle threw (permissions, engine edge).
        }
        return stop;
    }

    if (
        typeof navigator === 'undefined' ||
        !navigator.storage ||
        typeof navigator.storage.getDirectory !== 'function'
    ) {
        return { findings: findings, stats: stats, truncated: truncated };
    }
    let root;
    try {
        root = await navigator.storage.getDirectory();
    } catch {
        return { findings: findings, stats: stats, truncated: truncated };
    }
    await walk(root, 0, '');

    return { findings: findings, stats: stats, truncated: truncated };
};
