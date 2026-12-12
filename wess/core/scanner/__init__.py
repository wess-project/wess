"""Scanner modules: the detection, matching and audit surfaces.

- ``secret.py`` / ``secret_match.py`` — the Finding adapter and the
  Python-side mirror of the in-browser matcher (the cookie audit).
- ``probe_assets.py`` — the shared matcher-splice contract: ``secret_matcher.js``
  inlined into the walker script and the in-browser probe assets.
- ``storage.py`` — the client-side storage audit: Web Storage, IndexedDB,
  Cache API, OPFS, service workers and push, posture, quota and the
  escape surfaces, with the lazy/SPA second probe.
- ``postprocess.py`` — the cross-surface passes: value dedup,
  storage↔network correlation, network-side JWT analysis, URL query
  scanning and third-party marking.
- ``vuln.py`` — header fingerprinting, suspicious paths and offline CVE
  lookup over the captured network records.
- ``libraries.py`` / ``library_signatures.py`` — the JS library inventory
  and the curated signature table it resolves against.
- ``posture.py`` — the posture probe's finding builder.
"""
