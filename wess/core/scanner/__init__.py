"""Scanner modules: the detection, matching and audit surfaces.

- ``adapter.py`` — the :class:`~wess.core.scanner.adapter.SecretScanner`
  adapter: converts the raw in-browser finding dicts into
  :class:`~wess.core.findings.Finding` dataclasses (no detection logic;
  the Finding shape lives in ``wess/core/findings.py``).
- ``secret_match.py`` — the Python-side matching engine: mirror of the
  in-browser matcher for data that never enters the page (the cookie
  audit, the network-side JWT and URL-query passes).
- ``secret_matcher.js`` — the in-browser matching engine (regex + entropy),
  spliced into the walker script and the probes by ``probe_assets.py``.
- ``probe_assets.py`` — the shared matcher-splice contract: ``secret_matcher.js``
  inlined into the walker script and the in-browser probe assets.
- ``storage/`` — the client-side storage audit package: the Python-side
  cookie audit (``cookies.py``), the probe-asset builders (``assets.py``),
  the per-frame probe runners and entry points (``runners.py``), the
  quota/persistence inventory (``inventory.py``) and the lazy/SPA second
  probe (``lazy.py``); ``__init__.py`` is the re-export layer.
- ``postprocess.py`` — the cross-surface passes: value dedup,
  persistent-storage elevation, storage↔network correlation, network-side
  JWT analysis, URL query scanning and third-party marking.
- ``vuln.py`` — header fingerprinting, suspicious paths, CVE lookup over
  the captured network records, and JS library CVE matching.
- ``libraries.py`` / ``library_signatures.py`` — the JS library inventory
  and the curated signature table it resolves against.
- ``posture.py`` — the posture probe's finding builder.
"""
