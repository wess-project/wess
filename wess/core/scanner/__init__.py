"""Scanner modules: the detection, matching and audit surfaces.

- ``secret.py`` / ``secret_match.py`` — the secret-detection adapter and the
  Python-side mirror of the in-browser matcher (the cookie audit). The
  :class:`~wess.core.findings.Finding` shape the adapters emit lives in
  ``wess/core/findings.py``.
- ``probe_assets.py`` — the shared matcher-splice contract: ``secret_matcher.js``
  inlined into the walker script and the in-browser probe assets.
- ``storage/`` — the client-side storage audit package: the Python-side
  cookie audit (``cookies.py``), the probe-asset builders (``assets.py``),
  the per-frame probe runners and entry points (``runners.py``), the
  quota/persistence inventory (``inventory.py``) and the lazy/SPA second
  probe (``lazy.py``); ``__init__.py`` is the re-export layer.
- ``postprocess.py`` — the cross-surface passes: value dedup,
  storage↔network correlation, network-side JWT analysis, URL query
  scanning and third-party marking.
- ``vuln.py`` — header fingerprinting, suspicious paths and offline CVE
  lookup over the captured network records.
- ``libraries.py`` / ``library_signatures.py`` — the JS library inventory
  and the curated signature table it resolves against.
- ``posture.py`` — the posture probe's finding builder.
"""
