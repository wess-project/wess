"""Scanner modules: the detection, matching and audit surfaces.

- ``adapter.py`` — the :class:`~wess.core.scanner.adapter.SecretScanner`
  adapter: converts the raw in-browser finding dicts into
  :class:`~wess.core.findings.Finding` dataclasses (no detection logic;
  the Finding shape lives in ``wess/core/findings.py``).
- ``secret_match.py`` — the Python-side matching engine: mirror of the
  in-browser matcher for data that never enters the page (the cookie
  audit, the network-side JWT, URL-query, request-header and request-body
  passes).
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
  JWT analysis, URL query, request-header and request-body secret scanning
  and third-party marking.
- ``body_params.py`` — the shared request-body parser: ``(parameter path,
  value)`` pairs from captured JSON, XML, form-encoded and multipart
  bodies, serving the IDOR pass and the request-body secret scan.
- ``vuln.py`` — header fingerprinting, suspicious paths, CVE lookup over
  the captured network records, JS library CVE matching, and
  object-reference (IDOR) detection in request URLs and bodies.
- ``libraries.py`` / ``library_signatures.py`` — the JS library inventory
  and the curated signature table it resolves against.
- ``posture.py`` — the posture probe's finding builder.
"""
