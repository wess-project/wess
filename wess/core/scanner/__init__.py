"""Scanner modules: secret detection (v0.1), network analysis (v0.2), storage audit.

v0.1: in-browser JS secret matching (secret_matcher.js) + Finding adapter
(secret.py). The Python bridge lives in core/walker.py.
Storage audit (storage.py): first surface cookies — Python-side secret
matching (secret_match.py, the mirror of the JS matcher) plus flag hygiene.
"""
