"""Serve the ``examples/`` demo page for local scanning demos.

    uv run python examples/serve.py [--port 8000]

The example page is designed to trigger one finding type per
``risk_mapping`` entry in ``wess/config/engine/risk_mapping.yaml``.  This server adds
the response-side traits the page cannot produce itself:

- every response advertises ``Server: gunicorn/19.4.5`` — the
  ``vuln_header`` fingerprint, and the ``cve_match`` vehicle: gunicorn is
  one of the few server products that is also a registry package, so the
  banner matches advisories from all three CVE sources (NVD, GitHub
  Advisory, OSV) — four findings at this version, one merged across all
  three;
- ``/wp-admin`` answers 200 on a suspicious path — the ``vuln_path``
  finding;
- ``/api/users/1001`` (a numeric object reference in the path) and
  ``/invoices?invoice_id=42`` (an identifier-named query parameter)
  answer 200 — the ``idor_reference`` surface;
- the index response sets a ``SameSite``-less cookie plus long-lived,
  ``SameSite=None``+``Secure`` and CHIPS-partitioned ones — the server-set
  ``cookie_flags`` variants;
- ``/static/js/jquery-3.3.1.js`` (the library-inventory fingerprint) and
  ``/posture_child.html`` (the cross-origin posture frame).

Plain ``python -m http.server`` cannot set response headers, hence this
handler.  For local demo use only — nothing here is a real web server.
"""

from __future__ import annotations

import argparse
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

EXAMPLES_DIR = Path(__file__).resolve().parent

#: The banner every response advertises (see the module docstring).
SERVER_HEADER = "gunicorn/19.4.5"

_ADMIN_BODY = b"<html><head><title>wp-admin</title></head><body>admin</body></html>"

#: IDOR-surface stubs: the demo page fetches both, and the reference rides
#: the request URL (the path segment / the query parameter), not the body.
_USER_BODY = b'{"id": 1001, "name": "Demo User"}'
_INVOICE_BODY = b'{"invoice_id": 42, "total": 42.00}'

#: Library-inventory stub: the curated name + version in the filename are
#: what the fingerprinter reads; the body carries no banner on purpose.
_JQUERY_BODY = b"/* wess example: fake jQuery stand-in for the library-inventory demo (the URL filename is the fingerprint). */\n"

#: Posture child frame: a different origin (127.0.0.1 vs localhost) whose
#: feature policy blocks camera/microphone via the parent iframe's allow
#: list; its storage secret demonstrates the @<origin> suffix and the
#: third-party flag.
_POSTURE_CHILD_BODY = (
    b'<!DOCTYPE html>\n<html lang="en">\n<head><meta charset="utf-8">'
    b"<title>posture child</title></head>\n<body>\n"
    b"<p>Posture child: camera/microphone blocked by the parent's feature "
    b"policy; the storage secret below demonstrates the @&lt;origin&gt; "
    b"suffix and the third-party flag.</p>\n"
    b"<script>\nlocalStorage.setItem('frame_ref', 'AKIAC42EI5E6OHTNANMD'); // gitleaks:allow\n</script>\n"
    b"</body>\n</html>\n"
)


class _ExampleHandler(BaseHTTPRequestHandler):
    """Routes the example's fixed surface; every response carries the banner."""

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path in {"/", "/index.html"}:
            body = (EXAMPLES_DIR / "index.html").read_bytes()
            # legacy_pref sends no SameSite at all: Chromium's jar reports it
            # as Lax and only the header text reveals the absence (the
            # server-set missing_samesite trigger).  The others are the
            # remaining live-detectable server-set cookie_flags variants:
            # longlived_pref is ~393 days (over the 365-day limit, inside
            # Chromium's 400-day cap), crosssite_pref is a valid
            # SameSite=None+Secure pair, and partitioned_pref is CHIPS.
            # (__Host-/__Secure- prefix misuse and SameSite=None without
            # Secure are rejected by the browser at set time, so they can
            # never reach a live jar — wess reports those for seeded state.)
            self._send(
                200,
                "text/html",
                body,
                [
                    "Set-Cookie: legacy_pref=on; Path=/",
                    "Set-Cookie: longlived_pref=demo; Max-Age=34000000; Path=/",
                    "Set-Cookie: crosssite_pref=demo; SameSite=None; Secure; Path=/",
                    "Set-Cookie: partitioned_pref=demo; SameSite=None; Secure; Partitioned; Path=/",
                ],
            )
        elif path == "/wp-admin":
            self._send(200, "text/html", _ADMIN_BODY)
        elif path == "/api/users/1001":
            # IDOR surface: a numeric object reference in the path.
            self._send(200, "application/json", _USER_BODY)
        elif path == "/invoices":
            # IDOR surface: the reference rides the query parameter
            # (invoice_id=…), which the demo page supplies.
            self._send(200, "application/json", _INVOICE_BODY)
        elif path == "/sw.js":
            # Service worker registration requires a JavaScript MIME type.
            self._send(200, "text/javascript", (EXAMPLES_DIR / "sw.js").read_bytes())
        elif path == "/static/js/jquery-3.3.1.js":
            # Library-inventory fingerprint: curated name + version from the
            # self-hosted versioned filename (the body is a stub).
            self._send(200, "text/javascript", _JQUERY_BODY)
        elif path == "/posture_child.html":
            self._send(200, "text/html", _POSTURE_CHILD_BODY)
        else:
            self._send(404, "text/plain", b"not found\n")

    def do_POST(self) -> None:
        # The page's sendBeacon() calls land here; the response is
        # irrelevant (the escapes probe records the call client-side).
        self._send(200, "text/plain", b"")

    def _send(
        self,
        status: int,
        content_type: str,
        body: bytes,
        extra_headers: list[str] | None = None,
    ) -> None:
        # send_response_only (not send_response) so exactly one Server
        # header is emitted — the example's own banner — and no
        # BaseHTTP/Python default leaks into the fingerprint.
        self.send_response_only(status)
        self.send_header("Server", SERVER_HEADER)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for header in extra_headers or ():
            self.send_header(*header.split(": ", 1))
        self.end_headers()
        self.wfile.write(body)


def main() -> None:
    parser = argparse.ArgumentParser(description="Serve the wess example page.")
    parser.add_argument("--port", type=int, default=8000, help="port to listen on (default: 8000)")
    args = parser.parse_args()
    try:
        server = ThreadingHTTPServer(("127.0.0.1", args.port), _ExampleHandler)
    except OSError as exc:
        sys.stderr.write(
            f"error: cannot bind 127.0.0.1:{args.port} ({exc.strerror}) — stop the other server or pass --port <other>\n"
        )
        raise SystemExit(1) from exc
    sys.stdout.write(f"wess example page: examples/ served at http://localhost:{args.port}/ (Ctrl-C to stop)\n")
    sys.stdout.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
