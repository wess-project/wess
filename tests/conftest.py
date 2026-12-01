"""Shared test fixtures.

- ``event_loop``-free async tests (pytest-asyncio auto mode).
- ``fixture_server``: a local HTTP server serving the pages under
  ``tests/fixtures/pages`` (used by the real-Chromium integration tests).
"""

from __future__ import annotations

import asyncio
import socket
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

PAGES_DIR = Path(__file__).parent / "fixtures" / "pages"


@pytest.fixture(autouse=True)
def _zero_sync_sleeps(monkeypatch: pytest.MonkeyPatch) -> None:
    """Zero out the CVE-sync rate-limit and backoff sleeps.

    Every sync test mocks the network via ``httpx.MockTransport``, so the
    production rate-limit sleeps (NVD 2.5 s / GitHub 2.5 s per page, plus
    the 2 s / 6 s backoff bases) are pure test overhead. Zeroing them keeps
    multi-page sync tests fast without touching any assertion.
    """
    monkeypatch.setattr("wess.db.sync._NVD_SLEEP_NO_KEY", 0)
    monkeypatch.setattr("wess.db.sync._NVD_SLEEP_WITH_KEY", 0)
    monkeypatch.setattr("wess.db.sync._GITHUB_SLEEP", 0)
    monkeypatch.setattr("wess.db.sync._BACKOFF_BASE", 0)
    monkeypatch.setattr("wess.db.sync._RETRY_BASE_DELAY", 0)


class _Handler(BaseHTTPRequestHandler):
    """Serve files from PAGES_DIR; /path/to/page.html -> PAGES_DIR/page.html.

    Special routes (v0.2):
    - ``/apache``: serves the index page with a ``Server: Apache/2.4.49
      (Ubuntu)`` header for fingerprinting tests.
    - ``/wp-admin``: a 200 HTML response on a suspicious path.
    """

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/":
            path = "/index.html"
        if path == "/longpoll":
            # Hold the connection open indefinitely so the page never
            # reaches "networkidle". Serves the long-poll SPA fixture.
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Server", "WessTestServer/1.0")
            self.end_headers()
            while True:
                time.sleep(1)
            return
        if path == "/wp-admin":
            self._send_html(b"<html><head><title>wp-admin</title></head><body>admin</body></html>")
            return
        server_header = "Apache/2.4.49 (Ubuntu)" if path == "/apache.html" else "WessTestServer/1.0"
        target = PAGES_DIR / path.lstrip("/")
        if not target.is_file():
            self.send_error(404, "not found")
            return
        body = target.read_bytes()
        ctype = "text/html" if target.suffix == ".html" else "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", server_header)
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, body: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "WessTestServer/1.0")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: Any) -> None:  # silence request logging
        pass


class FixtureServer:
    def __init__(self, port: int) -> None:
        self._httpd = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self.port = port
        self.base_url = f"http://127.0.0.1:{port}"

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def fixture_server() -> Iterator[FixtureServer]:
    server = FixtureServer(_free_port())
    server.start()
    try:
        yield server
    finally:
        server.stop()


def run_async(coro: Any) -> Any:
    """Run a coroutine from a sync test (no running loop in pytest-asyncio auto mode)."""
    return asyncio.get_event_loop_policy().new_event_loop().run_until_complete(coro)
