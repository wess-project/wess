"""Shared test fixtures.

- ``event_loop``-free async tests (pytest-asyncio auto mode).
- ``fixture_server``: a local HTTP server serving the pages under
  ``tests/fixtures/pages`` (used by the real-Chromium integration tests).
"""

from __future__ import annotations

import logging
import os
import socket
import threading
import time
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, override

import httpx
import pytest
import yaml

from wess.config import defaults
from wess.config.defaults import load_engine_default_data
from wess.config.engine_models import RiskMapping
from wess.config.loading import load_config, load_engine_config
from wess.config.user_models import ScanConfig
from wess.db.models import CveDatabase

# Packaging tests are opt-in: a run does a docker build (minutes), so the
# standard suite must not even collect them —
# no skip entries, the file is simply absent from the run.  Removing the
# ignore (WESS_PACKAGING_TESTS=1, what `make test-packaging` sets) collects
# tests/test_packaging.py.
if os.environ.get("WESS_PACKAGING_TESTS") != "1":
    collect_ignore = ["test_packaging.py"]

PAGES_DIR = Path(__file__).parent / "fixtures" / "pages"

#: The real ``AsyncClient.__init__``, captured before any test patches it:
#: the ``mock_http`` fixture wraps this directly, so re-patching within one
#: test never chains one patch onto another.
_REAL_ASYNCCLIENT_INIT = httpx.AsyncClient.__init__

#: Type of the ``mock_http`` fixture's return value: set a handler, get a
#: client wired to it.
MockHttp = Callable[[Callable[..., Any]], httpx.AsyncClient]


@pytest.fixture
def redirect_default_config(monkeypatch: pytest.MonkeyPatch) -> Callable[[Path], Path]:
    """Return a helper that points the config loader at *path* and returns it.

    The single place shipped-file redirection happens: it patches the module
    constant the loader reads and clears the parse caches, so a test (or this
    module's :func:`write_default_config`) never hand-rolls the monkeypatch and
    never reads a stale parse.
    """

    def redirect(path: Path) -> Path:
        monkeypatch.setattr("wess.config.defaults.DEFAULT_CONFIG_PATH", path)
        # The parse cache keys on the path; a rewrite of the same path (or a
        # recycled tmp path) must never serve a stale parse.
        defaults.reset_config_caches()
        return path

    return redirect


@pytest.fixture
def write_default_config(redirect_default_config: Callable[[Path], Path], tmp_path: Path) -> Callable[[dict], Path]:
    """Return a helper that writes *data* as a default.yaml and points the loader at it.

    Tests build a full config dict (usually starting from
    ``load_default_config_data()``), change what they care about, and write it
    back, so they never hand-maintain a copy of the shipped file.  Redirection
    goes through :func:`redirect_default_config`.
    """

    def write(data: dict) -> Path:
        p = tmp_path / "default.yaml"
        p.write_text(yaml.safe_dump(data))
        return redirect_default_config(p)

    return write


@pytest.fixture
def redirect_engine_config(monkeypatch: pytest.MonkeyPatch) -> Callable[[Path], Path]:
    """Return a helper that points the engine-config loader at *dir* and returns it.

    The engine twin of :func:`redirect_default_config`: it patches
    ``ENGINE_CONFIG_DIR`` and clears the parse caches, so a redirected
    engine config is never served from a stale parse.
    """

    def redirect(path: Path) -> Path:
        monkeypatch.setattr("wess.config.defaults.ENGINE_CONFIG_DIR", path)
        defaults.reset_config_caches()
        return path

    return redirect


@pytest.fixture
def write_engine_config(redirect_engine_config: Callable[[Path], Path], tmp_path: Path) -> Callable[..., Path]:
    """Return a helper that writes *data* as engine section files and points the loader at them.

    The engine twin of :func:`write_default_config`.  With no *data* the
    shipped engine defaults are used; *db_path* replaces ``cache.db_path``;
    every *sync* keyword deep-merges into ``cache.sync`` (a dict override
    merges field-by-field, anything else replaces the key) — the knobs the
    CLI-cache tests tune.  The payload is written one file per top-level
    section, mirroring the shipped ``wess/config/engine/`` layout.
    """

    def write(data: dict | None = None, *, db_path: Path | None = None, **sync: Any) -> Path:
        payload: dict[str, Any] = load_engine_default_data() if data is None else data
        if db_path is not None:
            payload["cache"]["db_path"] = str(db_path)
        sync_section: dict[str, Any] = payload["cache"]["sync"]
        for key, value in sync.items():
            if isinstance(value, dict) and isinstance(sync_section.get(key), dict):
                sync_section[key] = {**sync_section[key], **value}
            else:
                sync_section[key] = value
        d = tmp_path / "engine"
        d.mkdir(exist_ok=True)
        for stale in d.glob("*.yaml"):
            stale.unlink()
        for section, value in payload.items():
            (d / f"{section}.yaml").write_text(yaml.safe_dump({section: value}))
        return redirect_engine_config(d)

    return write


@pytest.fixture
def make_cfg() -> Callable[..., ScanConfig]:
    """Return a builder for a validated ``ScanConfig``: shipped defaults + overrides.

    Tests name only the fields they care about; every other value comes from the
    shipped ``default.yaml``, so a test can never assert a value that the file no
    longer ships.  *output_format* lands in ``cli.scan.output_format`` (that is
    where the value lives); other override names may be dotted config paths.
    """

    def _build(target_url: str, output_format: str | None = None, **overrides: Any) -> ScanConfig:
        data: dict[str, Any] = {"target_url": target_url}
        if output_format is not None:
            defaults.set_dotted(data, "cli.scan.output_format", output_format)
        for dotted, value in overrides.items():
            defaults.set_dotted(data, dotted, value)
        return load_config(None, data)

    return _build


@pytest.fixture
def risk_mapping() -> RiskMapping:
    """The shipped engine risk mapping, loaded once per test for scanner injection."""
    return load_engine_config().risk_mapping


@pytest.fixture(autouse=True)
def _reset_config_caches() -> Iterator[None]:
    """Clear the config parse caches around every test.

    The caches key on the resolved path; resetting before and after each test
    keeps redirected tmp files and any direct cache state from leaking.
    """
    defaults.reset_config_caches()
    yield
    defaults.reset_config_caches()


@pytest.fixture(autouse=True)
def _zero_sync_sleeps(monkeypatch: pytest.MonkeyPatch) -> None:
    """Zero out the CVE-sync rate-limit and backoff sleeps.

    Every sync test mocks the network via ``httpx.MockTransport``, so the
    production rate-limit sleeps (NVD 6 s / GitHub 60 s per page, plus the
    2 s / 6 s backoff bases) are pure test overhead. All of those delays go
    through the single ``wess.db.sync.base._sleep`` await point, so no-oping it
    keeps multi-page sync tests fast without touching any assertion.
    """

    async def _noop_async_sleep(_seconds: float) -> None:
        return None

    monkeypatch.setattr("wess.db.sync.base._sleep", _noop_async_sleep)


@pytest.fixture
def db(tmp_path: Path) -> Iterator[CveDatabase]:
    """A fresh CVE-cache database in tmp_path (closed after the test)."""
    d = CveDatabase(tmp_path / "test.db")
    yield d
    d.close()


@pytest.fixture
def mock_http(monkeypatch: pytest.MonkeyPatch) -> MockHttp:
    """Return a setter that routes ``httpx.AsyncClient`` traffic through *handler*.

    Every call re-patches ``AsyncClient.__init__`` to serve *handler* via
    ``httpx.MockTransport`` — so a test can swap handlers between runs — and
    returns a fresh client wired to it.  Code under test that injects its
    client (the sync layer) takes the return value; code that builds its own
    (the CLI) just calls the setter.  monkeypatch restores ``__init__`` at
    teardown.
    """

    def set_handler(handler: Callable[..., Any]) -> httpx.AsyncClient:
        def patched_init(self: httpx.AsyncClient, *args: Any, **kwargs: Any) -> None:
            kwargs["transport"] = httpx.MockTransport(handler)
            _REAL_ASYNCCLIENT_INIT(self, *args, **kwargs)

        monkeypatch.setattr(httpx.AsyncClient, "__init__", patched_init)
        return httpx.AsyncClient()

    return set_handler


@pytest.fixture
def sync_logs() -> Iterator[list[str]]:
    """Capture ``wess.db.sync`` log records regardless of root logging config.

    ``setup_logging`` (called by CLI tests) leaves the ``wess`` logger with
    ``propagate=False``, so pytest's ``caplog`` (root-attached) can miss
    these records depending on test order; a handler on the logger itself
    always sees them.
    """
    records: list[str] = []

    class _Collector(logging.Handler):
        @override
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record.getMessage())

    logger = logging.getLogger("wess.db.sync")
    handler = _Collector()
    logger.addHandler(handler)
    try:
        yield records
    finally:
        logger.removeHandler(handler)


class _Handler(BaseHTTPRequestHandler):
    """Serve files from PAGES_DIR; /path/to/page.html -> PAGES_DIR/page.html.

    Special routes (v0.2):
    - ``/apache``: serves the index page with a ``Server: Apache/2.4.49
      (Ubuntu)`` header for fingerprinting tests.
    - ``/wp-admin``: a 200 HTML response on a suspicious path.
    - ``/cookies.html``: adds ``Set-Cookie`` headers (HttpOnly + explicit
      SameSite, plain + explicit SameSite, plain + no SameSite) so the
      cookie audit has server-set cookies to classify.
    - ``POST`` (any path): drains the request body and answers 200 — the
      fixture pages' POST fetches carry the request bodies under test.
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
        if path == "/wp-admin":
            self._send_html(b"<html><head><title>wp-admin</title></head><body>admin</body></html>")
            return
        server_header = "Apache/2.4.49 (Ubuntu)" if path == "/apache.html" else "WessTestServer/1.0"
        target = PAGES_DIR / path.lstrip("/")
        if not target.is_file():
            self.send_error(404, "not found")
            return
        body = target.read_bytes()
        if target.suffix == ".html":
            ctype = "text/html"
        elif target.suffix == ".js":
            # Service worker registration requires a JavaScript MIME type.
            ctype = "text/javascript"
        else:
            ctype = "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", server_header)
        if path == "/cookies.html":
            # Server-set cookies for the cookie audit: the HttpOnly session
            # id (low entropy, non-credential name) and the plain preference
            # cookie carry explicit SameSite attributes, so both stay
            # finding-free. legacy_pref sends no SameSite at all: Chromium's
            # jar reports it as Lax and only the header text reveals the
            # absence, so it is the one cookie here that must earn a
            # missing_samesite finding. Their names let the audit classify
            # server-set vs script-set provenance.
            self.send_header("Set-Cookie", "php_session_id=abcdef123456abcdef; Path=/; HttpOnly; SameSite=Strict")
            self.send_header("Set-Cookie", "theme=dark; Path=/; SameSite=Lax")
            self.send_header("Set-Cookie", "legacy_pref=on; Path=/")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        # The fixture pages' POST fetches carry the request bodies under
        # test (the IDOR body surface); drain the body and answer 200 —
        # the response content is irrelevant.
        length = self.headers.get("Content-Length", "")
        if length.isdigit():
            self.rfile.read(int(length))
        self._send_html(b"")

    def _send_html(self, body: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "WessTestServer/1.0")
        self.end_headers()
        self.wfile.write(body)

    @override
    def log_message(self, format: str, *args: Any) -> None:  # silence request logging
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
        port: int = s.getsockname()[1]
        return port


@pytest.fixture
def fixture_server() -> Iterator[FixtureServer]:
    server = FixtureServer(_free_port())
    server.start()
    try:
        yield server
    finally:
        server.stop()
