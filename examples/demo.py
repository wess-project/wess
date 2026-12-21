"""One-shot demo: serve the bundled example page and scan it online.

    uv run python examples/demo.py [--port N]

- Runs examples/serve.py on a free port
- Runs a scan via wess scan (CVE matches are resolved live from NVD, GitHub Advisory and OSV)
- Shuts the server down and exits with the scan's code.

For a persistent server to browse by hand, run "make serve-example" instead.
"""

from __future__ import annotations

import argparse
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

EXAMPLES_DIR = Path(__file__).resolve().parent
SERVE = EXAMPLES_DIR / "serve.py"

# How long to wait for the example server to accept connections.
READY_TIMEOUT = 15.0


def _free_port() -> int:
    """Ask the OS for an unused TCP port."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_ready(proc: subprocess.Popen[bytes], port: int, timeout: float = READY_TIMEOUT) -> bool:
    """Block until ``port`` accepts a connection, or ``proc`` exits/timeout elapses."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:  # server died on startup (e.g. port already in use)
            return False
        try:
            sock = socket.create_connection(("127.0.0.1", port), timeout=0.25)
        except OSError:
            time.sleep(0.1)
        else:
            sock.close()
            return True
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Serve the wess example page and scan it.")
    parser.add_argument("--port", type=int, default=None, help="Port to serve on (default: a free port).")
    args = parser.parse_args()
    port = args.port if args.port is not None else _free_port()
    url = f"http://localhost:{port}/"

    # 1. Serve the example page, capturing its output for a failure diagnostic.
    fd, log_name = tempfile.mkstemp(prefix="wess-demo-server-", suffix=".log")
    os.close(fd)
    log_path = Path(log_name)
    server: subprocess.Popen[bytes] | None = None
    try:
        with log_path.open("wb") as fh:
            server = subprocess.Popen([sys.executable, str(SERVE), "--port", str(port)], stdout=fh, stderr=fh)
            if not _wait_ready(server, port):
                detail = log_path.read_text(errors="replace")
                sys.stderr.write(f"Example server did not become ready on port {port}:\n{detail}\n")
                return 1
        sys.stdout.write(f"\n  Example page: {url}\n")
        sys.stdout.write("  Scanning online against the live CVE feeds...\n\n")
        # 2. Scan - inherit stdio so the report renders exactly as `wess scan` shows it.
        #    Flush first: on a pipe the lines above stay buffered and would otherwise surface only after the child's report.
        sys.stdout.flush()
        scan = subprocess.run([sys.executable, "-m", "wess.cli.app", "scan", url], check=False)
    except KeyboardInterrupt:
        sys.stderr.write("\nDemo interrupted.\n")
        return 130
    else:
        return scan.returncode
    finally:
        if server is not None and server.poll() is None:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait(timeout=5)
        log_path.unlink(missing_ok=True)


if __name__ == "__main__":
    raise SystemExit(main())
