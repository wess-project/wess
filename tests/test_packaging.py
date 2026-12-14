"""Packaging integration tests — the Docker image.

Not collected by the standard suite: ``tests/conftest.py`` ignores this file
unless ``WESS_PACKAGING_TESTS=1`` is set (what ``make test-packaging``
sets), because the Docker build takes minutes.  The image is built once per
test session and then exercised end-to-end: a size cap, ``--help`` via the
image CMD, the ``wess:v<version>`` tag with its matching OCI version label,
and a real scan inside the container (fixtures mounted, server started
in-container).

Run single-process (``make test-packaging``); under xdist each worker would
build its own copy of the artifact.
"""

from __future__ import annotations

import json
import shutil
import subprocess  # nosec B404
from pathlib import Path

import pytest

import wess

pytestmark = pytest.mark.integration

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURE_PAGES = REPO_ROOT / "tests" / "fixtures" / "pages"
DOCKER = shutil.which("docker")
IMAGE = "wess:latest"


def _docker_bin() -> str:
    """Absolute docker path; the skipif guards below keep it non-None."""
    assert DOCKER is not None
    return DOCKER


# Measured image size is ~930 MB (base + Chromium's OS libs + headless
# shell + app venv, after the Dockerfile's size trims: autoremove of the
# purge orphans, stripped driver node, en-US-only locales, no ffmpeg).
# The cap leaves ~70 MB of headroom for legitimate growth while still
# failing loudly if a size regression sneaks in — e.g. the full chromium
# tree (+700 MB) or the dev group (+100 MB) creeping back.
IMAGE_SIZE_CAP_BYTES = 1_000_000_000

# Findings the fixture pages must produce in a scan by the image.
EXPECTED_FINDINGS = {"secret_key", "secret_value"}


def _run(cmd: list[str], *, timeout: int) -> subprocess.CompletedProcess[str]:
    """Run a command, raising with the captured output tail on failure."""
    # argv is repo-controlled (docker, image refs); fixed argv list, no shell,
    # no untrusted input
    proc = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=timeout, cwd=REPO_ROOT)  # nosec B603
    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout)[-2000:]
        raise RuntimeError(f"{' '.join(cmd)} failed ({proc.returncode}):\n{tail}")
    return proc


@pytest.fixture(scope="session")
def wess_image() -> str:
    """Build the Docker image once per session; return its tag."""
    if DOCKER is None:
        pytest.skip("docker is not installed")
    _run(
        [
            _docker_bin(),
            "build",
            "-f",
            "packaging/Dockerfile",
            "--build-arg",
            f"WESS_VERSION={wess.__version__}",
            "-t",
            IMAGE,
            "-t",
            f"wess:v{wess.__version__}",
            ".",
        ],
        timeout=2400,
    )
    return IMAGE


@pytest.mark.skipif(DOCKER is None, reason="docker is not installed")
def test_image_size_cap(wess_image: str) -> None:
    """The image stays under the size cap (no dev deps, no full chromium)."""
    proc = _run([_docker_bin(), "image", "inspect", wess_image, "--format", "{{.Size}}"], timeout=60)
    size = int(proc.stdout.strip())
    assert size < IMAGE_SIZE_CAP_BYTES, f"image is {size / 1e6:.0f} MB, cap is {IMAGE_SIZE_CAP_BYTES / 1e6:.0f} MB"


@pytest.mark.skipif(DOCKER is None, reason="docker is not installed")
def test_image_help(wess_image: str) -> None:
    """The image's default CMD renders the CLI help as the unprivileged user."""
    proc = _run([_docker_bin(), "run", "--rm", wess_image], timeout=120)
    assert "usage" in proc.stdout.lower()
    assert "scan" in proc.stdout


@pytest.mark.skipif(DOCKER is None, reason="docker is not installed")
def test_image_version_tag(wess_image: str) -> None:
    """The image carries a wess:v<version> tag whose OCI label matches."""
    version = wess.__version__
    versioned_tag = f"{wess_image.rsplit(':', 1)[0]}:v{version}"
    proc = _run(
        [
            _docker_bin(),
            "image",
            "inspect",
            versioned_tag,
            "--format",
            '{{index .Config.Labels "org.opencontainers.image.version"}}',
        ],
        timeout=60,
    )
    assert proc.stdout.strip() == version


@pytest.mark.skipif(DOCKER is None, reason="docker is not installed")
def test_image_scan(wess_image: str) -> None:
    """A real scan inside the container finds the fixture secrets.

    The fixture pages are mounted read-only and served by an in-container
    http.server, so the test needs no host networking.  The JSON report is
    cat'ed to stdout (wess logs go to stderr) for parsing.
    """
    script = (
        "python -m http.server 8123 -d /fixtures >/dev/null 2>&1 & "
        "sleep 1; "
        "wess scan http://127.0.0.1:8123/secret.html --offline "
        "--output-format json --output /tmp/out >/dev/null; "
        "cat /tmp/out/*-scan-report.json"
    )
    proc = _run(
        [
            _docker_bin(),
            "run",
            "--rm",
            "-v",
            f"{FIXTURE_PAGES}:/fixtures:ro",
            "--entrypoint",
            "sh",
            wess_image,
            "-c",
            script,
        ],
        timeout=600,
    )
    data = json.loads(proc.stdout)
    finding_types = {f["finding_type"] for f in data["findings"]}
    assert finding_types >= EXPECTED_FINDINGS, f"missing findings: {finding_types}"
