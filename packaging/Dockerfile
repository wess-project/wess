# syntax=docker/dockerfile:1
# wess scan image — two stages, sized for what a scan actually needs:
# the Python app + deps (uv-frozen, no dev group, bytecode-compiled),
# Playwright's Chromium, and only the OS libraries Chromium loads.
#
#   make docker    # tags wess:latest + wess:v<version>; or directly:
#   docker build -f packaging/Dockerfile --build-arg WESS_VERSION=<version> -t wess:latest .
#   docker run --rm -it wess scan https://example.com --output-format html --output /work
#
# Build context is the repo root (the Dockerfile copies pyproject.toml,
# uv.lock and wess/ — .dockerignore keeps the context small).  The image
# runs the `wess` console script as its entrypoint; reports default to
# /work and the CVE cache to /home/wess/.wess — mount volumes for either
# (see the "Docker" section of README.md).

# ---------------------------------------------------------------------------
# Stage 1: resolve + install the app and download the browser
# ---------------------------------------------------------------------------
FROM python:3.12-slim-trixie AS build

COPY --from=ghcr.io/astral-sh/uv:0.13 /uv /usr/local/bin/uv

ENV UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1 \
    UV_PYTHON_DOWNLOADS=never

WORKDIR /app

# Dependency layer: cached until the manifests change.  --no-install-project
# skips wess itself; --no-editable installs it as a real package later, so
# the final image needs no source tree.
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project --no-editable

# App layer.
COPY wess ./wess
RUN uv sync --frozen --no-dev --no-editable \
    && rm -rf /root/.cache/uv

# Browsers to a fixed path so the final stage copies one tree.  The download
# runs through Playwright's bundled node, which needs libatomic1 on slim;
# --no-dev keeps the dev group out of the browser step's environment sync.
#
# Size trims (the packaging integration test verifies the result):
# - --only-shell installs just the headless shell (~282 MB) instead of the
#   full chromium tree (~700 MB).  Default headless scans work;
#   `--no-headless` is NOT available in the image — headed mode needs a
#   display the container does not have, and the full chromium binary.
#   (Playwright has no headless→full-chromium fallback; headless launches
#   hard-require the shell.)
# - The installer also fetches ffmpeg (~5 MB) and ~40 locale packs (~50 MB)
#   that a scan never touches: wess records no video, and the headless
#   shell only loads en-US.pak.  Both are deleted below.
# - The bundled node ships with debug symbols; `strip` reclaims ~33 MB.
#
# The trailing `uv sync` matters: `uv run` re-syncs the environment and
# reinstalls the project as editable (.pth pointing at /app/wess), which the
# source-less final image cannot resolve — the last sync restores the
# real (non-editable) wheel install.
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
RUN apt-get update \
    && apt-get install -y --no-install-recommends libatomic1 binutils \
    && rm -rf /var/lib/apt/lists/* \
    && uv run --no-dev playwright install chromium --only-shell \
    && uv sync --frozen --no-dev --no-editable \
    && rm -rf /ms-playwright/ffmpeg-* \
    && find /ms-playwright -path '*/locales/*' -name '*.pak' ! -name 'en-US.pak' -delete \
    && strip --strip-all /app/.venv/lib/python3.12/site-packages/playwright/driver/node \
    && rm -rf /root/.cache/uv

# ---------------------------------------------------------------------------
# Stage 2: runtime — app venv + browser tree + Chromium's OS libraries
# ---------------------------------------------------------------------------
FROM python:3.12-slim-bookworm

# Version baked in by the builder (make docker / the packaging tests pass
# wess.__version__); a raw `docker build` without the arg gets "dev".
ARG WESS_VERSION=dev

LABEL org.opencontainers.image.title="wess" \
      org.opencontainers.image.description="Webpage security scanner: in-browser JS introspection + network analysis" \
      org.opencontainers.image.version=${WESS_VERSION}

ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    PATH="/app/.venv/bin:$PATH"

COPY --from=build /ms-playwright /ms-playwright
COPY --from=build /app/.venv /app/.venv

# Chromium's and the driver node's runtime libraries.  install-deps (from
# the copied venv) runs as root here, before the user switch; libatomic1 is
# what the bundled node links against on slim.
#
# libgl1-mesa-dri + libllvm15 (~139 MB) come in as install-deps pulls and
# are pure waste here: the headless shell renders through its bundled
# SwiftShader (libGLESv2/libEGL/libvk_swiftshader in the browser tree), so
# the system GL stack is never loaded.  Verified by the packaging
# integration test — if a Playwright bump changes that, the test fails.
# The purge leaves their dependencies orphaned — libicu72, libz3-4 and X11/
# drm leftovers (~68 MB); `autoremove --purge` collects them in this same
# layer.  The apt lists are dropped in this same layer.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libatomic1 \
    && playwright install-deps chromium \
    && apt-get purge -y libgl1-mesa-dri libllvm15 \
    && apt-get autoremove --purge -y \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Unprivileged runtime user — container hygiene, not a sandbox requirement:
# the --only-shell tree ships no setuid sandbox helper, and Playwright
# launches Chromium with --no-sandbox by default (its chromiumSandbox
# option defaults to false; wess does not override it).
RUN useradd --create-home --uid 10001 wess \
    && mkdir -p /work \
    && chown wess:wess /work
USER wess

WORKDIR /work

ENTRYPOINT ["wess"]
CMD ["--help"]
