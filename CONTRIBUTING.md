# Contributing to wess

This document covers the development workflow: prerequisites, setup, and the
quality gates every change should pass.

Project layout lives in
[docs/project-structure.md](docs/project-structure.md). Runtime behaviour and CLI
details live in the [README](README.md).

## Prerequisites

Python ≥ 3.12, Make, Docker, Node.js ≥ 24.x.

## Project setup

```bash
make setup      # setup-runtime (uv + Chromium) + setup-dev (gitleaks/osv-scanner images)
make install    # install-runtime (uv sync) + install-dev (npm install)
```

- `setup-dev` pulls Docker images needed for `make audit`.
- Prefer the `make` targets over invoking the tools directly. They pin the
  exact command sets the quality gates use.

## Quality gates

The gates are the local pre-commit bar as there no CI workflow yet. You can run the convenience command `make quality-gates` before committing.

| Gate | Command | Role |
|---|---|---|
| Runs all gates apart from packaging tests | `make quality-gates` | Convienience command that runs `lint format dead-code audit test-coverage`  |
| Tests | `make test` | Full test suites (unit, integration) for Python and JS |
| Lint & types | `make lint` | Python and JS linting |
| Format | `make format` | Formatting checks for Python and JS. Run `make format-fix` to fix any errors. |
| Test coverage | `make test-coverage` | Python and JS test coverage. Informational, no enforced minimum |
| Dead code | `make dead-code` | Runs `vulture` over the repo. False positives can be ignored in [`pyproject.toml`](pyproject.toml) |
| Audit | `make audit` | Dependency + code security: `uv audit`, osv-scanner, bandit and gitleaks |
| Packaging | `make test-packaging` | Docker image build + fixture scans. Run before image/release changes |

| Utility | Command | Role |
|---|---|---|
| Format fix | `make format-fix` | Fixes format errors for Python and JS code |
| Packaging build | `make docker` | Build `wess:latest` + `wess:v<version>` (first build downloads Chromium) |

Notes:

- `make test-packaging` runs single-process on purpose — under xdist each
  worker would build its own image.
- Docker is needed for the audit and packaging gates (osv-scanner,
  gitleaks, the image build)
- `uv audit` and osv-scanner read the lockfile; bandit covers Python source;
  gitleaks scans the working tree and git history for secrets.

## Running subsets

```bash
# JS
make lint-js                      # eslint only
make format-js                    # prettier --check only
make test-js                      # js tests only

node tests/node/secret_matcher.test.js  # single JS test file

# Python
make lint-python                  # ruff + pyrefly only
make format-python                # ruff format --check only
make test-python                  # pytest only

uv run pytest -m "not integration" -q   # unit tests only (skip Chromium)
uv run pytest -m integration -q         # integration tests only (real Chromium)

# Other
make serve-example                # serve the bundled demo page on :8000
```

Tests marked with the `integration` marker use a real Chromium browser. Everything else is Chromium-free.

## Where documentation lives

- [docs/project-structure.md](docs/project-structure.md): the tree and what each
  part does
- [README](README.md): how to run, prerequisites, CLI reference,
  configuration overview
- [docs/bundled-example.md](docs/bundled-example.md): what the bundled demo page
  shows each finding type firing
- [docs/config.md](docs/config.md): per-field configuration reference
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md): Contributor Covenant v3.0, the code of conduct this project follows
