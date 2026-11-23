# wess — Webpage Security Scanner

In-browser JS introspection + network analysis for authorized web security audits.

## Project Structure

```
wess/
├── pyproject.toml          # uv project, entry point, tool config
├── uv.lock
├── package.json            # npm: eslint, prettier
├── eslint.config.js        # ESLint flat config (JS source + tests)
├── .prettierrc.json        # Prettier config (printWidth 100, tabWidth 4)
├── Makefile                # make test / lint / format
├── PLAN.md                 # Full implementation plan (v0.0 → v0.5)
├── README.md
│
├── wess/                   # Python package
│   ├── __init__.py         # __version__
│   ├── cli/
│   │   ├── __init__.py
│   │   ├── app.py          # Typer CLI: scan, show-config, sync-cache
│   │   └── config.py       # Pydantic models, YAML loading, JS pattern validation
│   ├── config/
│   │   └── default.yaml    # Built-in defaults (secrets, network, walker)
│   ├── core/
│   │   ├── __init__.py
│   │   ├── browser.py      # Playwright controller (start/navigate/title/stop)
│   │   ├── orchestrator.py # run_scan: browser lifecycle → exit code
│   │   └── scanner/
│   │       ├── __init__.py
│   │       └── secret_matcher.js  # JS: entropy + regex matching (v0.1)
│   └── utils/
│       ├── __init__.py
│       └── logging.py      # Rich console + logging setup
│
└── tests/
    ├── conftest.py         # FixtureServer (ThreadingHTTPServer), run_async
    ├── fixtures/
    │   └── pages/
    │       ├── index.html  # Basic page
    │       ├── secret.html # Page with a fake API key
    │       └── circular.html  # Circular JS object graph
    ├── node/
    │   └── secret_matcher.test.js  # Node tests for JS matcher
    ├── test_config.py      # Config model + validation tests
    ├── test_browser.py     # Browser controller tests (mocked Playwright)
    ├── test_cli.py         # CLI command tests (Typer CliRunner)
    └── test_integration.py # Real Chromium tests (@pytest.mark.integration)
```

## Prerequisites

- **Python ≥ 3.12** (managed by [uv](https://docs.astral.sh/uv/))
- **Node.js** (for the JS matcher tests, ESLint, Prettier)
- **GNU Make** (for the `Makefile` targets)
- Chromium (installed automatically via Playwright)

## Setup

```bash
# Install Python dependencies (creates .venv)
uv sync

# Install Chromium for Playwright (one-time)
uv run playwright install chromium

# Install JS dev dependencies (eslint, prettier)
npm install
```

## Running the CLI

The entry point is `wess` (console script). Use `uv run wess` to invoke it
without activating the venv.

### `wess scan <url>`

Scan a single page (plus its iframes/shadow roots).

```bash
uv run wess scan https://example.com \
  --confirm-authorization "I have written permission from the owner of example.com"
```

| Option | Description |
|---|---|
| `--config PATH` | Path to a YAML config file (overrides built-in defaults) |
| `--output DIR` | Report output directory (default: `./reports`) |
| `--headless` / `--no-headless` | Run browser headless (default: headless) |
| `--active` | Enable interaction mode (v0.3) |
| `--timeout SECS` | Page load timeout (default: 30) |
| `--request-delay MS` | Delay between requests (default: 500) |
| `--max-depth N` | Max JS object graph depth (default: 5) |
| `--confirm-authorization TEXT_OR_FILE` | **Required.** Inline text or path to a signed authorization file |
| `-v` / `-vv` | Increase log verbosity (INFO / DEBUG) |

Exit codes: `0` = ok, `2` = error (missing auth, bad config, unreachable target, timeout).

### `wess show-config`

Print the merged configuration (built-in defaults + optional `--config` file) as YAML.

```bash
uv run wess show-config
uv run wess show-config --config my-config.yaml
```

### `wess sync-cache`

Sync the local CVE cache (placeholder in v0.0; implemented in v0.2).

```bash
uv run wess sync-cache --source nvd
uv run wess sync-cache --source github-advisory
uv run wess sync-cache --source all
```

## Configuration

Built-in defaults live in `wess/config/default.yaml`. Override them with a
YAML file passed via `--config`:

```yaml
# my-config.yaml
timeout_seconds: 60
request_delay_ms: 1000
headless: false
output_dir: /tmp/wess-reports
secrets:
  entropyMinLength: 12
  patterns:
    - name: AWS-Access-Key
      pattern: "(?i)AKIA[0-9A-Z]{16}"
      severity: high
```

CLI flags override config-file values. Config-file values override built-in
defaults. Unknown keys in the config file are rejected (Pydantic `extra="forbid"`).

## Running Tests

### All tests (Python + JavaScript)

```bash
make test
```

Runs `uv run pytest -q` (66 tests) and `node tests/node/secret_matcher.test.js` (7 tests).

### Python tests (pytest)

```bash
# All tests (unit + integration, ~10s)
uv run pytest -q

# Unit tests only (skip real Chromium, ~2s)
uv run pytest -m "not integration" -q

# Integration tests only (real Chromium + local fixture server)
uv run pytest -m integration -q

# A single test file
uv run pytest tests/test_config.py -v
```

### JS tests (Node)

```bash
node tests/node/secret_matcher.test.js
```

## Lint, Format & Type-Check

### All checks (Python + JavaScript)

```bash
make lint
```

Runs `ruff check`, `mypy --strict`, `eslint`, and `prettier --check`.

### Python

```bash
uv run ruff check .
uv run mypy wess
```

### JavaScript

```bash
# Lint (ESLint)
npx eslint wess/core/scanner/ tests/node/

# Check formatting (Prettier)
npx prettier --check wess/core/scanner/ tests/node/

# Auto-format
npx prettier --write wess/core/scanner/ tests/node/
```

Or via npm scripts:

```bash
npm run lint          # eslint
npm run format        # prettier --write
npm run format:check  # prettier --check
```

Or via Makefile:

```bash
make lint-js    # eslint + prettier --check
make format-js  # prettier --write
```

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Scan completed (page loaded, title printed) |
| `2` | Error: missing/empty `--confirm-authorization`, bad config, unreachable host, timeout, unknown `sync-cache` source |
