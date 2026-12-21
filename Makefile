# wess task targets — thin wrappers around the project's tools (uv, node,
# npx, docker, npm).  The recipes assume a POSIX shell (sh, rm): on
# Windows, run make under WSL or Git Bash, or skip make and invoke a
# target's commands directly — each recipe below is its complete command
# list (e.g. test-python is `uv run pytest -q -n auto`).

.PHONY: test test-coverage test-python test-js test-python-coverage test-js-coverage lint lint-python lint-js format format-python format-js format-fix clean audit setup setup-runtime setup-runtime-deps setup-dev install dead-code serve-example demo docker test-packaging quality-gates

CURRENT_DIR := $(CURDIR)

test: test-python test-js

test-coverage: test-python-coverage test-js-coverage

lint: lint-python lint-js

format: format-python format-js

setup: setup-runtime setup-dev

install: install-runtime install-dev

quality-gates: lint format dead-code audit test-coverage

setup-runtime:
	@echo "\n==== Running setup-runtime\n"
	curl -LsSf https://astral.sh/uv/install.sh | sh
	uv run playwright install chromium

setup-runtime-deps:
	@echo "\n==== Installing system dependencies for Chromium (requires sudo)\n"
	uv run playwright install-deps chromium
	
setup-dev:
	@echo "\n==== Running setup-dev\n"
	docker pull ghcr.io/gitleaks/gitleaks:latest
	docker pull ghcr.io/google/osv-scanner:latest

install-runtime:
	@echo "\n==== Running install-runtime\n"
	uv sync

install-dev:
	@echo "\n==== Running install-dev\n"
	npm install

dead-code:
	@echo "\n==== Running dead-code scan\n"
	uv run vulture .

test-python:
	@echo "\n==== Running python tests\n"
	uv run pytest -q -n auto

test-js:
	@echo "\n==== Running javascript tests\n"
	for f in tests/node/*.test.js; do node "$$f"; done

test-python-coverage:
	@echo "\n==== Running python coverage\n"
	uv run pytest -q -n auto --cov=wess

test-js-coverage:
	@echo "\n==== Running javascript coverage\n"
	npm run test:coverage

test-packaging:
	@echo "\n==== Running packaging integration tests (Docker image)\n"
	WESS_PACKAGING_TESTS=1 uv run pytest tests/test_packaging.py -v

docker:
	@echo "\n==== Building the Docker image (wess:latest + wess:v<version>)\n"
	@VERSION=$$(uv run python -c 'import wess; print(wess.__version__)'); \
	docker build -f packaging/Dockerfile --build-arg WESS_VERSION=$$VERSION -t wess:latest -t wess:v$$VERSION .

lint-python:
	@echo "\n=== Linting python code\n"
	uv run ruff check .
	uv run pyrefly check

lint-js:
	@echo "\n=== Linting javascript code\n"
	npx eslint wess/core/ tests/node/

format-python:
	@echo "\n=== Checking python formatting\n"
	uv run ruff format --check .

format-js:
	@echo "\n=== Checking javascript formatting\n"
	npx prettier --check wess/core/ tests/node/

format-fix:
	@echo "\n=== Fixing formatting (python + javascript)\n"
	uv run ruff format .
	npx prettier --write wess/core/ tests/node/

clean:
	@echo "\n=== Clean\n"
	rm -rf .pytest_cache node_modules/.cache
	rm -rf reports

audit:
	@echo "\n=== npm audit"
	npm audit
	@echo "\n=== uv audit"
	uv audit
	@echo "\n=== osv-scanner (lockfile vulnerabilities via OSV)"
	docker run --rm -v $(CURRENT_DIR):/path:ro ghcr.io/google/osv-scanner:latest scan source --recursive /path
	@echo "\n=== bandit scan of src code"
	uv run bandit -r wess/
	@echo "\n=== bandit scan of test code"
	uv run bandit -s B101 -r tests
	@echo "\n=== gitleaks scan"
	docker run -v $(CURRENT_DIR):/path:ro ghcr.io/gitleaks/gitleaks:latest dir /path --verbose
	docker run -v $(CURRENT_DIR):/path:ro ghcr.io/gitleaks/gitleaks:latest git /path --verbose

serve-example:
	@echo "\n==== Serving the wess example page ====\n"
	@echo "  examples/ is served at http://localhost:8000"
	@echo "  Scan it with:  uv run wess scan http://localhost:8000"
	@echo ""
	uv run python examples/serve.py

demo:
	@echo "\n==== wess demo: serve the example page, scan it then tear down ====\n"
	@echo ""
	uv run python examples/demo.py
