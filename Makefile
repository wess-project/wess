# wess task targets — thin wrappers around the project's tools (uv, node,
# npx, docker, npm).  The recipes assume a POSIX shell (sh, rm): on
# Windows, run make under WSL or Git Bash, or skip make and invoke a
# target's commands directly — each recipe below is its complete command
# list (e.g. test-python is `uv run pytest -q -n auto`).

.PHONY: test coverage test-python test-js test-python-coverage test-js-coverage lint lint-python lint-js format format-python format-js clean audit setup install dead-code serve-example docker test-packaging

CURRENT_DIR := $(CURDIR)

test: test-python test-js

coverage: test-python-coverage test-js-coverage

lint: lint-python lint-js

format: format-python format-js

setup:
	@echo "\n==== Running setup\n"
	docker pull ghcr.io/gitleaks/gitleaks:latest
	docker pull ghcr.io/google/osv-scanner:latest

install:
	@echo "\n==== Running install\n"
	uv sync
	npm install

dead-code:
	@echo "\n==== Running dead-code scan\n"
	uv run vulture .

test-python:
	@echo "\n==== Running python tests\n"
	uv run pytest -q -n auto

test-js:
	@echo "\n==== Running javascript tests\n"
	node tests/node/secret_matcher.test.js
	node tests/node/probe_helpers.test.js
	node tests/node/storage_probe.test.js
	node tests/node/indexeddb_probe.test.js
	node tests/node/cache_probe.test.js
	node tests/node/opfs_probe.test.js
	node tests/node/sw_probe.test.js
	node tests/node/token_analysis.test.js
	node tests/node/posture_probe.test.js
	node tests/node/quota_probe.test.js
	node tests/node/escapes_probe.test.js
	node tests/node/walker.test.js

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
	npx prettier --check wess/core/ tests/node/

format-python:
	@echo "\n=== Formatting python code\n"
	uv run ruff format .

format-js:
	@echo "\n=== Formatting javascript code\n"
	npx prettier --write wess/core/ tests/node/

clean:
	@echo "\n=== Clean\n"
	rm -rf .pytest_cache node_modules/.cache
	rm -rf reports

audit:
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
	@echo "  Optional (enables the cve_match demo, one-time):"
	@echo "    uv run python examples/seed_cve_cache.py"
	@echo "  Afterwards, re-sync the CVE cache from scratch:"
	@echo "    uv run wess sync-cache --source all --fresh"
	@echo ""
	uv run python examples/serve.py

