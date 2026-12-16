# wess — Webpage Security Scanner

In-browser JS introspection + network analysis for authorized web security audits.

## Project Structure

```
wess/
├── pyproject.toml          # uv project, entry point, tool config
├── uv.lock
├── package.json            # npm: eslint, prettier
├── eslint.config.js        # ESLint flat config (JS source + tests)
├── .prettierrc.json        # Prettier config (printWidth 120, tabWidth 4)
├── .dockerignore           # Build-context exclusions for packaging/Dockerfile
├── Makefile                # make test / lint / format / dead-code
├── PLAN.md                 # Full implementation plan (v0.0 → v0.5)
├── README.md
│
├── docs/
│   ├── config.md                  # Per-field configuration reference
│   ├── cve-cache-maintenance.md   # CVE cache operations: scheduling, pacing, resume/fresh, recovery
│   └── parallel-sync-scan.md      # sync-cache ‖ scan concurrency analysis and measurements
│
├── examples/               # Self-contained scan demo — see "Try the bundled example"
│   ├── serve.py            # Demo server: Jetty banner, /wp-admin route, cookie variants, jquery stub, posture child
│   ├── index.html          # One section per risk_mapping finding type
│   ├── sw.js               # Service worker with a value-tier canary (scanned by the SW probe)
│   └── seed_cve_cache.py   # Optional: seed CVE-2025-1948 into the CVE cache (cve_match demo)
│
├── packaging/              # Docker image recipe
│   └── Dockerfile          # Two-stage image: uv-frozen app + headless-shell Chromium, non-root
│
├── wess/                   # Python package
│   ├── __init__.py         # __version__
│   ├── cli/
│   │   ├── __init__.py
│   │   └── app.py          # Typer CLI: scan, show-config, sync-cache
│   ├── config/
│   │   ├── __init__.py     # Public API: load_config, ConfigError, config models
│   │   ├── default.yaml    # Built-in defaults (every config value, single source of truth)
│   │   ├── engine/         # Engine-internal data, one YAML per section (never user-configurable): detection patterns, bounds, name lists, curated tables
│   │   │   ├── cache.yaml            # CVE cache location + feed tuning: endpoints, page sizes, inter-page delays, retry schedules
│   │   │   ├── confidence_bands.yaml # Confidence score -> band label floors
│   │   │   ├── finding_scoring.yaml  # Finding type -> fixed (severity, confidence) scoring policy for both languages
│   │   │   ├── libraries.yaml        # Curated JS library signature tables: aliases, probe filenames, self-hosted names
│   │   │   ├── network.yaml          # Fingerprint headers, suspicious-path regexes, body-preview + binary-content caps
│   │   │   ├── posture.yaml          # Permissions and feature-policy name lists
│   │   │   ├── probe_limits.yaml     # Storage probe walk bounds + escape-instrumentation recording caps
│   │   │   ├── risk_mapping.yaml     # Finding type -> risk description wording
│   │   │   ├── secrets.yaml          # Secret-detection patterns, vendor placeholder values, entropy tiers
│   │   │   └── sync.yaml             # CVE feed reference-count cap
│   │   ├── vocabulary.py   # The closed name sets the config layer enforces (output formats, severities, CVE sources, storage surfaces)
│   │   ├── user_models.py  # User-facing Pydantic models (walker, storage, CLI, scan): default.yaml sections
│   │   ├── engine_models.py # Engine-only Pydantic models (bounds, patterns, curated tables): the engine config, never user-mergeable
│   │   ├── defaults.py     # Cached default.yaml reads, ConfigError, deep merge
│   │   └── loading.py      # The one layered loader: default.yaml < --config file < flags
│   ├── core/
│   │   ├── __init__.py
│   │   ├── browser.py      # Playwright controller (start/navigate/title/cookies/stop)
│   │   ├── cve.py          # CveDetail: report-facing CVE model attached to cve_match findings
│   │   ├── findings.py     # The Finding dataclass + report ordering/filter helpers (severity rank, min-confidence/min-severity drops)
│   │   ├── locations.py    # The location grammar: URL/beacon/@origin shapes, durable-bucket prefixes, origin_of/with_origin
│   │   ├── network.py      # Passive network capture (v0.2: request/response records)
│   │   ├── orchestrator.py # run_scan: ordered stage pipeline (ScanContext + STAGES) — capture → walk → match → libraries → storage → posture → filters → report
│   │   ├── report.py       # Output format renderers (console, csv, json, html) + the plain-text executive summary renderer
│   │   ├── report_assets.py # HTML report static assets: STYLE/SCRIPT/TEMPLATE read from the sibling files
│   │   ├── report_script.js # HTML report table controls: sorting + filtering (self-contained, no deps)
│   │   ├── report_style.css # HTML report page styling
│   │   ├── report_template.html # HTML report page skeleton ({url}/{count}/{style}/{body}/{script} placeholders)
│   │   ├── walker.js       # In-browser JS object graph traversal asset (matcher spliced in by walker.py; node-tested)
│   │   ├── walker.py       # In-browser JS object graph traversal bridge
│   │   └── scanner/
│   │       ├── __init__.py
│   │       ├── adapter.py    # SecretScanner adapter: raw in-browser finding dicts -> Finding (detection lives in secret_match*)
│   │       ├── library_signatures.py # Curated signatures: name aliases + probe specs + versioned filenames
│   │       ├── libraries.py  # JS library fingerprinting: name + version inventory (CDN URLs, filenames, banners, globals)
│   │       ├── postprocess.py # Cross-surface post-processing: value-hash dedup, storage↔network correlation, network JWT analysis, persistence severity elevation
│   │       ├── posture.py   # Posture probe finding model: PostureFinding + build_posture_findings
│   │       ├── probe_assets.py # Shared splice contract: secret_matcher.js + probe_helpers.js inlined into the walker script and the probe assets
│   │       ├── probe_helpers.js # JS: shared probe helpers (pushAt, readBodyExcerpt, readBlobSlice, compilePattern, envelope) spliced into the value-bearing probes
│   │       ├── secret_matcher.js  # JS: regex + Shannon entropy matching
│   │       ├── secret_match.py  # Python matcher mirror + browser-IPC payload (same tiers & preview policy)
│   │       ├── storage/    # Client-side storage audit: cookie secrets + flag hygiene + Web Storage / IndexedDB / Cache API / OPFS / Service Worker / Push / Posture / Quota inventory / Escape-surface probes + JWT token analysis
│   │       │   ├── __init__.py      # Re-export layer: the one import path for the package's 28 public names
│   │   │   ├── assets.py        # Shipped probe-asset paths + script builders (matcher + helpers splice contract)
│   │       │   ├── cookies.py       # Python-side cookie audit: secret matching, JWT analysis, flag checks, Set-Cookie header inspection
│   │       │   ├── inventory.py     # Quota/persistence inventory probe
│   │       │   ├── lazy.py          # Lazy/SPA second-probe pass + snapshot diff
│   │       │   └── runners.py       # Per-frame probe runner + probe entry points + escape-surface gating + value-bearing surface set
│   │       ├── vuln.py     # Header fingerprinting, suspicious paths, CVE lookup (online/offline), JS library CVE matching (v0.2)
│   │       ├── storage_probe.js    # Web Storage probe asset
│   │       ├── indexeddb_probe.js  # IndexedDB probe asset
│   │       ├── cache_probe.js      # Cache API probe asset
│   │       ├── opfs_probe.js       # OPFS probe asset
│   │       ├── sw_probe.js         # Service Worker + Push probe asset
│   │       ├── posture_probe.js    # Posture probe asset
│   │       ├── quota_probe.js      # Quota/persistence inventory probe asset
│   │       ├── escapes_init.js     # Escape-surface instrumentation (context init script)
│   │       └── escapes_probe.js    # Escape-surface probe asset
│   ├── db/
│   │   ├── __init__.py     # Exports CveDatabase, CveRow, CveSync, ProgressCallback, SyncResult, SyncSource
│   │   ├── models.py       # SQLite CVE cache (composite-PK schema, lookup, upsert, alias resolution, source/ghsa_id provenance, cache-summary reads) + open-or-degrade factory
│   │   ├── aliases.py      # Server-header token → product resolution query chain (curated tokens, pair/vendor fallbacks)
│   │   ├── online.py       # Live-feed CVE queries for online scans: NVD virtual-match, GitHub affects, OSV query, in-memory seeding
│   │   └── sync/           # NVD + GitHub Advisory + OSV feed sync (settings injected, no config reads)
│   │       ├── __init__.py # Re-export layer: CveSync, SyncResult, SyncSource, ProgressCallback
│   │       ├── base.py     # CveSync engine: feed loops, backoff/retry, checkpoint/resume, result shapes
│   │       ├── github.py   # GitHub Advisory payload mapper (pure function)
│   │       ├── nvd.py      # NVD payload mapper + CPE range extraction (pure functions)
│   │       ├── osv.py      # OSV payload mapper (pure function)
│   │       └── parsing.py  # Shared parsing helpers: version ranges, CVSS/severity, CWE, references
│   └── utils/
│       ├── __init__.py
│       └── logging.py      # Rich console + logging setup
│
└── tests/
    ├── conftest.py         # Shared fixtures: config redirects + writers, db, mock_http, sync_logs, FixtureServer
    ├── builders.py         # Shared API payload builders (NVD / GitHub Advisory / OSV fixtures)
    ├── helpers.py          # Shared test helpers: factories, secret + JWT constants, sync infra
    ├── fixtures/
    │   └── pages/
    │       ├── index.html      # Basic page
    │       ├── secret.html     # Page with fake AWS keys
    │       ├── circular.html   # Circular JS object graph
    │       ├── shadow.html     # Shadow DOM + ghp_ secret
    │       ├── nested_shadow.html # Nested shadow roots: JS property + DOM content canaries (walker penetration)
    │       ├── exclusions.html # Exclusion pattern + high-entropy non-secret
    │       ├── longpoll.html   # SPA-like: holds a connection open (never idles)
    │       ├── apache.html     # Apache Server header + /wp-admin reference (v0.2)
    │       ├── cookies.html    # Script-set cookies: auth_token + long-lived (storage audit)
    │       ├── storage.html    # localStorage/sessionStorage canaries (Web Storage probe)
    │       ├── storage_frame.html  # Cross-origin iframe parent (storage probe)
    │       ├── storage_child.html  # Cross-origin iframe: sessionStorage secret
    │       ├── indexeddb.html    # appdb canaries (IndexedDB probe)
    │       ├── cache.html        # wess-fixture cache canaries (Cache API probe)
    │       ├── opfs.html         # wess-fixture OPFS files (OPFS probe)
    │       ├── sw.html           # Registers the fixture worker (SW probe)
    │       ├── sw.js             # Fixture worker: claims control + AKIA canary (SW probe)
    │       ├── lazy_storage.html # Lazy/SPA writes after the initial snapshot (second-probe pass)
    │       ├── escapes.html      # sendBeacon / BroadcastChannel / wildcard postMessage canaries (escape surfaces)
    │       ├── tokens.html       # JWT canaries: storage + cookie + network (token analysis)
    │       ├── libraries.html    # CDN-path script + banner script + fake globals (library inventory)
    │       ├── ajax/libs/fakelib/1.2.3/  # CDN-path-shaped script (URL is the fingerprint)
    │       │   └── fakelib.js    # served as JS so the request finishes and is recorded
    │       ├── assets/           # Library-inventory fixture scripts
    │       │   └── mylib.js      # License banner: MyLib v1.2.3
    │       ├── static/js/        # Filename-shaped library assets
    │       │   └── jquery-3.7.1.js # Version-in-filename: jquery 3.7.1 (library inventory)
    │       ├── url_secrets.html  # Secrets riding record URLs (query-parameter pass)
    │       ├── posture_frame.html  # Cross-origin iframe parent (posture probe)
    │       ├── posture_child.html  # Iframe child: camera/microphone blocked (posture probe)
    │       ├── iframe_secret.html   # Same-origin iframe parent (walker follow_iframes)
    │       ├── iframe_child_secret.html # Iframe child: AKIA canary only the walk can reach
    │       └── deep.html            # Three-level nested window graph (max_depth pruning)
    ├── node/
    │   ├── dump_matcher_findings.js # Parity harness driven by test_matcher_parity.py (not a test itself)
    │   ├── load_asset.js        # Shared asset loader for the node suites: JS twin of probe_assets.py (not a test itself)
    │   ├── probe_helpers.test.js # Node tests for the shared probe helpers (compilePattern, envelope, pushAt, blob/body readers)
    │   ├── secret_matcher.test.js  # Node tests for JS matcher (27 tests)
    │   ├── storage_probe.test.js   # Node tests for the Web Storage probe asset
    │   ├── indexeddb_probe.test.js # Node tests for the IndexedDB probe asset
    │   ├── cache_probe.test.js # Node tests for the Cache API probe asset
    │   ├── opfs_probe.test.js  # Node tests for the OPFS probe asset
    │   ├── sw_probe.test.js     # Node tests for the Service Worker + Push probe asset
    │   ├── token_analysis.test.js # Node tests for the JWT analyzer
    │   ├── posture_probe.test.js  # Node tests for the Posture probe asset
    │   ├── quota_probe.test.js    # Node tests for the Quota inventory probe asset
    │   └── escapes_probe.test.js  # Node tests for the escape instrumentation + probe assets
    ├── test_config.py      # Config model + validation tests
    ├── test_config_cache.py # CacheEngine + engine config parity
    ├── test_config_defaults.py # Shipped-config helpers: format_violations + text-read cache
    ├── test_config_engine.py # Engine config surface: EngineConfig model + engine/user isolation
    ├── test_docs_config.py # docs/config.md ↔ default.yaml field parity (both directions)
    ├── test_docs_structure.py # README project tree ↔ shipped-files guard
    ├── test_browser.py     # Browser controller tests (mocked Playwright)
    ├── test_cli.py         # CLI command tests (Typer CliRunner)
    ├── test_cli_sync.py    # sync-cache CLI tests (mocked transport)
    ├── test_cve.py         # Report-facing CVE detail model tests (core/cve.py)
    ├── test_db_models.py   # CveDatabase schema, upsert, lookup, sync state
    ├── test_locations.py   # Location grammar: host/origin parsing, third-party classification, durable-bucket prefixes
    ├── test_online.py      # Online CVE lookups (mocked HTTP): feed queries, pagination, degradation
    ├── test_sync.py        # Sync harness: parallel sources, feed settings, link parsing, version comparison
    ├── test_sync_nvd.py    # NVD feed sync (mocked HTTP)
    ├── test_sync_github.py # GitHub Advisory feed sync (mocked HTTP)
    ├── test_sync_osv.py    # OSV feed sync (mocked HTTP)
    ├── test_sync_backoff.py # Backoff + rate-limit wait tests (mocked HTTP)
    ├── test_report.py      # Output format renderer tests (console, csv, json, html)
    ├── test_secret.py      # SecretScanner adapter tests
    ├── test_secret_match.py # Cross-surface secret matching engine tests (Python mirror of secret_matcher.js)
    ├── test_matcher_parity.py # Cross-engine parity: secret_matcher.js ↔ secret_match.py scoring
    ├── test_probe_assets.py # Matcher-splice contract tests (probe_assets.py)
    ├── test_storage.py     # Storage scanner conversion + JWT analysis tests
    ├── test_storage_cookies.py # Cookie audit + cookie JWT/token tests
    ├── test_storage_probes.py # Web Storage / IndexedDB / Cache API / OPFS / Service Worker / Push / Posture / Quota / Escape-surface probes
    ├── test_postprocess.py # Cross-surface dedup, storage↔network correlation, network JWT tests, persistence elevation tests
    ├── test_posture.py     # Slim posture model tests (posture.py)
    ├── test_libraries.py   # JS library fingerprinting tests (CDN URLs, banners, dedup, inventory)
    ├── test_library_signatures.py # Shipped signature table + runtime-global probe tests
    ├── test_logging.py     # Logging setup tests (verbosity mapping, handler replacement)
    ├── test_network.py     # NetworkInterceptor tests (mocked Playwright page)
    ├── test_orchestrator.py # Scan orchestration helper tests (severity summary)
    ├── test_vuln.py        # VulnMatcher tests (header, path, CVE lookup, library matching)
    ├── test_walker.py      # Walker bridge tests (mocked page)
    ├── test_packaging.py   # Docker image integration tests (opt-in, WESS_PACKAGING_TESTS=1)
    └── test_integration.py # Real Chromium tests: scan pipeline, report formats, CLI entry point (@pytest.mark.integration)
```

## Prerequisites

**Runtime** — everything needed to run `wess`:

- **Python ≥ 3.12** (`requires-python` in `pyproject.toml`). CPython
  also ships the `sqlite3` module the CVE cache uses — no separate
  database server to install.
- **[uv](https://docs.astral.sh/uv/)** — creates the virtualenv
  (`uv sync`), resolves dependencies, and runs every tool
  (`uv run pytest`, `uv run ruff`, `uv run wess …`, `uv audit`).
- **Chromium** — installed once via Playwright
  (`uv run playwright install chromium`); wess drives it headless.

**Development** — tests, linting, formatting, security audits:

- **Node.js ≥ 20.19** (22.13+ or 24+ also fine; npm is bundled) — the
  JS matcher/probe tests run directly on Node (`make test-js`), and
  ESLint 10 (`make lint-js`) requires `^20.19.0 || ^22.13.0 || >=24`;
  Prettier works on much older versions, so ESLint is the binding
  constraint.
- **GNU Make** — the `Makefile` targets (`test`, `lint`, `format`,
  `clean`, `install`, `setup`, `dead-code`, `audit`, `serve-example`);
  each recipe wraps the `uv`/`node`/`npx`/`docker` commands above and
  assumes a POSIX shell — on Windows, use WSL or Git Bash, or run a
  target's commands directly (every recipe in the `Makefile` is its
  complete command list, e.g. `test-python` = `uv run pytest -q -n auto`).
- **Docker** — `make audit` and `make setup` run gitleaks and
  osv-scanner as prebuilt containers (`ghcr.io/gitleaks/gitleaks`,
  `ghcr.io/google/osv-scanner`).

**Network access** is needed for the one-time installs (`uv sync`,
`playwright install chromium`, `npm install`), for `wess sync-cache`
(NVD, GitHub Advisory, OSV feeds), and — by default — for `wess scan`,
which queries those feeds live for its CVE lookups.  `--offline`
restricts a scan to the local cache DB; either way a scan proceeds
without CVE lookups when the cache DB does not exist or is empty
(offline) or a feed query fails (online) — an offline scan with an
empty or missing cache warns on the console, with the `wess sync-cache`
steps to populate it, whatever the `--output-format` is.

Go is **not** a prerequisite: the security tools written in Go
(gitleaks, osv-scanner) run here as Docker images — nothing in the
repository builds or shells out to a Go toolchain.

## Setup

```bash
# Install Python dependencies (creates .venv)
uv sync

# Install Chromium for Playwright (one-time)
uv run playwright install chromium

# Install JS dev dependencies (eslint, prettier)
npm install
```

## Try the bundled example

`examples/` ships a self-contained demo page: every finding type in the
[risk mapping](#risk-mapping) fires against it with fake, clearly-marked
canary values — no real target needed. Serve it and scan:

```bash
# Terminal 1 — serve the example page (http://localhost:8000)
make serve-example

# Terminal 2 — scan it
uv run wess scan http://localhost:8000

# Optional, one-time — enables the cve_match demo: adds the real
# CVE-2025-1948 row (Eclipse Jetty 12.0.x, which the example
# server's banner matches) to the CVE cache.  Skip it if you already
# keep a synced cache (`uv run wess sync-cache`) — real feed data
# matches identically, and the script leaves existing rows untouched.
uv run python examples/seed_cve_cache.py

# After the demo — restore a fully feed-synced CVE cache: --fresh
# re-downloads every page from page 1, and the full NVD pass upserts
# the feeds' own record of CVE-2025-1948 over the seeded row.
uv run wess sync-cache --source all --fresh
```

| Finding type | How the example triggers it |
|---|---|
| `secret_key` | `window.appSettings.password` — credential-shaped name, low-entropy value |
| `secret_value` | `ghp_`-shaped value under a neutral key; AKIA-shaped values in storage and the URL query; a high-entropy blob under a neutral key (entropy tier, medium 0.4) |
| `secret_placeholder` | the exact AWS-documented example key `AKIAIOSFODNN7EXAMPLE` (demoted to info) |
| `vuln_header` | every response carries `Server: Jetty(12.0.9)` |
| `vuln_path` | the page requests `/wp-admin`, which the example server answers with 200 |
| `cve_match` | the Jetty banner vs CVE-2025-1948 in the CVE cache (seed step above); the self-hosted `jquery-3.3.1.js` inventory entry matches its npm advisories on a synced cache |
| `storage_secret` | credential-named AKIA key in localStorage, base64-wrapped `sk-` key in sessionStorage, high-entropy cookie, SW-script canary, IndexedDB record, Cache API query and body, OPFS file content, a lazy post-snapshot write, and a cross-origin frame's store (`@<origin>` suffix, third-party flag) |
| `cookie_flags` | script-set cookie without `HttpOnly`/`Secure`; server-set cookie without `SameSite`; server-set long lifetime, `SameSite=None; Secure`, and CHIPS `Partitioned` |
| `service_worker` | `sw.js` registration enumerated; the page it controls; its script scanned |
| `push_subscription` | **simulated** — the page hands the probe a fake `getSubscription()` (a real one needs a push service) |
| `token_analysis` | runtime-built JWTs: `alg=none`, expired `exp`, sensitive claims; a clean token stays silent |
| `storage_quota` | **simulated** — `storage.estimate()` overridden to report 60% usage (a fresh profile is ~0% of ~10 GiB) |
| `beacon_exposure` | `sendBeacon('/telemetry', <sk- shaped key>)` |
| `cross_tab_leak` | BroadcastChannel message with a credential-named `ghp_` value, plus a storage listener |
| `wildcard_postmessage` | `postMessage(<sk- shaped key>, '*')` |
| `url_secret` | `?api_key=AKIA…` in a captured request URL |

Excerpt of a real session (trimmed):

```text
Wess scanning http://localhost:8000
  ✓ Page loaded: wess example — every risk_mapping finding type

52 finding(s)
  HIGH     secret_value at appSettings.deployBlob (confidence high)
  HIGH     cve_match at http://localhost:8000/ (confidence high)
      Jetty/12.0.9 is affected by CVE-2025-1948 | CVSS 7.5 | HIGH | CWE-400 | ...
      value: Jetty(12.0.9)
  HIGH     storage_secret at localStorage:frame_ref@http://127.0.0.1:8000 (confidence high) (third-party domain)
      Value matches known secret format
  HIGH     storage_secret at indexeddb:exampledb/kv/demo_blob (confidence high)
  HIGH     storage_secret at localStorage:late_ref (confidence high)
      Value matches known secret format (lazy second probe: written after the initial snapshot)
  HIGH     token_analysis at localStorage:jwt_none (confidence high)
  ...
  MEDIUM   cve_match at http://localhost:8000/static/js/jquery-3.3.1.js (confidence high)
      jquery@3.3.1 is affected by CVE-2019-11358 | CVSS 5.0 | MODERATE | CWE-1321 | fixed in 3.4.0 | ...
  MEDIUM   cookie_flags at cookie:partitioned_pref (confidence high)
      Cookie 'partitioned_pref' (localhost/) is CHIPS-partitioned (top-level site http://localhost): sent only within that partition (server-set)
  MEDIUM   secret_value at runtimeBlob (confidence low)
      Opaque high-entropy value (H=4.77) under key 'runtimeBlob'
  MEDIUM   vuln_path at http://localhost:8000/wp-admin (confidence medium)
  INFO     storage_quota at quota:usage (confidence high)
  INFO     vuln_header at http://localhost:8000/ (confidence high)
  INFO     secret_placeholder at appSettings.docsSample (confidence low)

Posture Findings (6)
  permission_posture at feature-policy:camera@http://127.0.0.1:8000
      Feature 'camera' is blocked by the document's feature policy
  ...

JavaScript Libraries (1)
  jquery 3.3.1  http://localhost:8000/static/js/jquery-3.3.1.js

Scan complete — 21 high, 28 medium, 3 info
```

Notes:

- `default` in `risk_mapping` is fallback wording for finding types without
  their own entry — it is not directly triggerable.
- The example server is not plain `python -m http.server`: that cannot set
  response headers, and the `vuln_header`, `vuln_path`, and server-set
  `cookie_flags` triggers need them.
- The `Server: Jetty(12.0.9)` banner is deliberate: a famously vulnerable
  banner drowns the report (Apache 2.4.49 matches ≈90 real CVEs in a full
  NVD sync); Jetty 12.0.9 matches exactly one (`cve_match` stays visible
  without burying the other finding types).
- Two findings are simulated by patching browser APIs in page JavaScript
  (`push_subscription`, `storage_quota`); both are marked in `index.html`
  and in the table above. Everything else fires through wess's real
  detection paths.
- `posture_findings` and `libraries` are separate named report sets, not
  risk-mapping types: the cross-origin child frame contributes six
  blocked-feature posture findings, and the self-hosted `jquery-3.3.1.js`
  enters the inventory — its npm advisories surface as `cve_match`
  findings on a synced cache.
- The lazy-write pass: `late_ref` is written 1.5 s after load and picked
  up by the second-probe pass ("lazy second probe: written after the
  initial snapshot").
- Cookie variants the browser rejects at set time (`__Host-`/`__Secure-`
  prefix misuse, `SameSite=None` without `Secure`) never reach a live
  jar — wess reports them only for seeded state, so the example demos
  only the live-detectable variants.

## Running the CLI

The entry point is `wess` (console script). Use `uv run wess` to invoke it
without activating the venv.

### `wess scan <url>`

Scan a single page (plus its iframes/shadow roots). Walks the in-browser JS
object graph, matches values against secret patterns (regex, Shannon
entropy over raw and decoded forms), audits client-side storage — cookies
(secrets + HttpOnly/Secure/SameSite hygiene), Web Storage
(localStorage/sessionStorage secrets, probed per frame), IndexedDB
(record keys/values, Blob payloads, and CryptoKey presence), the Cache
API (cached URLs, query parameters, response headers, and body
excerpts), OPFS (text-ish file contents under a byte cap), Service
Workers (registrations, controlled pages, worker-script secrets), Push
subscriptions (endpoint exposure), Posture (granted permissions, blocked
features, insecure context), the quota/persistence inventory (usage
vs. quota, persistent bucket), and the escape surfaces (sendBeacon
endpoints, BroadcastChannel / storage-event cross-tab propagation,
wildcard postMessage — an init script records what the page itself
sends out, and a probe matches it). Every value-bearing surface also
decodes JWT tokens in place (alg=none, expiry, sensitive claims), folds
same-value findings across surfaces into one, and correlates stored
values with captured request headers — and prints findings.

A bounded second-probe pass re-checks the value-bearing surfaces after a
settle delay, catching storage written after first paint (lazy SPA writes
and mutations).

```bash
uv run wess scan https://example.com
```

Example output:

```
Wess scanning https://example.com
  headless=True  timeout=30s
  ✓ Page loaded: Example Domain

2 finding(s)
  HIGH     secret_value at apiKey (confidence high)
      Value matches known secret format
      value: AKIAIOSFODNN7EXAMPLE
      risk: A live secret value (API key, token, or private key) was exposed in the page's JS object graph and can be used directly for unauthorized access.
  MEDIUM   secret_key at apiKey (confidence medium)
      Key 'apiKey' matches secret pattern
      value: AKIAIOSFODNN7EXAMPLE
      risk: A credential-bearing key name was exposed in the page's JS object graph, revealing that the application stores or transmits secrets in the client.

  ✓ Summary written: reports/2026-05-14-09-15-32-scan-summary.txt

Scan complete — 1 high, 1 medium
```

| Option | Description |
|---|---|
| `--config PATH` | Path to a YAML config file (overrides `wess/config/default.yaml`) |
| `--output DIR` | Report output directory (default: `./reports`) — every scan writes its executive summary file here, whatever the output format |
| `--headless` / `--no-headless` | Run browser headless (default: headless) |
| `--timeout SECS` | Page load timeout (default: 30) |
| `--max-depth N` | Max JS object graph depth (default: 8) |
| `--storage` / `--no-storage` | Run the client-side storage audit (default: on) |
| `--storage-surface SURFACE` | Storage surface to probe; repeatable, replaces the configured `storage.surfaces` list |
| `--output-format FORMAT` | Output format: `console` (default), `csv`, `json`, or `html` |
| `--min-confidence BAND` | Keep findings at or above this confidence band — an engine `confidence_bands` label (`high`, `medium`, `low`; default: `low` — keep everything) |
| `--min-severity LEVEL` | Keep findings at or above this severity level — `critical`, `high`, `medium`, `low` or `info` (default: `info` — keep everything) |
| `--fail-on LEVEL` | Fail the scan (exit 1) when the reported findings include one at or above this severity level — `critical`, `high`, `medium`, `low` or `info`; `none` (default) disables the gate. A gated `--offline` scan refuses a missing or empty CVE cache (exit 2) |
| `--offline` | CVE lookups from the local cache DB only — by default the scan queries NVD, GitHub Advisory and OSV live (per-query capped; feed failures degrade to no CVE findings). An empty or missing cache warns on the console with the `wess sync-cache` steps to populate it, whatever the output format is; a `--fail-on`-gated scan refuses instead (exit 2) |
| `-v` / `-vv` | Increase log verbosity (INFO / DEBUG) |

Every default above lives in `wess/config/default.yaml` — `cli.scan.output_format`
for `--output-format`, `cli.scan.min_confidence` for `--min-confidence`,
`cli.scan.min_severity` for `--min-severity`,
`cli.scan.fail_on` for `--fail-on`,
`cli.scan.offline` for `--offline`,
`walker.max_depth` for `--max-depth`,
`storage.enabled` / `storage.surfaces` for the storage flags, and the
top-level keys for the rest — so `--config` can change any of them and
`wess show-config` prints all of them (see [docs/config.md](docs/config.md)).
Only `-v` is per-run: it appears in no config file. A flag that is not
given lets the config file win, so
`wess scan --config my.yaml https://example.com` uses `my.yaml`'s timeout even
though `--timeout` has a value in `--help`.

### Exit codes and CI gating

`wess scan` exits **0** when the scan completed and the gate (if any) passed,
**1** when `--fail-on` (config `cli.scan.fail_on`) names a severity level and
the reported findings include one at or above it, and **2** on a tooling error
— bad config, unreachable target, an internal failure, or a gated `--offline`
scan whose CVE cache is missing or empty: the gate would otherwise pass on a
scan that never looked at component vulnerabilities.

The gate counts the *reported* set — the findings `--min-confidence` and
`--min-severity` leave in the report. Posture observations carry no severity
and never gate; demoted `secret_placeholder` values (vendor-documented
dummies) never gate either — the same lift-out the executive summary's verdict
makes. To gate below your reporting threshold, keep `min_severity` at or below
`fail_on`.

A gating CI step, with the cache restored from the pipeline's cache store:

```bash
wess sync-cache --source all   # incremental when the resume checkpoint survived
wess scan "$TARGET_URL" --offline --fail-on high --output-format json
```

### Output formats

`--output-format` selects how findings are rendered after the scan:

| Format | Description |
|---|---|
| `console` (default) | Rich terminal output with severity colors; posture findings and the JS library inventory get their own sections |
| `csv` | CSV table with one row per finding (header + data); posture findings and the library inventory are appended as labelled sections |
| `json` | Pretty-printed JSON object with `findings`, `postureFindings`, and `libraries` arrays |
| `html` | Self-contained single-file HTML report with a color-coded, sortable and searchable findings table; posture findings and the library inventory get their own sections |


Findings are ranked by descending `(severity, confidence)`: `critical`
first through `info` last, and within one severity level the higher
confidence first. Severity dominates confidence, so a `high` finding at
confidence 0.7 is listed above a `low` finding at confidence 0.9. Findings
unknown to the severity scale sort last within their confidence order. All
four formats list findings in this order.

The console and HTML reports render the score as a band label — `high`,
`medium`, or `low` under the shipped table — instead of the raw number;
the score-to-label mapping is engine-managed data in
`wess/config/engine/`.  CSV and JSON carry the numeric score, and
ranking and `--min-confidence` always compare scores.

A value that exactly matches a documented placeholder (an engine-managed
`placeholder_patterns` entry) is demoted to info level (confidence 0.3)
instead of firing at full confidence.

Posture findings — the observations the Posture surface collects (granted
permissions, features blocked by the document's feature policy, an insecure
security context) — are deterministic API state, not inferences, so they
carry a slim model: finding type, location, and detail only — no severity,
confidence, risk text, value preview, references, or CVE data. They are
reported as a separate named set in every format, never mixed into the
vulnerability and secret list: `console` and `html` render a `Posture
Findings` section below the findings (the HTML posture table is a static
Type/Location/Detail table), `csv` appends a labelled `Posture
Findings` section with its own slim header after a blank line, and `json`
reports a top-level object with a `findings` array and a `postureFindings`
array. The regular set keeps the `(severity, confidence)` ranking above;
the posture set keeps probe order.

The JS library inventory — name + version pairs fingerprinted from the
captured script URLs (CDN path conventions, self-hosted versioned
filenames), license banners, and runtime globals (curated per-library
signatures) — is likewise reported as a
separate named set in every format, never mixed into the findings:
`console` and `html` render a `JavaScript Libraries` section below the
posture section, `csv` appends a labelled section with its own
`name,version,source_url` header, and `json` reports a top-level
`libraries` array.  The inventory is not itself a finding set, but every
entry goes through the CVE lookup (live feeds by default, the local
cache with `--offline`): each library is resolved as the npm package
the OSV and GitHub feeds key their advisories by (`npm/<name>`), and a
version inside a cached range adds a `cve_match`
finding to the regular set — located at the library's source URL, with
the same references and structured CVE detail as header matches.
Without a synced cache DB the inventory is reported unsearched.

Severity labels are canonical (`critical`, `high`, `medium`, `low`, `info`)
in every report. Labels cached from the CVE feeds are normalised onto that
scale — NVD's `HIGH` becomes `high` and GitHub Advisory's `MODERATE` becomes
`medium` — so a CVE finding ranks and is coloured like any other finding of
the same severity. `csv` and `json` therefore report the canonical spelling
rather than the feed's; a CVE whose stored label is unrecognised (for example
`UNKNOWN`) falls back to its CVSS score.

Every finding carries a `risk` field describing what the risk related to
the finding is. The text is looked up from the `risk_mapping` section of
`wess/config/engine/risk_mapping.yaml` by `finding_type` (see below). All four formats render it: the console
prints a `risk:` line per finding, CSV adds a `risk` column, JSON includes
a `risk` key, and HTML adds a `Risk` table column.

Non-console formats exclude the `matched_pattern` and `source` fields
(internal details not useful in reports). CVE feed provenance is still
reported, as the CSV `cve_source` column and the `source` key inside the
JSON `cve` object.

Every finding also carries a `third_party` boolean: `true` when the finding
is related to a domain other than the scan target's — a network finding
(`vuln_header`, `vuln_path`, `cve_match`) whose record URL belongs to
another host (a CDN, a font host, an analytics endpoint), or a storage
finding from a cross-origin frame (its `@<origin>` suffix names a different
host). Hosts are compared exactly and case-insensitively, so subdomains and
CDN domains count as third-party; JS-graph, cookie, and other page-context
findings are always first-party. A finding folded from the same value on
several surfaces inherits the flag when any of its merged observations was
third-party. All four formats render it: the console appends a
`(third-party domain)` marker to the finding's line, CSV adds a
`third_party` column (`true`/`false`), JSON a `third_party` key, and HTML a
sortable `Third-party` column (`yes`/`no`). Posture findings carry no such
flag — they describe the scanned page's own context.

`cve_match` findings also carry a `references` list of source URLs
reconstructed from the cached CVE identifiers: the NVD detail page
(`https://nvd.nist.gov/vuln/detail/<CVE-ID>`, omitted for advisory-keyed
rows), the GitHub Advisory (`https://github.com/advisories/<GHSA-ID>`)
and the OSV page (`https://osv.dev/vulnerability/<ID>`) when the cache
has a GHSA or advisory id, and the reference URLs the feeds shipped
(`"references"` column, deduplicated against the synthesized links;
dead `osvdb.org` citations from pre-2016 CVE records are replaced with
the OSV page for the CVE id in every format). The finding detail
additionally names the CWE, the first patched version and the EPSS score
when the cache carries them. All four formats render them: the console
prints a `refs:` line per finding, CSV a `; `-separated `references`
column, JSON a `references` array, and HTML a `References` column of
clickable links labelled by their identifier (`CVE-…`, `GHSA-…`,
`PYSEC-…`, …) with a source prefix where it is known — `[NVD]`, `[OSV]`
or `[GHSA]`. Findings without CVE provenance (secrets, `vuln_header`,
`vuln_path`) carry no references.

`cve_match` findings additionally carry the full structured CVE record
behind the match (`wess/core/cve.py`): CVE id, canonical product, feed
provenance, affected version range, fixed version, CVSS score and vector,
the feed's severity label, CWE id and name, EPSS score and percentile,
published date, full description, GHSA id, and the vendor/package
identifiers. All four formats render it: the console adds a `cve:`
summary line per finding (omitting fields the cache lacks), CSV appends
20 flat columns (`cve_id`, `ghsa_id`, `cve_source`, `cve_product`,
`affected_range`, `published_date`, `cvss_score`, `cvss_vector`,
`severity_label`, `cwe_id`, `cwe_name`, `fixed_version`, `epss_score`,
`epss_percentile`, `vendor`, `product_name`, `ecosystem`, `package_name`,
`cpe_uri`, `cve_description`), JSON nests the record under a `cve` key
(`null` without CVE provenance; the raw `version_min`/`version_max`/
`version_max_inclusive` bounds instead of the formatted range string),
and HTML adds eight columns (`CVE`, `Product`, `Affected`, `CVSS`, `EPSS`,
`CWE`, `Fixed In`, `Published`) that participate in the table's sorting —
findings without CVE provenance show `—` placeholders there.

A scan that finds nothing reports it plainly instead of rendering empty
sections: `console` prints `✓ No security findings detected` (below the
library inventory when one was collected), and `html` renders the same
sentence as its empty-state paragraph — the paragraph appears only when
the inventory is empty too, since a collected inventory gives the page
its own section.  `csv` and `json` simply emit the header row and the
empty `findings`/`postureFindings` arrays.

### Executive summary

Every scan also writes a plain-text executive summary —
`<timestamp>-scan-summary.txt` into the output directory, sharing the
report file's timestamp stem — whatever the selected output format
(console runs get the summary file too), and prints its path on the
console.  It is a paste-ready stakeholder email body, hard-wrapped to 78
columns:

- the verdict line — finding count and per-severity totals;
- a severity × class counts matrix (Secrets / Components / Browser, plus
  Other for anything unclassified);
- the top findings — at most five, severity-dominant order — in plain
  language: never a value preview, never a matched pattern;
- an exploitability line when any finding carries a CVE with an EPSS
  score (the highest, with the fixed version when known);
- coverage notes when the scan could not see everything (an offline scan
  with an empty or missing CVE cache says so);
- the informational posture-finding count, and the remediation actions
  the finding classes imply — the Components hint names the vendor when
  the affected assets are loaded from other domains;
- a pointer to the full report.

Placeholder/example values are footnoted at the very end — excluded,
never counted in the verdict.  A clean scan renders `VERDICT: no findings`
with the caveat that a clean summary is not a clean bill of health.

### Risk mapping

The `risk_mapping` section of `wess/config/engine/risk_mapping.yaml` maps each finding
type to a risk description:

```yaml
risk_mapping:
  secret_key: "A credential-bearing key name was exposed ..."
  secret_value: "A live secret value (API key, token, or private key) was exposed ..."
  vuln_header: "A vulnerable or information-leaking HTTP header ..."
  vuln_path: "A sensitive path (admin, config, or debug endpoint) was detected ..."
  cve_match: "A known vulnerable component version was detected ..."
  storage_secret: "A live secret, an opaque high-entropy token, or a credential-bearing key carrying a high-entropy value was found in client-side storage ..."
  cookie_flags: "A cookie lacks a protective flag (HttpOnly, Secure, or SameSite) ..."
  storage_quota: "The origin's client-side storage inventory crossed a configured threshold ..."
  default: "A security finding was detected; review the detail and location ..."
```

The section is a flat finding type → risk text map, validated with the
engine config against `wess/config/engine_models.py:RiskMapping`. Every
key it declares is mandatory: a missing or empty entry aborts the scan with
exit code 2 rather than reporting findings without a risk. `default` is the
description used for any finding type the section does not name; add a key
for a new finding type to give it its own text. It is engine-managed data,
not a user knob: a `--config` file cannot reword findings and
`wess show-config` does not print it.

For non-console formats, the report is written to a file in `--output`
(default: `./reports`) with the name:

```
<YYYY-MM-DD-HH-MM-SS>-scan-report.<format>
```

Example: `2026-11-25-14-30-05-scan-report.html`

```bash
uv run wess scan https://example.com \
  --output-format html \
  --output ./reports
# → ./reports/2026-11-25-14-30-05-scan-report.html
```

Exit codes: `0` = ok, `2` = error (bad config, unreachable target, timeout, browser start failure).

### `wess show-config`

Print the merged configuration (`wess/config/default.yaml` + optional `--config` file) as YAML.
Includes the `cli:` section, i.e. the defaults for `--output-format`, `--min-confidence`, `--source` and `--fresh`.

```bash
uv run wess show-config
uv run wess show-config --config my-config.yaml
```

### `wess sync-cache`

Sync the local CVE cache from NVD, GitHub Advisory and/or OSV into a
SQLite database (`~/.wess/cve_cache.db` by default).  With `--source all`
the three feeds run concurrently — each keeps its own rate-limit pacing and
checkpoint — so a full sync takes as long as its slowest feed rather than
the sum of the three; progress lines interleave accordingly (they are
source-tagged) and results combine in feed order regardless of completion
order.

```bash
uv run wess sync-cache --source nvd
uv run wess sync-cache --source github-advisory
uv run wess sync-cache --source osv
uv run wess sync-cache --source all          # default
```

| Option | Description |
|---|---|
| `--source SOURCE` | `nvd`, `github-advisory`, `osv`, or `all` (default) |
| `--config PATH` | YAML config file; partial sections are merged field by field over the shipped defaults (see [docs/config.md](docs/config.md)) |
| `--fresh` | Start from the first page, discard any stored resume checkpoint, and force a full pass for every feed — NVD bypasses its incremental last-modified window and re-downloads the whole corpus |
| `-v` / `-vv` | Increase log verbosity |

`--source` and `--fresh` are configured by `cli.sync_cache` in
`wess/config/default.yaml`, so a `--config` file sets them too; `-v` stays
per-run. Not passing `--source` lets `cli.sync_cache.source` from the file
win over the shipped `all`.  The cache DB path and feed tuning live in the
engine config (the `cache` section of `wess/config/engine/cache.yaml`), not in a
`--config` file.

**Progress output.** Each page is announced twice: once as it starts
(`nvd: downloading page 3 (…25000 results) …`) and once when it has been
fetched and written to the cache (`✓ nvd: page 3 downloaded (…25000
results)`), so the console always shows whether the current page is still
in flight or already done. For OSV a page is one ecosystem dump, counted
in ecosystems (`osv: downloading page 1 (…48 ecosystems)`).

**Retry and resume.** Connection errors and timeouts are retried on a
gentle exponential schedule (2 s, 4 s, 8 s; up to 3 retries per page).
Rate-limit and server-side responses — HTTP 429, any 5xx, and GitHub's 403
that carries an exhausted-quota signal (`x-ratelimit-remaining: 0` or
`Retry-After`) — use a longer backoff (6 s, 12 s, …; up to 5 retries); when
the feed indicates the wait itself, that wait replaces the schedule for the
attempt.  Each wait is announced on the console before the retry sleeps —
``backing off 6.0s``, ``server-indicated wait 30.0s (Retry-After)``, or
``quota resets at 15:42 UTC — next attempt in 45.7m``.  When the retries
are exhausted the source is aborted with a descriptive error in the
Sync Result table and a `WARNING` log line that names the failing page,
the HTTP status (if any), and the underlying exception. Because progress is
checkpointed per page, re-running `sync-cache` resumes from the last
successfully written page — no data is lost and already-fetched pages are
not re-downloaded (for OSV, per ecosystem dump: the interrupted dump is
re-downloaded, completed ones are skipped).

Endpoints, page sizes, per-page sleeps and both retry schedules are
engine-managed: the `cache.sync` section of `wess/config/engine/cache.yaml`
(maintainer-managed — a `--config` file cannot reach them).  Bad values
(a page size below 1, a negative delay) or unknown keys there abort with
exit code 2 and name the offending field, e.g. `cache.sync.nvd.page_size`.

By default, re-running `sync-cache` against the same cache DB picks up
where the last run left off: NVD resumes from the stored `startIndex`,
GitHub Advisory from the stored `rel="next"` cursor, OSV skips the
ecosystems already completed. The CLI prints a `resuming …` line when it
does. Pass `--fresh` to force a full re-sync from page 1, clear the
checkpoint, and bypass NVD's incremental last-modified window (a fresh
run re-downloads the whole corpus, not just what changed since the last
sync). A completed run clears its checkpoint automatically, so the next
run starts fresh regardless.
A `--fresh` full sync also replaces rows seeded by
``examples/seed_cve_cache.py`` with the feeds' own records (same
composite key — columns merge, never blank), so a demo seed never
lingers in a properly synced cache.

**Operations.** For scheduling, the NVD API key, freshness checks,
backups, and recovery from a failed or stale sync, see
[docs/cve-cache-maintenance.md](docs/cve-cache-maintenance.md).

**Source traceability.** Every cached row records which feed(s) reported
the CVE in a `source` column: `nvd`, `github-advisory`, `osv`, or a
`+`-joined combination in feed order (`nvd+github-advisory`, `nvd+osv`,
`github-advisory+osv`, `nvd+github-advisory+osv`) when the same CVE id
arrives from several feeds (enrichment stored by one feed survives a
plain re-sync of another — columns are merged, never blanked). GitHub
rows — and OSV records with a GHSA-shaped id — also store their
`ghsa_id` (e.g. `GHSA-abcd-efgh-ijkl`); the detail URLs are reconstructed
in the application layer from these identifiers:

```python
row.nvd_url()  # https://nvd.nist.gov/vuln/detail/CVE-2024-0001
row.github_advisory_url()  # https://github.com/advisories/GHSA-abcd-efgh-ijkl (None without ghsa_id)
row.osv_url()  # https://osv.dev/vulnerability/GHSA-abcd-efgh-ijkl (None for CVE-only rows)
```

Advisories that do not have a CVE id yet are still cached — under their
own advisory id (`GHSA-…`, or `PYSEC-…` / `GO-…` / … for OSV records
without a CVE alias). `row.is_cve` distinguishes the two kinds; report
builders skip the NVD link for advisory-keyed rows. Rejected NVD entries
(`vulnStatus: Rejected`), withdrawn GitHub advisories (`withdrawn_at`)
and withdrawn OSV records are never stored.

Beyond the synthesized links the cache keeps the feeds' own reference URLs
(NVD's reference list, the GitHub advisory `html_url`, OSV's reference
list) in a newline-joined `"references"` column, ranked so the most
actionable links come first (NVD: exploit/patch/vendor-advisory; OSV:
`FIX`/`ADVISORY`) and capped at 10. Scan reports reuse everything above:
every `cve_match` finding's `references` list is built from them (see
[Output formats](#output-formats)).

After a sync, the CLI prints a provenance summary (per-source row counts
plus a sample row with its reconstructed URLs).

`wess scan` queries the feeds live by default: fingerprinted
product/version pairs from response headers are resolved against NVD's
CPE virtual-match, and the detected libraries against OSV and GitHub
Advisory; the results seed a throwaway in-memory cache that the matcher
range-checks exactly as it would the synced one (`cve_match` findings).
Feed failures degrade to no CVE findings, never a failed scan.
`--offline` uses the cache DB instead: the same alias resolution and
range checks against stored CVEs. If the cache DB does not exist yet or
holds no rows, an offline scan proceeds without CVE lookups — header
and path findings are still emitted — and the console shows a warning
with the copy-pasteable steps to populate the cache
(`uv run wess sync-cache --source all`), whatever the `--output-format`
is.

The cache DB is opened in SQLite WAL mode (with a 30 s busy timeout), so
`wess scan` can run concurrently with `wess sync-cache`: readers are
never blocked by the sync's write transactions, and OSV dumps are
upserted in bounded chunks. See
[docs/parallel-sync-scan.md](docs/parallel-sync-scan.md) for the
analysis, the measured locking behaviour, and the verification steps.

Exit codes: `0` = success, `2` = configuration error (an unknown `--source`, a
bad tuning value) or sync error.

## Configuration

Built-in defaults live in `wess/config/default.yaml`. Override them with a
YAML file passed via `--config` (accepted by `scan`, `show-config`, and
`sync-cache`):

```yaml
# my-config.yaml
timeout_seconds: 60
headless: false
output_dir: /tmp/wess-reports
walker:
  max_depth: 8
  max_properties_per_level: 1000
storage:
  enabled: true
  surfaces:
    - cookies
    - web_storage
    - indexeddb
    - cache
    - opfs
    - service_worker
    - push
    - posture
    - quota
  cookie_check_flags: false
cli:
  scan:
    output_format: json
  sync_cache:
    source: nvd
    fresh: true
```

A flag you actually pass overrides the config file; a flag you leave out does
not, so the file's value is used. Config-file values override the shipped
defaults. Unknown keys in the config file are rejected (Pydantic
`extra="forbid"`), and so is a field the schema does not have.

For a per-field reference — what each `walker`, `storage` and
`cli` field does and how it affects performance — see
[`docs/config.md`](docs/config.md).

Configuration is merged **field by field**: defaults, then the config file,
then CLI flags. A section you provide only changes the fields you name — a
file that sets `walker.max_depth` alone leaves the rest of `walker:` at their
defaults. Lists are replaced wholesale, never appended to.

### Configuration validation

Before `wess scan` starts any scan work, **every** configuration value is
validated against its constraints (types, ranges, and pattern syntax). All
violations are collected and printed at once, each with an explanation of
what is wrong; the scan is aborted with exit code `2` when any exist:

```
config validation failed with 2 violation(s):
  ✗ timeout_seconds: Input should be greater than 0
  ✗ walker.max_depth: Input should be less than or equal to 32
Fix the values above and re-run. No scan was started.
```

Constraints enforced per field:

| Field | Constraint |
|---|---|
| `target_url` | absolute `http(s)` URL |
| `timeout_seconds` | integer > 0 |
| `output_dir` | writable path (created if missing) |
| `user_agent` | non-empty string |
| `walker.max_depth` | integer > 0 and <= 32 |
| `walker.max_properties_per_level` | integer > 0 |
| `storage.surfaces` | subset of the shipped surfaces (currently: `cookies`, `web_storage`, `indexeddb`, `cache`, `opfs`, `service_worker`, `push`, `posture`, `quota`, `beacon`, `cross_tab`, and `postmessage`) |
| `storage.quota_usage_threshold` | number >= 0 and <= 1 |
| `storage.lazy_probe_settle_ms` | integer >= 0 |
| `cli.scan.output_format` | one of `console`, `csv`, `json`, `html` |
| `cli.sync_cache.source` | one of `nvd`, `github-advisory`, `osv`, `all` |

## How It Works (v0.2)

1. **Browser launch** — Playwright launches headless Chromium with a fixed
   User-Agent and no cookies.
2. **Network interceptor attach** — Before navigation, a network
   interceptor registers `request` / `response` / `responsefinished`
   handlers on the page so every request made during page load is captured
   (method, URL, resource type, request/response headers, body preview).
3. **Page load** — Navigate to the target URL, wait for the `load` event,
   then settle on `networkidle` (500 ms without in-flight requests) as a
   best-effort wait. If the page keeps a persistent connection open
   (polling, WebSockets, telemetry) and never reaches `networkidle`, the
   walk proceeds with the partial state instead of timing out.
4. **JS object graph walk** — A single `page.evaluate()` call runs a JS
   function in the page context that:
   - Traverses `window` properties up to `max_depth` levels.
   - Skips DOM nodes (`instanceof Node`) but descends into `shadowRoot`
     (access is guarded: cross-origin frames throw `SecurityError` and are
     skipped).
   - Follows same-origin iframes (cross-origin iframes are skipped).
   - Uses a `WeakSet` to detect circular references.
   - Caps properties per level at `max_properties_per_level`.
   - For each string/number/boolean value, runs the matcher:
     - **Key patterns** — if the property name matches a key regex →
       `secret_key` finding (medium, confidence 0.5).
     - **Value patterns** — if the value (or any decoded form of it —
       base64, percent-encoded, JSON strings/leaves) matches a known secret
       format (AWS keys, GitHub tokens, private keys, etc.) → `secret_value`
       finding (high, confidence 0.9).
     - **Entropy** — if the value is a string ≥ `entropy_min_length` chars
       with Shannon entropy ≥ `entropy_threshold` → `secret_value` finding.
       Two tiers: under a key matching a key pattern → high, confidence
       0.7; under any other key → medium, confidence 0.5, but only when the
       value is token-shaped (alphanumerics plus the base64 alphabet), so
       URLs, user agents, and prose stay quiet. Both tiers also run over
       decoded views of the value.
       Note: Assuming that private-keys/API-keys are strings with random characters, Shannon entropy is useful as it helps measure that randomness. Higher values indicate more randomness and lower values indicate more structure or predictability.
     - **Exclusions** — if the key or value matches an exclusion pattern,
       no finding is produced.
5. **Vulnerability matching** — The captured network records are matched
   against the `network` configuration:
   - **Header fingerprinting** — each `fingerprint_headers`
     value is parsed for a product/version pair: slash form
     (`Server: Apache/2.4.49 (Ubuntu)` → product `Apache`, version
     `2.4.49`), spaced form (`X-Generator: Drupal 9.5.11`,
     `Joomla! 4.2.7`) and parenthesised form (`Jetty(9.4.9.v20180320)`).
     Headers whose value carries only a version (`X-Jenkins: 2.426.3`)
     get their product from the header name via a built-in map. One
     `vuln_header` finding (info, confidence 0.8) is
     emitted per unique product/version pair. By default the headers
     `Server`, `X-Powered-By`, `X-AspNet-Version`,
     `X-AspNetMvc-Version`, `X-Php-Version`, `X-OWA-Version`,
     `X-Generator`, `X-Jenkins`, `MicrosoftSharePointTeamServices`,
     `Liferay-Portal`, `X-CF-Powered-By`, and `X-Turbo-Powered-By` are
     inspected.
   - **Suspicious paths** — each request URL is searched against the
     `suspicious_paths` regexes (e.g. `/wp-admin`, `/\.env`,
     `/.svn`, `/phpinfo`, `/xmlrpc.php`, `/server-status`,
     `/credentials.json`). A match yields a `vuln_path` finding (medium,
     confidence 0.7); the first matching pattern wins per record. The
     default list covers 96 patterns spanning source-control leaks,
     application servers and admin consoles (Tomcat, Jenkins, Solr,
     Jira/Confluence, cPanel, phpMyAdmin, OWA, …), telemetry/debug
     endpoints (`/actuator`, `/jolokia`, `/heapdump`, `/metrics`, …),
     and credential/backup files (dotfiles, tfstate, SQL dumps, SSH
     keys).
   - **CVE lookup** — by default the scan queries the feeds live
     (NVD virtual-match for fingerprinted products; OSV + GitHub
     Advisory for libraries), seeding a throwaway in-memory cache;
     `--offline` uses the local CVE cache (`wess sync-cache`) instead.
     Either way, the fingerprinted product/version is resolved against
     the cache's product aliases and range-checked against stored CVEs.
     A bare vendor token that covers many CPE
     products (e.g. `Apache`) resolves to the vendor's flagship product
     or a curated server-header product (HTTP Server — never an
     unrelated product like Apache Roller; likewise `Jetty` → the
     Eclipse product, `Microsoft-OWA` → Exchange, `Liferay-Portal` →
     the Liferay portal). A version inside a CVE's
     range yields a
     `cve_match` finding (confidence 0.9, severity from the CVE's cached
     severity label, normalised to the canonical scale, or its CVSS score);
     a version adjacent to a range boundary (±1 patch)
     yields an informational `cve_match` (confidence 0.4). Each
     `cve_match` carries `references` — the NVD detail URL, the cached
     GitHub Advisory URL, the OSV page for advisory ids, and any
     feed-shipped reference URLs — and a
     structured `cve` detail record (CVSS score/vector, CWE, EPSS,
     affected range, fixed version, package identifiers); both are shown
     in every report format. Without a cache DB the scan still emits header and
     path findings.
6. **JS library inventory** — The captured records and the live page are
   fingerprinted for JavaScript libraries: script URLs against the CDN path
   conventions (`/ajax/libs/<name>/<version>/` — cdnjs, Google Hosted
   Libraries, BootstrapCDN — and `<name>@<version>` — jsDelivr on any of
   its multi-CDN hosts, unpkg, esm.sh, esm.run, Skypack — plus Microsoft's
   `/ajax/<name>/<version>/` on aspnetcdn), self-hosted versioned
   filenames (curated names only: `jquery-3.6.0.min.js`), JS bodies
   against their license banners (`/*! <name> vX.Y.Z */`), and runtime
   globals against the curated per-library signature table
   (`jQuery.fn.jquery`, `React.version`, Angular 2+'s `ng-version`
   attribute, ... — probed in every frame).  Detected names are folded
   onto canonical npm package names (`Vue.js` → `vue`, `Popper.js` →
   `@popperjs/core`); names the table does not know pass through
   lowercased.  The result is a deduplicated, sorted name + version list
   carrying each detection's source URL, reported as a separate
   `JavaScript Libraries` section in every format.  The inventory then
   goes through the CVE lookup (live feeds by default, the local cache
   with `--offline`): each entry is resolved as the npm package the OSV
   and GitHub feeds key their advisories by
   (`npm/<name>`) and a version inside a cached range yields a
   `cve_match` finding (confidence 0.9, located at the library's source
   URL — a CDN host counts as third-party).  Library versions are exact
   (CDN path, license banner, runtime global), so — unlike the header
   pass — there is no adjacent-version heuristic.  Without a cache DB
   the inventory is still reported, unsearched.
7. **Storage audit** — After the page has populated its storage, the scan
   probes it surface by surface. **Web Storage** first: a read-only probe
   asset with the JS matcher spliced in is evaluated in every frame's own
   context — including cross-origin iframes, each matched against its own
   origin's storage — reporting `localStorage:<key>` /
   `sessionStorage:<key>` findings (an `@<origin>` suffix labels findings
   from frames whose origin differs from the page's). Only matched
   findings cross the IPC boundary, values only as previews capped at `secrets.preview_limit` chars, and
   each store is capped at 256 keys per frame — over the cap, the run logs
   truncation rather than silently dropping keys. **IndexedDB** next: the
   same read-only discipline extends to databases — a bounded cursor walk
   per object store (256 records per store per frame) matching record keys
   and values, Blob/File payloads sliced under an 8 KiB byte cap, and
   stored `CryptoKey` objects reported by presence (key material never
   crosses) → `indexeddb:<db>/<store>/<key>` findings; a database is only
   opened after `databases()` confirms it exists, and an upgrade
   transaction that fires anyway is aborted, so the probe never creates
   one. **The Cache API** then: the same read-only discipline extends to
   caches — a keys-first enumeration (`caches.keys()` before any cache is
   opened, `cache.keys()` before any response is matched, never a blind
   `matchAll()`) matching every cached request URL's path against
   `network.suspicious_paths` (`vuln_path` findings), every query
   parameter as a key/value record (signed/presigned URLs, `?api_key=…`),
   cached response headers (Set-Cookie split into its leading
   `name=value` pair), and a Content-Type-gated body excerpt under an
   8 KiB cap → `cache:<cache>/<url>` findings with `?<param>` /
   `/response-headers/<Name>` / `/set-cookie/<name>` / `/body` suffixes;
   query values never enter a location, and a cache over 256 entries is
   reported truncated. **OPFS** next: a recursive, budget- and
   depth-capped walk of the origin-private file system — 256 entries per
   root, 4 directory levels — reading text-ish files (extension gate,
   NUL-byte sniff) as slices under an 8 KiB cap and matching their
   content → `opfs:<relative-path>` findings; file names are never
   matched. **Service Workers** and **Push** next: the same read-only
   discipline extends to service workers — registrations enumerated per
   frame's origin (16-cap, over-cap reported truncated), each
   registration reported as a `service_worker` finding at `sw:<scope>`,
   the page the worker controls flagged at `sw:controller`, and each
   registration's scripts (active/waiting/installing, deduped) fetched
   and matched value-only under a 256 KiB stream cap → `sw:<script-url>`
   findings remapped to `storage_secret`; each registration's push
   subscription reported as a `push_subscription` finding at
   `push:endpoint` (the endpoint as a preview capped at `secrets.preview_limit` chars, VAPID
   `applicationServerKey` presence noted). **Cookies** next: every
   one of them — HttpOnly ones included, via Playwright's
   `context.cookies([url])`, scoped so a script-readability claim can never
   overreach — is matched with the same secret engine the walk uses (a
   Python mirror of the JS matcher: key patterns, value patterns, entropy
   under a credential-like key) → `storage_secret` findings inheriting the
   match tier's severity and confidence. Then flag hygiene: a credential-like
   cookie readable by page scripts (missing `HttpOnly`; corroborated by the
   `document.cookie` / `cookieStore` view), a missing `Secure` flag on an
   HTTPS target, `SameSite=None` — including the invalid `SameSite=None`
   without `Secure` combination — or a `SameSite` attribute the server never
   sent (the absence read from the captured `Set-Cookie` headers, because
   Chromium's jar normalizes attribute-less cookies to `Lax`), plus
   over-broad `Domain` scope, remaining lifetime over
   `storage.cookie_max_lifetime_days`, CHIPS `PartitionKey` state, and
   `__Host-`/`__Secure-` prefix violations → `cookie_flags` findings
   (medium, confidence 0.8). Each detail names provenance — *server-set*
   (the name appeared in a captured `Set-Cookie` response header) vs
   *script-set*. Cookie values reach findings only as previews capped at
   `secrets.preview_limit` chars,
   and the audit never modifies the jar. Gated by `storage.enabled` and,
   per surface, `storage.surfaces`; `storage.cookie_check_flags` narrows
   the cookie surface to secret matching.

   **The lazy/SPA second-probe pass** catches storage written after the
   initial snapshot: after `storage.lazy_probe_settle_ms`, the value-bearing
   surfaces (Web Storage, IndexedDB, Cache API, OPFS) and the cookie audit
   are re-probed and diffed against the snapshot — a finding at a location
   the snapshot never saw is reported as a lazy write, one whose value (or
   cookie flags) changed at a known location as a mutation, each annotated
   in its detail and folded into the same post-processing.
   `storage.lazy_probe_enabled: false` skips the pass entirely.

   **Posture** closes the round: a read-only probe (no matcher splice —
   posture findings match no secrets) queries `navigator.permissions.query()`
   for the audit's permission names and reads the document's feature
   policy, reporting **granted** permissions, **blocked** features, and a
   non-secure context (the reason the secure-context surfaces contribute
   nothing on plain HTTP targets) as slim `permission_posture`
   observations — the probe never requests, revokes, or changes a permission.

   **The quota/persistence inventory** rounds the round: a read-only probe
   (no matcher splice — inventory findings match no secrets) reads
   `navigator.storage.estimate()` (usage-vs-quota; padded by the engine, so
   findings stay informational) and `navigator.storage.persisted()` (the
   persistent bucket) once per origin — a usage ratio at or above
   `storage.quota_usage_threshold` and a granted persistence each become a
   `storage_quota` info finding (at `quota:usage` / `quota:persistence`,
   with the same `@<origin>` suffix rule). A granted persistence
   **elevates the severity** of `storage_secret` findings in that origin's
   quota-managed storage (Web Storage, IndexedDB, Cache API, OPFS) by one
   step — the persistent bucket survives eviction and browser restarts, so
   a secret stored there is long-lived; cookies and service workers live
   outside the buckets and are never elevated.

   **The escape surfaces** complement the at-rest audit with where stored
   data *escapes*: an instrumentation init script installed before
   navigation wraps the page's own `navigator.sendBeacon`,
   `BroadcastChannel`, `window.postMessage` (wildcard targets only) and
   storage-event listener, recording what the page itself sends out
   (bounded and truncation-flagged); a per-frame probe matches the
   recordings with the spliced matcher — beacon endpoint query
   parameters and payloads, broadcast messages, and wildcard postMessage
   content — reporting `beacon_exposure`, `cross_tab_leak` and
   `wildcard_postmessage` findings, plus one observation per channel
   used, per storage-event listener, and per wildcard usage. The probe
   is read-only in the strictest sense: it never sends, posts, listens,
   or changes anything — the recordings are the page's own past calls.

   **Token analysis** runs over every value-bearing surface: stored
   values, cookie values, and captured request headers are decoded in
   place for JWT-shaped tokens — `alg=none` (high severity) or an
   expired `exp` / sensitive claims (medium) → `token_analysis` findings
   — and the same pass folds same-value findings across surfaces into
   one (most severe kept, other locations named as cross-references) and
   annotates stored values that also ride a captured request header.
   Every finding is additionally marked `third_party` when its location
   points at a host other than the scan target's (the network findings'
   record URL, or a cross-origin frame's `@<origin>` suffix), so
   third-party CVEs are distinguishable from first-party ones in every
   report; the marking pass runs unconditionally (it is not gated by
   `storage.enabled`), and a folded finding inherits the flag from any of
   its members.

   **Request-URL query scanning** runs the same matcher over every captured
   http(s) record URL's query parameters: a credential-bearing parameter
   name or a secret-shaped value becomes a `url_secret` finding, located at
   the URL with its query string replaced by the matched parameter's name
   (query values never enter a location); a JWT riding a parameter keeps
   `token_analysis`.  Query strings are logged by server access logs,
   proxies, and CDNs and leak through `Referer` headers, so a URL-borne
   secret is reported as exposed.
   Posture and the inventory probe are gated by `storage.enabled` and,
   respectively, `storage.posture_enabled` and `storage.quota_enabled`
   (each also needing its surface in `storage.surfaces`); the elevation and
   token and URL-query passes run under the master switch alone.
8. **Report** — Findings are printed to the console with severity, type,
   location, confidence, a truncated value preview (capped at `secrets.preview_limit` chars), and a
   risk description looked up from the `risk_mapping` config section by finding type.
   Findings are ranked by descending `(severity, confidence)`: the most
   severe finding wins, and confidence only breaks ties within one
   severity level (see [Output formats](#output-formats)).

## Docker

```bash
make docker
docker run --rm -it wess scan https://example.com --output-format html --output /work
```

The `-it` flags give the run a TTY, which is what enables the colored
console output (rich disables ANSI codes when stdout is not a terminal).
When capturing output instead — CI, pipes, redirects — add
`-e FORCE_COLOR=1` to keep the colors.

The image (`packaging/Dockerfile`, ~930 MB) is a two-stage build, tagged
`wess:latest` and `wess:v<version>` — the version is read from
`wess/__init__.py` (the project's single source of truth) and baked in as
the `org.opencontainers.image.version` label.  The app is installed with
`uv sync --frozen --no-dev` (no source tree, no dev group, no uv cache in
the final stage) and runs as the unprivileged `wess` user (uid 10001).
Size choices, all verified by the packaging tests:

- **headless shell only** (`playwright install chromium --only-shell`): the
  full Chromium tree (+700 MB) is not installed, so `--no-headless` is
  unavailable in the image — headed mode needs a display the container lacks
  anyway; the ffmpeg binary and locale packs the installer fetches alongside
  the shell are deleted (wess records no video; the headless shell only
  loads `en-US.pak`);
- **system GL stack purged** (`libgl1-mesa-dri`, `libllvm15`, ~139 MB), with
  the purge's orphaned dependencies autoremoved (~68 MB): the headless
  shell renders through its bundled SwiftShader;
- **the bundled node binary stripped** of its debug symbols (~33 MB);
- apt lists are dropped in the same layer that installs them.

Reports and the CVE cache live under the `wess` user's home — mount volumes
to keep them across runs:

```bash
docker run --rm -it -v "$PWD/reports:/work" -v wess-cache:/home/wess/.wess \
    wess scan https://example.com
```

`--offline` skips CVE feed lookups; for online scans, seed the cache first
with `wess sync-cache` (see [docs/cve-cache-maintenance.md](docs/cve-cache-maintenance.md)).

## Running Tests

### All tests (Python + JavaScript)

```bash
make test
```

Runs `uv run pytest -q -n auto` (parallelized via pytest-xdist) and `node tests/node/secret_matcher.test.js`.

### Python tests (pytest)

```bash
# All tests (unit + integration, parallelized, ~5s)
uv run pytest -q -n auto

# Unit tests only (skip real Chromium, ~0.5s)
uv run pytest -m "not integration" -q

# Integration tests only (real Chromium + local fixture server + CLI entry point, ~30s)
uv run pytest -m integration -q

# A single test file
uv run pytest tests/test_config.py -v
```

### JS tests (Node)

```bash
node tests/node/secret_matcher.test.js
```

### Packaging tests (Docker image)

```bash
make test-packaging
```

Builds the image and scans the fixture pages with it (findings, report
output, image size cap).  Opt-in because the build takes minutes;
equivalent to `WESS_PACKAGING_TESTS=1 uv run pytest tests/test_packaging.py -v`.
Run single-process — under xdist each worker would build its own copy.

## Lint, Format & Type-Check

### All checks (Python + JavaScript)

```bash
make lint
```

Runs `ruff check`, `pyrefly check`, `eslint`, and `prettier --check`.

### Python

```bash
uv run ruff check .
uv run pyrefly check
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

### Dead code (vulture)

```bash
make dead-code
```

Runs `vulture` over the Python sources. Framework-dispatched code — pytest
fixtures, pydantic validators and schema fields, Typer commands, `http.server`
and `httpx` hooks — is called by name or convention, never by a static
reference, so vulture reports it as unused. Those false positives are
suppressed in `[tool.vulture]` in `pyproject.toml` (`ignore_decorators` and
`ignore_names`, each entry commented with its reason). A name too generic to
ignore project-wide (a test-local pydantic field, say) gets a per-line
`# noqa: V1xx` comment instead; the `V` codes are registered in
`[tool.ruff.lint]` `external` so ruff accepts them.

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Scan completed (page loaded, findings printed or clean) |
| `2` | Error: bad config, unreachable host, timeout, browser start failure, unknown `sync-cache` source |
