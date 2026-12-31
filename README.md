# wess — Webpage Security Scanner

wess visits a webpage in a real browser and reports what it exposes: leaked secrets, known CVEs and weak security configurations.

![wess scan report](./docs/img/localhost-scan-report.png)

[![Tests](https://github.com/wess-project/wess/actions/workflows/test.yml/badge.svg)](https://github.com/wess-project/wess/actions/workflows/test.yml)
[![Security audit](https://github.com/wess-project/wess/actions/workflows/audit.yml/badge.svg)](https://github.com/wess-project/wess/actions/workflows/audit.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)](https://www.python.org/downloads/)
[![Code style: ruff](https://img.shields.io/badge/code%20style-ruff-000000.svg)](https://docs.astral.sh/ruff/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

## Overview

wess loads a given URL in a headless browser and audits JavaScript object graph (including same-origin iframes and shadow roots), network responses, cookies and browser storage, and data sent to other origins.

Each scan looks for:

- **Exposed secrets:** API keys, tokens and credentials in scripts, storage, URLs and outgoing requests
- **Known CVEs:** server and JavaScript library versions fingerprinted from network activity, matched against NVD, GitHub Advisory and OSV
- **Weak security configurations:** cookie flag hygiene, wildcard postMessage, cross-tab and beacon data leaks
- **Direct object references (IDOR surface):** request URLs and bodies that reference backend objects by predictable identifiers — the precondition insecure direct object reference (CWE-639) exploits

Results arrive as a color-coded report (console, CSV, JSON or a self-contained HTML file) and a paste-ready plain-text executive summary for stakeholders.

### Coverage

- In-browser JavaScript object graph
- HTTP network activity (e.g. response headers, request headers, request bodies, direct object references in request URLs and bodies)
- Cookies, Web Storage, IndexedDB, Cache API, OPFS, Service Workers, Push subscriptions
- Posture, quota and persistence inventory
- Escape surfaces: sendBeacon endpoints, BroadcastChannel / storage-event cross-tab propagation, wildcard postMessage

## Quick start

> [!IMPORTANT]
> Always obtain explicit permission before running scans on any website.

### Scan a webpage with Docker

```bash
# build a docker container locally (the first build downloads Chromium, can take a while)
make docker

# run a scan, reports written on the host
docker run --rm --user 0:0 -v "$PWD/reports:/work/reports" wess:latest scan https://a-website-you-own.com

### you can also scan a local demo page
make serve-example

### run in a different terminal
docker run --rm --user 0:0 --network=host -v "$PWD/reports:/work/reports" wess:latest scan http://localhost:8000
```

### Scan a webpage from a local machine

#### Runtime prerequisites

Python ≥ 3.12, Make, Docker (optional)

> wess runs from a source checkout. No package is published yet. The one-time setup below downloads uv and Chromium, so the first run can take a while.

#### One-time setup

Once you have checked out this repo, make sure you have the [runtime prerequisites](#runtime-prerequisites) installed before running the following.

```bash
# setup and install dependencies, including uv
make setup-runtime      # uv + Chromium
make install-runtime    # project dependencies

# you may also need to run this if Chromium fails to launch (installs system libraries)
make setup-runtime-deps
```

You can now run `wess` scans via `uv` or `docker`.

#### Scan with uv

```bash
# run a scan
uv run wess scan https://a-website-you-own.com

### or the one-shot demo
# runs a scan on a local server with simulated secrets and vulnerabilities
make demo
```

## CLI commands

Before running these commands, please ensure you have followed the [one-time setup](#one-time-setup) step.

### `wess scan <url>`

Scans a single page (including iframes/shadow roots) and looks for secret patterns, known CVEs, weak security configurations and direct object references (the IDOR surface) — see [this section](#overview) for a quick overview or [this detailed documentation](docs/how-wess-scans-work.md).

The JavaScript walk covers same-origin iframes only. Otherwise, cross-origin findings are included wherever possible.

```bash
# via uv
uv run wess scan https://a-website-you-own.com

# via docker — reports are written to ./reports on the host
docker run --rm --user 0:0 -v "$PWD/reports:/work/reports" wess:latest scan https://a-website-you-own.com
```

Example output:

```
Wess scanning http://localhost:8000
  headless=True  timeout=30s  cve=online
  ✓ Page loaded: wess example — every risk_mapping finding type

  ✓ Report written: reports/2026-12-18-17-19-26-scan-report.html

  ✓ Summary written: reports/2026-12-18-17-19-26-scan-summary.txt

Scan complete — 23 high, 33 medium, 2 info
Note: 1 placeholder/example value(s) detected and excluded from the counts above — demoted, not actionable (see the full report).
```

| Option | Values | Description |
|---|---|---|
| `--config PATH` | path | Path to a YAML config file (overrides `wess/config/default.yaml`) |
| `--output DIR` | path | Report output directory (default: `./reports`) — every scan writes its executive summary file here, whatever the output format |
| `--headless` / `--no-headless` | boolean | Run browser headless (default: headless) |
| `--timeout SECS` | integer > 0 | Page load timeout in seconds (default: 30) |
| `--max-depth N` | integer 1–32 | Max JS object graph depth (default: 8) |
| `--storage` / `--no-storage` | boolean | Run the client-side storage audit (default: on) |
| `--storage-surface SURFACE` | one of: `cookies`, `web_storage`, `indexeddb`, `cache`, `opfs`, `service_worker`, `push`, `posture`, `quota`, `beacon`, `cross_tab`, `postmessage` | Storage surface to probe; repeatable, replaces the configured `storage.surfaces` list |
| `--output-format FORMAT` | `console`, `csv`, `json`, `html` | Output format (default: `console`). See [the detailed section below](#output-formats). |
| `--min-confidence BAND` | `high`, `medium`, `low` | Keep findings at or above this confidence band — a label from the engine's `confidence_bands` table (default: `low` — keep everything) |
| `--min-severity LEVEL` | `critical`, `high`, `medium`, `low`, `info` | Keep findings at or above this severity level (default: `info` — keep everything) |
| `--offline` | flag | CVE lookups from the local cache DB only. By default the scan queries NVD, GitHub Advisory and OSV live (per-query capped; feed failures degrade to no CVE findings). |
| `--fail-on LEVEL` | `none`, `critical`, `high`, `medium`, `low`, `info` | Typically used for CI gating. Fail the scan (exit 1) when there is at least one finding at the passed severity level or above. `none` (default) disables the gate. A gated `--offline` scan refuses a missing or empty local CVE cache (exit 2) |
| `--verbose` / `-v` | count (repeatable) | Increase log verbosity — default `WARNING`, `-v`: `INFO`, `-vv`: `DEBUG` |

Every value above is validated before the scan starts. An out-of-range or unknown value aborts with exit code 2, enumerating each invalid value.

#### Exit codes

##### Default behaviour

| Code | Meaning |
|---|---|
| `0` | Scan completed and gate passed  |
| `2` | Error such as bad config, unreachable host, timeout, browser start failure, etc |

##### With `--fail-on <GATED_SEVERITY_LEVEL>`

| Code | Meaning |
|---|---|
| `0` | Scan completed and all findings below `<GATED_SEVERITY_LEVEL>`|
| `1` | At least one finding at or above `<GATED_SEVERITY_LEVEL>`  |
| `2` | Error such as bad config, unreachable host, timeout, browser start failure, etc |

#### Output formats

`--output-format` selects how findings are rendered after the scan:

Findings are ranked by descending `(severity, confidence)` levels: `critical` severity at the top through `info` last. Within each severity level, higher confidence ranks first.

Posture findings and JavaScript library inventory are also added to the results as informational data. More details in the [dedicated section](#informational-findings)

| Format | Description |
|---|---|
| `console` (default) | Rich terminal output with severity colors |
| `csv` | CSV table with one row per finding (header + data) |
| `json` | Pretty-printed JSON results |
| `html` | Self-contained single-file HTML report with a color-coded, sortable and searchable findings table |

For non-console formats, the report is written to a file in `--output`
(default: `./reports`) with the name:

```
<YYYY-MM-DD-HH-MM-SS>-scan-report.<format>
```

##### Informational findings

These findings are reported in a separate list from the vulnerability and secret list.

Posture findings: observations the Posture surface collects (granted permissions, features blocked by the document's feature policy, an insecure security context).

JavaScript library inventory: name + version pairs fingerprinted from the captured script URLs (CDN path conventions, self-hosted versioned filenames), license banners, and runtime globals.

#### Executive summary

Every scan also writes a plain-text executive summary in the format `<timestamp>-scan-summary.txt` into the output directory.

The executive summary is paste-ready and can easily be communicated to stakeholders.

Example output

```
WESS EXECUTIVE SUMMARY
Target: http://localhost:8000
Scan:   2026-12-18 16:32 UTC

VERDICT: 58 finding(s) — 23 high, 33 medium, 2 info

COUNTS
            Secrets  Components  Browser  Access  Other  Total
high             18           1        4       0      0     23
medium            8           7       15       3      0     33
info              0           1        1       0      0      2
Total            26           9       20       3      0     58

TOP FINDINGS (showing 5 of 58)
1. [HIGH] secret_value at localStorage.apiKey
   Value matches known secret format (confidence high)
2. [HIGH] secret_value at sessionStorage.session_ref
   Value matches known secret format (confidence high)
3. [HIGH] secret_value at appSettings.deployBlob
   Value matches known secret format (confidence high)
4. [HIGH] cve_match at http://localhost:8000/
   gunicorn/19.4.5 is affected by CVE-2018-1000164 | CVSS 7.5 | HIGH | CWE-93
   Improper Neutralization of CRLF Sequences | fixed in 19.5.0 | EPSS 2.4% |
   gunicorn version 19.4.5 contains a CWE-113: Improper Neutralization of CRLF
   Sequences in HTTP Headers vulnerability in " (confidence high)
5. [HIGH] storage_secret at localStorage:late_ref
   Value matches known secret format (also reported at: localStorage:late_ref)
   (confidence high)

EXPLOITABILITY: highest EPSS 99.22% — CVE-2020-11022 (fixed in 3.5.0)

POSTURE: 6 informational observation(s) — deterministic API state, not
vulnerabilities; the full report lists them.

ACTIONS
1. Rotate or revoke the exposed credentials, then audit their usage.
2. Patch or upgrade the affected components; the fixed versions are in the
   full report.
3. Review the target's browser storage, service worker and postMessage usage.
4. Review object-level authorization on the flagged endpoints: confirm the
   server verifies that the requester may access each referenced object, and
   prefer unguessable identifiers over sequential ones.

Full report: reports/2026-12-18-16-32-53-scan-report.html

Note: 1 placeholder/example value(s) detected and excluded from the counts
above — demoted, not actionable (see the full report).
```

### `wess sync-cache`

Sync the local CVE cache from NVD, GitHub Advisory and/or OSV into a SQLite database (`~/.wess/cve_cache.db` by default).

With `--source all` (default behaviour), feeds run concurrently, each keeping its own rate-limit pacing and checkpoint. The process takes as long as its slowest feed. 

The syncing progress is checkpointed per API page, therefore re-running `sync-cache` resumes from the last successfully written page.

A completed run clears its checkpoint automatically, so the next run starts fresh.

`wess scan` can run concurrently with `wess sync-cache`. Readers are not blocked by the cache sync SQLite write transactions.

```bash
# via uv
uv run wess sync-cache

# via docker — the cache database is written to ./.wess on the host
docker run --rm --user 0:0 -v "$PWD/.wess:/root/.wess" wess:latest sync-cache
```

| Option | Values | Description |
|---|---|---|
| `--source SOURCE` | `nvd`, `github-advisory`, `osv`, `all` | Which CVE feeds to sync (default: `all`). Overrides any value specified in `wess/config/default.yaml` or the passed config file. |
| `--config PATH` | path | YAML config file; partial sections are merged field by field over the shipped defaults (see [docs/config.md](docs/config.md)) |
| `--fresh` / `--no-fresh` | boolean | Start from the first page, discard any stored resume checkpoint, and force a full pass for every feed. (default: off). Overrides any value specified in `wess/config/default.yaml` or the passed config file. |
| `--verbose` / `-v` | count (repeatable) | Increase log verbosity — default `WARNING`, `-v`: `INFO`, `-vv`: `DEBUG` |

See [docs/config.md](./docs/config.md) for more details on the config file.

#### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `2` | Configuration error or sync error |


#### Retry and resume

Retry schedules are automatically managed by `wess`. Two broad strategies are in place to retry and resume the cache syncing process when errors occur.

| Type of error | Retry schedule |
|---|---|
| Connection errors and timeouts| Retried on an exponential backoff schedule (2s -> 4s -> 8s, up to 3 retries per page) |
| Rate-limit and server-side responses such as HTTP 429 and 5xx |Longer exponential backoff schedule (6s -> 12s -> …, up to 5 retries) |

When the retries are exhausted on a feed, it is aborted with a descriptive message.

#### Regular cache update

For scheduling regular cache updates, see [docs/cve-cache-maintenance.md](docs/cve-cache-maintenance.md).

### `wess show-config`

This command is useful to see the config used by `scan` and `sync-cache` commands. It prints the merged configuration as YAML:
- Shipped defaults (`wess/config/default.yaml`)
- Overlaid with an optional `--config` file, merged field by field (see [Configuration](#configuration))

```bash
# via uv
uv run wess show-config

# via uv, merged with a config file
uv run wess show-config --config my-config.yaml

# via docker
docker run --rm wess:latest show-config
```

Example output (trimmed):

```yaml
target_url: ''
timeout_seconds: 30
headless: true
output_dir: reports
# … remaining top-level, walker and storage fields …
cli:
  scan:
    output_format: console
    min_confidence: low
    min_severity: info
    fail_on: none
    offline: false
  sync_cache:
    source: all
    fresh: false
```

| Option | Values | Description |
|---|---|---|
| `--config PATH` | path | Path to a YAML config file; the printed configuration is the shipped defaults merged with this file, field by field (see [Configuration](#configuration)) |

#### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success — the merged configuration is printed to stdout |
| `2` | Configuration error (e.g. an unknown key or an out-of-range value in the `--config` file) |


## Configuration

Built-in defaults live in `wess/config/default.yaml`. Override them with a
YAML file passed via `--config` (accepted by `scan`, `show-config`, and
`sync-cache`).

Configuration is merged **field by field**: defaults, then the config file,
then CLI flags. Your config only changes the fields you name: a file that sets only `walker.max_depth` leaves the other `walker` fields at their defaults. Lists are replaced wholesale, never appended to.

Here is an example of a custom config file:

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
  cookie_check_flags: false
cli:
  scan:
    output_format: json
  sync_cache:
    source: nvd
    fresh: true
```


Note: unknown keys in the custom config file are rejected.

For a per-field reference of the configuration, see [`docs/config.md`](docs/config.md).

## License

wess is licensed under the Apache License 2.0 — see [LICENSE](LICENSE).
Copyright (c) The Wess Authors.

wess is provided as-is, without warranty or liability. There is no
supportability commitment.

## Code of Conduct

This project adopts the [Contributor Covenant v3.0](CODE_OF_CONDUCT.md) as its code of conduct.

## Security

Found a vulnerability? Report it through GitHub's private vulnerability
reporting. See [SECURITY.md](SECURITY.md) for the policy.

## AI assistance

Generative AI tools assist in the development of wess.
