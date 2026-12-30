# Configuration Reference

This document is a field-by-field reference for the `wess` configuration. Built-in defaults live in [wess/config/default.yaml](../wess/config/default.yaml). Defaults can be overridden with a YAML file passed via `--config` and CLI flags.

Note: everything under [wess/config/engine/](../wess/config/engine/) is maintainer-managed engine data. No `--config` layer can reach it and `wess show-config` does not print it.

> **Merge semantics:** configuration is merged **field by field**, from
> [wess/config/default.yaml](../wess/config/default.yaml), then the `--config` file, then CLI flags. A file
> (or flag) that provides a nested section (`walker`, `storage`, `cli` with
> `cli.scan` and `cli.sync_cache` inside it) only changes the fields it names;
> the fields it omits keep the value from
> the layer below. Lists are replaced wholesale, never appended to.
> 
> The merged result is validated in a single pass: unknown keys and out-of-range values abort with exit code 2, listing all violations.

## Top-level

| Field | Type | Default | Impact |
|---|---|---|---|
| `target_url` | str | `""` (required at scan time) | The page to scan. Must be an absolute `http(s)` URL. Usually passed as the `scan <url>` argument rather than in a config file. |
| `timeout_seconds` | int | `30` | Page load timeout. Must be > 0 |
| `headless` | bool | `true` | Run Chromium headless. `false` shows the browser window (useful for debugging). |
| `output_dir` | path | `./reports` | Directory for scan report files. Every scan writes its executive summary file here, whatever the output format. `csv`, `json` and `html` scans also write reports here. Directory created if missing. Must be writable. |
| `user_agent` | str | `Wess-Audit-Tool/0.1` | User-Agent sent by the browser. Must be non-empty. |
| `viewport_width` | int | `1920` | Browser viewport width in px (must be > 0). A different viewport can change what the page renders and reports. |
| `viewport_height` | int | `1080` | Browser viewport height in px (must be > 0).  A different viewport can change what the page renders and reports. |
| `walker` | object | see [`walker`](#walker-walkerconfig) | In-browser JS object-graph traversal limits. |
| `storage` | object | see [`storage`](#storage-storageconfig) | Client-side storage audit (shipped surfaces: cookies, Web Storage, IndexedDB, Cache API, OPFS, Service Workers, Push, Posture, Quota inventory, and the escape surfaces). |
| `cli` | object | see [`cli`](#cli-clisettings) | Defaults for the command-line options of `wess scan` and `wess sync-cache`. Useful for not having to repeatedly set flags on the CLI commands. |

## `walker` section

Controls the in-browser JS object graph traversal. These parameters affect walk depth and breadth, therefore performance.

| Field | Type | Default | Impact |
|---|---|---|---|
| `max_depth` | int | `8` | Max levels deep to traverse from `window` (1–32). Deeper reaches more nested objects but grows the visited set. On large pages this is the biggest cost driver. |
| `max_properties_per_level` | int | `500` | Cap on properties inspected per object (per level); must be > 0. Objects with more properties are truncated to the first N. Keys are visited in JS `Object.keys` order. |
| `skip_prototypes` | bool | `true` | Skip prototype-chain properties when traversing. `false` also inspects inherited members, which results in far more properties. |
| `follow_iframes` | bool | `true` | if `true`, descend into same-origin iframes during the JavaScript walk |
| `follow_shadow_dom` | bool | `true` | if `true`, descend into Shadow DOMs on the main frame and same-origin iframes during the JavaScript walk |

## `storage`

Audit what the scanned page leaves in the browser storage.

Twelve surfaces are covered: cookies, Web Storage (`localStorage`/`sessionStorage`), IndexedDB, the Cache API, the Origin Private File System (OPFS), Service Workers, Push subscriptions, posture, the quota/persistence inventory and "escape" surfaces (`beacon`, `cross_tab`, `postmessage`).


| Field | Type | Default | Impact |
|---|---|---|---|
| `enabled` | bool | `true` | Overall switch for the storage audit. |
| `surfaces` | list[str] | `["cookies", "web_storage", "indexeddb", "cache", "opfs", "service_worker", "push", "posture", "quota", "beacon", "cross_tab", "postmessage"]` | Which storage surfaces the scan probes. |
| `posture_enabled` | bool | `true` | `true` to include Posture findings. |
| `quota_enabled` | bool | `true` | `true` to include quota/persistence inventory. |
| `quota_usage_threshold` | float | `0.5` | Usage-to-quota ratio at or above which the inventory probe reports a `quota:usage` `storage_quota` finding (`0` = report the usage inventory on every scan. Must be between `0` and `1`). |
| `lazy_probe_enabled` | bool | `true` | `true` to run a second pass for the scan. Useful for pages that take time to settle (lazy loading, SPA) |
| `lazy_probe_settle_ms` | int | `1000` | Settle delay (ms) before the second scan pass is run. Must be >= `0`. |
| `cookie_check_flags` | bool | `true` | `true` to include cookie flag-hygiene checks in addition to cookie secrets matching. |
| `cookie_max_lifetime_days` | int | `365` | Remaining cookie lifetime (days) above which the expiry check flags a `cookie_flags` finding. Must be > `0`. Session cookies (no expiry) are never flagged. Note: Chromium caps cookie lifetime at `400` days. |

## `cli`

Defaults for the command-line options. Values in this section can be overridden by setting flags when running the cli.

| Field | Type | Default | Impact |
|---|---|---|---|
| `scan` | object | see [`cli.scan`](#cliscan) | Options for `wess scan`; nested section, merged field by field. |
| `sync_cache` | object | see [`cli.sync_cache`](#clisync_cache) | Options for `wess sync-cache`; nested section, merged field by field. |

### `cli.scan`

| Field | Type | Default | Impact |
|---|---|---|---|
| `output_format` | str | `console` | Report format: `console`, `csv`, `json` or `html`. Corresponding CLI flag: `scan --output-format`. |
| `min_confidence` | str | `low` | `low`, `medium`, `high`. Minimum confidence band to keep in scan results. Corresponding CLI flag: `scan --min-confidence`. |
| `min_severity` | str | `info` | `critical`, `high`, `medium`, `low`, `info`. Minimum severity level to keep. `info` keeps every finding. Corresponding CLI flag: `scan --min-severity`. |
| `fail_on` | str | `none` | Typically used for CI gating. Fail the scan (exit 1) when there is at least one finding at the passed severity level or above. `none` (default) disables the gate. A gated `--offline` scan refuses a missing or empty local CVE cache (exit 2) Corresponding CLI flag: `scan --fail-on`. |
| `offline` | bool | `false` | `true` to run CVE lookups from the local cache DB only. By default the scan queries NVD, GitHub Advisory and OSV live (per-query capped; feed failures degrade to no CVE findings). Corresponding CLI flag: `scan --offline`.  |

### `cli.sync_cache`

| Field | Type | Default | Description |
|---|---|---|---|
| `source` | str | `all` | `nvd`, `github-advisory`, `osv` or `all`. Corresponding CLI flag: `sync-cache --source`. |
| `fresh` | bool | `false` | `true` ignores the stored resume checkpoint and starts the sync from page 1, forcing a full pass for every feed. Corresponding CLI flag: `sync-cache --fresh`. |


