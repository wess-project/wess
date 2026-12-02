# Configuration Reference

Field-by-field reference for the `wess` configuration. Built-in defaults live
in `wess/config/default.yaml`; override them with a YAML file passed via
`--config`, and CLI flags override config-file values. See the README for the
precedence rules and the validation constraints table.

> **Merge semantics:** when a config file provides a nested section
> (`secrets`, `network`, `walker`), it **replaces** the entire default
> section rather than merging into it — include every field of that section
> in your file.

## Top-level (`ScanConfig`)

| Field | Type | Default | Impact |
|---|---|---|---|
| `target_url` | str | `""` (required at scan time) | The page to scan. Must be an absolute `http(s)` URL. Usually passed as the `scan <url>` argument rather than in a config file. |
| `timeout_seconds` | int | `30` | Page load timeout (`page.goto` + the `networkidle` settle wait). Higher values help slow pages; the walk proceeds with partial state if `networkidle` never settles, so this mostly bounds the initial navigation. |
| `request_delay_ms` | int | `500` | Delay between requests. Reserved for v0.3 active mode; has no effect in v0.2. |
| `headless` | bool | `true` | Run Chromium headless. `false` shows the browser window (useful for debugging what the walker sees). |
| `active` | bool | `false` | Interaction mode (clicking, form filling). Reserved for v0.3; has no effect in v0.2. |
| `output_dir` | path | `./reports` | Directory for non-console report files. Created if missing; must be writable. |
| `user_agent` | str | `Wess-Audit-Tool/0.1 (...)` | User-Agent sent by the browser. Must be non-empty. |

## `secrets` (`SecretPatterns`)

All patterns are **JS-compatible regex**, evaluated in-browser via `JS RegExp`
on every string value the walker visits. Use the `i` flag for
case-insensitivity, not `(?i)`; avoid Python-only syntax like `(?P<name>)`.
Invalid patterns are rejected at config-load time (the scan aborts with exit
code 2) and, as defense in depth, skipped in-browser if they slip through.

| Field | Type | Default | Impact |
|---|---|---|---|
| `key_patterns` | list[str] | 1 credential-name pattern | If a property **name** matches, the value is flagged `secret_key` (medium, confidence 0.5) — a credential-bearing key was exposed. Also gates the entropy check below. More patterns → more `secret_key` findings; matching runs per visited key, so keep the list small. |
| `value_patterns` | list[str] | 6 known-secret formats (AWS, GitHub, private keys, `sk-` tokens) | If a **value** matches, it is flagged `secret_value` (high, confidence 0.9). These are format-anchored regexes; adding a new known format here is the main way to extend detection. Matching runs per visited value — each pattern is a full regex scan, so very long patterns or very large lists measurably slow the walk on big object graphs. |
| `entropy_threshold` | float | `4.0` | Shannon entropy cutoff (0–8). A string ≥ `entropy_min_length` chars with entropy ≥ this **and** a key matching `key_patterns` is flagged `secret_value` (high, confidence 0.7). Lower → more findings, more false positives; higher → fewer, more precise. |
| `entropy_min_length` | int | `16` | Minimum string length for the entropy check to apply. Shorter strings are never entropy-flagged regardless of their entropy. |
| `exclusions` | list[str] | `[]` | If a key **or** value matches any exclusion pattern, no finding is produced. Checked before the other matchers, so exclusions win. Use for known-safe values (e.g. `"placeholder"`, demo keys). |

## `network` (`NetworkConfig`)

Controls the passive network capture and vulnerability matching that runs
during every scan. A network interceptor is attached to the page before
navigation; every request made while the page loads is recorded (method,
URL, resource type, request/response headers, body preview) and matched
against these settings.

| Field | Type | Default | Impact |
|---|---|---|---|
| `fingerprint_headers` | list[str] | `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`, `X-Php-Version`, `X-OWA-Version`, `X-Generator`, `X-Jenkins`, `MicrosoftSharePointTeamServices`, `Liferay-Portal`, `X-CF-Powered-By`, `X-Turbo-Powered-By` | Response header names inspected for product/version fingerprints. Recognised value forms: slash (`Server: Apache/2.4.49 (Ubuntu)` → product `Apache`, version `2.4.49`), spaced (`Drupal 9.5.11`, `Joomla! 4.2.7`) and parenthesised (`Jetty(9.4.9.v20180320)`). For version-only headers (`X-Jenkins: 2.426.3`) a built-in map takes the product from the header name. Each unique product/version pair yields a `vuln_header` finding (info, confidence 0.8). When a CVE cache is available the pair is also resolved against the cache for `cve_match` findings. |
| `suspicious_paths` | list[str] | 96 sensitive-path patterns (`.env`, `.git`, `.svn`, `.hg`, `/admin`, `/wp-admin`, `/wp-login`, `/wp-content`, `/xmlrpc.php`, `/administrator`, `/phpmyadmin`, `/phpinfo`, `/config.php`, `/actuator`, `/swagger`, `/debug`, `/server-status`, `/server-info`, `.ssh`, `.aws`, `.npmrc`, `.git-credentials`, `.netrc`, `.htpasswd`, `.dockerenv`, `secrets.yml/yaml/json`, `credentials.json`, `key.pem`, `server.key`, `private.key`, `.env.bak/old/local/production/development/dist`, Tomcat `/manager/html` + `/host-manager`, `/web-console`, `/invoker`, `/solr`, `/jolokia`, `/h2-console`, `/nacos`, `/otrs`, `/nagios`, `/zabbix`, `/jenkins`, `/hudson`, `/teamcity`, `/glpi`, `/moodle`, `/wiki/`, `/dokuwiki`, `/typo3`, `/index.php/admin`, `/owa`, `/autodiscover`, `/cpanel`, `/webmail`, `/webmin`, `/pma`, `/adminer`, `/mysql`, `/kibana`, `/grafana`, `/jira`, `/confluence`, `/axis2`, `/druid`, `/cgi-bin`, `/graphql`, `/metrics`, `/_cat/`, `/heapdump`, `/api-docs`, `/_profiler`, `/telescope`, `/login.action`, `/php.ini`, `/install.php`, `/wp-json`, `/configuration.php`, `/WEB-INF`, `composer.json`, `package.json`, `web.config`, `vendor/composer`, `phpunit.phar`, `.bash_history`, `.mysql_history`, `.kube`, `.terraform.tfstate`, `.DS_Store`, `.vscode`, `.htaccess`, `.docker/config`, `id_rsa`, `database.sqlite`, `backup.(sql/tar/zip/7z)`, `dump.sql`) | Regexes searched against each request URL (scheme and host stripped). A match yields a `vuln_path` finding (medium, confidence 0.7); the first matching pattern wins per record. Invalid patterns are skipped with a warning. |
| `capture_body_preview_bytes` | int | `4096` | Max bytes of a text response body captured as a preview. Binary responses (images, video, PDF, zip, …) are stored as a `[binary: N bytes]` placeholder instead. Larger → more complete previews, more memory per captured response. |

The interceptor captures all resource types (`document`, `script`, `style`,
`image`, `fetch`, …). WebSocket connections are logged at debug level and
skipped. If a response body cannot be fetched (stream closed), the preview
is empty rather than an error.

## `walker` (`WalkerConfig`)

Controls the in-browser JS object graph traversal. These are the main
performance knobs: the walk runs in the page context and its cost scales with
`max_depth × max_properties_per_level` and the breadth of what it follows.

| Field | Type | Default | Impact |
|---|---|---|---|
| `max_depth` | int | `8` | Max levels deep to traverse from `window` (1–32). Deeper reaches more nested objects but grows the visited set roughly multiplicatively; on large pages this is the biggest cost driver. |
| `max_properties_per_level` | int | `500` | Cap on properties inspected per object (per level). Objects with more properties are truncated to the first N. Lower → faster, but properties past the cap are never seen (keys are visited in `Object.keys` order, which is insertion order for string keys). |
| `skip_prototypes` | bool | `true` | Skip prototype-chain properties when traversing. `false` would also inspect inherited members — far more properties, mostly noise, and slower. |
| `follow_iframes` | bool | `true` | Descend into same-origin iframes (cross-origin iframes throw on access and are skipped). `false` limits the walk to the top frame. |
| `follow_shadow_dom` | bool | `true` | Descend into open `shadowRoot`s. Reading `shadowRoot` is guarded: cross-origin frames throw `SecurityError` and are skipped. `false` skips shadow roots entirely. |

## `cache` (`CacheConfig`)

Controls the local CVE cache populated by `wess sync-cache` and queried
offline by `wess scan` for `cve_match` findings.

| Field | Type | Default | Impact |
|---|---|---|---|
| `db_path` | path | `~/.wess/cve_cache.db` | SQLite database file for the CVE cache. Parent directories are created automatically. `~` is expanded per-user at use time. At scan start the DB is opened if it exists; a missing file means no CVE lookups (header and path findings still work). A corrupt or locked file is logged as a warning and the scan degrades to no CVE lookups. |
| `nvd_api_key` | str | `""` | Optional NVD API key. When set, the `apiKey` header is sent and the rate limit rises from 5 to 50 requests/5s (page sleep drops from 0.6s to 0.15s). Obtain a key at https://nvd.nist.gov/developers. |
| `sync_timeout_seconds` | int | `60` | HTTP timeout (seconds) for each request to NVD or GitHub Advisory. |

### Offline CVE lookup during scans

After the network interceptor has fingerprinted a `Product/Version` pair
from a response header, the scan resolves it against the cache:

1. **Product resolution** — the header token (e.g. `Apache`) is matched
   against the cache's product aliases (vendor, `vendor product_name`,
   package name). An unknown product yields no CVE findings.
2. **Range check** — the version is compared against every CVE row for the
   resolved product using semver range semantics (min inclusive, max
   exclusive unless `version_max_inclusive`). A version inside a range
   yields a `cve_match` finding (confidence 0.9) with severity from the
   row's `severity_label` or CVSS score bands (≥9 critical, ≥7 high, ≥4
   medium, else low).
3. **Adjacent versions** — when no CVE range contains the version, rows
   whose range boundary is within ±1 patch of the version (3-component
   versions only) yield an informational `cve_match` (confidence 0.4) so
   the user knows the version is close to a known-vulnerable range.

The lookup is fully offline: the scan never contacts NVD or GitHub.

### Cache row provenance

Every `server_cves` row stores which feed(s) reported the CVE:

- `source` — `nvd`, `github-advisory`, or `nvd+github-advisory` (the same
  `(cve_id, product)` upserted from both feeds merges into a single dual-source row;
  re-syncing the same feed keeps the existing value). The enrichment
  columns below are merged with `COALESCE`, so re-syncing one feed never
  blanks data contributed by the other.
- `ghsa_id` — the GitHub Security Advisory identifier (e.g.
  `GHSA-abcd-efgh-ijkl`), captured when the CVE arrives via the GitHub
  feed and retained by later NVD re-syncs. `NULL` for NVD-only rows.

Advisories whose CVE id has not been assigned yet are cached under their
`GHSA` id (`cve_id = ghsa_id = GHSA-…`); `CveRow.is_cve` flags such rows
and report layers omit the NVD link for them. Rejected NVD entries
(`vulnStatus: Rejected`) and withdrawn advisories (`withdrawn_at`) are
skipped at sync time and never stored.

The NVD detail URL and the GitHub advisory URL are not stored: they are
derived from `cve_id` and `ghsa_id` at the application layer via
`CveRow.nvd_url()` and `CveRow.github_advisory_url()`. The feeds' own
reference URLs *are* stored, in the `references` column (see below).

### Cache row columns

| Column | Source | Notes |
|---|---|---|
| `cve_id` | both | Part of composite PK. |
| `product` | both | Canonical product string. NVD: `f"{vendor} {product_name}"` from CPE. GitHub: `f"{ecosystem}/{name}"` or just `name`. Part of composite PK. |
| `vendor` | NVD | CPE vendor field (e.g. `apache`). `NULL` for GitHub rows. |
| `product_name` | NVD | CPE product field (e.g. `http-server`). `NULL` for GitHub rows. |
| `ecosystem` | GitHub | Package ecosystem (e.g. `PyPI`, `npm`). `NULL` for NVD rows. |
| `package_name` | GitHub | Package name (e.g. `requests`). `NULL` for NVD rows. |
| `cpe_uri` | NVD | Full CPE 2.3 URI (from `cpe23Uri` or `criteria`). `NULL` for GitHub rows. |
| `version_min` | both | Lower bound (inclusive). Empty = unbounded. |
| `version_max` | both | Upper bound. Exclusive unless `version_max_inclusive=1`. Empty = unbounded. |
| `version_max_inclusive` | both | `1` when the upper bound is inclusive (NVD `versionEndIncluding`, GitHub `<=`/`=`). |
| `cvss_score` | both | CVSS base score. NVD: `metrics.cvssMetricV31/V40/V30/V2 → cvssData.baseScore` (Primary entry preferred). GitHub: `cvss_severities.cvss_v3/v4.score`, else severity fallback (`low` 2.0 / `medium` 5.0 / `high` 7.0 / `critical` 9.0). |
| `severity_label` | both | NVD: `cvssData.baseSeverity` (or the v2 wrapper's `severity`). GitHub: `severity.upper()` (or the CVSS entry's `baseSeverity`). |
| `cvss_vector` | both | CVSS vector string (`cvssData.vectorString` / `vector_string`). |
| `cwe_id` | both | Weakness identifier, e.g. `CWE-79`. NVD: first `CWE-nnn` in `weaknesses[].description[].value` (placeholders like `NVD-CWE-Other` are ignored). GitHub: `cwes[0].cwe_id`. |
| `cwe_name` | GitHub | Human-readable CWE name from `cwes[0].name`. `NULL` for NVD rows (NVD lists ids only). |
| `fixed_version` | GitHub | `first_patched_version` of the advisory's vulnerability entry — the first version no longer affected. |
| `epss_score` | GitHub | EPSS exploitation probability, `0.0–1.0` (`epss.percentage`). |
| `epss_percentile` | GitHub | EPSS percentile among all scored CVEs, `0.0–1.0` (`epss.percentile`). |
| `references` | both | Feed-provided reference URLs, newline-joined. NVD: `references[].url` with `Exploit`/`Patch`/`Vendor Advisory`-tagged entries first; GitHub: the advisory `html_url`. Capped at 10. `references` is a SQL keyword — quote it as `"references"` in raw queries. |
| `description` | both | NVD: English description. GitHub: `summary`. |
| `published_date` | both | ISO-8601 timestamp. |
| `source` | both | Feed provenance (see above). |
| `ghsa_id` | GitHub | Advisory ID (see above). |
| `synced_at` | both | Last upsert timestamp (auto-set). |

Cache databases written by earlier versions are upgraded automatically:
opening one issues `ALTER TABLE … ADD COLUMN` for every enrichment column
that is missing. `_SCHEMA_VERSION` is unchanged, so existing caches need
no deletion or re-download — but they only gain the new fields' data on
the next `wess sync-cache`.

### Resume checkpoint

The `sync_state` table carries two extra columns that let an interrupted
`sync-cache` run resume where it left off:

- `resume_start_index` (INTEGER) — for NVD, the `startIndex` of the next
  page to fetch (written after each page on a full pass). For GitHub
  Advisory, the number of pages already completed (written after each
  GitHub page), so a resumed run can seed its page counter exactly.
- `resume_next_url` (TEXT) — the GitHub Advisory `rel="next"` cursor of the
  next page to fetch. Written after each GitHub page.

Both are `NULL` when there is nothing to resume. A completed run clears
them (and stamps `last_synced`); an incremental NVD run (one that used
`lastModDate`) discards a stale full-pass checkpoint because the result set
shape differs. Re-running `sync-cache` against the same `db_path` resumes
automatically; `--fresh` clears the checkpoint and starts from page 1.
