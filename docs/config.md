# Configuration Reference

Field-by-field reference for the `wess` configuration. Built-in defaults live
in `wess/config/default.yaml`; override them with a YAML file passed via
`--config`, and CLI flags override config-file values. See the README for the
precedence rules and the validation constraints table.

> **Merge semantics:** configuration is merged **field by field**, from
> `wess/config/default.yaml`, then the `--config` file, then CLI flags. A file
> (or flag) that provides a nested section (`secrets`, `network`, `walker`,
> `cache` with `cache.sync` inside it (which carries the `nvd`, `github` and
> `osv` subsections), `cli` with `cli.scan` and `cli.sync_cache` inside it, and
> `risk_mapping`) only changes the fields it names; the
> fields it omits keep the value from the layer below. List-valued fields are
> replaced wholesale, never appended to. The merged result is validated **in a
> single pass**: unknown keys and out-of-range values abort with exit code 2,
> listing every violation at once with its full dotted path, before any scan
> or sync work starts.

## How findings are scored

Every regular finding carries two fixed scores: a **severity** (how much
impact the finding has) and a **confidence** (how sure the detector is that
the finding is real).  Both are set per detection rule — the one exception
is entropy-tier confidence, which scales with the measured Shannon entropy
in two coarse buckets (below) — and every report ranks findings by
`(severity, confidence)`: severity always dominates, confidence only
orders findings within one level.  `scan --min-confidence` (config
`cli.scan.min_confidence`) drops findings below a threshold from the
report; the ranking of what remains is unchanged.

| Confidence | Meaning | Rules that use it |
|---|---|---|
| 0.9 | the finding is near-certain | a value matching a known secret format (`AKIA…`, `sk-…`, `ghp_…`, private-key blocks); an exact CVE match; an unsigned JWT (`alg=none`) |
| 0.8 | a deterministic structural check; the strongest entropy evidence | cookie flag violations; server-header product/version fingerprints (`vuln_header`); a strong entropy signal under a credential-like key (`H ≥ entropy_threshold + 1.5`) |
| 0.7 | a strong heuristic | an expired or sensitive-claim JWT; a suspicious path hit |
| 0.6 | a moderate heuristic | an entropy signal at its bucket edge: a barely-qualified gated hit (`H < entropy_threshold + 1.5`), or a strong opaque token (`H ≥ entropy_threshold + 1.5`) |
| 0.5 | a suggestive signal | a credential-bearing key name (`secret_key`) |
| 0.4 | circumstantial evidence | a version adjacent (±1 patch) to a vulnerable CVE range; a barely-qualified opaque token (`H < entropy_threshold + 1.5`) |
| 0.3 | a known dummy | a value exactly matching `secrets.placeholder_patterns` — a vendor-documented example, demoted instead of reported at full confidence |

Entropy confidence is the one score that scales with the evidence: the
gated and opaque tiers each pick between a floor and a ceiling bucket at
`entropy_threshold + 1.5` — the detail string prints `H`, so the score
reads as a function of it.  Two coarse buckets keep the numbers ordinal,
and the severity-dominant ordering means the buckets never compete across
tiers (gated is `high`, opaque `medium`).

Posture findings carry no severity or confidence: they are deterministic
API state, not inferences.

Two refinements to this rubric were considered and are deliberate
non-goals, with reasons:

- **Location-context scoring** (secrets in a minified bundle vs an HTML
  comment vs a documentation page) — confidence is not modulated by where
  a value was found.  The substrate does not exist: comments and response
  bodies are not secret-scanned surfaces, and walker locations track no
  script provenance, so bundle and inline are indistinguishable.  And the
  signal is fuzzy — no defensible calibration exists for how much a
  location should shift certainty.
- **Multi-tier pair folding** — a pair that hits both the key-name tier
  and the value-format tier emits two findings (medium/0.5 and high/0.9)
  and is deliberately not folded into one: the two findings are separate
  claims (the name suggests a credential; the value proves the format),
  and the key-name claim stays independently useful when the value
  matches no known format.

## Top-level (`ScanConfig`)

| Field | Type | Default | Impact |
|---|---|---|---|
| `target_url` | str | `""` (required at scan time) | The page to scan. Must be an absolute `http(s)` URL. Usually passed as the `scan <url>` argument rather than in a config file. |
| `timeout_seconds` | int | `30` | Page load timeout (`page.goto` + the `networkidle` settle wait). Higher values help slow pages; the walk proceeds with partial state if `networkidle` never settles, so this mostly bounds the initial navigation. |
| `request_delay_ms` | int | `500` | Delay between requests. Reserved for v0.3 active mode; has no effect in v0.2. |
| `headless` | bool | `true` | Run Chromium headless. `false` shows the browser window (useful for debugging what the walker sees). |
| `active` | bool | `false` | Interaction mode (clicking, form filling). Reserved for v0.3; has no effect in v0.2. |
| `output_dir` | path | `./reports` | Directory for non-console report files. Created if missing; must be writable. |
| `user_agent` | str | `Wess-Audit-Tool/0.1 (+https://github.com/example/wess)` | User-Agent sent by the browser. Must be non-empty. |
| `secrets` | `SecretPatterns` | see [`secrets`](#secrets-secretpatterns) | Secret-matching patterns and entropy thresholds. |
| `network` | `NetworkConfig` | see [`network`](#network-networkconfig) | Passive network capture and header/path matching. |
| `walker` | `WalkerConfig` | see [`walker`](#walker-walkerconfig) | In-browser JS object-graph traversal limits. |
| `storage` | `StorageConfig` | see [`storage`](#storage-storageconfig) | Client-side storage audit (shipped surfaces: cookies, Web Storage, IndexedDB, Cache API, OPFS, Service Workers, Push, Posture, Quota inventory, and the escape surfaces). |
| `cache` | `CacheConfig` | see [`cache`](#cache-cacheconfig) | Local CVE cache location, credentials and sync tuning. |
| `cli` | `CliSettings` | see [`cli`](#cli-clisettings) | Defaults for the command-line options of `wess scan` and `wess sync-cache`. |
| `risk_mapping` | `RiskMapping` | see [`risk_mapping`](#risk_mapping-riskmapping) | Finding type → risk description shown on every finding. |

## `secrets` (`SecretPatterns`)

All patterns are **JS-compatible regex**, evaluated in-browser via `JS RegExp`
on every string value the walker visits. Use the `i` flag for
case-insensitivity, not `(?i)`; avoid Python-only syntax like `(?P<name>)`.
Invalid patterns are rejected at config-load time (the scan aborts with exit
code 2) and, as defense in depth, skipped in-browser if they slip through.

Values are normalized before matching: each value is tested as-is plus
decoded views (percent-decoded, JSON strings and object leaves, base64
standard/urlsafe), so an encoded secret is caught by `value_patterns` too.
Decoding is capped (bounded views and rounds); key patterns and exclusions
test the raw key/value only.

| Field | Type | Default | Impact |
|---|---|---|---|
| `key_patterns` | list[str] | 1 credential-name pattern | If a property **name** matches, the value is flagged `secret_key` (medium, confidence 0.5) — a credential-bearing key was exposed. Also gates the credential-key entropy tier below (the opaque tier does not need it). More patterns → more `secret_key` findings; matching runs per visited key, so keep the list small. |
| `value_patterns` | list[str] | 6 known-secret formats (AWS, GitHub, private keys, `sk-` tokens) | If a **value** matches, it is flagged `secret_value` (high, confidence 0.9). These are format-anchored regexes; adding a new known format here is the main way to extend detection. Matching runs per visited value — each pattern is a full regex scan, so very long patterns or very large lists measurably slow the walk on big object graphs. |
| `placeholder_patterns` | list[str] | 2 vendor-documented dummies (the AWS example keys) | A guard: a value — or a decoded view — that **exactly** matches an entry is demoted to a `secret_placeholder` finding (info, confidence 0.3) instead of firing `value_patterns` or the entropy tiers at full confidence, and never feeds them. Keep entries anchored (`^...$`): only the exact placeholder is demoted, never a longer value that merely contains it. Add an entry only for a value the vendor itself documents as a dummy — an over-broad pattern would silently demote real secrets. |
| `entropy_threshold` | float | `4.0` | Shannon entropy cutoff (0–8). A string ≥ `entropy_min_length` chars with entropy ≥ this is flagged `secret_value` under two tiers: **gated** — the key matches `key_patterns` → high; **opaque** — any other key → medium, but only when the value is token-shaped (alphanumerics plus the base64 alphabet), so URLs and prose stay quiet. Each tier's confidence scales with the measured entropy in two coarse buckets around `entropy_threshold + 1.5`: gated 0.6 (floor) / 0.8 (ceiling), opaque 0.4 / 0.6 — see [How findings are scored](#how-findings-are-scored). Both tiers also run over decoded views (base64, percent-encoded, JSON strings/leaves) of the value. Lower → more findings, more false positives; higher → fewer, more precise. |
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

## `storage` (`StorageConfig`)

Client-side storage audit: what the site leaves in the scan's own browser
context. Twelve surfaces ship: **cookies**, **Web Storage**
(`localStorage`/`sessionStorage`), **IndexedDB**, the **Cache API**, the
**Origin Private File System (OPFS)**, **Service Workers**, **Push
subscriptions**, **Posture**, the **Quota/persistence inventory**, and
the **escape surfaces** (`beacon`, `cross_tab`, `postmessage`).

Cookies are read after the page has settled through Playwright
(`context.cookies([url])`, scoped to the scanned URL so script-readability
claims stay truthful; **HttpOnly** cookies `document.cookie` cannot see are
still in view), matched with the same [`secrets`](#secrets-secretpatterns)
engine (key/value patterns + entropy), and checked for flag hygiene. Secret
hits yield `storage_secret` findings (severity/confidence inherited from
the match tier). The hygiene checks yield `cookie_flags` findings (medium,
0.8): missing `HttpOnly` on a credential-like cookie readable by page
scripts (corroborated by the `document.cookie` / `cookieStore` view), a
missing `Secure` flag on an HTTPS target, `SameSite=None` — including the
`SameSite=None` without `Secure` combination browsers reject — or a
`SameSite` attribute the server never sent (the absence read from the
captured `Set-Cookie` headers, because Chromium's jar normalizes
attribute-less cookies to `Lax`); plus an over-broad `Domain` scope, a
remaining lifetime over `cookie_max_lifetime_days`, CHIPS `PartitionKey`
state, and `__Host-`/`__Secure-` prefix violations (browsers enforce the
prefix rules on live `Set-Cookie`, so those surface seeded or foreign-engine
jar state). Each detail names provenance: *server-set* (the name appeared in
a captured `Set-Cookie` response header) or *script-set*.

Web Storage is probed in-browser instead: a read-only probe asset with the
JS matcher spliced in is evaluated in every frame's own context, so each
frame — including cross-origin iframes — is matched against its own
origin's storage (a partitioned iframe sees its CHIPS bucket). Findings
are labelled `localStorage:<key>` / `sessionStorage:<key>`, with an
`@<origin>` suffix when the frame's origin differs from the page's. Only
matched findings cross the IPC boundary (values appear as ≤80-char
previews); each store is capped at 256 keys per frame, and a store over
the cap is reported truncated, never silently dropped.

IndexedDB is probed in-browser as well: a read-only probe asset with the
JS matcher spliced in enumerates every database (`indexedDB.databases()`)
and object store, then walks each store with a capped cursor — matching
record keys and record values (own enumerable properties, bounded depth),
Blob/File payloads under a byte cap, and flagging stored `CryptoKey`
objects. A database is only opened after `databases()` confirms it
exists, and an upgrade transaction that fires anyway is aborted, so the
probe never creates or modifies a database. Findings are labelled
`indexeddb:<db>/<store>/<key>` (plus `/<property>` for property-level
matches), with the same `@<origin>` suffix rule for foreign frames.

The Cache API is probed in-browser as well: a read-only, keys-first probe
asset with the JS matcher spliced in lists every cache (`caches.keys()`)
before opening any, and every entry (`cache.keys()`) before matching any
response — never a blind `matchAll()`. Each cached request URL runs its
path against the [`network`](#network-networkconfig) `suspicious_paths`
list (yielding `vuln_path` findings, the same type the network layer uses
for live requests) and every query parameter is matched as a key/value
record — signed/presigned URLs, `?api_key=…` and friends. The cached
response contributes its headers (Set-Cookie split into its leading
`name=value` pair) and a Content-Type-gated body excerpt under a byte cap.
Findings are labelled `cache:<cache>/<url-without-query>`, suffixed
`?<param>` for query-parameter matches, `/response-headers/<Name>` for
header matches, `/set-cookie/<name>` for cookie pairs, and `/body` for
body excerpts — query values never enter a location — with the same
`@<origin>` suffix rule for foreign frames. The Cache API is a
secure-context API: on plain HTTP targets (other than localhost) the
probe contributes nothing. Each cache is capped at 256 entries; an
over-cap cache is reported truncated, never silently dropped.

OPFS is probed in-browser as well: a read-only probe asset with the JS
matcher spliced in walks the origin-private file system from
`navigator.storage.getDirectory()` — a recursive walk bounded by an
entry budget (256 entries per root, files and directories alike) and a
depth cap (4 directory levels). Only text-ish files are read: the file
name's extension must be on a text list, then a NUL-byte sniff and a
fatal UTF-8 decode reject the binary that slipped past; content is read
as a slice under an 8 KiB byte cap, so a huge file is never fully
buffered. File names are never matched — the surface is scoped to file
content. Findings are labelled `opfs:<relative-path>`, with the same
`@<origin>` suffix rule for foreign frames. OPFS is a secure-context
API: on plain HTTP targets (other than localhost) the probe contributes
nothing. An over-budget or over-depth tree is reported truncated, never
silently dropped.

Service Workers and Push subscriptions are probed in-browser as well: a
read-only probe asset with the JS matcher spliced in enumerates
`navigator.serviceWorker.getRegistrations()` for every frame's origin
(capped at 16 registrations; an over-cap origin is reported truncated,
never silently dropped). Each registration is reported as a
`service_worker` finding at `sw:<scope>`, a page the origin's worker
controls is flagged at `sw:controller`, and each registration's scripts
(active/waiting/installing, deduped) are fetched and matched value-only
under a 256 KiB stream cap (`sw:<script-url>` findings, remapped to
`storage_secret`). The push half reads each registration's
`registration.pushManager.getSubscription()`: an existing subscription is
reported as a `push_subscription` finding at `push:endpoint` — the
endpoint (a bearer-like URL) as a ≤80-char preview — noting whether a
VAPID `applicationServerKey` was supplied. Both halves share one probe
asset with scan flags, so deselecting one surface never leaks the other's
data. Service Workers are a secure-context API: on plain HTTP targets
(other than localhost) the probe contributes nothing.

Posture is probed in-browser as well: a read-only probe asset (no matcher
splice — posture findings match no secrets) queries
`navigator.permissions.query()` for the security-relevant permission names
the audit lists (geolocation, clipboard-read, notifications, camera,
microphone, persistent-storage) and reads the document's feature policy
(`document.featurePolicy`, falling back to `document.permissionsPolicy`)
for the features it enumerates (camera, microphone, geolocation,
fullscreen, payment, usb). Only deterministic state is reported: a
**granted** permission (at `permission:<name>`), a **blocked** feature (at
`feature-policy:<feature>`), or a non-secure context (at `security-context`
— the reason the Cache API, OPFS, Service Worker, and Push probes
contribute nothing on plain HTTP targets). Each is reported as a slim
`permission_posture` observation — finding type, location, and detail only,
no severity, confidence, or risk text — with the same `@<origin>` suffix rule
for foreign frames. The probe never requests, revokes, or changes a permission.

Every value-bearing surface also runs JWT token analysis: stored values,
cookie values, and captured request headers are decoded for JWT-shaped
tokens in place — `alg=none` yields a high-severity `token_analysis`
finding; an expired `exp` or sensitive claims (payload names matching the
[`secrets`](#secrets-secretpatterns) key patterns) yield medium ones. The
probes' in-browser `analyzeJwt` and the Python mirror share one engine and
wording, so a token is analyzed identically wherever it is found. The
same pass folds same-value findings across surfaces into one finding
(dedup by value preview, best-evidenced kept — most severe, then most
confident, and the group's highest confidence kept — other locations named
as cross-references) and correlates stored values with captured request
headers (a stored token that also rides an `Authorization` header is
annotated as such). These passes run under the master `enabled` switch
alone: an empty `surfaces` list still analyzes network tokens and folds
what the other surfaces reported.

The Quota/persistence inventory rounds the audit out: a read-only probe
asset (no matcher splice — inventory findings match no secrets) reads
`navigator.storage.estimate()` (usage-vs-quota; the engine pads usage, so
findings stay informational) and `navigator.storage.persisted()` (the
persistent-bucket state) once per origin. A usage ratio at or above
`quota_usage_threshold` and a granted persistence each become a
`storage_quota` info finding (at `quota:usage` / `quota:persistence`, with
the same `@<origin>` suffix rule for foreign frames). A granted
persistence also **elevates the severity** of `storage_secret` findings in
that origin's quota-managed storage (Web Storage, IndexedDB, Cache API,
OPFS) by one canonical step: the persistent bucket survives eviction and
browser restarts, so a secret stored there is long-lived and replayable.
Cookies and service workers live outside the quota buckets and are never
elevated. The probe never calls `persist()`, requests a permission, or
clears anything. Naming a surface the shipped audit cannot run aborts the
config load.

The lazy/SPA second-probe pass closes the single-snapshot gap: a page can
write storage after the initial snapshot — an SPA route change, hydration,
a timer — so after `lazy_probe_settle_ms` the value-bearing surfaces
(Web Storage, IndexedDB, Cache API, OPFS — each when its surface is
enabled) and the cookie audit are re-probed and diffed against the
snapshot. A finding at a location the snapshot never saw is reported as a
lazy write; one whose value (or cookie flags) changed at a known location
is reported as a mutation — each annotated in its detail (`"lazy second
probe: ..."`) and folded into the same post-processing (dedup,
correlation, persistence elevation) as every other surface.
`lazy_probe_enabled: false` skips the pass entirely; the re-probe uses
the same read-only probes and caps as the first pass.

The escape surfaces complement the at-rest audit with where stored data
*escapes*: `beacon` (`navigator.sendBeacon` endpoints), `cross_tab`
(BroadcastChannel messages and storage-event listeners), and `postmessage`
(wildcard-`*` `postMessage` calls). An instrumentation init script
installed before navigation wraps the page's own escape APIs and records
what the page itself sends out — bounded (per-kind record caps, a
payload-text cap, a FormData form-entry cap) and truncation-flagged; the
recording is non-enumerable, so the object-graph walker never sees it. A
per-frame probe matches the recordings with the spliced matcher: beacon
endpoint query parameters and payloads (string-ish text, FormData form
entries, Blob/File slices under a byte cap), broadcast messages (channel
name as key), and wildcard postMessage content — reporting
`beacon_exposure`, `cross_tab_leak`, and `wildcard_postmessage` findings,
plus one observation per channel used, per storage-event listener, and
per wildcard usage. The probe is read-only in the strictest sense: it
never sends, posts, listens, or changes anything — the recordings are
the page's own past calls. Escapes fired after the probe ran are not
reported (the lazy pass does not re-probe them).

| Field | Type | Default | Impact |
|---|---|---|---|
| `enabled` | bool | `true` | Master switch for the storage audit. `false` skips it entirely; no `storage_secret`/`cookie_flags` findings and no Phase 7 token analysis or cross-surface post-processing. With `true`, those passes run even when `surfaces` is empty. |
| `surfaces` | list[str] | `["cookies", "web_storage", "indexeddb", "cache", "opfs", "service_worker", "push", "posture", "quota", "beacon", "cross_tab", "postmessage"]` | Which storage surfaces the scan probes. Must be a subset of the shipped surfaces (currently `cookies`, `web_storage`, `indexeddb`, `cache`, `opfs`, `service_worker`, `push`, `posture`, `quota`, `beacon`, `cross_tab`, and `postmessage`); empty list disables the storage audit without touching the master switch (the Phase 7 passes still run under it). |
| `posture_enabled` | bool | `true` | `false` skips the Posture probe entirely, even with `posture` in `surfaces`: no `permission_posture` findings. The probe never requests, revokes, or changes a permission. |
| `quota_enabled` | bool | `true` | `false` skips the quota/persistence inventory probe entirely, even with `quota` in `surfaces`: no `storage_quota` findings and no persistence severity elevation. The probe never calls `persist()`, requests a permission, or clears anything. |
| `quota_usage_threshold` | float | `0.5` | Usage-to-quota ratio at or above which the inventory probe reports a `quota:usage` `storage_quota` finding (0 = report the usage inventory on every scan; must be 0-1). `estimate()` usage is padded by the engine, so the finding is informational. |
| `lazy_probe_enabled` | bool | `true` | `false` skips the lazy/SPA second-probe pass entirely: no settle delay, no second snapshot, no lazy-write or mutation findings. |
| `lazy_probe_settle_ms` | int | `1000` | Settle delay (ms) before the second probe re-runs the value-bearing surfaces and the cookie audit, so storage an SPA writes after first paint (route change, hydration, timer) lands inside the window. The re-probe is diffed against the initial snapshot: a finding at an unseen location is reported as a lazy write, a changed value or flags at a known location as a mutation. `0` = re-probe immediately; must be >= 0. |
| `cookie_check_flags` | bool | `true` | `false` keeps cookie secret matching (`storage_secret`) and skips the flag-hygiene findings (`cookie_flags`): HttpOnly/Secure/SameSite, Domain breadth, expiry, CHIPS partition state, cookie prefixes. |
| `cookie_max_lifetime_days` | int | `365` | Remaining cookie lifetime (days) above which the expiry check flags a `cookie_flags` finding. Session cookies (no expiry) are never flagged. Chromium caps cookie lifetime at 400 days, so live Chromium scans flag cookies whose remaining lifetime lands in (365, 400] days; seeded state or other engines can exceed the cap. |

## `cli` (`CliSettings`)

Defaults for the command-line options, one subsection per command. The same
rule as everywhere else: `wess/config/default.yaml` holds the only copy of
these values, `wess/config/models.py:CliSettings` declares the fields and
their ranges, and `wess show-config` prints them. Passing a flag overrides
only the option you passed it for, so a `--config` file still wins over an
option you left out.

| Field | Type | Default | Impact |
|---|---|---|---|
| `scan` | `CliScanSettings` | see [`cli.scan`](#cliscan-cliscansettings) | Options for `wess scan`; nested section, merged field by field. |
| `sync_cache` | `CliSyncCacheSettings` | see [`cli.sync_cache`](#clisyncache-clisyncachesettings) | Options for `wess sync-cache`; nested section, merged field by field. |

### `cli.scan` (`CliScanSettings`)

| Field | Type | Default | Impact |
|---|---|---|---|
| `output_format` | str | `console` | Report format: `console`, `csv`, `json` or `html`. Flag: `scan --output-format`. `csv`/`json`/`html` write a file under `output_dir` and print its path; `console` never writes one. Posture findings (`permission_posture`) are reported as a separate "Posture Findings" set in every format (JSON: a `postureFindings` key beside `findings`; CSV: a second labelled section). |
| `min_confidence` | float | `0.0` | Findings below this confidence (0.0–1.0) are dropped from the report after sorting; the ranking is unchanged. Flag: `scan --min-confidence`. Posture findings carry no confidence and are never dropped. |

### `cli.sync_cache` (`CliSyncCacheSettings`)

| Field | Type | Default | Impact |
|---|---|---|---|
| `source` | str | `all` | Feed(s) to sync: `nvd`, `github-advisory`, `osv` or `all`. Flag: `sync-cache --source`. |
| `fresh` | bool | `false` | `true` ignores the stored resume checkpoint and starts the sync from page 1. Flag: `sync-cache --fresh`. |

`--verbose` (a count) stays per-run: it is not configuration, so it appears
in no config file and not in `wess show-config`.

## `cache` (`CacheConfig`)

Controls the local CVE cache populated by `wess sync-cache` and queried
offline by `wess scan` for `cve_match` findings.

| Field | Type | Default | Impact |
|---|---|---|---|
| `db_path` | path | `~/.wess/cve_cache.db` | SQLite database file for the CVE cache. Parent directories are created automatically. `~` is expanded when the config is read (`CacheConfig`), so scans and syncs always open the same file. At scan start the DB is opened if it exists; a missing file means no CVE lookups (header and path findings still work). A corrupt or locked file is logged as a warning and the scan degrades to no CVE lookups. |
| `nvd_api_key` | str | `""` | Optional NVD API key. When set, the `apiKey` header is sent, the rate limit rises from 5 to 50 requests per rolling 30 s, and the NVD inter-page sleep switches from `nvd.sleep_no_key_seconds` to `nvd.sleep_with_key_seconds`. Obtain a key at https://nvd.nist.gov/developers. |
| `sync_timeout_seconds` | int | `60` | HTTP timeout (seconds) for each request to NVD, GitHub Advisory or OSV. |
| `sync` | `SyncFeedSettings` | see below | Feed endpoints and rate-limit tuning for `wess sync-cache`. |

### `cache.sync` (`SyncFeedSettings`)

Tuning for `wess sync-cache` (pass a config file with `wess sync-cache
--config`). The values below are the ones in `wess/config/default.yaml`, which is
the only place they are written down; `wess/config/models.py:SyncFeedSettings`
declares the fields and their ranges (every field is required). The CLI loads
them through `wess.config.loading.load_config()` into `ScanConfig.cache` and
hands the finished model to `wess.db.sync.CveSync` (library callers take the
same merged view via `ScanConfig.section("cache.sync", SyncFeedSettings)`); the
sync layer itself never reads config files. Page
sizes and `retry_max` must be `> 0`; every duration and
`backoff_max_retries` must be `>= 0`. Unknown keys are rejected at config-load
time naming the full dotted path (e.g. `cache.sync.nvd.page_size`).

| Field | Type | Default | Impact |
|---|---|---|---|
| `nvd` | `NvdFeedSettings` | see [`cache.sync.nvd`](#cachesyncnvd-nvdfeedsettings) | NVD endpoint, page size and inter-page sleeps; nested section, merged field by field. |
| `github` | `GithubFeedSettings` | see [`cache.sync.github`](#cachesyncgithub-githubfeedsettings) | GitHub Advisory endpoint, page size and inter-page sleep; nested section, merged field by field. |
| `osv` | `OsvFeedSettings` | see [`cache.sync.osv`](#cachesynchosv-osvfeedsettings) | OSV dump bucket endpoint and inter-dump sleep; nested section, merged field by field. |
| `backoff_base_seconds` | float | `6.0` | HTTP 429/5xx: first retry waits this long, then doubles per attempt (6, 12, 24, …). |
| `backoff_max_retries` | int | `5` | Retry attempts per page for rate-limit/server-side responses (429/5xx, GitHub's quota 403) — `backoff_max_retries + 1` requests total before the page is given up (a sync failure, resumable from the checkpoint). |
| `retry_base_delay_seconds` | float | `2.0` | Connection errors and timeouts: first retry delay, doubling per attempt. Gentler than the HTTP-backoff schedule because the server is not signaling pressure. |
| `retry_max` | int | `3` | Retry attempts per page for connection errors/timeouts (`retry_max + 1` requests total). |

The set of responses retried at all is fixed in code
(`wess/db/sync.py:_is_rate_limited`) and is not configurable: 429, every
5xx, and a 403 carrying GitHub's rate-limit signal (`x-ratelimit-remaining:
0` or `Retry-After`) — a plain 403 (a ban or block) is fatal.  When the
feed indicates the wait itself (`Retry-After`, or `x-ratelimit-reset` on an
exhausted quota — the later of the two when both are present), that wait
replaces the exponential schedule for the attempt.  The wait actually slept
is announced on the console: the schedule value, the server-indicated
value, or the quota-reset wall-clock time with the remaining period.

### `cache.sync.nvd` (`NvdFeedSettings`)

| Field | Type | Default | Impact |
|---|---|---|---|
| `base_url` | str | `https://services.nvd.nist.gov/rest/json/cves/2.0` | NVD 2.0 endpoint. Override for a mirror or proxy; the request adds `resultsPerPage` and `startIndex` (plus `lastModDate` on an incremental run). |
| `page_size` | int | `2000` | `resultsPerPage` for NVD requests. Larger → fewer requests (and fewer resume checkpoints), but each request is slower and a mid-page failure costs more rework. NVD caps the value it will serve. |
| `sleep_no_key_seconds` | float | `6.0` | Sleep between NVD pages without an API key — NVD allows 5 requests per rolling 30 s and recommends six seconds between requests. Lower it only if you accept 429s handled by the backoff. |
| `sleep_with_key_seconds` | float | `0.6` | Same sleep when `nvd_api_key` is set (50 requests per rolling 30 s). |

### `cache.sync.github` (`GithubFeedSettings`)

| Field | Type | Default | Impact |
|---|---|---|---|
| `base_url` | str | `https://api.github.com/advisories` | GitHub Advisory endpoint; the first request is `<base_url>?per_page=<page_size>`, later pages follow the `rel="next"` cursor. |
| `page_size` | int | `100` | `per_page` for the first GitHub request. |
| `sleep_seconds` | float | `60.0` | Sleep between GitHub Advisory pages — one page per minute stays within the unauthenticated quota of 60 requests per hour (per IP); a faster pace 403s until the hourly window resets. Skipped after the last page. |

### `cache.sync.osv` (`OsvFeedSettings`)

| Field | Type | Default | Impact |
|---|---|---|---|
| `base_url` | str | `https://storage.googleapis.com/osv-vulnerabilities` | OSV dump bucket. The first request is `<base_url>/ecosystems.txt` (the ecosystem list), then one `<base_url>/<ecosystem>/all.zip` download per ecosystem (the name URL-quoted). Override for a mirror; never point it at the bucket root's `all.zip` (gigabytes). |
| `sleep_seconds` | float | `1.0` | Sleep between OSV ecosystem-dump downloads (each is a large file; GCS storage absorbs the rate). Skipped after the last ecosystem. |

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

The same cache backs the JS library inventory pass: every identified
library is resolved as the npm package the OSV and GitHub feeds key
their advisories by (`npm/<name>`) and range-checked exactly like a
header fingerprint.  The fingerprinter only ever produces npm names,
so advisories for other ecosystems never enter this lookup.  Library
versions are exact (CDN path, license banner, runtime global), so
only in-range hits are reported — no adjacent-version heuristic.  The
inventory itself is always reported; the pass adds `cve_match`
findings only when the cache DB exists.

The lookup is fully offline: the scan never contacts NVD, GitHub Advisory or OSV.

### Cache row provenance

Every `server_cves` row stores which feed(s) reported the CVE:

- `source` — one or more of `nvd`, `github-advisory`, `osv`, joined with
  `+` in feed order when the same `(cve_id, product)` arrives from several
  feeds (`nvd+github-advisory`, `nvd+osv`, `github-advisory+osv`,
  `nvd+github-advisory+osv`); re-syncing a feed already recorded keeps
  the existing value. The enrichment columns below are merged with
  `COALESCE`, so re-syncing one feed never blanks data contributed by
  another.
- `ghsa_id` — the GitHub Security Advisory identifier (e.g.
  `GHSA-abcd-efgh-ijkl`), captured when the CVE arrives via the GitHub
  feed or an OSV record whose id is GHSA-shaped, and retained by later
  re-syncs. `NULL` for NVD-only rows.

Advisories whose CVE id has not been assigned yet are cached under their
own advisory id (`GHSA-…` from the GitHub feed; `PYSEC-…`, `GO-…`, …
from OSV records without a CVE alias). `CveRow.is_cve` distinguishes the
two kinds: report layers omit the NVD link for advisory-keyed rows and
attach the `osv.dev` page when an advisory id is present. Rejected NVD
entries (`vulnStatus: Rejected`) and withdrawn advisories (GitHub
`withdrawn_at`, OSV `withdrawn`) are skipped at sync time and never
stored.  OSV affected entries whose ranges carry no version events —
discrete `versions`-only entries or commit-only `GIT` ranges, which the
version-bounds model cannot represent — are dropped at sync time too.

The NVD detail URL, the GitHub advisory URL and the OSV page URL are not
stored: they are derived from `cve_id` and `ghsa_id` at the application
layer via `CveRow.nvd_url()`, `CveRow.github_advisory_url()` and
`CveRow.osv_url()`. The feeds' own reference URLs *are* stored, in the
`references` column (see below).

### Cache row columns

| Column | Source | Notes |
|---|---|---|
| `cve_id` | all | Part of composite PK. |
| `product` | all | Canonical product string. NVD: `f"{vendor} {product_name}"` from CPE. GitHub/OSV: `f"{ecosystem}/{name}"` or just `name`. Part of composite PK. |
| `vendor` | NVD | CPE vendor field (e.g. `apache`). `NULL` for GitHub and OSV rows. |
| `product_name` | NVD | CPE product field (e.g. `http-server`). `NULL` for GitHub and OSV rows. |
| `ecosystem` | GitHub/OSV | Package ecosystem (e.g. `PyPI`, `npm`). `NULL` for NVD rows. |
| `package_name` | GitHub/OSV | Package name (e.g. `requests`). `NULL` for NVD rows. |
| `cpe_uri` | NVD | Full CPE 2.3 URI (from `cpe23Uri` or `criteria`). `NULL` for GitHub and OSV rows. |
| `version_min` | all | Lower bound (inclusive). Empty = unbounded. |
| `version_max` | all | Upper bound. Exclusive unless `version_max_inclusive=1`. Empty = unbounded. |
| `version_max_inclusive` | all | `1` when the upper bound is inclusive (NVD `versionEndIncluding`, GitHub `<=`/`=`, OSV `last_affected`). |
| `cvss_score` | all | CVSS base score. NVD: `metrics.cvssMetricV31/V40/V30/V2 → cvssData.baseScore` (Primary entry preferred). GitHub: `cvss_severities.cvss_v3/v4.score`, else severity fallback (`low` 3.0 / `medium`/`moderate` 5.0 / `high` 7.5 / `critical` 9.0). OSV: the dump carries no numeric score — the `database_specific.severity` label maps through the same fallback. |
| `severity_label` | all | NVD: `cvssData.baseSeverity` (or the v2 wrapper's `severity`). GitHub: `severity.upper()` (or the CVSS entry's `baseSeverity`). OSV: `database_specific.severity`.upper(). |
| `cvss_vector` | all | CVSS vector string (`cvssData.vectorString` / `vector_string`; OSV: the first record-level `severity[]` entry of type `CVSS_V3` then `CVSS_V4` — the dump stores the vector string, never a score). |
| `cwe_id` | all | Weakness identifier, e.g. `CWE-79`. NVD: first `CWE-nnn` in `weaknesses[].description[].value` (placeholders like `NVD-CWE-Other` are ignored). GitHub: `cwes[0].cwe_id`. OSV: first `CWE-nnn` in `database_specific.cwe_ids` (or the singular `cwe`). |
| `cwe_name` | GitHub | Human-readable CWE name from `cwes[0].name`. `NULL` for NVD and OSV rows (they list ids only). |
| `fixed_version` | GitHub/OSV | First version no longer affected: GitHub `first_patched_version`, OSV the affected range's `fixed` event. |
| `epss_score` | GitHub | EPSS exploitation probability, `0.0–1.0` (`epss.percentage`). |
| `epss_percentile` | GitHub | EPSS percentile among all scored CVEs, `0.0–1.0` (`epss.percentile`). |
| `references` | all | Feed-provided reference URLs, newline-joined. NVD: `references[].url` with `Exploit`/`Patch`/`Vendor Advisory`-tagged entries first; GitHub: the advisory `html_url`; OSV: `references[].url` with `FIX`/`ADVISORY` types first. Capped at 10; stored verbatim — reports replace dead `osvdb.org` citations with the OSV page for the CVE id. `references` is a SQL keyword — quote it as `"references"` in raw queries. |
| `description` | all | NVD: English description. GitHub: `summary`. OSV: `summary` (falling back to `details`). |
| `published_date` | all | ISO-8601 timestamp (OSV: `published`, falling back to `modified`). |
| `source` | all | Feed provenance (see above). |
| `ghsa_id` | GitHub/OSV | Advisory ID (see above). |
| `synced_at` | all | Last upsert timestamp (auto-set). |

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
  Advisory and OSV, the number of pages (OSV: ecosystem dumps) already
  completed (written after each page), so a resumed run can seed its page
  counter exactly.
- `resume_next_url` (TEXT) — the GitHub Advisory `rel="next"` cursor of the
  next page to fetch. Written after each GitHub page.

Both are `NULL` when there is nothing to resume. A completed run clears
them (and stamps `last_synced`); an incremental NVD run (one that used
`lastModDate`) discards a stale full-pass checkpoint because the result set
shape differs. Re-running `sync-cache` against the same `db_path` resumes
automatically; `--fresh` clears the checkpoint and starts from page 1.
Checkpoint granularity follows `cache.sync.nvd.page_size` /
`cache.sync.github.page_size`; OSV checkpoints per ecosystem dump and
resumes by position in the current `ecosystems.txt` (a list that changed
between runs can shift which dumps are skipped — `--fresh` re-syncs
everything). Because the stored NVD `startIndex` is an absolute offset,
changing the page size between runs resumes at the same result rather
than re-doing or skipping pages.

## `risk_mapping` (`RiskMapping`)

Every finding carries a `risk` description, looked up by `finding_type` in the
`risk_mapping` section of `wess/config/default.yaml`. It is a regular
`ScanConfig` section: a `--config` file can reword findings, `show-config`
prints it, and the merged result is validated against `RiskMapping` before a
scan reports anything — every key the model declares must be present with a
non-empty string, unknown keys are rejected, and violations abort with exit
code 2 rather than degrading the report. The `default` key supplies the text
for any finding type the section does not name.

| Field | Type | Default | Impact |
|---|---|---|---|
| `secret_key` | str | see `wess/config/default.yaml` | Risk text for `secret_key` findings. |
| `secret_value` | str | see `wess/config/default.yaml` | Risk text for `secret_value` findings. |
| `secret_placeholder` | str | see `wess/config/default.yaml` | Risk text for `secret_placeholder` findings (demoted vendor-documented placeholder values). |
| `vuln_header` | str | see `wess/config/default.yaml` | Risk text for `vuln_header` findings. |
| `vuln_path` | str | see `wess/config/default.yaml` | Risk text for `vuln_path` findings. |
| `cve_match` | str | see `wess/config/default.yaml` | Risk text for `cve_match` findings. |
| `storage_secret` | str | see `wess/config/default.yaml` | Risk text for `storage_secret` findings. |
| `cookie_flags` | str | see `wess/config/default.yaml` | Risk text for `cookie_flags` findings. |
| `service_worker` | str | see `wess/config/default.yaml` | Risk text for `service_worker` findings. |
| `push_subscription` | str | see `wess/config/default.yaml` | Risk text for `push_subscription` findings. |
| `token_analysis` | str | see `wess/config/default.yaml` | Risk text for `token_analysis` findings. |
| `storage_quota` | str | see `wess/config/default.yaml` | Risk text for `storage_quota` findings. |
| `beacon_exposure` | str | see `wess/config/default.yaml` | Risk text for `beacon_exposure` findings. |
| `cross_tab_leak` | str | see `wess/config/default.yaml` | Risk text for `cross_tab_leak` findings. |
| `wildcard_postmessage` | str | see `wess/config/default.yaml` | Risk text for `wildcard_postmessage` findings. |
| `url_secret` | str | see `wess/config/default.yaml` | Risk text for `url_secret` findings. |
| `default` | str | see `wess/config/default.yaml` | Risk text for any finding type the section does not name. |
