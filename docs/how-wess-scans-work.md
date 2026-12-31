# How wess scans work

This document describes what findings a scan reports, when each one fires and where the data behind it comes from.

A wess scan is an instrumented visit to a webpage plus a deterministic analysis of everything seen during it. Every finding is a record of something observed directly such as a string in JavaScript, a header on an HTTP response, a value in `localStorage`.

To run a live demo on a fixture page, see [bundled-example.md](bundled-example.md).

## Scans at a glance

Scans run as a fixed pipeline of stages, in the order below. Each stage in this pipeline adds or refines findings.


| Stage | Description |
|---|---|
| **Escape instrumentation** | Before any page script runs, a small init script wraps the page's `sendBeacon`, `BroadcastChannel`, `postMessage` and storage-event listeners (only when you have an escape surface enabled), so what the page sends across the boundary can be reported later. | 
| **Navigate** | The page loads in headless Chromium with the network interceptor attached *before* navigation; every request and response is recorded.
| **JavaScript walk** | The page's object graph is traversed in-browser and matched for secrets. | 
| **Vulnerability matching** | The captured requests are fingerprinted (server product and version in response headers), matched against suspicious-path patterns, checked for direct object references (the IDOR surface), and the resulting products are looked up against the CVE table. | 
| **JavaScript library inventory** | The scripts the page loads are identified (name + version) and matched against npm package CVEs. | 
| **Storage audit** | Cookies, Web Storage, IndexedDB, the Cache API, OPFS, Service Workers, Push subscriptions and the escape surfaces are probed, per origin — then, for pages that write storage after first paint, a second pass re-probes the same surfaces. | 
| **Third-party marking** | Findings located at a domain other than the scanned page are flagged as third-party. | 
| **Posture** | Granted permissions, policy-blocked features and the security-context state are read. | 
| **Post-processing** | Value-bearing findings are deduplicated, stored values that also ride request headers are correlated, JWTs in captured headers and URL query strings are decoded, request-header values and request-body parameters are secret-matched, and persistent-storage secrets are elevated. | 
| **Sort & filters** | Findings are ordered by severity then confidence, and the report's severity/confidence floors and `--fail-on` gate are applied. |

See [this section](#scan-stage-details) for more details.


## Finding properties

Findings consist of the properties below.

| Stage | Description |
|---|---|
| **Type** | What the observation is (e.g. `secret_value`, `cve_match`, `cookie_flags`). |
| **Severity** | Urgency (`critical` → `info`). Severity dominates ranking: a high-severity finding outranks a higher-confidence one. |
| **Confidence** | Confidence about the finding's severity. Internally calculated with a score between 0 and 1. Reported with a label (`high` ≥ 0.8, `medium` ≥ 0.5, `low` below). |
| **Location** | Where the finding was seen. See the [finding locations](#finding-locations) table below. |
| **Detail** | Human-readable sentence of what was observed and what matters about it. |
| **Value preview** (optional) | Truncated preview of the value (≤ 20 chars). |
| **Risk** | One-line risk description attached to the finding type, telling you why it matters. |

Note: Posture findings are an exception to the above shape. They are observations with no severity, confidence, or value preview.

### Finding locations

A finding may be found at any of the following locations:

  - URL — network findings (`vuln_header`, `vuln_path`, `idor_reference`, `cve_match`) point at the record URL
  - `beacon:<url>` — an escape-surface finding at its endpoint
  - `<bucket>:<key>` — storage findings (e.g. `localStorage:jwt_none`, `indexeddb:exampledb/kv/demo_blob`)
  - `<bucket>:<key>@<origin>` — storage findings from a cross-origin frame (e.g. `localStorage:token@https://cdn.example`)
  - `cookie:<name>`, `sw:<scope>`, `network:<header>`, `network:body:<param path>`, `permission:<name>`, `feature-policy:<feature>`, `security-context` — the remaining probe-native shapes.

## Scan stage details

### Escape instrumentation

**What this stage reports:** `beacon_exposure`, `cross_tab_leak`, `wildcard_postmessage` (all medium, 0.9).

**Internal mechanics:** the escape instrumentation init script wraps the page's `navigator.sendBeacon`, `BroadcastChannel`, `postMessage` and storage-event listeners *before* any page script runs. This stage then reports:

- **Beacon** — a `sendBeacon` call whose endpoint URL (or whose payload) carries a secret-pattern match: the endpoint is a URL whose query parameters or payload leak the value to whoever runs it (analytics, a third-party endpoint), typically during unload when nothing else observes the send.
- **Cross-tab** — the page broadcasts over a `BroadcastChannel` or listens for cross-tab storage events: stored data crosses to every same-origin tab on every write.
- **Wildcard postMessage** — a `postMessage` call with a wildcard `*` target origin: any origin holding a reference to the window — an embedded iframe, a popup, an opener — receives the message, so its content crosses the origin boundary.

**What it means:** anything the page actively sends anywhere is reported.


### JavaScript walk

**What this stage reports:** `secret_key`, `secret_value`, `secret_placeholder`.

**Internal mechanics:** The page's JavaScript is traversed inside the browser, starting at `window` and following:

- properties down to a configured depth (8 by default; 1-32, larger values reach deeper but cost more), with each level capped at 500 properties (truncated to the first N in `Object.keys` order),
- circular references (each object is visited once),
- same-origin `<iframe>`s (each one's `contentWindow` is walked with a frame-scoped path), and
- open Shadow Roots — both halves of a shadow DOM: its script-attached properties (the ordinary key walk) and its DOM content (element attributes as `.@name` segments, `.#text` text nodes, nested shadow roots).

The JavaScript walk is same-origin only. Trying to read a cross-origin `<iframe>`'s `contentWindow` throws an error.

Every string, number and boolean value that appears is run through the secret matcher. The matcher applies the tiers in order:

1. **Exclusions** — a key or value matching a configured exclusion pattern is dropped and never reported.
2. **Key-name tier** — the *key* itself matches a credential-bearing pattern (e.g. `password`, `token`, `secret`, `auth`): `secret_key`, medium severity, 0.5 confidence. No value needs to match as the key name alone is considered to be a signal.
3. **Placeholder guard** — a value (or a decoded view of it) that exactly matches a vendor-documented dummy (e.g. the AWS example keys from AWS's own documentation) is demoted to `secret_placeholder`, info severity, 0.3 confidence. This is kept visible for review.
4. **Value-format tier** — `secret_value`, high severity, 0.9 confidence: the raw value or one of its decoded views (percent-decoding, base64 decoding, nested JSON-leaf extraction — up to 12 views × 3 decode rounds, 64 leaves at depth ≤ 3) matches a known secret format (`-----BEGIN ... PRIVATE KEY-----`, `sk-…`, `ghp_…`, `AKIA…`, `aws_access_key_id:…`, etc.).
5. **Entropy tiers** — values at or above the entropy threshold (4.0, minimum length 16) are flagged as `secret_value`. Under a credential-bearing key (gated), high severity with confidence up to 0.8; an opaque token-shaped value under any other key (opaque), medium severity with confidence up to 0.6. Confidence tracks the value's measured entropy: as the evidence strengthens, it can increase.

**Privacy:** Every preview is capped at 20 characters. Can be modified by changing `preview_limit` in [secrets.yaml](../wess/config/engine/secrets.yaml)

**Configuration parameters relevant to this stage:** `walker.max_depth` (8), `walker.max_properties_per_level` (500), `walker.follow_iframes` (true), `walker.follow_shadow_dom` (true). See [config.md](config.md#walker-walkerconfig).

### Vulnerability matching

**What this stage reports:** `vuln_header`, `vuln_path`, `idor_reference`, `cve_match`.

**Internal mechanics:** the network interceptor records every request/response during page load (response bodies as text previews, request bodies whole-or-not-at-all — binary types and file uploads never captured), then four checks run over the captured records:

1. **Header fingerprinting** — every configured fingerprint header (`Server`, `X-Powered-By`, `X-AspNet-Version`) found on any response is parsed with product/version extraction regexes. A parsed product + version yields a `vuln_header` finding (info, 0.8) — the server is reporting a product and version, which may leak version-sensitive build info to an attacker.
2. **Suspicious paths** — every request URL path is matched case-insensitively against the configured `suspicious_paths` regex list (e.g. `/wp-admin`, `/.env`, `/config`). A hit yields a `vuln_path` finding (medium, 0.7) — a sensitive endpoint is reachable from the page.
3. **IDOR references** — every request URL is checked for direct object references: a purely numeric path segment (e.g. `/api/users/1001`), unless a pagination word precedes it (`/page/2`), or a query parameter whose name is in the configured reference-name list (`user_id`, `invoice_id`, `file`, … — matched case-insensitively with `_`/`-` separators ignored) carrying a predictable value: digits or a short opaque token. Unguessable identifiers (UUIDs, hashes, long blobs) never fire — an application that keys its objects on them has already removed the enumeration surface. Request bodies are checked the same way: a JSON body (nested objects and arrays included, descriptors carrying the dotted path) or a form-encoded body contributes its identifier-named parameters, and the finding's detail says which channel the references ride. A hit yields an `idor_reference` finding (medium, 0.6); requests sharing an endpoint shape (the path with numeric segments folded, the same reference names) fold into one finding that names the request count. This is a surface report, not a confirmed vulnerability: whether the server authorizes access by the reference alone is for the reviewer to verify.
4. **CVE lookup** — each fingerprinted product (e.g. `Jetty 12.0.9`) is resolved to a list of candidate canonical product strings (e.g. an `Apache` header token → the `Apache HTTP Server` product through a curated alias table; registry package rows and vendor/product pairs also answer a token) and every candidate is looked up in the CVE table. Matching CVEs yield `cve_match` findings with the CVE's own severity label (normalized onto the canonical scale, falling back to its CVSS score), e.g. `Jetty/12.0.9 is affected by CVE-2025-1948 | CVSS 7.5 | HIGH`. The same CVE cached under several candidate spellings is reported once (merged, highest-CVSS row representing). A version adjacent to the vulnerable range (±1 patch) yields a lower-confidence `info` finding instead of a full hit.

**CVE sources:** online by default, every fingerprinted server product is queried directly against all three feeds — NVD (CPE match string), GitHub Advisory (package name) and OSV (cross-ecosystem name + version) — the latter two filtered client-side to the package-registry ecosystems, since distro advisories key on distro package versions no server header carries. Every inventoried npm package is queried against OSV and GitHub Advisory. In offline mode both server products and npm packages are fetched from the synced cache DB (located by default at `~/.wess/cve_cache.db`). The cache can be populated from all sources by running `wess sync-cache --source all`. See [cve-cache-maintenance.md](cve-cache-maintenance.md) for good practices on keeping the cache updated regularly.

**JavaScript Library CVEs** go through the same path: every library in the inventory is resolved against the cache as `npm/<name>` and in-range versions yield `cve_match` findings.

### JavaScript library inventory

**What this stage reports:** a separate informational **JavaScript Libraries** section of the report with an inventory of library names and versions.

**Internal mechanics:** there are four detection sources over the captured script requests and the page:

1. **CDN URL paths** — the URL pattern popular CDNs use: `/ajax/libs/<name>/<version>/` (cdnjs, Google Hosted Libraries, BootstrapCDN), `/npm/<name>@<version>/` on jsDelivr's multi-CDN hosts (plus unpkg, esm.sh, esm.run, Skypack), and Microsoft's `/ajax/<name>/<version>/` on aspnetcdn.
2. **Versioned filenames** — self-hosted `<name>-<version>...js` files whose name one of the curated tables knows (e.g. `jquery-3.6.0.min.js`).
3. **License banners** — `/*! <name> vX.Y.Z ... */`-style headers at the top of shipped JavaScript files (`/*`, `/**` and `/*!` openers; `@scope/name` and multi-word names).
4. **Runtime globals** — the curated signature probe reads well-known global properties (`jQuery.fn.jquery`, `React.version`, …) — the only detection source that cannot be fooled by a rewritten URL.

Names are folded onto canonical npm package names through a curated alias table (`Vue.js` → `vue`, `Popper.js` → `@popperjs/core`); names the table does not know pass through lowercased. Versions must look like dotted versions (`3.6.0`, `5.0.0-beta.1` — never `latest`). The same library + version seen on several records is reported once (first source wins), and the list is sorted by name, then version.

The inventory tells you exactly which third-party packages the page loads and in what version.

### Storage audit

**What this stage reports:** `storage_secret`, `cookie_flags`, `token_analysis`, `service_worker`, `push_subscription`, `storage_quota` (info).

**Internal mechanics:** the stage analyses the page's client-side storage, namely cookies, Web Storage, IndexedDB, the Cache API, OPFS, Service Workers and Push. Each aspect is probed **per distinct origin**, once — a same-origin iframe is not re-probed (it shares the origin's storage), while a cross-origin iframe's findings carry an `@<origin>` suffix on the location (e.g. `localStorage:token@https://cdn.example`).

- **Cookies** — read from `context.cookies()` in Python (HttpOnly cookies the page's script never sees are readable here), alongside the script-readable view and the captured `Set-Cookie` headers. Cookies are scoped to the scanned URL: only cookies the browser would send to the target are audited, so a cookie a cross-origin frame holds is not reported. Each cookie gets three passes: **secret matching** (the same key/value/entropy tiers as the JavaScript walker), **JWT analysis**, and **flag hygiene** — a credential-like cookie missing `HttpOnly` (readable by page scripts), a missing `Secure` flag on an HTTPS target, a `SameSite` attribute the server never sent or an invalid `SameSite=None` without `Secure`, an over-broad `Domain` scope, a lifetime beyond `cookie_max_lifetime_days`, CHIPS `PartitionKey` state, and a `__Host-`/`__Secure-` prefix violation (all as `cookie_flags`, medium, 0.8).
- **Web Storage** (`localStorage`/`sessionStorage`), **IndexedDB**, **Cache API**, **OPFS** — in-browser probes over the surface's own values; every value is run through the same matcher tiers. IndexedDB additionally reports a CryptoKey presence as a `storage_secret`.
- **Service Worker** — a registration enumerated for the origin, or the scanned page controlled by one: `service_worker` (medium, 0.9) — the worker runs client-side code that can intercept and read every request the page makes, so anything embedded in its script is readable by every script on the page.
- **Push** — a `push_subscription` finding (medium, 0.9): a push subscription endpoint — a bearer-like URL carrying the subscription token — is exposed to page scripts; the VAPID application server key presence is noted in the detail.
- **Storage quota & persistence** — `navigator.storage.estimate()` (usage vs. quota) and `navigator.storage.persisted()` are read per origin; a usage ratio at or above `storage.quota_usage_threshold` and a granted persistent bucket each yield an `storage_quota` info finding (0.9). The persisted map also feeds the elevation pass (below).
- **Lazy second pass** — a first-paint snapshot misses storage the page writes later (an SPA route change, hydration, a timer). After the settle delay (`storage.lazy_probe_settle_ms`) the value-bearing in-browser probes — Web Storage, IndexedDB, Cache API, OPFS — are re-run, and the cookie audit is re-run Python-side, and only what the snapshot missed is reported: a write never seen before, or a value/flag change at a known location. Each such finding is annotated `(lazy second probe: written or changed after the initial snapshot)`.

**Privacy:** probes are read-only — none writes, deletes or changes anything it inspects.

**What it means:** anything any script running on the page — including an injected XSS payload — can read is reported here.

### Third-party marking

During this stage, every finding's location is checked against the target's host and its `@<origin>` suffix is read. Network findings on different origins and storage findings from cross-origin frames are flagged as third-party.

### Posture

**What this stage reports:** `permission_posture` — observations such as granted permissions, blocked features and insecure contexts.

**Internal mechanics:** the posture probe reads deterministic API state:

- `navigator.permissions.query()` for the configured permission names (e.g. `camera`, `microphone`, `geolocation`) — a granted permission is reported;
- the document's feature policy (`document.featurePolicy`, falling back to `document.permissionsPolicy`) — a feature the policy blocks is reported (e.g. `camera` blocked);
- `window.isSecureContext` — an insecure context is reported (plain HTTP), naming the reason — the Cache API, OPFS, Service Worker and Push are secure-context APIs and contribute nothing on plain-HTTP targets.

A granted permission, a blocked feature or an insecure context is reported with the slim shape (such as `permission:camera` or `feature-policy:camera`). This stage never requests, revokes or changes any permission.

### Post-processing

During this stage, findings are post-processed and deduplicated.

**Internal mechanics:**

- **Elevation** — a `storage_secret` in one of the durable, quota-managed buckets (Web Storage, IndexedDB, Cache API, OPFS) whose origin holds the persistent bucket is raised one severity step (critical stays critical) — a secret in persistent storage survives eviction and browser restarts. Runs first: a raised severity can change which member a same-value group keeps.
- **Network JWT analysis** — captured request headers are decoded for JWT-shaped values with the same engine as the in-browser storage probes; a token in a header is a `token_analysis` finding at `network:<header>`.
- **URL query-parameter scanning** — every captured http(s) record URL's query parameters run through the same matcher tiers: key/value/opaque hits become `url_secret` (a secret riding a URL — not storage — is rewritten), a JWT keeps `token_analysis`, and a demoted placeholder keeps `secret_placeholder`.
- **Request-header scanning** — every captured request header value runs through the same matcher tiers: key/value/opaque hits become `header_secret`, a decodable JWT is left to the token-analysis tier (a malformed JWT-look-alike — truncated, corrupted, or never a JWT — still runs the generic tiers), and a demoted placeholder keeps `secret_placeholder`. The excluded header names — the `cookie` header (the cookie surface owns cookie values) and browser-generated protocol headers (`network.request_header_scan_exclusions`) — are skipped; each `(header, value)` pair is reported once across records.
- **Request-body scanning** — every captured request body's parameters (JSON scalars, nested objects and arrays included; XML leaf elements, via the body's leading `<`; form fields; `multipart/form-data` fields, via the boundary the request's Content-Type names) run through the same matcher tiers: key/value/opaque hits become `body_secret` at `network:body:<parameter>`, a JWT keeps `token_analysis` (the body scan runs the token tier itself), and a demoted placeholder keeps `secret_placeholder`. A decodable JWT skips the generic tiers (the header scan's double-report guard); a malformed JWT-look-alike runs them — the token tier owns decodable tokens, not look-alikes. Each `(parameter, value)` pair is reported once per scan. A `body_secret` whose value also rides a captured request header is annotated by the correlation pass — a genuine cross-surface signal, which is why `body_secret` joins the dedup/correlation value types (unlike `header_secret`, whose location would make such an annotation self-referential).
- **Dedup** — findings of the value-carrying types (`storage_secret`, `token_analysis`, the escape types) whose value previews are equal are the same value on several surfaces; the group collapses to its best-evidenced member (most severe, then highest confidence), the keeper inherits the highest confidence, and the folded members are named in the detail as cross-references.
- **Correlation** — a stored value's preview that also appears in a captured request header is a stronger signal than either surface alone; the finding is annotated with the header it was observed in (cookie findings skip their own `cookie` header — every cookie rides its own — but still check `authorization`). Runs last, so the annotation lands on the folded set.


#### JWTs and `token_analysis`


JWT-shaped strings are detected during scans and `wess` attempts to decode them. Token are then reported when any of the following holds:

- the `alg` header is `none` — a signature-verification bypass;
- the payload's `exp` is in the past — the token is expired;
- the payload carries a credential-bearing claim name (anything matching the key-name patterns, e.g. `sub`, `email`, `role`) — the token leaks session structure.

An expired or unsigned token still reveals session structure and is replayable wherever validation is lax. The finding detail names the exact signals (`alg=none`, `expired (exp=…)`, `sensitive claims (…)`).

**What this means:** the page carrying a JSON Web Token is usually carrying session state — and the report tells you whether the token is sound.

## Scan reports

Every scan writes a report either to the console or to file in the chosen format (`csv`, `json`, or `html`) and an executive summary (`<timestamp>-scan-summary.txt`) to `output_dir`.

Findings are sorted by severity, then by confidence within each severity level.

These two flags can help focus on findings deemed the most important:

- `--min-confidence` (e.g. `medium`) findings below the passed confidence level are dropped
- `--min-severity` (e.g. `high`) findings below the passed severity level are dropped


Scans also return exit codes that allow CI gating:

- **0** — scan completed
- **1** — a gate violation. Needs flag `--fail-on <severity_level>` in order to fail when at least one severity at the passed level or above is found
- **2** — error such as bad config, unreachable host, timeout, etc

## Where to go next
- [config.md](config.md) — the full per-field configuration reference.
- [bundled-example.md](bundled-example.md) — how to run a scan on the bundled example page
- [cve-cache-maintenance.md](cve-cache-maintenance.md) — how to maintain a local CVE cache.
- [project-structure.md](project-structure.md) — project structure.
