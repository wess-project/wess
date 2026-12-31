# Bundled example

`examples/` ships a self-contained demo page: every finding type in the
[risk mapping](../wess/config/engine/risk_mapping.yaml) fires against it with
fake, clearly-marked canary values.

The quickest way to try it is the one-shot demo. It serves the page on a free
port, runs `wess scan` against it (CVE matches resolved live from the NVD,
GitHub Advisory and OSV feeds), then tears everything down:

```bash
make demo
```

Serve it and scan:

```bash
# serves http://localhost:8000
make serve-example

# In a different terminal:
# either run a scan via uv...
uv run wess scan http://localhost:8000

# ...or build a docker container locally and scan the same page.
# The first build downloads Chromium and can take a while;
# --network=host lets the container reach the page on localhost.
make docker
docker run --rm --user 0:0 --network=host -v "$PWD/reports:/work/reports" wess:latest scan http://localhost:8000
```

Excerpt of a real scan (trimmed):

```text
Wess scanning http://localhost:8000
  ✓ Page loaded: wess example — every risk_mapping finding type

58 finding(s) (+1 placeholder/example value(s) — demoted, not counted)
  HIGH     secret_value at appSettings.deployBlob (confidence high)
  HIGH     cve_match at http://localhost:8000/ (confidence high)
      gunicorn/19.4.5 is affected by CVE-2018-1000164 | CVSS 7.5 | HIGH | CWE-93 Improper Neutralization of CRLF Sequences | fixed in 19.5.0 | ...
      value: gunicorn/19.4.5
  HIGH     storage_secret at localStorage:frame_ref@http://127.0.0.1:8000 (confidence high) (third-party domain)
      Value matches known secret format
  HIGH     storage_secret at indexeddb:exampledb/kv/demo_blob (confidence high)
  HIGH     storage_secret at localStorage:late_ref (confidence high)
      Value matches known secret format (also reported at: localStorage:late_ref)
  HIGH     token_analysis at localStorage:jwt_none (confidence high)
  HIGH     header_secret at network:x-notify-key (confidence high)
      Value matches known secret format
  HIGH     body_secret at network:body:notify_key (confidence high)
      Value matches known secret format (value also observed in a captured x-notify-key request header)
  ...
  MEDIUM   cve_match at http://localhost:8000/static/js/jquery-3.3.1.js (confidence high)
      jquery@3.3.1 is affected by CVE-2019-11358 | CVSS 6.1 | MEDIUM | CWE-79 Improper Neutralization of Input During Web Page Generation | fixed in 3.4.0 | ...
  MEDIUM   cookie_flags at cookie:partitioned_pref (confidence high)
      Cookie 'partitioned_pref' (localhost/) is CHIPS-partitioned (top-level site http://localhost): sent only within that partition (server-set)
  MEDIUM   secret_value at runtimeBlob (confidence low)
      Opaque high-entropy value (H=4.77) under key 'runtimeBlob'
  MEDIUM   vuln_path at http://localhost:8000/wp-admin (confidence medium)
  MEDIUM   idor_reference at http://localhost:8000/api/users/1001 (confidence medium)
      Direct object reference in request URL: numeric path segment '1001' (status 200)
  MEDIUM   idor_reference at http://localhost:8000/invoices?invoice_id=42 (confidence medium)
      Direct object reference in request URL: query parameter 'invoice_id'='42' (status 200)
  MEDIUM   idor_reference at http://localhost:8000/api/invoices (confidence medium)
      Direct object reference in request body: body parameter 'invoice_id'='42' (status 200)
  INFO     storage_quota at quota:usage (confidence high)
  INFO     vuln_header at http://localhost:8000/ (confidence high)
  INFO     secret_placeholder at appSettings.docsSample (confidence low)

Posture Findings (6)
  permission_posture at feature-policy:camera@http://127.0.0.1:8000
      Feature 'camera' is blocked by the document's feature policy
  ...

JavaScript Libraries (1)
  jquery 3.3.1  http://localhost:8000/static/js/jquery-3.3.1.js

Scan complete — 23 high, 33 medium, 2 info
Note: 1 placeholder/example value(s) detected and excluded from the counts above — demoted, not actionable (see the full report).
```
