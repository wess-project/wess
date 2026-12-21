# Security Policy

## Supported Versions

wess is provided as-is, without warranty or liability. There is no supportability commitment. The maintainers will do their best to address reports promptly and responsibly.

Security updates are applied only to the latest release. Please stay up to date.

## Reporting a Vulnerability

1. **Do not open a public issue.**
2. Click the "Report a vulnerability" button on the repository's Security tab. [Here is a direct link.](https://github.com/wess-project/wess/security/advisories/new)
3. Include a description of the vulnerability, the affected version or commit, the impact, and steps to reproduce — ideally a minimal HTML page, URL, or configuration that demonstrates it. Logs and screenshots are welcome.

Reports are handled on a best-effort basis, with no SLA. Please allow a reasonable window for investigation and a fix before any public disclosure; we are happy to credit you in the resulting advisory unless you prefer to remain anonymous.

## Scope

This policy covers **wess itself**: the scanner, its CLI, report generation, CVE cache synchronization, and Docker packaging.

**In scope** (examples, not exhaustive):

- A crafted webpage weaponizing the scanner — e.g. arbitrary file write or path traversal through the report output, cross-site scripting in the generated HTML report (untrusted page content rendered into the analyst's browser), or injection via crafted URLs, hostnames, or page metadata.
- Leakage of sensitive data (such as environment variables or credentials) belonging to the person running wess through reports, summaries, console output, or logs.
- Injection or code execution via the local CVE cache database or feed responses (NVD, GitHub Advisory Database, OSV).
- Vulnerabilities in wess's own dependencies, lockfile, or Docker image (supply chain).

**Out of scope**:

- **Findings that wess reports about scanned sites.** That is the tool's purpose — wess assumes you only scan targets you own or are authorized to test. Handle findings about third-party sites under the site owner's disclosure policy, not this one.
- **Intentional fake secrets and canaries** in `examples/`, `tests/`, and documentation. They exist to exercise the scanner's detectors and are not leaked credentials.
- Vulnerabilities in the third-party CVE feeds themselves — please report those to NVD, the GitHub Advisory Database, or OSV as appropriate.
- Issues that require an attacker to already have code execution on the machine running wess, or that stem from deliberate misuse outside the tool's intended use.
- Denial of service through resource exhaustion.

