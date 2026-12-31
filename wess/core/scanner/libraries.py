"""JS library fingerprinting: a name + version inventory from captured records.

The fingerprinting itself is not a vulnerability check: the inventory
feeds the OSV (open-source vulnerabilities) CVE lookup pass
(:meth:`wess.core.scanner.vuln.VulnMatcher.match_libraries`), which
resolves every entry against the local cache as ``npm/<name>``.  Four detection
sources, the first three over records the network interceptor already
captured:

- **CDN URL paths** on script records: the ``/ajax/libs/<name>/<version>/``
  path shared by cdnjs, Google Hosted Libraries and BootstrapCDN, the
  ``<name>@<version>`` form used by jsDelivr (``/npm/``, on any of its
  multi-CDN hosts), unpkg, esm.sh, esm.run and Skypack (scoped names
  included), and Microsoft's ``/ajax/<name>/<version>/`` on aspnetcdn.
- **Versioned filenames** on script records: self-hosted
  ``<name>-<version>...js`` files whose name one of the curated tables
  knows (``jquery-3.6.0.min.js``).
- **License banners** in JS bodies: ``/*! <name> vX.Y.Z ... */``-style headers
  (``/*``, ``/**`` and ``/*!`` openers; ``@scope/name`` and multi-word names) —
  the banner popular libraries ship at the top of their distributed files.
- **Runtime globals**, read by the curated signature probe
  (``library_signatures``): ``jQuery.fn.jquery``, ``React.version``, ...

Names are folded onto canonical npm package names through the curated
alias table (``Vue.js`` → ``vue``, ``Popper.js`` → ``@popperjs/core``);
names the table does not know pass through lowercased.  Versions must
look like dotted versions (``3.6.0``, ``5.0.0-beta.1`` — never
``latest``).  The same library + version seen on several records is
reported once (first source wins), and the list is sorted by name, then
version.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass

from wess.config.engine_models import LibrariesEngine
from wess.core.network import NetworkRecord
from wess.core.scanner.library_signatures import VERSION, filename_candidate, is_version, normalize_name

#: cdnjs / Google Hosted Libraries / BootstrapCDN share the
#: ``/ajax/libs/<name>/<version>/`` path; host-agnostic because the path
#: shape is the cdnjs convention, not a host marker.
_AJAX_LIBS_RE = re.compile(rf"/ajax/libs/([\w.-]+)/({VERSION})(?:[/?]|$)")
#: jsDelivr npm: ``/npm/<name>@<version>`` on any of its multi-CDN hosts
#: (scoped names included).
_JSDelivr_RE = re.compile(rf"(?:cdn|fastly|gcore|testingcf)\.jsdelivr\.net/npm/((?:@[\w.-]+/)?[\w.-]+)@({VERSION})(?:[/?]|$)")
#: unpkg / esm.sh / esm.run / Skypack: ``<host>/<name>@<version>`` (scoped names included).
_UNPKG_RE = re.compile(rf"(?:unpkg\.com|esm\.sh|esm\.run|cdn\.skypack\.dev)/((?:@[\w.-]+/)?[\w.-]+)@({VERSION})(?:[/?]|$)")
#: Microsoft Ajax CDN: ``/ajax/<name>/<version>/`` (legacy, still widely referenced).
_ASPNETCDN_RE = re.compile(rf"ajax\.aspnetcdn\.com/ajax/([\w.-]+)/({VERSION})(?:[/?]|$)")
#: License banner: ``/*``, ``/**`` or ``/*!`` opener + optional ``*``/``@marker``
#: noise + name + version.  A single-word name (optionally ``@scope/``-prefixed,
#: as in ``@popperjs/core``) may drop the ``v``; a multi-word name (2-4 words,
#: as in ``jQuery Validation Plugin``) must carry it, so prose comments like
#: ``/* deprecated since 1.2.3 */`` are never read as banners.  A `` - ``
#: between name and version is optional in both shapes.
_BANNER_RE = re.compile(
    rf"/\*[!*]?[*\s]*(?:@[\w-]+\s+)?[*\s]*"
    rf"(?:"
    rf"((?:@[\w.-]+/)?[\w][\w.-]*)\s+(?:-\s+)?v?({VERSION})"
    rf"|"
    rf"((?:[\w][\w.-]*)(?:\s+[\w][\w.-]*){{1,3}})\s+(?:-\s+)?v({VERSION})"
    rf")"
)

#: URL patterns tried in order on script records; the first match wins.
_URL_PATTERNS: tuple[re.Pattern[str], ...] = (_AJAX_LIBS_RE, _JSDelivr_RE, _UNPKG_RE, _ASPNETCDN_RE)


@dataclass(frozen=True)
class Library:
    """One identified JS library: npm-style name, version, and where it was seen."""

    name: str  #: canonical package name (alias table; lowercased as written otherwise)
    version: str  #: dotted version as written (e.g. ``3.6.0``, ``5.0.0-beta.1``)
    source_url: str  #: URL of the record it was detected from (page URL for probed globals)


def identify_libraries(
    records: Iterable[NetworkRecord],
    libraries: LibrariesEngine,
    probed: Sequence[tuple[str, str]] = (),
    page_url: str = "",
) -> list[Library]:
    """Identify JS libraries (name + version) from captured records.

    Script records are matched against the CDN URL patterns; records whose
    body is JavaScript (a script record, or a ``javascript`` content type)
    are scanned for license banners.  *libraries* is the curated engine
    table the names are folded and the versioned filenames matched
    through.  *probed* — ``(name, version)`` pairs read from runtime
    globals by the curated signature probe — is merged in afterwards with
    *page_url* as its source; URL/banner detections keep first-source
    priority.  Results are deduplicated by ``(name, version)`` and sorted
    by name, then version.
    """
    found: dict[tuple[str, str], str] = {}
    for record in records:
        is_script = record.resource_type == "script"
        if is_script:
            for name, version in _url_candidates(record.url, libraries):
                _add(found, name, version, record.url, libraries)
        content_type = record.response_headers.get("content-type", "").lower()
        if is_script or "javascript" in content_type:
            _scan_body(found, record, libraries)
    for name, version in probed:
        if is_version(version):
            _add(found, name, version, page_url, libraries)
    return [Library(name=name, version=version, source_url=source) for (name, version), source in sorted(found.items())]


def _url_candidates(url: str, libraries: LibrariesEngine) -> Iterator[tuple[str, str]]:
    """Yield the first URL pattern's ``(name, version)`` pair, if any."""
    for pattern in _URL_PATTERNS:
        match = pattern.search(url)
        if match is not None:
            yield match.group(1), match.group(2)
            return
    candidate = filename_candidate(url, libraries)
    if candidate is not None:
        yield candidate


def _scan_body(found: dict[tuple[str, str], str], record: NetworkRecord, libraries: LibrariesEngine) -> None:
    """Record every license banner's name + version from the body preview."""
    body = record.response_body_preview
    if not body or body.startswith("[binary:"):
        return
    for match in _BANNER_RE.finditer(body):
        # the single-word branch captures (name, version) in groups 1-2, the
        # multi-word branch in groups 3-4
        name = match.group(1) or match.group(3)
        version = match.group(2) or match.group(4)
        _add(found, name, version, record.url, libraries)


def _add(found: dict[tuple[str, str], str], name: str, version: str, source_url: str, libraries: LibrariesEngine) -> None:
    """Register one detection; the first source for a (name, version) wins."""
    found.setdefault((normalize_name(name, libraries), version), source_url)


__all__ = ["Library", "identify_libraries"]
