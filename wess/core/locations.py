"""The location grammar: what a finding's ``location`` string means.

Every :class:`~wess.core.findings.Finding` carries a ``location`` — the
string that says where the finding was seen.  Several modules parse the
grammar (third-party marking, persistent-storage elevation) or extend it
(cross-origin frame findings), so it lives in one module:

- an absolute http(s) URL — the network findings (``vuln_header``,
  ``vuln_path``, ``cve_match``) are located at the record URL, which may be
  a third-party server (a CDN, a font host, an analytics endpoint);
- ``beacon:<url>`` — the escape probe locates beacon findings at the
  endpoint; the endpoint's host is compared like any network URL;
- ``<bucket>:<key>@<origin>`` — storage findings from cross-origin frames
  carry the frame's origin (e.g. ``localStorage:token@https://cdn.example``):
  :func:`with_origin` appends the suffix, :func:`finding_origin` reads it;
- the quota-managed durable buckets — ``localStorage:``, ``sessionStorage:``,
  ``indexeddb:``, ``cache:``, ``opfs:`` (:data:`DURABLE_STORAGE_PREFIXES`);
  cookie, service-worker, push and network findings live outside the buckets;
- the Posture probe's shapes — ``permission:<name>``,
  ``feature-policy:<feature>``, ``security-context`` (emitted by
  ``posture_probe.js``) — and everything else (JS paths, ``cookie:<name>``,
  ``sw:<scope>``, ``network:<header>``, ``network:body:<param path>``)
  describes the scanned page's own context and stays first-party.

The ``@<origin>`` suffix is composed on the Python side (:func:`with_origin`,
called by the probe runners); the in-browser probes emit plain locations —
the JS assets never build a suffixed location themselves.
"""

from __future__ import annotations

from urllib.parse import urlparse

#: Location prefixes of the quota-managed storage buckets: when the owning
#: origin holds the persistent bucket, secrets found under these prefixes
#: survive eviction and browser restarts.  Cookie, service-worker, push,
#: and network findings live outside the buckets and are never elevated.
DURABLE_STORAGE_PREFIXES = ("localStorage:", "sessionStorage:", "indexeddb:", "cache:", "opfs:")


def origin_of(url: str) -> str:
    """Origin label for a frame URL: ``scheme://netloc`` for http(s); the URL
    itself otherwise (about:blank, data:, file: — opaque origins that carry
    no readable storage anyway)."""
    parsed = urlparse(url)
    if parsed.scheme in ("http", "https") and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}"
    return url


def host_of(url: str) -> str | None:
    """Lowercased hostname of *url*, or ``None`` when it does not parse as http(s)."""
    try:
        parsed = urlparse(url)
    except ValueError:
        return None
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    return parsed.hostname.lower()


def with_origin(location: str, origin: str) -> str:
    """Locate *location* in *origin*: the ``@<origin>`` suffix the probe
    runners append to every finding reported by a cross-origin frame."""
    return f"{location}@{origin}"


def is_third_party(location: str, target_host: str) -> bool:
    """True when a finding's *location* names a domain other than *target_host*.

    The three location shapes that carry a domain — an absolute http(s) URL,
    a ``beacon:<url>`` endpoint, an ``@<origin>`` suffix — are documented in
    the module docstring.  The ``beacon:`` check runs before the ``@``
    suffix: the endpoint host is the escape destination even when a foreign
    frame fired the beacon.
    """
    if location.startswith(("http://", "https://")):
        host = host_of(location)
        return host is not None and host != target_host
    if location.startswith("beacon:"):
        host = host_of(location[len("beacon:") :])
        return host is not None and host != target_host
    if "@" in location:
        host = host_of(location.rsplit("@", 1)[1])
        return host is not None and host != target_host
    return False


def is_durable_bucket(location: str) -> bool:
    """True when *location* names a quota-managed storage bucket — when its
    owning origin holds the persistent bucket, secrets found under the prefix
    survive eviction and browser restarts."""
    return location.startswith(DURABLE_STORAGE_PREFIXES)


def finding_origin(location: str, main_origin: str) -> str:
    """The origin a finding belongs to: its ``@<origin>`` suffix when present
    and http(s)-shaped, else *main_origin* (un-suffixed findings belong to
    the main frame's origin)."""
    if "@" in location:
        suffix = location.rsplit("@", 1)[1]
        if suffix.startswith(("http://", "https://")):
            return suffix
    return main_origin
