"""The lazy/SPA second-probe pass.

A single post-``networkidle`` snapshot misses storage the page writes later
— an SPA route change, hydration, a timer, an interaction.  This pass waits
``storage.lazy_probe_settle_ms`` for those writes to land, then re-runs the
value-bearing in-browser probes (:mod:`~wess.core.scanner.storage.runners`)
— Web Storage, IndexedDB, Cache API, OPFS, each only when its surface is in
``storage_cfg.surfaces`` — and :func:`diff_lazy_findings` reports only what
the initial snapshot missed: a finding at a location the snapshot never saw
is a lazy *write*, one whose value (or cookie flags) changed at a known
location is a *mutation*.  Both are annotated in the finding's detail and
join the same post-processing as every other surface.  The cookie surface is
re-audited Python-side by the caller: the settle window lets scripts set
cookies too.  Same probes, same caps, same read-only discipline as the first
pass — the pass adds a wait and a re-probe, never new access.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Collection, Mapping
from typing import Any, cast

from playwright.async_api import Page

from wess.config.engine_models import FindingScoring, NetworkEngine, ProbeLimits, SecretPatterns
from wess.config.user_models import StorageConfig
from wess.core.scanner.secret_match import RawFinding
from wess.core.scanner.storage import runners

#: Detail suffixes the lazy second-probe pass appends: a finding whose
#: ``(finding_type, location)`` the initial snapshot never saw was
#: *written* after it; one whose location the snapshot saw but whose
#: value (or flags) changed was *mutated* after it.
LAZY_WRITE_NOTE = " (lazy second probe: written after the initial snapshot)"
LAZY_MUTATION_NOTE = " (lazy second probe: changed after the initial snapshot)"


def _lazy_key(finding: Mapping[str, Any]) -> tuple[str, str, str, str]:
    """The diff key of one raw finding: ``(type, location, value, pattern)``.

    ``matched_pattern`` rides along because value-less findings
    (``cookie_flags``) distinguish checks by it: two different checks at
    one location are two observations, not one mutated value.
    """
    return (
        str(finding.get("finding_type", "")),
        str(finding.get("location", "")),
        str(finding.get("value_preview", "")),
        str(finding.get("matched_pattern", "")),
    )


def _lazy_location_key(finding: Mapping[str, Any]) -> tuple[str, str]:
    """The ``(finding_type, location)`` pair of one raw finding."""
    return (str(finding.get("finding_type", "")), str(finding.get("location", "")))


def diff_lazy_findings(
    first_pass: Collection[Mapping[str, Any]],
    second_pass: Collection[Mapping[str, Any]],
) -> list[RawFinding]:
    """Diff the lazy second-probe pass against the initial snapshot.

    The second pass (:func:`probe_lazy_storage`) re-runs the value-bearing
    probes after the settle delay; a finding it reports is only worth
    surfacing when the initial snapshot did not already report it. Each
    second-pass finding is keyed by :func:`_lazy_key`:

    - the key is in the first pass — the same observation twice: skipped;
    - the key differs but the ``(finding_type, location)`` pair was seen —
      the value (or the cookie flags) changed at a known location:
      reported with :data:`LAZY_MUTATION_NOTE`;
    - neither — storage written after the initial snapshot: reported with
      :data:`LAZY_WRITE_NOTE`.

    Reported findings are copies with the note appended to ``detail``; the
    inputs are never mutated. Downstream passes treat them like any other
    finding: dedup folds a lazy write carrying a value the snapshot
    already reported into that finding's cross-references, and a mutation
    (a different value) survives as its own finding.
    """
    first_keys = {_lazy_key(f) for f in first_pass}
    first_locations = {_lazy_location_key(f) for f in first_pass}
    result: list[RawFinding] = []
    for finding in second_pass:
        if _lazy_key(finding) in first_keys:
            continue
        note = LAZY_MUTATION_NOTE if _lazy_location_key(finding) in first_locations else LAZY_WRITE_NOTE
        # The input is a loose mapping at this boundary; the entries are
        # wire findings (validated downstream by the scanner adapters).
        annotated = cast("RawFinding", dict(finding))
        annotated["detail"] = str(finding.get("detail", "")) + note
        result.append(annotated)
    return result


def _lazy_probes(
    page: Page,
    secret_cfg: SecretPatterns,
    network_engine: NetworkEngine,
    limits: ProbeLimits,
    scoring: FindingScoring,
) -> dict[str, Callable[[], Awaitable[list[RawFinding]]]]:
    """The in-browser re-probe of each lazily re-probed surface, keyed by
    surface name in first-pass probe order.

    Cookies are deliberately absent: the caller re-audits them Python-side
    (the settle window lets scripts set cookies too, and the audit is not a
    browser probe).  The dispatch must cover exactly
    :data:`~wess.core.scanner.storage.runners.VALUE_BEARING_SURFACES` minus
    ``cookies`` — the parity test in ``tests/test_storage_probes.py`` fails
    when the two disagree.
    """
    return {
        "web_storage": lambda: runners.probe_web_storage(page, secret_cfg, limits),
        "indexeddb": lambda: runners.probe_indexeddb(page, secret_cfg, limits, scoring),
        "cache": lambda: runners.probe_cache_api(page, secret_cfg, network_engine, limits, scoring),
        "opfs": lambda: runners.probe_opfs(page, secret_cfg, limits),
    }


async def probe_lazy_storage(
    page: Page,
    secret_cfg: SecretPatterns,
    network_engine: NetworkEngine,
    storage_cfg: StorageConfig,
    limits: ProbeLimits,
    scoring: FindingScoring,
) -> list[RawFinding]:
    """Second-probe pass for lazy/SPA-mutated storage.

    A single post-``networkidle`` snapshot misses storage the page writes
    later — an SPA route change, hydration, a timer, an interaction. This
    pass waits ``storage_cfg.lazy_probe_settle_ms`` for those writes to
    land, then re-runs the value-bearing in-browser probes (:func:`_lazy_probes`)
    — every member of
    :data:`~wess.core.scanner.storage.runners.VALUE_BEARING_SURFACES` but
    ``cookies``, each only when its surface is in ``storage_cfg.surfaces`` —
    and returns their raw findings for :func:`diff_lazy_findings` to diff
    against the initial snapshot. The cookie surface is re-audited
    Python-side by the caller: the settle window lets scripts set cookies
    too. Same probes, same caps, same read-only discipline as the first
    pass — the pass adds a wait and a re-probe, never new access.
    """
    if storage_cfg.lazy_probe_settle_ms > 0:
        await asyncio.sleep(storage_cfg.lazy_probe_settle_ms / 1000.0)
    surfaces = storage_cfg.surfaces
    findings: list[RawFinding] = []
    for surface, probe in _lazy_probes(page, secret_cfg, network_engine, limits, scoring).items():
        if surface in runners.VALUE_BEARING_SURFACES and surface in surfaces:
            findings.extend(await probe())
    return findings
