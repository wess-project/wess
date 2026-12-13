"""The quota/persistence inventory probe.

Per origin the probe reads ``navigator.storage.estimate()`` (usage-vs-quota;
the engine pads usage, so findings stay informational) and
``navigator.storage.persisted()`` (the persistent-bucket state), reports
``storage_quota`` info findings, and hands the persisted map to the
severity-elevation pass in :mod:`wess.core.scanner.postprocess` (a secret in
persistent storage survives eviction and browser restarts).  The probe never
calls ``persist()``, requests a permission, or clears anything, and needs no
matcher: inventory findings match no secrets.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from playwright.async_api import Page

from wess.config.engine_models import FindingScoring
from wess.core.locations import origin_of
from wess.core.scanner.secret_match import RawFinding
from wess.core.scanner.storage.assets import build_quota_probe_script
from wess.core.scanner.storage.runners import _run_frame_probe


@dataclass(frozen=True)
class InventoryResult:
    """What the quota/persistence inventory probe collected."""

    #: Raw ``storage_quota`` finding dicts (full Finding shape).
    findings: list[RawFinding]
    #: Per-origin persistent-bucket state (``navigator.storage.persisted()``).
    persisted: dict[str, bool]
    #: Origin of the main frame — the origin un-suffixed findings belong to.
    main_origin: str


async def probe_inventory(page: Page, usage_threshold: float, scoring: FindingScoring) -> InventoryResult:
    """Run the quota/persistence inventory probe in every distinct-origin frame.

    Same per-frame discipline as :func:`probe_web_storage`: one
    ``frame.evaluate`` per distinct origin.  The probe is read-only and
    needs no matcher — inventory findings match no secrets: it reads
    ``navigator.storage.estimate()`` (usage-vs-quota; the engine pads
    usage, so the finding is informational) and
    ``navigator.storage.persisted()`` (the persistent-bucket state).  A
    usage ratio at or above *usage_threshold* and a granted persistence
    each become a ``storage_quota`` info finding; the persisted map
    (origin -> granted) and the main frame's origin come back for the
    severity-elevation pass in
    :mod:`wess.core.scanner.postprocess`.  The probe never calls
    ``persist()``, requests a permission, or clears anything.
    """
    script = build_quota_probe_script()
    args = json.dumps({"usage_threshold": usage_threshold, "scoring": scoring.model_dump()})
    persisted: dict[str, bool] = {}

    def _collect(origin: str, _main_origin: str, result: dict[str, Any]) -> None:
        persisted[origin] = result.get("persisted") is True

    raw = await _run_frame_probe(page, script, args, "Inventory", on_frame=_collect)
    return InventoryResult(findings=raw, persisted=persisted, main_origin=origin_of(page.url))
