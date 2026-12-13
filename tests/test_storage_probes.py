"""Unit tests for the in-browser storage probe assets: the Web Storage /
IndexedDB / Cache API / OPFS / Service Worker + Push / Posture / Quota
inventory probes and their spliced matcher scripts, the lazy/SPA second-pass
diff, and the escape-surface gating and wiring.

Each probe's in-browser behavior is verified in the node-side suites under
``tests/node/``; the cookie audit lives in ``test_storage_cookies.py`` and the
raw-finding → Finding conversion in ``test_storage.py``.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

from helpers import AKIA, ENGINE_CONFIG, HIGH_ENTROPY, make_secrets, make_storage
from playwright.async_api import Error

from wess.config.engine_models import RiskMapping
from wess.core.locations import origin_of
from wess.core.scanner.adapter import SecretScanner
from wess.core.scanner.secret_match import RawFinding
from wess.core.scanner.storage import (
    ESCAPE_SURFACES,
    VALUE_BEARING_SURFACES,
    build_cache_probe_script,
    build_escapes_init_script,
    build_escapes_probe_script,
    build_indexeddb_probe_script,
    build_opfs_probe_script,
    build_posture_probe_script,
    build_quota_probe_script,
    build_storage_probe_script,
    build_sw_probe_script,
    diff_lazy_findings,
    escape_probe_enabled,
    probe_cache_api,
    probe_escapes,
    probe_inventory,
    probe_lazy_storage,
    probe_opfs,
    probe_posture,
    probe_push,
    probe_service_worker,
)
from wess.core.scanner.storage import lazy as lazy_mod
from wess.core.scanner.storage import runners as runners_mod
from wess.core.scanner.storage.lazy import LAZY_MUTATION_NOTE, LAZY_WRITE_NOTE
from wess.core.scanner.storage.runners import _run_frame_probe


class TestWebStorageProbe:
    """The in-browser probe asset: splice contract, origin labeling, conversion."""

    def test_probe_script_splices_matcher(self) -> None:
        script = build_storage_probe_script()
        assert "function entropy" in script
        assert "buildMatcher" in script
        assert "module.exports" not in script
        assert "__MATCHER_BODY__" not in script
        assert "localStorage" in script
        assert "sessionStorage" in script

    def test_origin_of_normalizes_http_origins(self) -> None:
        assert origin_of("http://example.com:8080/a/b?c=d") == "http://example.com:8080"
        assert origin_of("https://example.com/x") == "https://example.com"

    def test_origin_of_passes_opaque_urls_through(self) -> None:
        assert origin_of("about:blank") == "about:blank"
        assert origin_of("data:text/html,hi") == "data:text/html,hi"

    def test_probe_findings_convert_with_storage_risk(self, risk_mapping: RiskMapping) -> None:
        # The probe runner remaps the matcher's walker-shaped types to
        # storage_secret before the adapter sees them (the risk mapping
        # keys off the type), exactly like the cookie path.
        raw: RawFinding = {
            "finding_type": "storage_secret",
            "severity": "high",
            "confidence": 0.9,
            "location": "localStorage:apiKey",
            "detail": "Value matches known secret format",
            "value_preview": AKIA,
            "matched_pattern": "AKIA[A-Z0-9]{16}",
            "source": "storage",
        }
        findings = SecretScanner(risk_mapping).scan([raw])
        assert len(findings) == 1
        assert findings[0].finding_type == "storage_secret"
        assert findings[0].location == "localStorage:apiKey"
        assert findings[0].source == "storage"
        assert findings[0].risk == risk_mapping.describe("storage_secret")


class TestIndexedDbProbe:
    """The in-browser IndexedDB probe asset: splice contract, conversion."""

    def test_probe_script_splices_matcher(self) -> None:
        script = build_indexeddb_probe_script()
        assert "function entropy" in script
        assert "buildMatcher" in script
        assert "module.exports" not in script
        assert "__MATCHER_BODY__" not in script
        assert "indexedDB.databases" in script
        assert "openCursor" in script

    def test_probe_findings_convert_with_storage_risk(self, risk_mapping: RiskMapping) -> None:
        # The probe runner remaps the matcher's walker-shaped types to
        # storage_secret before the adapter sees them (the risk mapping
        # keys off the type), exactly like the Web Storage path.
        raw: RawFinding = {
            "finding_type": "storage_secret",
            "severity": "high",
            "confidence": 0.9,
            "location": "indexeddb:appdb/sessions/u1/token",
            "detail": "Value matches known secret format",
            "value_preview": AKIA,
            "matched_pattern": "AKIA[A-Z0-9]{16}",
            "source": "storage",
        }
        findings = SecretScanner(risk_mapping).scan([raw])
        assert len(findings) == 1
        assert findings[0].finding_type == "storage_secret"
        assert findings[0].location == "indexeddb:appdb/sessions/u1/token"
        assert findings[0].source == "storage"
        assert findings[0].risk == risk_mapping.describe("storage_secret")


class TestCacheProbe:
    """The in-browser Cache API probe asset: splice contract, conversion, runner wiring."""

    def test_probe_script_splices_matcher(self) -> None:
        script = build_cache_probe_script()
        assert "function entropy" in script
        assert "buildMatcher" in script
        assert "module.exports" not in script
        assert "__MATCHER_BODY__" not in script
        assert "caches.keys" in script
        # The keys-first contract (never a blind matchAll) is a behavior,
        # verified in tests/node/cache_probe.test.js.

    def test_vuln_path_finding_converts_with_network_risk(self, risk_mapping: RiskMapping) -> None:
        # The suspicious-path check emits the network layer's vuln_path
        # type directly; the runner passes probe-native types through, so
        # the risk mapping keys off vuln_path, not storage_secret.
        raw: RawFinding = {
            "finding_type": "vuln_path",
            "severity": "medium",
            "confidence": 0.7,
            "location": "cache:wess-fixture/https://app.example/wp-admin/config",
            "detail": "Cached request URL matched suspicious path pattern /wp-admin",
            "value_preview": "/wp-admin/config",
            "matched_pattern": "/wp-admin",
            "source": "storage",
        }
        findings = SecretScanner(risk_mapping).scan([raw])
        assert len(findings) == 1
        assert findings[0].finding_type == "vuln_path"
        assert findings[0].source == "storage"
        assert findings[0].risk == risk_mapping.describe("vuln_path")

    async def test_runner_remaps_only_walker_types(self) -> None:
        # secret_value is remapped to storage_secret; the probe-native
        # vuln_path passes through untouched.
        frame = AsyncMock()
        frame.url = "http://127.0.0.1:8000/main"
        frame.evaluate = AsyncMock(
            return_value={
                "findings": [
                    {"finding_type": "secret_value", "location": "cache:x/y?api_key", "detail": "d"},
                    {"finding_type": "vuln_path", "location": "cache:x/z", "detail": "d"},
                ],
                "stats": {"x": 2},
                "truncated": {},
            }
        )
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [frame]
        findings = await _run_frame_probe(page, "script", "{}", "Cache API")
        assert [f["finding_type"] for f in findings] == ["storage_secret", "vuln_path"]

    async def test_probe_cache_api_wires_args(self) -> None:
        frame = AsyncMock()
        frame.url = "http://127.0.0.1:8000/main"
        frame.evaluate = AsyncMock(return_value={"findings": [], "stats": {}, "truncated": {}})
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [frame]
        network_cfg = ENGINE_CONFIG.network
        await probe_cache_api(page, make_secrets(), network_cfg, ENGINE_CONFIG.probe_limits, ENGINE_CONFIG.finding_scoring)
        # The runner hands the frame "({script})({args})": peel the exact
        # script prefix off, then parse the JSON args object.
        prefix = "(" + build_cache_probe_script() + ")("
        call = frame.evaluate.await_args
        assert call is not None
        handed = call.args[0]
        assert handed.startswith(prefix)
        args = json.loads(handed[len(prefix) : -1])
        assert args["maxEntriesPerCache"] == 256
        assert args["maxBodyBytes"] == 8192
        assert args["suspiciousPaths"] == list(network_cfg.suspicious_paths)
        assert "keyPatterns" in args["patterns"]


class TestOpfsProbe:
    """The in-browser OPFS probe asset: splice contract and runner wiring.

    The probe's behavior — the capped recursive walk, the text-ish gate,
    the byte-cap slice — is verified against a fake OPFS in
    tests/node/opfs_probe.test.js; here the splice contract and the
    Python-side argument wiring are pinned.
    """

    def test_probe_script_splices_matcher(self) -> None:
        script = build_opfs_probe_script()
        assert "function entropy" in script
        assert "buildMatcher" in script
        assert "module.exports" not in script
        assert "__MATCHER_BODY__" not in script
        assert "getDirectory" in script

    async def test_probe_opfs_wires_args(self) -> None:
        frame = AsyncMock()
        frame.url = "http://127.0.0.1:8000/main"
        frame.evaluate = AsyncMock(return_value={"findings": [], "stats": {}, "truncated": {}})
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [frame]
        await probe_opfs(page, make_secrets(), ENGINE_CONFIG.probe_limits)
        # The runner hands the frame "({script})({args})": peel the exact
        # script prefix off, then parse the JSON args object.
        prefix = "(" + build_opfs_probe_script() + ")("
        call = frame.evaluate.await_args
        assert call is not None
        handed = call.args[0]
        assert handed.startswith(prefix)
        args = json.loads(handed[len(prefix) : -1])
        assert args["maxEntries"] == 256
        assert args["maxDepth"] == 4
        assert args["maxFileBytes"] == 8192
        assert "keyPatterns" in args["patterns"]


class TestSwProbe:
    """The in-browser Service Worker + Push probe: splice contract and runner wiring.

    The probe's behavior — the registration enumeration, the script fetch
    and value-only match, the controller flag, the subscription report —
    is verified against a fake service worker API in
    tests/node/sw_probe.test.js; here the splice contract and the
    Python-side argument wiring are pinned.
    """

    def test_probe_script_splices_matcher(self) -> None:
        script = build_sw_probe_script()
        assert "function entropy" in script
        assert "buildMatcher" in script
        assert "module.exports" not in script
        assert "__MATCHER_BODY__" not in script
        assert "getRegistrations" in script

    async def test_runner_passes_sw_and_push_types_through(self) -> None:
        # service_worker and push_subscription are probe-native: the
        # runner remaps only the walker's secret_key/secret_value types.
        frame = AsyncMock()
        frame.url = "http://127.0.0.1:8000/main"
        frame.evaluate = AsyncMock(
            return_value={
                "findings": [
                    {"finding_type": "secret_value", "location": "sw:https://app.example/sw.js", "detail": "d"},
                    {"finding_type": "service_worker", "location": "sw:https://app.example/", "detail": "d"},
                    {"finding_type": "push_subscription", "location": "push:endpoint", "detail": "d"},
                ],
                "stats": {"registrations": 1},
                "truncated": {},
            }
        )
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [frame]
        findings = await _run_frame_probe(page, "script", "{}", "Service Worker")
        assert [f["finding_type"] for f in findings] == ["storage_secret", "service_worker", "push_subscription"]

    async def test_sw_finding_converts_with_own_risk(self, risk_mapping: RiskMapping) -> None:
        raw: RawFinding = {
            "finding_type": "service_worker",
            "severity": "medium",
            "confidence": 0.9,
            "location": "sw:https://app.example/",
            "detail": "Service worker registration enumerated (scope https://app.example/)",
            "value_preview": "https://app.example/sw.js",
            "matched_pattern": "registration",
            "source": "storage",
        }
        findings = SecretScanner(risk_mapping).scan([raw])
        assert len(findings) == 1
        assert findings[0].finding_type == "service_worker"
        assert findings[0].source == "storage"
        assert findings[0].risk == risk_mapping.describe("service_worker")

    async def test_push_finding_converts_with_own_risk(self, risk_mapping: RiskMapping) -> None:
        raw: RawFinding = {
            "finding_type": "push_subscription",
            "severity": "medium",
            "confidence": 0.9,
            "location": "push:endpoint",
            "detail": "Push subscription endpoint exposed (scope https://app.example/); applicationServerKey absent",
            "value_preview": "https://push.example/send/token123",
            "matched_pattern": "endpoint",
            "source": "storage",
        }
        findings = SecretScanner(risk_mapping).scan([raw])
        assert len(findings) == 1
        assert findings[0].finding_type == "push_subscription"
        assert findings[0].source == "storage"
        assert findings[0].risk == risk_mapping.describe("push_subscription")

    async def test_probe_service_worker_wires_args(self) -> None:
        frame = AsyncMock()
        frame.url = "http://127.0.0.1:8000/main"
        frame.evaluate = AsyncMock(return_value={"findings": [], "stats": {}, "truncated": {}})
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [frame]
        await probe_service_worker(page, make_secrets(), ENGINE_CONFIG.probe_limits, ENGINE_CONFIG.finding_scoring)
        # The runner hands the frame "({script})({args})": peel the exact
        # script prefix off, then parse the JSON args object.
        prefix = "(" + build_sw_probe_script() + ")("
        call = frame.evaluate.await_args
        assert call is not None
        handed = call.args[0]
        assert handed.startswith(prefix)
        args = json.loads(handed[len(prefix) : -1])
        assert args["maxRegistrations"] == 16
        assert args["maxScriptBytes"] == 262144
        assert args["scanServiceWorker"] is True
        assert args["scanPush"] is False
        assert "keyPatterns" in args["patterns"]

    async def test_probe_push_wires_args(self) -> None:
        frame = AsyncMock()
        frame.url = "http://127.0.0.1:8000/main"
        frame.evaluate = AsyncMock(return_value={"findings": [], "stats": {}, "truncated": {}})
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [frame]
        await probe_push(page, make_secrets(), ENGINE_CONFIG.probe_limits, ENGINE_CONFIG.finding_scoring)
        prefix = "(" + build_sw_probe_script() + ")("
        call = frame.evaluate.await_args
        assert call is not None
        handed = call.args[0]
        assert handed.startswith(prefix)
        args = json.loads(handed[len(prefix) : -1])
        assert args["maxRegistrations"] == 16
        assert args["maxScriptBytes"] == 262144
        assert args["scanServiceWorker"] is False
        assert args["scanPush"] is True
        assert "keyPatterns" in args["patterns"]


class TestPostureProbe:
    """The Posture probe: no matcher splice, pass-through findings, wired args."""

    def test_probe_script_has_no_matcher_splice(self) -> None:
        script = build_posture_probe_script()
        assert "__MATCHER_BODY__" not in script
        assert not script.endswith(";")
        assert "permissions.query" in script
        assert "allowsFeature" in script

    async def test_probe_posture_wires_args(self) -> None:
        frame = AsyncMock()
        frame.url = "http://127.0.0.1:8000/main"
        frame.evaluate = AsyncMock(return_value={"findings": [], "stats": {}})
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [frame]
        await probe_posture(page, ENGINE_CONFIG.posture)
        call = frame.evaluate.await_args
        assert call is not None
        handed = call.args[0]
        expected = json.dumps(
            {"permissions": list(ENGINE_CONFIG.posture.permissions), "features": list(ENGINE_CONFIG.posture.features)}
        )
        assert handed == "(" + build_posture_probe_script() + ")(" + expected + ")"

    async def test_posture_findings_pass_through_untouched(self) -> None:
        raw = {
            "location": "permission:camera",
            "detail": "Permission 'camera' is granted to this origin",
        }
        frame = AsyncMock()
        frame.url = "http://127.0.0.1:8000/main"
        frame.evaluate = AsyncMock(return_value={"findings": [raw], "stats": {"permissions": 6, "features": 6}})
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [frame]
        out = await probe_posture(page, ENGINE_CONFIG.posture)
        assert out[0]["location"] == "permission:camera"
        assert out[0]["detail"] == "Permission 'camera' is granted to this origin"


class TestQuotaInventoryProbe:
    """The quota/persistence inventory probe: no matcher splice, full-shape
    findings, wired args, and the per-origin persisted map."""

    def _frame(self, url: str, result: dict[str, Any]) -> AsyncMock:
        frame = AsyncMock()
        frame.url = url
        frame.evaluate = AsyncMock(return_value=result)
        return frame

    def test_probe_script_has_no_matcher_splice(self) -> None:
        script = build_quota_probe_script()
        assert "__MATCHER_BODY__" not in script
        assert not script.endswith(";")
        assert "storage.estimate" in script
        assert "storage.persisted" in script

    async def test_probe_inventory_wires_args(self) -> None:
        frame = self._frame("http://127.0.0.1:8000/main", {"findings": [], "stats": {}, "persisted": False})
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [frame]
        await probe_inventory(page, 0.5, ENGINE_CONFIG.finding_scoring)
        handed = frame.evaluate.await_args.args[0]
        assert handed == (
            "("
            + build_quota_probe_script()
            + ")("
            + json.dumps({"usage_threshold": 0.5, "scoring": ENGINE_CONFIG.finding_scoring.model_dump()})
            + ")"
        )

    async def test_persisted_map_tracks_every_origin(self) -> None:
        main = self._frame("http://127.0.0.1:8000/main", {"findings": [], "stats": {}, "persisted": True})
        child = self._frame("http://other.example/widget", {"findings": [], "stats": {}, "persisted": False})
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [main, child]
        out = await probe_inventory(page, 0.5, ENGINE_CONFIG.finding_scoring)
        assert out.persisted == {"http://127.0.0.1:8000": True, "http://other.example": False}
        assert out.main_origin == "http://127.0.0.1:8000"

    async def test_same_origin_frames_are_probed_once(self) -> None:
        first = self._frame("http://127.0.0.1:8000/a", {"findings": [], "stats": {}, "persisted": True})
        twin = self._frame("http://127.0.0.1:8000/b", {"findings": [], "stats": {}, "persisted": True})
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [first, twin]
        out = await probe_inventory(page, 0.5, ENGINE_CONFIG.finding_scoring)
        assert first.evaluate.await_count == 1
        assert twin.evaluate.await_count == 0
        assert out.persisted == {"http://127.0.0.1:8000": True}

    async def test_findings_pass_through_with_origin_suffix(self) -> None:
        raw = {
            "finding_type": "storage_quota",
            "severity": "info",
            "confidence": 0.9,
            "location": "quota:usage",
            "detail": "Storage usage 60 of 100 bytes (60.0%) is at or above the configured threshold of 50.0%",
            "value_preview": "usage=60 quota=100",
            "matched_pattern": "usage_threshold",
            "source": "storage",
        }
        frame = self._frame("http://other.example/widget", {"findings": [raw], "stats": {}, "persisted": False})
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [frame]
        out = await probe_inventory(page, 0.5, ENGINE_CONFIG.finding_scoring)
        assert out.findings[0]["location"] == "quota:usage@http://other.example"
        assert out.findings[0]["finding_type"] == "storage_quota"

    async def test_scanner_injects_the_quota_risk_text(self, risk_mapping: RiskMapping) -> None:
        raw: RawFinding = {
            "finding_type": "storage_quota",
            "severity": "info",
            "confidence": 0.9,
            "location": "quota:usage",
            "detail": "Storage usage 60 of 100 bytes (60.0%) is at or above the configured threshold of 50.0%",
            "value_preview": "usage=60 quota=100",
            "matched_pattern": "usage_threshold",
            "source": "storage",
        }
        findings = SecretScanner(risk_mapping).scan([raw])
        assert len(findings) == 1
        assert findings[0].finding_type == "storage_quota"
        assert findings[0].severity == "info"
        assert findings[0].risk == risk_mapping.describe("storage_quota")


class TestLazyProbe:
    """The lazy/SPA second-probe pass: settle, per-surface re-probe gating,
    and the snapshot diff."""

    def test_diff_skips_what_the_snapshot_already_reported(self) -> None:
        raw = {
            "finding_type": "storage_secret",
            "severity": "high",
            "confidence": 0.9,
            "location": "localStorage:apiKey",
            "detail": "Value matches known secret format",
            "value_preview": AKIA,
            "matched_pattern": "AKIA[A-Z0-9]{16}",
            "source": "storage",
        }
        # The same observation twice is not a finding.
        assert diff_lazy_findings([raw], [dict(raw)]) == []

    def test_diff_reports_a_new_write_with_the_write_note(self) -> None:
        second = {
            "finding_type": "storage_secret",
            "severity": "high",
            "confidence": 0.7,
            "location": "sessionStorage:refresh_token",
            "detail": "Key 'refresh_token' matches secret pattern",
            "value_preview": HIGH_ENTROPY,
            "matched_pattern": "(password|passwd|pwd|api[_-]?key|secret|token|auth)",
            "source": "storage",
        }
        out = diff_lazy_findings([], [second])
        assert len(out) == 1
        assert out[0]["detail"].endswith(LAZY_WRITE_NOTE)
        # Everything else is preserved, and the input is not mutated.
        assert out[0]["location"] == "sessionStorage:refresh_token"
        assert out[0]["value_preview"] == HIGH_ENTROPY
        assert second["detail"] == "Key 'refresh_token' matches secret pattern"

    def test_diff_reports_a_value_mutation_with_the_mutation_note(self) -> None:
        first = {
            "finding_type": "storage_secret",
            "severity": "high",
            "confidence": 0.7,
            "location": "localStorage:session_token",
            "detail": "High-entropy value under a credential-like key",
            "value_preview": HIGH_ENTROPY,
            "matched_pattern": "entropy",
            "source": "storage",
        }
        second = dict(first, detail="Value matches known secret format", value_preview="sk-" + HIGH_ENTROPY[:31])
        out = diff_lazy_findings([first], [second])
        assert len(out) == 1
        # Known location, new value: a mutation, not a fresh write.
        assert out[0]["detail"].endswith(LAZY_MUTATION_NOTE)
        assert out[0]["value_preview"] == "sk-" + HIGH_ENTROPY[:31]

    def test_diff_distinguishes_value_less_findings_by_pattern(self) -> None:
        # Two cookie_flags checks at one cookie: the snapshot reported the
        # HttpOnly one; the second pass's new Secure check is a separate
        # observation (the flags changed), not a skip — value_preview is ""
        # for both, so matched_pattern is what tells them apart.
        httponly = {
            "finding_type": "cookie_flags",
            "severity": "medium",
            "confidence": 0.8,
            "location": "cookie:auth_token",
            "detail": "Cookie 'auth_token' is readable by page scripts",
            "value_preview": "",
            "matched_pattern": "missing_httponly",
            "source": "storage",
        }
        secure = dict(httponly, detail="Cookie 'auth_token' is missing the Secure flag", matched_pattern="missing_secure")
        out = diff_lazy_findings([httponly], [httponly, secure])
        assert len(out) == 1
        assert out[0]["matched_pattern"] == "missing_secure"
        assert out[0]["detail"].endswith(LAZY_MUTATION_NOTE)

    def test_diff_output_converts_with_the_storage_risk(self, risk_mapping: RiskMapping) -> None:
        raw = {
            "finding_type": "storage_secret",
            "severity": "high",
            "confidence": 0.7,
            "location": "sessionStorage:refresh_token",
            "detail": "d",
            "value_preview": HIGH_ENTROPY,
            "matched_pattern": "entropy",
            "source": "storage",
        }
        out = diff_lazy_findings([], [raw])
        findings = SecretScanner(risk_mapping).scan(out)
        assert len(findings) == 1
        assert findings[0].finding_type == "storage_secret"
        assert findings[0].risk == risk_mapping.describe("storage_secret")
        assert findings[0].detail.endswith(LAZY_WRITE_NOTE)

    async def test_probe_lazy_storage_settles_then_reprobes_enabled_surfaces(self, monkeypatch: Any) -> None:
        sleeps: list[float] = []

        async def fake_sleep(seconds: float) -> None:
            sleeps.append(seconds)

        monkeypatch.setattr(lazy_mod, "asyncio", SimpleNamespace(sleep=fake_sleep))
        ws = AsyncMock(return_value=[])
        idb = AsyncMock(return_value=[])
        cache = AsyncMock(return_value=[])
        opfs = AsyncMock(return_value=[])
        monkeypatch.setattr(runners_mod, "probe_web_storage", ws)
        monkeypatch.setattr(runners_mod, "probe_indexeddb", idb)
        monkeypatch.setattr(runners_mod, "probe_cache_api", cache)
        monkeypatch.setattr(runners_mod, "probe_opfs", opfs)
        cfg = make_storage(surfaces=["web_storage", "opfs"], lazy_probe_settle_ms=3000)
        out = await probe_lazy_storage(
            AsyncMock(), make_secrets(), ENGINE_CONFIG.network, cfg, ENGINE_CONFIG.probe_limits, ENGINE_CONFIG.finding_scoring
        )
        assert out == []
        # The settle delay is waited, then only the enabled surfaces re-probe.
        assert sleeps == [3.0]
        assert ws.await_count == 1
        assert opfs.await_count == 1
        assert idb.await_count == 0
        assert cache.await_count == 0

    async def test_probe_lazy_storage_zero_settle_skips_the_wait(self, monkeypatch: Any) -> None:
        sleeps: list[float] = []

        async def fake_sleep(seconds: float) -> None:
            sleeps.append(seconds)

        monkeypatch.setattr(lazy_mod, "asyncio", SimpleNamespace(sleep=fake_sleep))
        monkeypatch.setattr(runners_mod, "probe_web_storage", AsyncMock(return_value=[]))
        monkeypatch.setattr(runners_mod, "probe_indexeddb", AsyncMock(return_value=[]))
        monkeypatch.setattr(runners_mod, "probe_cache_api", AsyncMock(return_value=[]))
        monkeypatch.setattr(runners_mod, "probe_opfs", AsyncMock(return_value=[]))
        cfg = make_storage(lazy_probe_settle_ms=0)
        await probe_lazy_storage(
            AsyncMock(), make_secrets(), ENGINE_CONFIG.network, cfg, ENGINE_CONFIG.probe_limits, ENGINE_CONFIG.finding_scoring
        )
        assert sleeps == []

    def test_lazy_dispatch_covers_every_value_bearing_surface(self) -> None:
        """VALUE_BEARING_SURFACES is the single source of the value-bearing
        set (the orchestrator's stage baselines derive from it): the lazy
        pass's in-browser dispatch must cover exactly its members minus
        cookies, which the orchestrator re-audits Python-side."""
        probes = lazy_mod._lazy_probes(
            AsyncMock(),
            make_secrets(),
            ENGINE_CONFIG.network,
            ENGINE_CONFIG.probe_limits,
            ENGINE_CONFIG.finding_scoring,
        )
        assert set(probes) == VALUE_BEARING_SURFACES - {"cookies"}


class TestEscapeSurfaces:
    """The escape surfaces (beacon / cross_tab / postmessage): instrumentation
    gating, probe wiring, and the runner's pass-through of the probe-native
    escape types.

    The probe's behavior — the recording shapes, the query/payload/entry
    matching, the observations, the caps — is verified against a fake page
    environment in tests/node/escapes_probe.test.js; here the gating, the
    splice contract, and the Python-side wiring are pinned.
    """

    def test_escape_probe_enabled_gates_on_surfaces(self) -> None:
        assert escape_probe_enabled(make_storage(surfaces=["beacon"])) is True
        assert escape_probe_enabled(make_storage(surfaces=["cross_tab"])) is True
        assert escape_probe_enabled(make_storage(surfaces=["postmessage"])) is True
        assert escape_probe_enabled(make_storage(surfaces=["cookies", "quota"])) is False
        assert escape_probe_enabled(make_storage(surfaces=[])) is False

    def test_build_escapes_init_script_is_read_straight(self) -> None:
        script = build_escapes_init_script(ENGINE_CONFIG.probe_limits)
        # No matcher splice (it matches nothing) and no arrow-function
        # wrapping (Playwright evaluates it as a program): the asset is the
        # IIFE program as shipped, guard included.
        assert "buildMatcher" not in script
        assert "__wessEscapes" in script
        assert "(() => {" in script
        assert script.endswith("})();")

    async def test_probe_escapes_wires_args(self) -> None:
        frame = AsyncMock()
        frame.url = "http://127.0.0.1:8000/main"
        frame.evaluate = AsyncMock(return_value={"findings": [], "stats": {}, "truncated": {}})
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [frame]
        cfg = make_storage(surfaces=["beacon", "postmessage"])
        await probe_escapes(page, make_secrets(), cfg, ENGINE_CONFIG.probe_limits, ENGINE_CONFIG.finding_scoring)
        # The runner hands the frame "({script})({args})": peel the exact
        # script prefix off, then parse the JSON args object.
        prefix = "(" + build_escapes_probe_script() + ")("
        call = frame.evaluate.await_args
        assert call is not None
        handed = call.args[0]
        assert handed.startswith(prefix)
        args = json.loads(handed[len(prefix) : -1])
        assert args["maxBlobBytes"] == ENGINE_CONFIG.probe_limits.max_blob_bytes
        assert args["scanBeacon"] is True
        assert args["scanCrossTab"] is False
        assert args["scanPostMessage"] is True
        assert "patterns" in args

    async def test_runner_passes_escape_types_through(self) -> None:
        # The escape types are probe-native: they pass through the runner
        # untouched (only the walker types are remapped), and foreign
        # frames carry the @<origin> suffix.
        main_frame = AsyncMock()
        main_frame.url = "http://127.0.0.1:8000/main"
        main_frame.evaluate = AsyncMock(
            return_value={
                "findings": [
                    {"finding_type": "beacon_exposure", "location": "beacon:https://app.example/x", "detail": "d"},
                    {"finding_type": "token_analysis", "location": "postmessage:*", "detail": "d"},
                ],
                "stats": {},
                "truncated": {},
            }
        )
        child_frame = AsyncMock()
        child_frame.url = "https://cdn.example/widget"
        child_frame.evaluate = AsyncMock(
            return_value={
                "findings": [{"finding_type": "secret_value", "location": "broadcast:sync", "detail": "d"}],
                "stats": {},
                "truncated": {},
            }
        )
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [main_frame, child_frame]
        findings = await probe_escapes(
            page,
            make_secrets(),
            make_storage(surfaces=list(ESCAPE_SURFACES)),
            ENGINE_CONFIG.probe_limits,
            ENGINE_CONFIG.finding_scoring,
        )
        assert [f["finding_type"] for f in findings] == ["beacon_exposure", "token_analysis", "storage_secret"]
        assert findings[2]["location"] == "broadcast:sync@https://cdn.example"

    def test_scanner_converts_escape_findings(self, risk_mapping: RiskMapping) -> None:
        raw: RawFinding = {
            "finding_type": "beacon_exposure",
            "severity": "high",
            "confidence": 0.9,
            "location": "beacon:https://app.example/collect?api_key",
            "detail": "Value matches known secret format",
            "value_preview": AKIA,
            "matched_pattern": "AKIA[A-Z0-9]{16}",
            "source": "storage",
        }
        findings = SecretScanner(risk_mapping).scan([raw])
        assert len(findings) == 1
        assert findings[0].finding_type == "beacon_exposure"
        assert findings[0].risk == risk_mapping.describe("beacon_exposure")


class TestRunFrameProbeSkipPaths:
    """The frame-skip edges of ``_run_frame_probe``: a throwing evaluate,
    a non-dict result, a non-list findings payload, a non-dict finding, and
    same-origin dedupe."""

    async def test_evaluate_throw_skips_frame(self) -> None:
        frame = AsyncMock()
        frame.url = "http://127.0.0.1:8000/main"
        frame.evaluate = AsyncMock(side_effect=Error("detached frame"))
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [frame]
        assert await _run_frame_probe(page, "script", "{}", "Web Storage") == []

    async def test_non_dict_result_skips_frame(self) -> None:
        frame = AsyncMock()
        frame.url = "http://127.0.0.1:8000/main"
        frame.evaluate = AsyncMock(return_value=["not", "a", "dict"])
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [frame]
        assert await _run_frame_probe(page, "script", "{}", "Web Storage") == []

    async def test_non_list_findings_skips_frame(self) -> None:
        frame = AsyncMock()
        frame.url = "http://127.0.0.1:8000/main"
        frame.evaluate = AsyncMock(return_value={"findings": "nope", "stats": {}})
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [frame]
        assert await _run_frame_probe(page, "script", "{}", "Web Storage") == []

    async def test_non_dict_finding_skips_item(self) -> None:
        frame = AsyncMock()
        frame.url = "http://127.0.0.1:8000/main"
        frame.evaluate = AsyncMock(
            return_value={
                "findings": [
                    "garbage",
                    {"finding_type": "vuln_path", "location": "cache:x", "detail": "d"},
                ],
                "stats": {},
            }
        )
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [frame]
        findings = await _run_frame_probe(page, "script", "{}", "Web Storage")
        assert [f["finding_type"] for f in findings] == ["vuln_path"]

    async def test_same_origin_frames_are_probed_once(self) -> None:
        # Same origin as the main frame: the frame contributes once, and no
        # origin suffix is added.
        frame1 = AsyncMock()
        frame1.url = "http://127.0.0.1:8000/a"
        frame1.evaluate = AsyncMock(return_value={"findings": [{"finding_type": "vuln_path", "location": "x", "detail": "d"}]})
        frame2 = AsyncMock()
        frame2.url = "http://127.0.0.1:8000/b"
        frame2.evaluate = AsyncMock(return_value={"findings": [{"finding_type": "vuln_path", "location": "y", "detail": "d"}]})
        page = AsyncMock()
        page.url = "http://127.0.0.1:8000/main"
        page.frames = [frame1, frame2]
        findings = await _run_frame_probe(page, "script", "{}", "Web Storage")
        # Only the first frame was probed; its finding survives.
        assert frame2.evaluate.await_count == 0
        assert [f["location"] for f in findings] == ["x"]
