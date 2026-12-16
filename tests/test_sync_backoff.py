"""Backoff and rate-limit retry tests (wess/db/sync/)."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import TYPE_CHECKING

import httpx
import pytest
from builders import nvd_page
from helpers import ENGINE_CONFIG, make_sync

from wess.db.models import CveDatabase
from wess.db.sync import base
from wess.db.sync.base import fetch_with_backoff

if TYPE_CHECKING:
    from conftest import MockHttp


# ---------------------------------------------------------------------------
# Backoff on 429
# ---------------------------------------------------------------------------


class TestBackoff:
    async def test_429_then_success(self, db: CveDatabase, mock_http: MockHttp) -> None:
        calls = {"n": 0}
        page = nvd_page([], total=0)

        def handler(_request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(429, text="rate limited")
            return httpx.Response(200, json=page)

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is None
        assert calls["n"] == 2

    async def test_429_exhausted_retries(self, db: CveDatabase, mock_http: MockHttp) -> None:
        calls = {"n": 0}

        def handler(_request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            return httpx.Response(429, text="rate limited")

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is not None
        # 1 initial + 5 retries = 6 calls
        assert calls["n"] == 6

    async def test_5xx_then_success(self, db: CveDatabase, mock_http: MockHttp) -> None:
        calls = {"n": 0}
        page = nvd_page([], total=0)

        def handler(_request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(503, text="Service Unavailable")
            return httpx.Response(200, json=page)

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is None
        assert calls["n"] == 2

    async def test_5xx_exhausted_retries(self, db: CveDatabase, mock_http: MockHttp) -> None:
        calls = {"n": 0}

        def handler(_request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            return httpx.Response(500, text="Internal Server Error")

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is not None
        assert "NVD sync failed on page 1 (HTTP 500)" in result.error
        # 1 initial + 5 retries = 6 calls
        assert calls["n"] == 6

    async def test_connection_error_retried_then_success(self, db: CveDatabase, mock_http: MockHttp) -> None:
        calls = {"n": 0}
        page = nvd_page([], total=0)

        def handler(_request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                raise httpx.ConnectError("connection refused")
            return httpx.Response(200, json=page)

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is None
        assert calls["n"] == 2

    async def test_connection_error_exhausted_retries(self, db: CveDatabase, mock_http: MockHttp) -> None:
        calls = {"n": 0}

        def handler(_request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            raise httpx.ConnectError("connection refused")

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is not None
        assert "NVD sync failed on page 1" in result.error
        assert "connection refused" in result.error
        # 1 initial + 3 retries = 4 attempts
        assert calls["n"] == 4


# ---------------------------------------------------------------------------
# Rate-limit 403 and server-indicated waits
# ---------------------------------------------------------------------------


class TestRateLimitWaits:
    """GitHub's 403 quota signal is retried; server-indicated waits win."""

    async def test_403_quota_signal_retried_then_succeeds(self, db: CveDatabase, mock_http: MockHttp) -> None:
        """GitHub's primary rate limit: 403 + x-ratelimit-remaining: 0 is retried."""
        calls = {"n": 0}
        page = nvd_page([], total=0)
        reset = int(datetime.now(UTC).timestamp()) + 120

        def handler(_request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(
                    403,
                    text="rate limited",
                    headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": str(reset)},
                )
            return httpx.Response(200, json=page)

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is None
        assert calls["n"] == 2

    async def test_plain_403_stays_fatal(self, db: CveDatabase, mock_http: MockHttp) -> None:
        """A 403 without a rate-limit signal (a ban or block) is not retried."""
        calls = {"n": 0}

        def handler(_request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            return httpx.Response(403, text="Forbidden")

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is not None
        assert "HTTP 403" in result.error
        assert calls["n"] == 1

    async def test_403_quota_signal_exhausted_retries(self, db: CveDatabase, mock_http: MockHttp) -> None:
        calls = {"n": 0}

        def handler(_request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            return httpx.Response(403, text="rate limited", headers={"x-ratelimit-remaining": "0"})

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is not None
        # 1 initial + 5 retries = 6 calls
        assert calls["n"] == 6

    async def test_403_with_retry_after_retried(self, db: CveDatabase, mock_http: MockHttp) -> None:
        """A secondary-limit 403 carrying Retry-After (no quota signal) is retried."""
        calls = {"n": 0}
        page = nvd_page([], total=0)

        def handler(_request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(403, text="secondary limit", headers={"retry-after": "5"})
            return httpx.Response(200, json=page)

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is None
        assert calls["n"] == 2

    async def test_retry_after_replaces_schedule(
        self, db: CveDatabase, monkeypatch: pytest.MonkeyPatch, mock_http: MockHttp
    ) -> None:
        waits: list[float] = []

        async def _record(seconds: float) -> None:
            waits.append(seconds)

        monkeypatch.setattr("wess.db.sync.base._sleep", _record)
        calls = {"n": 0}
        page = nvd_page([], total=0)

        def handler(_request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(429, text="rate limited", headers={"retry-after": "30"})
            return httpx.Response(200, json=page)

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is None
        assert calls["n"] == 2
        # The server-indicated wait wins over the 6 s exponential schedule.
        assert waits[0] == 30.0

    async def test_quota_reset_replaces_schedule(
        self, db: CveDatabase, monkeypatch: pytest.MonkeyPatch, mock_http: MockHttp
    ) -> None:
        waits: list[float] = []

        async def _record(seconds: float) -> None:
            waits.append(seconds)

        monkeypatch.setattr("wess.db.sync.base._sleep", _record)
        calls = {"n": 0}
        page = nvd_page([], total=0)
        reset = int(datetime.now(UTC).timestamp()) + 90

        def handler(_request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(
                    429,
                    text="rate limited",
                    headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": str(reset)},
                )
            return httpx.Response(200, json=page)

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is None
        assert calls["n"] == 2
        # Waiting out the reset (≈90 s) beats the 6 s exponential schedule.
        assert 85.0 <= waits[0] <= 90.0

    async def test_schedule_wait_announced(self, db: CveDatabase, sync_logs: list[str], mock_http: MockHttp) -> None:
        calls = {"n": 0}
        page = nvd_page([], total=0)

        def handler(_request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(429, text="rate limited")
            return httpx.Response(200, json=page)

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is None
        assert any("backing off 6.0s" in msg for msg in sync_logs)

    async def test_retry_after_wait_announced(self, db: CveDatabase, sync_logs: list[str], mock_http: MockHttp) -> None:
        calls = {"n": 0}
        page = nvd_page([], total=0)

        def handler(_request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(429, text="rate limited", headers={"retry-after": "30"})
            return httpx.Response(200, json=page)

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is None
        assert any("server-indicated wait 30.0s (Retry-After)" in msg for msg in sync_logs)

    async def test_quota_reset_announced_with_wall_clock(
        self, db: CveDatabase, sync_logs: list[str], mock_http: MockHttp
    ) -> None:
        calls = {"n": 0}
        page = nvd_page([], total=0)
        reset = int(datetime.now(UTC).timestamp()) + 2700

        def handler(_request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(
                    429,
                    text="rate limited",
                    headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": str(reset)},
                )
            return httpx.Response(200, json=page)

        client = mock_http(handler)
        sync = make_sync(db, client)
        result = await sync.sync("nvd")

        assert result.error is None
        at = datetime.fromtimestamp(reset, UTC).strftime("%H:%M")
        assert any(f"quota resets at {at} UTC — next attempt in 45.0m" in msg for msg in sync_logs)


class TestSleepAndBudgetTail:
    """The two ends of the backoff machinery: the real _sleep await point
    (conftest no-ops it for every other test) and the empty-retry-budget
    tail of fetch_with_backoff."""

    async def test_real_sleep_awaits_asyncio(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # The autouse fixture replaces _sleep with a no-op so retry tests
        # never wait; undo it here to pin the real delay point's contract:
        # zero seconds never reaches asyncio, positive seconds does.
        monkeypatch.undo()
        slept: list[float] = []

        async def fake_sleep(seconds: float) -> None:
            slept.append(seconds)

        monkeypatch.setattr(asyncio, "sleep", fake_sleep)
        await base._sleep(0)
        assert slept == []
        await base._sleep(1.5)
        assert slept == [1.5]

    async def test_empty_retry_budget_raises_without_fetching(self, mock_http: MockHttp) -> None:
        # backoff_max_retries=-1 is only constructible via model_copy (the
        # field is ge=0): it empties the attempt range, so the loop body
        # never runs and the tail raises the sentinel HTTPError.
        feed = ENGINE_CONFIG.cache.sync.model_copy(update={"backoff_max_retries": -1})

        async def sink(_response: httpx.Response) -> None:
            return None

        def handler(_request: httpx.Request) -> httpx.Response:
            raise AssertionError("an empty retry budget must not fetch")

        with pytest.raises(httpx.HTTPError, match="unreachable"):
            await fetch_with_backoff(mock_http(handler), feed, "https://nvd.nist.gov/feeds/x", sink=sink)
