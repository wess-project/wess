"""Unit tests for the network interceptor (core/network.py) with a mocked Playwright page.

No browser is launched: the page is a MagicMock (Playwright's Page.on is
synchronous; an AsyncMock would hand back unawaited coroutines) and the request/response
objects are SimpleNamespace stand-ins carrying only the attributes the
interceptor reads.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from playwright.async_api import Error

from wess.config.engine_models import NetworkEngine
from wess.config.loading import load_engine_config
from wess.core.network import NetworkInterceptor, NetworkRecord, _is_binary

#: Shipped engine network lists; the interceptor and _is_binary tests inject them.
_NETWORK_ENGINE = load_engine_config().network
_BINARY_PREFIXES = tuple(_NETWORK_ENGINE.binary_content_type_prefixes)
_BINARY_EXACT = frozenset(_NETWORK_ENGINE.binary_content_type_exact)


def make_config(**overrides: Any) -> NetworkEngine:
    """The shipped engine network config with the small values these tests pin layered on top."""
    fixture: dict[str, Any] = {
        "fingerprint_headers": ["Server"],
        "suspicious_paths": ["/wp-admin"],
        "capture_body_preview_bytes": 64,
    }
    return NetworkEngine(**{**_NETWORK_ENGINE.model_dump(), **fixture, **overrides})


def make_request(
    url: str = "http://example.com/",
    method: str = "GET",
    resource_type: str = "document",
    post_data: str | None = None,
    headers: dict[str, str] | None = None,
) -> Any:
    return SimpleNamespace(
        url=url,
        method=method,
        resource_type=resource_type,
        headers=headers if headers is not None else {"user-agent": "test"},
        initiator="parser",
        post_data=post_data,
        response=AsyncMock(return_value=None),
    )


def make_response(request: Any, status: int = 200, headers: dict[str, str] | None = None, body: bytes = b"hello") -> Any:
    h = headers or {"content-type": "text/html"}
    return SimpleNamespace(
        request=request,
        status=status,
        headers=h,
        headers_array=AsyncMock(return_value=[{"name": k, "value": v} for k, v in h.items()]),
        body=AsyncMock(return_value=body),
    )


async def _drive(interceptor: NetworkInterceptor, request: Any, response: Any) -> None:
    """Simulate the Playwright event sequence for one request/response pair."""
    interceptor._on_request(request)
    interceptor._on_response(response)
    request.response = AsyncMock(return_value=response)
    await interceptor._on_request_finished(request)


class TestUnpairedAndDegradedResponses:
    """Events that arrive without their partner, and a response whose
    headers_array raises: the interceptor records nothing rather than
    guessing or crashing mid-capture."""

    def test_response_for_unseen_request_is_ignored(self) -> None:
        interceptor = NetworkInterceptor(make_config())
        request = make_request("http://example.com/unseen")
        interceptor._on_response(make_response(request))
        assert interceptor._pending == {}

    async def test_finished_request_without_stashed_pending_records_nothing(self) -> None:
        interceptor = NetworkInterceptor(make_config())
        request = make_request("http://example.com/unpaired")
        # request_finished fires for a response that never passed through
        # _on_response (an abandoned redirect pair): with no stashed pending
        # entry the record is dropped, never half-built.
        request.response = AsyncMock(return_value=make_response(request))
        await interceptor._on_request_finished(request)
        assert interceptor.records == []

    def test_pop_pending_unknown_url_returns_none(self) -> None:
        interceptor = NetworkInterceptor(make_config())
        assert interceptor._pop_pending("http://example.com/never-seen") is None

    async def test_headers_array_failure_falls_back_to_header_dict(self) -> None:
        interceptor = NetworkInterceptor(make_config())
        request = make_request("http://example.com/fallback")
        response = make_response(request, headers={"content-type": "text/html", "server": "nginx"})
        response.headers_array = AsyncMock(side_effect=Error("Response body is already consumed"))
        await _drive(interceptor, request, response)
        assert interceptor.records[0].response_header_list == [
            {"name": "content-type", "value": "text/html"},
            {"name": "server", "value": "nginx"},
        ]


class TestAttach:
    async def test_registers_all_three_handlers(self) -> None:
        page = MagicMock()
        interceptor = NetworkInterceptor(make_config())
        interceptor.attach(page)
        page.on.assert_any_call("request", interceptor._on_request)
        page.on.assert_any_call("response", interceptor._on_response)
        page.on.assert_any_call("requestfinished", interceptor._on_request_finished)
        assert page.on.call_count == 3


class TestEventCapture:
    async def test_single_request_produces_record(self) -> None:
        page = MagicMock()
        interceptor = NetworkInterceptor(make_config())
        interceptor.attach(page)

        request = make_request(url="http://example.com/index.html")
        response = make_response(request, status=200, body=b"<html>hi</html>")
        await _drive(interceptor, request, response)

        assert len(interceptor.records) == 1
        record = interceptor.records[0]
        assert isinstance(record, NetworkRecord)
        assert record.request_id == "req-0001"
        assert record.method == "GET"
        assert record.url == "http://example.com/index.html"
        assert record.resource_type == "document"
        assert record.request_headers == {"user-agent": "test"}
        assert record.response_status == 200
        assert record.response_headers["content-type"] == "text/html"
        assert record.response_body_preview == "<html>hi</html>"
        assert record.timestamp_ms > 0
        assert record.initiator_type == "other"

    async def test_redirect_chain_records_each_hop(self) -> None:
        # A 302 -> 200 chain: Playwright fires the events per hop (each hop is
        # its own request with its own URL) and pending state is keyed by URL,
        # so every hop lands as its own record — none skipped, none merged.
        page = MagicMock()
        interceptor = NetworkInterceptor(make_config())
        interceptor.attach(page)

        source = make_request(url="http://example.com/redirect")
        hop = make_response(source, status=302, headers={"content-type": "text/html", "location": "/target"})
        await _drive(interceptor, source, hop)

        target = make_request(url="http://example.com/target")
        final = make_response(target, status=200, body=b"<html>landed</html>")
        await _drive(interceptor, target, final)

        assert [(r.url, r.response_status) for r in interceptor.records] == [
            ("http://example.com/redirect", 302),
            ("http://example.com/target", 200),
        ]
        assert [r.request_id for r in interceptor.records] == ["req-0001", "req-0002"]
        assert interceptor.records[0].response_headers["location"] == "/target"
        assert interceptor.records[1].response_body_preview == "<html>landed</html>"

    async def test_multiple_requests_keep_order(self) -> None:
        page = MagicMock()
        interceptor = NetworkInterceptor(make_config())
        interceptor.attach(page)

        for i in range(3):
            request = make_request(url=f"http://example.com/{i}.js", resource_type="script")
            response = make_response(request, body=b"var x=1;")
            await _drive(interceptor, request, response)

        assert [r.request_id for r in interceptor.records] == ["req-0001", "req-0002", "req-0003"]
        assert [r.resource_type for r in interceptor.records] == ["script", "script", "script"]

    async def test_concurrent_requests_same_url(self) -> None:
        # Two in-flight requests to the same URL (e.g. cache-busting query
        # strings produce different URLs, but retries share one): the
        # requestfinished events must pair up FIFO.
        page = MagicMock()
        interceptor = NetworkInterceptor(make_config())
        interceptor.attach(page)

        r1 = make_request(url="http://example.com/data")
        r2 = make_request(url="http://example.com/data")
        resp1 = make_response(r1, body=b"first")
        resp2 = make_response(r2, body=b"second")
        interceptor._on_request(r1)
        interceptor._on_request(r2)
        interceptor._on_response(resp1)
        interceptor._on_response(resp2)
        r1.response = AsyncMock(return_value=resp1)
        r2.response = AsyncMock(return_value=resp2)
        await interceptor._on_request_finished(r1)
        await interceptor._on_request_finished(r2)

        assert [r.response_body_preview for r in interceptor.records] == ["first", "second"]
        assert [r.request_id for r in interceptor.records] == ["req-0001", "req-0002"]

    async def test_websocket_requests_are_skipped(self) -> None:
        page = MagicMock()
        interceptor = NetworkInterceptor(make_config())
        interceptor.attach(page)

        request = make_request(url="ws://example.com/socket", resource_type="websocket")
        interceptor._on_request(request)
        assert interceptor.records == []
        assert interceptor._pending == {}

    async def test_response_without_request_is_ignored(self) -> None:
        page = MagicMock()
        interceptor = NetworkInterceptor(make_config())
        interceptor.attach(page)

        request = make_request(url="http://example.com/missing")
        response = make_response(request)
        # requestfinished without a preceding request event: the response
        # carries no stashed pending record, so nothing is recorded.
        request.response = AsyncMock(return_value=response)
        await interceptor._on_request_finished(request)
        assert interceptor.records == []

    async def test_request_finished_without_response_is_ignored(self) -> None:
        page = MagicMock()
        interceptor = NetworkInterceptor(make_config())
        interceptor.attach(page)

        request = make_request(url="http://example.com/noserver")
        # requestfinished fires but the request has no response (e.g. it
        # was aborted): nothing is recorded.
        request.response = AsyncMock(return_value=None)
        await interceptor._on_request_finished(request)
        assert interceptor.records == []


class TestBodyCapture:
    async def test_text_body_truncated_to_limit(self) -> None:
        page = MagicMock()
        interceptor = NetworkInterceptor(make_config(capture_body_preview_bytes=8))
        interceptor.attach(page)

        request = make_request()
        response = make_response(request, body=b"0123456789abcdef")
        await _drive(interceptor, request, response)

        assert interceptor.records[0].response_body_preview == "01234567"

    async def test_binary_body_gets_placeholder(self) -> None:
        page = MagicMock()
        interceptor = NetworkInterceptor(make_config())
        interceptor.attach(page)

        request = make_request(url="http://example.com/logo.png", resource_type="image")
        response = make_response(request, headers={"content-type": "image/png"}, body=b"\x89PNG" + b"\x00" * 100)
        await _drive(interceptor, request, response)

        assert interceptor.records[0].response_body_preview == "[binary: 104 bytes]"

    async def test_binary_placeholder_for_pdf(self) -> None:
        page = MagicMock()
        interceptor = NetworkInterceptor(make_config())
        interceptor.attach(page)

        request = make_request(url="http://example.com/doc.pdf")
        response = make_response(request, headers={"content-type": "application/pdf"}, body=b"%PDF-1.4")
        await _drive(interceptor, request, response)

        assert interceptor.records[0].response_body_preview == "[binary: 8 bytes]"

    async def test_body_fetch_failure_yields_empty_preview(self) -> None:
        page = MagicMock()
        interceptor = NetworkInterceptor(make_config())
        interceptor.attach(page)

        request = make_request()
        response = make_response(request)
        response.body = AsyncMock(side_effect=Error("stream closed"))
        await _drive(interceptor, request, response)

        assert interceptor.records[0].response_body_preview == ""

    async def test_non_utf8_body_decoded_with_replacement(self) -> None:
        page = MagicMock()
        interceptor = NetworkInterceptor(make_config())
        interceptor.attach(page)

        request = make_request()
        response = make_response(request, body=b"\xff\xfe invalid")
        await _drive(interceptor, request, response)

        assert "\ufffd" in interceptor.records[0].response_body_preview


class TestRequestBodyCapture:
    """Request-body capture: the whole text body when it fits the cap,
    nothing when it is binary, a file upload, or oversized."""

    async def _capture(self, request: Any) -> str:
        """Drive one request/response pair; return the captured body preview."""
        interceptor = NetworkInterceptor(make_config())
        response = make_response(request, status=200, body=b"{}")
        await _drive(interceptor, request, response)
        return interceptor.records[0].request_body_preview

    async def test_text_body_captured_whole(self) -> None:
        body = '{"invoice_id": 42}'
        request = make_request(
            url="http://example.com/api/invoices",
            method="POST",
            post_data=body,
            headers={"content-type": "application/json", "content-length": str(len(body))},
        )
        assert await self._capture(request) == body

    async def test_body_at_limit_is_captured(self) -> None:
        # make_config pins capture_body_preview_bytes at 64: the boundary
        # between captured and skipped.
        request = make_request(method="POST", post_data="x" * 64, headers={"content-type": "text/plain"})
        assert await self._capture(request) == "x" * 64

    async def test_body_over_declared_limit_is_skipped(self) -> None:
        request = make_request(
            method="POST",
            post_data='{"invoice_id": 42}',
            headers={"content-type": "application/json", "content-length": "99999"},
        )
        assert await self._capture(request) == ""

    async def test_body_over_measured_limit_is_skipped(self) -> None:
        # No Content-Length (chunked): the measured body decides.
        request = make_request(method="POST", post_data="x" * 65, headers={"content-type": "text/plain"})
        assert await self._capture(request) == ""

    async def test_binary_body_is_skipped(self) -> None:
        request = make_request(method="POST", post_data="binary-ish", headers={"content-type": "application/pdf"})
        assert await self._capture(request) == ""

    async def test_multipart_body_is_captured(self) -> None:
        # multipart/form-data is text the body parser reads its fields
        # from — not gated; an upload stays out by the size cap instead.
        body = '--x\r\nContent-Disposition: form-data; name="f"\r\n\r\nv\r\n--x--\r\n'
        request = make_request(
            method="POST",
            post_data=body,
            headers={"content-type": "multipart/form-data; boundary=x"},
        )
        assert await self._capture(request) == body

    async def test_bodyless_request_has_empty_preview(self) -> None:
        assert await self._capture(make_request()) == ""

    async def test_empty_body_is_skipped(self) -> None:
        request = make_request(method="POST", post_data="", headers={"content-type": "text/plain"})
        assert await self._capture(request) == ""


class TestIsBinary:
    @pytest.mark.parametrize(
        "content_type",
        [
            "image/png",
            "image/jpeg; charset=binary",
            "video/mp4",
            "audio/ogg",
            "application/octet-stream",
            "font/woff2",
            "application/pdf",
            "application/zip",
            "application/wasm",
        ],
    )
    def test_binary_types(self, content_type: str) -> None:
        assert _is_binary(content_type, _BINARY_PREFIXES, _BINARY_EXACT)

    @pytest.mark.parametrize(
        "content_type",
        [
            "text/html",
            "text/html; charset=utf-8",
            "application/json",
            "text/plain",
            "",
        ],
    )
    def test_text_types(self, content_type: str) -> None:
        assert not _is_binary(content_type, _BINARY_PREFIXES, _BINARY_EXACT)
