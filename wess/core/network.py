"""Passive network capture during page load.

Records every request/response the browser makes while the target page
loads. Listeners attach to the page *before* ``page.goto()`` so no request
is missed.

Design decisions:
- **Event timing** - ``request`` / ``response`` / ``requestfinished``
  handlers registered before navigation. Playwright fires no
  ``responsefinished`` event (the documented sequence for a successful
  response is ``request`` -> ``response`` -> ``requestfinished``), so the
  completion hook is ``requestfinished``.
- **Body capture** - ``requestfinished`` -> ``response.body()`` -> first
  ``capture_body_preview_bytes`` of the decoded text. Binary responses
  (images, PDFs, ...) are stored as a ``"[binary: N bytes]"`` placeholder
  instead of a decoded preview.
- **Request bodies** - ``requestfinished`` -> ``request.post_data`` -> the
  whole body when it is text and fits ``capture_body_preview_bytes``,
  ``""`` otherwise. Whole-or-nothing: the body consumers parse key/value
  pairs, and a truncated body is either unparseable or a misleading
  partial parse. Binary Content-Types are never captured;
  ``multipart/form-data`` is not one — the envelope is text the body
  parser reads its fields from, and an upload stays out by the size cap.
  Bodies of requests that never complete are invisible (records pair
  requests with responses).
- **Redirect chains** - Playwright fires events for every hop; all hops
  are recorded. Path matching later uses each record's own URL.
- **WebSocket** - out of scope; detected requests are logged at debug level.
- **Memory** - a typical page load (~50-200 requests) fits comfortably in
  a list; no streaming.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from playwright.async_api import Error, Page, Request, Response

from wess.config.engine_models import NetworkEngine
from wess.utils.logging import get_logger

# Playwright's Response is a thin Python wrapper; a private attribute is
# safe to stash the pending record between the response and
# requestfinished callbacks.
_WESS_PENDING = "_wess_pending"

#: One response header entry as returned by ``response.headers_array()``:
#: a ``{name, value}`` pair. The raw list preserves duplicate header names
#: (e.g. a proxy adding its own ``Server`` header after the origin's),
#: which the ``response.headers`` dict form merges into one value.
Header = dict[str, str]

log = get_logger("network")


@dataclass
class NetworkRecord:
    """One captured request/response pair."""

    request_id: str
    method: str
    url: str
    resource_type: str  # "document" | "script" | "stylesheet" | "xhr" | "fetch" | ...
    request_headers: dict[str, str]
    request_body_preview: str  # whole body or "" (binary/oversized) — text only
    response_status: int
    response_headers: dict[str, str]
    response_header_list: list[Header]
    response_body_preview: str  # <= capture_body_preview_bytes, text only
    timestamp_ms: float
    initiator_type: str  # "parser" | "script" | "other"


@dataclass
class _PendingRequest:
    """Mutable state accumulated between the ``request`` and ``requestfinished`` events."""

    request_id: str
    method: str
    url: str
    resource_type: str
    request_headers: dict[str, str]
    timestamp_ms: float
    initiator_type: str
    response_status: int = 0
    response_headers: dict[str, str] = field(default_factory=dict)
    response_header_list: list[Header] = field(default_factory=list)
    response_body_preview: str = ""


#: Content types that are never meaningful as a text preview live in the
#: engine config (``network.binary_content_type_prefixes`` /
#: ``binary_content_type_exact``) and are injected into the interceptor.


def _is_binary(content_type: str, prefixes: tuple[str, ...], exact: frozenset[str]) -> bool:
    """True when *content_type* names a binary response (prefix or exact match)."""
    ct = content_type.lower().split(";", 1)[0].strip()
    return ct.startswith(prefixes) or ct in exact


class NetworkInterceptor:
    """Captures network traffic on a Playwright page.

    Attach before ``page.goto()``; read ``records`` after the page has
    settled.
    """

    def __init__(self, network: NetworkEngine) -> None:
        self.records: list[NetworkRecord] = []
        self._network = network
        #: Binary content-type gating (injected from the engine config).
        self._binary_prefixes = tuple(network.binary_content_type_prefixes)
        self._binary_exact = frozenset(network.binary_content_type_exact)
        # URL -> pending requests still awaiting their requestfinished event.
        self._pending: dict[str, list[_PendingRequest]] = {}
        self._next_id = 0

    # -- attachment ----------------------------------------------------------

    def attach(self, page: Page) -> None:
        """Register the event handlers. Must be called before ``page.goto()``.

        Handlers are registered on the *page*, not ``page.main_frame``:
        Playwright's ``Frame.on`` overloads do not accept these event
        names at runtime (the call is silently dropped), while
        ``Page.on`` accepts them and fires for the page's whole traffic —
        every frame's requests included (probed: a cross-origin iframe's
        document and its fetches are captured too).
        """
        page.on("request", self._on_request)
        page.on("response", self._on_response)
        page.on("requestfinished", self._on_request_finished)
        log.debug("network interceptor attached")

    # -- event handlers ------------------------------------------------------

    def _on_request(self, request: Request) -> None:
        if request.resource_type == "websocket":
            log.debug("websocket request (out of scope): %s", request.url)
            return
        self._next_id += 1
        pending = _PendingRequest(
            request_id=f"req-{self._next_id:04d}",
            method=request.method,
            url=request.url,
            resource_type=request.resource_type,
            request_headers=dict(request.headers),
            timestamp_ms=time.monotonic() * 1000,
            initiator_type="other",
        )
        self._pending.setdefault(request.url, []).append(pending)

    def _on_response(self, response: Response) -> None:
        pending = self._pop_pending(response.request.url)
        if pending is None:
            return
        pending.response_status = response.status
        pending.response_headers = dict(response.headers)
        # Stash the pending record on the response object so the
        # requestfinished handler (a different callback) can retrieve it.
        # The raw header list (with duplicates preserved) is captured
        # there, because the dict form merges duplicate header names.
        setattr(response, _WESS_PENDING, pending)

    async def _on_request_finished(self, request: Request) -> None:
        """Completion hook: pair the finished request with its response.

        Playwright fires ``requestfinished`` after the response body has
        been downloaded; ``request.response()`` then resolves to the
        Response object the ``response`` event stashed the pending record
        on, so no cross-callback state is lost.
        """
        response = await request.response()
        if response is None:
            return
        pending = getattr(response, _WESS_PENDING, None)
        if pending is None:
            return
        try:
            pending.response_header_list = [{"name": h["name"], "value": h["value"]} for h in await response.headers_array()]
        except Error:
            # headers_array() can fail if the response was closed early;
            # the dict form is still available.
            pending.response_header_list = [{"name": k, "value": v} for k, v in pending.response_headers.items()]
        pending.response_body_preview = await self._capture_body(response)
        self.records.append(
            NetworkRecord(
                request_id=pending.request_id,
                method=pending.method,
                url=pending.url,
                resource_type=pending.resource_type,
                request_headers=pending.request_headers,
                request_body_preview=self._capture_request_body(request),
                response_status=pending.response_status,
                response_headers=pending.response_headers,
                response_header_list=pending.response_header_list,
                response_body_preview=pending.response_body_preview,
                timestamp_ms=pending.timestamp_ms,
                initiator_type=pending.initiator_type,
            )
        )

    # -- body capture --------------------------------------------------------

    async def _capture_body(self, response: Response) -> str:
        """Return the body preview: first N characters of the decoded text, or a binary placeholder."""
        limit = self._network.capture_body_preview_bytes
        content_type = response.headers.get("content-type", "")
        try:
            body = await response.body()
        except Error as e:
            log.debug("body capture failed for %s: %s", response.request.url, e)
            return ""
        if _is_binary(content_type, self._binary_prefixes, self._binary_exact):
            return f"[binary: {len(body)} bytes]"
        return body.decode("utf-8", errors="replace")[:limit]

    def _capture_request_body(self, request: Request) -> str:
        """The request body preview: the whole body, or ``""`` when it is
        not capturable.

        Whole-or-nothing by design: the body consumers parse key/value
        pairs (the IDOR pass reads JSON, form-encoded and multipart
        bodies), and a truncated body is either unparseable or a
        misleading partial parse.  Gated like the response side — binary
        Content-Types never become text — plus a size gate at the capture
        cap: a body over ``capture_body_preview_bytes``, whether declared
        by ``Content-Length`` or measured after the fact, is not captured.
        ``multipart/form-data`` is captured: the envelope is text the body
        parser reads its fields from, a file upload stays out by the size
        gate, and binary part content decodes to replacement characters
        that match no secret pattern.
        """
        limit = self._network.capture_body_preview_bytes
        content_type = request.headers.get("content-type", "")
        if _is_binary(content_type, self._binary_prefixes, self._binary_exact):
            return ""
        declared = request.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > limit:
            log.debug("request body over the capture cap, not captured: %s", request.url)
            return ""
        body = request.post_data
        if not body or len(body) > limit:
            return ""
        return body

    # -- helpers ---------------------------------------------------------------

    def _pop_pending(self, url: str) -> _PendingRequest | None:
        """Pop the oldest pending request for *url* (FIFO per URL)."""
        queue = self._pending.get(url)
        if not queue:
            return None
        pending = queue.pop(0)
        if not queue:
            del self._pending[url]
        return pending


__all__ = ["NetworkInterceptor", "NetworkRecord"]
