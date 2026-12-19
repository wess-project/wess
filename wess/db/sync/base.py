"""The CVE feed sync engine: NVD + GitHub Advisory + OSV → local SQLite cache.

All network access goes through ``httpx.AsyncClient`` so tests can substitute
a ``MockTransport``.  Endpoints, page sizes, inter-page delays and the two
retry schedules are configuration, not code: they are declared by
:class:`wess.config.engine_models.SyncFeedSettings` and their shipped values are
written down only in ``wess/config/engine/cache.yaml`` under ``cache.sync``.

Rate limits are enforced client-side by the configured inter-page delays;
rate-limit and server-side responses (429, any 5xx, and GitHub's 403 that
carries an exhausted-quota signal) trigger exponential backoff
(``backoff_base_seconds`` doubling, up to ``backoff_max_retries`` retries),
yielding to a server-indicated wait (``Retry-After`` / ``x-ratelimit-reset``)
when the feed sends one.  Each wait — the schedule value, a server-indicated
one, or a quota-reset wall-clock time — is announced on the console before
the retry sleeps; when the retries are exhausted the source is aborted with
an error in :class:`SyncResult`.

NVD and GitHub Advisory are paged REST APIs; OSV distributes per-ecosystem
ZIP dumps on a public bucket — one dump is one sync page.

With ``source="all"`` the three feeds run concurrently: each keeps its own
rate-limit budget and checkpoint row, every database write serializes on the
single connection, and the run takes as long as its slowest feed rather than
the sum of the three.

Transient connection failures (connection errors, timeouts) are retried per
page on a gentler schedule (``retry_base_delay_seconds`` doubling, up to
``retry_max`` retries).  When the retries are exhausted the source is aborted
with a descriptive error in :class:`SyncResult` and the failure is logged at
WARNING level with the failing URL, the HTTP status (if any), and the
underlying exception — the per-page checkpoint then lets the next run resume
from the last successfully written page.

This module holds the engine: the :class:`CveSync` orchestration (the feed
loops, the backoff helpers, the checkpoint/resume protocol) and the shared
result shapes.  The feed payload mappers live beside their feed
(:mod:`wess.db.sync.nvd`, :mod:`wess.db.sync.github`, :mod:`wess.db.sync.osv`)
and the shared parsing helpers in :mod:`wess.db.sync.parsing`;
:mod:`wess.db.sync` re-exports the public surface.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import re
import sqlite3
import tempfile
import zipfile
import zlib
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, Protocol
from urllib.parse import quote

import httpx

from wess.config.engine_models import SyncEngine, SyncFeedSettings
from wess.db.models import CveDatabase, CveRow
from wess.db.sync.github import map_github_advisory
from wess.db.sync.nvd import map_nvd_vuln
from wess.db.sync.osv import map_osv_vuln
from wess.db.sync.parsing import parse_link_next

log = logging.getLogger("wess.db.sync")


class ProgressCallback(Protocol):
    """The progress callback the sync hands to its caller.

    Invoked once per page: ``source`` names the feed, ``page`` the page
    number, ``total`` the feed-reported total (NVD: the CVE count; OSV:
    the ecosystem/page count; ``None`` for GitHub Advisory), and ``done``
    — always passed as a keyword — flips once the page is upserted.
    """

    def __call__(self, source: str, page: int, total: int | None, *, done: bool) -> None: ...


_RETRYABLE_STATUS = frozenset(range(500, 600))


def _is_rate_limited(resp: httpx.Response) -> bool:
    """Whether *resp* signals a rate limit worth retrying.

    429 and any 5xx always are.  GitHub additionally signals an exhausted
    primary rate limit with a 403 carrying ``x-ratelimit-remaining: 0``
    (and secondary limits may carry ``Retry-After``); a 403 without such
    a signal is a ban or block, which stays fatal — hammering it risks
    deepening the ban.
    """
    if resp.status_code == 429 or resp.status_code in _RETRYABLE_STATUS:
        return True
    return resp.status_code == 403 and (resp.headers.get("x-ratelimit-remaining") == "0" or "retry-after" in resp.headers)


def _indicated_wait(resp: httpx.Response) -> tuple[float, str] | None:
    """The wait the feed itself prescribes before the next attempt.

    Returns ``(seconds, log_clause)`` or None when no usable header is
    present.  GitHub: on an exhausted quota (``x-ratelimit-remaining: 0``)
    do not retry before ``x-ratelimit-reset`` (UTC epoch seconds); on a
    secondary limit do not retry before ``Retry-After`` (delta seconds).
    When both are present the later of the two wins; the clause renders the
    wait for the console (quota-reset wall-clock time, or the header name).
    Unparseable headers fall through to the caller's exponential schedule.
    """
    candidates: list[tuple[float, str, float | None]] = []
    if resp.headers.get("x-ratelimit-remaining") == "0":
        reset = resp.headers.get("x-ratelimit-reset")
        if reset is not None:
            with contextlib.suppress(ValueError):
                reset_epoch = float(reset)
                delta = max(0.0, reset_epoch - datetime.now(UTC).timestamp())
                candidates.append((delta, "x-ratelimit-reset", reset_epoch))
    retry_after = resp.headers.get("retry-after")
    if retry_after is not None:
        with contextlib.suppress(ValueError):
            candidates.append((max(0.0, float(retry_after)), "Retry-After", None))
    if not candidates:
        return None
    seconds, header, reset_at = max(candidates, key=lambda c: c[0])
    if reset_at is not None:
        at = datetime.fromtimestamp(reset_at, UTC)
        return seconds, f"quota resets at {at:%H:%M} UTC — next attempt in {_humanize_wait(seconds)}"
    return seconds, f"server-indicated wait {_humanize_wait(seconds)} ({header})"


def _humanize_wait(seconds: float) -> str:
    """Render a wait for the console: seconds under 90, minutes under 90 min, hours beyond."""
    if seconds < 90:
        return f"{seconds:.1f}s"
    if seconds < 5400:
        return f"{seconds / 60:.1f}m"
    return f"{seconds / 3600:.1f}h"


SyncSource = Literal["nvd", "github-advisory", "osv", "all"]

#: Feed order for ``source="all"``: the feeds fan out concurrently, results
#: aggregate in this order regardless of completion order, and it is the
#: same order in which :meth:`CveDatabase.upsert_cves` accumulates
#: ``source`` tokens.  Callers that walk the feeds (the CLI's resume
#: preview) iterate this tuple instead of re-typing it.
SYNC_ORDER = ("nvd", "github-advisory", "osv")

#: OSV ecosystem dumps are upserted in chunks of this many rows.  One dump
#: can hold hundreds of thousands of records; a single transaction over all
#: of them holds the cache DB's write lock for seconds to minutes (and an
#: abort would roll back a journal of the same size).  Chunking bounds each
#: write transaction; the resume checkpoint stays per-ecosystem, so a crash
#: mid-dump still re-downloads that dump.
OSV_UPSERT_CHUNK_ROWS = 5000


async def _sleep(seconds: float) -> None:
    """The single await point for feed rate-limit/backoff delays.

    Tests no-op this (``tests/conftest.py``) so paging and backoff paths can
    be exercised without real delays; production always sleeps.
    """
    if seconds > 0:
        await asyncio.sleep(seconds)


@dataclass
class SyncResult:
    """Outcome of one or more source syncs."""

    source: str
    fetched: int = 0
    inserted: int = 0
    updated: int = 0
    error: str | None = None
    pages: int = 0
    rows: list[CveRow] = field(default_factory=list, repr=False)


async def _json_body(resp: httpx.Response) -> Any:
    """Sink for :func:`fetch_with_backoff`: the parsed JSON body.

    :meth:`CveSync._fetch` requests every response via ``client.stream``,
    so a live transport delivers it unread — a buffered sink must ``aread()``
    it before ``.json()`` (which raises ``ResponseNotRead`` otherwise).
    ``aread()`` is a no-op once the body is loaded (``httpx.MockTransport``
    preloads ``content=``/``json=``/``text=`` responses in its constructor).
    """
    await resp.aread()
    return resp.json()


async def _json_and_link(resp: httpx.Response) -> tuple[Any, str]:
    """Sink for :func:`fetch_with_backoff`: GitHub's paged JSON body plus the
    raw ``Link`` header (its pagination token).  Reads the streamed body
    first, like :func:`_json_body`."""
    await resp.aread()
    return resp.json(), resp.headers.get("Link", "")


async def _ecosystem_lines(resp: httpx.Response) -> list[str]:
    """Sink for :func:`fetch_with_backoff`: the OSV ecosystem listing, with
    blank lines dropped and the result sorted so page numbering — and the
    resume checkpoint — is deterministic across runs.  Reads the streamed
    body first, like :func:`_json_body`."""
    await resp.aread()
    return sorted(name.strip() for name in resp.text.splitlines() if name.strip())


def _stream_to(dest: Path) -> Callable[[httpx.Response], Awaitable[None]]:
    """Sink factory for :meth:`CveSync._fetch`: stream the response body
    into *dest*, truncating it on every attempt."""

    async def sink(resp: httpx.Response) -> None:
        with dest.open("wb") as fh:
            async for chunk in resp.aiter_bytes():
                fh.write(chunk)

    return sink


def _page_failure(source: str, page: int, exc: Exception) -> str:
    """Log a page-level feed failure and return its ``SyncResult.error`` message.

    One copy for the three feeds: the HTTP status suffix (when the failure
    carries one), the failing page — or, for *page* 0, the pre-page phase
    (OSV's ecosystem list) — and the resume hint.
    """
    status = ""
    if isinstance(exc, httpx.HTTPStatusError):
        status = f" (HTTP {exc.response.status_code})"
    where = f"page {page}" if page > 0 else "the ecosystem list"
    log.warning(
        "%s sync error on %s%s: %s: %s — re-run `wess sync-cache` to resume from the last checkpoint",
        source,
        where,
        status,
        type(exc).__name__,
        exc,
    )
    return f"{source} sync failed on {where}{status}: {exc}"


async def fetch_with_backoff[T](
    client: httpx.AsyncClient,
    feed: SyncFeedSettings,
    url: str,
    *,
    method: str = "GET",
    params: dict[str, str | int] | None = None,
    headers: dict[str, str] | None = None,
    json_body: Any = None,
    sink: Callable[[httpx.Response], Awaitable[T]],
) -> T:
    """Request *url* with the feeds' backoff/retry schedule; *sink* consumes the response.

    The one fetch path for every feed call — ``wess sync-cache`` and the
    online scan lookups (:mod:`wess.db.online`) alike: the caller's *sink*
    — the parsed JSON body, the body plus GitHub's ``Link`` header, the
    ecosystem listing, or a chunk-stream to disk (the OSV dump sizes,
    hundreds of megabytes, never sit in memory) — runs inside the
    attempt loop on the successful response, and its result is
    returned.  Streaming inside the loop is what lets one schedule
    cover both the buffered and the streamed bodies.  Every response
    therefore arrives unread (as a live transport delivers it): the
    buffered sinks (:func:`_json_body`, :func:`_json_and_link`,
    :func:`_ecosystem_lines`) ``aread()`` it themselves, while
    :func:`_stream_to` consumes it chunk by chunk and never buffers.

    Rate-limit and server-side responses (429, any 5xx, and GitHub's
    403 carrying an exhausted-quota signal) are retried with exponential
    backoff (base ``backoff_base_seconds`` seconds, up to
    ``backoff_max_retries`` retries), yielding to a server-indicated
    wait (``Retry-After`` / ``x-ratelimit-reset``) when present.
    Connection errors and timeouts are retried with a gentler schedule
    (base ``retry_base_delay_seconds`` seconds, up to ``retry_max``
    retries).
    When the retries are exhausted the last error is re-raised; the
    caller logs it with full context (URL, status, exception).
    """
    backoff_delay = feed.backoff_base_seconds
    retry_delay = feed.retry_base_delay_seconds
    last_error: Exception | None = None
    for attempt in range(feed.backoff_max_retries + 1):
        try:
            async with client.stream(method, url, params=params, headers=headers, json=json_body) as resp:
                if _is_rate_limited(resp):
                    last_error = httpx.HTTPStatusError(f"HTTP {resp.status_code}", request=resp.request, response=resp)
                    if attempt >= feed.backoff_max_retries:
                        break
                    indicated = _indicated_wait(resp)
                    if indicated is None:
                        wait = backoff_delay
                        backoff_delay *= 2
                        note = f"backing off {_humanize_wait(wait)}"
                    else:
                        wait, note = indicated
                    log.warning(
                        "HTTP %d from %s (attempt %d/%d); %s",
                        resp.status_code,
                        url,
                        attempt + 1,
                        feed.backoff_max_retries,
                        note,
                    )
                    await _sleep(wait)
                    continue
                resp.raise_for_status()
                return await sink(resp)
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout, httpx.PoolTimeout) as exc:
            last_error = exc
            if attempt >= feed.retry_max:
                raise
            log.warning(
                "connection error for %s (attempt %d/%d): %s; retrying in %.1fs",
                url,
                attempt + 1,
                feed.retry_max,
                exc,
                retry_delay,
            )
            await _sleep(retry_delay)
            retry_delay *= 2
            continue
    if last_error is not None:
        raise last_error
    raise httpx.HTTPError("unreachable")


class CveSync:
    """Fetches CVE data from remote feeds and upserts it into a :class:`CveDatabase`."""

    def __init__(
        self,
        db: CveDatabase,
        *,
        api_key: str | None,
        timeout: float,
        feed: SyncFeedSettings,
        sync_engine: SyncEngine,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        """Every knob is explicit; there is no silent read of the default config.

        ``wess sync-cache`` hands over the values from its
        :class:`wess.config.engine_models.EngineConfig`: the cache location and feed
        settings (``engine.cache.*``) and the reference cap (``engine.sync``);
        library callers get the same values the same way — load the tree once
        (:func:`wess.config.loading.load_engine_config`) and pass the sections
        through.
        """
        self._db = db
        self._external_client = client
        self._feed = feed
        self._max_feed_references = sync_engine.max_feed_references
        self._api_key = api_key
        self._timeout = timeout

    async def sync(
        self,
        source: SyncSource,
        *,
        progress: ProgressCallback | None = None,
        resume: bool = True,
    ) -> SyncResult:
        """Sync one or all sources.  *progress* is an optional
        :class:`ProgressCallback` used for CLI output.  It is invoked once
        per page: with ``done=False`` before the page is downloaded and
        with ``done=True`` after the page has been fetched and upserted.
        For OSV a page is one ecosystem dump.

        With *source* ``"all"`` the feeds fan out concurrently: their rate
        limits, checkpoints and upserts are independent, so the run takes as
        long as its slowest feed rather than the sum of the three.  Results
        aggregate in :data:`SYNC_ORDER` regardless of completion order; a
        source that exhausts its retries — or crashes unexpectedly — reports
        its error there while the other feeds still finish.

        When *resume* is true, a checkpoint stored by a previously
        interrupted run (see :meth:`CveDatabase.get_resume_point`) is
        honored and the run continues from the last successfully
        downloaded page.  ``resume=False`` starts every source from the
        first page, clears any stored checkpoint, and — for NVD — ignores
        the stored last-modified bound, so the pass covers the whole
        corpus instead of the incremental window.
        """
        client = self._external_client or httpx.AsyncClient(timeout=self._timeout)
        try:
            names = [name for name in SYNC_ORDER if source in (name, "all")]
            results: list[SyncResult | BaseException] = await asyncio.gather(
                *(self._sync_source(client, name, progress, resume=resume) for name in names),
                return_exceptions=True,
            )
            combined = SyncResult(source=source)
            for name, result in zip(names, results, strict=True):
                if isinstance(result, BaseException):
                    log.error("%s sync crashed", name, exc_info=result)
                    message: str | None = f"{name} sync crashed: {result!r}"
                else:
                    combined.fetched += result.fetched
                    combined.inserted += result.inserted
                    combined.updated += result.updated
                    combined.pages += result.pages
                    combined.rows.extend(result.rows)
                    message = result.error
                if combined.error is None:
                    combined.error = message
            return combined
        finally:
            if self._external_client is None:
                await client.aclose()

    def describe_resume(self, source: str, *, resume: bool) -> str | None:
        """The ready-to-print resume line for *source*, or ``None``.

        The checkpoint encoding is the sync layer's own knowledge — what a
        stored resume point means for this feed, and how it maps to a page
        number — so callers print this line verbatim instead of re-deriving
        it from :meth:`CveDatabase.get_resume_point`.  A fresh run
        (*resume* false) has no line: the engine clears every stored
        checkpoint.  An NVD checkpoint belongs to the full pass that wrote
        it; when the stored sync state carries a last-modified filter the
        engine discards the checkpoint, and so does this.
        """
        if not resume:
            return None
        if source == "nvd":
            state = self._db.get_sync_state("nvd")
            if state and state[1]:
                return None  # incremental pass: the engine discards the checkpoint
            point = self._db.get_resume_point("nvd")
            if point is None or point[0] is None:
                return None
            start_index = point[0]
            page = start_index // self._feed.nvd.page_size + 1
            return f"resuming nvd from startIndex={start_index} (page {page})"
        if source == "github-advisory":
            point = self._db.get_resume_point("github-advisory")
            if point is None or not point[1]:
                return None
            return "resuming github-advisory from stored cursor"
        if source == "osv":
            point = self._db.get_resume_point("osv")
            if point is None or point[0] is None:
                return None
            return f"resuming osv from ecosystem {point[0] + 1}"
        return None

    async def _sync_source(
        self, client: httpx.AsyncClient, name: str, progress: ProgressCallback | None, *, resume: bool
    ) -> SyncResult:
        """Run one named feed — the dispatcher :meth:`sync` fans out over."""
        if name == "nvd":
            return await self._sync_nvd(client, progress, resume=resume)
        if name == "github-advisory":
            return await self._sync_github(client, progress, resume=resume)
        return await self._sync_osv(client, progress, resume=resume)

    # -- NVD -----------------------------------------------------------------

    async def _sync_nvd(self, client: httpx.AsyncClient, progress: ProgressCallback | None, *, resume: bool = True) -> SyncResult:
        result = SyncResult(source="nvd")
        feed = self._feed
        page_size = feed.nvd.page_size
        headers: dict[str, str] = {}
        if self._api_key:
            headers["apiKey"] = self._api_key

        state = self._db.get_sync_state("nvd")
        last_mod_date = state[1] if state else ""
        if not resume:
            # --fresh forces a full pass for every feed: the incremental
            # window is a re-sync optimization for an established cache, so
            # a fresh run re-downloads the whole corpus regardless of the
            # stored last-modified bound — and re-establishes the bound from
            # what this pass sees.
            last_mod_date = ""

        # A resume point is only valid for the pass that wrote it.  The
        # checkpoint is written by full passes only (see below), and a full
        # pass is one without a last-modified filter.  If this run is
        # incremental (last_mod_date set), a stored checkpoint refers to a
        # different result set and must be discarded.
        start_index = 0
        if resume and not last_mod_date:
            point = self._db.get_resume_point("nvd")
            if point is not None and point[0] is not None:
                start_index = point[0]
                log.info("resuming NVD from startIndex=%d (page %d)", start_index, start_index // page_size + 1)
        elif resume and last_mod_date:
            self._db.clear_resume_point("nvd")

        total_results: int | None = None
        sleep = feed.nvd.sleep_with_key_seconds if self._api_key else feed.nvd.sleep_no_key_seconds
        max_last_modified = last_mod_date
        # Bound before the try so the error handler can always report the page.
        page = start_index // page_size + 1

        try:
            while True:
                params: dict[str, str | int] = {
                    "resultsPerPage": page_size,
                    "startIndex": start_index,
                }
                if last_mod_date:
                    # NVD 2.0 documents the last-modified filter as the pair
                    # lastModStartDate/lastModEndDate (both required, extended
                    # ISO-8601, e.g. 2023-01-01T00:00:00.000Z).  The old single
                    # "lastModDate" is not a documented parameter: the API
                    # ignores it and an "incremental" pass silently re-downloads
                    # the whole corpus.  The start bound is the feed's own
                    # lastModified string recorded by the previous pass; the
                    # end bound is now, in the documented format.
                    params["lastModStartDate"] = last_mod_date
                    params["lastModEndDate"] = datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")

                page = start_index // page_size + 1
                if progress:
                    progress("nvd", page, total_results, done=False)

                data = await self._fetch(client, feed.nvd.base_url, params=params, headers=headers, sink=_json_body)
                if not isinstance(data, dict):
                    result.error = "NVD returned non-object JSON"
                    return result

                vulns = data.get("vulnerabilities", [])
                total_results = data.get("totalResults")

                rows: list[CveRow] = []
                for v in vulns:
                    if not isinstance(v, dict):
                        continue
                    # One malformed entry must cost one record, not the whole
                    # feed: the mapper treats nulls as absent, but a
                    # structurally broken entry (a string where an object
                    # belongs) is skipped with a warning instead of sinking
                    # the page.
                    try:
                        rows.extend(map_nvd_vuln(v, self._max_feed_references))
                    except Exception:
                        log.warning("skipping malformed NVD entry", exc_info=True)
                        continue
                    # The API wraps each CVE's fields (including lastModified)
                    # in a "cve" object.
                    cve = v.get("cve")
                    mod = cve.get("lastModified", "") if isinstance(cve, dict) else ""
                    if mod and mod > max_last_modified:
                        max_last_modified = mod

                if rows:
                    result.inserted += self._db.upsert_cves(rows)
                result.fetched += len(vulns)
                result.pages += 1
                result.rows.extend(rows)
                if progress:
                    progress("nvd", page, total_results, done=True)

                start_index += page_size
                if total_results is None or start_index >= total_results:
                    break
                # Checkpoint after every successfully upserted page so an
                # interrupted full pass can resume from here.  Full passes
                # only: an incremental pass is short and its result set
                # changes shape, so it never writes a checkpoint.
                #
                # Drift caveat: NVD keeps adding CVEs while a full pass runs,
                # and offset pagination (``startIndex``) over a growing corpus
                # can skip CVEs whose positions shifted between page fetches.
                # Re-downloaded duplicates are absorbed by the upsert; skipped
                # ones are not.  The incremental pass (the last-modified
                # window) is the drift-free mechanism — a resumed full pass
                # only needs a follow-up incremental run to pick up anything
                # the drift skipped.
                if not last_mod_date:
                    self._db.set_resume_point("nvd", start_index, None)
                await _sleep(sleep)

            now = datetime.now(UTC).isoformat()
            self._db.set_sync_state("nvd", now, max_last_modified)
        except (httpx.HTTPError, sqlite3.Error) as exc:
            # sqlite3.Error (e.g. "database is locked" against a second
            # writer) fails the source cleanly like any other feed error:
            # a Sync Result error row plus the resume hint, instead of a
            # crash escaping through asyncio.gather.
            result.error = _page_failure("NVD", page, exc)
        return result

    # -- GitHub Advisory -------------------------------------------------------

    async def _sync_github(
        self, client: httpx.AsyncClient, progress: ProgressCallback | None, *, resume: bool = True
    ) -> SyncResult:
        result = SyncResult(source="github-advisory")
        feed = self._feed
        # Resume: continue from the stored rel="next" cursor of the last
        # successfully upserted page.  The cursor is a stable pagination
        # token, so it remains valid across interruptions.
        seed_url = f"{feed.github.base_url}?per_page={feed.github.page_size}"
        next_url: str | None = seed_url
        if resume:
            point = self._db.get_resume_point("github-advisory")
            if point is not None and point[1]:
                next_url = point[1]
                log.info("resuming GitHub Advisory from stored cursor")
        else:
            self._db.clear_resume_point("github-advisory")
        # Seed the page counter from the persisted completed-page count so
        # progress and error reporting name the real page number, not a
        # fresh run's.  The loop increments before reporting, so the seed
        # is one less than the first page to fetch.
        #
        # The checkpoint stores the *next* URL to fetch plus the number of
        # pages already completed (``resume_start_index``).  The live API
        # paginates with ``after=`` tokens that carry no page number, so
        # the count must be persisted rather than derived from the cursor.
        page = 0
        if resume and next_url and next_url != seed_url:
            point = self._db.get_resume_point("github-advisory")
            if point is not None and point[0] is not None:
                # point[0] is the number of pages already completed.  The
                # loop increments before reporting, so the seed is the
                # completed count itself (the next page is count + 1).
                page = point[0]
            else:
                # Legacy checkpoint without a persisted page count: fall
                # back to parsing the cursor.  ``page=N`` cursors carry the
                # next page number; ``after=`` tokens do not (seed to 1).
                m = re.search(r"[?&]page=(\d+)", next_url)
                page = int(m.group(1)) - 1 if m else 1

        try:
            while next_url:
                page += 1
                if progress:
                    progress("github-advisory", page, None, done=False)

                advisories, link_header = await self._fetch(client, next_url, sink=_json_and_link)
                if not isinstance(advisories, list):
                    result.error = "GitHub Advisory returned unexpected JSON"
                    return result

                rows: list[CveRow] = []
                for adv in advisories:
                    if not isinstance(adv, dict):
                        continue
                    # Same per-record isolation as the NVD loop: one
                    # structurally broken advisory is skipped with a warning,
                    # not fatal to the feed.
                    try:
                        rows.extend(map_github_advisory(adv))
                    except Exception:
                        log.warning("skipping malformed GitHub advisory", exc_info=True)
                        continue
                if rows:
                    result.inserted += self._db.upsert_cves(rows)
                result.fetched += len(advisories)
                result.pages += 1
                result.rows.extend(rows)
                if progress:
                    progress("github-advisory", page, None, done=True)

                next_url = parse_link_next(link_header)
                # Checkpoint after every successfully upserted page so an
                # interrupted run can resume from the stored cursor.  The
                # completed page count is persisted alongside the cursor so
                # the resumed run's page counter is exact.
                self._db.set_resume_point("github-advisory", page, next_url)
                if next_url:
                    await _sleep(feed.github.sleep_seconds)

            now = datetime.now(UTC).isoformat()
            self._db.set_sync_state("github-advisory", now)
            self._db.clear_resume_point("github-advisory")
        except (httpx.HTTPError, sqlite3.Error) as exc:
            result.error = _page_failure("GitHub Advisory", page, exc)
        return result

    # -- OSV -----------------------------------------------------------------

    async def _sync_osv(self, client: httpx.AsyncClient, progress: ProgressCallback | None, *, resume: bool = True) -> SyncResult:
        """Sync the OSV (Open Source Vulnerabilities) database.

        OSV distributes its data as per-ecosystem ZIP dumps under
        ``feed.osv.base_url``: ``ecosystems.txt`` lists the ecosystem
        directories and each one carries an ``all.zip`` of its records.
        One page is one ecosystem dump: it is streamed to a temporary
        file (dumps run to hundreds of megabytes, so the bytes never sit
        in memory), every record inside is mapped and upserted, and the
        count of completed ecosystems is checkpointed.  An interrupted
        run resumes with the next ecosystem — the interrupted dump
        itself is re-downloaded and re-processed.
        """
        result = SyncResult(source="osv")
        feed = self._feed
        page = 0
        try:
            ecosystems = await self._fetch_osv_ecosystems(client)
            if not ecosystems:
                # An empty listing means the configured base URL does not
                # serve a usable dump; syncing "nothing" would still stamp
                # the run as completed.
                result.error = "OSV dump lists no ecosystems"
                return result
            if resume:
                point = self._db.get_resume_point("osv")
                if point is not None and point[0] is not None:
                    page = point[0]
                    log.info("resuming OSV from ecosystem %d", page + 1)
            else:
                self._db.clear_resume_point("osv")

            total = len(ecosystems)
            for ecosystem in ecosystems[page:]:
                page += 1
                if progress:
                    progress("osv", page, total, done=False)
                fetched, rows = await self._sync_osv_ecosystem(client, ecosystem)
                result.fetched += fetched
                if rows:
                    # Chunked so one ecosystem dump is never a single
                    # multi-second write transaction (OSV_UPSERT_CHUNK_ROWS).
                    for i in range(0, len(rows), OSV_UPSERT_CHUNK_ROWS):
                        result.inserted += self._db.upsert_cves(rows[i : i + OSV_UPSERT_CHUNK_ROWS])
                result.rows.extend(rows)
                result.pages += 1
                # Checkpoint after every successfully upserted ecosystem so
                # an interrupted run can resume from the next one.
                self._db.set_resume_point("osv", page, None)
                if progress:
                    progress("osv", page, total, done=True)
                if page < total:
                    await _sleep(feed.osv.sleep_seconds)

            now = datetime.now(UTC).isoformat()
            self._db.set_sync_state("osv", now)
            self._db.clear_resume_point("osv")
        except (httpx.HTTPError, zipfile.BadZipFile, OSError, sqlite3.Error) as exc:
            result.error = _page_failure("OSV", page, exc)
        return result

    async def _fetch_osv_ecosystems(self, client: httpx.AsyncClient) -> list[str]:
        """Fetch the OSV dump's ecosystem list (``ecosystems.txt``).

        One ecosystem directory name per line; blank lines are dropped and
        the result sorted, so page numbering — and the resume checkpoint —
        is deterministic across runs.
        """
        return await self._fetch(client, f"{self._feed.osv.base_url}/ecosystems.txt", sink=_ecosystem_lines)

    async def _sync_osv_ecosystem(self, client: httpx.AsyncClient, ecosystem: str) -> tuple[int, list[CveRow]]:
        """Download one ecosystem's ``all.zip`` and map every record inside.

        Returns ``(records, rows)``: the number of OSV records parsed and
        the rows they produced.  The dump is streamed to a temporary file
        (deleted afterwards); a dump that cannot be read as a ZIP aborts
        the source in :meth:`_sync_osv`, an unreadable single record is
        skipped with a warning.
        """
        url = f"{self._feed.osv.base_url}/{quote(ecosystem, safe='')}/all.zip"
        with tempfile.NamedTemporaryFile(prefix="wess-osv-", suffix=".zip", delete=False) as tmp:
            tmp_path = Path(tmp.name)
        try:
            await self._fetch(client, url, sink=_stream_to(tmp_path))
            fetched = 0
            rows: list[CveRow] = []
            with zipfile.ZipFile(tmp_path) as zf:
                for member in sorted(zf.namelist()):
                    if not member.endswith(".json"):
                        continue
                    try:
                        rec = json.loads(zf.read(member))
                    except (json.JSONDecodeError, UnicodeDecodeError, zlib.error):
                        log.warning("skipping unreadable OSV record %s/%s", ecosystem, member)
                        continue
                    if not isinstance(rec, dict):
                        continue
                    fetched += 1
                    rows.extend(map_osv_vuln(rec, self._max_feed_references, self._feed.osv.details_cap))
            return fetched, rows
        finally:
            # Deliberately synchronous: an awaited offload here could be skipped by
            # a re-delivered CancelledError (leaking the temp file), and the unlink
            # is a sub-millisecond syscall — the dump parse above is this function's
            # real blocking weight, and zipfile/json are outside ASYNC240's scope.
            tmp_path.unlink(missing_ok=True)  # noqa: ASYNC240

    # -- HTTP helper -----------------------------------------------------------

    async def _fetch[T](
        self,
        client: httpx.AsyncClient,
        url: str,
        *,
        params: dict[str, str | int] | None = None,
        headers: dict[str, str] | None = None,
        sink: Callable[[httpx.Response], Awaitable[T]],
    ) -> T:
        """GET *url* through the shared backoff path; *sink* consumes the response.

        Thin delegate to :func:`fetch_with_backoff` with this sync's feed
        settings — the online scan lookups (:mod:`wess.db.online`) call
        that function directly.
        """
        return await fetch_with_backoff(client, self._feed, url, params=params, headers=headers, sink=sink)
