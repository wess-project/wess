"""Async Playwright browser/context/page lifecycle.

:class:`BrowserController` owns the Playwright instance and drives the
page: start / navigate / title / cookies / add_init_script / stop.
Network capture lives in :mod:`wess.core.network`, the in-browser walk
in :mod:`wess.core.walker`.
"""

from __future__ import annotations

from typing import Any

from playwright.async_api import (
    Browser,
    BrowserContext,
    Cookie,
    Page,
    Playwright,
    async_playwright,
)
from playwright.async_api import (
    TimeoutError as PlaywrightTimeoutError,
)

from wess.config.user_models import ScanConfig
from wess.utils.logging import get_logger

log = get_logger("browser")


class BrowserController:
    """Owns the Playwright instance, browser, context and page."""

    def __init__(self) -> None:
        self._playwright: Playwright | None = None
        self._browser: Browser | None = None
        self._context: BrowserContext | None = None
        self._page: Page | None = None

    @property
    def page(self) -> Page:
        if self._page is None:
            raise RuntimeError("BrowserController.start() was not called")
        return self._page

    async def start(self, config: ScanConfig) -> None:
        """Launch Chromium and create a context + page with the configured identity."""
        if self._playwright is not None:
            raise RuntimeError("BrowserController is already started")
        self._playwright = await async_playwright().start()
        self._browser = await self._playwright.chromium.launch(headless=config.headless)
        self._context = await self._browser.new_context(
            user_agent=config.user_agent,
            viewport={"width": config.viewport_width, "height": config.viewport_height},
        )
        self._page = await self._context.new_page()
        self._page.set_default_timeout(config.timeout_seconds * 1000)
        log.debug("Browser started (headless=%s, ua=%s)", config.headless, config.user_agent)

    async def navigate(self, url: str) -> None:
        """Navigate to ``url`` and settle before the JS walk.

        Waits for the ``load`` event first, then for ``networkidle`` (500 ms
        without in-flight requests) as a best-effort settle. ``networkidle``
        is never a hard requirement: long-lived connections (polling,
        WebSockets, telemetry) on modern SPAs keep it from ever firing, so a
        timeout there is swallowed rather than failing the scan.
        """
        page = self.page
        log.info("Navigating to %s", url)
        await page.goto(url, wait_until="load")
        try:
            await page.wait_for_load_state("networkidle")
        except PlaywrightTimeoutError:
            log.warning("networkidle not reached; continuing with partial state")

    async def title(self) -> str:
        return await self.page.title()

    async def cookies(self, url: str) -> list[Cookie]:
        """Return the cookies that affect *url*, including HttpOnly ones.

        Playwright's serialization of ``context.cookies([url])``: name,
        value, domain, path, expiry plus the ``httpOnly`` / ``secure`` /
        ``sameSite`` flags — the full picture ``document.cookie`` cannot
        see.  Scoped to *url* on purpose: only cookies the browser would
        send there are within the scanned page's reach, so a "readable by
        page scripts" claim stays truthful; the unscoped jar can hold
        third-party cookies no script on the page can touch.  Read-only:
        the audit never mutates the jar.
        """
        if self._context is None:
            raise RuntimeError("BrowserController.start() was not called")
        return await self._context.cookies([url])

    async def add_init_script(self, script: str) -> None:
        """Install *script* to run at document start in every frame.

        Playwright evaluates context init scripts before any page script,
        in every frame of every page in the context and on every
        navigation — the hook the escape-surface instrumentation
        (:func:`wess.core.scanner.storage.build_escapes_init_script`)
        needs: it wraps ``navigator.sendBeacon``, ``BroadcastChannel``,
        ``window.postMessage`` and the storage-event listener before the
        page's own code runs, so the escapes it records are the page's
        own, not the audit's.
        """
        if self._context is None:
            raise RuntimeError("BrowserController.start() was not called")
        await self._context.add_init_script(script)

    async def stop(self) -> None:
        """Tear down page -> context -> browser -> playwright, in order."""
        if self._context is not None:
            await self._context.close()
            self._context = None
        if self._browser is not None:
            await self._browser.close()
            self._browser = None
        if self._playwright is not None:
            await self._playwright.stop()
            self._playwright = None
        self._page = None
        log.debug("Browser stopped")

    async def __aenter__(self) -> BrowserController:
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.stop()
