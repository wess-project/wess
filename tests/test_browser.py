"""Unit tests for BrowserController with a fully mocked Playwright stack.

No browser is launched: the async_playwright factory is patched, and the
browser/context/page objects are AsyncMocks that record calls.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from playwright.async_api import TimeoutError as PlaywrightTimeoutError

from wess.config.loading import load_config
from wess.core.browser import BrowserController


def make_mock_stack() -> tuple[MagicMock, MagicMock, MagicMock, MagicMock, MagicMock]:
    """Build (factory, playwright, browser, context, page) mocks."""
    page = AsyncMock()
    page.set_default_timeout = MagicMock()
    context = AsyncMock()
    context.new_page = AsyncMock(return_value=page)
    browser = AsyncMock()
    browser.new_context = AsyncMock(return_value=context)
    chromium = MagicMock()
    chromium.launch = AsyncMock(return_value=browser)
    playwright = AsyncMock()
    playwright.chromium = chromium
    playwright.stop = AsyncMock()
    factory = MagicMock()
    factory.start = AsyncMock(return_value=playwright)
    return factory, playwright, browser, context, page


class TestStart:
    async def test_start_launches_with_config(self) -> None:
        factory, _playwright, browser, context, page = make_mock_stack()
        with patch("wess.core.browser.async_playwright", return_value=factory):
            ctrl = BrowserController()
            cfg = load_config(None, {"target_url": "https://example.com", "headless": True, "timeout_seconds": 12})
            await ctrl.start(cfg)

        factory.start.assert_awaited_once()
        browser.new_context.assert_awaited_once_with(
            user_agent=cfg.user_agent,
            viewport={"width": 1920, "height": 1080},
        )
        context.new_page.assert_awaited_once()
        page.set_default_timeout.assert_called_once_with(12_000)

    async def test_start_twice_raises(self) -> None:
        factory, *_ = make_mock_stack()
        with patch("wess.core.browser.async_playwright", return_value=factory):
            ctrl = BrowserController()
            await ctrl.start(load_config(None, {"target_url": "https://x"}))
            with pytest.raises(RuntimeError, match="already started"):
                await ctrl.start(load_config(None, {"target_url": "https://x"}))

    async def test_page_before_start_raises(self) -> None:
        ctrl = BrowserController()
        with pytest.raises(RuntimeError, match="start"):
            _ = ctrl.page


class TestNavigate:
    async def test_navigate_goes_to_url_and_settles(self) -> None:
        factory, _playwright, _browser, _context, page = make_mock_stack()
        with patch("wess.core.browser.async_playwright", return_value=factory):
            ctrl = BrowserController()
            await ctrl.start(load_config(None, {"target_url": "https://example.com"}))
            await ctrl.navigate("https://example.com/page")
            page.goto.assert_awaited_once_with("https://example.com/page", wait_until="load")
            page.wait_for_load_state.assert_awaited_once_with("networkidle")

    async def test_navigate_tolerates_networkidle_timeout(self) -> None:
        # SPAs with long-lived connections never reach networkidle; the scan
        # must continue with the partial state instead of failing.
        factory, _playwright, _browser, _context, page = make_mock_stack()
        with patch("wess.core.browser.async_playwright", return_value=factory):
            ctrl = BrowserController()
            await ctrl.start(load_config(None, {"target_url": "https://example.com"}))
            page.wait_for_load_state = AsyncMock(side_effect=PlaywrightTimeoutError("Timeout 30000ms exceeded"))
            await ctrl.navigate("https://example.com")  # must not raise
            page.goto.assert_awaited_once_with("https://example.com", wait_until="load")

    async def test_navigate_before_start_raises(self) -> None:
        ctrl = BrowserController()
        with pytest.raises(RuntimeError):
            await ctrl.navigate("https://example.com")


class TestTitle:
    async def test_title_delegates_to_page(self) -> None:
        factory, _playwright, _browser, _context, page = make_mock_stack()
        with patch("wess.core.browser.async_playwright", return_value=factory):
            ctrl = BrowserController()
            await ctrl.start(load_config(None, {"target_url": "https://example.com"}))
            page.title = AsyncMock(return_value="Hello")
            assert await ctrl.title() == "Hello"


class TestCookies:
    async def test_cookies_delegates_to_context(self) -> None:
        # context.cookies([url]) — not document.cookie — is the audit's
        # source: HttpOnly cookies and the authoritative flags, scoped to
        # the scanned URL so script-readability claims stay truthful.
        factory, _pw, _browser, context, _page = make_mock_stack()
        jar = [{"name": "session_token", "value": "abc", "httpOnly": True, "secure": True, "sameSite": "Lax"}]
        context.cookies = AsyncMock(return_value=jar)
        with patch("wess.core.browser.async_playwright", return_value=factory):
            ctrl = BrowserController()
            await ctrl.start(load_config(None, {"target_url": "https://example.com"}))
            assert await ctrl.cookies("https://example.com/page") == jar
        context.cookies.assert_awaited_once_with(["https://example.com/page"])

    async def test_cookies_before_start_raises(self) -> None:
        ctrl = BrowserController()
        with pytest.raises(RuntimeError, match="start"):
            await ctrl.cookies("https://example.com")


class TestAddInitScript:
    async def test_add_init_script_delegates_to_context(self) -> None:
        # context.add_init_script — document-start evaluation in every
        # frame of every page: the hook the escape instrumentation needs.
        factory, _pw, _browser, context, _page = make_mock_stack()
        with patch("wess.core.browser.async_playwright", return_value=factory):
            ctrl = BrowserController()
            await ctrl.start(load_config(None, {"target_url": "https://example.com"}))
            await ctrl.add_init_script("/* instrument */")
        context.add_init_script.assert_awaited_once_with("/* instrument */")

    async def test_add_init_script_before_start_raises(self) -> None:
        ctrl = BrowserController()
        with pytest.raises(RuntimeError, match="start"):
            await ctrl.add_init_script("x")


class TestStop:
    async def test_stop_closes_in_order(self) -> None:
        factory, playwright, browser, context, _ = make_mock_stack()
        with patch("wess.core.browser.async_playwright", return_value=factory):
            ctrl = BrowserController()
            await ctrl.start(load_config(None, {"target_url": "https://example.com"}))
            await ctrl.stop()

        context.close.assert_awaited_once()
        browser.close.assert_awaited_once()
        playwright.stop.assert_awaited_once()

    async def test_stop_is_idempotent(self) -> None:
        factory, playwright, browser, context, _ = make_mock_stack()
        with patch("wess.core.browser.async_playwright", return_value=factory):
            ctrl = BrowserController()
            await ctrl.start(load_config(None, {"target_url": "https://example.com"}))
            await ctrl.stop()
            await ctrl.stop()  # second call: nothing to close
        context.close.assert_awaited_once()
        browser.close.assert_awaited_once()
        playwright.stop.assert_awaited_once()

    async def test_stop_without_start_is_noop(self) -> None:
        ctrl = BrowserController()
        await ctrl.stop()  # must not raise

    async def test_context_manager_closes_on_exception(self) -> None:
        factory, playwright, browser, context, _ = make_mock_stack()

        async def start_then_raise() -> None:
            async with BrowserController() as ctrl:
                await ctrl.start(load_config(None, {"target_url": "https://example.com"}))
                raise ValueError("boom")

        with (
            patch("wess.core.browser.async_playwright", return_value=factory),
            pytest.raises(ValueError, match="boom"),
        ):
            await start_then_raise()
        context.close.assert_awaited_once()
        browser.close.assert_awaited_once()
        playwright.stop.assert_awaited_once()
