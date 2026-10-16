"""Playwright Headless Browser Crawl Engine for Dynamic SPAs.

Captures official W3C HAR traces, executes JavaScript, and takes forensic full-page screenshots
without artificial script injections, conforming to ISO/IEC 27037 §6.2.2.
"""

from __future__ import annotations

import asyncio
import logging
import os
from typing import ClassVar

from playwright.async_api import (
    Error as PlaywrightError,
    ProxySettings,
    TimeoutError as PlaywrightTimeoutError,
    async_playwright,
)

from src.interfaces.base_engine import EngineCaptureResult, ICrawlEngine
from src.utils.cookie_manager import CookieManager
from src.utils.proxy_manager import ProxyManager, proxy_manager as default_proxy_manager
from src.utils.security import SecurityUtils

logger = logging.getLogger(__name__)


def _write_file(path: str, data: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write(data)


class PlaywrightEngine(ICrawlEngine):
    """Playwright-based engine for single page applications and dynamic web pages."""

    DEFAULT_BROWSER_ARGS: ClassVar[list[str]] = [
        "--disable-blink-features=AutomationControlled",
        "--no-sandbox",
        "--disable-webrtc",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    ]

    def __init__(
        self,
        proxy: str | None = None,
        cookie_jar: str | None = None,
        timeout: int = 90,
        proxy_mgr: ProxyManager | None = None,
    ) -> None:
        self.base_proxy = proxy
        self.cookie_jar = cookie_jar
        self.timeout = timeout
        self.proxy_manager = proxy_mgr or default_proxy_manager

    async def capture(
        self,
        url: str,
        body_path: str,
        trace_path: str,
        user_agent: str | None = None,
        screenshot_path: str | None = None,
    ) -> EngineCaptureResult:
        """Capture dynamic page DOM, network HAR trace, and screenshot."""
        await SecurityUtils.apply_jitter(1.0, 2.0)

        async with async_playwright() as p:
            browser_args = list(self.DEFAULT_BROWSER_ARGS)
            current_proxy = self.proxy_manager.get_proxy(self.base_proxy)
            proxy_config: ProxySettings | None = {"server": current_proxy} if current_proxy else None

            if current_proxy and ".onion" in url:
                browser_args.append("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1")

            try:
                browser = await p.chromium.launch(headless=True, proxy=proxy_config, args=browser_args)

                selected_ua = user_agent or SecurityUtils.get_random_user_agent()

                context = await browser.new_context(
                    user_agent=selected_ua,
                    record_har_path=trace_path,
                    ignore_https_errors=True,
                    viewport={"width": 1920, "height": 1080},
                    locale="en-US",
                    timezone_id="UTC",
                )

                # Carregar cookies do arquivo Netscape se existir
                if self.cookie_jar and await asyncio.to_thread(os.path.exists, self.cookie_jar):
                    netscape_cookies = CookieManager.parse_netscape_cookies(self.cookie_jar)
                    pw_cookies = []
                    for c in netscape_cookies:
                        pw_cookies.append(
                            {
                                "name": c["name"],
                                "value": c["value"],
                                "domain": c["domain"],
                                "path": c["path"],
                                "expires": c["expiration"],
                                "httpOnly": c["httpOnly"],
                                "secure": c["secure"],
                            }
                        )
                    if pw_cookies:
                        try:
                            await context.add_cookies(pw_cookies)
                        except (PlaywrightError, ValueError) as err:
                            logger.warning("Aviso ao aplicar cookies no Playwright: %s", err)

                page = await browser.new_page()
                page.on("download", lambda d: asyncio.create_task(d.cancel()))

                response = None
                max_retries = 2
                for attempt in range(max_retries):
                    try:
                        response = await page.goto(url, wait_until="load", timeout=self.timeout * 1000)
                        if response:
                            break
                    except (PlaywrightTimeoutError, PlaywrightError) as err:
                        if attempt < max_retries - 1:
                            await asyncio.sleep(5)
                            continue
                        raise err

                if not response:
                    await context.close()
                    await browser.close()
                    return EngineCaptureResult(
                        status="error",
                        returncode=1,
                        status_code=0,
                        message="No response from page",
                    )

                await asyncio.sleep(3)

                content = await page.content()
                await asyncio.to_thread(_write_file, body_path, content)

                if screenshot_path:
                    await page.screenshot(path=screenshot_path, full_page=True)

                # Atualizar cookiejar Netscape com novos cookies de sessão
                if self.cookie_jar:
                    ctx_cookies = await context.cookies()
                    netscape_list = []
                    for c in ctx_cookies:
                        netscape_list.append(
                            {
                                "domain": c.get("domain", ""),
                                "flag": True,
                                "path": c.get("path", "/"),
                                "secure": c.get("secure", False),
                                "expiration": int(c.get("expires", 0)),
                                "name": c.get("name", ""),
                                "value": c.get("value", ""),
                                "httpOnly": c.get("httpOnly", False),
                            }
                        )
                    CookieManager.write_netscape_cookies(self.cookie_jar, netscape_list)

                status_code = response.status
                await context.close()
                await browser.close()

                return EngineCaptureResult(
                    status="success" if status_code < 400 else "error",
                    returncode=0 if status_code < 400 else 1,
                    status_code=status_code,
                    current_proxy=current_proxy,
                )
            except Exception as err:
                logger.exception("Erro no Playwright ao capturar '%s': %s", url, err)
                return EngineCaptureResult(
                    status="error",
                    returncode=1,
                    status_code=0,
                    current_proxy=current_proxy,
                    message=str(err),
                    error=str(err),
                )

    async def take_screenshot(
        self,
        url: str,
        screenshot_path: str,
        user_agent: str | None = None,
    ) -> bool:
        """Captura visual isolada da página para fins de fixação probatória (ISO 27037 §6.2.2)."""
        try:
            async with async_playwright() as p:
                browser_args = list(self.DEFAULT_BROWSER_ARGS)
                current_proxy = self.proxy_manager.get_proxy(self.base_proxy)
                proxy_config: ProxySettings | None = {"server": current_proxy} if current_proxy else None
                if current_proxy and ".onion" in url:
                    browser_args.append("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1")

                browser = await p.chromium.launch(headless=True, proxy=proxy_config, args=browser_args)
                selected_ua = user_agent or SecurityUtils.get_random_user_agent()
                context = await browser.new_context(
                    user_agent=selected_ua,
                    ignore_https_errors=True,
                    viewport={"width": 1920, "height": 1080},
                    locale="en-US",
                    timezone_id="UTC",
                )
                page = await browser.new_page()
                try:
                    await page.goto(url, wait_until="domcontentloaded", timeout=self.timeout * 1000)
                    await asyncio.sleep(2)
                    await page.screenshot(path=screenshot_path, full_page=True)
                    return True
                except (PlaywrightTimeoutError, PlaywrightError) as err:
                    logger.warning("Falha ao capturar screenshot visual de %s: %s", url, err)
                    return False
                finally:
                    await context.close()
                    await browser.close()
        except Exception as err:
            logger.exception("Erro ao inicializar Playwright para screenshot: %s", err)
            return False
