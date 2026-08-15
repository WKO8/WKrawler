import asyncio
import os
from typing import Any, Dict, Optional

from playwright.async_api import async_playwright
from src.utils.cookie_manager import CookieManager
from src.utils.proxy_manager import proxy_manager
from src.utils.security import SecurityUtils


class DFIRPlaywrightClient:
    """
    Motor secundário para Single Page Applications (SPAs).
    Captura o tráfego HAR oficial W3C e screenshots sem injeções artificiais de script.
    """
    DEFAULT_BROWSER_ARGS = [
        "--disable-blink-features=AutomationControlled",
        "--no-sandbox",
        "--disable-webrtc",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    ]

    def __init__(self, proxy: Optional[str] = None, cookie_jar: Optional[str] = None, timeout: int = 90):
        self.base_proxy = proxy
        self.cookie_jar = cookie_jar
        self.timeout = timeout

    async def capture(
        self,
        url: str,
        body_path: str,
        trace_path: str,
        user_agent: Optional[str] = None,
        screenshot_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        await SecurityUtils.apply_jitter(1.0, 2.0)

        async with async_playwright() as p:
            browser_args = list(self.DEFAULT_BROWSER_ARGS)

            current_proxy = proxy_manager.get_proxy(self.base_proxy)
            proxy_config = None

            if current_proxy:
                proxy_config = {"server": current_proxy}
                if ".onion" in url:
                    browser_args.append(
                        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"
                    )

            try:
                browser = await p.chromium.launch(
                    headless=True, proxy=proxy_config, args=browser_args
                )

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
                if self.cookie_jar and os.path.exists(self.cookie_jar):
                    netscape_cookies = CookieManager.parse_netscape_cookies(self.cookie_jar)
                    pw_cookies = []
                    for c in netscape_cookies:
                        pw_cookies.append({
                            "name": c["name"],
                            "value": c["value"],
                            "domain": c["domain"],
                            "path": c["path"],
                            "expires": c["expiration"],
                            "httpOnly": c["httpOnly"],
                            "secure": c["secure"],
                        })
                    if pw_cookies:
                        try:
                            await context.add_cookies(pw_cookies)
                        except Exception as e:
                            print(f"[!] Aviso ao aplicar cookies no Playwright: {e}")

                page = await browser.new_page()

                response = None
                max_retries = 2
                for attempt in range(max_retries):
                    try:
                        response = await page.goto(
                            url, wait_until="load", timeout=self.timeout * 1000
                        )
                        if response:
                            break
                    except Exception as e:
                        if attempt < max_retries - 1:
                            await asyncio.sleep(5)
                            continue
                        raise e

                if not response:
                    return {"status": "error", "message": "No response from page"}

                await asyncio.sleep(3)

                content = await page.content()
                with open(body_path, "w", encoding="utf-8") as f:
                    f.write(content)

                if screenshot_path:
                    await page.screenshot(path=screenshot_path, full_page=True)

                # Atualizar cookiejar Netscape com novos cookies de sessão
                if self.cookie_jar:
                    ctx_cookies = await context.cookies()
                    netscape_list = []
                    for c in ctx_cookies:
                        netscape_list.append({
                            "domain": c.get("domain", ""),
                            "flag": True,
                            "path": c.get("path", "/"),
                            "secure": c.get("secure", False),
                            "expiration": int(c.get("expires", 0)),
                            "name": c.get("name", ""),
                            "value": c.get("value", ""),
                            "httpOnly": c.get("httpOnly", False),
                        })
                    CookieManager.write_netscape_cookies(self.cookie_jar, netscape_list)

                await context.close()
                await browser.close()

                return {"status": "success", "status_code": response.status}
            except Exception as e:
                print(f"[!] Erro no Playwright: {str(e)}")
                return {"status": "error", "message": str(e)}

    async def take_screenshot(
        self,
        url: str,
        screenshot_path: str,
        user_agent: Optional[str] = None,
    ) -> bool:
        """Captura visual isolada da página para fins de fixação probatória (ISO 27037 §6.2.2)."""
        try:
            async with async_playwright() as p:
                browser_args = list(self.DEFAULT_BROWSER_ARGS)
                current_proxy = proxy_manager.get_proxy(self.base_proxy)
                proxy_config = {"server": current_proxy} if current_proxy else None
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
                except Exception as e:
                    print(f"[!] Falha ao capturar screenshot visual de {url}: {e}")
                    return False
                finally:
                    await context.close()
                    await browser.close()
        except Exception as e:
            print(f"[!] Erro ao inicializar Playwright para screenshot: {e}")
            return False

