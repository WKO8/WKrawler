import asyncio
import os
from typing import Optional, Dict, Any
from playwright.async_api import async_playwright
from src.utils.forensics import ForensicUtils

class DFIRPlaywrightClient:
    def __init__(self, proxy: Optional[str] = None, cookie_jar: Optional[str] = None):
        self.proxy = proxy
        self.cookie_jar = cookie_jar

    async def capture(self, url: str, body_path: str, trace_path: str, user_agent: str, screenshot_path: str) -> Dict[str, Any]:
        async with async_playwright() as p:
            browser_args = []
            proxy_config = None
            
            if self.proxy:
                # Playwright proxy format: { 'server': 'socks5://127.0.0.1:9050' }
                proxy_config = {"server": self.proxy}
                # For .onion, ensure we resolve DNS through the proxy
                if ".onion" in url:
                    browser_args.append("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1")

            browser = await p.chromium.launch(headless=True, proxy=proxy_config, args=browser_args)
            
            # record_har stores the network trace
            context = await browser.new_context(
                user_agent=user_agent,
                record_har_path=trace_path,
                ignore_https_errors=True
            )

            page = await browser.new_page()
            
            try:
                # Navigate and wait for network idle to ensure SPA is loaded
                await page.goto(url, wait_until="networkidle", timeout=60000)
                
                # Capture rendered HTML
                content = await page.content()
                with open(body_path, "w", encoding="utf-8") as f:
                    f.write(content)
                
                # Capture visual evidence (Full Page Screenshot)
                await page.screenshot(path=screenshot_path, full_page=True)
                
                await context.close()
                await browser.close()
                
                return {"status": "success"}
            except Exception as e:
                await context.close()
                await browser.close()
                return {"status": "error", "message": str(e)}
