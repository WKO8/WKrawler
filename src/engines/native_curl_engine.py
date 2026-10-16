"""Native cURL DFIR Crawl Engine.

Executes /usr/bin/curl with --trace-ascii and --trace-time for 100% forensically
transparent, reproducible HTTP captures complying with ISO/IEC 27037.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re

from src.interfaces.base_engine import EngineCaptureResult, ICrawlEngine
from src.utils.proxy_manager import ProxyManager, proxy_manager as default_proxy_manager
from src.utils.security import SecurityUtils

logger = logging.getLogger(__name__)


def _read_trace_file(path: str) -> str:
    with open(path, encoding="utf-8", errors="ignore") as f:
        return f.read()


class NativeCurlEngine(ICrawlEngine):
    """Forensic crawl engine powered by native cURL subprocess execution."""

    def __init__(
        self,
        proxy: str | None = None,
        cookie_jar: str | None = None,
        timeout: int = 60,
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
        """Perform a single forensic capture of the target URL using cURL."""
        await SecurityUtils.apply_jitter(1.0, 3.0)

        current_proxy = self.proxy_manager.get_proxy(self.base_proxy)
        proxy_cmd: list[str] = []
        formatted_proxy = self.proxy_manager.format_proxy_for_curl(current_proxy, url)
        if formatted_proxy:
            proxy_cmd = ["--proxy", formatted_proxy]

        ua = user_agent or SecurityUtils.get_random_user_agent()

        cmd = [
            "curl",
            "-sS",
            "-v",
            "--trace-ascii",
            trace_path,
            "--trace-time",
            "-o",
            body_path,
            "-L",
            "-A",
            ua,
            "--max-time",
            str(self.timeout),
            *proxy_cmd,
        ]

        if self.cookie_jar:
            await asyncio.to_thread(os.makedirs, os.path.dirname(self.cookie_jar), exist_ok=True)
            if await asyncio.to_thread(os.path.exists, self.cookie_jar):
                cmd.extend(["-b", self.cookie_jar])
            cmd.extend(["-c", self.cookie_jar])

        headers = SecurityUtils.get_standard_headers()
        for k, v in headers.items():
            cmd.extend(["-H", f"{k}: {v}"])

        cmd.append(url)

        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await process.communicate()
            stderr_text = stderr.decode("utf-8", errors="ignore")

            status_code = 0
            if await asyncio.to_thread(os.path.exists, trace_path):
                try:
                    trace_content = await asyncio.to_thread(_read_trace_file, trace_path)
                    status_match = re.search(r"HTTP/\d(?:\.\d)?\s+(\d{3})", trace_content)
                    if status_match:
                        status_code = int(status_match.group(1))
                except OSError as err:
                    logger.debug("Could not read trace file for status code: %s", err)

            is_blocked = (
                status_code in (403, 429, 503)
                or "Connection refused" in stderr_text
                or "SOCKS" in stderr_text
            )

            status = "error" if process.returncode != 0 or status_code >= 400 else "success"

            return EngineCaptureResult(
                status=status,
                returncode=process.returncode or 0,
                status_code=status_code,
                is_blocked=is_blocked,
                current_proxy=current_proxy,
                stdout=stdout,
                stderr=stderr_text,
            )
        except (OSError, FileNotFoundError) as err:
            logger.error("cURL executable error when fetching '%s': %s", url, err)
            return EngineCaptureResult(
                status="error",
                returncode=1,
                status_code=0,
                is_blocked=True,
                current_proxy=current_proxy,
                error=f"cURL execution failed: {err}",
            )
        except Exception as err:
            logger.exception("Unexpected error in NativeCurlEngine for '%s': %s", url, err)
            return EngineCaptureResult(
                status="error",
                returncode=1,
                status_code=0,
                is_blocked=True,
                current_proxy=current_proxy,
                error=str(err),
            )

    async def take_screenshot(
        self,
        url: str,
        screenshot_path: str,
        user_agent: str | None = None,
    ) -> bool:
        """Native cURL does not support graphical DOM rendering. Returns False."""
        logger.debug("NativeCurlEngine does not support visual screenshot capture.")
        return False
