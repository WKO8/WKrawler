import asyncio
import os
import re
from typing import Any, Dict, Optional

from src.utils.proxy_manager import proxy_manager
from src.utils.security import SecurityUtils


class DFIRNativeCurlClient:
    """
    Motor nativo pericial (/usr/bin/curl).
    Garante 100% de transparência e auditabilidade pericial (ISO/IEC 27037)
    através de logs cru de trace de rede com marcação temporal (--trace-time).
    """
    def __init__(self, proxy: Optional[str] = None, cookie_jar: Optional[str] = None, timeout: int = 60):
        self.base_proxy = proxy
        self.cookie_jar = cookie_jar
        self.timeout = timeout

    async def capture(
        self,
        url: str,
        body_path: str,
        trace_path: str,
        user_agent: Optional[str] = None,
    ) -> Dict[str, Any]:
        await SecurityUtils.apply_jitter(1.0, 3.0)

        current_proxy = proxy_manager.get_proxy(self.base_proxy)
        proxy_cmd = []
        formatted_proxy = proxy_manager.format_proxy_for_curl(current_proxy, url)
        if formatted_proxy:
            proxy_cmd = ["--proxy", formatted_proxy]


        ua = user_agent or SecurityUtils.get_random_user_agent()

        cmd = [
            "curl",
            "-sS",
            "-v",
            "--trace-ascii", trace_path,
            "--trace-time",
            "-o", body_path,
            "-L",
            "-A", ua,
            "--max-time", str(self.timeout),
        ] + proxy_cmd

        if self.cookie_jar:
            os.makedirs(os.path.dirname(self.cookie_jar), exist_ok=True)
            if os.path.exists(self.cookie_jar):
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
            if os.path.exists(trace_path):
                with open(trace_path, "r", encoding="utf-8", errors="ignore") as f:
                    trace_content = f.read()
                    status_match = re.search(r"HTTP/\d(?:\.\d)?\s+(\d{3})", trace_content)
                    if status_match:
                        status_code = int(status_match.group(1))

            is_blocked = (
                status_code in (403, 429, 503)
                or "Connection refused" in stderr_text
                or "SOCKS" in stderr_text
            )

            return {
                "status": "error" if process.returncode != 0 or status_code >= 400 else "success",
                "returncode": process.returncode,
                "status_code": status_code,
                "is_blocked": is_blocked,
                "current_proxy": current_proxy,
                "stdout": stdout,
                "stderr": stderr_text,
            }
        except Exception as e:
            return {
                "status": "error",
                "returncode": 1,
                "status_code": 0,
                "is_blocked": True,
                "current_proxy": current_proxy,
                "error": str(e),
            }
