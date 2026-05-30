import asyncio
import os
import re
from typing import Optional, Dict, Any

class DFIRCurlClient:
    def __init__(self, proxy: Optional[str] = None, cookie_jar: Optional[str] = None):
        self.proxy = proxy
        self.cookie_jar = cookie_jar

    async def _execute_curl(self, args: list) -> Dict[str, Any]:
        cmd = ["curl"] + args
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await process.communicate()
        return {
            "returncode": process.returncode,
            "stdout": stdout,
            "stderr": stderr
        }

    async def capture(self, url: str, body_path: str, trace_path: str, user_agent: str) -> Dict[str, Any]:
        args = [
            "-sS",
            "-L",
            "--max-redirs", "5",
            "-A", user_agent,
            "--trace-ascii", trace_path,
            "-o", body_path,
            url
        ]

        if self.proxy:
            if urlparse_is_onion(url):
                args.extend(["--proxy", self.proxy.replace("socks5://", "socks5h://")])
            else:
                args.extend(["--proxy", self.proxy])

        if self.cookie_jar:
            args.extend(["-b", self.cookie_jar, "-c", self.cookie_jar])

        result = await self._execute_curl(args)
        
        # Parse status code from trace or stderr if needed
        # For now, we return the execution result
        return result

def urlparse_is_onion(url: str) -> bool:
    return ".onion" in url
