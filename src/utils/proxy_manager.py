"""Proxy Management and Remote DNS URL Formatting for Tor and SOCKS5h."""

from __future__ import annotations

import random
from pathlib import Path


class ProxyManager:
    """Manages pool of network proxies and SOCKS5h remote DNS routing."""

    def __init__(self, proxies_file: str | Path = "proxies.txt") -> None:
        self.proxies: list[str] = []
        path = Path(proxies_file)
        if path.is_file():
            with open(path, encoding="utf-8") as f:
                self.proxies = [line.strip() for line in f if line.strip() and not line.startswith("#")]

    def set_proxies(self, proxy_list: list[str]) -> None:
        """Update active proxy pool."""
        self.proxies = proxy_list

    def get_proxy(self, fallback: str | None = None) -> str | None:
        """Retrieve random proxy from pool, or fallback."""
        if not self.proxies:
            return fallback
        return random.choice(self.proxies)

    @staticmethod
    def format_proxy_for_curl(proxy: str | None, url: str = "") -> str | None:
        """Formats a proxy URL for native cURL, making sure it uses SOCKS5h (remote DNS) for Tor/.onion."""
        if not proxy:
            return None
        if ".onion" in url or "socks5" in proxy:
            return proxy.replace("socks5://", "socks5h://")
        return proxy


# Default singleton instance for CLI backwards compatibility
proxy_manager = ProxyManager()
