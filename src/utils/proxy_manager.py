import os
import random
from typing import List, Optional


class ProxyManager:
    def __init__(self, proxies_file: str = "proxies.txt"):
        self.proxies: List[str] = []
        if os.path.exists(proxies_file):
            with open(proxies_file, "r") as f:
                self.proxies = [line.strip() for line in f if line.strip() and not line.startswith("#")]

    def set_proxies(self, proxy_list: List[str]):
        self.proxies = proxy_list

    def get_proxy(self, fallback: Optional[str] = None) -> Optional[str]:
        if not self.proxies:
            return fallback
        return random.choice(self.proxies)

    @staticmethod
    def format_proxy_for_curl(proxy: Optional[str], url: str = "") -> Optional[str]:
        """Formata URL de proxy para cURL nativo, assegurando SOCKS5h com DNS remoto para Tor/.onion."""
        if not proxy:
            return None
        if ".onion" in url or "socks5" in proxy:
            return proxy.replace("socks5://", "socks5h://")
        return proxy


proxy_manager = ProxyManager()

