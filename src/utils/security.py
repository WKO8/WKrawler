import random
import asyncio
from typing import Dict

class SecurityUtils:
    PROFILES = {
        "desktop": [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0"
        ],
        "mobile": [
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1",
            "Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.6099.144 Mobile Safari/537.36"
        ],
        "bot": [
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
            "Mozilla/5.0 (compatible; Bingbot/2.0; +http://www.bing.com/bingbot.htm)"
        ]
    }

    @classmethod
    def get_user_agent_for_profile(cls, profile: str = "desktop") -> str:
        agents = cls.PROFILES.get(profile.lower(), cls.PROFILES["desktop"])
        return random.choice(agents)

    @classmethod
    def get_random_user_agent(cls) -> str:
        return cls.get_user_agent_for_profile("desktop")

    @staticmethod
    async def apply_jitter(min_delay: float = 1.0, max_delay: float = 3.0):
        """Aplica delay aleatório realista para simular navegabilidade humana e evitar bloqueios."""
        delay = random.uniform(min_delay, max_delay)
        await asyncio.sleep(delay)

    @staticmethod
    def get_standard_headers(user_agent: str = None) -> Dict[str, str]:
        """Gera cabeçalhos HTTP limpos e autênticos sem injeções artificiais."""
        headers = {
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9,pt-BR;q=0.8",
            "Upgrade-Insecure-Requests": "1",
            "Sec-Fetch-Dest": "document",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Site": "none",
            "Sec-Fetch-User": "?1",
        }
        if user_agent:
            headers["User-Agent"] = user_agent
        return headers
