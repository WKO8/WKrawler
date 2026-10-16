"""Factory for instantiating crawl engines conforming to ICrawlEngine.

Follows Open/Closed Principle (OCP) and Factory Pattern (GoF).
New engines (e.g. Httpx, Chromium-CDP, TorBrowser) can be registered at runtime
without modifying the core crawler orchestration loop.
"""

from __future__ import annotations

import logging
from typing import ClassVar

from src.engines.native_curl_engine import NativeCurlEngine
from src.engines.playwright_engine import PlaywrightEngine
from src.exceptions import ConfigurationException
from src.interfaces.base_engine import ICrawlEngine
from src.utils.proxy_manager import ProxyManager

logger = logging.getLogger(__name__)


class EngineFactory:
    """Factory registry for creating and extending ICrawlEngine instances."""

    _registry: ClassVar[dict[str, type[ICrawlEngine]]] = {
        "native": NativeCurlEngine,
        "curl": NativeCurlEngine,
        "spa": PlaywrightEngine,
        "playwright": PlaywrightEngine,
    }

    @classmethod
    def register_engine(cls, name: str, engine_cls: type[ICrawlEngine]) -> None:
        """Register a new custom engine class under a specific identifier."""
        cls._registry[name.lower()] = engine_cls
        logger.info("Registered crawl engine '%s' -> %s", name, engine_cls.__name__)

    @classmethod
    def create_engine(
        cls,
        engine_type: str = "native",
        proxy: str | None = None,
        cookie_jar: str | None = None,
        timeout: int = 60,
        proxy_manager: ProxyManager | None = None,
    ) -> ICrawlEngine:
        """Instantiate a configured crawl engine by name."""
        engine_key = engine_type.lower().strip()
        engine_cls = cls._registry.get(engine_key)

        if not engine_cls:
            valid_engines = ", ".join(cls._registry.keys())
            raise ConfigurationException(
                f"Unknown crawl engine '{engine_type}'. Supported engines: {valid_engines}"
            )

        return engine_cls(
            proxy=proxy,
            cookie_jar=cookie_jar,
            timeout=timeout,
            proxy_mgr=proxy_manager,
        )
