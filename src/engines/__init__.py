"""Network and browser crawl engines for WKrawler (DFIR & OSINT).

Provides:
- NativeCurlEngine: Raw HTTP/S client via curl
- PlaywrightEngine: Headless browser engine for JavaScript SPAs with W3C HAR recording
- EngineFactory: Centralized factory for crawl engine instantiation
"""

from __future__ import annotations

from src.engines.engine_factory import EngineFactory
from src.engines.native_curl_engine import NativeCurlEngine
from src.engines.playwright_engine import PlaywrightEngine

__all__ = [
    "EngineFactory",
    "NativeCurlEngine",
    "PlaywrightEngine",
]
