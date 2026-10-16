"""Network and Browser Crawl Engines for WKrawler (DFIR & OSINT).

Adheres to Open/Closed Principle (OCP) and Liskov Substitution Principle (LSP).
Provides:
- NativeCurlEngine: High-speed, forensically verifiable raw HTTP/S client via curl
- PlaywrightEngine: Headless browser engine for JavaScript SPAs with W3C HAR recording
- EngineFactory: Centralized factory for dynamic engine instantiation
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
