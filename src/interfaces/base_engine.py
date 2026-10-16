"""Engine Interface and Result Contract for WKrawler Crawl Engines."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from pydantic import BaseModel, Field


class EngineCaptureResult(BaseModel):
    """Normalized typed result from any crawl engine capture."""

    status: str
    returncode: int = 0
    status_code: int = 0
    is_blocked: bool = False
    current_proxy: str | None = None
    stdout: bytes | str | None = None
    stderr: str | None = None
    error: str | None = None
    message: str | None = None
    timing_ms: float = 0.0
    extra: dict[str, Any] = Field(default_factory=dict)

    model_config = {"arbitrary_types_allowed": True}

    def __getitem__(self, item: str) -> Any:
        """Provide dictionary-like access for full backward compatibility."""
        return getattr(self, item, None)

    def get(self, item: str, default: Any = None) -> Any:
        """Provide dictionary-like get method for full backward compatibility."""
        val = getattr(self, item, default)
        return default if val is None and default is not None else val


class ICrawlEngine(ABC):
    """Abstract Base Class (Interface) for forensic crawl engines.

    Adheres to Open/Closed Principle (OCP) and Liskov Substitution Principle (LSP).
    Any engine (Curl, Playwright, Headless Chrome, etc.) can be plugged into WKrawler.
    """

    @abstractmethod
    def __init__(
        self,
        proxy: str | None = None,
        cookie_jar: str | None = None,
        timeout: int = 60,
        proxy_mgr: Any = None,
        **kwargs: Any,
    ) -> None:
        """Initialize the crawl engine with optional network configuration."""
        pass

    @abstractmethod
    async def capture(
        self,
        url: str,
        body_path: str,
        trace_path: str,
        user_agent: str | None = None,
        screenshot_path: str | None = None,
    ) -> EngineCaptureResult:
        """Perform a single forensic capture of the target URL.

        Args:
            url: Target URL to crawl.
            body_path: File system path where HTML/body content should be written.
            trace_path: File system path for raw network trace (ASCII trace, HAR, etc.).
            user_agent: Optional custom User-Agent.
            screenshot_path: Optional path for visual capture (if supported by engine).

        Returns:
            EngineCaptureResult containing status, status_code, and execution details.
        """
        raise NotImplementedError

    @abstractmethod
    async def take_screenshot(
        self,
        url: str,
        screenshot_path: str,
        user_agent: str | None = None,
    ) -> bool:
        """Perform isolated visual capture for ISO/IEC 27037 forensic documentation."""
        raise NotImplementedError
