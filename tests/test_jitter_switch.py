"""The anti-blocking jitter stays on by default; WKRAWLER_JITTER=off is a benchmark-only switch."""

from __future__ import annotations

import asyncio
import time

from src.utils.security import SecurityUtils


def test_jitter_off_skips_the_delay(monkeypatch):
    monkeypatch.setenv("WKRAWLER_JITTER", "off")
    started = time.perf_counter()
    asyncio.run(SecurityUtils.apply_jitter(0.5, 0.5))
    assert time.perf_counter() - started < 0.2


def test_jitter_defaults_to_on(monkeypatch):
    monkeypatch.delenv("WKRAWLER_JITTER", raising=False)
    started = time.perf_counter()
    asyncio.run(SecurityUtils.apply_jitter(0.3, 0.3))
    assert time.perf_counter() - started >= 0.29
