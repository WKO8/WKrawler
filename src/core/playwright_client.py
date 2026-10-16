"""Backward-compatible wrapper for PlaywrightEngine."""

from __future__ import annotations

from src.engines.playwright_engine import PlaywrightEngine

# Alias for backward compatibility
DFIRPlaywrightClient = PlaywrightEngine

__all__ = ["DFIRPlaywrightClient", "PlaywrightEngine"]
