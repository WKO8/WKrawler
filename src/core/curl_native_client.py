"""Backward-compatible wrapper for NativeCurlEngine."""

from __future__ import annotations

from src.engines.native_curl_engine import NativeCurlEngine

# Alias for backward compatibility
DFIRNativeCurlClient = NativeCurlEngine

__all__ = ["DFIRNativeCurlClient", "NativeCurlEngine"]
