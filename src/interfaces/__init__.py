"""Abstract interfaces and contracts for WKrawler.

Defines protocols and abstract base classes for crawl engines, report exporters,
entity extractors, document validators, and forensic integrity services.
"""

from __future__ import annotations

from src.interfaces.base_engine import EngineCaptureResult, ICrawlEngine
from src.interfaces.base_exporter import IReportExporter
from src.interfaces.base_extractor import IDocumentValidator, IEntityExtractor
from src.interfaces.base_forensics import (
    ICaseAuditor,
    IDigitalSigner,
    IFileHasher,
    ITimeStampClient,
)

__all__ = [
    "EngineCaptureResult",
    "ICaseAuditor",
    "ICrawlEngine",
    "IDigitalSigner",
    "IDocumentValidator",
    "IEntityExtractor",
    "IFileHasher",
    "IReportExporter",
    "ITimeStampClient",
]
