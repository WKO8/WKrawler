"""Abstract Interfaces and Contracts for WKrawler.

Follows the Interface Segregation Principle (ISP) and Dependency Inversion Principle (DIP).
High-level modules depend on these contracts rather than concrete implementations.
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
