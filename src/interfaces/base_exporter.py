"""Report Exporter Interface for WKrawler."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class IReportExporter(ABC):
    """Abstract interface for exporting forensic crawl evidence graphs into deliverables.

    Adheres to Single Responsibility Principle (SRP) and Open/Closed Principle (OCP).
    Allows adding new report formats (e.g. JSON, PDF, CSV, Excel, TXT) without modifying
    the crawler graph or core traversal logic.
    """

    @abstractmethod
    def export(self, graph: Any, output_path: str, **kwargs: Any) -> None:
        """Export the crawl graph and forensic artifacts to a specified output file.

        Args:
            graph: The CrawlerGraph instance containing nodes, edges, and inverted index.
            output_path: Target path on disk where the report should be saved.
            **kwargs: Format-specific configuration parameters.
        """
        raise NotImplementedError
