"""Interfaces for document validators and forensic entity extractors."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class IDocumentValidator(ABC):
    """Interface for mathematical document validators (Modulo 11, checksums, control digits)."""

    @abstractmethod
    def validate(self, document_id: str) -> bool:
        """Validate if the string satisfies the official checksum algorithm.

        Args:
            document_id: The raw or cleaned document string.

        Returns:
            True if mathematically valid, False otherwise.
        """
        raise NotImplementedError


class IEntityExtractor(ABC):
    """Interface for extracting forensic artifacts (crypto, credentials, onions, PGP) from text."""

    @abstractmethod
    def extract_entities(self, text: str) -> dict[str, Any]:
        """Extract all forensic artifacts from raw text.

        Args:
            text: Raw or rendered document text.

        Returns:
            Dictionary mapping entity category to extracted values/lists.
        """
        raise NotImplementedError
