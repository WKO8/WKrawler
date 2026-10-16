"""Forensic Extractors and Document Validators for WKrawler.

Adheres to Single Responsibility Principle (SRP).
Provides specialized extractors for national and international civil IDs,
cryptocurrency wallets, PGP keys, onion services, and personal identifiers.
"""

from __future__ import annotations

from src.extractors.entity_extractor import ForensicEntityExtractor
from src.extractors.name_extractor import ForensicNameExtractor
from src.extractors.validators import (
    CNPJValidator,
    CodiceFiscaleValidator,
    CPFValidator,
    DNIValidator,
    INNValidator,
    NINOValidator,
    SNILSValidator,
    SSNValidator,
)

__all__ = [
    "CNPJValidator",
    "CPFValidator",
    "CodiceFiscaleValidator",
    "DNIValidator",
    "ForensicEntityExtractor",
    "ForensicNameExtractor",
    "INNValidator",
    "NINOValidator",
    "SNILSValidator",
    "SSNValidator",
]
