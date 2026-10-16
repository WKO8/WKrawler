"""Hierarchical Domain Exceptions for WKrawler.

Follows modern Python 3.10+ best practices and DFIR ISO/IEC 27037 standards.
Provides specific, typed exception classes for forensic custody, crawl engines,
entity extraction, report generation, and configuration.
"""

from __future__ import annotations


class WKrawlerException(Exception):
    """Base exception for all domain errors within WKrawler."""

    def __init__(self, message: str = "", *args: object) -> None:
        super().__init__(message, *args)
        self.message = message

    def __str__(self) -> str:
        return self.message or self.__class__.__name__


# =====================================================================
# Forensic & Chain of Custody Exceptions (ISO/IEC 27037 / CPP Art 158)
# =====================================================================


class ForensicException(WKrawlerException):
    """Base exception for forensic, evidence integrity, and chain of custody failures."""


class IntegrityError(ForensicException):
    """Raised when an evidence file's physical hash does not match the manifest."""

    def __init__(
        self,
        filepath: str,
        expected_hash: str,
        computed_hash: str,
        algorithm: str = "SHA-256",
    ) -> None:
        message = (
            f"Forensic Integrity Failure on '{filepath}' ({algorithm}): "
            f"Expected {expected_hash}, got {computed_hash}."
        )
        super().__init__(message)
        self.filepath = filepath
        self.expected_hash = expected_hash
        self.computed_hash = computed_hash
        self.algorithm = algorithm


class ManifestError(ForensicException):
    """Base exception for forensic manifest issues."""


class ManifestNotFoundError(ManifestError):
    """Raised when integrity.sha256 or audit manifest is missing from evidence case."""


class ManifestCorruptionError(ManifestError):
    """Raised when manifest formatting, checksum, or syntax is corrupt."""


class DigitalSignatureError(ForensicException):
    """Base exception for Ed25519 asymmetric signature failures."""


class SignatureMissingError(DigitalSignatureError):
    """Raised when case signature (integrity.sha256.sig) or public key is missing."""


class SignatureVerificationError(DigitalSignatureError):
    """Raised when cryptographic verification of the digital signature fails (forgery/tampering)."""


class TimestampError(ForensicException):
    """Base exception for RFC 3161 Trusted Timestamp Authority (TSA) operations."""


class TimestampMissingError(TimestampError):
    """Raised when expected RFC 3161 token (.tsr) is missing."""


class TimestampVerificationError(TimestampError):
    """Raised when TSA cryptographic envelope or certificate chain validation fails."""


class TimestampDigestMismatchError(TimestampError):
    """Raised when the Message Imprint inside the TSR does not match the manifest hash."""

    def __init__(self, expected_imprint: str, token_imprint: str) -> None:
        message = (
            f"RFC 3161 TSA Message Imprint mismatch: "
            f"Expected {expected_imprint}, but TSA token was sealed with {token_imprint}."
        )
        super().__init__(message)
        self.expected_imprint = expected_imprint
        self.token_imprint = token_imprint


class ProvenanceError(ForensicException):
    """Raised when environmental provenance or audit pre-flight fails."""


class NTPDesyncError(ProvenanceError):
    """Raised when local clock is not synchronized with authoritative NTP server."""


class TorPreflightError(ProvenanceError):
    """Raised when Tor network pre-flight anonymity check fails or leaks clearnet IP."""


# =====================================================================
# Crawl Engine Exceptions
# =====================================================================


class EngineException(WKrawlerException):
    """Base exception for network/browser crawl engine failures."""


class EngineInitializationError(EngineException):
    """Raised when a crawl engine fails to start or initialize drivers/subprocesses."""


class EngineCaptureError(EngineException):
    """Raised when capturing a URL fails."""

    def __init__(self, url: str, reason: str, status_code: int | None = None) -> None:
        message = f"Engine capture failed for '{url}' (status={status_code}): {reason}"
        super().__init__(message)
        self.url = url
        self.reason = reason
        self.status_code = status_code


class EngineTimeoutError(EngineCaptureError):
    """Raised when a capture request exceeds the configured network timeout."""


class EngineBlockedError(EngineCaptureError):
    """Raised when anti-bot (Cloudflare, captcha) or target blocks the crawl engine."""


# =====================================================================
# Extraction & Parsing Exceptions
# =====================================================================


class ExtractionException(WKrawlerException):
    """Base exception for DOM parsing, regex matching, or document validation."""


class DocumentValidationError(ExtractionException):
    """Raised when a national or international document validator encounters invalid input."""


class EntityExtractionError(ExtractionException):
    """Raised when forensic entity extraction fails catastrophically."""


# =====================================================================
# Exporter Exceptions
# =====================================================================


class ExporterException(WKrawlerException):
    """Base exception for forensic evidence report exporters."""


class ReportExportError(ExporterException):
    """Raised when an exporter fails to serialize or write the technical report."""


class ExcelCellOverflowError(ReportExportError):
    """Raised when a cell exceeds Excel's 32,767 character ceiling without chunking."""


# =====================================================================
# Configuration Exceptions
# =====================================================================


class ConfigurationException(WKrawlerException):
    """Raised when invalid command line arguments or application configs are passed."""
