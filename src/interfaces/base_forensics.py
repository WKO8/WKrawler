"""Forensic interfaces for integrity hashing, digital signing, TSA timestamping, and case auditing.

Adheres to Interface Segregation Principle (ISP) and ISO/IEC 27037:2012.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path


class IFileHasher(ABC):
    """Interface for cryptographic hash computation (streaming blocks)."""

    @abstractmethod
    def hash_file(self, file_path: str | Path, algorithm: str = "sha256") -> str:
        """Compute the cryptographic hash of a file on disk."""
        raise NotImplementedError

    @abstractmethod
    def hash_bytes(self, data: bytes, algorithm: str = "sha256") -> str:
        """Compute the cryptographic hash of in-memory bytes."""
        raise NotImplementedError


class IDigitalSigner(ABC):
    """Interface for asymmetric digital signing and mathematical verification."""

    @abstractmethod
    def sign(self, message: bytes) -> bytes:
        """Cryptographically sign a message with a private key."""
        raise NotImplementedError

    @abstractmethod
    def verify(
        self,
        message: bytes,
        signature: bytes,
        public_key_pem: bytes | None = None,
    ) -> bool:
        """Verify the cryptographic authenticity of a message signature."""
        raise NotImplementedError

    @abstractmethod
    def export_public_key_pem(self) -> bytes:
        """Export the public key serialized in RFC 5280 SubjectPublicKeyInfo PEM."""
        raise NotImplementedError


class ITimeStampClient(ABC):
    """Interface for RFC 3161 Trusted Timestamp Authority (TSA) operations."""

    @abstractmethod
    def request_timestamp(self, digest: bytes | str, output_tsr_path: str | Path) -> bool:
        """Submit a hash to an external RFC 3161 TSA server and save the .tsr response."""
        raise NotImplementedError

    @abstractmethod
    def verify_timestamp(
        self,
        target_file_path: str | Path,
        tsr_path: str | Path,
        ts_cert_path: str | Path | None = None,
    ) -> bool:
        """Verify an RFC 3161 token against an evidence file and public TSA certificates."""
        raise NotImplementedError


class ICaseAuditor(ABC):
    """Interface for verifying full 3-step forensic chain of custody (ISO/IEC 27037)."""

    @abstractmethod
    def audit_case(
        self,
        case_dir: str | Path,
        public_key_path: str | Path | None = None,
        ts_cert_path: str | Path | None = None,
    ) -> bool:
        """Perform 3-stage validation (Physical Hashes, Ed25519 Signature, RFC 3161 TSA)."""
        raise NotImplementedError
