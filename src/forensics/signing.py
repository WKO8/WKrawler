"""Asymmetric Digital Signing Service using Ed25519 (Edwards-curve Digital Signature Algorithm).

Complies with RFC 8032 and ISO/IEC 27037:2012 for digital evidence authentication.
Adheres to Single Responsibility Principle (SRP).
"""

from __future__ import annotations

import base64
import hashlib
import logging
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from src.exceptions import SignatureMissingError, SignatureVerificationError
from src.interfaces.base_forensics import IDigitalSigner

logger = logging.getLogger(__name__)


class Ed25519Signer(IDigitalSigner):
    """Provides high-speed, cryptographically secure Ed25519 signing and verification."""

    def __init__(
        self,
        private_key: ed25519.Ed25519PrivateKey | None = None,
        public_key: ed25519.Ed25519PublicKey | None = None,
    ) -> None:
        self._private_key = private_key
        self._public_key = public_key
        if self._private_key and not self._public_key:
            self._public_key = self._private_key.public_key()

    @classmethod
    def generate(cls) -> Ed25519Signer:
        """Generate a fresh ephemeral or case-specific Ed25519 keypair."""
        priv = ed25519.Ed25519PrivateKey.generate()
        return cls(private_key=priv)

    @classmethod
    def from_seed(cls, seed_text: str) -> Ed25519Signer:
        """Generate a deterministic Ed25519 keypair from a seed string (e.g., investigator secret)."""
        seed_bytes = hashlib.sha256(seed_text.encode("utf-8")).digest()
        priv = ed25519.Ed25519PrivateKey.from_private_bytes(seed_bytes)
        return cls(private_key=priv)

    @classmethod
    def from_private_key_file(cls, key_path: str | Path) -> Ed25519Signer:
        """Load private key from an existing PEM file."""
        target_path = Path(key_path)
        if not target_path.is_file():
            raise SignatureMissingError(f"Private key file not found: {key_path}")

        try:
            with open(target_path, "rb") as f:
                priv = serialization.load_pem_private_key(f.read(), password=None)
            if not isinstance(priv, ed25519.Ed25519PrivateKey):
                raise ValueError("Key file is not an Ed25519 private key")
            return cls(private_key=priv)
        except Exception as err:
            logger.error("Failed to load private key from %s: %s", key_path, err)
            raise SignatureVerificationError(f"Cannot load private key: {err}") from err

    @classmethod
    def from_public_key_pem(cls, pem_bytes: bytes) -> Ed25519Signer:
        """Create a verification-only signer from an external public key PEM."""
        try:
            pub = serialization.load_pem_public_key(pem_bytes)
            if not isinstance(pub, ed25519.Ed25519PublicKey):
                raise ValueError("Key is not an Ed25519 public key")
            return cls(public_key=pub)
        except Exception as err:
            logger.error("Failed to parse public key PEM: %s", err)
            raise SignatureVerificationError(f"Cannot parse public key PEM: {err}") from err

    def sign(self, message: bytes) -> bytes:
        """Cryptographically sign a message with the private key."""
        if not self._private_key:
            raise SignatureMissingError("Cannot sign message: private key not available.")
        return self._private_key.sign(message)

    def sign_to_b64(self, message: bytes) -> str:
        """Sign message and return Base64 encoded signature string."""
        sig = self.sign(message)
        return base64.b64encode(sig).decode("utf-8")

    def verify(
        self,
        message: bytes,
        signature: bytes,
        public_key_pem: bytes | None = None,
    ) -> bool:
        """Verify the cryptographic authenticity of a message signature."""
        try:
            verifier_pub = self._public_key
            if public_key_pem:
                loaded = serialization.load_pem_public_key(public_key_pem)
                if not isinstance(loaded, ed25519.Ed25519PublicKey):
                    return False
                verifier_pub = loaded

            if not verifier_pub:
                logger.error("No public key available for signature verification.")
                return False

            verifier_pub.verify(signature, message)
            return True
        except (InvalidSignature, ValueError) as err:
            logger.warning("Ed25519 signature verification failed: %s", err)
            return False
        except Exception as err:
            logger.exception("Unexpected error verifying signature: %s", err)
            return False

    def export_private_key_pem(self) -> bytes:
        """Export private key as PKCS#8 unencrypted PEM."""
        if not self._private_key:
            raise SignatureMissingError("No private key available to export.")
        return self._private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

    def export_public_key_pem(self) -> bytes:
        """Export public key serialized in RFC 5280 SubjectPublicKeyInfo PEM format."""
        if not self._public_key:
            raise SignatureMissingError("No public key available to export.")
        return self._public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
