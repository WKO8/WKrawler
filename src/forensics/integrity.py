"""Evidence Integrity and Cryptographic Hashing Service.

Implements streaming SHA-256 and SHA-512 calculation and O(1) incremental
integrity tracking for digital evidence cases (ISO/IEC 27037:2012).
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import threading
from pathlib import Path

from src.interfaces.base_forensics import IFileHasher

logger = logging.getLogger(__name__)

IGNORED_EVIDENCE_FILES: set[str] = {
    "integrity.sha256",
    "integrity.sha512",
    "integrity.sha256.sig",
    "integrity.sha256.tsr",
    "integrity.sha256.tsa.json",
    "ed25519_private.pem",
    "ed25519_public.pem",
}


class StreamingHashService(IFileHasher):
    """Cryptographic hashing service using 64KB chunk streaming to conserve memory."""

    CHUNK_SIZE = 65536

    def hash_file(self, file_path: str | Path, algorithm: str = "sha256") -> str:
        """Compute the cryptographic hash of a file on disk."""
        target_path = Path(file_path)
        if not target_path.is_file():
            return "FILE_NOT_FOUND"

        try:
            hasher = hashlib.new(algorithm)
            with open(target_path, "rb") as f:
                for block in iter(lambda: f.read(self.CHUNK_SIZE), b""):
                    hasher.update(block)
            return hasher.hexdigest()
        except OSError as err:
            logger.error("I/O error calculating %s for %s: %s", algorithm, file_path, err)
            return "ERROR_CALCULATING_HASH"

    def hash_bytes(self, data: bytes, algorithm: str = "sha256") -> str:
        """Compute the cryptographic hash of in-memory bytes."""
        hasher = hashlib.new(algorithm)
        hasher.update(data)
        return hasher.hexdigest()

    def calculate_dual_hashes(self, file_path: str | Path) -> tuple[str, str]:
        """Compute both SHA-256 and SHA-512 simultaneously in a single disk pass."""
        target_path = Path(file_path)
        if not target_path.is_file():
            return "FILE_NOT_FOUND", "FILE_NOT_FOUND"

        sha256_h = hashlib.sha256()
        sha512_h = hashlib.sha512()
        try:
            with open(target_path, "rb") as f:
                for block in iter(lambda: f.read(self.CHUNK_SIZE), b""):
                    sha256_h.update(block)
                    sha512_h.update(block)
            return sha256_h.hexdigest(), sha512_h.hexdigest()
        except OSError as err:
            logger.error("I/O error calculating dual hashes for %s: %s", file_path, err)
            return "ERROR_CALCULATING_HASH", "ERROR_CALCULATING_HASH"


class CaseIntegrityTracker:
    """Rastreador incremental de integridade em memória (O(1)).

    Armazena hashes (SHA-256, SHA-512) à medida que os arquivos são gravados,
    eliminando recálculos redundantes e descarregando os manifestos no fechamento do caso.
    """

    def __init__(self, evidence_dir: str, hasher: StreamingHashService | None = None) -> None:
        self.evidence_dir = evidence_dir
        self.hasher = hasher or StreamingHashService()
        self.hashes: dict[str, tuple[str, str]] = {}
        self._lock = asyncio.Lock()
        self._thread_lock = threading.Lock()

    async def add_file_async(self, file_path: str) -> None:
        """Thread-safe async registration of a new evidence file."""
        async with self._lock:
            self.add_file(file_path)

    def add_file(self, file_path: str) -> None:
        """Thread-safe synchronous registration of an evidence file."""
        if not os.path.exists(file_path) or not os.path.isfile(file_path):
            return
        rel_path = os.path.relpath(file_path, self.evidence_dir)
        sha256, sha512 = self.hasher.calculate_dual_hashes(file_path)
        with self._thread_lock:
            self.hashes[rel_path] = (sha256, sha512)

    def is_file_hashed(self, file_path: str) -> bool:
        """Verifica se o arquivo já teve seus hashes calculados e registrados."""
        rel_path = os.path.relpath(file_path, self.evidence_dir)
        with self._thread_lock:
            return rel_path in self.hashes

    def flush_manifests(self) -> None:
        """Grava os arquivos integrity.sha256 e integrity.sha512 de forma ordenada."""
        manifest_256 = os.path.join(self.evidence_dir, "integrity.sha256")
        manifest_512 = os.path.join(self.evidence_dir, "integrity.sha512")

        # Garante inclusão de arquivos criados fora do tracker
        for root, _, filenames in os.walk(self.evidence_dir):
            for filename in sorted(filenames):
                if filename in IGNORED_EVIDENCE_FILES:
                    continue
                full_p = os.path.join(root, filename)
                rel_p = os.path.relpath(full_p, self.evidence_dir)
                if rel_p not in self.hashes and os.path.isfile(full_p):
                    self.hashes[rel_p] = self.hasher.calculate_dual_hashes(full_p)

        lines_256: list[str] = []
        lines_512: list[str] = []
        for rel_p in sorted(self.hashes.keys()):
            if os.path.basename(rel_p) in IGNORED_EVIDENCE_FILES:
                continue
            sha256, sha512 = self.hashes[rel_p]
            lines_256.append(f"{sha256}  {rel_p}")
            lines_512.append(f"{sha512}  {rel_p}")

        try:
            with open(manifest_256, "w", encoding="utf-8") as f:
                f.write("\n".join(lines_256) + "\n")
            with open(manifest_512, "w", encoding="utf-8") as f:
                f.write("\n".join(lines_512) + "\n")
        except OSError as err:
            logger.error("Failed to write integrity manifests in %s: %s", self.evidence_dir, err)
            raise
