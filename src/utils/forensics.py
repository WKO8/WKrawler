"""Forensic Utilities and DFIR Chain of Custody Facade (ISO/IEC 27037:2012).

Provides a backward-compatible interface delegating to specialized services:
- StreamingHashService & CaseIntegrityTracker (src.forensics.integrity)
- Ed25519Signer (src.forensics.signing)
- Rfc3161TsaClient (src.forensics.timestamp)
- ProvenanceCollector (src.forensics.provenance)
- CaseAuditor (src.forensics.auditor)
- PcapManager (src.forensics.pcap)
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from src.forensics.auditor import CaseAuditor
from src.forensics.integrity import (
    IGNORED_EVIDENCE_FILES,
    CaseIntegrityTracker,
    StreamingHashService,
)
from src.forensics.pcap import PcapManager
from src.forensics.provenance import ProvenanceCollector
from src.forensics.signing import Ed25519Signer
from src.forensics.timestamp import Rfc3161TsaClient

__all__ = [
    "IGNORED_EVIDENCE_FILES",
    "CaseAuditor",
    "CaseIntegrityTracker",
    "Ed25519Signer",
    "ForensicUtils",
    "PcapManager",
    "ProvenanceCollector",
    "Rfc3161TsaClient",
    "StreamingHashService",
]


class ForensicUtils:
    """Facade for forensic verification, hashing, timestamping, and provenance."""

    _hasher = StreamingHashService()
    _auditor = CaseAuditor(hasher=_hasher)
    _tsa_client = Rfc3161TsaClient()

    @staticmethod
    def calculate_code_hash(project_root: str = ".") -> str:
        """Computes one SHA-256 hash over all the tool's Python source code."""
        return ProvenanceCollector.calculate_code_hash(project_root)

    @staticmethod
    async def get_ntp_sync_metadata() -> dict[str, Any]:
        """Checks whether the operating system clock is NTP-synchronized,
        for time provenance."""
        return await ProvenanceCollector.get_ntp_sync_metadata()

    @staticmethod
    async def check_tor_egress_ip(proxy: str | None = None) -> dict[str, Any]:
        """Runs a pre-flight test to check the exit IP and the Tor circuit status."""
        return await ProvenanceCollector.check_tor_egress_ip(proxy)

    @staticmethod
    async def get_curl_metadata(
        case_id: str | None = None,
        investigator_name: str | None = None,
        badge_id: str | None = None,
        agency: str | None = None,
        preflight_info: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Collects operational and forensic metadata about the runtime environment."""
        return await ProvenanceCollector.get_system_metadata(
            case_id=case_id,
            investigator_name=investigator_name,
            badge_id=badge_id,
            agency=agency,
            preflight_info=preflight_info,
        )

    @classmethod
    def calculate_file_hashes(cls, file_path: str) -> tuple[str, str]:
        """Returns the hashes (SHA-256, SHA-512) of the given file."""
        return cls._hasher.calculate_dual_hashes(file_path)

    @classmethod
    def calculate_sha256(cls, file_path: str) -> str:
        """Calcula hash SHA-256 de um arquivo."""
        return cls._hasher.hash_file(file_path, "sha256")

    @staticmethod
    def create_case_structure(base_dir: str, domain: str) -> dict[str, str]:
        """Cria pastas do caso pericial."""
        return ProvenanceCollector.create_case_structure(base_dir, domain)

    @staticmethod
    def save_metadata(case_path: str, metadata: dict[str, Any]) -> None:
        """Grava metadata.json na raiz do caso."""
        ProvenanceCollector.save_metadata(case_path, metadata)

    @classmethod
    def update_integrity_manifest(cls, evidence_dir: str) -> None:
        """Atualiza os manifestos de integridade physical na pasta evidence/."""
        tracker = CaseIntegrityTracker(evidence_dir, hasher=cls._hasher)
        tracker.flush_manifests()

    @classmethod
    def request_rfc3161_timestamp(
        cls,
        manifest_path: str,
        tsa_url: str = "http://timestamp.digicert.com",
    ) -> dict[str, Any]:
        """Requests an RFC 3161 cryptographic timestamp for the evidence manifest."""
        client = Rfc3161TsaClient(tsa_url=tsa_url)
        return client.request_timestamp_for_manifest(manifest_path)

    @classmethod
    def verify_rfc3161_timestamp(
        cls,
        manifest_path: str,
        tsr_path: str | None = None,
        ca_file: str | None = None,
    ) -> dict[str, Any]:
        """Valida a integridade do Carimbo do Tempo (TSA RFC 3161)."""
        evidence_dir = Path(manifest_path).parent
        actual_tsr = tsr_path or str(evidence_dir / "integrity.sha256.tsr")
        return cls._tsa_client.verify_timestamp_details(manifest_path, actual_tsr, ca_file)

    @classmethod
    def seal_integrity_manifest(
        cls,
        evidence_dir: str,
        secret_key: str | None = None,
        tsa_url: str | None = "http://timestamp.digicert.com",
        integrity_tracker: CaseIntegrityTracker | None = None,
        key_dir: str | None = None,
    ) -> dict[str, Any]:
        """Does the final cryptographic seal with Ed25519 and an RFC 3161 TSA timestamp."""
        return cls._auditor.seal_case(
            evidence_dir=evidence_dir,
            secret_key=secret_key,
            tsa_url=tsa_url,
            integrity_tracker=integrity_tracker,
            key_dir=key_dir,
        )

    @classmethod
    def verify_integrity_seal(
        cls,
        manifest_path: str,
        sig_path: str,
        trusted_pubkey_path: str | None = None,
    ) -> bool:
        """Valida em três etapas a integridade e proveniência de um caso pericial."""
        return cls._auditor.audit_case(
            case_or_manifest_path=manifest_path,
            sig_path=sig_path,
            trusted_pubkey_path=trusted_pubkey_path,
        )
