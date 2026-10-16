"""Forensic & Chain of Custody Subsystem for WKrawler (ISO/IEC 27037:2012 / CPP Arts. 158-A a 158-F).

Decomposed into single-responsibility services:
- integrity: Streaming SHA-256/SHA-512 calculation and incremental case tracking
- signing: Asymmetric Ed25519 cryptographic signing and verification
- timestamp: RFC 3161 ASN.1 DER Trusted Timestamp Authority (TSA) requests and verification
- provenance: Environmental provenance (NTP synchronization, code hash, tool versions, Tor preflight)
- auditor: 3-step forensic chain of custody verifier
- pcap: Network layer packet capture manager (tcpdump)
"""

from __future__ import annotations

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
    "PcapManager",
    "ProvenanceCollector",
    "Rfc3161TsaClient",
    "StreamingHashService",
]
