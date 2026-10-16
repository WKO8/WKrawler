"""RFC 3161 Trusted Timestamp Authority (TSA) Client & Certificate Verifier.

Encapsulates ASN.1 DER binary request generation, HTTP transport, and OpenSSL PKI
X.509 chain verification for tamper-evident timestamping (ISO/IEC 27037:2012).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import subprocess
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from src.interfaces.base_forensics import ITimeStampClient

logger = logging.getLogger(__name__)


class Rfc3161TsaClient(ITimeStampClient):
    """Client for querying external RFC 3161 TSAs and verifying TSR tokens."""

    DEFAULT_TSA_URL = "http://timestamp.digicert.com"

    def __init__(self, tsa_url: str = DEFAULT_TSA_URL, timeout: int = 12) -> None:
        self.tsa_url = tsa_url
        self.timeout = timeout

    @staticmethod
    def build_tsq_der(digest_bytes: bytes) -> bytes:
        """Construct an ASN.1 DER RFC 3161 TimeStampReq structure for a SHA-256 digest."""
        algo_id = bytes(
            [0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00]
        )
        msg_imprint = bytes([0x30, 0x31]) + algo_id + bytes([0x04, 0x20]) + digest_bytes
        version = bytes([0x02, 0x01, 0x01])
        cert_req = bytes([0x01, 0x01, 0xFF])
        body = version + msg_imprint + cert_req
        return bytes([0x30, len(body)]) + body

    def request_timestamp(self, digest: bytes | str, output_tsr_path: str | Path) -> bool:
        """Submit a SHA-256 hash to the TSA server and save the binary .tsr token."""
        if isinstance(digest, str):
            digest_bytes = bytes.fromhex(digest) if len(digest) == 64 else digest.encode("utf-8")
        else:
            digest_bytes = digest

        tsq_der = self.build_tsq_der(digest_bytes)
        req = urllib.request.Request(
            self.tsa_url,
            data=tsq_der,
            headers={
                "Content-Type": "application/timestamp-query",
                "User-Agent": "WKrawler-DFIR-ISO27037/2026",
            },
        )

        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as response:
                tsr_bytes = response.read()

            target_tsr = Path(output_tsr_path)
            target_tsr.parent.mkdir(parents=True, exist_ok=True)
            with open(target_tsr, "wb") as f:
                f.write(tsr_bytes)

            logger.info("RFC 3161 timestamp acquired from %s -> %s", self.tsa_url, output_tsr_path)
            return True
        except (urllib.error.URLError, OSError) as err:
            logger.warning("Failed to obtain RFC 3161 timestamp from %s: %s", self.tsa_url, err)
            return False
        except Exception as err:
            logger.exception("Unexpected error querying TSA (%s): %s", self.tsa_url, err)
            return False

    def request_timestamp_for_manifest(self, manifest_path: str | Path) -> dict[str, Any]:
        """Request and verify RFC 3161 timestamp for an evidence manifest file."""
        target_manifest = Path(manifest_path)
        if not target_manifest.is_file():
            return {"status": "error", "message": f"Manifest file not found: {manifest_path}"}

        evidence_dir = target_manifest.parent
        tsr_path = evidence_dir / "integrity.sha256.tsr"
        tsa_json_path = evidence_dir / "integrity.sha256.tsa.json"

        try:
            with open(target_manifest, "rb") as f:
                manifest_bytes = f.read()

            manifest_digest = hashlib.sha256(manifest_bytes).digest()
            manifest_hex = hashlib.sha256(manifest_bytes).hexdigest()

            success = self.request_timestamp(manifest_digest, tsr_path)
            if not success or not tsr_path.is_file():
                return {"status": "warning", "message": f"Failed to acquire TSR from {self.tsa_url}"}

            tsr_size = tsr_path.stat().st_size
            tsa_data: dict[str, Any] = {
                "tsa_url": self.tsa_url,
                "timestamp_requested_utc": datetime.now(UTC).isoformat(),
                "manifest_sha256": manifest_hex,
                "tsr_file": tsr_path.name,
                "tsr_size_bytes": tsr_size,
                "status": "success",
            }

            verification = self.verify_timestamp_details(str(target_manifest), str(tsr_path))
            tsa_data["verification_on_acquisition"] = verification

            with open(tsa_json_path, "w", encoding="utf-8") as f:
                json.dump(tsa_data, f, indent=4, ensure_ascii=False)

            return tsa_data
        except OSError as err:
            logger.error("I/O error processing timestamp for %s: %s", manifest_path, err)
            return {"status": "error", "message": str(err)}

    def verify_timestamp(
        self,
        target_file_path: str | Path,
        tsr_path: str | Path,
        ts_cert_path: str | Path | None = None,
    ) -> bool:
        """Verify RFC 3161 token against target file and return True if valid."""
        details = self.verify_timestamp_details(target_file_path, tsr_path, ts_cert_path)
        return bool(details.get("verified", False))

    def verify_timestamp_details(
        self,
        target_file_path: str | Path,
        tsr_path: str | Path,
        ca_file: str | Path | None = None,
    ) -> dict[str, Any]:
        """Perform comprehensive OpenSSL decode and PKI chain verification."""
        manifest_p = Path(target_file_path)
        tsr_p = Path(tsr_path)

        if not manifest_p.is_file():
            return {
                "status": "error",
                "verified": False,
                "message": f"Target file not found: {target_file_path}",
            }

        if not tsr_p.is_file():
            return {
                "status": "warning",
                "verified": False,
                "message": f"TSR token not found: {tsr_path}",
            }

        # Calculate local SHA-256
        with open(manifest_p, "rb") as f:
            manifest_sha256 = hashlib.sha256(f.read()).hexdigest()

        tsr_info: dict[str, Any] = {
            "timestamp_utc": None,
            "hash_algorithm": None,
            "tsr_msg_imprint": None,
            "policy_oid": None,
            "serial_number": None,
        }

        try:
            res_text = subprocess.run(
                ["openssl", "ts", "-reply", "-in", str(tsr_p), "-text"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if res_text.returncode == 0 and res_text.stdout:
                stdout = res_text.stdout

                ts_match = re.search(r"Time stamp:\s*(.+)", stdout)
                if ts_match:
                    tsr_info["timestamp_utc"] = ts_match.group(1).strip()

                algo_match = re.search(r"Hash Algorithm:\s*(.+)", stdout)
                if algo_match:
                    tsr_info["hash_algorithm"] = algo_match.group(1).strip()

                policy_match = re.search(r"Policy OID:\s*(.+)", stdout)
                if policy_match:
                    tsr_info["policy_oid"] = policy_match.group(1).strip()

                serial_match = re.search(r"Serial number:\s*(.+)", stdout)
                if serial_match:
                    tsr_info["serial_number"] = serial_match.group(1).strip()

                in_msg_data = False
                extracted_hex = ""
                for line in stdout.split("\n"):
                    if "Message data:" in line:
                        in_msg_data = True
                        continue
                    if in_msg_data:
                        if " - " in line:
                            after_dash = line.split(" - ", 1)[1]
                            hex_part = after_dash[:48].replace(" ", "").replace("-", "")
                            extracted_hex += hex_part
                        else:
                            in_msg_data = False
                if extracted_hex:
                    tsr_info["tsr_msg_imprint"] = extracted_hex.lower()
        except (subprocess.SubprocessError, OSError) as err:
            logger.warning("OpenSSL decoding error on %s: %s", tsr_path, err)

        msg_imprint_ok = False
        if tsr_info["tsr_msg_imprint"]:
            msg_imprint_ok = tsr_info["tsr_msg_imprint"] == manifest_sha256.lower()

        ca_candidates: list[str] = []
        if ca_file and os.path.exists(str(ca_file)):
            ca_candidates.append(str(ca_file))

        default_cas = [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/ca-bundle.pem",
        ]
        for c in default_cas:
            if os.path.exists(c) and c not in ca_candidates:
                ca_candidates.append(c)

        verify_success = False
        verify_output = ""
        cmd_base = ["openssl", "ts", "-verify", "-in", str(tsr_p), "-data", str(manifest_p)]

        for ca_path in ca_candidates:
            cmd = [*cmd_base, "-CAfile", ca_path]
            try:
                res_v = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
                output_str = (res_v.stdout + " " + res_v.stderr).strip()
                if res_v.returncode == 0 and "Verification: OK" in output_str:
                    verify_success = True
                    verify_output = f"OK (via CAfile: {ca_path})"
                    break
            except (subprocess.SubprocessError, OSError):
                pass

        if not verify_success and os.path.exists("/etc/ssl/certs"):
            cmd = [*cmd_base, "-CApath", "/etc/ssl/certs"]
            try:
                res_v = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
                output_str = (res_v.stdout + " " + res_v.stderr).strip()
                if res_v.returncode == 0 and "Verification: OK" in output_str:
                    verify_success = True
                    verify_output = "OK (via CApath: /etc/ssl/certs)"
            except (subprocess.SubprocessError, OSError):
                pass

        if not verify_success:
            for ca_path in ca_candidates:
                cmd = [*cmd_base, "-CAfile", ca_path, "-partial_chain"]
                try:
                    res_v = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
                    output_str = (res_v.stdout + " " + res_v.stderr).strip()
                    if res_v.returncode == 0 and "Verification: OK" in output_str:
                        verify_success = True
                        verify_output = f"OK (via partial chain CAfile: {ca_path})"
                        break
                except (subprocess.SubprocessError, OSError):
                    pass

        status_result = (
            "success" if (msg_imprint_ok and verify_success) else ("warning" if verify_success else "error")
        )

        return {
            "status": status_result,
            "verified": verify_success and msg_imprint_ok,
            "message_imprint_verified": msg_imprint_ok,
            "pki_chain_verified": verify_success,
            "manifest_sha256": manifest_sha256,
            "tsr_msg_imprint": tsr_info["tsr_msg_imprint"],
            "timestamp_utc": tsr_info["timestamp_utc"],
            "hash_algorithm": tsr_info["hash_algorithm"],
            "policy_oid": tsr_info["policy_oid"],
            "serial_number": tsr_info["serial_number"],
            "verification_details": verify_output or "OpenSSL chain verification failed or untrusted CA",
        }
