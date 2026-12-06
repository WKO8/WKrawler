"""Independent Case Auditor & Sealer for DFIR Chain of Custody (ISO/IEC 27037).

Executes rigorous 3-step verification:
- Stage 1: Physical evidence integrity against integrity.sha256
- Stage 2: Ed25519 asymmetric cryptographic signature validation
- Stage 3: RFC 3161 Trusted Timestamp Authority (TSA) and X.509 PKI chain validation
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from src.exceptions import (
    ManifestNotFoundError,
)
from src.forensics.key_store import write_private_key
from src.forensics.integrity import (
    IGNORED_EVIDENCE_FILES,
    CaseIntegrityTracker,
    StreamingHashService,
)
from src.forensics.signing import Ed25519Signer
from src.forensics.timestamp import Rfc3161TsaClient
from src.interfaces.base_forensics import ICaseAuditor

logger = logging.getLogger(__name__)


class CaseAuditor(ICaseAuditor):
    """Orchestrates 3-tier forensic auditing and cryptographic sealing."""

    def __init__(
        self,
        hasher: StreamingHashService | None = None,
        tsa_client: Rfc3161TsaClient | None = None,
    ) -> None:
        self.hasher = hasher or StreamingHashService()
        self.tsa_client = tsa_client or Rfc3161TsaClient()

    def seal_case(
        self,
        evidence_dir: str | Path,
        secret_key: str | None = None,
        tsa_url: str | None = "http://timestamp.digicert.com",
        integrity_tracker: CaseIntegrityTracker | None = None,
        key_dir: str | Path | None = None,
    ) -> dict[str, Any]:
        """Realiza o selamento criptográfico final com Ed25519 e Carimbo do Tempo TSA RFC 3161.

        Quando nenhuma chave é fornecida, uma chave Ed25519 é gerada e a parte privada é gravada FORA
        da pasta de evidências (ver ``key_store``), para que quem recebe o pacote não receba a chave.
        """
        ev_path = Path(evidence_dir)

        if integrity_tracker:
            integrity_tracker.flush_manifests()
        else:
            self._update_manifests_fallback(ev_path)

        manifest_path = ev_path / "integrity.sha256"
        sig_path = ev_path / "integrity.sha256.sig"
        pub_key_path = ev_path / "ed25519_public.pem"
        private_key_path: Path | None = None

        if not manifest_path.is_file():
            raise ManifestNotFoundError(f"Manifest integrity.sha256 not found in {evidence_dir}")

        with open(manifest_path, "rb") as f:
            content = f.read()

        manifest_sha256 = hashlib.sha256(content).hexdigest()

        # Signer resolution
        if secret_key and Path(secret_key).is_file():
            signer = Ed25519Signer.from_private_key_file(secret_key)
        elif secret_key:
            signer = Ed25519Signer.from_seed(secret_key)
        else:
            signer = Ed25519Signer.generate()
            private_key_path = write_private_key(signer.export_private_key_pem(), ev_path.parent.name, key_dir)

        pem_pub_bytes = signer.export_public_key_pem()
        pem_pub = pem_pub_bytes.decode("utf-8")
        with open(pub_key_path, "w", encoding="utf-8") as f:
            f.write(pem_pub)

        # Assinatura digital assimétrica sobre o conteúdo do manifesto
        signature_bytes = signer.sign(content)
        signature_b64 = base64.b64encode(signature_bytes).decode("utf-8")
        signature_hex = signature_bytes.hex()

        seal_data: dict[str, Any] = {
            "sealed_at_utc": datetime.now(UTC).isoformat(),
            "manifest_sha256": manifest_sha256,
            "signature_alg": "Ed25519 (Asymmetric Digital Signature)",
            "signature_b64": signature_b64,
            "signature_hex": signature_hex,
            "public_key_pem": pem_pub,
            "public_key_path": str(pub_key_path),
        }

        with open(sig_path, "w", encoding="utf-8") as f:
            json.dump(seal_data, f, indent=4)

        if tsa_url:
            client = Rfc3161TsaClient(tsa_url=tsa_url)
            tsa_info = client.request_timestamp_for_manifest(manifest_path)
            seal_data["tsa_timestamp"] = tsa_info

        # The location of the private key is returned to the operator but never written into the package.
        if private_key_path is not None:
            return {**seal_data, "private_key_path": str(private_key_path)}
        return seal_data

    def _update_manifests_fallback(self, ev_path: Path) -> None:
        """Fallback manifest generator if CaseIntegrityTracker was not utilized."""
        tracker = CaseIntegrityTracker(str(ev_path), hasher=self.hasher)
        tracker.flush_manifests()

    def audit_case(
        self,
        case_or_manifest_path: str | Path,
        sig_path: str | Path | None = None,
        trusted_pubkey_path: str | Path | None = None,
        ts_cert_path: str | Path | None = None,
    ) -> bool:
        """Executa auditoria em 3 etapas de um caso de evidências periciais.

        Suporta tanto o caminho da pasta do caso quanto (manifest_path, sig_path).
        """
        target_path = Path(case_or_manifest_path)
        if target_path.is_file():
            manifest_path = target_path
            evidence_dir = target_path.parent
            if sig_path:
                signature_path = Path(sig_path)
            else:
                signature_path = evidence_dir / "integrity.sha256.sig"
        else:
            evidence_dir = target_path / "evidence" if (target_path / "evidence").is_dir() else target_path
            manifest_path = evidence_dir / "integrity.sha256"
            signature_path = Path(sig_path) if sig_path else evidence_dir / "integrity.sha256.sig"

        if not manifest_path.is_file() or not signature_path.is_file():
            print(
                f"[!] Falha de Verificação: Arquivo de manifesto ou assinatura "
                f"não encontrado em {evidence_dir}."
            )
            return False

        # ETAPA 1: Verificação Física dos Arquivos
        print("[*] Etapa 1/3: Verificando integridade física dos arquivos de evidência...")
        expected_hashes: dict[str, str] = {}
        try:
            with open(manifest_path, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    parts = line.split("  ", 1)
                    if len(parts) == 2:
                        expected_hashes[parts[1]] = parts[0]
        except OSError as err:
            logger.error("Erro ao ler o manifesto: %s", err)
            print(f"[!] Erro ao ler o manifesto integrity.sha256: {err}")
            return False

        physical_files: set[str] = set()
        for root, _, filenames in os.walk(evidence_dir):
            for filename in filenames:
                if filename in IGNORED_EVIDENCE_FILES:
                    continue
                full_p = os.path.join(root, filename)
                rel_p = os.path.relpath(full_p, evidence_dir)
                physical_files.add(rel_p)

                if rel_p not in expected_hashes:
                    print(f"[!] Adulteração detectada: Arquivo extra não registrado no manifesto -> {rel_p}")
                    return False

                current_sha256 = self.hasher.hash_file(full_p)
                if current_sha256 != expected_hashes[rel_p]:
                    print(f"[!] Adulteração detectada: Hash SHA-256 diverge para -> {rel_p}")
                    print(f"    Esperado : {expected_hashes[rel_p]}")
                    print(f"    Calculado: {current_sha256}")
                    return False

        for expected_rel in expected_hashes:
            if expected_rel not in physical_files:
                print(
                    "[!] Adulteração detectada: Arquivo registrado no manifesto "
                    f"está ausente -> {expected_rel}"
                )
                return False

        print(
            "[+] Etapa 1/3 Concluída com Sucesso: Todos os arquivos físicos coincidem 100% com o manifesto."
        )

        # ETAPA 2: Validação da Assinatura Digital Assimétrica Ed25519
        print("[*] Etapa 2/3: Validando selo de Assinatura Digital Assimétrica Ed25519...")
        ed25519_ok = False
        try:
            with open(manifest_path, "rb") as f:
                manifest_bytes = f.read()

            with open(signature_path, encoding="utf-8") as f:
                seal_data = json.load(f)

            signature = base64.b64decode(seal_data["signature_b64"])
            pub_pem = seal_data["public_key_pem"].strip()

            if trusted_pubkey_path:
                pub_p = Path(trusted_pubkey_path)
                if not pub_p.is_file():
                    print(
                        f"[!] Erro: Arquivo de chave pública confiável não encontrado: {trusted_pubkey_path}"
                    )
                    return False
                with open(pub_p, encoding="utf-8") as f:
                    trusted_pem = f.read().strip()

                if trusted_pem != pub_pem:
                    print("[!] ALERTA CRÍTICO DE QUEBRA DE CUSTÓDIA:")
                    print(
                        "    A chave pública registrada no caso DIFERE da chave pública confiável fornecida!"
                    )
                    print("    Possível tentativa de substituição de chaves e adulteração pericial.")
                    return False
                else:
                    print(
                        "[+] Chave pública do caso coincide 100% com a chave confiável "
                        f"fornecida ({pub_p.name})"
                    )
                signer = Ed25519Signer.from_public_key_pem(trusted_pem.encode("utf-8"))
            else:
                signer = Ed25519Signer.from_public_key_pem(pub_pem.encode("utf-8"))

            is_valid = signer.verify(manifest_bytes, signature)
            if not is_valid:
                print("[!] Falha na verificação da assinatura Ed25519 (Etapa 2): Assinatura inválida.")
                return False

            print("[+] Etapa 2/3 Concluída com Sucesso: Assinatura Digital Ed25519 VÁLIDA e Autêntica!")
            ed25519_ok = True
        except (json.JSONDecodeError, KeyError, ValueError) as err:
            logger.warning("Falha de formato no selo de assinatura: %s", err)
            print(f"[!] Falha na verificação da assinatura Ed25519 (Etapa 2): {err}")
            return False
        except Exception as err:
            logger.exception("Erro inesperado na verificação Ed25519: %s", err)
            print(f"[!] Falha na verificação da assinatura Ed25519 (Etapa 2): {err}")
            return False

        # ETAPA 3: Validação da Cadeia de Certificados TSA RFC 3161
        print("[*] Etapa 3/3: Validando Carimbo do Tempo e Cadeia de Certificados TSA RFC 3161...")
        tsr_path = evidence_dir / "integrity.sha256.tsr"
        if tsr_path.is_file():
            tsa_res = self.tsa_client.verify_timestamp_details(
                str(manifest_path), str(tsr_path), ts_cert_path
            )
            if tsa_res.get("verified"):
                print(
                    f"[+] Etapa 3/3 Concluída com Sucesso: Token TSA VÁLIDO! "
                    f"(Timestamp: {tsa_res.get('timestamp_utc')} | {tsa_res.get('verification_details')})"
                )
            else:
                tsa_msg = tsa_res.get("verification_details") or tsa_res.get("message")
                print(f"[!] Aviso na Etapa 3/3 (TSA Token): {tsa_msg}")
                print(f"    Message Imprint SHA-256 Coincide? {tsa_res.get('message_imprint_verified')}")
                print(f"    Assinatura/Cadeia PKI Validada? {tsa_res.get('pki_chain_verified')}")
        else:
            print(
                "[!] Aviso: Arquivo de carimbo de tempo integrity.sha256.tsr "
                "não encontrado nesta pasta de evidências."
            )

        return ed25519_ok
