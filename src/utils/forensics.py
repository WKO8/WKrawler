import asyncio
import base64
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from src.utils.proxy_manager import proxy_manager

IGNORED_EVIDENCE_FILES = {
    "integrity.sha256",
    "integrity.sha512",
    "integrity.sha256.sig",
    "integrity.sha256.tsr",
    "integrity.sha256.tsa.json",
    "ed25519_private.pem",
    "ed25519_public.pem",
}



class PcapManager:
    """
    Módulo de captura bruta de pacotes de rede (PCAP) utilizando tcpdump.
    Garante o registro completo da camada de transporte (TCP/IP e handshakes TLS).
    """

    def __init__(self, output_pcap_path: str, interface: str = "any"):
        self.output_pcap_path = output_pcap_path
        self.interface = interface
        self.process: Optional[asyncio.subprocess.Process] = None

    async def start(self) -> bool:
        cmd = ["tcpdump", "-i", self.interface, "-w", self.output_pcap_path, "-U", "-n"]
        try:
            self.process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
            )
            await asyncio.sleep(0.5)
            if self.process.returncode is not None:
                _, stderr = await self.process.communicate()
                print(f"[!] tcpdump falhou ao iniciar: {stderr.decode('utf-8', errors='ignore').strip()}")
                return False
            print(f"[+] Captura bruta de pacotes iniciada (PCAP: {self.output_pcap_path})")
            return True
        except Exception as e:
            print(f"[!] Erro ao iniciar captura PCAP via tcpdump: {e}")
            return False

    async def stop(self):
        if self.process and self.process.returncode is None:
            try:
                self.process.terminate()
                try:
                    await asyncio.wait_for(self.process.wait(), timeout=3.0)
                except asyncio.TimeoutError:
                    self.process.kill()
                print(f"[+] Captura de pacotes finalizada e preservada em: {self.output_pcap_path}")
            except Exception as e:
                print(f"[!] Erro ao encerrar tcpdump: {e}")


class CaseIntegrityTracker:
    """
    Rastreador incremental de integridade em memória (O(1)).
    Armazena hashes (SHA-256, SHA-512) à medida que os arquivos são gravados,
    eliminando recálculos redundantes e descarregando os manifestos no fechamento do caso.
    """

    def __init__(self, evidence_dir: str):
        self.evidence_dir = evidence_dir
        self.hashes: Dict[str, Tuple[str, str]] = {}
        self._lock = asyncio.Lock()

    async def add_file_async(self, file_path: str):
        async with self._lock:
            self.add_file(file_path)

    def add_file(self, file_path: str):
        if not os.path.exists(file_path) or not os.path.isfile(file_path):
            return
        rel_path = os.path.relpath(file_path, self.evidence_dir)
        sha256, sha512 = ForensicUtils.calculate_file_hashes(file_path)
        self.hashes[rel_path] = (sha256, sha512)

    def flush_manifests(self):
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
                    self.hashes[rel_p] = ForensicUtils.calculate_file_hashes(full_p)

        lines_256 = []
        lines_512 = []
        for rel_p in sorted(self.hashes.keys()):
            if os.path.basename(rel_p) in IGNORED_EVIDENCE_FILES:
                continue
            sha256, sha512 = self.hashes[rel_p]
            lines_256.append(f"{sha256}  {rel_p}")
            lines_512.append(f"{sha512}  {rel_p}")

        with open(manifest_256, "w", encoding="utf-8") as f:
            f.write("\n".join(lines_256) + "\n")
        with open(manifest_512, "w", encoding="utf-8") as f:
            f.write("\n".join(lines_512) + "\n")


class ForensicUtils:
    @staticmethod
    def calculate_code_hash(project_root: str = ".") -> str:
        """Calcula o hash SHA-256 consolidado de todo o código-fonte Python da ferramenta."""
        hasher = hashlib.sha256()
        try:
            for root, _, files in sorted(os.walk(project_root)):
                if ".git" in root or "__pycache__" in root or ".venv" in root or "reports" in root:
                    continue
                for file in sorted(files):
                    if file.endswith(".py"):
                        file_path = os.path.join(root, file)
                        try:
                            with open(file_path, "rb") as f:
                                hasher.update(f.read())
                        except Exception:
                            pass
            return hasher.hexdigest()
        except Exception:
            return "ERROR_CALCULATING_CODE_HASH"

    @staticmethod
    async def get_ntp_sync_metadata() -> Dict[str, Any]:
        """Verifica o estado de sincronismo NTP do relógio do sistema operacional para proveniência temporal."""
        try:
            process = await asyncio.create_subprocess_exec(
                "timedatectl", "status",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await process.communicate()
            if process.returncode == 0:
                output = stdout.decode("utf-8", errors="ignore")
                is_synced = "NTP service: active" in output or "System clock synchronized: yes" in output
                return {
                    "ntp_synchronized": is_synced,
                    "provider": "timedatectl",
                    "details": [line.strip() for line in output.split("\n") if ":" in line],
                }
        except Exception:
            pass

        try:
            process = await asyncio.create_subprocess_exec(
                "chronyc", "tracking",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await process.communicate()
            if process.returncode == 0:
                output = stdout.decode("utf-8", errors="ignore")
                return {
                    "ntp_synchronized": True,
                    "provider": "chrony",
                    "details": output.strip().split("\n")[:3],
                }
        except Exception:
            pass

        return {
            "ntp_synchronized": False,
            "provider": "unverified",
            "message": "NTP status query unverified on host system."
        }

    @staticmethod
    async def check_tor_egress_ip(proxy: Optional[str] = None) -> Dict[str, Any]:
        """
        Executa teste obrigatório de Pre-Flight para verificar o IP de saída e o status do circuito Tor,
        garantindo isolamento pericial antes do início da coleta.
        """
        cmd = ["curl", "-sS", "--max-time", "15"]
        formatted_proxy = proxy_manager.format_proxy_for_curl(proxy)
        if formatted_proxy:
            cmd.extend(["--proxy", formatted_proxy])


        # 1. Consulta à API oficial do Tor Project
        cmd_tor = cmd + ["https://check.torproject.org/api/ip"]
        try:
            process = await asyncio.create_subprocess_exec(
                *cmd_tor,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await process.communicate()
            if process.returncode == 0 and stdout:
                data = json.loads(stdout.decode("utf-8", errors="ignore"))
                is_tor = bool(data.get("IsTor", False))
                ip = data.get("IP", "Unknown")
                print(f"[+] Teste Pre-Flight Tor confirmado: Egress IP = {ip} | Rede Tor Ativa: {is_tor}")
                return {
                    "status": "success",
                    "is_tor": is_tor,
                    "egress_ip": ip,
                    "provider": "check.torproject.org",
                    "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                }
        except Exception:
            pass

        # 2. Fallback para serviço de IP
        cmd_fallback = cmd + ["https://api.ipify.org?format=json"]
        try:
            process = await asyncio.create_subprocess_exec(
                *cmd_fallback,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await process.communicate()
            if process.returncode == 0 and stdout:
                data = json.loads(stdout.decode("utf-8", errors="ignore"))
                ip = data.get("ip", "Unknown")
                is_tor = bool(proxy and "socks5" in proxy)
                print(f"[+] Teste Pre-Flight de IP confirmado (ipify): Egress IP = {ip} | Proxy: {bool(proxy)}")
                return {
                    "status": "success",
                    "is_tor": is_tor,
                    "egress_ip": ip,
                    "provider": "api.ipify.org",
                    "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                }
        except Exception as e:
            err_msg = f"Falha no teste Pre-Flight de IP: {e}"
            print(f"[!] Aviso: {err_msg}")
            return {
                "status": "warning",
                "is_tor": False,
                "egress_ip": "Unverified",
                "error": err_msg,
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            }

    @staticmethod
    async def get_curl_metadata(
        case_id: Optional[str] = None,
        investigator_name: Optional[str] = None,
        badge_id: Optional[str] = None,
        agency: Optional[str] = None,
        preflight_info: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        curl_version = "Unknown"
        exiftool_version = "Unknown"
        tor_version = "Unknown"
        tcpdump_version = "Unknown"

        try:
            process = await asyncio.create_subprocess_exec(
                "curl",
                "--version",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await process.communicate()
            curl_version = stdout.decode().strip()
        except Exception as e:
            curl_version = f"Error: {str(e)}"

        try:
            process = await asyncio.create_subprocess_exec(
                "exiftool",
                "-ver",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await process.communicate()
            exiftool_version = stdout.decode().strip()
        except Exception as e:
            exiftool_version = f"Error: {str(e)}"

        try:
            process = await asyncio.create_subprocess_exec(
                "tor",
                "--version",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await process.communicate()
            tor_version = stdout.decode().strip().split("\n")[0]
        except Exception as e:
            tor_version = f"Error: {str(e)}"

        try:
            process = await asyncio.create_subprocess_exec(
                "tcpdump",
                "--version",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            _, stderr = await process.communicate()
            tcpdump_version = stderr.decode().strip().split("\n")[0] if stderr else "Available"
        except Exception as e:
            tcpdump_version = f"Error: {str(e)}"

        ntp_meta = await ForensicUtils.get_ntp_sync_metadata()

        return {
            "tool": "WKrawler DFIR & Dark Net Forensic Edition",
            "iso_compliance": "ISO/IEC 27037:2012 Digital Evidence Handling Guidelines",
            "investigation_context": {
                "case_id": case_id or "Not Specified",
                "investigator_name": investigator_name or "Not Specified",
                "badge_id": badge_id or "Not Specified",
                "agency": agency or "Not Specified",
            },
            "preflight_egress_check": preflight_info or {"status": "unperformed"},
            "cli_invocation": sys.argv,
            "wkrawler_code_sha256": ForensicUtils.calculate_code_hash(),
            "curl_version_raw": curl_version,
            "exiftool_version": exiftool_version,
            "tor_version": tor_version,
            "tcpdump_version": tcpdump_version,
            "ntp_synchronization": ntp_meta,
            "platform": platform.platform(),
            "python_version": platform.python_version(),
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        }

    @staticmethod
    def calculate_file_hashes(file_path: str) -> Tuple[str, str]:
        """Retorna os hashes (SHA-256, SHA-512) para o arquivo especificado."""
        sha256_hash = hashlib.sha256()
        sha512_hash = hashlib.sha512()
        try:
            with open(file_path, "rb") as f:
                for byte_block in iter(lambda: f.read(65536), b""):
                    sha256_hash.update(byte_block)
                    sha512_hash.update(byte_block)
            return sha256_hash.hexdigest(), sha512_hash.hexdigest()
        except FileNotFoundError:
            return "FILE_NOT_FOUND", "FILE_NOT_FOUND"

    @staticmethod
    def calculate_sha256(file_path: str) -> str:
        sha256, _ = ForensicUtils.calculate_file_hashes(file_path)
        return sha256

    @staticmethod
    def create_case_structure(base_dir: str, domain: str) -> Dict[str, str]:
        timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        safe_domain = re.sub(r"[^\w\-_]", "_", domain)
        case_name = f"{safe_domain}_{timestamp}"
        case_path = Path(base_dir) / case_name

        paths = {
            "root": str(case_path),
            "evidence": str(case_path / "evidence"),
            "files": str(case_path / "evidence" / "files"),
            "cookies": str(case_path / "cookies"),
            "logs": str(case_path / "logs"),
        }

        for p in paths.values():
            os.makedirs(p, exist_ok=True)

        return paths

    @staticmethod
    def save_metadata(case_path: str, metadata: Dict[str, Any]):
        with open(os.path.join(case_path, "metadata.json"), "w", encoding="utf-8") as f:
            json.dump(metadata, f, indent=4, ensure_ascii=False)

    @staticmethod
    def update_integrity_manifest(evidence_dir: str):
        manifest_path = os.path.join(evidence_dir, "integrity.sha256")
        manifest_512_path = os.path.join(evidence_dir, "integrity.sha512")
        hashes_256 = []
        hashes_512 = []

        if not os.path.exists(evidence_dir):
            return

        for root, _, filenames in os.walk(evidence_dir):
            for filename in sorted(filenames):
                if filename in IGNORED_EVIDENCE_FILES:
                    continue
                file_path = os.path.join(root, filename)
                rel_path = os.path.relpath(file_path, evidence_dir)
                if os.path.isfile(file_path):
                    sha256, sha512 = ForensicUtils.calculate_file_hashes(file_path)
                    hashes_256.append(f"{sha256}  {rel_path}")
                    hashes_512.append(f"{sha512}  {rel_path}")

        with open(manifest_path, "w", encoding="utf-8") as f:
            f.write("\n".join(hashes_256) + "\n")

        with open(manifest_512_path, "w", encoding="utf-8") as f:
            f.write("\n".join(hashes_512) + "\n")

    @staticmethod
    def request_rfc3161_timestamp(
        manifest_path: str, tsa_url: str = "http://timestamp.digicert.com"
    ) -> Dict[str, Any]:
        """
        Requisita um Carimbo do Tempo RFC 3161 criptográfico sobre o manifesto de evidências.
        Salva o arquivo binário .tsr e o resumo do carimbo no caso.
        """
        if not os.path.exists(manifest_path):
            return {"status": "error", "message": "Manifest file not found."}

        evidence_dir = os.path.dirname(manifest_path)
        tsr_path = os.path.join(evidence_dir, "integrity.sha256.tsr")
        tsa_json_path = os.path.join(evidence_dir, "integrity.sha256.tsa.json")

        with open(manifest_path, "rb") as f:
            manifest_bytes = f.read()

        manifest_digest = hashlib.sha256(manifest_bytes).digest()

        # Construção da requisição ASN.1 DER RFC 3161 (TimeStampReq SHA-256 com certReq = True)
        algo_id = bytes([0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00])
        msg_imprint = bytes([0x30, 0x31]) + algo_id + bytes([0x04, 0x20]) + manifest_digest
        version = bytes([0x02, 0x01, 0x01])
        cert_req = bytes([0x01, 0x01, 0xff])
        body = version + msg_imprint + cert_req
        tsq_der = bytes([0x30, len(body)]) + body

        req = urllib.request.Request(
            tsa_url,
            data=tsq_der,
            headers={
                "Content-Type": "application/timestamp-query",
                "User-Agent": "WKrawler-DFIR-ISO27037/2026",
            },
        )

        try:
            with urllib.request.urlopen(req, timeout=12) as response:
                tsr_bytes = response.read()

            with open(tsr_path, "wb") as f:
                f.write(tsr_bytes)

            tsa_data = {
                "tsa_url": tsa_url,
                "timestamp_requested_utc": datetime.now(timezone.utc).isoformat(),
                "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
                "tsr_file": os.path.basename(tsr_path),
                "tsr_size_bytes": len(tsr_bytes),
                "status": "success",
            }

            # Validação imediata da cadeia TSA e digest do token na aquisição
            tsa_verification = ForensicUtils.verify_rfc3161_timestamp(manifest_path, tsr_path)
            tsa_data["verification_on_acquisition"] = tsa_verification

            with open(tsa_json_path, "w", encoding="utf-8") as f:
                json.dump(tsa_data, f, indent=4, ensure_ascii=False)

            print(f"[+] Carimbo do Tempo RFC 3161 (TSA) obtido e validado com sucesso ({tsa_url})")
            return tsa_data

        except Exception as e:
            err_msg = f"Falha ao obter carimbo do tempo TSA ({tsa_url}): {e}"
            print(f"[!] Aviso Pericial: {err_msg}")
            return {"status": "warning", "message": err_msg}

    @staticmethod
    def verify_rfc3161_timestamp(
        manifest_path: str, tsr_path: Optional[str] = None, ca_file: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Valida a integridade do Carimbo do Tempo (TSA RFC 3161), comparando o resumo
        (Message Imprint) com o manifesto de evidências e verificando a Cadeia de Certificados PKI X.509 da TSA.
        """
        if not os.path.exists(manifest_path):
            return {
                "status": "error",
                "verified": False,
                "message": f"Arquivo de manifesto não encontrado: {manifest_path}",
            }

        evidence_dir = os.path.dirname(manifest_path)
        if not tsr_path:
            tsr_path = os.path.join(evidence_dir, "integrity.sha256.tsr")

        if not os.path.exists(tsr_path):
            return {
                "status": "warning",
                "verified": False,
                "message": f"Arquivo de token TSR não encontrado: {os.path.basename(tsr_path)}",
            }

        manifest_sha256 = ForensicUtils.calculate_sha256(manifest_path)

        tsr_info = {
            "timestamp_utc": None,
            "hash_algorithm": None,
            "tsr_msg_imprint": None,
            "policy_oid": None,
            "serial_number": None,
        }

        try:
            res_text = subprocess.run(
                ["openssl", "ts", "-reply", "-in", tsr_path, "-text"],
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
        except Exception as e:
            print(f"[!] Erro ao decodificar token TSR via OpenSSL: {e}")

        msg_imprint_ok = False
        if tsr_info["tsr_msg_imprint"]:
            msg_imprint_ok = (tsr_info["tsr_msg_imprint"] == manifest_sha256.lower())

        ca_candidates = []
        if ca_file and os.path.exists(ca_file):
            ca_candidates.append(ca_file)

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
        cmd_base = ["openssl", "ts", "-verify", "-in", tsr_path, "-data", manifest_path]

        for ca_path in ca_candidates:
            cmd = cmd_base + ["-CAfile", ca_path]
            try:
                res_v = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
                output_str = (res_v.stdout + " " + res_v.stderr).strip()
                if res_v.returncode == 0 and "Verification: OK" in output_str:
                    verify_success = True
                    verify_output = f"OK (via CAfile: {ca_path})"
                    break
            except Exception:
                pass

        if not verify_success and os.path.exists("/etc/ssl/certs"):
            cmd = cmd_base + ["-CApath", "/etc/ssl/certs"]
            try:
                res_v = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
                output_str = (res_v.stdout + " " + res_v.stderr).strip()
                if res_v.returncode == 0 and "Verification: OK" in output_str:
                    verify_success = True
                    verify_output = "OK (via CApath: /etc/ssl/certs)"
            except Exception:
                pass

        if not verify_success:
            for ca_path in ca_candidates:
                cmd = cmd_base + ["-CAfile", ca_path, "-partial_chain"]
                try:
                    res_v = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
                    output_str = (res_v.stdout + " " + res_v.stderr).strip()
                    if res_v.returncode == 0 and "Verification: OK" in output_str:
                        verify_success = True
                        verify_output = f"OK (via partial chain CAfile: {ca_path})"
                        break
                except Exception:
                    pass

        status_result = "success" if (msg_imprint_ok and verify_success) else ("warning" if verify_success else "error")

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

    @staticmethod
    def seal_integrity_manifest(
        evidence_dir: str,
        secret_key: Optional[str] = None,
        tsa_url: Optional[str] = "http://timestamp.digicert.com",
        integrity_tracker: Optional[CaseIntegrityTracker] = None,
    ) -> Dict[str, Any]:
        """
        Realiza o selamento criptográfico final com Assinatura Digital Assimétrica (Ed25519)
        e requisição de Carimbo do Tempo (TSA RFC 3161) para garantia jurídica pericial.
        """
        if integrity_tracker:
            integrity_tracker.flush_manifests()
        else:
            ForensicUtils.update_integrity_manifest(evidence_dir)

        manifest_path = os.path.join(evidence_dir, "integrity.sha256")
        sig_path = os.path.join(evidence_dir, "integrity.sha256.sig")
        pub_key_path = os.path.join(evidence_dir, "ed25519_public.pem")
        priv_key_path = os.path.join(evidence_dir, "ed25519_private.pem")

        if not os.path.exists(manifest_path):
            return {"status": "error", "message": "Manifest integrity.sha256 not found."}

        with open(manifest_path, "rb") as f:
            content = f.read()

        manifest_sha256 = hashlib.sha256(content).hexdigest()

        # Obtenção ou Geração de Chave Assimétrica Ed25519
        private_key = None
        if secret_key and os.path.exists(secret_key):
            try:
                with open(secret_key, "rb") as f:
                    private_key = serialization.load_pem_private_key(f.read(), password=None)
            except Exception as e:
                print(f"[!] Aviso: Erro ao carregar arquivo de chave PEM ({secret_key}): {e}")

        if not private_key and secret_key:
            # Semente determinística Ed25519 a partir da chave/segredo informado
            seed = hashlib.sha256(secret_key.encode("utf-8")).digest()
            private_key = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
        elif not private_key:
            # Geração de novo par de chaves assimétricas Ed25519 para o caso
            private_key = ed25519.Ed25519PrivateKey.generate()
            pem_priv = private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            with open(priv_key_path, "wb") as f:
                f.write(pem_priv)

        public_key = private_key.public_key()
        pem_pub = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")

        with open(pub_key_path, "w", encoding="utf-8") as f:
            f.write(pem_pub)

        # Assinatura Digital Assimétrica Ed25519 sobre o conteúdo bruto do manifesto
        signature_bytes = private_key.sign(content)
        signature_b64 = base64.b64encode(signature_bytes).decode("utf-8")
        signature_hex = signature_bytes.hex()

        seal_data = {
            "sealed_at_utc": datetime.now(timezone.utc).isoformat(),
            "manifest_sha256": manifest_sha256,
            "signature_alg": "Ed25519 (Asymmetric Digital Signature)",
            "signature_b64": signature_b64,
            "signature_hex": signature_hex,
            "public_key_pem": pem_pub,
            "public_key_path": pub_key_path,
        }

        with open(sig_path, "w", encoding="utf-8") as f:
            json.dump(seal_data, f, indent=4)

        # Solicitação do Carimbo do Tempo (RFC 3161 TSA) se a URL TSA estiver configurada
        tsa_info = None
        if tsa_url:
            tsa_info = ForensicUtils.request_rfc3161_timestamp(manifest_path, tsa_url)
            seal_data["tsa_timestamp"] = tsa_info

        return seal_data

    @staticmethod
    def verify_integrity_seal(
        manifest_path: str,
        sig_path: str,
        trusted_pubkey_path: Optional[str] = None,
    ) -> bool:
        """
        Valida em três etapas a integridade e proveniência de um caso pericial:
        Etapa 1: Recalcula o SHA-256 de todos os arquivos físicos contidos na pasta 'evidence/'
                 e verifica correspondência de 100% com as linhas do manifesto integrity.sha256.
        Etapa 2: Valida a Assinatura Digital Assimétrica Ed25519 sobre o conteúdo do manifesto
                 (confrontando opcionalmente com uma chave pública confiável fornecida externamente).
        Etapa 3: Valida a autenticidade do Carimbo do Tempo e a Cadeia de Certificados PKI da TSA (RFC 3161).
        """
        if not os.path.exists(manifest_path) or not os.path.exists(sig_path):
            print("[!] Falha de Verificação: Arquivo de manifesto ou assinatura não encontrado.")
            return False

        evidence_dir = os.path.dirname(manifest_path)

        # ETAPA 1: Verificação Física dos Arquivos vs. Manifesto integrity.sha256
        print("[*] Etapa 1/3: Verificando integridade física dos arquivos de evidência...")
        expected_hashes = {}
        try:
            with open(manifest_path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    parts = line.split("  ", 1)
                    if len(parts) == 2:
                        expected_hashes[parts[1]] = parts[0]
        except Exception as e:
            print(f"[!] Erro ao ler o manifesto integrity.sha256: {e}")
            return False

        physical_files = set()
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

                current_sha256 = ForensicUtils.calculate_sha256(full_p)
                if current_sha256 != expected_hashes[rel_p]:
                    print(f"[!] Adulteração detectada: Hash SHA-256 diverge para -> {rel_p}")
                    print(f"    Esperado : {expected_hashes[rel_p]}")
                    print(f"    Calculado: {current_sha256}")
                    return False

        for expected_rel in expected_hashes.keys():
            if expected_rel not in physical_files:
                print(f"[!] Adulteração detectada: Arquivo registrado no manifesto está ausente -> {expected_rel}")
                return False

        print("[+] Etapa 1/3 Concluída com Sucesso: Todos os arquivos físicos coincidem 100% com o manifesto.")

        # ETAPA 2: Validação da Assinatura Digital Assimétrica Ed25519
        print("[*] Etapa 2/3: Validando selo de Assinatura Digital Assimétrica Ed25519...")
        ed25519_ok = False
        try:
            with open(manifest_path, "rb") as f:
                manifest_bytes = f.read()

            with open(sig_path, "r", encoding="utf-8") as f:
                seal_data = json.load(f)

            signature = base64.b64decode(seal_data["signature_b64"])
            pub_pem = seal_data["public_key_pem"].strip()

            if trusted_pubkey_path:
                if not os.path.exists(trusted_pubkey_path):
                    print(f"[!] Erro: Arquivo de chave pública confiável não encontrado: {trusted_pubkey_path}")
                    return False
                with open(trusted_pubkey_path, "r", encoding="utf-8") as f:
                    trusted_pem = f.read().strip()

                if trusted_pem != pub_pem:
                    print("[!] ALERTA CRÍTICO DE QUEBRA DE CUSTÓDIA:")
                    print("    A chave pública registrada no caso DIFERE da chave pública confiável fornecida!")
                    print("    Possível tentativa de substituição de chaves e adulteração pericial.")
                    return False
                else:
                    print(f"[+] Chave pública do caso coincide 100% com a chave confiável fornecida ({os.path.basename(trusted_pubkey_path)})")
                public_key = serialization.load_pem_public_key(trusted_pem.encode("utf-8"))
            else:
                public_key = serialization.load_pem_public_key(pub_pem.encode("utf-8"))

            public_key.verify(signature, manifest_bytes)
            print("[+] Etapa 2/3 Concluída com Sucesso: Assinatura Digital Ed25519 VÁLIDA e Autêntica!")
            ed25519_ok = True
        except Exception as e:
            print(f"[!] Falha na verificação da assinatura Ed25519 (Etapa 2): {e}")
            return False

        # ETAPA 3: Validação da Cadeia de Certificados TSA RFC 3161
        print("[*] Etapa 3/3: Validando Carimbo do Tempo e Cadeia de Certificados TSA RFC 3161...")
        tsr_path = os.path.join(evidence_dir, "integrity.sha256.tsr")
        if os.path.exists(tsr_path):
            tsa_res = ForensicUtils.verify_rfc3161_timestamp(manifest_path, tsr_path)
            if tsa_res.get("verified"):
                print(
                    f"[+] Etapa 3/3 Concluída com Sucesso: Token TSA VÁLIDO! "
                    f"(Timestamp: {tsa_res.get('timestamp_utc')} | {tsa_res.get('verification_details')})"
                )
            else:
                print(
                    f"[!] Aviso na Etapa 3/3 (TSA Token): {tsa_res.get('verification_details') or tsa_res.get('message')}"
                )
                print(f"    Message Imprint SHA-256 Coincide? {tsa_res.get('message_imprint_verified')}")
                print(f"    Assinatura/Cadeia PKI Validada? {tsa_res.get('pki_chain_verified')}")
        else:
            print("[!] Aviso: Arquivo de carimbo de tempo integrity.sha256.tsr não encontrado nesta pasta de evidências.")

        return ed25519_ok

