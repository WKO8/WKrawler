"""Environmental Provenance and Forensic Case Setup.

Captures system tool versions, NTP synchronization, codebase SHA-256 hash,
Tor pre-flight connectivity, and manages folder hierarchies according to ISO/IEC 27037.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import platform
import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from src.utils.proxy_manager import proxy_manager

logger = logging.getLogger(__name__)


class ProvenanceCollector:
    """Collects host provenance and pre-flight state for digital forensic investigations."""

    @staticmethod
    def calculate_code_hash(project_root: str | Path = ".") -> str:
        """Calcula o hash SHA-256 consolidado de todo o código-fonte Python da ferramenta."""
        hasher = hashlib.sha256()
        root_path = Path(project_root)
        try:
            for root, _, files in sorted(os.walk(root_path)):
                if any(ignored in root for ignored in (".git", "__pycache__", ".venv", "reports")):
                    continue
                for file in sorted(files):
                    if file.endswith(".py"):
                        file_path = os.path.join(root, file)
                        try:
                            with open(file_path, "rb") as f:
                                hasher.update(f.read())
                        except OSError as err:
                            logger.debug("Failed reading file %s for code hash: %s", file_path, err)
            return hasher.hexdigest()
        except Exception as err:
            logger.exception("Error calculating code hash: %s", err)
            return "ERROR_CALCULATING_CODE_HASH"

    @staticmethod
    async def get_ntp_sync_metadata() -> dict[str, Any]:
        """Verifica o estado de sincronismo NTP do relógio do sistema operacional
        para proveniência temporal."""
        try:
            process = await asyncio.create_subprocess_exec(
                "timedatectl",
                "status",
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
        except (OSError, FileNotFoundError) as err:
            logger.debug("timedatectl not available: %s", err)

        try:
            process = await asyncio.create_subprocess_exec(
                "chronyc",
                "tracking",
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
        except (OSError, FileNotFoundError) as err:
            logger.debug("chronyc not available: %s", err)

        return {
            "ntp_synchronized": False,
            "provider": "unverified",
            "message": "NTP status query unverified on host system.",
        }

    @staticmethod
    async def check_tor_egress_ip(proxy: str | None = None) -> dict[str, Any]:
        """Executa teste de Pre-Flight para verificar o IP de saída e o status do circuito Tor."""
        cmd = ["curl", "-sS", "--max-time", "15"]
        formatted_proxy = proxy_manager.format_proxy_for_curl(proxy)
        if formatted_proxy:
            cmd.extend(["--proxy", formatted_proxy])

        # 1. Consulta à API oficial do Tor Project
        cmd_tor = [*cmd, "https://check.torproject.org/api/ip"]
        try:
            process = await asyncio.create_subprocess_exec(
                *cmd_tor,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await process.communicate()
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
                    "timestamp_utc": datetime.now(UTC).isoformat(),
                }
        except Exception as err:
            logger.debug("Tor check API failed: %s", err)

        # 2. Fallback para serviço público de IP
        cmd_fallback = [*cmd, "https://api.ipify.org?format=json"]
        try:
            process = await asyncio.create_subprocess_exec(
                *cmd_fallback,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await process.communicate()
            if process.returncode == 0 and stdout:
                data = json.loads(stdout.decode("utf-8", errors="ignore"))
                ip = data.get("ip", "Unknown")
                is_tor = bool(proxy and "socks5" in proxy)
                print(
                    f"[+] Teste Pre-Flight de IP confirmado (ipify): Egress IP = {ip} | Proxy: {bool(proxy)}"
                )
                return {
                    "status": "success",
                    "is_tor": is_tor,
                    "egress_ip": ip,
                    "provider": "api.ipify.org",
                    "timestamp_utc": datetime.now(UTC).isoformat(),
                }
        except Exception as e:
            err_msg = f"Falha no teste Pre-Flight de IP: {e}"
            print(f"[!] Aviso: {err_msg}")
            return {
                "status": "warning",
                "is_tor": False,
                "egress_ip": "Unverified",
                "error": err_msg,
                "timestamp_utc": datetime.now(UTC).isoformat(),
            }

        return {
            "status": "warning",
            "is_tor": False,
            "egress_ip": "Unverified",
            "error": "Failed to determine egress IP via available providers",
            "timestamp_utc": datetime.now(UTC).isoformat(),
        }

    @classmethod
    async def get_system_metadata(
        cls,
        case_id: str | None = None,
        investigator_name: str | None = None,
        badge_id: str | None = None,
        agency: str | None = None,
        preflight_info: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Gera metadados ambientais consolidados da investigação (ISO/IEC 27037 §6)."""
        tools = {
            "curl": ["curl", "--version"],
            "exiftool": ["exiftool", "-ver"],
            "tor": ["tor", "--version"],
            "tcpdump": ["tcpdump", "--version"],
        }
        versions: dict[str, str] = {}

        for tool_name, tool_cmd in tools.items():
            try:
                proc = await asyncio.create_subprocess_exec(
                    *tool_cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, stderr = await proc.communicate()
                out_str = stdout.decode().strip() or stderr.decode().strip()
                versions[tool_name] = out_str.split("\n")[0] if out_str else "Available"
            except (OSError, FileNotFoundError):
                versions[tool_name] = "Not installed or not in PATH"
            except Exception as err:
                versions[tool_name] = f"Error: {err}"

        ntp_meta = await cls.get_ntp_sync_metadata()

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
            "wkrawler_code_sha256": cls.calculate_code_hash(),
            "curl_version_raw": versions.get("curl", "Unknown"),
            "exiftool_version": versions.get("exiftool", "Unknown"),
            "tor_version": versions.get("tor", "Unknown"),
            "tcpdump_version": versions.get("tcpdump", "Unknown"),
            "ntp_synchronization": ntp_meta,
            "platform": platform.platform(),
            "python_version": platform.python_version(),
            "timestamp_utc": datetime.now(UTC).isoformat(),
        }

    @staticmethod
    def create_case_structure(base_dir: str | Path, domain: str) -> dict[str, str]:
        """Cria estrutura de diretórios padronizada de custódia para o caso."""
        timestamp = datetime.now(UTC).strftime("%Y-%m-%d_%H-%M-%S")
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
    def save_metadata(case_path: str | Path, metadata: dict[str, Any]) -> None:
        """Salva metadata.json na raiz da pasta do caso pericial."""
        out_file = Path(case_path) / "metadata.json"
        with open(out_file, "w", encoding="utf-8") as f:
            json.dump(metadata, f, indent=4, ensure_ascii=False)
