"""Plain Text Forensic Technical Report Exporter (ISO/IEC 27037).

Generates human-readable technical report files documenting target URLs, SHA-256 hashes,
visual screenshots, civil identification documents, crypto wallets, and EXIF metadata.
"""

from __future__ import annotations

import logging
from typing import Any

from src.exceptions import ReportExportError
from src.interfaces.base_exporter import IReportExporter

logger = logging.getLogger(__name__)


class TxtReportExporter(IReportExporter):
    """Exports a CrawlerGraph instance to a plain-text technical forensic report."""

    def export(self, graph: Any, output_path: str, **kwargs: Any) -> None:
        """Serialize crawler graph nodes to a structured technical report file."""
        try:
            with open(output_path, "w", encoding="utf-8") as f:
                f.write("=== RELATÓRIO DE EVIDÊNCIAS FORENSES — WKRAWLER DFIR & DARK NET EDITION ===\n")
                f.write(
                    "Padrão Internacional ISO/IEC 27037:2012 — "
                    "Diretrizes para Tratamento de Evidência Digital\n\n"
                )

                for node, data in graph.graph.nodes(data=True):
                    node_data = dict(data)
                    related_links = node_data.pop("related_links", [])
                    downloaded_files = node_data.pop("downloaded_files_metadata", [])
                    found_terms = node_data.pop("found_terms", {})

                    f.write(f"URL Alvo: {node}\n")
                    f.write(f"  Motor de Coleta: {node_data.get('engine_used', 'native')}\n")
                    f.write(f"  SHA-256 HTML: {node_data.get('html_sha256', 'N/A')}\n")
                    f.write(f"  SHA-256 Trace: {node_data.get('trace_sha256', 'N/A')}\n")
                    if node_data.get("screenshot_path"):
                        f.write(f"  Screenshot Fixação Visual: {node_data.get('screenshot_path')}\n")

                    if found_terms:
                        f.write("  Termos de Busca Encontrados:\n")
                        f.writelines(
                            f"    - '{term}': {count} ocorrências\n" for term, count in found_terms.items()
                        )

                    # Documentos de Identificação Civil
                    id_keys = [
                        ("cpfs", "CPF (Brasil)"),
                        ("ssns", "Social Security Number - SSN (EUA)"),
                        ("dnis", "DNI / NIE (Espanha)"),
                        ("codice_fiscale", "Codice Fiscale (Itália)"),
                        ("ninos", "National Insurance Number - NINO (Reino Unido)"),
                        ("snils", "СНИЛС / SNILS (Rússia)"),
                        ("inns", "ИНН / INN (Rússia)"),
                        ("cnpjs", "CNPJ (Brasil)"),
                    ]
                    has_ids = any(node_data.get(k) for k, _ in id_keys)
                    if has_ids:
                        f.write("  Documentos de Identificação Civil (Nacional & Internacional):\n")
                        for k, label in id_keys:
                            ids = node_data.pop(k, [])
                            if ids:
                                f.writelines(f"    - [{label}]: {item}\n" for item in ids)

                    # Criptoativos
                    crypto_keys = [
                        ("btc_wallets", "Bitcoin (BTC)"),
                        ("eth_wallets", "Ethereum (ETH)"),
                        ("sol_wallets", "Solana (SOL)"),
                        ("doge_wallets", "Dogecoin (DOGE)"),
                        ("xmr_wallets", "Monero (XMR)"),
                        ("trx_wallets", "Tron/USDT (TRX)"),
                        ("ltc_wallets", "Litecoin (LTC)"),
                        ("xrp_wallets", "Ripple (XRP)"),
                    ]
                    has_crypto = any(node_data.get(k) for k, _ in crypto_keys)
                    if has_crypto:
                        f.write("  Carteiras de Criptomoedas:\n")
                        for k, label in crypto_keys:
                            wallets = node_data.pop(k, [])
                            if wallets:
                                f.writelines(f"    - [{label}]: {w}\n" for w in wallets)

                    # Artefatos Dark Net & Forenses
                    darknet_keys = [
                        ("onion_addresses", "Endereços Onion v3"),
                        ("pgp_keys", "Chaves Públicas PGP/GPG"),
                        ("ssh_keys", "Chaves Públicas SSH"),
                        ("ip_addresses", "Endereços IP"),
                        ("password_hashes", "Hashes de Senha"),
                    ]
                    has_darknet = any(node_data.get(k) for k, _ in darknet_keys)
                    if has_darknet:
                        f.write("  Artefatos Forenses & Dark Net:\n")
                        for k, label in darknet_keys:
                            artifacts = node_data.pop(k, [])
                            if artifacts:
                                f.write(f"    - {label}:\n")
                                for art in artifacts:
                                    if "\n" in str(art):
                                        f.write(f"      {art}\n")
                                    else:
                                        f.write(f"      - {art}\n")

                    f.write("  Entidades OSINT Gerais:\n")
                    for k, v in node_data.items():
                        if v and k not in (
                            "engine_used",
                            "html_sha256",
                            "trace_sha256",
                            "parent_url",
                            "depth",
                            "screenshot_path",
                        ):
                            f.write(f"    - {k}: {v}\n")

                    if downloaded_files:
                        f.write("  Anexos & Metadados EXIF Brutos:\n")
                        for file_info in downloaded_files:
                            if isinstance(file_info, dict):
                                f.write(f"    - Arquivo: {file_info.get('filename')}\n")
                                f.write(f"      URL: {file_info.get('url')}\n")
                                f.write(f"      EXIF JSON: {file_info.get('exif_json_path')}\n")

                    if related_links:
                        f.write("  Links Relacionados Encontrados:\n")
                        f.writelines(f"    - {link}\n" for link in related_links)
                    f.write("\n" + "-" * 70 + "\n\n")

            logger.info("TXT technical report generated: %s", output_path)
        except OSError as err:
            logger.exception("I/O error writing TXT report to %s: %s", output_path, err)
            raise ReportExportError(f"Cannot write TXT report to {output_path}: {err}") from err
        except Exception as err:
            logger.exception("Unexpected error exporting TXT report: %s", err)
            raise ReportExportError(f"Unexpected error exporting TXT report: {err}") from err
