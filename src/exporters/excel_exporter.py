"""Excel Multi-Tab Report Exporter with Cell Overflow Protection.

Generates comprehensive 5-tab forensic workbooks using OpenPyXL:
1. Geral: Quantitative page-by-page overview
2. Repetições: Inverted index entity frequency ranking
3. Rastreabilidade: Shortest path click traversal
4. Anexos & EXIF: Downloaded attachments and EXIF metadata
5. Artefatos & Dark Net: Raw darknet and forensic artifact catalog
"""

from __future__ import annotations

import logging
from typing import Any

import networkx as nx
import pandas as pd

from src.exceptions import ReportExportError
from src.interfaces.base_exporter import IReportExporter
from src.utils.excel_utils import (
    SAFE_EXCEL_CELL_LIMIT,
    chunk_list_to_strings,
    chunk_text,
    sanitize_excel_value,
)

logger = logging.getLogger(__name__)


class ExcelReportExporter(IReportExporter):
    """Exports a CrawlerGraph instance to a formatted multi-sheet Excel spreadsheet."""

    def export(self, graph: Any, output_path: str, **kwargs: Any) -> None:
        """Export the crawler graph and inverted index to an Excel workbook."""
        try:
            # 1. Aba: Visão Geral (Resumo Executivo Quantitativo & Estruturado)
            nodes_data = []
            for node, data in graph.graph.nodes(data=True):
                files_meta = data.get("downloaded_files_metadata", [])
                emails = data.get("emails", [])
                phones = data.get("phones", [])
                cnpjs = data.get("cnpjs", [])
                cpfs = data.get("cpfs", [])
                ssns = data.get("ssns", [])
                dnis = data.get("dnis", [])
                codice_fiscale = data.get("codice_fiscale", [])
                ninos = data.get("ninos", [])
                snils = data.get("snils", [])
                inns = data.get("inns", [])
                usernames = data.get("usernames", [])
                names = data.get("names", [])
                terms = data.get("found_terms", {})

                terms_summary = "; ".join(f"{k}: {v}" for k, v in terms.items()) if terms else ""

                row = {
                    "URL": sanitize_excel_value(node),
                    "Página Pai": sanitize_excel_value(data.get("parent_url") or "Raiz"),
                    "Profundidade": data.get("depth", 0),
                    "Motor Pericial": sanitize_excel_value(data.get("engine_used", "native")),
                    "SHA-256 HTML": sanitize_excel_value(data.get("html_sha256") or ""),
                    "SHA-256 Trace": sanitize_excel_value(data.get("trace_sha256") or ""),
                    "Screenshot": sanitize_excel_value(data.get("screenshot_path") or "N/A"),
                    "Total Anexos": len(files_meta),
                    "Total Emails": len(emails),
                    "Total Telefones": len(phones),
                    "Total CNPJ": len(cnpjs),
                    "Total CPF (BR)": len(cpfs),
                    "Total SSN (EUA)": len(ssns),
                    "Total DNI/NIE (ES)": len(dnis),
                    "Total Codice Fiscale (IT)": len(codice_fiscale),
                    "Total NINO (UK)": len(ninos),
                    "Total SNILS (RU)": len(snils),
                    "Total INN (RU)": len(inns),
                    "Total Usernames": len(usernames),
                    "Total Nomes Civis": len(names),
                    "Termos Encontrados": sanitize_excel_value(terms_summary),
                    "Amostra E-mails": sanitize_excel_value("; ".join(list(emails)[:10])),
                    "Amostra Telefones": sanitize_excel_value("; ".join(list(phones)[:10])),
                    "Amostra Usernames": sanitize_excel_value("; ".join(list(usernames)[:10])),
                }
                nodes_data.append(row)

            df_overview = pd.DataFrame(nodes_data) if nodes_data else pd.DataFrame(columns=["URL"])

            # 2. Aba: Ranking de Repetições
            repetition_data = []
            for item, urls in graph.inverted_index.items():
                if len(urls) > 1:
                    display_item = item if len(item) <= 120 else item[:117] + "..."
                    url_chunks = chunk_list_to_strings(urls, delimiter="; ", max_chunk=SAFE_EXCEL_CELL_LIMIT)
                    total_parts = len(url_chunks)
                    for part_idx, chunk in enumerate(url_chunks, start=1):
                        part_label = f" (Parte {part_idx}/{total_parts})" if total_parts > 1 else ""
                        repetition_data.append(
                            {
                                "Dado Extraído": sanitize_excel_value(f"{display_item}{part_label}"),
                                "Ocorrências": len(urls),
                                "URLs": sanitize_excel_value(chunk),
                            }
                        )

            if repetition_data:
                df_repetition = pd.DataFrame(repetition_data).sort_values(by="Ocorrências", ascending=False)
            else:
                df_repetition = pd.DataFrame(columns=["Dado Extraído", "Ocorrências", "URLs"])

            # 3. Aba: Rastreabilidade (Caminho de Cliques)
            path_data = []
            root_nodes = [n for n, d in graph.graph.in_degree() if d == 0]
            if root_nodes:
                root = root_nodes[0]
                for node in graph.graph.nodes():
                    if node != root:
                        try:
                            path = nx.shortest_path(graph.graph, source=root, target=node)
                            path_chunks = chunk_list_to_strings(
                                path, delimiter=" -> ", max_chunk=SAFE_EXCEL_CELL_LIMIT
                            )
                            total_parts = len(path_chunks)
                            for part_idx, chunk in enumerate(path_chunks, start=1):
                                part_label = f" (Parte {part_idx}/{total_parts})" if total_parts > 1 else ""
                                path_data.append(
                                    {
                                        "Destino": sanitize_excel_value(f"{node}{part_label}"),
                                        "Caminho de Cliques": sanitize_excel_value(chunk),
                                    }
                                )
                        except (nx.NetworkXNoPath, nx.NodeNotFound):
                            pass
                        except Exception as err:
                            logger.debug("Path calculation error between %s and %s: %s", root, node, err)

            df_paths = (
                pd.DataFrame(path_data)
                if path_data
                else pd.DataFrame(columns=["Destino", "Caminho de Cliques"])
            )

            # 4. Aba: Anexos & Metadados EXIF
            exif_rows = []
            for node, data in graph.graph.nodes(data=True):
                files_meta = data.get("downloaded_files_metadata", [])
                for file_info in files_meta:
                    if isinstance(file_info, dict):
                        raw_exif = file_info.get("exif_metadata", {})
                        raw_exif_str = str(raw_exif)

                        file_size = ""
                        mime_type = ""
                        create_date = ""
                        software_camera = ""
                        gps_position = ""

                        if isinstance(raw_exif, dict):
                            file_group = raw_exif.get("File", {})
                            exif_group = raw_exif.get("EXIF", {})
                            composite_group = raw_exif.get("Composite", {})

                            file_size = str(file_group.get("FileSize") or raw_exif.get("FileSize") or "")
                            mime_type = str(file_group.get("MIMEType") or raw_exif.get("MIMEType") or "")
                            create_date = str(
                                exif_group.get("CreateDate")
                                or exif_group.get("DateTimeOriginal")
                                or raw_exif.get("CreateDate")
                                or ""
                            )
                            software_camera = str(
                                exif_group.get("Software")
                                or exif_group.get("Model")
                                or raw_exif.get("Software")
                                or raw_exif.get("Model")
                                or ""
                            )
                            gps_position = str(
                                composite_group.get("GPSPosition") or raw_exif.get("GPSPosition") or ""
                            )

                        chunks = chunk_text(raw_exif_str, max_chunk=SAFE_EXCEL_CELL_LIMIT)
                        total_parts = len(chunks)

                        for part_idx, chunk in enumerate(chunks, start=1):
                            part_label = f" (Parte {part_idx}/{total_parts})" if total_parts > 1 else ""
                            exif_rows.append(
                                {
                                    "Página Origem": sanitize_excel_value(node),
                                    "URL Anexo": sanitize_excel_value(file_info.get("url")),
                                    "Arquivo Salvo": sanitize_excel_value(
                                        f"{file_info.get('filename')}{part_label}"
                                    ),
                                    "JSON EXIF Completo": sanitize_excel_value(
                                        file_info.get("exif_json_path")
                                    ),
                                    "Tamanho": sanitize_excel_value(file_size),
                                    "MIME Type": sanitize_excel_value(mime_type),
                                    "Data Criação / Registro": sanitize_excel_value(create_date),
                                    "Software / Câmera": sanitize_excel_value(software_camera),
                                    "GPS": sanitize_excel_value(gps_position),
                                    "Metadados Brutos ExifTool": sanitize_excel_value(chunk),
                                }
                            )

            df_exif = (
                pd.DataFrame(exif_rows)
                if exif_rows
                else pd.DataFrame(
                    columns=[
                        "Página Origem",
                        "URL Anexo",
                        "Arquivo Salvo",
                        "JSON EXIF Completo",
                        "Tamanho",
                        "MIME Type",
                        "Metadados Brutos ExifTool",
                    ]
                )
            )

            # 5. Aba: Artefatos & Dark Net
            artifact_rows = []
            artifact_fields = [
                ("CPF (Brasil)", "cpfs"),
                ("Social Security Number - SSN (EUA)", "ssns"),
                ("DNI / NIE (Espanha)", "dnis"),
                ("Codice Fiscale (Itália)", "codice_fiscale"),
                ("National Insurance Number - NINO (Reino Unido)", "ninos"),
                ("СНИЛС / SNILS (Rússia)", "snils"),
                ("ИНН / INN (Rússia)", "inns"),
                ("CNPJ (Brasil)", "cnpjs"),
                ("Carteira BTC", "btc_wallets"),
                ("Carteira ETH", "eth_wallets"),
                ("Carteira SOL", "sol_wallets"),
                ("Carteira DOGE", "doge_wallets"),
                ("Carteira Monero (XMR)", "xmr_wallets"),
                ("Carteira Tron/USDT (TRX)", "trx_wallets"),
                ("Carteira Litecoin (LTC)", "ltc_wallets"),
                ("Carteira Ripple (XRP)", "xrp_wallets"),
                ("Chave Pública PGP/GPG", "pgp_keys"),
                ("Endereço Onion v3", "onion_addresses"),
                ("Endereço IP", "ip_addresses"),
                ("Chave Pública SSH", "ssh_keys"),
                ("Hash de Senha", "password_hashes"),
                ("Nome Identificado", "names"),
                ("Endereço Físico / CEP", "addresses"),
            ]

            for node, data in graph.graph.nodes(data=True):
                for label, key in artifact_fields:
                    items = data.get(key, [])
                    if isinstance(items, (list, set)):
                        for it in items:
                            it_str = str(it)
                            chunks = chunk_text(it_str, max_chunk=SAFE_EXCEL_CELL_LIMIT)
                            total_parts = len(chunks)
                            for part_idx, chunk in enumerate(chunks, start=1):
                                part_label = f" (Parte {part_idx}/{total_parts})" if total_parts > 1 else ""
                                artifact_rows.append(
                                    {
                                        "Página Origem": sanitize_excel_value(node),
                                        "Tipo de Artefato": sanitize_excel_value(f"{label}{part_label}"),
                                        "Valor / Conteúdo": sanitize_excel_value(chunk),
                                    }
                                )

            df_artifacts = (
                pd.DataFrame(artifact_rows)
                if artifact_rows
                else pd.DataFrame(columns=["Página Origem", "Tipo de Artefato", "Valor / Conteúdo"])
            )

            # Gravação segura via openpyxl
            with pd.ExcelWriter(output_path, engine="openpyxl") as writer:
                df_overview.to_excel(writer, sheet_name="Geral", index=False)
                df_repetition.to_excel(writer, sheet_name="Repetições", index=False)
                df_paths.to_excel(writer, sheet_name="Rastreabilidade", index=False)
                df_exif.to_excel(writer, sheet_name="Anexos & EXIF", index=False)
                df_artifacts.to_excel(writer, sheet_name="Artefatos & Dark Net", index=False)

            logger.info("Excel report generated successfully: %s", output_path)
        except Exception as err:
            logger.exception("Failed to generate Excel report at %s: %s", output_path, err)
            raise ReportExportError(f"Failed to export Excel report to {output_path}: {err}") from err
