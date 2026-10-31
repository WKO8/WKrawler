"""Directed Evidence Graph and Inverted Index for Forensic OSINT Crawling.

Manages crawling graph topology and inverted search index, delegating technical report
generation to specialized exporters implementing IReportExporter.
"""

from __future__ import annotations

import threading
from collections import defaultdict
from typing import Any

import networkx as nx

from src.exporters.excel_exporter import ExcelReportExporter
from src.exporters.txt_exporter import TxtReportExporter
from src.interfaces.base_exporter import IReportExporter
from src.models.schemas import PageData


class CrawlerGraph:
    """Manages the network topology (DiGraph) and inverted search index of collected evidence."""

    def __init__(
        self,
        excel_exporter: IReportExporter | None = None,
        txt_exporter: IReportExporter | None = None,
    ) -> None:
        self.graph = nx.DiGraph()
        self.inverted_index: dict[str, list[str]] = defaultdict(list)
        self._lock = threading.Lock()
        self.excel_exporter = excel_exporter or ExcelReportExporter()
        self.txt_exporter = txt_exporter or TxtReportExporter()

    def add_node(self, page: PageData) -> None:
        """Thread-safe addition of a crawled page and its forensic attributes to the DiGraph."""
        with self._lock:
            attrs = page.model_dump(exclude={"url", "links"})
            for key, value in attrs.items():
                if isinstance(value, set):
                    attrs[key] = list(value)

            self.graph.add_node(page.url, **attrs)
            if page.parent_url:
                self.graph.add_edge(page.parent_url, page.url)
            self._index_data(page)

    def add_attachment_metadata(self, page_url: str, file_metadata: dict[str, Any]) -> None:
        """Thread-safe registration of an attachment and its EXIF metadata to a page node."""
        with self._lock:
            if page_url in self.graph:
                files_list = self.graph.nodes[page_url].get("downloaded_files_metadata", [])
                files_list.append(file_metadata)
                self.graph.nodes[page_url]["downloaded_files_metadata"] = files_list

    def _index_data(self, page: PageData) -> None:
        """Registers extracted entities into the inverted index for cross-page correlation."""
        data_to_index = (
            page.emails
            | page.phones
            | page.cnpjs
            | page.cpfs
            | page.ssns
            | page.dnis
            | page.codice_fiscale
            | page.ninos
            | page.snils
            | page.inns
            | page.usernames
            | page.names
            | page.addresses
            | page.btc_wallets
            | page.eth_wallets
            | page.sol_wallets
            | page.doge_wallets
            | page.xmr_wallets
            | page.trx_wallets
            | page.ltc_wallets
            | page.xrp_wallets
            | page.pgp_keys
            | page.onion_addresses
            | page.ip_addresses
            | page.ssh_keys
            | page.password_hashes
        )
        for item in data_to_index:
            if page.url not in self.inverted_index[item]:
                self.inverted_index[item].append(page.url)

    def export_to_excel(self, filename: str) -> None:
        """Delegates multi-tab workbook generation to the ExcelReportExporter."""
        with self._lock:
            self.excel_exporter.export(self, filename)

    def export_to_txt(self, filename: str) -> None:
        """Delegates plain-text technical report writing to the TxtReportExporter."""
        with self._lock:
            self.txt_exporter.export(self, filename)
