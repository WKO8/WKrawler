import networkx as nx
import pandas as pd
from collections import defaultdict
from src.models.schemas import PageData

class CrawlerGraph:
    def __init__(self):
        self.graph = nx.DiGraph()
        self.inverted_index = defaultdict(list)

    def add_node(self, page: PageData):
        attrs = page.model_dump(exclude={'url', 'links'})
        for key, value in attrs.items():
            if isinstance(value, set):
                attrs[key] = list(value)

        self.graph.add_node(page.url, **attrs)
        if page.parent_url:
            self.graph.add_edge(page.parent_url, page.url)
        self._index_data(page)

    def _index_data(self, page: PageData):
        data_to_index = (
            page.emails | page.phones | page.cnpjs |
            page.usernames | page.names | page.addresses |
            page.btc_wallets | page.eth_wallets | page.sol_wallets | page.doge_wallets |
            page.xmr_wallets | page.trx_wallets | page.ltc_wallets | page.xrp_wallets |
            page.pgp_keys | page.onion_addresses | page.ip_addresses | page.ssh_keys |
            page.password_hashes
        )
        for item in data_to_index:
            if page.url not in self.inverted_index[item]:
                self.inverted_index[item].append(page.url)

    def export_to_excel(self, filename: str):
        # 1. Aba: Visão Geral
        nodes_data = []
        for node, data in self.graph.nodes(data=True):
            row = {"URL": node}
            row.update({k: str(v) for k, v in data.items()})
            nodes_data.append(row)
        df_overview = pd.DataFrame(nodes_data) if nodes_data else pd.DataFrame(columns=["URL"])

        # 2. Aba: Ranking de Repetições
        repetition_data = []
        for item, urls in self.inverted_index.items():
            if len(urls) > 1:
                # Truncar itens gigantescos como blocos PGP para exibição em célula
                display_item = item if len(item) <= 120 else item[:117] + "..."
                repetition_data.append({
                    "Dado Extraído": display_item,
                    "Ocorrências": len(urls),
                    "URLs": "; ".join(urls)
                })

        if repetition_data:
            df_repetition = pd.DataFrame(repetition_data).sort_values(by="Ocorrências", ascending=False)
        else:
            df_repetition = pd.DataFrame(columns=["Dado Extraído", "Ocorrências", "URLs"])

        # 3. Aba: Rastreabilidade (Caminho de Cliques)
        path_data = []
        root_nodes = [n for n, d in self.graph.in_degree() if d == 0]
        if root_nodes:
            root = root_nodes[0]
            for node in self.graph.nodes():
                if node != root:
                    try:
                        path = nx.shortest_path(self.graph, source=root, target=node)
                        path_str = " -> ".join(path)
                        path_data.append({"Destino": node, "Caminho de Cliques": path_str})
                    except Exception:
                        pass

        df_paths = pd.DataFrame(path_data) if path_data else pd.DataFrame(columns=["Destino", "Caminho de Cliques"])

        # 4. Aba: Anexos & Metadados EXIF
        exif_rows = []
        for node, data in self.graph.nodes(data=True):
            files_meta = data.get("downloaded_files_metadata", [])
            for file_info in files_meta:
                if isinstance(file_info, dict):
                    exif_rows.append({
                        "Página Origem": node,
                        "URL Anexo": file_info.get("url"),
                        "Arquivo Salvo": file_info.get("filename"),
                        "JSON EXIF": file_info.get("exif_json_path"),
                        "Metadados Brutos ExifTool": str(file_info.get("exif_metadata"))
                    })
        df_exif = pd.DataFrame(exif_rows) if exif_rows else pd.DataFrame(columns=["Página Origem", "URL Anexo", "Arquivo Salvo", "Metadados Brutos ExifTool"])

        # 5. Aba: Artefatos & Dark Net
        artifact_rows = []
        artifact_fields = [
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
        ]

        for node, data in self.graph.nodes(data=True):
            for label, key in artifact_fields:
                items = data.get(key, [])
                if isinstance(items, (list, set)):
                    for it in items:
                        artifact_rows.append({
                            "Página Origem": node,
                            "Tipo de Artefato": label,
                            "Valor / Conteúdo": str(it),
                        })

        df_artifacts = pd.DataFrame(artifact_rows) if artifact_rows else pd.DataFrame(columns=["Página Origem", "Tipo de Artefato", "Valor / Conteúdo"])

        with pd.ExcelWriter(filename, engine='openpyxl') as writer:
            df_overview.to_excel(writer, sheet_name='Geral', index=False)
            df_repetition.to_excel(writer, sheet_name='Repetições', index=False)
            df_paths.to_excel(writer, sheet_name='Rastreabilidade', index=False)
            df_exif.to_excel(writer, sheet_name='Anexos & EXIF', index=False)
            df_artifacts.to_excel(writer, sheet_name='Artefatos & Dark Net', index=False)

    def export_to_txt(self, filename: str):
        with open(filename, 'w', encoding='utf-8') as f:
            f.write("=== RELATÓRIO DE EVIDÊNCIAS FORENSES — WKRAWLER DFIR & DARK NET EDITION ===\n")
            f.write("Padrão Internacional ISO/IEC 27037:2012 — Diretrizes para Tratamento de Evidência Digital\n\n")

            for node, data in self.graph.nodes(data=True):
                node_data = dict(data)
                related_links = node_data.pop('related_links', [])
                downloaded_files = node_data.pop('downloaded_files_metadata', [])
                found_terms = node_data.pop('found_terms', {})

                f.write(f"URL Alvo: {node}\n")
                f.write(f"  Motor de Coleta: {node_data.get('engine_used', 'native')}\n")
                f.write(f"  SHA-256 HTML: {node_data.get('html_sha256', 'N/A')}\n")
                f.write(f"  SHA-256 Trace: {node_data.get('trace_sha256', 'N/A')}\n")
                if node_data.get('screenshot_path'):
                    f.write(f"  Screenshot Fixação Visual: {node_data.get('screenshot_path')}\n")

                if found_terms:
                    f.write("  Termos de Busca Encontrados:\n")
                    for term, count in found_terms.items():
                        f.write(f"    - '{term}': {count} ocorrências\n")

                # Criptoativos
                crypto_keys = [
                    ('btc_wallets', 'Bitcoin (BTC)'),
                    ('eth_wallets', 'Ethereum (ETH)'),
                    ('sol_wallets', 'Solana (SOL)'),
                    ('doge_wallets', 'Dogecoin (DOGE)'),
                    ('xmr_wallets', 'Monero (XMR)'),
                    ('trx_wallets', 'Tron/USDT (TRX)'),
                    ('ltc_wallets', 'Litecoin (LTC)'),
                    ('xrp_wallets', 'Ripple (XRP)'),
                ]
                has_crypto = any(node_data.get(k) for k, _ in crypto_keys)
                if has_crypto:
                    f.write("  Carteiras de Criptomoedas:\n")
                    for k, label in crypto_keys:
                        wallets = node_data.pop(k, [])
                        if wallets:
                            for w in wallets:
                                f.write(f"    - [{label}]: {w}\n")

                # Artefatos Dark Net
                darknet_keys = [
                    ('onion_addresses', 'Endereços Onion v3'),
                    ('pgp_keys', 'Chaves Públicas PGP/GPG'),
                    ('ssh_keys', 'Chaves Públicas SSH'),
                    ('ip_addresses', 'Endereços IP'),
                    ('password_hashes', 'Hashes de Senha'),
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
                    if v and k not in ('engine_used', 'html_sha256', 'trace_sha256', 'parent_url', 'depth', 'screenshot_path'):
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
                    for link in related_links:
                        f.write(f"    - {link}\n")
                f.write("\n" + "-" * 70 + "\n\n")
