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
        # Converte sets para listas para compatibilidade JSON/Excel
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
            page.usernames | page.names | page.addresses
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
                repetition_data.append({
                    "Dado": item,
                    "Ocorrências": len(urls),
                    "URLs": "; ".join(urls)
                })
        
        if repetition_data:
            df_repetition = pd.DataFrame(repetition_data).sort_values(by="Ocorrências", ascending=False)
        else:
            df_repetition = pd.DataFrame(columns=["Dado", "Ocorrências", "URLs"])

        # 3. Aba: Rastreabilidade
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
                    except: pass
        
        df_paths = pd.DataFrame(path_data) if path_data else pd.DataFrame(columns=["Destino", "Caminho de Cliques"])

        with pd.ExcelWriter(filename, engine='openpyxl') as writer:
            df_overview.to_excel(writer, sheet_name='Geral', index=False)
            df_repetition.to_excel(writer, sheet_name='Repetições', index=False)
            df_paths.to_excel(writer, sheet_name='Rastreabilidade', index=False)

    def export_to_txt(self, filename: str):
        with open(filename, 'w', encoding='utf-8') as f:
            f.write("=== RELATÓRIO WKrawler ===\n\n")
            for node, data in self.graph.nodes(data=True):
                # Copy data to avoid modifying the graph nodes in-place if needed
                node_data = dict(data)
                related_links = node_data.pop('related_links', [])
                
                f.write(f"URL: {node}\n")
                f.write(f"  Dados: {node_data}\n")
                
                if related_links:
                    f.write("  (Related Links):\n")
                    for link in related_links:
                        f.write(f"    - {link}\n")
                f.write("\n")
