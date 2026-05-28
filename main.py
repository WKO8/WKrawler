import asyncio
import sys
import re
from datetime import datetime
from urllib.parse import urlparse
from src.core.crawler import AsyncCrawler
from src.core.parser import get_nd

async def main():
    if len(sys.argv) < 2:
        print("Uso: python main.py <URL_RAIZ> [profundidade]")
        return

    root_url = sys.argv[1]
    depth = int(sys.argv[2]) if len(sys.argv) > 2 else 2
    
    # Extrai o nome do site para o relatório
    parsed_url = urlparse(root_url)
    domain = parsed_url.netloc if parsed_url.netloc else parsed_url.path.split('/')[0]
    
    domain_parts = domain.split('.')
    if domain.endswith('.onion'):
        site_name = domain_parts[0]
        print("[!] Link .onion detectado. Ativando suporte à rede Tor (SOCKS5 127.0.0.1:9050).")
        print("[!] Certifique-se de que o serviço Tor (ou Tor Browser) esteja rodando.")
    else:
        site_name = domain_parts[0] if domain_parts[0] != 'www' else (domain_parts[1] if len(domain_parts) > 1 else domain_parts[0])
    
    site_name = re.sub(r'[^a-zA-Z0-9]', '_', site_name)
    
    timestamp = datetime.now().strftime("%d-%m-%Y-%H_%M_%S")
    filename = f"report_{site_name}_{timestamp}.txt"
    
    print("[*] Preparando ambiente...")
    if get_nd() is None:
        print("[!] Não foi possível carregar a base de nomes. Verifique a memória RAM.")

    crawler = AsyncCrawler(root_url, max_depth=depth, max_concurrency=5)
    
    print(f"[*] Iniciando motor de busca em: {root_url}")
    await crawler.run()
    
    print(f"[*] Gerando relatórios finais em: {filename}")
    crawler.graph_manager.export_to_txt(filename)
    
    print(f"[+] Relatórios gerados com sucesso!")

if __name__ == "__main__":
    asyncio.run(main())
