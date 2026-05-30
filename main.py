import asyncio
import sys
import os
from src.core.crawler import AsyncCrawler

async def main():
    if len(sys.argv) < 2:
        print("Uso: python main.py <URL_RAIZ> [profundidade] [--engine curl|spa]")
        print("Exemplo: python main.py https://example.com 1 --engine spa")
        return

    root_url = sys.argv[1]
    depth = int(sys.argv[2]) if len(sys.argv) > 2 and not sys.argv[2].startswith("--") else 2

    engine = "curl"
    if "--engine" in sys.argv:
        idx = sys.argv.index("--engine")
        if idx + 1 < len(sys.argv):
            engine = sys.argv[idx + 1]
    
    print("="*60)
    print("WKrawler - DFIR & Cyber Intelligence Crawler")
    print("="*60)
    print(f"[*] Alvo: {root_url}")
    print(f"[*] Profundidade: {depth}")
    print(f"[*] Modo: Forense ({engine.upper()} Engine)")
    print("="*60)

    crawler = AsyncCrawler(root_url, max_depth=depth, max_concurrency=5, engine=engine)
    
    try:
        await crawler.run()
        
        # Exportação do grafo de conexões identificado
        timestamp = crawler.case_paths["root"].split("_")[-1]
        results_file = os.path.join(crawler.case_paths["root"], "extracted_entities.txt")
        crawler.graph_manager.export_to_txt(results_file)
        
        print("\n" + "="*60)
        print(f"[+] Investigação concluída!")
        print(f"[+] Evidências preservadas em: {crawler.case_paths['root']}")
        print(f"[+] Entidades extraídas salvas em: {results_file}")
        print("="*60)
        
    except KeyboardInterrupt:
        print("\n[!] Interrompido pelo usuário.")
    except Exception as e:
        print(f"\n[!] Erro crítico: {str(e)}")

if __name__ == "__main__":
    asyncio.run(main())
