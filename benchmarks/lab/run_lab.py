#!/usr/bin/env python3
import argparse
import signal
import sys
import time
from pathlib import Path

# Garante que a raiz do repositório esteja no sys.path para execução direta do script
PROJECT_ROOT = str(Path(__file__).resolve().parent.parent.parent)
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from benchmarks.lab.server import LabServerManager  # noqa: E402
from benchmarks.lab.tor_service import LabTorServiceManager  # noqa: E402


def main():
    parser = argparse.ArgumentParser(
        description="WKrawler Test Lab - Ambiente de Teste Sintético e Serviço Onion Controlado",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument("--port", type=int, default=8080, help="Porta HTTP do servidor local (padrão: 8080)")
    parser.add_argument(
        "--no-tor", action="store_true", help="Desativa a inicialização do serviço oculto Tor (.onion)"
    )
    parser.add_argument(
        "--socks-port", type=int, default=9060, help="Porta SOCKS do nó Tor de teste (padrão: 9060)"
    )
    args = parser.parse_args()

    print("=" * 75)
    print("WKrawler DFIR - Laboratório Experimental Controlado")
    print("Padrão: ISO/IEC 27037:2012 | CPP Arts. 158-A a 158-F")
    print("=" * 75)

    server_manager = LabServerManager(port=args.port)
    actual_http_port = server_manager.start()

    tor_manager = None
    onion_url = None

    if not args.no_tor:
        tor_manager = LabTorServiceManager(
            target_http_port=actual_http_port,
            socks_port=args.socks_port,
            control_port=args.socks_port + 1,
        )
        onion_url = tor_manager.start(timeout=60)

    print("\n" + "=" * 75)
    print("[+] AMBIENTE DE TESTES PRONTO E OPERACIONAL!")
    print(f"[*] Canal 1 (HTTP Local Direto): http://127.0.0.1:{actual_http_port}")
    if onion_url:
        print(f"[*] Canal 2 (Serviço Onion Tor): {onion_url}")
        print(f"[*] Porta SOCKS de Teste Tor  : 127.0.0.1:{args.socks_port}")
    else:
        print(
            "[!] Canal 2 (Serviço Onion Tor): Não inicializado "
            "(use sem --no-tor e certifique-se de que o Tor está instalado)"
        )
    print("=" * 75)

    print("\nExemplos de comandos para testar o WKrawler no laboratório:\n")
    print("1. Teste no canal HTTP local (Motor Nativo cURL):")
    print(f"   python main.py http://127.0.0.1:{actual_http_port} 2 --engine native --capture-screenshot\n")
    print("2. Teste no canal HTTP local (Motor Playwright SPA):")
    print(f"   python main.py http://127.0.0.1:{actual_http_port} 2 --engine spa\n")
    if onion_url:
        print("3. Teste no canal Onion (Tor SOCKS5h com DNS Remoto):")
        print(f"   python main.py {onion_url} 2 --tor --capture-screenshot\n")

    print("[*] Pressione Ctrl+C para encerrar o laboratório...")

    def shutdown(sig, frame):
        print("\n\n[*] Encerrando laboratório de testes...")
        if tor_manager:
            tor_manager.stop()
        server_manager.stop()
        print("[+] Laboratório finalizado com sucesso.")
        sys.exit(0)

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    while True:
        time.sleep(1)


if __name__ == "__main__":
    main()
