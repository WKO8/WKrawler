#!/usr/bin/env python3
from __future__ import annotations

import argparse
import asyncio
import os
import signal
import sys

from src.core.crawler import AsyncCrawler
from src.utils.proxy_manager import proxy_manager
from src.utils.tor_manager import tor_manager


async def main():
    parser = argparse.ArgumentParser(
        description="WKrawler - DFIR & Dark Net Forensic Crawler (ISO/IEC 27037:2012 Compliance)",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument("url", help="URL Alvo (Surface Web ou Dark Net .onion)")
    parser.add_argument(
        "depth",
        nargs="?",
        type=int,
        default=2,
        help="Profundidade máxima de busca no crawler (padrão: 2)",
    )
    parser.add_argument(
        "--engine",
        choices=["native", "curl", "spa"],
        default="native",
        help=(
            "Motor de captura:\n"
            "  native: cURL nativo (/usr/bin/curl com --trace-ascii --trace-time)\n"
            "  spa   : Playwright Chromium para Single Page Applications"
        ),
    )
    parser.add_argument(
        "--tor",
        action="store_true",
        help="Ativa rotação automática de proxies Tor SOCKS5h com resolução DNS remota",
    )
    parser.add_argument(
        "--profile",
        choices=["desktop", "mobile", "bot"],
        default="desktop",
        help="Perfil de navegabilidade (User-Agent e cabeçalhos)",
    )
    parser.add_argument(
        "--keywords",
        type=str,
        default="",
        help="Lista de palavras-chave separadas por vírgula para contagem e busca",
    )
    parser.add_argument(
        "--sign-key",
        type=str,
        default=None,
        help="Segredo ou caminho do arquivo PEM da chave privada Ed25519 para assinatura digital",
    )
    parser.add_argument(
        "--regex-only",
        action="store_true",
        help=(
            "Baseline experimental: mantém os mesmos padrões, mas desliga os validadores determinísticos "
            "(dígitos de controle, checksums, faixas). Não usar em perícia real"
        ),
    )
    parser.add_argument(
        "--key-dir",
        type=str,
        default=None,
        help=(
            "Diretório onde gravar a chave privada Ed25519 gerada (fora da pasta de evidências). "
            "Padrão: variável WKRAWLER_KEY_DIR ou o diretório de dados do usuário"
        ),
    )
    parser.add_argument(
        "--tsa-url",
        type=str,
        default="http://timestamp.digicert.com",
        help="URL da Autoridade de Carimbo do Tempo (TSA RFC 3161)",
    )
    parser.add_argument(
        "--pcap",
        action="store_true",
        help="Ativa a captura bruta de pacotes de rede (.pcap) via tcpdump em segundo plano",
    )
    parser.add_argument(
        "--pcap-interface",
        type=str,
        default="any",
        help="Interface de rede para captura PCAP (ex: eth0, lo, any)",
    )
    parser.add_argument(
        "--case-id",
        type=str,
        default=None,
        help="Identificador ou número do caso / inquérito (ex: IPL-2026/001)",
    )
    parser.add_argument(
        "--investigator-name",
        type=str,
        default=None,
        help="Nome do perito ou investigador responsável pela coleta",
    )
    parser.add_argument(
        "--badge-id",
        type=str,
        default=None,
        help="Matrícula ou registro funcional do perito",
    )
    parser.add_argument(
        "--agency",
        type=str,
        default=None,
        help="Órgão ou instituição pericial (ex: Polícia Científica, PF, PC)",
    )
    parser.add_argument(
        "--capture-screenshot",
        "--screenshot",
        action="store_true",
        dest="capture_screenshot",
        help="Ativa a captura visual (screenshot full-page) para suporte probatório",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=5,
        help="Concorrência assíncrona máxima de requisições de rede (padrão: 5)",
    )
    parser.add_argument(
        "--parser-concurrency",
        type=int,
        default=4,
        help="Quantidade de workers paralelos para análise de HTML e extração de artefatos (padrão: 4)",
    )
    parser.add_argument(
        "--download-concurrency",
        type=int,
        default=4,
        help="Quantidade de workers paralelos para download e análise EXIF de anexos (padrão: 4)",
    )
    parser.add_argument(
        "--hasher-concurrency",
        type=int,
        default=2,
        help="Quantidade de workers para cálculo de integridade SHA-256/SHA-512 (padrão: 2)",
    )
    parser.add_argument(
        "--screenshot-concurrency",
        type=int,
        default=4,
        help="Quantidade de workers paralelos com Browser Pool para captura de screenshots (padrão: 4)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=60,
        help="Timeout por requisição em segundos (padrão: 60)",
    )

    args = parser.parse_args()

    root_url = args.url
    depth = args.depth
    engine = args.engine
    use_tor = args.tor or root_url.endswith(".onion")
    profile = args.profile
    keywords = [k.strip() for k in args.keywords.split(",") if k.strip()]

    print("=" * 70)
    print("WKrawler - DFIR & Dark Net Forensic Edition (ISO/IEC 27037:2012 Guidelines)")
    print("=" * 70)
    print(f"[*] Alvo: {root_url}")
    print(f"[*] Profundidade: {depth}")
    print(f"[*] Motor Pericial: {engine.upper()} (/usr/bin/curl com Trace de Rede Real)")
    print(f"[*] Perfil CLI: {profile}")
    if args.case_id:
        print(f"[*] Caso / IPL: {args.case_id}")
    if args.investigator_name:
        print(
            f"[*] Responsável: {args.investigator_name} "
            f"(Matrícula: {args.badge_id or 'N/A'}) - {args.agency or 'N/A'}"
        )
    print("[*] Assinatura Digital: Ed25519 (Chave Assimétrica Pericial)")
    print(f"[*] Carimbo do Tempo: TSA RFC 3161 ({args.tsa_url})")
    print(
        f"[*] Pipeline Paralelo: Coleta({args.concurrency}) |"
        f" Parser({args.parser_concurrency}) |"
        f" Anexos/EXIF({args.download_concurrency}) |"
        f" Screenshots({args.screenshot_concurrency if args.capture_screenshot else 0}) |"
        f" Hasher({args.hasher_concurrency})"
    )
    if args.capture_screenshot:
        print(
            "[*] Fixação Visual: Captura de Screenshots com Browser Pool Habilitada "
            f"({args.screenshot_concurrency} workers)"
        )
    if args.pcap:
        print(f"[*] Captura PCAP: Ativada na interface '{args.pcap_interface}' via tcpdump")
    if keywords:
        print(f"[*] Termos Pesquisados: {', '.join(keywords)}")
    if use_tor:
        print("[*] Anonimato: Roteamento Tor SOCKS5h com Resolução DNS Remota (Iniciando...)")
    print("=" * 70)

    if use_tor:
        tor_proxies = tor_manager.start()
        proxy_manager.set_proxies(tor_proxies)

    crawler = AsyncCrawler(
        root_url=root_url,
        max_depth=depth,
        max_concurrency=args.concurrency,
        parser_concurrency=args.parser_concurrency,
        download_concurrency=args.download_concurrency,
        hasher_concurrency=args.hasher_concurrency,
        screenshot_concurrency=args.screenshot_concurrency,
        engine=engine,
        profile=profile,
        keywords=keywords,
        sign_key=args.sign_key,
        key_dir=args.key_dir,
        timeout=args.timeout,
        pcap=args.pcap,
        pcap_interface=args.pcap_interface,
        tsa_url=args.tsa_url,
        case_id=args.case_id,
        investigator_name=args.investigator_name,
        badge_id=args.badge_id,
        agency=args.agency,
        capture_screenshot=args.capture_screenshot,
        regex_only=args.regex_only,
    )

    try:
        await crawler.run()

        # Exportação dos relatórios (TXT e Excel)
        txt_results_file = os.path.join(crawler.case_paths["root"], "extracted_entities.txt")
        crawler.graph_manager.export_to_txt(txt_results_file)

        excel_results_file = os.path.join(crawler.case_paths["root"], "investigation_report.xlsx")
        crawler.graph_manager.export_to_excel(excel_results_file)

        manifest_path = os.path.join(crawler.case_paths["evidence"], "integrity.sha256")
        sig_path = os.path.join(crawler.case_paths["evidence"], "integrity.sha256.sig")

        print("\n" + "=" * 70)
        print("[+] Investigação pericial concluída com sucesso!")
        print(f"[+] Diretório do Caso Preservado em: {crawler.case_paths['root']}")
        print(f"[+] Relatório TXT salvo em: {txt_results_file}")
        print(f"[+] Planilha Excel (.xlsx) salva em: {excel_results_file}")
        print(f"[+] Manifesto de Integridade (SHA-256): {manifest_path}")
        print(f"[+] Selo de Assinatura Digital: {sig_path}")
        print("=" * 70)

    except KeyboardInterrupt:
        print("\n[!] Interrompido pelo usuário.")
    except Exception as e:
        print(f"\n[!] Erro crítico: {e!s}")
    finally:
        if use_tor:
            tor_manager.stop()


if __name__ == "__main__":

    def signal_handler(sig, frame):
        print("\n[!] Encerrando graciosamente...")
        tor_manager.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    asyncio.run(main())
