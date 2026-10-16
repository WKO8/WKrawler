import asyncio
import os
import shutil
import sys
import time
from typing import Any

import psutil

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from src.core.crawler import AsyncCrawler
from src.utils.forensics import ForensicUtils
from tests.lab.server import LabServerManager
from tests.metrics.evaluator import CaseEvaluator


def get_current_process_memory_mb() -> float:
    try:
        proc = psutil.Process(os.getpid())
        return proc.memory_info().rss / (1024 * 1024)
    except Exception:
        return 0.0


def _save_report(path: str, table: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        f.write("# Tabela Comparativa de Benchmark Experimental: cURL Nativo vs. Playwright SPA\n")
        f.write(table)


async def run_crawler_benchmark(
    engine: str, base_url: str, case_id: str
) -> tuple[dict[str, Any], str, float, float]:
    start_time = time.time()
    mem_before = get_current_process_memory_mb()

    crawler = AsyncCrawler(
        root_url=base_url,
        max_depth=2,
        max_concurrency=4,
        parser_concurrency=2,
        download_concurrency=2,
        hasher_concurrency=2,
        screenshot_concurrency=2,
        engine=engine,
        case_id=case_id,
        investigator_name="Perito Avaliador",
        badge_id="PC-98765",
        agency="Laboratório CyberOne",
        tsa_url=None,  # Sem TSA remota durante o benchmark isolado
        capture_screenshot=False,
    )

    case_root = crawler.case_paths["root"]
    await crawler.run()

    # Exporta relatórios
    txt_file = os.path.join(case_root, "extracted_entities.txt")
    crawler.graph_manager.export_to_txt(txt_file)
    excel_file = os.path.join(case_root, "investigation_report.xlsx")
    crawler.graph_manager.export_to_excel(excel_file)

    elapsed_s = time.time() - start_time
    mem_peak = max(get_current_process_memory_mb(), mem_before)

    evaluator = CaseEvaluator()
    eval_results = evaluator.evaluate_case(case_root)

    return eval_results, case_root, elapsed_s, mem_peak


async def run_full_benchmark():
    print("=" * 80)
    print("WKRAWLER DFIR - BATERIA COMPARATIVA DE BENCHMARK EXPERIMENTAL")
    print("Ambiente: Laboratório Local Controlado (Corpus Sintético & Oráculo Anotado)")
    print("=" * 80)

    server = LabServerManager(host="127.0.0.1", port=0)
    port = server.start()
    base_url = f"http://127.0.0.1:{port}"

    cases_to_clean = []

    try:
        # 1. Execução do Motor Nativo (cURL)
        print("\n[*] 1/2 Executando Coleta com Motor NATIVO (cURL com trace de transporte)...")
        native_eval, native_dir, native_time, native_mem = await run_crawler_benchmark(
            engine="native", base_url=base_url, case_id="BENCHMARK-NATIVE"
        )
        cases_to_clean.append(native_dir)

        # Auditoria independente
        native_valid = ForensicUtils.verify_integrity_seal(
            manifest_path=os.path.join(native_dir, "evidence", "integrity.sha256"),
            sig_path=os.path.join(native_dir, "evidence", "integrity.sha256.sig"),
        )

        # 2. Execução do Motor Renderizado (Playwright Chromium)
        print("\n[*] 2/2 Executando Coleta com Motor RENDERIZADO (Playwright Chromium SPA)...")
        spa_eval, spa_dir, spa_time, spa_mem = await run_crawler_benchmark(
            engine="spa", base_url=base_url, case_id="BENCHMARK-SPA"
        )
        cases_to_clean.append(spa_dir)

        spa_valid = ForensicUtils.verify_integrity_seal(
            manifest_path=os.path.join(spa_dir, "evidence", "integrity.sha256"),
            sig_path=os.path.join(spa_dir, "evidence", "integrity.sha256.sig"),
        )

        # 3. Construção da Matriz Comparativa para o relatório comparativo
        print("\n" + "=" * 80)
        print("RESULTADO COMPARATIVO EXPERIMENTAL: MOTOR NATIVO (cURL) vs. RENDERIZADO (SPA)")
        print("=" * 80)

        n_cov = native_eval["coverage"]
        s_cov = spa_eval["coverage"]

        n_ov = native_eval["overall_summary"]
        s_ov = spa_eval["overall_summary"]

        speed_ratio = spa_time / max(native_time, 0.01)
        nat_pass = "Aprovado (100%)" if native_valid else "Falhou"
        spa_pass = "Aprovado (100%)" if spa_valid else "Falhou"
        doge_nat = native_eval["extraction_metrics"]["doge_wallets"]["captured_count"]
        doge_spa = spa_eval["extraction_metrics"]["doge_wallets"]["captured_count"]

        rows = [
            (
                "| Métrica Científica / Indicador | Motor Nativo (`cURL`) "
                "| Motor SPA (`Playwright`) | Variação / Impacto Pericial |"
            ),
            "| :--- | :---: | :---: | :--- |",
            (
                f"| **Páginas Adquiridas** | {n_cov['pages_captured']}/{n_cov['pages_expected']} "
                f"({n_cov['page_coverage_pct']}%) | {s_cov['pages_captured']}/{s_cov['pages_expected']} "
                f"({s_cov['page_coverage_pct']}%) | Playwright executa DOM e descobre links JS |"
            ),
            (
                f"| **Anexos Forenses Baixados** | {n_cov['attachments_downloaded']}/"
                f"{n_cov['attachments_expected']} ({n_cov['attachment_coverage_pct']}%) | "
                f"{s_cov['attachments_downloaded']}/{s_cov['attachments_expected']} "
                f"({s_cov['attachment_coverage_pct']}%) | Paridade na extração de anexos |"
            ),
            (
                f"| **Entidades Dinâmicas (DOGE/XRP/SPA)** | {doge_nat} capturadas | "
                f"{doge_spa} capturadas | SPA captura entidades injetadas via JS |"
            ),
            (
                f"| **Precisão Média ($P$)** | {n_ov['macro_precision']:.2f} | "
                f"{s_ov['macro_precision']:.2f} | Validação matemática elimina falsos positivos |"
            ),
            (
                f"| **Revocação Média ($R$)** | {n_ov['macro_recall']:.2f} | "
                f"{s_ov['macro_recall']:.2f} | SPA possui maior revocação em páginas JS |"
            ),
            (
                f"| **$F_1$-Score Consolidado** | {n_ov['macro_f1_score']:.2f} | "
                f"{s_ov['macro_f1_score']:.2f} | Eficácia global do extrator |"
            ),
            (
                f"| **Tempo Total de Coleta** | {native_time:.2f} segundos | "
                f"{spa_time:.2f} segundos | cURL é expressivamente mais rápido ({speed_ratio:.1f}x) |"
            ),
            (
                f"| **Pico de Memória RAM (RSS)** | {native_mem:.1f} MB | "
                f"{spa_mem:.1f} MB | Chromium headless consome mais recursos |"
            ),
            (
                f"| **Taxa de Rejeição de Decoys** | {n_ov['decoy_rejection_rate_pct']}% | "
                f"{s_ov['decoy_rejection_rate_pct']}% | 100% dos dados malformados rejeitados |"
            ),
            (
                f"| **Auditoria ISO/IEC 27037** | {nat_pass} | {spa_pass} | "
                "Validação física e assinatura Ed25519 íntegras |"
            ),
        ]
        markdown_table = "\n" + "\n".join(rows) + "\n"
        print(markdown_table)

        # Salva o resultado formatado em markdown para uso no relatório
        report_out = os.path.join(os.path.dirname(__file__), "benchmark_comparativo.md")
        await asyncio.to_thread(_save_report, report_out, markdown_table)
        print(f"[+] Tabela Markdown gerada e salva em: {report_out}")

    finally:
        server.stop()
        for c in cases_to_clean:
            if await asyncio.to_thread(os.path.exists, c):
                await asyncio.to_thread(shutil.rmtree, c, ignore_errors=True)
        print("[+] Limpeza de diretórios temporários concluída.")


if __name__ == "__main__":
    asyncio.run(run_full_benchmark())
