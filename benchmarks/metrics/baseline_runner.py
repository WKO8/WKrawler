"""Regex-only baseline on the FEWK corpus: same patterns, validators switched off.

Runs the cURL engine twice against the local lab server, once with the full extractor and once with
``regex_only=True`` (pass-through civil validators, no wallet/onion checksums), evaluates both against
the oracle and writes ``baseline_regex_only.md``.

Usage: python -m benchmarks.metrics.baseline_runner
"""

from __future__ import annotations

import asyncio
import os
import shutil
from typing import Any

from benchmarks.lab.server import LabServerManager
from benchmarks.metrics.benchmark_runner import run_crawler_benchmark

REPORT = os.path.join(os.environ.get("WKRAWLER_REPORT_DIR", os.path.dirname(__file__)), "baseline_regex_only.md")


def _macro(metrics: dict[str, dict[str, Any]]) -> tuple[float, float, float]:
    classes = [m for m in metrics.values() if m["expected_count"] > 0]
    return tuple(sum(m[k] for m in classes) / len(classes) for k in ("precision", "recall", "f1_score"))  # type: ignore[return-value]


def build_report(full: dict[str, Any], base: dict[str, Any]) -> str:
    lines = [
        "# Baseline só com expressões regulares (FEWK, motor cURL)\n",
        "Mesmos padrões, validadores determinísticos desligados (`--regex-only`). "
        "A diferença entre as colunas é o ganho da validação.\n",
        "| Métrica | Completo | Só regex |",
        "| :--- | :---: | :---: |",
    ]
    for label, key in (("micro P", "micro_precision"), ("micro R", "micro_recall"), ("micro F1", "micro_f1_score")):
        lines.append(f"| {label} | {full['overall_summary'][key]:.3f} | {base['overall_summary'][key]:.3f} |")
    for label, idx in (("macro P", 0), ("macro R", 1), ("macro F1", 2)):
        lines.append(
            f"| {label} | {_macro(full['extraction_metrics'])[idx]:.3f} | {_macro(base['extraction_metrics'])[idx]:.3f} |"
        )
    fo, bo = full["overall_summary"], base["overall_summary"]
    lines.append(
        f"| Decoys aceitos | {fo['accepted_decoys_count']}/{fo['total_decoys_tested']} "
        f"| {bo['accepted_decoys_count']}/{bo['total_decoys_tested']} |\n"
    )
    lines += [
        "| Classe | Esperado | P completo | R completo | P só regex | R só regex | FP completo | FP só regex |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for key in sorted(full["extraction_metrics"]):
        f, b = full["extraction_metrics"][key], base["extraction_metrics"][key]
        if f["expected_count"] or b["captured_count"]:
            lines.append(
                f"| {key} | {f['expected_count']} | {f['precision']:.2f} | {f['recall']:.2f} | "
                f"{b['precision']:.2f} | {b['recall']:.2f} | {f['false_positives']} | {b['false_positives']} |"
            )
    return "\n".join(lines) + "\n"


async def main() -> None:
    server = LabServerManager(host="127.0.0.1", port=0)
    port = server.start()
    url = f"http://127.0.0.1:{port}"
    cases: list[str] = []
    try:
        full, case, _, _ = await run_crawler_benchmark("native", url, "BASELINE-FULL", regex_only=False)
        cases.append(case)
        base, case, _, _ = await run_crawler_benchmark("native", url, "BASELINE-REGEX", regex_only=True)
        cases.append(case)
    finally:
        server.stop()
        for c in cases:
            shutil.rmtree(c, ignore_errors=True)
    report = build_report(full, base)
    with open(REPORT, "w", encoding="utf-8") as f:
        f.write(report)
    print(report)


if __name__ == "__main__":
    asyncio.run(main())
