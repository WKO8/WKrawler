"""Time and memory of a full crawl of the FEWK corpus, repeated under controlled conditions.

Parent mode (default) starts the lab server in its own process, then for every repetition launches a
fresh worker process, waits for the machine to settle, and samples the whole process tree (the Python
worker plus Chromium, cURL and any other child) every 100 ms. Worker mode runs one crawl, with the real
RFC 3161 timestamp request when a TSA URL is given, and prints one JSON line.

Everything is appended to ``<out>/runs.jsonl`` as it happens, so an interrupted run keeps its data;
``summary.json`` and ``summary.md`` are written at the end.

Usage (see docs/MEDICAO_TEMPO_MEMORIA.md):
    python -m benchmarks.metrics.timing_runner --out measurements/<dir>
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

import psutil

DEFAULT_TSA = "http://timestamp.digicert.com"
MB = 1024 * 1024


# ----------------------------------------------------------------------------------------- worker


async def _worker_main(engine: str, url: str, tsa_url: str | None, case_id: str, artifacts: str | None) -> dict[str, Any]:
    from src.core.crawler import AsyncCrawler
    from src.forensics.timestamp import Rfc3161TsaClient
    from src.utils.forensics import ForensicUtils
    from benchmarks.metrics.evaluator import CaseEvaluator

    tsa_info: dict[str, Any] = {"requested": bool(tsa_url), "seconds": 0.0, "status": None}
    original = Rfc3161TsaClient.request_timestamp_for_manifest

    def timed(self: Rfc3161TsaClient, manifest_path: Any) -> dict[str, Any]:
        started = time.perf_counter()
        result = original(self, manifest_path)
        tsa_info["seconds"] = time.perf_counter() - started
        tsa_info["status"] = result.get("status")
        return result

    Rfc3161TsaClient.request_timestamp_for_manifest = timed  # type: ignore[method-assign]

    started = time.perf_counter()
    crawler = AsyncCrawler(
        root_url=url,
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
        tsa_url=tsa_url,
        capture_screenshot=False,
        key_dir=tempfile.mkdtemp(prefix="wkrawler-timing-keys-"),
    )
    case_root = crawler.case_paths["root"]
    crawl_started = time.perf_counter()
    await crawler.run()
    crawl_seconds = time.perf_counter() - crawl_started
    crawler.graph_manager.export_to_txt(os.path.join(case_root, "extracted_entities.txt"))
    crawler.graph_manager.export_to_excel(os.path.join(case_root, "investigation_report.xlsx"))
    total_seconds = time.perf_counter() - started

    # Everything below is outside the timed section.
    evidence = os.path.join(case_root, "evidence")
    manifest = os.path.join(evidence, "integrity.sha256")
    seal_ok = ForensicUtils.verify_integrity_seal(manifest, os.path.join(evidence, "integrity.sha256.sig"))
    tsa_check: dict[str, Any] = {}
    if tsa_url:
        details = ForensicUtils.verify_rfc3161_timestamp(manifest)
        tsa_check = {
            "verified": bool(details.get("verified", False)),
            "timestamp_utc": (details.get("tsr_info") or {}).get("timestamp_utc") or details.get("timestamp_utc"),
            "message": details.get("message"),
        }
    summary = CaseEvaluator().evaluate_case(case_root)["overall_summary"]
    if artifacts:
        os.makedirs(artifacts, exist_ok=True)
        for name in ("integrity.sha256", "integrity.sha256.tsr", "integrity.sha256.tsa.json", "integrity.sha256.sig"):
            src = os.path.join(evidence, name)
            if os.path.isfile(src):
                shutil.copy2(src, os.path.join(artifacts, name))
    shutil.rmtree(case_root, ignore_errors=True)

    return {
        "engine": engine,
        "t_crawl_s": crawl_seconds,
        "t_total_s": total_seconds,
        "t_tsa_s": tsa_info["seconds"],
        "t_crawl_without_tsa_s": crawl_seconds - tsa_info["seconds"],
        "tsa_requested": tsa_info["requested"],
        "tsa_status": tsa_info["status"],
        "tsa_verified": tsa_check.get("verified"),
        "tsa_timestamp_utc": tsa_check.get("timestamp_utc"),
        "seal_signature_ok": bool(seal_ok),
        "micro_precision": summary["micro_precision"],
        "micro_recall": summary["micro_recall"],
        "micro_f1": summary["micro_f1_score"],
        "decoys_accepted": summary["accepted_decoys_count"],
    }


# ----------------------------------------------------------------------------------------- parent


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _load1() -> float:
    return os.getloadavg()[0]


def wait_for_quiet(threshold: float, max_wait: float) -> tuple[float, float]:
    """Wait until the 1-minute load average drops below ``threshold``; return (load seen, seconds waited)."""
    started = time.monotonic()
    while _load1() > threshold and time.monotonic() - started < max_wait:
        time.sleep(2)
    return _load1(), time.monotonic() - started


class TreeSampler(threading.Thread):
    """Samples RSS and PSS of a process and all its descendants every ``interval`` seconds."""

    def __init__(self, pid: int, interval: float = 0.1) -> None:
        super().__init__(daemon=True)
        self.root = psutil.Process(pid)
        self.interval = interval
        self.stop_event = threading.Event()
        self.peak_rss = 0.0
        self.peak_pss = 0.0
        self.peak_root_rss = 0.0
        self.peak_processes = 1

    def run(self) -> None:
        while not self.stop_event.is_set():
            self._sample()
            self.stop_event.wait(self.interval)

    def _sample(self) -> None:
        try:
            procs = [self.root, *self.root.children(recursive=True)]
        except psutil.Error:
            return
        rss = pss = root_rss = 0.0
        for proc in procs:
            try:
                info = proc.memory_full_info()
            except (psutil.Error, OSError):
                continue
            rss += info.rss
            pss += getattr(info, "pss", info.rss)
            if proc.pid == self.root.pid:
                root_rss = info.rss
        self.peak_rss = max(self.peak_rss, rss / MB)
        self.peak_pss = max(self.peak_pss, pss / MB)
        self.peak_root_rss = max(self.peak_root_rss, root_rss / MB)
        self.peak_processes = max(self.peak_processes, len(procs))

    def finish(self) -> None:
        self.stop_event.set()
        self.join(timeout=2)


def run_worker_process(
    engine: str, url: str, tsa_url: str | None, tag: str, artifacts: str | None, out_dir: Path
) -> dict[str, Any]:
    cmd = [sys.executable, "-m", "benchmarks.metrics.timing_runner", "--worker", "--engine", engine, "--url", url, "--case-id", tag]
    cmd += ["--tsa-url", tsa_url or "none"]
    if artifacts:
        cmd += ["--artifacts", artifacts]
    started = time.perf_counter()
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=os.environ.copy())
    sampler = TreeSampler(proc.pid)
    sampler.start()
    stdout, stderr = proc.communicate()
    wall = time.perf_counter() - started
    sampler.finish()
    (out_dir / "worker_logs").mkdir(exist_ok=True)
    (out_dir / "worker_logs" / f"{tag}.log").write_text(stdout + "\n--- stderr ---\n" + stderr, encoding="utf-8")
    result: dict[str, Any] = {"engine": engine, "returncode": proc.returncode}
    for line in reversed(stdout.splitlines()):
        if line.startswith("RESULT_JSON "):
            result.update(json.loads(line[len("RESULT_JSON ") :]))
            break
    result.update(
        wall_process_s=wall,
        peak_rss_tree_mb=sampler.peak_rss,
        peak_pss_tree_mb=sampler.peak_pss,
        peak_rss_python_mb=sampler.peak_root_rss,
        peak_processes=sampler.peak_processes,
    )
    return result


def _stats(values: list[float]) -> dict[str, float]:
    if not values:
        return {}
    q = statistics.quantiles(values, n=4, method="inclusive") if len(values) > 1 else [values[0]] * 3
    return {
        "n": len(values),
        "median": statistics.median(values),
        "q1": q[0],
        "q3": q[2],
        "mean": statistics.fmean(values),
        "sd": statistics.stdev(values) if len(values) > 1 else 0.0,
        "min": min(values),
        "max": max(values),
    }


METRICS = (
    "t_total_s",
    "t_crawl_s",
    "t_tsa_s",
    "t_crawl_without_tsa_s",
    "wall_process_s",
    "peak_rss_tree_mb",
    "peak_pss_tree_mb",
    "peak_rss_python_mb",
)


def summarize(records: list[dict[str, Any]]) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    for engine in sorted({r["engine"] for r in records}):
        rows = [r for r in records if r["engine"] == engine and r.get("returncode") == 0 and not r.get("warmup")]
        block: dict[str, Any] = {"runs": len(rows), "metrics": {}}
        for metric in METRICS:
            block["metrics"][metric] = _stats([r[metric] for r in rows if metric in r])
        block["tsa_success"] = sum(1 for r in rows if r.get("tsa_status") == "success")
        block["tsa_verified"] = sum(1 for r in rows if r.get("tsa_verified"))
        block["seal_ok"] = sum(1 for r in rows if r.get("seal_signature_ok"))
        block["micro_f1_values"] = sorted({r.get("micro_f1") for r in rows})
        summary[engine] = block
    return summary


def summary_markdown(summary: dict[str, Any], meta: dict[str, Any]) -> str:
    lines = ["# Tempo e memória, FEWK completo\n", f"Parâmetros: `{json.dumps(meta, ensure_ascii=False)}`\n"]
    for engine, block in summary.items():
        lines += [
            f"## Motor `{engine}` ({block['runs']} repetições medidas)\n",
            f"TSA com sucesso: {block['tsa_success']}; TSA verificada: {block['tsa_verified']}; "
            f"assinatura íntegra: {block['seal_ok']}; valores de F1 observados: {block['micro_f1_values']}\n",
            "| Métrica | mediana | Q1 | Q3 | média | desvio | mín | máx |",
            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
        for metric, st in block["metrics"].items():
            if st:
                lines.append(
                    f"| {metric} | {st['median']:.2f} | {st['q1']:.2f} | {st['q3']:.2f} | {st['mean']:.2f} | "
                    f"{st['sd']:.2f} | {st['min']:.2f} | {st['max']:.2f} |"
                )
        lines.append("")
    return "\n".join(lines)


def parent_main(args: argparse.Namespace) -> int:
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    tsa_url = None if args.tsa_url.lower() == "none" else args.tsa_url
    os.environ["WKRAWLER_JITTER"] = args.jitter  # inherited by every worker process
    engines = [e for e in args.engines.split(",") if e]

    if tsa_url:
        from src.forensics.timestamp import Rfc3161TsaClient

        probe = Path(tempfile.mkdtemp()) / "probe.tsr"
        if not Rfc3161TsaClient(tsa_url=tsa_url).request_timestamp(b"\x00" * 32, probe):
            print(f"[!] A TSA {tsa_url} não respondeu. Verifique a rede ou use --tsa-url none.", flush=True)
            return 3

    port = _free_port()
    server = subprocess.Popen(
        [sys.executable, "-m", "benchmarks.lab.server", "--port", str(port)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    url = f"http://127.0.0.1:{port}"
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.1)

    meta = {
        "reps": args.reps,
        "warmup": args.warmup,
        "engines": engines,
        "tsa_url": tsa_url,
        "pause_s": args.pause,
        "load_threshold": args.load_threshold,
        "cpu_count": os.cpu_count(),
        "jitter": args.jitter,
    }
    (out / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    records: list[dict[str, Any]] = []
    plan: list[tuple[str, int, str | None, bool]] = []  # (engine, index, tsa, warmup)
    for i in range(args.warmup):
        plan += [(e, i, None, True) for e in engines]
    for i in range(args.reps):
        order = engines if i % 2 == 0 else list(reversed(engines))
        plan += [(e, i, tsa_url, False) for e in order]

    try:
        with open(out / "runs.jsonl", "a", encoding="utf-8") as sink:
            for step, (engine, index, tsa, warmup) in enumerate(plan, 1):
                load, waited = wait_for_quiet(args.load_threshold, args.max_wait)
                tag = f"{'warmup' if warmup else 'run'}-{engine}-{index:03d}"
                artifacts = None if warmup else str(out / "artifacts" / tag)
                print(f"[{step}/{len(plan)}] {tag} (load1={load:.2f}, esperou {waited:.0f}s)", flush=True)
                record = run_worker_process(engine, url, tsa, tag, artifacts, out)
                record.update(tag=tag, warmup=warmup, index=index, load1_before=load, waited_s=waited)
                record["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                records.append(record)
                sink.write(json.dumps(record, ensure_ascii=False) + "\n")
                sink.flush()
                shown = record.get("t_total_s")
                print(
                    f"      total={shown if shown is None else round(shown, 2)}s "
                    f"tsa={record.get('t_tsa_s') if record.get('t_tsa_s') is None else round(record['t_tsa_s'], 2)}s "
                    f"pico_pss={record['peak_pss_tree_mb']:.0f}MB rc={record['returncode']}",
                    flush=True,
                )
                time.sleep(args.pause)
    finally:
        server.terminate()
        summary = summarize(records)
        (out / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
        (out / "summary.md").write_text(summary_markdown(summary, meta), encoding="utf-8")
    failed = [r for r in records if r.get("returncode") != 0]
    print(f"[+] Concluído: {len(records)} execuções, {len(failed)} com erro. Resumo em {out / 'summary.md'}")
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", default="measurements/timing")
    parser.add_argument("--reps", type=int, default=30)
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--engines", default="native,spa")
    parser.add_argument("--tsa-url", default=DEFAULT_TSA, help="'none' desliga a TSA")
    parser.add_argument("--pause", type=float, default=5.0, help="pausa entre execuções (s)")
    parser.add_argument("--load-threshold", type=float, default=1.0)
    parser.add_argument("--max-wait", type=float, default=90.0)
    parser.add_argument("--jitter", choices=("on", "off"), default="on",
                        help="'off' = modo de benchmark: sem o atraso aleatório anti-bloqueio (WKRAWLER_JITTER=off)")
    parser.add_argument("--worker", action="store_true")
    parser.add_argument("--engine", default="native")
    parser.add_argument("--url", default="")
    parser.add_argument("--case-id", default="TIMING")
    parser.add_argument("--artifacts", default=None)
    args = parser.parse_args()
    if args.worker:
        tsa = None if args.tsa_url.lower() == "none" else args.tsa_url
        result = asyncio.run(_worker_main(args.engine, args.url, tsa, args.case_id, args.artifacts))
        print("RESULT_JSON " + json.dumps(result))
        return 0
    return parent_main(args)


if __name__ == "__main__":
    sys.exit(main())
