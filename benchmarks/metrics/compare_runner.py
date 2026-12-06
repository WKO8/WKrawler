"""Time, memory and coverage of other crawlers on the FEWK corpus, same method as timing_runner.

Tools (all open source, run locally against the lab server): GNU Wget with WARC output, Scrapy,
Browsertrix-crawler (Docker) and, for extraction only, bulk_extractor (Docker) over the Wget mirror.

Per repetition: a fresh process (or container), the machine settled first, wall time measured around
the whole tool run. Memory: for local processes, the peak PSS of the whole process tree (same as the
WKrawler measurement); for containers, the peak ``anon`` memory of the container's cgroup (PSS does not
exist across the container boundary), plus the cgroup's ``memory.peak``. The two are not the same
quantity and the article must say so.

Usage:
    .venv-compare/bin/python -m benchmarks.metrics.compare_runner --out measurements/<dir>/compare --reps 30
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from benchmarks.metrics.timing_runner import MB, TreeSampler, _free_port, _stats, wait_for_quiet

REPO = Path(__file__).resolve().parents[2]
ORACLE = REPO / "benchmarks" / "lab" / "corpus" / "ground_truth.json"
BROWSERTRIX_IMAGE = "webrecorder/browsertrix-crawler:latest"
BULK_IMAGE = "wk-bulk-extractor"
TOOLS = ("wget", "scrapy", "browsertrix")
DOCKER_TOOLS = {"browsertrix"}


# ------------------------------------------------------------------------------------- coverage


def _warc_urls(paths: list[Path]) -> set[str]:
    """Target URIs of the response records of the given (possibly gzipped) WARC files."""
    urls: set[str] = set()
    for path in paths:
        raw = path.read_bytes()
        data = gzip.decompress(raw) if path.suffix == ".gz" else raw
        for header in re.finditer(rb"WARC/1\.[01]\r\n(.*?)\r\n\r\n", data, re.S):
            block = header.group(1)
            if b"WARC-Type: response" in block:
                m = re.search(rb"WARC-Target-URI: (\S+)", block)
                if m:
                    urls.add(m.group(1).decode("utf-8", "replace").strip("<>"))
    return urls


def fetched_urls(tool: str, out: Path) -> set[str]:
    if tool == "scrapy":
        f = out / "urls.txt"
        return set(f.read_text(encoding="utf-8").split()) if f.exists() else set()
    return _warc_urls(sorted(out.rglob("*.warc*")))


def coverage(urls: set[str]) -> dict[str, Any]:
    oracle = json.loads(ORACLE.read_text(encoding="utf-8"))["pages"]
    paths = {re.sub(r"^https?://[^/]+", "", u).split("?")[0] or "/" for u in urls}
    if "/" in paths:  # the server maps the root URL to /index.html
        paths.add("/index.html")
    pages = {p for p in oracle}
    attachments = {a for info in oracle.values() for a in info.get("attachments", [])}
    return {
        "pages_captured": len(paths & pages),
        "pages_expected": len(pages),
        "attachments_captured": len(paths & attachments),
        "attachments_expected": len(attachments),
        "dynamic_api_fetched": "/api/dynamic-data" in paths,
    }


def dir_size_mb(path: Path) -> float:
    return sum(f.stat().st_size for f in path.rglob("*") if f.is_file()) / MB


# ------------------------------------------------------------------------------------- docker


class CgroupSampler(threading.Thread):
    """Peak ``anon`` memory of a docker container's cgroup (v2), sampled every 100 ms."""

    def __init__(self, container_id: str, interval: float = 0.1) -> None:
        super().__init__(daemon=True)
        self.dir = Path(f"/sys/fs/cgroup/system.slice/docker-{container_id}.scope")
        self.interval = interval
        self.stop_event = threading.Event()
        self.peak_anon = 0.0
        self.peak_cgroup = 0.0

    def run(self) -> None:
        while not self.stop_event.is_set():
            try:
                for line in (self.dir / "memory.stat").read_text().splitlines():
                    if line.startswith("anon "):
                        self.peak_anon = max(self.peak_anon, int(line.split()[1]) / MB)
                        break
            except OSError:
                pass
            self.stop_event.wait(self.interval)

    def finish(self) -> None:
        self.stop_event.set()
        self.join(timeout=2)
        try:
            self.peak_cgroup = int((self.dir / "memory.peak").read_text()) / MB
        except (OSError, ValueError):
            pass


def run_docker(args: list[str], name: str) -> dict[str, Any]:
    """Run a container to completion; return wall time and memory peaks."""
    started = time.perf_counter()
    cid = subprocess.run(["docker", "run", "-d", "--name", name, *args], capture_output=True, text=True, check=True).stdout.strip()
    sampler = CgroupSampler(cid)
    sampler.start()
    rc = int(subprocess.run(["docker", "wait", name], capture_output=True, text=True).stdout.strip() or 1)
    wall = time.perf_counter() - started
    sampler.finish()
    logs = subprocess.run(["docker", "logs", name], capture_output=True, text=True)
    subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    return {
        "returncode": rc,
        "wall_s": wall,
        "peak_mem_mb": sampler.peak_anon,
        "peak_cgroup_mb": sampler.peak_cgroup,
        "log": logs.stdout + "\n--- stderr ---\n" + logs.stderr,
    }


# ------------------------------------------------------------------------------------- one run


def build_command(tool: str, url: str, out: Path) -> list[str]:
    root = url + "/"
    if tool == "wget":
        return [
            "wget", "-r", "-l", "2", "--no-parent", "-nv", "-e", "robots=off",
            "--warc-file", str(out / "capture"), "-P", str(out / "mirror"), root,
        ]  # fmt: skip
    if tool == "scrapy":
        return [sys.executable, str(REPO / "benchmarks" / "compare" / "scrapy_crawl.py"), root, str(out)]
    raise ValueError(tool)


def run_local(cmd: list[str]) -> dict[str, Any]:
    """Run a local tool. ``/usr/bin/time`` gives the kernel's exact peak RSS even for runs shorter than the
    100 ms sampling interval (Wget finishes in ~20 ms); the sampler still gives the tree's PSS."""
    maxrss_file = tempfile.mktemp(prefix="wk-maxrss-")
    started = time.perf_counter()
    proc = subprocess.Popen(
        ["/usr/bin/time", "-f", "%M", "-o", maxrss_file, *cmd], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
    )
    sampler = TreeSampler(proc.pid)
    sampler.start()
    stdout, _ = proc.communicate()
    wall = time.perf_counter() - started
    sampler.finish()
    try:
        maxrss_mb = int(Path(maxrss_file).read_text().split()[-1]) / 1024
    except (OSError, ValueError, IndexError):
        maxrss_mb = 0.0
    Path(maxrss_file).unlink(missing_ok=True)
    return {
        "returncode": proc.returncode,
        "wall_s": wall,
        "peak_mem_mb": max(maxrss_mb, sampler.peak_pss),
        "peak_maxrss_mb": maxrss_mb,
        "peak_pss_tree_mb": sampler.peak_pss,
        "peak_rss_tree_mb": sampler.peak_rss,
        "peak_processes": sampler.peak_processes,
        "log": stdout,
    }


def run_once(tool: str, url: str, tag: str, logs: Path) -> dict[str, Any]:
    out = Path(tempfile.mkdtemp(prefix=f"wk-compare-{tool}-"))
    try:
        if tool in DOCKER_TOOLS:
            out.chmod(0o777)
            args = [
                "--network", "host", "-v", f"{out}:/crawls", BROWSERTRIX_IMAGE,
                "crawl", "--url", url + "/", "--depth", "2", "--workers", "4",
                "--scopeType", "prefix", "--collection", "c", "--generateWACZ", "false", "--limit", "50",
            ]  # fmt: skip
            result = run_docker(args, f"wk-{tag}")
        else:
            result = run_local(build_command(tool, url, out))
        log = result.pop("log")
        (logs / f"{tag}.log").write_text(log, encoding="utf-8")
        if tool == "wget":
            # Wget exits 8 when any request got an error response. Accept that only if every failed URL is the
            # unrendered JS template placeholder (e.g. /${data.next_link}); any other failure stays a failure.
            failed = re.findall(r"^(\S+):\n.*ERROR (?:4|5)\d\d", log, re.M)
            result["http_errors"] = failed
            result["only_template_errors"] = all("%7B" in u or "${" in u for u in failed)
        result.update(coverage(fetched_urls(tool, out)))
        result["output_mb"] = dir_size_mb(out)
        result["tool"] = tool
        return result
    finally:
        # Docker may have written root-owned files; clean through a container if needed.
        shutil.rmtree(out, ignore_errors=True)
        if out.exists():
            subprocess.run(["docker", "run", "--rm", "-v", f"{out}:/x", "alpine", "rm", "-rf", "/x/c", "/x/collections"], capture_output=True)
            shutil.rmtree(out, ignore_errors=True)


# ------------------------------------------------------------------------------------- bulk_extractor

_PHONE_DIGITS = re.compile(r"\D")


def bulk_extractor_eval(url: str, workdir: Path, logs: Path) -> dict[str, Any]:
    """Wget mirror -> bulk_extractor; compare e-mails and phones with the oracle (static pages only)."""
    mirror = workdir / "mirror"
    subprocess.run(build_command("wget", url, workdir), capture_output=True, check=False)
    out = workdir / "be_out"
    result = run_docker(
        ["--network", "none", "-v", f"{mirror}:/in:ro", "-v", f"{workdir}:/work", BULK_IMAGE, "-o", "/work/be_out", "-R", "/in"],
        "wk-bulk",
    )
    (logs / "bulk_extractor.log").write_text(result.pop("log"), encoding="utf-8")

    def features(name: str) -> set[str]:
        f = out / f"{name}.txt"
        vals: set[str] = set()
        if f.exists():
            for line in f.read_text(encoding="utf-8", errors="replace").splitlines():
                if line and not line.startswith("#"):
                    parts = line.split("\t")
                    if len(parts) >= 2:
                        vals.add(parts[1])
        return vals

    oracle = json.loads(ORACLE.read_text(encoding="utf-8"))["pages"]
    # Same denominator as the WKrawler benchmark: every oracle entity, including the JS-injected e-mails
    # (they are also present in the page source, so a byte scanner can see them).
    expected = {
        "emails": {e.lower() for info in oracle.values() for e in info["entities"].get("emails", [])},
        "phones": {_PHONE_DIGITS.sub("", p) for info in oracle.values() for p in info["entities"].get("phones", [])},
    }
    captured = {
        "emails": {e.lower() for e in features("email")},
        "phones": {_PHONE_DIGITS.sub("", p) for p in features("telephone")},
    }

    def lenient(exp: set[str], cap: set[str]) -> tuple[int, int, int]:
        """bulk_extractor truncates phone numbers; count a capture as a hit when its digits (>= 7) are
        contained in an expected number, or the other way round."""
        hit_exp = {e for e in exp if any(len(c) >= 7 and (c in e or e in c) for c in cap)}
        good_cap = {c for c in cap if any(len(c) >= 7 and (c in e or e in c) for e in exp)}
        return len(hit_exp), len(cap - good_cap), len(exp - hit_exp)

    def row(exp_n: int, cap_n: int, tp: int, fp: int, fn: int) -> dict[str, Any]:
        p = tp / (tp + fp) if tp + fp else 0.0
        r = tp / (tp + fn) if tp + fn else 0.0
        return {
            "expected": exp_n, "captured": cap_n, "tp": tp, "fp": fp, "fn": fn,
            "precision": p, "recall": r, "f1": 2 * p * r / (p + r) if p + r else 0.0,
        }  # fmt: skip

    classes: dict[str, Any] = {}
    for cls in expected:
        exp, cap = expected[cls], captured[cls]
        classes[cls] = row(len(exp), len(cap), len(exp & cap), len(cap - exp), len(exp - cap))
    tp, fp, fn = lenient(expected["phones"], captured["phones"])
    classes["phones (parcial)"] = row(len(expected["phones"]), len(captured["phones"]), tp, fp, fn)
    return {"classes": classes, "scanners_with_output": sorted(f.stem for f in out.glob("*.txt") if f.stat().st_size > 0), "run": result}


# ------------------------------------------------------------------------------------- main

def _ok(record: dict[str, Any]) -> bool:
    """Wget exits 8 when any request got a 4xx; the lab SPA page has a literal template link (`${data.next_link}`)
    that a crawler without JavaScript requests as-is and gets a 404 for. Only that case is accepted."""
    return record["returncode"] == 0 or (
        record["tool"] == "wget" and record["returncode"] == 8 and record.get("only_template_errors", False)
    )


METRICS = ("wall_s", "peak_mem_mb", "output_mb", "pages_captured", "attachments_captured")


def summarize(records: list[dict[str, Any]]) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    for tool in sorted({r["tool"] for r in records}):
        rows = [r for r in records if r["tool"] == tool and _ok(r) and not r["warmup"]]
        if not rows:
            continue
        block: dict[str, Any] = {"runs": len(rows), "metrics": {m: _stats([r[m] for r in rows]) for m in METRICS}}
        for extra in ("pages_expected", "attachments_expected"):
            block[extra] = rows[0][extra] if rows else None
        block["dynamic_api_fetched"] = sum(1 for r in rows if r["dynamic_api_fetched"])
        block["memory_kind"] = "anon do cgroup do container" if tool in DOCKER_TOOLS else "pico de RSS (GNU time)"
        summary[tool] = block
    return summary


def summary_markdown(summary: dict[str, Any], extraction: dict[str, Any] | None) -> str:
    lines = ["# Comparação com outras ferramentas (FEWK, servidor local)\n"]
    lines += [
        "| Ferramenta | Execuções | Tempo (s) mediana [Q1–Q3] | Memória (MB) mediana [Q1–Q3] | Tipo de memória | Páginas | Anexos | Conteúdo JS |",
        "| :--- | ---: | ---: | ---: | :--- | ---: | ---: | ---: |",
    ]
    for tool, b in summary.items():
        t, m = b["metrics"]["wall_s"], b["metrics"]["peak_mem_mb"]
        pc, ac = b["metrics"]["pages_captured"], b["metrics"]["attachments_captured"]
        lines.append(
            f"| {tool} | {b['runs']} | {t['median']:.2f} [{t['q1']:.2f}–{t['q3']:.2f}] | {m['median']:.1f} [{m['q1']:.1f}–{m['q3']:.1f}] "
            f"| {b['memory_kind']} | {pc['median']:.0f}/{b['pages_expected']} | {ac['median']:.0f}/{b['attachments_expected']} "
            f"| {b['dynamic_api_fetched']}/{b['runs']} |"
        )
    if extraction:
        lines += ["", "## bulk_extractor sobre o espelho do Wget (oráculo completo)\n", "| Classe | Esperado | Capturado | TP | FP | FN | P | R | F1 |", "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"]
        for cls, c in extraction["classes"].items():
            lines.append(f"| {cls} | {c['expected']} | {c['captured']} | {c['tp']} | {c['fp']} | {c['fn']} | {c['precision']:.2f} | {c['recall']:.2f} | {c['f1']:.2f} |")
        lines.append(f"\nScanners com saída: {', '.join(extraction['scanners_with_output']) or 'nenhum'}.")
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="measurements/compare")
    ap.add_argument("--reps", type=int, default=30)
    ap.add_argument("--warmup", type=int, default=3)
    ap.add_argument("--tools", default=",".join(TOOLS))
    ap.add_argument("--pause", type=float, default=5.0)
    ap.add_argument("--load-threshold", type=float, default=1.5)
    ap.add_argument("--max-wait", type=float, default=300.0)
    ap.add_argument("--no-bulk", action="store_true")
    args = ap.parse_args()

    out = Path(args.out)
    (out / "logs").mkdir(parents=True, exist_ok=True)
    tools = [t for t in args.tools.split(",") if t]

    port = _free_port()
    server = subprocess.Popen(
        [sys.executable, "-m", "benchmarks.lab.server", "--port", str(port)], cwd=REPO, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    url = f"http://127.0.0.1:{port}"
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.1)

    versions = {
        "wget": subprocess.run(["wget", "--version"], capture_output=True, text=True).stdout.splitlines()[0],
        "scrapy": subprocess.run([sys.executable, "-c", "import scrapy;print(scrapy.__version__)"], capture_output=True, text=True).stdout.strip(),
        "browsertrix_image": BROWSERTRIX_IMAGE,
        "docker": subprocess.run(["docker", "--version"], capture_output=True, text=True).stdout.strip(),
    }
    (out / "meta.json").write_text(json.dumps({**vars(args), "versions": versions, "cpu_count": os.cpu_count()}, indent=2), encoding="utf-8")

    plan: list[tuple[str, int, bool]] = []
    for i in range(args.warmup):
        plan += [(t, i, True) for t in tools]
    for i in range(args.reps):
        plan += [(t, i, False) for t in (tools if i % 2 == 0 else list(reversed(tools)))]

    records: list[dict[str, Any]] = []
    extraction = None
    try:
        with open(out / "runs.jsonl", "a", encoding="utf-8") as sink:
            for step, (tool, index, warmup) in enumerate(plan, 1):
                load, waited = wait_for_quiet(args.load_threshold, args.max_wait)
                tag = f"{'warmup' if warmup else 'run'}-{tool}-{index:03d}"
                print(f"[{step}/{len(plan)}] {tag} (load1={load:.2f}, esperou {waited:.0f}s)", flush=True)
                rec = run_once(tool, url, tag, out / "logs")
                rec.update(tag=tag, warmup=warmup, index=index, load1_before=load, finished_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
                records.append(rec)
                sink.write(json.dumps(rec, ensure_ascii=False) + "\n")
                sink.flush()
                print(f"      {rec['wall_s']:.2f}s mem={rec['peak_mem_mb']:.0f}MB pág={rec['pages_captured']}/{rec['pages_expected']} anexos={rec['attachments_captured']}/{rec['attachments_expected']} rc={rec['returncode']}", flush=True)
                time.sleep(args.pause)
        if not args.no_bulk:
            work = Path(tempfile.mkdtemp(prefix="wk-bulk-"))
            work.chmod(0o777)
            try:
                extraction = bulk_extractor_eval(url, work, out / "logs")
                (out / "bulk_extractor.json").write_text(json.dumps(extraction, indent=2, ensure_ascii=False), encoding="utf-8")
            finally:
                shutil.rmtree(work, ignore_errors=True)
    finally:
        server.terminate()
        summary = summarize(records)
        (out / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
        (out / "summary.md").write_text(summary_markdown(summary, extraction), encoding="utf-8")
    failed = [r for r in records if not _ok(r)]
    print(f"[+] Concluído: {len(records)} execuções, {len(failed)} com erro. Resumo em {out / 'summary.md'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
