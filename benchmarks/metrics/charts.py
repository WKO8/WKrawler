"""Figures for the article, drawn from the measurement files (never from typed-in numbers).

Standard used for every figure (follow it for new ones):
- two categorical colours, validated with the dataviz palette script: blue #257de0 and orange #f47230;
  blue is always WKrawler (a darker blue #1757ac for its second engine), orange is always what it is compared with;
- thin horizontal bars, 2 px white gap, no top/right frame, light grid, direct value labels
  (the orange fails 3:1 contrast on white, so the labels are mandatory);
- median with the interquartile range as whisker; a log scale where values span orders of magnitude;
- PNG (300 dpi, for the article) and SVG (vector) side by side.

Usage (matplotlib is in .venv-compare):
    .venv-compare/bin/python -m benchmarks.metrics.charts --run measurements/<dir> [--out measurements/<dir>/figures]
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import Patch  # noqa: E402

BLUE = "#257de0"
ORANGE = "#f47230"
INK = "#191919"
MUTED = "#666666"
GRID = "#e6e6e6"

plt.rcParams.update(
    {
        "font.family": "DejaVu Sans",
        "font.size": 10,
        "axes.edgecolor": MUTED,
        "axes.labelcolor": INK,
        "text.color": INK,
        "xtick.color": MUTED,
        "ytick.color": INK,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "figure.facecolor": "white",
        "axes.facecolor": "white",
        "savefig.facecolor": "white",
    }
)


def _save(fig: plt.Figure, out: Path, name: str) -> None:
    out.mkdir(parents=True, exist_ok=True)
    fig.savefig(out / f"{name}.png", dpi=300, bbox_inches="tight")
    fig.savefig(out / f"{name}.svg", bbox_inches="tight")
    plt.close(fig)
    print(f"[+] {out / name}.png/.svg")


def _num(x: float, decimals: int = 1) -> str:
    return f"{x:.{decimals}f}".replace(".", ",")


def _bars(ax: plt.Axes, rows: list[dict[str, Any]], key: str, unit: str, log: bool) -> None:
    """Dot (median) with interquartile range, sorted by value; ``rows`` carry label, median, q1, q3 and a ``ours`` flag."""
    rows = sorted(rows, key=lambda r: r[key]["median"], reverse=True)
    ys = range(len(rows))
    for y, r in zip(ys, rows):
        st = r[key]
        color = BLUE if r["ours"] else ORANGE
        ax.hlines(y, ax.get_xlim()[0], st["median"], color=GRID, linewidth=1.0, zorder=1)
        ax.plot([st["q1"], st["q3"]], [y, y], color=color, linewidth=3, solid_capstyle="butt", zorder=2)
        ax.plot(st["median"], y, "o", markersize=10, color=color, markeredgecolor="white", markeredgewidth=2, zorder=3)
        ax.text(max(st["q3"], st["median"]) * (1.25 if log else 1.0) + (0 if log else ax.get_xlim()[1] * 0.01), y,
                f"{_num(st['median'], 2 if st['median'] < 10 else 1)} {unit}", va="center", fontsize=9, color=INK)  # fmt: skip
    ax.set_yticks(list(ys))
    ax.set_yticklabels([r["label"] for r in rows])
    ax.invert_yaxis()
    if log:
        ax.set_xscale("log")
    ax.xaxis.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.tick_params(axis="y", length=0)


def fig_time_memory(timing: dict[str, Any], compare: dict[str, Any], out: Path) -> None:
    def st(block: dict[str, Any], metric: str) -> dict[str, float]:
        m = block["metrics"][metric]
        return {"median": m["median"], "q1": m["q1"], "q3": m["q3"]}

    rows = [
        {"label": "WKrawler cURL", "ours": True, "t": st(timing["native"], "t_total_s"), "m": st(timing["native"], "peak_pss_tree_mb")},
        {"label": "WKrawler SPA (Chromium)", "ours": True, "t": st(timing["spa"], "t_total_s"), "m": st(timing["spa"], "peak_pss_tree_mb")},
    ]  # fmt: skip
    names = {"wget": "Wget (WARC)", "scrapy": "Scrapy", "browsertrix": "Browsertrix (Chromium)"}
    for tool, label in names.items():
        if tool in compare:
            rows.append({"label": label, "ours": False, "t": st(compare[tool], "wall_s"), "m": st(compare[tool], "peak_mem_mb")})

    fig, (a1, a2) = plt.subplots(1, 2, figsize=(11, 3.6), sharey=True)
    for ax in (a1, a2):
        ax.set_xlim(0.01, 80) if ax is a1 else ax.set_xlim(3, 4000)
    _bars(a1, rows, "t", "s", log=True)
    _bars(a2, rows, "m", "MB", log=True)
    a1.set_title("Tempo de execução (mediana e intervalo interquartil)", fontsize=10, loc="left")
    a2.set_title("Pico de memória (mediana e intervalo interquartil)", fontsize=10, loc="left")
    a1.set_xlabel("segundos (escala logarítmica)")
    a2.set_xlabel("megabytes (escala logarítmica)")
    fig.legend(
        handles=[Patch(color=BLUE, label="WKrawler: coleta, extração, selamento e carimbo RFC 3161"), Patch(color=ORANGE, label="Outras ferramentas: apenas coleta")],
        loc="lower center", ncol=2, frameon=False, bbox_to_anchor=(0.5, -0.08),
    )  # fmt: skip
    fig.text(
        0.5, -0.17,
        "Memória: PSS da árvore de processos (WKrawler); RSS máximo (Wget, Scrapy); memória anônima do container (Browsertrix). "
        "Grandezas próximas, não idênticas.",
        ha="center", fontsize=8, color=MUTED,
    )  # fmt: skip
    fig.tight_layout()
    _save(fig, out, "fig_tempo_memoria")


def _wk_coverage(run: Path) -> dict[str, tuple[int, int]] | None:
    f = run / "benchmark_comparativo.md"
    if not f.exists():
        return None
    text = f.read_text(encoding="utf-8")
    found: dict[str, tuple[int, int]] = {}
    for label, key in (("Páginas Adquiridas", "pages"), ("Anexos Forenses Baixados", "attachments")):
        m = re.search(rf"\*\*{label}\*\* \| (\d+)/(\d+).*?\| (\d+)/(\d+)", text)
        if m:
            found[f"native_{key}"] = (int(m.group(1)), int(m.group(2)))
            found[f"spa_{key}"] = (int(m.group(3)), int(m.group(4)))
    return found or None


def fig_coverage(run: Path, compare: dict[str, Any], out: Path) -> None:
    wk = _wk_coverage(run)
    if not wk:
        return
    items = [
        ("WKrawler cURL", True, wk["native_pages"], wk["native_attachments"]),
        ("WKrawler SPA (Chromium)", True, wk["spa_pages"], wk["spa_attachments"]),
    ]
    for tool, label in (("wget", "Wget (WARC)"), ("scrapy", "Scrapy"), ("browsertrix", "Browsertrix (Chromium)")):
        if tool in compare:
            b = compare[tool]
            items.append((label, False, (round(b["metrics"]["pages_captured"]["median"]), b["pages_expected"]),
                          (round(b["metrics"]["attachments_captured"]["median"]), b["attachments_expected"])))  # fmt: skip
    fig, axes = plt.subplots(1, 2, figsize=(10, 3.2), sharey=True)
    for ax, idx, title in ((axes[0], 2, "Páginas adquiridas (de 5)"), (axes[1], 3, "Anexos baixados (de 6)")):
        for y, it in enumerate(items):
            got, total = it[idx]
            ax.barh(y, got / total * 100, height=0.55, color=BLUE if it[1] else ORANGE, edgecolor="white", linewidth=2)
            ax.text(got / total * 100 + 1.5, y, f"{got}/{total}", va="center", fontsize=9)
        ax.set_xlim(0, 115)
        ax.set_xlabel("% do esperado")
        ax.set_title(title, fontsize=10, loc="left")
        ax.xaxis.grid(True, color=GRID, linewidth=0.8)
        ax.set_axisbelow(True)
        ax.tick_params(axis="y", length=0)
    axes[0].set_yticks(range(len(items)))
    axes[0].set_yticklabels([i[0] for i in items])
    axes[0].invert_yaxis()
    fig.legend(handles=[Patch(color=BLUE, label="WKrawler"), Patch(color=ORANGE, label="Outras ferramentas")], loc="lower center", ncol=2, frameon=False, bbox_to_anchor=(0.5, -0.08))  # fmt: skip
    fig.tight_layout()
    _save(fig, out, "fig_cobertura")


def _baseline_rows(path: Path) -> list[dict[str, Any]]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) == 8 and re.fullmatch(r"[a-z_]+", cells[0]):
            rows.append({"cls": cells[0], "p_full": float(cells[2]), "r_full": float(cells[3]), "p_regex": float(cells[4]), "r_regex": float(cells[5])})
    return rows


def fig_baseline(run: Path, out: Path) -> None:
    f = run / "baseline_regex_only.md"
    if not f.exists():
        return
    rows = sorted(_baseline_rows(f), key=lambda r: r["p_regex"], reverse=True)
    fig, ax = plt.subplots(figsize=(8, 9.5))
    h = 0.38
    for y, r in enumerate(rows):
        ax.barh(y - h / 2, r["p_full"], height=h, color=BLUE, edgecolor="white", linewidth=2)
        ax.barh(y + h / 2, r["p_regex"], height=h, color=ORANGE, edgecolor="white", linewidth=2)
        ax.text(r["p_full"] + 0.01, y - h / 2, _num(r["p_full"], 2), va="center", fontsize=8)
        ax.text(r["p_regex"] + 0.01, y + h / 2, _num(r["p_regex"], 2), va="center", fontsize=8)
    ax.set_yticks(range(len(rows)))
    ax.set_yticklabels([r["cls"] for r in rows])
    ax.invert_yaxis()
    ax.set_xlim(0, 1.12)
    ax.set_xlabel("precisão (a revocação é a mesma nas duas versões)")
    ax.xaxis.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.tick_params(axis="y", length=0)
    ax.legend(handles=[Patch(color=BLUE, label="WKrawler completo (com validadores)"), Patch(color=ORANGE, label="Só expressões regulares")], loc="lower center", bbox_to_anchor=(0.5, 1.03), ncol=2, frameon=False)  # fmt: skip
    fig.tight_layout()
    _save(fig, out, "fig_baseline_regex")


def fig_extraction(run: Path, compare_dir: Path, out: Path) -> None:
    f, be = run / "benchmark_metrics.json", compare_dir / "bulk_extractor.json"
    if not (f.exists() and be.exists()):
        return
    wk = json.loads(f.read_text(encoding="utf-8"))
    bulk = json.loads(be.read_text(encoding="utf-8"))["classes"]
    series = [  # (label, colour, f1 for emails, f1 for phones)
        ("WKrawler cURL", BLUE, wk["native"]["classes"]["emails"]["f1_score"], wk["native"]["classes"]["phones"]["f1_score"]),
        ("WKrawler SPA (Chromium)", "#1757ac", wk["spa"]["classes"]["emails"]["f1_score"], wk["spa"]["classes"]["phones"]["f1_score"]),
        ("bulk_extractor", ORANGE, bulk["emails"]["f1"], bulk["phones"]["f1"]),
    ]  # fmt: skip
    partial = bulk["phones (parcial)"]["f1"]
    fig, ax = plt.subplots(figsize=(7, 4))
    h = 0.26
    for g, name in enumerate(("e-mails", "telefones")):
        for i, (label, color, f_mail, f_phone) in enumerate(series):
            value = (f_mail, f_phone)[g]
            y = g + (i - 1) * h
            ax.barh(y, value, height=h - 0.03, color=color, edgecolor="white", linewidth=2)
            extra = f"   (aceitando número truncado: {_num(partial, 2)})" if (g == 1 and label == "bulk_extractor") else ""
            ax.text(value + 0.01, y, _num(value, 2) + extra, va="center", fontsize=9)
    ax.set_yticks([0, 1])
    ax.set_yticklabels(["e-mails", "telefones"])
    ax.invert_yaxis()
    ax.set_xlim(0, 1.4)
    ax.set_xlabel("F1 (corpus FEWK)")
    ax.xaxis.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.tick_params(axis="y", length=0)
    ax.legend(handles=[Patch(color=c, label=l) for l, c, *_ in series], loc="upper center", bbox_to_anchor=(0.5, -0.18), ncol=3, frameon=False, fontsize=9)
    ax.set_title("Extração nas classes que o bulk_extractor suporta", fontsize=10, loc="left")
    fig.tight_layout()
    _save(fig, out, "fig_extracao_bulk_extractor")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--run", required=True, help="measurement folder (has timing/ and optionally compare/)")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    run = Path(args.run)
    out = Path(args.out) if args.out else run / "figures"
    timing = json.loads((run / "timing" / "summary.json").read_text(encoding="utf-8"))
    cdir = run / "compare"
    compare = json.loads((cdir / "summary.json").read_text(encoding="utf-8")) if (cdir / "summary.json").exists() else {}
    fig_time_memory(timing, compare, out)
    fig_coverage(run, compare, out)
    fig_baseline(run, out)
    fig_extraction(run, cdir, out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
