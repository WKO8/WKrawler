"""Figures for the report, drawn from the measurement files (never from typed-in numbers).

Standard used for every figure (follow it for new ones):
- two categorical colours, validated with the dataviz palette script: blue #257de0 and orange #f47230;
  blue is always WKrawler (a darker blue #1757ac for its second engine), orange is always what it is compared with;
- thin horizontal bars, 2 px white gap, no top/right frame, light grid, direct value labels
  (the orange fails 3:1 contrast on white, so the labels are mandatory);
- median with the interquartile range as whisker; a log scale where values span orders of magnitude;
- PNG (300 dpi, for print) and SVG (vector) side by side.

Usage (matplotlib is in .venv-compare):
    .venv-compare/bin/python -m benchmarks.metrics.charts --run measurements/<dir> [--out measurements/<dir>/figures]
    .venv-compare/bin/python -m benchmarks.metrics.charts --run measurements/<dir> --lang en --out <dir>/en

``--lang`` (``pt`` by default, or ``en``) sets the language of every label and the decimal separator.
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

LANG = "pt"  # set by --lang before any figure is drawn

STRINGS = {
    "pt": {
        "nojitter": "sem jitter",
        "time_title": "Tempo de execução",
        "mem_title": "Pico de memória",
        "time_xlabel": "segundos (escala log.)",
        "mem_xlabel": "megabytes (escala log.)",
        "legend_wk": "WKrawler (inclui extração, selamento e carimbo)",
        "legend_others_collect": "Outras ferramentas (só coleta)",
        "pages_title": "Páginas adquiridas (de 5)",
        "attachments_title": "Anexos baixados (de 6)",
        "pct_expected": "% do esperado",
        "legend_others": "Outras ferramentas",
        "precision": "precisão",
        "legend_full": "WKrawler completo (com validadores)",
        "legend_regex": "Só expressões regulares",
        "emails": "e-mails",
        "phones": "telefones",
        "truncated": "se aceitar o número truncado",
        "f1_label": "F1 (corpus FEWK)",
        "bulk_title": "Extração nas classes que o bulk_extractor suporta",
    },
    "en": {
        "nojitter": "no jitter",
        "time_title": "Run time",
        "mem_title": "Peak memory",
        "time_xlabel": "seconds (log scale)",
        "mem_xlabel": "megabytes (log scale)",
        "legend_wk": "WKrawler (includes extraction, sealing and timestamp)",
        "legend_others_collect": "Other tools (collection only)",
        "pages_title": "Pages acquired (of 5)",
        "attachments_title": "Attachments downloaded (of 6)",
        "pct_expected": "% of expected",
        "legend_others": "Other tools",
        "precision": "precision",
        "legend_full": "Full WKrawler (with validators)",
        "legend_regex": "Regular expressions only",
        "emails": "emails",
        "phones": "phone numbers",
        "truncated": "if the truncated number is accepted",
        "f1_label": "F1 (FEWK corpus)",
        "bulk_title": "Extraction in the classes bulk_extractor supports",
    },
}


def _t(key: str) -> str:
    return STRINGS[LANG][key]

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
    fig.savefig(out / f"{name}.pdf", bbox_inches="tight")
    plt.close(fig)
    print(f"[+] {out / name}.png/.svg")


def _num(x: float, decimals: int = 1) -> str:
    text = f"{x:.{decimals}f}"
    return text.replace(".", ",") if LANG == "pt" else text


def _bars(ax: plt.Axes, rows: list[dict[str, Any]], key: str, unit: str, fs: float = 8.5) -> None:
    """Dot (median) with interquartile range. ``rows`` arrive already ordered (the same order in every panel)."""
    ys = range(len(rows))
    for y, r in zip(ys, rows):
        st = r[key]
        color = BLUE if r["ours"] else ORANGE
        ax.hlines(y, ax.get_xlim()[0], st["median"], color=GRID, linewidth=1.0, zorder=1)
        ax.plot([st["q1"], st["q3"]], [y, y], color=color, linewidth=3, solid_capstyle="butt", zorder=2)
        ax.plot(st["median"], y, "o", markersize=8, color=color, markeredgecolor="white", markeredgewidth=1.5, zorder=3)
        m = st["median"]
        txt = _num(m, 2 if m < 10 else (1 if m < 100 else 0))
        ax.text(max(st["q3"], m) * 1.35, y, f"{txt} {unit}", va="center", fontsize=fs, color=INK)
    ax.set_yticks(list(ys))
    ax.set_yticklabels([r["label"] for r in rows], fontsize=fs)
    ax.invert_yaxis()
    ax.set_xscale("log")
    ax.xaxis.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.tick_params(axis="y", length=0)
    ax.tick_params(axis="x", labelsize=fs)


def fig_time_memory(
    timing: dict[str, Any], compare: dict[str, Any], out: Path, timing_nojitter: dict[str, Any] | None = None
) -> None:
    def st(block: dict[str, Any], metric: str) -> dict[str, float]:
        m = block["metrics"][metric]
        return {"median": m["median"], "q1": m["q1"], "q3": m["q3"]}

    rows = [
        {"label": "WKrawler cURL", "ours": True, "t": st(timing["native"], "t_total_s"), "m": st(timing["native"], "peak_pss_tree_mb")},
        {"label": "WKrawler SPA", "ours": True, "t": st(timing["spa"], "t_total_s"), "m": st(timing["spa"], "peak_pss_tree_mb")},
    ]  # fmt: skip
    if timing_nojitter:
        rows += [
            {"label": f"WKrawler cURL ({_t('nojitter')})", "ours": True, "t": st(timing_nojitter["native"], "t_total_s"), "m": st(timing_nojitter["native"], "peak_pss_tree_mb")},
            {"label": f"WKrawler SPA ({_t('nojitter')})", "ours": True, "t": st(timing_nojitter["spa"], "t_total_s"), "m": st(timing_nojitter["spa"], "peak_pss_tree_mb")},
        ]  # fmt: skip
    names = {"wget": "Wget (WARC)", "scrapy": "Scrapy", "browsertrix": "Browsertrix"}
    for tool, label in names.items():
        if tool in compare:
            rows.append({"label": label, "ours": False, "t": st(compare[tool], "wall_s"), "m": st(compare[tool], "peak_mem_mb")})
    rows.sort(key=lambda r: r["t"]["median"])  # one order for both panels, otherwise the shared labels would not match

    # drawn at the printed size (about 16 cm), so the fonts are the real ones
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(6.3, fig_h := 0.3 * len(rows) + 1.75), sharey=True, gridspec_kw={"wspace": 0.08})
    a1.set_xlim(0.01, 300)
    a2.set_xlim(3, 15000)
    _bars(a1, rows, "t", "s")
    _bars(a2, rows, "m", "MB")
    a1.set_title(_t("time_title"), fontsize=9.5, loc="left")
    a2.set_title(_t("mem_title"), fontsize=9.5, loc="left")
    a1.set_xlabel(_t("time_xlabel"), fontsize=8.5)
    a2.set_xlabel(_t("mem_xlabel"), fontsize=8.5)
    fig.legend(
        handles=[Patch(color=BLUE, label=_t("legend_wk")), Patch(color=ORANGE, label=_t("legend_others_collect"))],
        loc="lower center", ncol=2, frameon=False, bbox_to_anchor=(0.5, 0.05 / fig_h), fontsize=8.5,
    )  # fmt: skip
    fig.subplots_adjust(left=0.31, right=0.99, top=1 - 0.35 / fig_h, bottom=0.9 / fig_h)  # explicit margins: tight_layout ignores the legend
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
    for ax, idx, title in ((axes[0], 2, _t("pages_title")), (axes[1], 3, _t("attachments_title"))):
        for y, it in enumerate(items):
            got, total = it[idx]
            ax.barh(y, got / total * 100, height=0.55, color=BLUE if it[1] else ORANGE, edgecolor="white", linewidth=2)
            ax.text(got / total * 100 + 1.5, y, f"{got}/{total}", va="center", fontsize=9)
        ax.set_xlim(0, 115)
        ax.set_xlabel(_t("pct_expected"))
        ax.set_title(title, fontsize=10, loc="left")
        ax.xaxis.grid(True, color=GRID, linewidth=0.8)
        ax.set_axisbelow(True)
        ax.tick_params(axis="y", length=0)
    axes[0].set_yticks(range(len(items)))
    axes[0].set_yticklabels([i[0] for i in items])
    axes[0].invert_yaxis()
    fig.legend(handles=[Patch(color=BLUE, label="WKrawler"), Patch(color=ORANGE, label=_t("legend_others"))], loc="lower center", ncol=2, frameon=False, bbox_to_anchor=(0.5, -0.08))  # fmt: skip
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
    # classes at 1.00 in both versions say nothing about the validators: they are left out (the caption lists them)
    rows = sorted((r for r in _baseline_rows(f) if min(r["p_full"], r["p_regex"]) < 0.995 or abs(r["p_full"] - r["p_regex"]) > 0.005),
                  key=lambda r: r["p_regex"], reverse=True)
    # printed at about 14 cm wide, so the figure is drawn at that size and the fonts are the real ones
    fig, ax = plt.subplots(figsize=(5.8, 0.28 * len(rows) + 1.2))
    h = 0.4
    for y, r in enumerate(rows):
        ax.barh(y - h / 2, r["p_full"], height=h, color=BLUE, edgecolor="white", linewidth=2)
        ax.barh(y + h / 2, r["p_regex"], height=h, color=ORANGE, edgecolor="white", linewidth=2)
        # label only what differs from 1.00; equal bars get one label, so labels never overlap
        if abs(r["p_full"] - r["p_regex"]) < 0.005:
            if r["p_full"] < 0.995:
                ax.text(r["p_full"] + 0.01, y, _num(r["p_full"], 2), va="center", fontsize=9.5)
        elif r["p_regex"] < 0.995:
            ax.text(r["p_regex"] + 0.01, y + h / 2, _num(r["p_regex"], 2), va="center", fontsize=9.5)
    ax.set_yticks(range(len(rows)))
    ax.set_yticklabels([_class_label(r["cls"]) for r in rows], fontsize=10)
    ax.tick_params(axis="x", labelsize=10)
    ax.invert_yaxis()
    ax.set_xlim(0, 1.12)
    ax.set_xlabel(_t("precision"), fontsize=10)
    ax.xaxis.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.tick_params(axis="y", length=0)
    ax.legend(handles=[Patch(color=BLUE, label=_t("legend_full")), Patch(color=ORANGE, label=_t("legend_regex"))], loc="lower center", bbox_to_anchor=(0.5, 1.03), ncol=1, frameon=False, fontsize=10)  # fmt: skip
    fig.tight_layout()
    _save(fig, out, "fig_baseline_regex")


CLASS_LABELS_BY_LANG = {"pt": {
    "addresses": "Endereços físicos", "btc_wallets": "Carteira BTC", "codice_fiscale": "Codice Fiscale",
    "cpfs": "CPF", "dnis": "DNI/NIE", "doge_wallets": "Carteira DOGE", "emails": "E-mails",
    "eth_wallets": "Carteira ETH", "inns": "INN", "ltc_wallets": "Carteira LTC", "names": "Nomes humanos",
    "ninos": "NINO", "onion_addresses": "Endereços onion v3", "password_hashes": "Hashes de senha",
    "phones": "Telefones", "snils": "SNILS", "sol_wallets": "Carteira SOL", "ssns": "SSN",
    "trx_wallets": "Carteira TRX", "usernames": "Usernames", "xmr_wallets": "Carteira XMR", "xrp_wallets": "Carteira XRP",
}, "en": {
    "addresses": "Street addresses", "btc_wallets": "BTC wallet", "codice_fiscale": "Codice Fiscale",
    "cpfs": "CPF", "dnis": "DNI/NIE", "doge_wallets": "DOGE wallet", "emails": "Emails",
    "eth_wallets": "ETH wallet", "inns": "INN", "ltc_wallets": "LTC wallet", "names": "Person names",
    "ninos": "NINO", "onion_addresses": "Onion v3 addresses", "password_hashes": "Password hashes",
    "phones": "Phone numbers", "snils": "SNILS", "sol_wallets": "SOL wallet", "ssns": "SSN",
    "trx_wallets": "TRX wallet", "usernames": "Usernames", "xmr_wallets": "XMR wallet", "xrp_wallets": "XRP wallet",
}}  # fmt: skip


def _class_label(cls: str) -> str:
    return CLASS_LABELS_BY_LANG[LANG].get(cls, cls)


def fig_heatmap(run: Path, out: Path) -> None:
    """P, R and F1 per class for both engines; 1.00 is pale so that the classes below 1.00 stand out."""
    f = run / "benchmark_metrics.json"
    if not f.exists():
        return
    import numpy as np
    from matplotlib.colors import LinearSegmentedColormap

    data = json.loads(f.read_text(encoding="utf-8"))
    classes = [c for c, v in data["native"]["classes"].items() if v["expected_count"] > 0]
    order = sorted(classes, key=lambda c: (data["native"]["classes"][c]["f1_score"], data["spa"]["classes"][c]["f1_score"], c))
    cols = [(e, k) for e in ("native", "spa") for k in ("precision", "recall", "f1_score")]
    grid = np.array([[data[e]["classes"][c][k] for e, k in cols] for c in order], dtype=float)
    cmap = LinearSegmentedColormap.from_list(
        "wk", [(0.0, "#9c2a00"), (0.5, "#f47230"), (0.8, "#fcc08f"), (0.92, "#fde3cc"), (1.0, "#f4f4f4")]
    )
    fig, ax = plt.subplots(figsize=(5.8, 0.175 * len(order) + 1.1))
    # leave a gap between the two engines by drawing each block separately
    for block, x0 in ((slice(0, 3), 0), (slice(3, 6), 3.35)):
        sub = grid[:, block]
        ax.imshow(sub, cmap=cmap, vmin=0.5, vmax=1.0, aspect="auto", extent=(x0 - 0.5, x0 + 2.5, len(order) - 0.5, -0.5))
        for i in range(sub.shape[0]):
            for j in range(3):
                v = sub[i, j]
                dark = v < 0.7
                ax.text(x0 + j, i, _num(v, 2), ha="center", va="center", fontsize=8.5,
                        color="white" if dark else INK, fontweight="bold" if v < 0.995 else "normal")  # fmt: skip
    ax.set_xlim(-0.5, 5.85)
    ax.set_ylim(len(order) - 0.5, -0.5)
    ax.set_xticks([0, 1, 2, 3.35, 4.35, 5.35])
    ax.set_xticklabels(["P", "R", "F1"] * 2, fontsize=9)
    ax.xaxis.tick_top()
    ax.set_yticks(range(len(order)))
    ax.set_yticklabels([f"{_class_label(c)} ({data['native']['classes'][c]['expected_count']})" for c in order], fontsize=8.5)
    ax.tick_params(length=0)
    for sp in ax.spines.values():
        sp.set_visible(False)
    ax.text(1, -1.6, "cURL", ha="center", fontsize=9.5, color=BLUE, fontweight="bold")
    ax.text(4.35, -1.6, "SPA (Chromium)", ha="center", fontsize=9.5, color="#1757ac", fontweight="bold")
    fig.tight_layout()
    _save(fig, out, "fig_heatmap_classes")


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
    fig, ax = plt.subplots(figsize=(5.8, 3.3))  # drawn at the printed size
    h = 0.26
    for g, name in enumerate((_t("emails"), _t("phones"))):
        for i, (label, color, f_mail, f_phone) in enumerate(series):
            value = (f_mail, f_phone)[g]
            y = g + (i - 1) * h
            ax.barh(y, value, height=h - 0.03, color=color, edgecolor="white", linewidth=2)
            extra = f"  ({_num(partial, 2)} {_t('truncated')})" if (g == 1 and label == "bulk_extractor") else ""
            ax.text(value + 0.01, y, _num(value, 2) + extra, va="center", fontsize=8.5)
    ax.set_yticks([0, 1])
    ax.set_yticklabels([_t("emails"), _t("phones")], fontsize=10)
    ax.invert_yaxis()
    ax.set_xlim(0, 1.2)
    ax.set_xticks([0, 0.25, 0.5, 0.75, 1.0])
    ax.tick_params(axis="x", labelsize=9)
    ax.set_xlabel(_t("f1_label"), fontsize=9)
    ax.xaxis.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.tick_params(axis="y", length=0)
    ax.legend(handles=[Patch(color=c, label=l) for l, c, *_ in series], loc="upper center", bbox_to_anchor=(0.5, -0.2), ncol=3, frameon=False, fontsize=8.5, columnspacing=1.2, handlelength=1.2)
    ax.set_title(_t("bulk_title"), fontsize=10, loc="left")
    fig.tight_layout()
    _save(fig, out, "fig_extracao_bulk_extractor")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--run", required=True, help="measurement folder (has timing/ and optionally compare/)")
    ap.add_argument("--out", default=None)
    ap.add_argument("--lang", choices=sorted(STRINGS), default="pt", help="language of the labels (default: pt)")
    args = ap.parse_args()
    global LANG
    LANG = args.lang
    run = Path(args.run)
    out = Path(args.out) if args.out else run / "figures"
    timing = json.loads((run / "timing" / "summary.json").read_text(encoding="utf-8"))
    cdir = run / "compare"
    compare = json.loads((cdir / "summary.json").read_text(encoding="utf-8")) if (cdir / "summary.json").exists() else {}
    nj = run / "timing_nojitter" / "summary.json"
    timing_nojitter = json.loads(nj.read_text(encoding="utf-8")) if nj.exists() else None
    fig_time_memory(timing, compare, out, timing_nojitter)
    fig_coverage(run, compare, out)
    fig_baseline(run, out)
    fig_heatmap(run, out)
    fig_extraction(run, cdir, out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
