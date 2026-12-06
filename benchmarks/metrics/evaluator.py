import argparse
import json
import os
import re
from typing import Any
from urllib.parse import urlparse

import openpyxl

DEFAULT_GROUND_TRUTH_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lab", "corpus", "ground_truth.json"
)


class CaseEvaluator:
    """
    Motor de avaliação experimental e apuração científica de métricas.
    Confronta a pasta do caso pericial gerada pelo WKrawler contra o oráculo anotado (ground_truth.json).
    Calcula:
      - Cobertura de Páginas (Cp) e Anexos (Ca);
      - Matriz de Confusão por Entidade (TP, FP, FN);
      - Precisão (P), Revocação (R) e F1-Score;
      - Taxa de Rejeição de Decoys e Falsos Positivos Sintéticos.
    """

    def __init__(self, ground_truth_path: str = DEFAULT_GROUND_TRUTH_PATH):
        self.ground_truth_path = ground_truth_path
        with open(ground_truth_path, encoding="utf-8") as f:
            self.oracle = json.load(f)

    @staticmethod
    def _normalize_url_path(url: str) -> str:
        parsed = urlparse(url)
        path = parsed.path
        if not path or path == "/":
            return "/index.html"
        return path

    # Identifier classes whose identity does not depend on separators or letter case
    # (the extractor may return "AB 12 34 56 C" as "AB123456C"; both denote the same NINO).
    _CASE_INSENSITIVE_CLASSES = frozenset({"dnis", "ninos", "codice_fiscale"})

    @classmethod
    def _canonical(cls, ent_type: str, value: str) -> str:
        if ent_type in cls._CASE_INSENSITIVE_CLASSES:
            return re.sub(r"[\s.-]", "", value).upper()
        if ent_type == "onion_addresses":
            return value.lower()
        return value

    def evaluate_case(self, case_dir: str) -> dict[str, Any]:
        case_dir = case_dir.rstrip("/")
        excel_path = os.path.join(case_dir, "investigation_report.xlsx")
        txt_path = os.path.join(case_dir, "extracted_entities.txt")
        meta_path = os.path.join(case_dir, "metadata.json")
        evidence_dir = os.path.join(case_dir, "evidence")
        files_dir = os.path.join(evidence_dir, "files")

        if not os.path.exists(case_dir):
            raise FileNotFoundError(f"Diretório do caso não encontrado: {case_dir}")

        metadata = {}
        if os.path.exists(meta_path):
            with open(meta_path, encoding="utf-8") as f:
                metadata = json.load(f)

        # 1. Coleta das URLs de Páginas Capturadas
        captured_page_paths: set[str] = set()
        captured_entities_by_type: dict[str, set[str]] = {
            "cpfs": set(),
            "ssns": set(),
            "dnis": set(),
            "codice_fiscale": set(),
            "ninos": set(),
            "snils": set(),
            "inns": set(),
            "emails": set(),
            "phones": set(),
            "btc_wallets": set(),
            "eth_wallets": set(),
            "xmr_wallets": set(),
            "sol_wallets": set(),
            "doge_wallets": set(),
            "xrp_wallets": set(),
            "ltc_wallets": set(),
            "trx_wallets": set(),
            "usernames": set(),
            "onion_addresses": set(),
            "pgp_keys": set(),
            "password_hashes": set(),
            "names": set(),
            "addresses": set(),
        }

        # Extração via Planilha Excel (investigation_report.xlsx)
        if os.path.exists(excel_path):
            wb = openpyxl.load_workbook(excel_path, data_only=True)
            if "Geral" in wb.sheetnames:
                sheet_geral = wb["Geral"]
                headers = [cell.value for cell in sheet_geral[1]]
                url_idx = headers.index("URL") if "URL" in headers else 0
                for row in sheet_geral.iter_rows(min_row=2, values_only=True):
                    val = row[url_idx]
                    if val and str(val).strip():
                        captured_page_paths.add(self._normalize_url_path(str(val).strip()))

            if "Artefatos & Dark Net" in wb.sheetnames:
                sheet_art = wb["Artefatos & Dark Net"]
                type_map = {
                    "CPF (Brasil)": "cpfs",
                    "Social Security Number - SSN (EUA)": "ssns",
                    "DNI / NIE (Espanha)": "dnis",
                    "Codice Fiscale (Itália)": "codice_fiscale",
                    "National Insurance Number - NINO (Reino Unido)": "ninos",
                    "СНИЛС / SNILS (Rússia)": "snils",
                    "ИНН / INN (Rússia)": "inns",
                    "Carteira BTC": "btc_wallets",
                    "Carteira ETH": "eth_wallets",
                    "Carteira SOL": "sol_wallets",
                    "Carteira DOGE": "doge_wallets",
                    "Carteira Monero (XMR)": "xmr_wallets",
                    "Carteira Ripple (XRP)": "xrp_wallets",
                    "Carteira Litecoin (LTC)": "ltc_wallets",
                    "Carteira Tron/USDT (TRX)": "trx_wallets",
                    "Endereço Onion v3": "onion_addresses",
                    "Chave Pública PGP/GPG": "pgp_keys",
                    "Hash de Senha": "password_hashes",
                    "Nome Identificado": "names",
                    "Endereço Físico / CEP": "addresses",
                }
                for row in sheet_art.iter_rows(min_row=2, values_only=True):
                    if len(row) >= 3:
                        _, art_type_raw, art_val = row[0], str(row[1] or ""), str(row[2] or "").strip()
                        # Remove sufixo de parte (Parte 1/N)
                        art_type_clean = re.sub(r"\s*\(Parte\s+\d+/\d+\)", "", art_type_raw).strip()
                        target_key = type_map.get(art_type_clean)
                        if target_key and art_val:
                            captured_entities_by_type[target_key].add(art_val)

        # Complementa leitura via relatório TXT para e-mails, telefones e usernames
        if os.path.exists(txt_path):
            with open(txt_path, encoding="utf-8", errors="ignore") as f:
                txt_content = f.read()
            for line in txt_content.splitlines():
                line = line.strip()
                if "URL Alvo:" in line:
                    u = line.split("URL Alvo:", 1)[1].strip()
                    captured_page_paths.add(self._normalize_url_path(u))
                elif line.startswith("- emails:"):
                    raw = line.split("emails:", 1)[1].strip()
                    for m in re.findall(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", raw):
                        captured_entities_by_type["emails"].add(m)
                elif line.startswith("- phones:"):
                    raw = line.split("phones:", 1)[1].strip()
                    for p in re.findall(r"['\"]([^'\"]+)['\"]", raw):
                        if p.strip():
                            captured_entities_by_type["phones"].add(p.strip())
                elif line.startswith("- usernames:"):
                    raw = line.split("usernames:", 1)[1].strip()
                    for u in re.findall(r"['\"](@?[a-zA-Z0-9._-]+)['\"]", raw):
                        captured_entities_by_type["usernames"].add(u.lstrip("@"))
                elif line.startswith("- names:"):
                    raw = line.split("names:", 1)[1].strip()
                    for n in re.findall(r"['\"]([a-zA-ZÀ-ÿ\s]+)['\"]", raw):
                        if n.strip():
                            captured_entities_by_type["names"].add(n.strip())
                elif line.startswith("- addresses:"):
                    raw = line.split("addresses:", 1)[1].strip()
                    for a in re.findall(r"['\"]([^'\"]+)['\"]", raw):
                        if a.strip():
                            captured_entities_by_type["addresses"].add(a.strip())
                elif line.startswith("- password_hashes:"):
                    raw = line.split("password_hashes:", 1)[1].strip()
                    for h in re.findall(r"['\"](\$[a-zA-Z0-9\$\./=]+)['\"]", raw):
                        if h.strip():
                            captured_entities_by_type["password_hashes"].add(h.strip())

        # 2. Coleta de Anexos Baixados
        downloaded_attachments: set[str] = set()
        if os.path.exists(files_dir):
            for fname in os.listdir(files_dir):
                if not fname.endswith(".exif.json"):
                    # Normaliza req_0001_sample_doc.pdf -> sample_doc.pdf
                    clean_name = re.sub(r"^req_\d+_", "", fname)
                    downloaded_attachments.add(f"/files/{clean_name}")

        # 3. Consolidação dos Dados do Oráculo
        oracle_pages = self.oracle.get("pages", {})
        expected_page_paths: set[str] = set(oracle_pages.keys())
        expected_attachments: set[str] = set()
        expected_entities_by_type: dict[str, set[str]] = {k: set() for k in captured_entities_by_type}
        all_decoys: set[str] = set()

        for p_path, p_info in oracle_pages.items():
            for att in p_info.get("attachments", []):
                expected_attachments.add(att)

            ents = p_info.get("entities", {})
            for ent_k, ent_list in ents.items():
                if ent_k in expected_entities_by_type and isinstance(ent_list, list):
                    for item in ent_list:
                        value = str(item).strip()
                        if ent_k == "usernames":
                            value = value.lstrip("@")
                        expected_entities_by_type[ent_k].add(self._canonical(ent_k, value))
                elif ent_k == "pgp_keys_present" and ent_list:
                    expected_entities_by_type["pgp_keys"].add("PGP_KEY_PRESENT")

            # Mapeia decoys
            decoys_dict = p_info.get("decoys", {})
            for d_list in decoys_dict.values():
                if isinstance(d_list, list):
                    for d_val in d_list:
                        all_decoys.add(str(d_val).strip())

        # 4. Cálculo das Métricas de Cobertura
        total_expected_pages = len(expected_page_paths)
        valid_captured_pages = captured_page_paths & expected_page_paths
        page_coverage = (
            (len(valid_captured_pages) / total_expected_pages) * 100.0 if total_expected_pages > 0 else 100.0
        )

        total_expected_att = len(expected_attachments)
        valid_downloaded_att = downloaded_attachments & expected_attachments
        attachment_coverage = (
            (len(valid_downloaded_att) / total_expected_att) * 100.0 if total_expected_att > 0 else 100.0
        )

        # 5. Cálculo das Métricas de Extração (Precisão, Revocação, F1)
        entity_metrics: dict[str, dict[str, Any]] = {}
        total_tp = 0
        total_fp = 0
        total_fn = 0

        for ent_type in sorted(expected_entities_by_type.keys()):
            exp_set = expected_entities_by_type[ent_type]
            cap_set = {self._canonical(ent_type, v) for v in captured_entities_by_type[ent_type]}

            # Tratamento especial para PGP (presença de bloco)
            if ent_type == "pgp_keys":
                has_exp_pgp = bool(exp_set)
                has_cap_pgp = bool(cap_set)
                tp = 1 if has_exp_pgp and has_cap_pgp else 0
                fp = 1 if has_cap_pgp and not has_exp_pgp else 0
                fn = 1 if has_exp_pgp and not has_cap_pgp else 0
            else:
                tp = len(cap_set & exp_set)
                fp = len(cap_set - exp_set)
                fn = len(exp_set - cap_set)

            precision = (tp / (tp + fp)) if (tp + fp) > 0 else (1.0 if not exp_set and not cap_set else 0.0)
            recall = (tp / (tp + fn)) if (tp + fn) > 0 else (1.0 if not exp_set else 0.0)
            f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

            total_tp += tp
            total_fp += fp
            total_fn += fn

            entity_metrics[ent_type] = {
                "expected_count": len(exp_set) if ent_type != "pgp_keys" else (1 if exp_set else 0),
                "captured_count": len(cap_set) if ent_type != "pgp_keys" else (1 if cap_set else 0),
                "true_positives": tp,
                "false_positives": fp,
                "false_positive_items": sorted(cap_set - exp_set) if ent_type != "pgp_keys" else [],
                "false_negatives": fn,
                "precision": round(precision, 4),
                "recall": round(recall, 4),
                "f1_score": round(f1, 4),
            }

        micro_precision = (total_tp / (total_tp + total_fp)) if (total_tp + total_fp) > 0 else 1.0
        micro_recall = (total_tp / (total_tp + total_fn)) if (total_tp + total_fn) > 0 else 1.0
        micro_f1 = (
            (2 * micro_precision * micro_recall / (micro_precision + micro_recall))
            if (micro_precision + micro_recall) > 0
            else 0.0
        )

        # 6. Avaliação de Rejeição de Decoys
        all_captured_values = set()
        for s in captured_entities_by_type.values():
            all_captured_values.update(s)

        loose = {re.sub(r"[\s-]", "", v).upper() for v in all_captured_values}
        accepted_decoys = {d for d in all_decoys if d in all_captured_values or re.sub(r"[\s-]", "", d).upper() in loose}
        decoy_rejection_rate = (
            ((len(all_decoys) - len(accepted_decoys)) / len(all_decoys)) * 100.0 if all_decoys else 100.0
        )

        results = {
            "case_dir": case_dir,
            "engine_used": metadata.get("selected_engine", "unknown"),
            "target_url": metadata.get("root_url", "unknown"),
            "coverage": {
                "pages_expected": total_expected_pages,
                "pages_captured": len(valid_captured_pages),
                "page_coverage_pct": round(page_coverage, 2),
                "attachments_expected": total_expected_att,
                "attachments_downloaded": len(valid_downloaded_att),
                "attachment_coverage_pct": round(attachment_coverage, 2),
                "missed_pages": list(expected_page_paths - valid_captured_pages),
            },
            "extraction_metrics": entity_metrics,
            "overall_summary": {
                "total_true_positives": total_tp,
                "total_false_positives": total_fp,
                "total_false_negatives": total_fn,
                "micro_precision": round(micro_precision, 4),
                "micro_recall": round(micro_recall, 4),
                "micro_f1_score": round(micro_f1, 4),
                "total_decoys_tested": len(all_decoys),
                "accepted_decoys_count": len(accepted_decoys),
                "accepted_decoys_list": list(accepted_decoys),
                "decoy_rejection_rate_pct": round(decoy_rejection_rate, 2),
            },
        }

        return results

    @staticmethod
    def print_report(results: dict[str, Any]):
        print("\n" + "=" * 80)
        print("WKRAWLER DFIR - RELATÓRIO CIENTÍFICO DE AVALIAÇÃO EXPERIMENTAL")
        print(f"Alvo Avaliado: {results['target_url']} | Motor: {results['engine_used'].upper()}")
        print(f"Diretório do Caso: {results['case_dir']}")
        print("=" * 80)

        cov = results["coverage"]
        print("\n[+] 1. COBERTURA DE REDE:")
        print(f"    - Páginas: {cov['pages_captured']}/{cov['pages_expected']} ({cov['page_coverage_pct']}%)")
        print(
            f"    - Anexos : {cov['attachments_downloaded']}/{cov['attachments_expected']} "
            f"({cov['attachment_coverage_pct']}%)"
        )
        if cov["missed_pages"]:
            print(f"    - Páginas Omitidas: {', '.join(cov['missed_pages'])}")

        print("\n[+] 2. MÉTRICAS DE EXTRAÇÃO POR CLASSE DE ENTIDADE (Precisão, Revocação e F1):")
        print(
            f"    {'Classe':<22} | {'Esp':<4} | {'Cap':<4} | {'TP':<4} | "
            f"{'FP':<4} | {'FN':<4} | {'P':<6} | {'R':<6} | {'F1':<6}"
        )
        print("    " + "-" * 74)

        metrics = results["extraction_metrics"]
        for k, v in metrics.items():
            if v["expected_count"] > 0 or v["captured_count"] > 0:
                print(
                    f"    {k:<22} | {v['expected_count']:<4} | {v['captured_count']:<4} | "
                    f"{v['true_positives']:<4} | {v['false_positives']:<4} | {v['false_negatives']:<4} | "
                    f"{v['precision']:<6.2f} | {v['recall']:<6.2f} | {v['f1_score']:<6.2f}"
                )

        ov = results["overall_summary"]
        print("    " + "-" * 74)
        print(
            f"    {'MÉDIA CONSOLIDADA':<22} | {'-':<4} | {'-':<4} | "
            f"{ov['total_true_positives']:<4} | {ov['total_false_positives']:<4} | "
            f"{ov['total_false_negatives']:<4} | "
            f"{ov['micro_precision']:<6.2f} | {ov['micro_recall']:<6.2f} | {ov['micro_f1_score']:<6.2f}"
        )

        print("\n[+] 3. ROBUSTEZ MATEMÁTICA CONTRA DECOYS & FALSOS POSITIVOS:")
        print(f"    - Decoys Testados: {ov['total_decoys_tested']}")
        print(f"    - Decoys Indevidamente Aceitos (Falsos Positivos): {ov['accepted_decoys_count']}")
        print(f"    - Taxa de Rejeição de Decoys: {ov['decoy_rejection_rate_pct']}%")
        if ov["accepted_decoys_list"]:
            print(f"    [!] Decoys que geraram Falsos Positivos: {ov['accepted_decoys_list']}")
        else:
            print(
                "    [+] SUCESSO: 100% dos dados malformados "
                "(CPFs inválidos, SSNs nulos, etc.) foram eliminados!"
            )

        print("=" * 80 + "\n")


def main():
    parser = argparse.ArgumentParser(description="Avaliador Experimental de Casos do WKrawler")
    parser.add_argument("case_dir", help="Caminho do diretório de caso (ex: reports/127_0_0_1_...)")
    parser.add_argument(
        "--oracle", default=DEFAULT_GROUND_TRUTH_PATH, help="Caminho do arquivo ground_truth.json"
    )
    parser.add_argument("--json", action="store_true", help="Exporta resultado em formato JSON puro")
    args = parser.parse_args()

    evaluator = CaseEvaluator(args.oracle)
    results = evaluator.evaluate_case(args.case_dir)

    if args.json:
        print(json.dumps(results, indent=2, ensure_ascii=False))
    else:
        evaluator.print_report(results)


if __name__ == "__main__":
    main()
