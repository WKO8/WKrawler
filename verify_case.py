#!/usr/bin/env python3
import argparse
import os
import sys

from src.utils.forensics import ForensicUtils


def main():
    parser = argparse.ArgumentParser(
        description=(
            "WKrawler DFIR - Verificador Independente de Integridade em 3 Etapas "
            "(ISO/IEC 27037:2012)"
        ),
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument(
        "case_path",
        help="Caminho do diretório do caso (ex: reports/exemplo_com_2026-08-13_12-00-00 ou pasta evidence/)",
    )
    parser.add_argument(
        "-k",
        "--trusted-pubkey",
        type=str,
        default=None,
        help="Caminho do arquivo PEM da chave pública confiável do perito para confronto e validação",
    )

    args = parser.parse_args()
    case_path = args.case_path.rstrip("/")
    trusted_pubkey = args.trusted_pubkey

    if not os.path.exists(case_path):
        print(f"[!] Erro: Diretório informado não existe: {case_path}")
        sys.exit(1)

    if os.path.basename(case_path) == "evidence":
        evidence_dir = case_path
    else:
        evidence_dir = os.path.join(case_path, "evidence")

    manifest_path = os.path.join(evidence_dir, "integrity.sha256")
    sig_path = os.path.join(evidence_dir, "integrity.sha256.sig")

    if not os.path.exists(manifest_path):
        print(f"[!] Erro: Manifesto integrity.sha256 não foi encontrado em: {evidence_dir}")
        sys.exit(1)

    if not os.path.exists(sig_path):
        print(f"[!] Erro: Selo de assinatura integrity.sha256.sig não foi encontrado em: {evidence_dir}")
        sys.exit(1)

    print("=" * 70)
    print("WKrawler DFIR - Auditoria Independente de Cadeia de Custódia")
    print("Normas: ISO/IEC 27037:2012 & CPP Arts. 158-A a 158-F")
    print("=" * 70)
    print(f"[*] Pasta de Evidências: {evidence_dir}")
    if trusted_pubkey:
        print(f"[*] Chave Pública Confiável Externa: {trusted_pubkey}")
    print()

    is_valid = ForensicUtils.verify_integrity_seal(
        manifest_path=manifest_path, sig_path=sig_path, trusted_pubkey_path=trusted_pubkey
    )

    print("\n" + "=" * 70)
    if is_valid:
        print("[+] AUDITORIA CONCLUÍDA: O CASO DE EVIDÊNCIAS É 100% VÁLIDO E AUTÊNTICO!")
        sys.exit(0)
    else:
        print("[!] AUDITORIA FALHOU: ADULTERAÇÃO OU QUEBRA DE INTEGRIDADE DETECTADA!")
        sys.exit(1)


if __name__ == "__main__":
    main()
