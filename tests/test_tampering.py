import asyncio
import os
import shutil
import tempfile

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from src.core.crawler import AsyncCrawler
from src.utils.forensics import ForensicUtils
from tests.lab.server import LabServerManager


@pytest.fixture(scope="module")
def lab_server():
    """Inicializa o servidor HTTP do laboratório sintético em porta efêmera para os testes."""
    server = LabServerManager(host="127.0.0.1", port=0)
    port = server.start()
    yield f"http://127.0.0.1:{port}"
    server.stop()


@pytest.fixture(scope="module")
def base_case_template(lab_server):
    """Executa o crawler UMA única vez para gerar o caso base autêntico a ser clonado nos testes."""
    crawler = AsyncCrawler(
        root_url=lab_server,
        max_depth=1,
        max_concurrency=2,
        parser_concurrency=2,
        download_concurrency=2,
        hasher_concurrency=2,
        screenshot_concurrency=2,
        engine="native",
        case_id="TAMPERING-BASELINE-IPL-2026",
        investigator_name="Perito Criminal de Teste",
        badge_id="12345",
        agency="Polícia Científica",
        tsa_url=None,
        capture_screenshot=False,
    )

    asyncio.run(crawler.run())

    case_root = crawler.case_paths["root"]
    yield case_root

    if os.path.exists(case_root):
        shutil.rmtree(case_root, ignore_errors=True)


@pytest.fixture
def clean_case(base_case_template):
    """Clona o caso base para uma pasta temporária isolada para cada teste de adulteração."""
    temp_dir = tempfile.mkdtemp(prefix="tamper_case_")
    isolated_case = os.path.join(temp_dir, "case")
    shutil.copytree(base_case_template, isolated_case)
    isolated_evidence = os.path.join(isolated_case, "evidence")

    yield {
        "root": isolated_case,
        "evidence": isolated_evidence,
        "manifest": os.path.join(isolated_evidence, "integrity.sha256"),
        "sig": os.path.join(isolated_evidence, "integrity.sha256.sig"),
        "pub_key": os.path.join(isolated_evidence, "ed25519_public.pem"),
    }

    shutil.rmtree(temp_dir, ignore_errors=True)


def test_baseline_case_integrity(clean_case):
    """Verifica que o caso pericial sem adulteração é aprovado com 100% de integridade (ISO/IEC 27037)."""
    is_valid = ForensicUtils.verify_integrity_seal(
        manifest_path=clean_case["manifest"],
        sig_path=clean_case["sig"],
    )
    assert is_valid is True, "Caso de evidências original deveria ser 100% autêntico e válido!"


def test_vector_1_html_tampering(clean_case):
    """VETOR 1: Adulteração de 1 byte no corpo HTML capturado (req_XXXX_body.html)."""
    evidence_dir = clean_case["evidence"]
    body_files = [f for f in os.listdir(evidence_dir) if f.endswith("_body.html")]
    assert len(body_files) > 0, "Deveria haver pelo menos um arquivo de corpo HTML!"

    target_file = os.path.join(evidence_dir, body_files[0])
    with open(target_file, "a", encoding="utf-8") as f:
        f.write("\n<!-- ADULTERACAO PERICIAL INJETADA -->")

    is_valid = ForensicUtils.verify_integrity_seal(
        manifest_path=clean_case["manifest"],
        sig_path=clean_case["sig"],
    )
    assert is_valid is False, "A auditoria DEVE falhar quando o corpo HTML sofre adulteração física!"


def test_vector_2_attachment_tampering(clean_case):
    """VETOR 2: Adulteração de 1 byte em um arquivo anexo na pasta evidence/files/."""
    files_dir = os.path.join(clean_case["evidence"], "files")
    if os.path.exists(files_dir):
        attachments = [f for f in os.listdir(files_dir) if not f.endswith(".exif.json")]
        if attachments:
            target_att = os.path.join(files_dir, attachments[0])
            with open(target_att, "ab") as f:
                f.write(b"\x00\xff")

            is_valid = ForensicUtils.verify_integrity_seal(
                manifest_path=clean_case["manifest"],
                sig_path=clean_case["sig"],
            )
            assert is_valid is False, "A auditoria DEVE falhar quando um arquivo anexo for modificado!"


def test_vector_3_injected_extra_file(clean_case):
    """VETOR 3: Injeção de arquivo espúrio não registrado na pasta evidence/."""
    evidence_dir = clean_case["evidence"]
    spurious_file = os.path.join(evidence_dir, "evidencia_falsa_injetada.txt")
    with open(spurious_file, "w", encoding="utf-8") as f:
        f.write("Arquivo colocado posteriormente para forjar evidência.")

    is_valid = ForensicUtils.verify_integrity_seal(
        manifest_path=clean_case["manifest"],
        sig_path=clean_case["sig"],
    )
    assert is_valid is False, (
        "A auditoria DEVE detectar e rejeitar arquivos extras não listados no manifesto!"
    )


def test_vector_4_deleted_evidence_file(clean_case):
    """VETOR 4: Supressão deliberada de um arquivo de evidência registrado."""
    evidence_dir = clean_case["evidence"]
    trace_files = [f for f in os.listdir(evidence_dir) if f.endswith("_trace.txt")]
    assert len(trace_files) > 0, "Deveria haver pelo menos um arquivo de trace!"

    target_trace = os.path.join(evidence_dir, trace_files[0])
    os.remove(target_trace)

    is_valid = ForensicUtils.verify_integrity_seal(
        manifest_path=clean_case["manifest"],
        sig_path=clean_case["sig"],
    )
    assert is_valid is False, (
        "A auditoria DEVE falhar quando um arquivo listado no manifesto estiver ausente!"
    )


def test_vector_5_manifest_tampering(clean_case):
    """VETOR 5: Fraude no manifesto integrity.sha256
    (alteração de um hash para mascarar arquivo modificado)."""
    manifest_path = clean_case["manifest"]
    with open(manifest_path, encoding="utf-8") as f:
        lines = f.readlines()

    assert len(lines) > 0, "Manifesto não deve estar vazio!"
    first_line = lines[0]
    modified_char = "a" if first_line[0] != "a" else "b"
    lines[0] = modified_char + first_line[1:]

    with open(manifest_path, "w", encoding="utf-8") as f:
        f.writelines(lines)

    is_valid = ForensicUtils.verify_integrity_seal(
        manifest_path=clean_case["manifest"],
        sig_path=clean_case["sig"],
    )
    assert is_valid is False, (
        "A assinatura digital Ed25519 DEVE rejeitar matematicamente o manifesto alterado!"
    )


def test_vector_6_untrusted_public_key_substitution(clean_case):
    """VETOR 6: Substituição da chave pública do perito (Tentativa de forja de assinatura)."""
    fake_priv = ed25519.Ed25519PrivateKey.generate()
    fake_pub_pem = (
        fake_priv.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )

    fake_key_file = os.path.join(clean_case["evidence"], "chave_perito_legitima_fornecida.pem")
    with open(fake_key_file, "w", encoding="utf-8") as f:
        f.write(fake_pub_pem)

    is_valid = ForensicUtils.verify_integrity_seal(
        manifest_path=clean_case["manifest"],
        sig_path=clean_case["sig"],
        trusted_pubkey_path=fake_key_file,
    )
    assert is_valid is False, (
        "A verificação DEVE falhar e emitir alerta crítico se a chave pública divergir da confiável!"
    )


def test_vector_7_tsa_token_tampering(clean_case):
    """VETOR 7: Violação de 1 byte no token de Carimbo do Tempo TSA RFC 3161 (integrity.sha256.tsr)."""
    evidence_dir = clean_case["evidence"]
    tsr_path = os.path.join(evidence_dir, "integrity.sha256.tsr")

    with open(tsr_path, "wb") as f:
        f.write(b"\x30\x82\x01\x00FAKE_TSR_TOKEN_BYTES_FOR_TAMPER_TEST\x00\x00")

    res = ForensicUtils.verify_rfc3161_timestamp(clean_case["manifest"], tsr_path)
    assert res.get("verified") is False, (
        "Token TSA corrompido ou forjado DEVE ser rejeitado na auditoria temporal!"
    )
