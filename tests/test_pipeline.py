"""Integration test suite for WKrawler concurrency pipeline and forensic reporting."""

from __future__ import annotations

import asyncio
import http.server
import os
import shutil
import socketserver
import threading

import openpyxl

from src.core.crawler import AsyncCrawler
from src.core.graph import CrawlerGraph
from src.core.parser import HTMLParser
from src.models.schemas import PageData
from src.utils.forensics import ForensicUtils


def _read_file(path: str) -> str:
    with open(path, encoding="utf-8") as f:
        return f.read()


async def _async_exists(path: str) -> bool:
    return await asyncio.to_thread(os.path.exists, path)


def test_national_and_international_ids():
    """Test mathematical validation and pattern detection of civil identification documents."""
    # CPF (Brazil)
    assert HTMLParser.is_valid_cpf("529.982.247-25") is True
    assert HTMLParser.is_valid_cpf("111.111.111-11") is False
    assert HTMLParser.is_valid_cpf("123.456.789-00") is False

    # SSN (USA)
    assert HTMLParser.SSN_REGEX.match("123-45-6789") is not None
    assert HTMLParser.SSN_REGEX.match("000-12-3456") is None
    assert HTMLParser.SSN_REGEX.match("666-12-3456") is None
    assert HTMLParser.SSN_REGEX.match("900-12-3456") is None
    assert HTMLParser.SSN_REGEX.match("123-00-6789") is None
    assert HTMLParser.SSN_REGEX.match("123-45-0000") is None

    # DNI / NIE (Spain)
    assert HTMLParser.is_valid_dni_nie("12345678Z") is True
    assert HTMLParser.is_valid_dni_nie("12345678A") is False
    assert HTMLParser.is_valid_dni_nie("X0000000T") is True

    # Codice Fiscale (Italy)
    assert HTMLParser.CODICE_FISCALE_REGEX.match("RSSMRA85M01H501Z") is not None

    # NINO (United Kingdom)
    assert HTMLParser.NINO_REGEX.match("JH 12 34 56 A") is not None
    assert HTMLParser.NINO_REGEX.match("GB 12 34 56 A") is None

    # SNILS (Russia)
    assert HTMLParser.is_valid_snils("112-233-445 95") is True
    assert HTMLParser.is_valid_snils("112-233-445 00") is False

    # INN (Russia)
    assert HTMLParser.is_valid_inn("7707083893") is True
    assert HTMLParser.is_valid_inn("1234567890") is False


def test_excel_cell_overflow_protection(tmp_path):
    """Test Excel export with oversized fields and control character handling without data loss."""
    test_file = str(tmp_path / "test_report.xlsx")
    cg = CrawlerGraph()

    # Generate PageData with metadata exceeding Excel's 32,767 character cell limit
    large_metadata = {"BigField": "A" * 60000}
    p = PageData(
        url="http://test.local/forum/thread_1",
        depth=1,
        engine_used="native",
        cpfs={"529.982.247-25"},
        ssns={"123-45-6789"},
        dnis={"12345678Z"},
        codice_fiscale={"RSSMRA85M01H501Z"},
        ninos={"JH123456A"},
        snils={"112-233-445 95"},
        inns={"7707083893"},
        downloaded_files_metadata=[
            {
                "filename": "document.pdf",
                "url": "http://test.local/document.pdf",
                "exif_json_path": "evidence/files/req_0001_document.pdf.exif.json",
                "exif_metadata": large_metadata,
            }
        ],
    )

    # Simulate 1,500 repeated occurrences for the same entity (> 45,000 characters)
    for i in range(1500):
        cg.inverted_index["common_artifact"].append(f"http://test.local/page_{i:04d}")

    cg.add_node(p)
    cg.export_to_excel(test_file)

    assert os.path.exists(test_file)
    wb = openpyxl.load_workbook(test_file)
    expected_sheets = ["Geral", "Repetições", "Rastreabilidade", "Anexos & EXIF", "Artefatos & Dark Net"]
    assert wb.sheetnames == expected_sheets

    # Verify no cell exceeds Excel limit
    for s_name in wb.sheetnames:
        sheet = wb[s_name]
        for row in sheet.iter_rows(values_only=True):
            for cell in row:
                if isinstance(cell, str):
                    assert len(cell) <= 32767, f"Cell in {s_name} exceeded 32,767 characters!"

    # Verify row chunking occurred
    sheet_rep = wb["Repetições"]
    rep_rows = list(sheet_rep.iter_rows(values_only=True))
    assert len(rep_rows) > 2  # Header + at least 2 parts
    part_labels = [r[0] for r in rep_rows[1:]]
    assert any("Parte 1" in str(lbl) for lbl in part_labels)
    assert any("Parte 2" in str(lbl) for lbl in part_labels)


class MockServerHandler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        if self.path in ("/", "/index.html"):
            content = """
            <!DOCTYPE html>
            <html>
            <head><title>Fórum de Teste</title></head>
            <body>
                <h1>Fórum Dark Net & DFIR Teste</h1>
                <p>Contato Pericial: perito@seguranca.gov.br ou (11) 98765-4321</p>
                <p>Identificações Civis:</p>
                <ul>
                    <li>CPF: 529.982.247-25</li>
                    <li>SSN: 123-45-6789</li>
                    <li>DNI: 12345678Z</li>
                    <li>Codice Fiscale: RSSMRA85M01H501Z</li>
                    <li>NINO: JH 12 34 56 A</li>
                    <li>SNILS: 112-233-445 95</li>
                    <li>INN: 7707083893</li>
                </ul>
                <p>Criptoativos: 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa</p>
                <a href="/subpage1.html">Tópico 1</a>
                <a href="/sample_image.png">Anexo 1</a>
            </body>
            </html>
            """.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
        elif self.path == "/subpage1.html":
            content = """
            <!DOCTYPE html>
            <html>
            <body>
                <h2>Tópico 1 - Discussão</h2>
                <p>Usuário suspeito: @alvo_investigado</p>
                <a href="/sample_doc.pdf">Baixar Documento PDF</a>
            </body>
            </html>
            """.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
        elif self.path in ("/sample_image.png", "/sample_doc.pdf"):
            content = b"\x89PNG\r\n\x1a\n" + b"\x00" * 128
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
        else:
            self.send_error(404, "Not Found")

    def log_message(self, format, *args):
        # Suppress server stdout during test execution
        pass


async def _async_test_full_crawler_pipeline_and_audit():
    """Test full asynchronous crawling pipeline and forensic audit verification.

    Covers native curl acquisition, parallel entity extraction, attachment download,
    streaming hashing (ISO/IEC 27037:2012), report exports, and cryptographic verification.
    """
    server = socketserver.TCPServer(("127.0.0.1", 0), MockServerHandler)
    port = server.server_address[1]
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()

    root_url = f"http://127.0.0.1:{port}"

    crawler = AsyncCrawler(
        root_url=root_url,
        max_depth=2,
        max_concurrency=3,
        parser_concurrency=2,
        download_concurrency=2,
        hasher_concurrency=2,
        screenshot_concurrency=2,
        capture_screenshot=True,
        engine="native",
        case_id="TEST-IPL-2026",
        investigator_name="Perito Teste",
        badge_id="12345",
        agency="Polícia Científica",
        tsa_url=None,
    )

    case_root = crawler.case_paths["root"]

    try:
        await crawler.run()

        # Export technical reports
        txt_results_file = os.path.join(case_root, "extracted_entities.txt")
        crawler.graph_manager.export_to_txt(txt_results_file)

        excel_results_file = os.path.join(case_root, "investigation_report.xlsx")
        crawler.graph_manager.export_to_excel(excel_results_file)

        # 1. Verify integrity of generated artifacts
        assert await _async_exists(txt_results_file)
        assert await _async_exists(excel_results_file)

        evidence_dir = crawler.case_paths["evidence"]
        manifest_256 = os.path.join(evidence_dir, "integrity.sha256")
        manifest_512 = os.path.join(evidence_dir, "integrity.sha512")
        sig_path = os.path.join(evidence_dir, "integrity.sha256.sig")

        assert await _async_exists(manifest_256)
        assert await _async_exists(manifest_512)
        assert await _async_exists(sig_path)
        assert await _async_exists(os.path.join(evidence_dir, "req_0001_screenshot.png")), (
            "Screenshot was not generated by browser pool!"
        )

        # 2. Run 3-step forensic chain of custody audit
        is_valid = ForensicUtils.verify_integrity_seal(manifest_path=manifest_256, sig_path=sig_path)
        assert is_valid is True, "Forensic integrity audit (ISO/IEC 27037) failed!"

        # 3. Verify extracted identity documents
        txt_content = await asyncio.to_thread(_read_file, txt_results_file)

        assert "529.982.247-25" in txt_content  # CPF
        assert "123-45-6789" in txt_content  # SSN
        assert "12345678Z" in txt_content  # DNI
        assert "RSSMRA85M01H501Z" in txt_content  # Codice Fiscale
        assert "JH123456A" in txt_content or "JH 12 34 56 A" in txt_content  # NINO
        assert "112-233-445 95" in txt_content  # SNILS
        assert "7707083893" in txt_content  # INN

        # 4. Verify generated Excel workbook
        wb = openpyxl.load_workbook(excel_results_file)
        assert len(wb.sheetnames) == 5
        sheet_art = wb["Artefatos & Dark Net"]
        art_values = [str(cell.value) for row in sheet_art.iter_rows() for cell in row]
        assert any("529.982.247-25" in v for v in art_values)

    finally:
        server.shutdown()
        server.server_close()
        # Clean up generated test case directory
        if await _async_exists(case_root):
            await asyncio.to_thread(shutil.rmtree, case_root, ignore_errors=True)


def test_full_crawler_pipeline_and_audit():
    """Synchronous test entrypoint for pytest."""
    asyncio.run(_async_test_full_crawler_pipeline_and_audit())


if __name__ == "__main__":
    import tempfile
    from pathlib import Path

    print(">>> Executing Test 1: National and International IDs...")
    test_national_and_international_ids()
    print("[+] Test 1 Passed!")

    print(">>> Executing Test 2: Excel Cell Overflow Protection (>32k chars)...")
    with tempfile.TemporaryDirectory() as tmp_dir:
        test_excel_cell_overflow_protection(Path(tmp_dir))
    print("[+] Test 2 Passed!")

    print(">>> Executing Test 3: Full Concurrent Pipeline & ISO/IEC 27037 Audit...")
    asyncio.run(test_full_crawler_pipeline_and_audit())
    print("[+] Test 3 Passed!")

    print("\n" + "=" * 70)
    print("ALL TESTS COMPLETED SUCCESSFULLY!")
    print("=" * 70)
