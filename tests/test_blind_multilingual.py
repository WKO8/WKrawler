"""Test suite for multilingual forensic entity extraction and document validation."""

from __future__ import annotations

import random
from typing import Any

import pytest

from src.core.parser import HTMLParser
from src.extractors.validators import (
    CodiceFiscaleValidator,
    CPFValidator,
    DNIValidator,
    INNValidator,
    NINOValidator,
    SNILSValidator,
    SSNValidator,
)


def generate_blind_test_case(seed: int = 42) -> dict[str, Any]:
    """Generates an un-snooped, multilingual testbed in memory with annotated ground truth."""
    rng = random.Random(seed)

    # 1. Authentic International Person Names (across multiple cultures)
    genuine_names = [
        "Alexander Wright",
        "Mikhail Ivanov",
        "Hans Mueller",
        "Jean-Pierre Dupont",
        "Carlos Mendez",
        "Wei Zhang",
        "Elena Petrova",
        "David Miller",
        "Carlos Eduardo Silva",
        "Mariana Souza Santos",
    ]

    # 2. International Dual-Paradigm Addresses (Number-First and Type-First)
    genuine_addresses = [
        "221B Baker Street",
        "10 Downing Street",
        "350 Fifth Ave",
        "742 Evergreen Terrace",
        "Rue de Rivoli 24",
        "Via Roma, 15",
        "Calle Mayor, 4",
        "Hauptstraße 45",
        "Av. Paulista, 1000",
        "01310-100",
        "NW1 6XE",
        "10001-1234",
    ]

    # 3. International Valid Civil IDs (Mathematically Validated)
    genuine_ids = {
        "cpfs": ["529.982.247-25", "111.444.777-35"],
        "ssns": ["123-45-6789", "456-78-9012"],
        "dnis": ["12345678Z", "87654321X"],
        "codice_fiscale": ["RSSMRA85M01H501Z", "VRDGPP78E15L219K"],
        "ninos": ["AB123456C", "JH987654D"],
        "snils": ["112-233-445 95"],
        "inns": ["7707083893", "500100732259"],
    }

    # 4. International Phones (E.164)
    genuine_phones = [
        "+1 (555) 019-2834",
        "+44 20 7946 0958",
        "+49 30 1234 5678",
        "+33 1 42 68 55 55",
        "+7 495 123-45-67",
        "+55 (11) 98765-4321",
    ]

    # 5. International Emails
    genuine_emails = [
        "alex.wright@darkvault.is",
        "mikhail.ivanov@torbox.org",
        "contact.paris@safe-mail.net",
        "investigador@pericia.gov.br",
    ]

    # 6. Cryptocurrencies
    genuine_crypto = {
        "btc": [
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
            "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
        ],
        "eth": ["0x742d35Cc6634C0532925a3b844Bc454e4438f44e"],
        "sol": ["HN7cABqLq46Es1jh92dQQisAq662SmxELLLsHHe4YWrH"],
        "xmr": [
            "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXMV33WDReSr62UBfmZXQgsswHNnoTGjPJaShedkitrzVDAn3QAn"
        ],
    }

    # 7. Multi-Class Malicious Decoys (Must be 100% Rejected)
    decoys = [
        # Fake CPFs (checksum invalid & repeated)
        "111.111.111-11",
        "529.982.247-00",
        "123.456.789-00",
        # Fake SSNs (forbidden prefixes & zeroes)
        "000-12-3456",
        "666-12-3456",
        "900-12-3456",
        "123-00-6789",
        "123-45-0000",
        # Fake DNIs (letter mismatch)
        "12345678A",
        "87654321A",
        # Fake NINOs (forbidden letters)
        "GB 12 34 56 A",
        "BG 12 34 56 B",
        "ZZ 12 34 56 C",
        # Fake Crypto (illegal base58 characters: 0, O, I, l)
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7000000",
        "3J98t1WpEZ73CNmQviecrnyiWrnqRh0000",
        "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXMV33WDReSr62UBfmZXQgsswHNnoTGjPJaShedkitrzVDAn3QAno000",
        # Multilingual Web UI Noise Words (Must never be accepted as names)
        "Home Page",
        "Login Register",
        "Privacy Policy",
        "Search Forums",
        "User Profile",
        "Admin Dashboard",
        "Terms Service",
        "Darknet Market",
        "Download File",
        "Upload Attachment",
        "Startseite Suche",
        "Anmelden Benutzer",
        "Accueil Connexion",
        "Главная Поиск",
    ]

    # Synthesize realistic HTML markup
    html_lines = [
        "<!DOCTYPE html>",
        "<html><head><title>Underground Cyber Intel Exchange</title></head><body>",
        "<nav>",
        "  <a href='/home'>Home</a> <a href='/login'>Login</a> <a href='/register'>Register</a>",
        "  <a href='/privacy'>Privacy Policy</a> <a href='/terms'>Terms of Service</a>",
        "</nav>",
        "<main class='forum-container'>",
    ]

    # Inject genuine entities into forum threads
    for idx, name in enumerate(genuine_names):
        addr = genuine_addresses[idx % len(genuine_addresses)]
        phone = rng.choice(genuine_phones)
        email = rng.choice(genuine_emails)
        btc = rng.choice(genuine_crypto["btc"])
        html_lines.append(f"""
        <article class='post'>
          <header class='post-header'>
            <span class='poster-name'>{name}</span>
          </header>
          <div class='post-body'>
            <p>Direct communication via {email} or encrypted mobile {phone}.</p>
            <p>Physical dispatch address: {addr}.</p>
            <p>Escrow payment address: {btc}.</p>
          </div>
        </article>
        """)

    # Inject all remaining genuine addresses into a safehouses directory section
    html_lines.append("<section class='safehouses-directory'>")
    for addr in genuine_addresses:
        html_lines.append(f"<p>Safehouse drop address: {addr}</p>")
    html_lines.append("</section>")

    # Inject civil IDs
    html_lines.append("<section class='data-leaks'>")
    for cpf in genuine_ids["cpfs"]:
        html_lines.append(f"<p>CPF Leak: {cpf}</p>")
    for ssn in genuine_ids["ssns"]:
        html_lines.append(f"<p>SSN Database: {ssn}</p>")
    for dni in genuine_ids["dnis"]:
        html_lines.append(f"<p>DNI Registro: {dni}</p>")
    for cf in genuine_ids["codice_fiscale"]:
        html_lines.append(f"<p>Codice Fiscale: {cf}</p>")
    for nino in genuine_ids["ninos"]:
        html_lines.append(f"<p>NINO Record: {nino}</p>")
    for inn in genuine_ids["inns"]:
        html_lines.append(f"<p>INN Tax ID: {inn}</p>")
    for snils in genuine_ids["snils"]:
        html_lines.append(f"<p>SNILS Registry: {snils}</p>")
    html_lines.append("</section>")

    # Inject every genuine phone and wallet declared in the ground truth, so that the
    # oracle never contains an entity that is absent from the generated page.
    html_lines.append("<section class='contact-and-wallet-directory'>")
    for phone in sorted(genuine_phones):
        html_lines.append(f"<p>Contact line: {phone}</p>")
    for coin, wallets in genuine_crypto.items():
        for wallet in wallets:
            html_lines.append(f"<p>Wallet ({coin.upper()}): {wallet}</p>")
    html_lines.append("</section>")

    # Inject multi-class decoys
    html_lines.append("<footer class='decoys-and-noise'>")
    for decoy in decoys:
        html_lines.append(f"<div>Decoy entry: {decoy}</div>")
    html_lines.append("</footer>")

    html_lines.extend(["</main></body></html>"])
    full_html = "\n".join(html_lines)

    return {
        "html": full_html,
        "genuine_names": set(genuine_names),
        "genuine_addresses": set(genuine_addresses),
        "genuine_ids": genuine_ids,
        "genuine_phones": set(genuine_phones),
        "genuine_emails": set(genuine_emails),
        "genuine_crypto": genuine_crypto,
        "decoys": set(decoys),
    }


def test_multilingual_extraction_and_validation():
    """Validate extraction of multilingual entities and rejection of invalid format decoys."""
    test_case = generate_blind_test_case(seed=1337)

    parsed_page = HTMLParser.parse(
        url="http://blindtest56charlabtestingundergroundhiddennode22xx.onion/index.html",
        html=test_case["html"],
        engine_used="native",
        html_sha256="0" * 64,
        trace_sha256="1" * 64,
    )

    # 1. Verify Decoy Rejection Rate (Must be exactly 100.0%)
    all_extracted_entities = (
        parsed_page.names
        | parsed_page.addresses
        | parsed_page.emails
        | parsed_page.phones
        | parsed_page.cpfs
        | parsed_page.ssns
        | parsed_page.dnis
        | parsed_page.codice_fiscale
        | parsed_page.ninos
        | parsed_page.snils
        | parsed_page.inns
        | parsed_page.btc_wallets
        | parsed_page.eth_wallets
        | parsed_page.sol_wallets
        | parsed_page.xmr_wallets
    )

    accepted_decoys = all_extracted_entities & test_case["decoys"]
    assert (
        len(accepted_decoys) == 0
    ), f"Decoy rejection failed! Extracted malicious decoys: {accepted_decoys}"

    # 2. Verify High Recall on Names (Must detect authentic multilingual names)
    matched_names = parsed_page.names & test_case["genuine_names"]
    name_recall = len(matched_names) / len(test_case["genuine_names"])
    assert (
        name_recall >= 0.80
    ), f"Expected name recall >= 0.80, got {name_recall:.2f} ({matched_names})"

    # 3. Verify High Precision on Names (No UI noise words accepted as names)
    assert not any(
        noise in parsed_page.names
        for noise in [
            "Home Page",
            "Login Register",
            "Privacy Policy",
            "Search Forums",
            "User Profile",
            "Admin Dashboard",
            "Terms Service",
            "Darknet Market",
            "Download File",
            "Upload Attachment",
        ]
    )

    # 4. Verify Dual-Paradigm Address Extraction
    assert any("Baker Street" in addr for addr in parsed_page.addresses)
    assert any("Downing Street" in addr for addr in parsed_page.addresses)
    assert any("Hauptstraße" in addr for addr in parsed_page.addresses)
    assert any("Paulista" in addr for addr in parsed_page.addresses)

    # 5. Verify International Civil IDs
    assert len(parsed_page.cpfs & set(test_case["genuine_ids"]["cpfs"])) == len(
        test_case["genuine_ids"]["cpfs"]
    )
    assert len(parsed_page.ssns & set(test_case["genuine_ids"]["ssns"])) == len(
        test_case["genuine_ids"]["ssns"]
    )
    assert len(parsed_page.dnis & set(test_case["genuine_ids"]["dnis"])) == len(
        test_case["genuine_ids"]["dnis"]
    )
    assert len(
        parsed_page.codice_fiscale & set(test_case["genuine_ids"]["codice_fiscale"])
    ) == len(test_case["genuine_ids"]["codice_fiscale"])
    assert len(parsed_page.ninos & set(test_case["genuine_ids"]["ninos"])) == len(
        test_case["genuine_ids"]["ninos"]
    )
    assert len(parsed_page.inns & set(test_case["genuine_ids"]["inns"])) == len(
        test_case["genuine_ids"]["inns"]
    )

    # 6. Verify Phones and Emails
    assert parsed_page.phones >= test_case["genuine_phones"]
    assert parsed_page.snils >= set(test_case["genuine_ids"]["snils"])

    # 7. Verify wallets (the synthetic Monero address has the real 95-character format).
    assert parsed_page.btc_wallets >= set(test_case["genuine_crypto"]["btc"])
    assert parsed_page.eth_wallets >= set(test_case["genuine_crypto"]["eth"])
    assert parsed_page.sol_wallets >= set(test_case["genuine_crypto"]["sol"])
    assert parsed_page.xmr_wallets >= set(test_case["genuine_crypto"]["xmr"])
    assert len(parsed_page.emails & test_case["genuine_emails"]) == len(
        test_case["genuine_emails"]
    )
