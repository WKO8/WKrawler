"""Street, road and postal-code patterns: what must match, what must not, and a known limitation."""

from __future__ import annotations

import pytest

from src.extractors.entity_extractor import ForensicEntityExtractor

extractor = ForensicEntityExtractor()


def addresses(text: str) -> set[str]:
    return extractor.extract_entities(text)["addresses"]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Entregar em Rua das Flores, 123, São Paulo", "Rua das Flores, 123"),
        ("Send it to 742 Evergreen Terrace, Springfield", "742 Evergreen Terrace"),
        ("Calle Mayor 12, 28013 Madrid", "Calle Mayor 12"),
        ("Via Roma 5, Milano", "Via Roma 5"),
        ("Hauptstraße 5, 10115 Berlin", "Hauptstraße 5"),
        ("12 rue de la Paix, 75002 Paris", "12 rue de la Paix"),
        ("Avenida Paulista 1578 apt 12", "Avenida Paulista 1578 apt 12"),
        ("вул. Польова, 9, 19700", "вул. Польова, 9"),
    ],
)
def test_street_addresses_in_seven_languages(text, expected):
    assert expected in addresses(text)


@pytest.mark.parametrize(
    "text",
    [
        "Rodovia BR-116 km 230",
        "carretera Saltillo-Zacatecas km 23",
    ],
)
def test_road_and_kilometre_addresses(text):
    assert addresses(text)


@pytest.mark.parametrize(
    ("text", "postal"),
    [
        ("CEP 01310-100", "CEP 01310-100"),
        ("ZIP 90210", "ZIP 90210"),
        ("Calle Mayor 12, 28013 Madrid", "28013"),
        ("Hauptstr. 5, 04435 Schkeuditz", "04435"),
        ("12 rue de la Paix, 75002 Paris", "75002"),
        ("Brasília, CEP 70040-010", "CEP 70040-010"),
    ],
)
def test_postal_codes(text, postal):
    assert postal in addresses(text)


@pytest.mark.parametrize(
    "text",
    [
        "Route 53 DNS failed after 12 retries.",
        "Connected via tor 3 times before the page loaded.",
        "Posted via mobile 2 hours ago.",
        "We met in Room 12 on Court day.",
        "Calle 13 won 3 awards.",
        "He ran 5 km every morning",
    ],
)
def test_ordinary_sentences_are_not_addresses(text):
    assert addresses(text) == set()


def test_pattern_does_not_cross_paragraph_breaks():
    # a word at the end of one paragraph must not be glued to the street of the next one
    found = addresses("Pradleves\n\nHauptstr. 5")
    assert found == {"Hauptstr. 5"}
    assert not any("\n" in a for a in found)


def test_bare_postal_code_without_context_is_not_extracted():
    # precision first: five digits and a city name, with no street or label, are not enough
    assert addresses("10115 Berlin") == set()
    assert addresses("75002 Paris") == set()


def test_street_type_alone_is_not_enough():
    assert addresses("Rua") == set()
    assert addresses("the street was empty") == set()


@pytest.mark.xfail(strict=True, reason="known limitation: 'Main Street' inside a title is read as an address")
def test_known_false_positive_main_street_in_title():
    assert addresses("Chapter 12 Main Street Revival was reprinted") == set()
