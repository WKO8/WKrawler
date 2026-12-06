"""Civil identifiers: check digits, accepted writings and the writings that are deliberately not accepted."""

from __future__ import annotations

import pytest

from src.extractors.entity_extractor import ForensicEntityExtractor
from src.extractors.validators import (
    CPFValidator,
    DNIValidator,
    INNValidator,
    NINOValidator,
    SNILSValidator,
    SSNValidator,
)

extractor = ForensicEntityExtractor()


def found(text: str, key: str) -> set[str]:
    return extractor.extract_entities(text)[key]


# ---------------------------------------------------------------- validators


@pytest.mark.parametrize("value", ["529.982.247-25", "52998224725", "111.444.777-35"])
def test_cpf_valid(value):
    assert CPFValidator().validate(value)


@pytest.mark.parametrize("value", ["529.982.247-26", "529.982.247-52", "111.111.111-11", "5299822472", ""])
def test_cpf_invalid(value):
    assert not CPFValidator().validate(value)


@pytest.mark.parametrize("value", ["123-45-6789", "123 45 6789", "123.45.6789", "123456789"])
def test_ssn_valid(value):
    assert SSNValidator().validate(value)


@pytest.mark.parametrize(
    "value", ["000-12-3456", "666-12-3456", "900-12-3456", "999-12-3456", "123-00-6789", "123-45-0000"]
)
def test_ssn_forbidden_ranges(value):
    assert not SSNValidator().validate(value)


@pytest.mark.parametrize("value", ["12345678Z", "12345678 Z", "12.345.678-Z", "12345678z", "X1234567L", "X-1234567-L"])
def test_dni_nie_valid(value):
    assert DNIValidator().validate(value)


@pytest.mark.parametrize("value", ["12345678A", "X1234567A", "W1234567L", "1234567Z", ""])
def test_dni_nie_invalid(value):
    assert not DNIValidator().validate(value)


@pytest.mark.parametrize("value", ["AB123456C", "AB 12 34 56 C", "ab-12-34-56-c", "JH987654D"])
def test_nino_valid(value):
    assert NINOValidator().validate(value)


@pytest.mark.parametrize("value", ["BG123456C", "GB123456C", "NK123456C", "ZZ123456C", "AO123456C", "DA123456C", "AB123456E"])
def test_nino_invalid_prefix_or_suffix(value):
    assert not NINOValidator().validate(value)


@pytest.mark.parametrize("value", ["112-233-445 95", "11223344595", "112233445 95", "112233445-95"])
def test_snils_valid(value):
    assert SNILSValidator().validate(value)


def test_snils_wrong_control_number():
    assert not SNILSValidator().validate("112-233-445 96")


@pytest.mark.parametrize("value", ["7707083893", "500100732259", "5001 0073 2259"])
def test_inn_valid(value):
    assert INNValidator().validate(value)


@pytest.mark.parametrize("value", ["7707083894", "500100732258", "0000000000", "770708389"])
def test_inn_invalid(value):
    assert not INNValidator().validate(value)


# ---------------------------------------------------------------- extraction


@pytest.mark.parametrize(
    "text",
    [
        "CPF 529.982.247-25 confirmado",
        "cpf 52998224725 confirmado",
        "cpf 529 982 247 25 confirmado",
        "cpf 529982247-25 confirmado",
        "cpf 529.982.24725",
    ],
)
def test_cpf_is_extracted_with_or_without_punctuation(text):
    assert len(found(text, "cpfs")) == 1


@pytest.mark.parametrize(
    "text",
    [
        "cpf 52998224726",  # wrong check digits
        "pedido 5299822472500",  # longer number
        "+55 52998224725",  # international phone prefix
        "versão 1.52998224725",  # part of a dotted number
        "data 2024-52998224725",
        "cnpj 11.222.333/0001-81",
    ],
)
def test_cpf_not_extracted_from_lookalikes(text):
    assert found(text, "cpfs") == set()


def test_ssn_spaced_dotted_and_labeled():
    assert found("SSN 123-45-6789", "ssns") == {"123-45-6789"}
    assert found("ssn 123 45 6789", "ssns") == {"123 45 6789"}
    assert found("ssn 123.45.6789", "ssns") == {"123.45.6789"}
    assert found("SSN: 123456789", "ssns") == {"123456789"}
    assert found("social security number 123456789", "ssns") == {"123456789"}


def test_ssn_bare_digits_need_a_label():
    assert found("order 123456789 shipped", "ssns") == set()
    assert found("zip 123-45-6789-1", "ssns") == set()  # part of a longer hyphenated code
    assert found("SSN 000-12-3456", "ssns") == set()


def test_dni_in_text_and_boundaries():
    assert found("DNI 12345678Z.", "dnis") == {"12345678Z"}
    assert found("NIE X1234567L", "dnis") == {"X1234567L"}
    assert found("DNI 12.345.678-Z", "dnis") == {"12.345.678-Z"}
    assert found("ref 12345678Z-E", "dnis") == set()
    assert found("DNI 12345678A", "dnis") == set()


def test_nino_is_returned_without_separators():
    assert found("NINO AB 12 34 56 C", "ninos") == {"AB123456C"}
    assert found("NINO ab-12-34-56-c", "ninos") == {"ab123456c"}
    assert found("NINO BG123456C", "ninos") == set()


def test_snils_forms_and_legacy_range():
    assert found("СНИЛС 112-233-445 95", "snils") == {"112-233-445 95"}
    assert found("снилс 11223344595", "snils") == {"11223344595"}
    assert found("снилс 112233445 95", "snils") == {"112233445 95"}
    assert found("снилс 11223344596", "snils") == set()
    # below 001-001-998 the scheme has no control number, so a bare run is not trusted
    assert found("номер 00012345600", "snils") == set()


def test_inn_forms_and_label_rule():
    assert found("ИНН 7707083893", "inns") == {"7707083893"}
    assert found("ИНН 500100732259", "inns") == {"500100732259"}
    assert found("ИНН 5001 0073 2259", "inns") == {"5001 0073 2259"}
    assert found("ИНН 5001 00732259", "inns") == {"5001 00732259"}
    assert found("ИНН 7707 083893", "inns") == {"7707 083893"}  # ten digits in groups, labeled
    assert found("INN: 77 07 083893", "inns") == {"77 07 083893"}
    assert found("código 7707 083893 do pedido", "inns") == set()  # same digits, no label
    assert found("ИНН 7707083894", "inns") == set()  # wrong check digit
