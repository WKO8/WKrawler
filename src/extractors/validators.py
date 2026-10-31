"""National and international civil identity document validators.

Implements official mathematical verification algorithms (Modulo 11, control letters,
weighted sum checksums) according to respective civil identification standards.
"""

from __future__ import annotations

import re
from typing import ClassVar

from src.interfaces.base_extractor import IDocumentValidator


class CPFValidator(IDocumentValidator):
    """Brazilian CPF validation via Modulo 11 check digits."""

    def validate(self, document_id: str) -> bool:
        if not document_id or not isinstance(document_id, str):
            return False
        digits = [int(d) for d in re.sub(r"\D", "", document_id)]
        if len(digits) != 11 or len(set(digits)) == 1:
            return False

        # First check digit
        s1 = sum(digits[i] * (10 - i) for i in range(9))
        r1 = (s1 * 10) % 11
        if r1 == 10:
            r1 = 0
        if r1 != digits[9]:
            return False

        # Second check digit
        s2 = sum(digits[i] * (11 - i) for i in range(10))
        r2 = (s2 * 10) % 11
        if r2 == 10:
            r2 = 0
        return r2 == digits[10]


class CNPJValidator(IDocumentValidator):
    """Brazilian CNPJ validation via Modulo 11 check digits."""

    def validate(self, document_id: str) -> bool:
        if not document_id or not isinstance(document_id, str):
            return False
        digits = [int(d) for d in re.sub(r"\D", "", document_id)]
        if len(digits) != 14 or len(set(digits)) == 1:
            return False

        weights1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
        s1 = sum(digits[i] * weights1[i] for i in range(12))
        r1 = s1 % 11
        d1 = 0 if r1 < 2 else 11 - r1
        if digits[12] != d1:
            return False

        weights2 = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
        s2 = sum(digits[i] * weights2[i] for i in range(13))
        r2 = s2 % 11
        d2 = 0 if r2 < 2 else 11 - r2
        return digits[13] == d2


class SSNValidator(IDocumentValidator):
    """US Social Security Number (SSN) format and range validation."""

    _PATTERN = re.compile(r"^(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}$")

    def validate(self, document_id: str) -> bool:
        if not document_id or not isinstance(document_id, str):
            return False
        clean = document_id.strip()
        return bool(self._PATTERN.match(clean))


class DNIValidator(IDocumentValidator):
    """Spanish DNI and NIE validation via Modulo 23 control character."""

    _CONTROL_CHARS = "TRWAGMYFPDXBNJZSQVHLCKE"
    _NIE_PREFIX: ClassVar[dict[str, str]] = {"X": "0", "Y": "1", "Z": "2"}

    def validate(self, document_id: str) -> bool:
        if not document_id or not isinstance(document_id, str):
            return False
        clean = re.sub(r"[\s-]", "", document_id).upper()
        if len(clean) != 9:
            return False

        first_char = clean[0]
        if first_char in self._NIE_PREFIX:
            number_str = self._NIE_PREFIX[first_char] + clean[1:8]
        else:
            number_str = clean[:8]

        if not number_str.isdigit():
            return False

        expected_letter = self._CONTROL_CHARS[int(number_str) % 23]
        return clean[8] == expected_letter


class CodiceFiscaleValidator(IDocumentValidator):
    """Italian Codice Fiscale alphanumeric format validation."""

    _PATTERN = re.compile(r"^[A-Z]{6}\d{2}[A-EHLMPR-T][0-3]\d[A-Z]\d{3}[A-Z]$", re.IGNORECASE)

    def validate(self, document_id: str) -> bool:
        if not document_id or not isinstance(document_id, str):
            return False
        clean = document_id.strip().upper()
        return bool(self._PATTERN.match(clean))


class NINOValidator(IDocumentValidator):
    """UK National Insurance Number (NINO) format validation."""

    _PATTERN = re.compile(
        r"^(?!BG|GB|KN|NK|NT|TN|ZZ)[A-CEGHJ-PR-TW-Z]{2}\s*\d{2}\s*\d{2}\s*\d{2}\s*[A-D]$", re.IGNORECASE
    )

    def validate(self, document_id: str) -> bool:
        if not document_id or not isinstance(document_id, str):
            return False
        clean = document_id.strip()
        return bool(self._PATTERN.match(clean))


class SNILSValidator(IDocumentValidator):
    """Russian SNILS validation via weighted sum check digits."""

    def validate(self, document_id: str) -> bool:
        if not document_id or not isinstance(document_id, str):
            return False
        digits = [int(d) for d in re.sub(r"\D", "", document_id)]
        if len(digits) != 11:
            return False

        num_part = int("".join(map(str, digits[:9])))
        if num_part <= 1001998:
            return True

        checksum = int("".join(map(str, digits[9:11])))
        s = sum(digits[i] * (9 - i) for i in range(9))
        if s < 100:
            expected = s
        elif s in (100, 101):
            expected = 0
        else:
            r = s % 101
            expected = 0 if r in (100, 101) else r

        return checksum == expected


class INNValidator(IDocumentValidator):
    """Russian INN validation for 10-digit legal entities and 12-digit individuals."""

    def validate(self, document_id: str) -> bool:
        if not document_id or not isinstance(document_id, str):
            return False
        digits = [int(d) for d in re.sub(r"\D", "", document_id)]
        if len(digits) == 10:
            w = [2, 4, 10, 3, 5, 9, 4, 6, 8]
            c = (sum(digits[i] * w[i] for i in range(9)) % 11) % 10
            return digits[9] == c and len(set(digits)) > 1
        elif len(digits) == 12:
            w1 = [7, 2, 4, 10, 3, 5, 9, 4, 6, 8]
            c1 = (sum(digits[i] * w1[i] for i in range(10)) % 11) % 10
            if digits[10] != c1:
                return False
            w2 = [3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8, c1]
            c2 = (sum(digits[i] * w2[i] for i in range(11)) % 11) % 10
            return digits[11] == c2 and len(set(digits)) > 1
        return False
