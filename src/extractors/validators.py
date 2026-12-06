"""National and international civil identity document validators.

Implements official mathematical verification algorithms (Modulo 11, control letters,
weighted sum checksums) according to respective civil identification standards.
"""

from __future__ import annotations

import re
from typing import ClassVar

from src.interfaces.base_extractor import IDocumentValidator


class PassThroughValidator(IDocumentValidator):
    """Accepts any non-empty string: used by the regex-only baseline, which keeps the patterns but drops validation."""

    def validate(self, document_id: str) -> bool:
        return bool(document_id) and isinstance(document_id, str)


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

    _PATTERN = re.compile(r"^(?!000|666|9\d{2})\d{3}[-. ]?(?!00)\d{2}[-. ]?(?!0000)\d{4}$")

    def validate(self, document_id: str) -> bool:
        if not document_id or not isinstance(document_id, str):
            return False
        clean = re.sub(r" ?- ?", "-", document_id.strip())
        return bool(self._PATTERN.match(clean))


class DNIValidator(IDocumentValidator):
    """Spanish DNI and NIE validation via Modulo 23 control character."""

    _CONTROL_CHARS = "TRWAGMYFPDXBNJZSQVHLCKE"
    _NIE_PREFIX: ClassVar[dict[str, str]] = {"X": "0", "Y": "1", "Z": "2"}

    def validate(self, document_id: str) -> bool:
        if not document_id or not isinstance(document_id, str):
            return False
        clean = re.sub(r"[\s.-]", "", document_id).upper()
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
    """Italian Codice Fiscale validation: structure, plausible day of birth and the control character.

    The 16th character is computed from the first 15: characters in odd positions (1st, 3rd, ...) go through
    a fixed conversion table, characters in even positions are valued 0-9 or A-Z = 0-25, and the sum modulo 26
    is the letter A-Z. Men use the day of birth 01-31, women add 40 (41-71).
    """

    # Omocodia letters (L M N P Q R S T U V stand for 0-9) may replace the digits in the seven numeric positions.
    _PATTERN = re.compile(r"^[A-Z]{6}[\dL-NP-V]{2}[A-EHLMPR-T][\dL-NP-V]{2}[A-Z][\dL-NP-V]{3}[A-Z]$")
    _OMOCODIA_DIGITS = str.maketrans("LMNPQRSTUV", "0123456789")
    # Month letters A B C D E H L M P R S T = January...December and the longest each month can be.
    _DAYS_IN_MONTH: ClassVar[dict[str, int]] = dict(
        zip("ABCDEHLMPRST", (31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31), strict=True)
    )
    _ODD_VALUES = (1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23)

    @classmethod
    def _odd_value(cls, char: str) -> int:
        return cls._ODD_VALUES[int(char) if char.isdigit() else ord(char) - ord("A")]

    def validate(self, document_id: str) -> bool:
        if not document_id or not isinstance(document_id, str):
            return False
        clean = re.sub(r"[\s-]", "", document_id).upper()
        if not self._PATTERN.match(clean):
            return False
        day_text = clean[9:11].translate(self._OMOCODIA_DIGITS)
        day = int(day_text)
        if not (1 <= day <= 31 or 41 <= day <= 71):
            return False
        if day > 40:
            day -= 40
        if day > self._DAYS_IN_MONTH[clean[8]]:
            return False
        total = 0
        for index, char in enumerate(clean[:15]):
            if index % 2 == 0:
                total += self._odd_value(char)
            else:
                total += int(char) if char.isdigit() else ord(char) - ord("A")
        return clean[15] == chr(ord("A") + total % 26)


class NINOValidator(IDocumentValidator):
    """UK National Insurance Number (NINO) format validation."""

    _PATTERN = re.compile(
        r"^(?!BG|GB|KN|NK|NT|TN|ZZ)[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z][ -]?\d{2}[ -]?\d{2}[ -]?\d{2}[ -]?[A-D]$",
        re.IGNORECASE,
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
