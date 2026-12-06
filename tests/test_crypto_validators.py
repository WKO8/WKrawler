"""Onion v3 checksum and 62-character SegWit addresses (BIP-173 / BIP-350 test vectors)."""

from __future__ import annotations

from src.extractors.crypto_validators import OnionV3Validator
from src.extractors.entity_extractor import ForensicEntityExtractor

DUCKDUCKGO = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion"
P2WSH = "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3"  # BIP-173, 62 characters
TAPROOT = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"  # BIP-350, 62 characters


def test_onion_v3_checksum():
    validator = OnionV3Validator()
    assert validator.validate(DUCKDUCKGO)
    assert validator.validate(DUCKDUCKGO.upper())
    # one character changed: same shape, wrong checksum
    assert not validator.validate("duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczae.onion")
    assert not validator.validate("duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzcz.onion")
    assert not validator.validate("not an onion")
    assert not validator.validate("")


def test_extractor_rejects_wrong_onion_checksum():
    wrong = DUCKDUCKGO.replace("swzczad", "swzczae")
    found = ForensicEntityExtractor().extract_entities(f"mirror {DUCKDUCKGO} and {wrong}")["onion_addresses"]
    assert found == {DUCKDUCKGO}
    shape_only = ForensicEntityExtractor(validate_wallets=False).extract_entities(f"{wrong}")["onion_addresses"]
    assert shape_only == {wrong}


def test_segwit_62_character_addresses_are_extracted():
    extractor = ForensicEntityExtractor()
    assert len(P2WSH) == len(TAPROOT) == 62
    assert extractor.extract_entities(f"send to {P2WSH} now")["btc_wallets"] == {P2WSH}
    assert extractor.extract_entities(f"send to {TAPROOT} now")["btc_wallets"] == {TAPROOT}
    broken = TAPROOT[:-1] + ("q" if TAPROOT[-1] != "q" else "p")
    assert extractor.extract_entities(f"send to {broken}")["btc_wallets"] == set()


def test_codice_fiscale_omocodia_and_female_day():
    from src.extractors.validators import CodiceFiscaleValidator

    validator = CodiceFiscaleValidator()
    assert validator.validate("RSSMRA85M01H501Q")  # base code
    assert validator.validate("RSSMRA85M01H50MI")  # omocodia: last digit 1 -> M
    assert validator.validate("RSSMRA85M01H5LMT")  # omocodia: two digits replaced
    assert validator.validate("rssmra85m01h5lmt")
    assert not validator.validate("RSSMRA85M01H501Z")  # wrong control character
    assert not validator.validate("RSSMRA85M32H501Q")  # day 32 does not exist
    assert not validator.validate("RSSMRA85M72H501Q")  # day 72 does not exist (women: 41-71)
    found = ForensicEntityExtractor().extract_entities("cod. RSSMRA85M01H5LMT e RSSMRA85M01H50MI")
    assert found["codice_fiscale"] == {"RSSMRA85M01H5LMT", "RSSMRA85M01H50MI"}


def test_inn_ten_digit_group_needs_label():
    extractor = ForensicEntityExtractor()
    labeled = extractor.extract_entities("ИНН 7707 083893 указан в договоре")["inns"]
    assert labeled == {"7707 083893"}
    assert extractor.extract_entities("INN: 77 07 083893")["inns"] == {"77 07 083893"}
    # same digits without the label are not accepted when grouped
    assert extractor.extract_entities("código 7707 083893 do pedido")["inns"] == set()
    assert extractor.extract_entities("7707083893")["inns"] == {"7707083893"}


def _base58check(version: int, payload: bytes) -> str:
    import hashlib

    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    data = bytes([version]) + payload
    data += hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4]
    number = int.from_bytes(data, "big")
    out = ""
    while number:
        number, rem = divmod(number, 58)
        out = alphabet[rem] + out
    return out


def test_dogecoin_script_hash_addresses():
    extractor = ForensicEntityExtractor()
    p2sh = _base58check(0x16, bytes(range(20)))
    p2pkh = _base58check(0x1E, bytes(range(20, 40)))
    assert p2sh[0] in "9A" and p2pkh[0] == "D"
    found = extractor.extract_entities(f"pay {p2sh} or {p2pkh}")["doge_wallets"]
    assert found == {p2sh, p2pkh}
    broken = p2sh[:-1] + ("a" if p2sh[-1] != "a" else "b")
    assert extractor.extract_entities(f"pay {broken}")["doge_wallets"] == set()
    # without checksum validation the 9/A shape is not searched at all
    assert ForensicEntityExtractor(validate_wallets=False).extract_entities(f"pay {p2sh}")["doge_wallets"] == set()


def test_nino_second_letter_o_and_codice_fiscale_month_length():
    from src.extractors.validators import CodiceFiscaleValidator, NINOValidator

    assert NINOValidator().validate("AB123456C")
    assert not NINOValidator().validate("AO123456C")  # O is never the second letter
    assert ForensicEntityExtractor().extract_entities("NI CO820261C")["ninos"] == set()
    validator = CodiceFiscaleValidator()
    assert validator.validate("RSSMRA85M01H501Q")  # August, day 1
    assert not validator.validate("RSSMRA85D31H501Q")  # April has 30 days (control char irrelevant)
    assert not validator.validate("RSSMRA85B30H501Q")  # February has at most 29 days
    assert not validator.validate("RSSMRA85D71H501Q")  # women: day 71 -> 31, still invalid for April


def test_password_hash_boundaries():
    regexes = ForensicEntityExtractor.PASSWORD_HASH_REGEXES
    body = ("e8Mc8K6k4lHkQO9.QWwX/.gDfx8wUvC0Z1QeW8a2b5e7d9c1f3a" * 2)[:53]
    assert any(r.search(f"x $2b$12${body} y") for r in regexes)
    assert not any(r.search(f"x $2b$99${body} y") for r in regexes)  # cost factor out of range 04-31
    assert not any(r.search(f"x $2b$12${body}EXTRA y") for r in regexes)  # longer digest is not a bcrypt hash


def test_uppercase_bech32_and_dni_right_boundary():
    extractor = ForensicEntityExtractor()
    assert extractor.extract_entities(f"QR: {P2WSH.upper()}")["btc_wallets"] == {P2WSH.upper()}
    mixed = P2WSH[:20] + P2WSH[20:].upper()
    assert extractor.extract_entities(f"x {mixed}")["btc_wallets"] == set()  # mixed case is invalid
    assert extractor.extract_entities("DNI 12345678Z.")["dnis"] == {"12345678Z"}
    assert extractor.extract_entities("ref 12345678Z-E")["dnis"] == set()  # part of a longer code


EIP55 = ["0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359"]  # EIP-55 vectors
MONERO = "887ytyfHbA7Dvvy8UvjZYsXj6oCpd7x5Q39zXkdfRUDxTx3d9byVDVBGiFQqM1DBDrLcFnKLdh9kAK8GcDM9D3Mg1jdib4k"  # written by an independent generator with its own Keccak-256


def test_ethereum_eip55_checksum():
    from src.extractors.crypto_validators import EthereumAddressValidator

    validator = EthereumAddressValidator()
    for address in EIP55:
        assert validator.validate(address)
        assert validator.validate("0x" + address[2:].lower())  # no case, no checksum information
        assert validator.validate("0x" + address[2:].upper())
    wrong_case = EIP55[0][:-1] + EIP55[0][-1].swapcase()
    assert not validator.validate(wrong_case)  # same address, one letter with the wrong case
    extractor = ForensicEntityExtractor()
    assert extractor.extract_entities(f"{EIP55[0]} {wrong_case}")["eth_wallets"] == {EIP55[0]}
    assert ForensicEntityExtractor(validate_wallets=False).extract_entities(wrong_case)["eth_wallets"] == {wrong_case}


def test_monero_checksum():
    from src.extractors.crypto_validators import MoneroAddressValidator

    validator = MoneroAddressValidator()
    assert validator.validate(MONERO)
    altered = MONERO[:40] + ("2" if MONERO[40] != "2" else "3") + MONERO[41:]
    assert not validator.validate(altered)
    assert not validator.validate(MONERO[:-1])
    extractor = ForensicEntityExtractor()
    assert extractor.extract_entities(f"{MONERO} {altered}")["xmr_wallets"] == {MONERO}


def test_regex_only_baseline_keeps_patterns_and_drops_validation():
    full = ForensicEntityExtractor()
    base = ForensicEntityExtractor(validate_ids=False, validate_wallets=False)
    text = (
        "cpf 529.982.247-26 ssn 123-45-6789 dni 12345678A cf RSSMRA85M01H501Z inn 7707083894 "
        f"onion {DUCKDUCKGO.replace('swzczad', 'swzczae')} eth 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAEd"
    )
    got_full, got_base = full.extract_entities(text), base.extract_entities(text)
    for key in ("cpfs", "dnis", "codice_fiscale", "inns", "onion_addresses", "eth_wallets"):
        assert got_full[key] == set(), key  # every one of these has a wrong check digit or checksum
        assert len(got_base[key]) == 1, key  # the regex alone accepts it
    assert got_base["ssns"] == got_full["ssns"] == {"123-45-6789"}  # the range rules are part of the pattern
