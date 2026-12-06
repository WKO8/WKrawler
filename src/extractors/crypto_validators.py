"""Deterministic validators for cryptocurrency addresses.

Base58Check (Bitcoin, Litecoin, Dogecoin, Tron, XRP) and Bech32/Bech32m (Bitcoin, Litecoin) carry a
checksum, so a string with the right shape but a wrong checksum is rejected. Solana addresses are the
raw 32-byte Ed25519 public key in Base58 and carry NO checksum; the only deterministic tests available
are the decoded length (exactly 32 bytes) and, for ordinary wallets, that the key is a valid point on
the Ed25519 curve (program-derived addresses are deliberately off-curve).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re

from Crypto.Hash import keccak

from src.interfaces.base_extractor import IDocumentValidator

BITCOIN_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
RIPPLE_ALPHABET = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"


def base58_decode(value: str, alphabet: str = BITCOIN_ALPHABET) -> bytes | None:
    """Decode a Base58 string; return None if it contains a character outside the alphabet."""
    number = 0
    for char in value:
        index = alphabet.find(char)
        if index < 0:
            return None
        number = number * 58 + index
    body = number.to_bytes((number.bit_length() + 7) // 8, "big")
    leading_zeros = len(value) - len(value.lstrip(alphabet[0]))
    return b"\x00" * leading_zeros + body


def _double_sha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


class Base58CheckValidator(IDocumentValidator):
    """Validate a 25-byte Base58Check address (1 version byte + 20-byte hash + 4-byte checksum)."""

    def __init__(self, versions: set[int], alphabet: str = BITCOIN_ALPHABET) -> None:
        self.versions = versions
        self.alphabet = alphabet

    def validate(self, document_id: str) -> bool:
        if not document_id or not isinstance(document_id, str):
            return False
        data = base58_decode(document_id, self.alphabet)
        if data is None or len(data) != 25 or data[0] not in self.versions:
            return False
        return _double_sha256(data[:21])[:4] == data[21:]


_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_CONST = 1
_BECH32M_CONST = 0x2BC830A3


def _bech32_polymod(values: list[int]) -> int:
    generator = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    checksum = 1
    for value in values:
        top = checksum >> 25
        checksum = (checksum & 0x1FFFFFF) << 5 ^ value
        for i in range(5):
            if (top >> i) & 1:
                checksum ^= generator[i]
    return checksum


class Bech32Validator(IDocumentValidator):
    """Validate a SegWit address (BIP-173 Bech32 for witness v0, BIP-350 Bech32m for v1+)."""

    def __init__(self, hrps: set[str]) -> None:
        self.hrps = hrps

    def validate(self, document_id: str) -> bool:
        if not document_id or not isinstance(document_id, str):
            return False
        if document_id != document_id.lower() and document_id != document_id.upper():
            return False  # mixed case is invalid
        value = document_id.lower()
        separator = value.rfind("1")
        if separator < 1 or separator + 7 > len(value) or len(value) > 90:
            return False
        hrp, data_part = value[:separator], value[separator + 1 :]
        if hrp not in self.hrps or any(c not in _BECH32_CHARSET for c in data_part):
            return False
        data = [_BECH32_CHARSET.index(c) for c in data_part]
        witness_version = data[0]
        if witness_version > 16:
            return False
        constant = _BECH32_CONST if witness_version == 0 else _BECH32M_CONST
        expanded_hrp = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
        return _bech32_polymod(expanded_hrp + data) == constant


class OnionV3Validator(IDocumentValidator):
    """Validate a Tor v3 onion host (rend-spec-v3): base32 of public key (32) + checksum (2) + version (3).

    checksum = SHA3-256(".onion checksum" || public key || version)[:2]
    """

    def validate(self, document_id: str) -> bool:
        if not document_id or not isinstance(document_id, str):
            return False
        host = document_id.lower().removesuffix(".onion")
        try:
            raw = base64.b32decode(host.upper())
        except (binascii.Error, ValueError):
            return False
        if len(raw) != 35 or raw[34] != 3:
            return False
        return hashlib.sha3_256(b".onion checksum" + raw[:32] + b"\x03").digest()[:2] == raw[32:34]


def _keccak256(data: bytes) -> bytes:
    return keccak.new(digest_bits=256, data=data).digest()


class EthereumAddressValidator(IDocumentValidator):
    """Validate 0x + 40 hex; a mixed-case address must carry a correct EIP-55 checksum.

    All-lowercase and all-uppercase addresses carry no checksum information and are accepted by shape.
    """

    _SHAPE = re.compile(r"0x[0-9a-fA-F]{40}")

    def validate(self, document_id: str) -> bool:
        if not document_id or not isinstance(document_id, str) or not self._SHAPE.fullmatch(document_id):
            return False
        body = document_id[2:]
        if body in (body.lower(), body.upper()):
            return True
        digest = _keccak256(body.lower().encode()).hex()
        return all(char.isupper() == (int(digest[i], 16) >= 8) for i, char in enumerate(body) if char.isalpha())


_MONERO_BLOCK_BYTES = {2: 1, 3: 2, 5: 3, 6: 4, 7: 5, 9: 6, 10: 7, 11: 8}  # encoded length -> decoded bytes


class MoneroAddressValidator(IDocumentValidator):
    """Validate a Monero mainnet address: block-wise Base58, last 4 bytes = Keccak-256 of the rest."""

    def __init__(self, network_bytes: set[int] | None = None) -> None:
        self.network_bytes = network_bytes or {18, 19, 42}  # standard, integrated, subaddress

    def validate(self, document_id: str) -> bool:
        if not document_id or not isinstance(document_id, str):
            return False
        decoded = b""
        for start in range(0, len(document_id), 11):
            block = document_id[start : start + 11]
            size = _MONERO_BLOCK_BYTES.get(len(block))
            number = 0
            for char in block:
                index = BITCOIN_ALPHABET.find(char)
                if index < 0:
                    return False
                number = number * 58 + index
            if size is None or number >= 1 << (8 * size):
                return False
            decoded += number.to_bytes(size, "big")
        if len(decoded) not in (69, 77) or decoded[0] not in self.network_bytes:
            return False
        return _keccak256(decoded[:-4])[:4] == decoded[-4:]


_ED25519_P = 2**255 - 19
_ED25519_D = (-121665 * pow(121666, _ED25519_P - 2, _ED25519_P)) % _ED25519_P


def is_on_ed25519_curve(public_key: bytes) -> bool:
    """True if the 32 bytes decompress to a valid Ed25519 point (RFC 8032, section 5.1.3)."""
    if len(public_key) != 32:
        return False
    y = int.from_bytes(public_key, "little") & ((1 << 255) - 1)
    if y >= _ED25519_P:
        return False
    u = (y * y - 1) % _ED25519_P
    v = (_ED25519_D * y * y + 1) % _ED25519_P
    x_squared = u * pow(v, _ED25519_P - 2, _ED25519_P) % _ED25519_P
    return x_squared == 0 or pow(x_squared, (_ED25519_P - 1) // 2, _ED25519_P) == 1


class SolanaAddressValidator(IDocumentValidator):
    """Validate a Solana address: Base58 of exactly 32 bytes, optionally an on-curve Ed25519 key."""

    def __init__(self, require_on_curve: bool = True) -> None:
        self.require_on_curve = require_on_curve

    def validate(self, document_id: str) -> bool:
        if not document_id or not isinstance(document_id, str):
            return False
        data = base58_decode(document_id)
        if data is None or len(data) != 32:
            return False
        return is_on_ed25519_curve(data) if self.require_on_curve else True
