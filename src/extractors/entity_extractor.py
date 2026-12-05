"""Comprehensive forensic entity extractor for open-source and darknet intelligence (OSINT/DFIR).

Extracts and validates emails, phones, civil IDs, cryptocurrency addresses,
PGP keys, Onion v3 addresses, SSH keys, password hashes, and social usernames.
"""

from __future__ import annotations

import logging
import re
from typing import Any, ClassVar

from src.extractors.crypto_validators import (
    RIPPLE_ALPHABET,
    Base58CheckValidator,
    Bech32Validator,
    SolanaAddressValidator,
)
from src.extractors.validators import (
    CNPJValidator,
    CodiceFiscaleValidator,
    CPFValidator,
    DNIValidator,
    INNValidator,
    NINOValidator,
    SNILSValidator,
    SSNValidator,
)
from src.interfaces.base_extractor import IDocumentValidator, IEntityExtractor

logger = logging.getLogger(__name__)


class ForensicEntityExtractor(IEntityExtractor):
    """Orchestrates pattern extraction and mathematical validation for OSINT/DFIR entities."""

    EMAIL_REGEX = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
    PHONE_REGEX = re.compile(
        r"\+\d{1,3}[-.\s]?(?:\(\d{1,4}\)|\d{1,4})[-.\s]?\d{2,5}[-.\s]?\d{2,5}(?:[-.\s]?\d{2,4})*(?=\b)"
    )
    PHONE_MIN_DIGITS = 10
    PHONE_MAX_DIGITS = 15
    CNPJ_REGEX = re.compile(r"\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}")
    CPF_REGEX = re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b")

    # Documentos de Identificação Civil Internacional
    SSN_REGEX = re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
    DNI_NIE_REGEX = re.compile(r"\b(?:[XYZ]\d{7}|\d{8})[- ]?[A-HJ-NP-TV-Z]\b", re.IGNORECASE)
    CODICE_FISCALE_REGEX = re.compile(r"\b[A-Z]{6}\d{2}[A-EHLMPR-T][0-3]\d[A-Z]\d{3}[A-Z]\b", re.IGNORECASE)
    NINO_REGEX = re.compile(
        r"\b(?!BG|GB|KN|NK|NT|TN|ZZ)[A-CEGHJ-PR-TW-Z]{2}\s*\d{2}\s*\d{2}\s*\d{2}\s*[A-D]\b", re.IGNORECASE
    )
    SNILS_REGEX = re.compile(r"\b\d{3}[-\s]\d{3}[-\s]\d{3}[-\s]\d{2}\b")
    INN_REGEX = re.compile(r"\b\d{10}\b|\b\d{12}\b")

    USERNAME_REGEX = re.compile(r"(?<=[\s/])@[a-zA-Z0-9._-]+\b|(?<=^)@[a-zA-Z0-9._-]+\b")

    BTC_REGEX = re.compile(
        r"\b(?:bc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{38,58}|[13][1-9A-HJ-NP-Za-km-z]{25,34})\b"
    )
    ETH_REGEX = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
    SOL_REGEX = re.compile(r"\b[1-9A-HJ-NP-Za-km-z]{32,44}\b")
    DOGE_REGEX = re.compile(r"\bD[5-9A-HJ-NP-U][1-9A-HJ-NP-Za-km-z]{32}\b")
    XMR_REGEX = re.compile(r"\b[48][1-9A-HJ-NP-Za-km-z]{94}(?:[1-9A-HJ-NP-Za-km-z]{11})?\b")
    TRX_REGEX = re.compile(r"\bT[1-9A-HJ-NP-Za-km-z]{33}\b")
    LTC_REGEX = re.compile(r"\b(?:[LM][1-9A-HJ-NP-Za-km-z]{26,33}|ltc1[a-z0-9]{39,59}|LTC1[A-Z0-9]{39,59})\b")
    XRP_REGEX = re.compile(r"\br[1-9A-HJ-NP-Za-km-z]{24,34}\b")

    # Dark Net & Forensic Artifacts Regexes
    PGP_KEY_REGEX = re.compile(
        r"-----BEGIN PGP PUBLIC KEY BLOCK-----[\s\S]+?-----END PGP PUBLIC KEY BLOCK-----"
    )
    ONION_V3_REGEX = re.compile(r"\b[a-z0-9]{56}\.onion\b", re.IGNORECASE)
    IPV4_REGEX = re.compile(
        r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
    )
    IPV6_REGEX = re.compile(
        r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b|\b(?:[0-9a-fA-F]{1,4}:){1,7}:|:(?::[0-9a-fA-F]{1,4}){1,7}\b"
    )
    SSH_KEY_REGEX = re.compile(
        r"\b(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp(?:256|384|521))\s+"
        r"[A-Za-z0-9+/=]{40,}(?:\s+[\w@.-]+)?\b"
    )
    PASSWORD_HASH_REGEXES: ClassVar[list[re.Pattern[str]]] = [
        re.compile(r"\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}"),  # bcrypt
        re.compile(r"\$6\$(?:rounds=[0-9]+\$)?[./0-9A-Za-z]{1,16}\$[./0-9A-Za-z]{86}"),  # sha512crypt
        re.compile(r"\$5\$(?:rounds=[0-9]+\$)?[./0-9A-Za-z]{1,16}\$[./0-9A-Za-z]{43}"),  # sha256crypt
        re.compile(r"\$1\$[./0-9A-Za-z]{1,8}\$[./0-9A-Za-z]{22}"),  # md5crypt
    ]

    # URL Username Patterns (Forums, XenForo, vBulletin, WordPress)
    URL_USERNAME_REGEX = re.compile(
        r"/(?:members?|users?|u|profiles?|authors?|accounts?|user-profile)/([a-zA-Z0-9._-]+?)(?:\.html|\.php|\.asp|/|\?|#|$)",
        re.IGNORECASE,
    )

    SOCIAL_MEDIA_REGEXES: ClassVar[list[re.Pattern[str]]] = [
        re.compile(r"https?://(?:www\.)?instagram\.com/([a-zA-Z0-9._]+)/?", re.IGNORECASE),
        re.compile(r"https?://(?:www\.)?linkedin\.com/in/([a-zA-Z0-9._-]+)/?", re.IGNORECASE),
        re.compile(r"https?://(?:www\.)?linkedin\.com/company/([a-zA-Z0-9._-]+)/?", re.IGNORECASE),
        re.compile(r"https?://(?:www\.)?(?:twitter|x)\.com/([a-zA-Z0-9_]+)/?", re.IGNORECASE),
        re.compile(
            r"https?://(?:www\.)?facebook\.com/(?:profile\.php\?id=)?([a-zA-Z0-9._-]+)/?", re.IGNORECASE
        ),
        re.compile(r"https?://(?:www\.)?github\.com/([a-zA-Z0-9._-]+)/?", re.IGNORECASE),
        re.compile(r"https?://(?:www\.)?youtube\.com/(?:@|user/|c/)?([a-zA-Z0-9._-]+)/?", re.IGNORECASE),
        re.compile(r"https?://(?:www\.)?tiktok\.com/@([a-zA-Z0-9._]+)/?", re.IGNORECASE),
        re.compile(r"https?://t\.me/([a-zA-Z0-9_]+)/?", re.IGNORECASE),
        re.compile(r"https?://(?:www\.)?pinterest\.com/([a-zA-Z0-9._]+)/?", re.IGNORECASE),
        re.compile(r"https?://(?:www\.)?medium\.com/@([a-zA-Z0-9._]+)/?", re.IGNORECASE),
        re.compile(r"https?://(?:www\.)?reddit\.com/(?:user|u)/([a-zA-Z0-9._-]+)/?", re.IGNORECASE),
        re.compile(r"https?://(?:www\.)?twitch\.tv/([a-zA-Z0-9._]+)/?", re.IGNORECASE),
        re.compile(
            r"https?://(?:www\.)?steamcommunity\.com/(?:id|profiles)/([a-zA-Z0-9._-]+)/?", re.IGNORECASE
        ),
    ]

    SOCIAL_RESERVED: ClassVar[set[str]] = {
        "p",
        "reel",
        "reels",
        "stories",
        "explore",
        "accounts",
        "share",
        "sharer",
        "intent",
        "privacy",
        "terms",
        "policies",
        "groups",
        "sharearticle",
        "legal",
        "learning",
        "features",
        "pricing",
        "orgs",
        "watch",
        "playlist",
        "embed",
        "login",
        "signup",
        "in",
        "company",
        "user",
        "channel",
        "u",
        "id",
        "profiles",
        "home",
        "about",
        "contact",
        "help",
        "settings",
        "search",
    }

    RESERVED_USERNAMES: ClassVar[set[str]] = {
        "login",
        "register",
        "admin",
        "search",
        "list",
        "index",
        "help",
        "edit",
        "settings",
        "all",
        "anonymous",
        "null",
        "undefined",
        "create",
        "delete",
        "update",
        "profile",
        "user",
        "member",
        "author",
        "account",
        "home",
        "default",
    }

    _STREET_TYPES_POST = (
        r"(?:Street|St\.?|Avenue|Ave\.?|Boulevard|Blvd\.?|Road|Rd\.?|Drive|Dr\.?|"
        r"Lane|Ln\.?|Way|Court|Ct\.?|Place|Pl\.?|Square|Sq\.?|Terrace|Ter\.?|"
        r"Highway|Hwy\.?|Alley|Parkway|Pkwy\.?|Circle|Cir\.?)"
    )
    _STREET_TYPES_PRE = (
        r"(?:Rua|Av\.|Avenida|Al\.|Alameda|Rod\.|Rodovia|Praça|Travessa|"
        r"Calle|Camino|Paseo|Carrera|Rue|Route|Via|Viale|Corso|Piazza|"
        r"Straße|Strasse|Gasse|Platz|Weg|ул\.|улица|проспект|пр-т|пер\.|переулок)"
    )
    # The street name is a short run of words WITHOUT digits and is matched lazily, so that the
    # match stops at the first street-type word instead of swallowing a following address
    # (e.g. "221B Baker Street and 10 Downing Street" yields two addresses).
    _P1 = r"\b\d{1,5}[A-Za-z]?\s+(?:[A-Za-zÀ-žА-Яа-яЁё\.\-]+\s+){1,4}?" + _STREET_TYPES_POST + r"\b"
    _P2 = (
        r"\b"
        + _STREET_TYPES_PRE
        + r"\s+[A-Za-zÀ-žА-Яа-яЁё0-9\s\.\-]{2,40}?(?:,\s*\d{1,5}[A-Za-z]?|\s+\d{1,5}[A-Za-z]?)\b"
    )
    _P3 = r"\b[A-Za-zÀ-ž0-9\-]+(?:straße|strasse|gasse|platz|allee|weg)\s*(?:,\s*|\s+)\d{1,5}[A-Za-z]?\b"

    STREET_ADDRESS_REGEX = re.compile(rf"(?:{_P1}|{_P2}|{_P3})", re.IGNORECASE)

    POSTAL_CODE_REGEX = re.compile(
        r"\b(?:CEP\s*:?\s*)?\d{5}-\d{3}\b|"
        r"(?<!\)\s)(?<!\)\b)\b\d{5}-\d{4}\b|"
        r"(?:ZIP|Postal(?:\s+Code)?|Postcode)\s*[:#]?\s*\b\d{5}\b|"
        r"\b[A-Z]{1,2}\d[A-Z\d]?\s+\d[A-Z]{2}\b|"
        r"\b[A-CEGHJ-NPR-TV-Z]\d[A-CEGHJ-NPR-TV-Z]\s+\d[A-CEGHJ-NPR-TV-Z]\d\b",
        re.IGNORECASE,
    )

    def __init__(
        self,
        cpf_validator: IDocumentValidator | None = None,
        cnpj_validator: IDocumentValidator | None = None,
        ssn_validator: IDocumentValidator | None = None,
        dni_validator: IDocumentValidator | None = None,
        codice_fiscale_validator: IDocumentValidator | None = None,
        nino_validator: IDocumentValidator | None = None,
        snils_validator: IDocumentValidator | None = None,
        inn_validator: IDocumentValidator | None = None,
        validate_wallets: bool = True,
        solana_require_on_curve: bool = True,
    ) -> None:
        """Initialize document validators with optional overrides or standard defaults.

        ``validate_wallets=False`` reproduces the shape-only (regex) wallet extraction, kept so the
        effect of the checksum validators can be measured against the same code base.
        """
        self.cpf_validator = cpf_validator or CPFValidator()
        self.cnpj_validator = cnpj_validator or CNPJValidator()
        self.ssn_validator = ssn_validator or SSNValidator()
        self.dni_validator = dni_validator or DNIValidator()
        self.codice_fiscale_validator = codice_fiscale_validator or CodiceFiscaleValidator()
        self.nino_validator = nino_validator or NINOValidator()
        self.snils_validator = snils_validator or SNILSValidator()
        self.inn_validator = inn_validator or INNValidator()
        self.validate_wallets = validate_wallets
        self.btc_b58 = Base58CheckValidator({0x00, 0x05})
        self.btc_bech32 = Bech32Validator({"bc"})
        self.doge_b58 = Base58CheckValidator({0x1E, 0x16})
        self.ltc_b58 = Base58CheckValidator({0x30, 0x32, 0x05})
        self.ltc_bech32 = Bech32Validator({"ltc"})
        self.trx_b58 = Base58CheckValidator({0x41})
        self.xrp_b58 = Base58CheckValidator({0x00}, RIPPLE_ALPHABET)
        self.sol_validator = SolanaAddressValidator(require_on_curve=solana_require_on_curve)

    def extract_entities(self, text: str) -> dict[str, Any]:
        """Extract all standard forensic entities from plain text."""
        emails = set(self.EMAIL_REGEX.findall(text))
        # E.164 allows at most 15 digits (country code included); numbers with fewer than 10
        # digits are rejected as truncated, which is a conservative heuristic for most national
        # numbering plans.
        phones = {
            p
            for p in self.PHONE_REGEX.findall(text)
            if self.PHONE_MIN_DIGITS <= sum(ch.isdigit() for ch in p) <= self.PHONE_MAX_DIGITS
        }
        cnpjs = set(self.CNPJ_REGEX.findall(text))

        # Civil IDs
        raw_cpfs = set(self.CPF_REGEX.findall(text))
        cpfs = {cpf for cpf in raw_cpfs if self.cpf_validator.validate(cpf)}

        raw_ssns = set(self.SSN_REGEX.findall(text))
        ssns = {ssn for ssn in raw_ssns if self.ssn_validator.validate(ssn)}

        raw_dnis = set(self.DNI_NIE_REGEX.findall(text))
        dnis = {dni for dni in raw_dnis if self.dni_validator.validate(dni)}

        raw_cf = set(self.CODICE_FISCALE_REGEX.findall(text))
        codice_fiscale = {cf for cf in raw_cf if self.codice_fiscale_validator.validate(cf)}

        raw_ninos = set(self.NINO_REGEX.findall(text))
        ninos = {n.strip().replace(" ", "") for n in raw_ninos if self.nino_validator.validate(n)}

        raw_snils = set(self.SNILS_REGEX.findall(text))
        snils = {s for s in raw_snils if self.snils_validator.validate(s)}

        raw_inns = set(self.INN_REGEX.findall(text))
        inns = {inn for inn in raw_inns if self.inn_validator.validate(inn)}

        # Crypto Wallets
        btc_wallets = set(self.BTC_REGEX.findall(text))
        eth_wallets = set(self.ETH_REGEX.findall(text))
        sol_wallets = set(self.SOL_REGEX.findall(text)) - btc_wallets
        doge_wallets = set(self.DOGE_REGEX.findall(text))
        xmr_wallets = set(self.XMR_REGEX.findall(text))
        trx_wallets = set(self.TRX_REGEX.findall(text))
        ltc_wallets = set(self.LTC_REGEX.findall(text))
        xrp_wallets = set(self.XRP_REGEX.findall(text))
        if self.validate_wallets:
            btc_wallets = {w for w in btc_wallets if self.btc_b58.validate(w) or self.btc_bech32.validate(w)}
            doge_wallets = {w for w in doge_wallets if self.doge_b58.validate(w)}
            trx_wallets = {w for w in trx_wallets if self.trx_b58.validate(w)}
            ltc_wallets = {w for w in ltc_wallets if self.ltc_b58.validate(w) or self.ltc_bech32.validate(w)}
            xrp_wallets = {w for w in xrp_wallets if self.xrp_b58.validate(w)}
            # Solana has no checksum: accept only 32-byte (on-curve) keys that are not a valid address
            # of another Base58Check chain.
            claimed = btc_wallets | doge_wallets | trx_wallets | ltc_wallets | xrp_wallets
            sol_wallets = {w for w in sol_wallets - claimed if self.sol_validator.validate(w)}

        # Network & Darknet
        onion_addresses = {o.lower() for o in set(self.ONION_V3_REGEX.findall(text))}
        raw_ipv4 = set(self.IPV4_REGEX.findall(text))
        ip_addresses = {
            ip for ip in raw_ipv4 if not ip.startswith("127.") and ip not in {"0.0.0.0", "255.255.255.255"}
        }
        raw_ipv6 = set(self.IPV6_REGEX.findall(text))
        for ipv6 in raw_ipv6:
            if ipv6 not in {"::1", "::"}:
                ip_addresses.add(ipv6)

        # Addresses
        addresses = set(self.STREET_ADDRESS_REGEX.findall(text)) | set(self.POSTAL_CODE_REGEX.findall(text))

        return {
            "emails": emails,
            "phones": phones,
            "cnpjs": cnpjs,
            "cpfs": cpfs,
            "ssns": ssns,
            "dnis": dnis,
            "codice_fiscale": codice_fiscale,
            "ninos": ninos,
            "snils": snils,
            "inns": inns,
            "btc_wallets": btc_wallets,
            "eth_wallets": eth_wallets,
            "sol_wallets": sol_wallets,
            "doge_wallets": doge_wallets,
            "xmr_wallets": xmr_wallets,
            "trx_wallets": trx_wallets,
            "ltc_wallets": ltc_wallets,
            "xrp_wallets": xrp_wallets,
            "onion_addresses": onion_addresses,
            "ip_addresses": ip_addresses,
            "addresses": addresses,
        }

    def extract_usernames_from_urls(self, target_urls: set[str]) -> set[str]:
        """Extract social and forum usernames from target and related hyperlinks."""
        usernames: set[str] = set()
        for target_url in target_urls:
            at_match = re.search(r"/@([a-zA-Z0-9._-]+)", target_url)
            if at_match:
                uname = at_match.group(1)
                if uname.lower() not in self.RESERVED_USERNAMES and uname.lower() not in self.SOCIAL_RESERVED:
                    usernames.add(f"@{uname}")
                    usernames.add(uname)

            url_match = self.URL_USERNAME_REGEX.search(target_url)
            if url_match:
                raw_uname = url_match.group(1)
                if (
                    raw_uname.lower() not in self.RESERVED_USERNAMES
                    and raw_uname.lower() not in self.SOCIAL_RESERVED
                ):
                    usernames.add(raw_uname)
                    id_suffix_match = re.match(r"^([a-zA-Z0-9._]+)-\d+$", raw_uname)
                    if id_suffix_match:
                        usernames.add(id_suffix_match.group(1))

            for social_regex in self.SOCIAL_MEDIA_REGEXES:
                s_match = social_regex.search(target_url)
                if s_match:
                    s_uname = s_match.group(1)
                    if (
                        s_uname.lower() not in self.SOCIAL_RESERVED
                        and s_uname.lower() not in self.RESERVED_USERNAMES
                    ):
                        usernames.add(f"@{s_uname}")
                        usernames.add(s_uname)
        return usernames
