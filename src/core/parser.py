"""Core HTML & DOM Parser for Forensic Web Crawling.

Coordinates Selectolax DOM traversal, forensic entity extraction, and dictionary-based name resolution.
"""

from __future__ import annotations

import json
import logging
import os
import re
from typing import Any
from urllib.parse import urljoin, urlparse

from dotenv import load_dotenv
from selectolax.parser import HTMLParser as SelectoParser

from src.extractors.entity_extractor import ForensicEntityExtractor
from src.extractors.name_extractor import ForensicNameExtractor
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
from src.models.schemas import PageData

load_dotenv()
logger = logging.getLogger(__name__)


class HTMLParser:
    """Facade and DOM coordinator for forensic page content parsing and artifact extraction."""

    # Re-export regexes and sets for backward compatibility
    EMAIL_REGEX = ForensicEntityExtractor.EMAIL_REGEX
    PHONE_REGEX = ForensicEntityExtractor.PHONE_REGEX
    CNPJ_REGEX = ForensicEntityExtractor.CNPJ_REGEX
    CPF_REGEX = ForensicEntityExtractor.CPF_REGEX
    SSN_REGEX = ForensicEntityExtractor.SSN_REGEX
    DNI_NIE_REGEX = ForensicEntityExtractor.DNI_NIE_REGEX
    CODICE_FISCALE_REGEX = ForensicEntityExtractor.CODICE_FISCALE_REGEX
    NINO_REGEX = ForensicEntityExtractor.NINO_REGEX
    SNILS_REGEX = ForensicEntityExtractor.SNILS_REGEX
    INN_REGEX = ForensicEntityExtractor.INN_REGEX
    USERNAME_REGEX = ForensicEntityExtractor.USERNAME_REGEX

    BTC_REGEX = ForensicEntityExtractor.BTC_REGEX
    ETH_REGEX = ForensicEntityExtractor.ETH_REGEX
    SOL_REGEX = ForensicEntityExtractor.SOL_REGEX
    DOGE_REGEX = ForensicEntityExtractor.DOGE_REGEX
    XMR_REGEX = ForensicEntityExtractor.XMR_REGEX
    TRX_REGEX = ForensicEntityExtractor.TRX_REGEX
    LTC_REGEX = ForensicEntityExtractor.LTC_REGEX
    XRP_REGEX = ForensicEntityExtractor.XRP_REGEX

    PGP_KEY_REGEX = ForensicEntityExtractor.PGP_KEY_REGEX
    ONION_V3_REGEX = ForensicEntityExtractor.ONION_V3_REGEX
    IPV4_REGEX = ForensicEntityExtractor.IPV4_REGEX
    IPV6_REGEX = ForensicEntityExtractor.IPV6_REGEX
    SSH_KEY_REGEX = ForensicEntityExtractor.SSH_KEY_REGEX
    PASSWORD_HASH_REGEXES = ForensicEntityExtractor.PASSWORD_HASH_REGEXES

    URL_USERNAME_REGEX = ForensicEntityExtractor.URL_USERNAME_REGEX
    SOCIAL_MEDIA_REGEXES = ForensicEntityExtractor.SOCIAL_MEDIA_REGEXES
    SOCIAL_RESERVED = ForensicEntityExtractor.SOCIAL_RESERVED
    RESERVED_USERNAMES = ForensicEntityExtractor.RESERVED_USERNAMES
    STREET_ADDRESS_REGEX = ForensicEntityExtractor.STREET_ADDRESS_REGEX
    POSTAL_CODE_REGEX = ForensicEntityExtractor.POSTAL_CODE_REGEX

    NAME_REGEX = ForensicNameExtractor.NAME_REGEX
    NAME_CONNECTORS = ForensicNameExtractor.NAME_CONNECTORS
    FORBIDDEN_WORDS = ForensicNameExtractor.FORBIDDEN_WORDS
    FORBIDDEN_WORDS_LOWER = ForensicNameExtractor.FORBIDDEN_WORDS_LOWER

    # Static validator singletons for backward compatibility
    _cpf_val = CPFValidator()
    _cnpj_val = CNPJValidator()
    _ssn_val = SSNValidator()
    _dni_val = DNIValidator()
    _cf_val = CodiceFiscaleValidator()
    _nino_val = NINOValidator()
    _snils_val = SNILSValidator()
    _inn_val = INNValidator()

    _entity_extractor = ForensicEntityExtractor(
        cpf_validator=_cpf_val,
        cnpj_validator=_cnpj_val,
        ssn_validator=_ssn_val,
        dni_validator=_dni_val,
        codice_fiscale_validator=_cf_val,
        nino_validator=_nino_val,
        snils_validator=_snils_val,
        inn_validator=_inn_val,
    )

    _default_entity_extractor = _entity_extractor

    @classmethod
    def set_regex_only(cls, enabled: bool) -> None:
        """Switch between the full extractor and the regex-only baseline (same patterns, no validators)."""
        cls._entity_extractor = (
            ForensicEntityExtractor(validate_ids=False, validate_wallets=False)
            if enabled
            else cls._default_entity_extractor
        )

    @classmethod
    def _clean_name(cls, name: str) -> str:
        return ForensicNameExtractor.clean_name(name)

    @classmethod
    def _is_valid_name(cls, candidate: str) -> str | None:
        return ForensicNameExtractor.is_valid_name(candidate)

    @classmethod
    def is_valid_cpf(cls, cpf: str) -> bool:
        """Validação oficial do CPF brasileiro via Módulo 11."""
        return cls._cpf_val.validate(cpf)

    @classmethod
    def is_valid_cnpj(cls, cnpj: str) -> bool:
        """Validação oficial de CNPJ brasileiro via Módulo 11."""
        return cls._cnpj_val.validate(cnpj)

    @classmethod
    def is_valid_ssn(cls, ssn: str) -> bool:
        """Validação oficial de SSN americano."""
        return cls._ssn_val.validate(ssn)

    @classmethod
    def is_valid_dni_nie(cls, val: str) -> bool:
        """Validação oficial de DNI / NIE (Espanha) com cálculo da letra de controle."""
        return cls._dni_val.validate(val)

    @classmethod
    def is_valid_codice_fiscale(cls, cf: str) -> bool:
        """Validação do Codice Fiscale italiano."""
        return cls._cf_val.validate(cf)

    @classmethod
    def is_valid_nino(cls, nino: str) -> bool:
        """Validação do National Insurance Number (NINO - UK)."""
        return cls._nino_val.validate(nino)

    @classmethod
    def is_valid_snils(cls, snils: str) -> bool:
        """Validação oficial do СНИЛС (Rússia)."""
        return cls._snils_val.validate(snils)

    @classmethod
    def is_valid_inn(cls, inn: str) -> bool:
        """Validação oficial do ИНН (Rússia)."""
        return cls._inn_val.validate(inn)

    @staticmethod
    def is_html_or_text_file(file_path: str) -> bool:
        """Valida Magic Bytes do arquivo baixado para evitar payloads binários não-HTML."""
        if not os.path.exists(file_path):
            return False
        try:
            with open(file_path, "rb") as f:
                header = f.read(2048)
            if not header:
                return True
            binary_signatures = [
                b"%PDF",
                b"\xff\xd8\xff",
                b"\x89PNG",
                b"GIF8",
                b"PK\x03\x04",
                b"\x1f\x8b",
                b"\x7fELF",
                b"\x49\x49\x2a\x00",
                b"\x4d\x4d\x00\x2a",
            ]
            for sig in binary_signatures:
                if header.startswith(sig):
                    return False
            if b"\x00" in header:
                return False
            return True
        except OSError as err:
            logger.debug("I/O error checking magic bytes on '%s': %s", file_path, err)
            return True

    @classmethod
    def parse(
        cls,
        url: str,
        html: str,
        parent_url: str | None = None,
        depth: int = 0,
        root_domain: str = "",
        keywords: list[str] | None = None,
        engine_used: str = "native",
        html_sha256: str | None = None,
        trace_sha256: str | None = None,
    ) -> PageData:
        """Parses an HTML document and extracts links, metadata, and forensic entities."""
        try:
            tree = SelectoParser(html)

            links: set[str] = set()
            raw_related_links: set[str] = set()
            for elem in tree.css("a[href], img[src], source[src], embed[src], object[data]"):
                href = (
                    elem.attributes.get("href") or elem.attributes.get("src") or elem.attributes.get("data")
                )
                if href:
                    raw_related_links.add(href.strip())

                if href and not any(
                    href.startswith(p) for p in ["mailto:", "tel:", "whatsapp:", "#", "javascript:"]
                ):
                    full_url = urljoin(url, href)
                    clean_url = full_url.split("#")[0].split("?")[0].rstrip("/")
                    if root_domain.lower() in urlparse(clean_url).netloc.lower():
                        links.add(clean_url)

            related_links: set[str] = set()
            for link_item in raw_related_links:
                if (
                    link_item
                    and link_item not in {"#", "", "/"}
                    and not any(link_item.startswith(p) for p in ["javascript:", "#"])
                ):
                    abs_l = urljoin(url, link_item)
                    related_links.add(abs_l)

            dom_usernames: set[str] = set()
            username_selectors = [
                'a[class*="username"]',
                'a[class*="user-name"]',
                'a[class*="author"]',
                'a[class*="member"]',
                ".username",
                ".author-name",
                ".user-name",
                ".post-author",
                ".poster-name",
                ".author-info",
                "[data-username]",
            ]
            for selector in username_selectors:
                for elem in tree.css(selector):
                    uname_text = elem.text(strip=True)
                    if uname_text and 2 <= len(uname_text) <= 40:
                        dom_usernames.add(uname_text)

            metadata_names: set[str] = set()
            for script in tree.css('script[type="application/ld+json"]'):
                try:
                    data = json.loads(script.text())

                    def _extract_from_json(obj: Any) -> None:
                        if isinstance(obj, dict):
                            if obj.get("@type") == "Person" and obj.get("name"):
                                metadata_names.add(obj["name"])
                            for v in obj.values():
                                _extract_from_json(v)
                        elif isinstance(obj, list):
                            for item in obj:
                                _extract_from_json(item)

                    _extract_from_json(data)
                except (json.JSONDecodeError, UnicodeDecodeError) as err:
                    logger.debug("Failed parsing ld+json script on %s: %s", url, err)

            for meta in tree.css('meta[name="author"], meta[property="article:author"]'):
                author = meta.attributes.get("content")
                if author:
                    metadata_names.add(author)

            # Strip non-visible script/style blocks before text regex extraction
            for tag in tree.css("script, style, noscript, iframe, head"):
                tag.decompose()
            text = tree.text(separator=" ")

            # Entity extraction via specialized extractor
            entities = cls._entity_extractor.extract_entities(text)

            # Usernames combining DOM, text, and URL paths
            raw_text_usernames = set(cls.USERNAME_REGEX.findall(text))
            usernames = {
                u
                for u in raw_text_usernames
                if u.lstrip("@").lower() not in cls.RESERVED_USERNAMES
                and u.lstrip("@").lower() not in cls.SOCIAL_RESERVED
            }
            for u in dom_usernames:
                u_clean = u.strip()
                if (
                    re.match(r"^@?[a-zA-Z0-9._-]+$", u_clean)
                    and u_clean.lstrip("@").lower() not in cls.RESERVED_USERNAMES
                    and u_clean.lstrip("@").lower() not in cls.SOCIAL_RESERVED
                ):
                    usernames.add(u_clean)

            all_urls_to_check = {url} | related_links
            usernames.update(cls._entity_extractor.extract_usernames_from_urls(all_urls_to_check))

            # Darknet artifacts and extra HTML-level regexes
            pgp_keys = set(cls.PGP_KEY_REGEX.findall(html)) | set(cls.PGP_KEY_REGEX.findall(text))

            raw_onions = set(entities["onion_addresses"])
            for target_url in all_urls_to_check:
                raw_onions.update(
                    o
                    for o in cls.ONION_V3_REGEX.findall(target_url)
                    if not cls._entity_extractor.validate_wallets or cls._entity_extractor.onion_validator.validate(o)
                )
            onion_addresses = {o.lower() for o in raw_onions}

            ssh_keys = set(cls.SSH_KEY_REGEX.findall(html)) | set(cls.SSH_KEY_REGEX.findall(text))

            password_hashes: set[str] = set()
            for hash_regex in cls.PASSWORD_HASH_REGEXES:
                password_hashes.update(hash_regex.findall(text))
                password_hashes.update(hash_regex.findall(html))

            # Names extraction
            refined_names = ForensicNameExtractor.extract_names(text, extra_candidates=metadata_names)

            # Keyword matching
            found_terms: dict[str, int] = {}
            target_keywords = keywords
            if not target_keywords:
                env_terms = os.getenv("TERMOS_BUSCA", "")
                if env_terms:
                    target_keywords = [t.strip() for t in env_terms.split(",") if t.strip()]

            if target_keywords:
                for kw in target_keywords:
                    pattern = re.compile(r"\b" + re.escape(kw) + r"\b", re.IGNORECASE)
                    matches = len(pattern.findall(text))
                    if matches > 0:
                        found_terms[kw] = matches

            return PageData(
                url=url,
                parent_url=parent_url,
                depth=depth,
                engine_used=engine_used,
                html_sha256=html_sha256,
                trace_sha256=trace_sha256,
                emails=entities["emails"],
                phones=entities["phones"],
                cnpjs=entities["cnpjs"],
                cpfs=entities["cpfs"],
                ssns=entities["ssns"],
                dnis=entities["dnis"],
                codice_fiscale=entities["codice_fiscale"],
                ninos=entities["ninos"],
                snils=entities["snils"],
                inns=entities["inns"],
                usernames=usernames,
                names=refined_names,
                addresses=entities["addresses"],
                btc_wallets=entities["btc_wallets"],
                eth_wallets=entities["eth_wallets"],
                sol_wallets=entities["sol_wallets"],
                doge_wallets=entities["doge_wallets"],
                xmr_wallets=entities["xmr_wallets"],
                trx_wallets=entities["trx_wallets"],
                ltc_wallets=entities["ltc_wallets"],
                xrp_wallets=entities["xrp_wallets"],
                pgp_keys=pgp_keys,
                onion_addresses=onion_addresses,
                ip_addresses=entities["ip_addresses"],
                ssh_keys=ssh_keys,
                password_hashes=password_hashes,
                downloaded_files_metadata=[],
                found_terms=found_terms,
                links=links,
                related_links=related_links,
            )
        except Exception as e:
            logger.exception("Unexpected error during HTML parsing of '%s': %s", url, e)
            return PageData(url=url, depth=depth, engine_used=engine_used)
