"""Forensic Name Extractor with NLP filtering, international Unicode support, and dictionary validation."""

from __future__ import annotations

import logging
import re
from typing import Any, ClassVar

logger = logging.getLogger(__name__)

_ND_INSTANCE = None


def get_names_dataset() -> Any:
    """Lazy loader for NameDataset instance."""
    global _ND_INSTANCE
    if _ND_INSTANCE is None:
        try:
            from names_dataset import NameDataset

            _ND_INSTANCE = NameDataset()
        except ImportError:
            logger.debug("names_dataset not installed, falling back to heuristic name filtering.")
            return None
        except Exception as e:
            logger.warning("Error initializing NameDataset: %s", e)
            return None
    return _ND_INSTANCE


class ForensicNameExtractor:
    """Extracts and refines person names internationally from text while eliminating noisy UI words."""

    # International Unicode Word Pattern: Latin (basic + extended) + Cyrillic
    _WORD = r"[A-ZÀ-ÖØ-ÝĀ-žА-ЯЁ][a-zà-öø-ÿā-žа-яё]{1,20}"
    _CONNECTOR = r"(?:de|da|do|dos|das|del|de\s+la|du|des|di|della|van|von|der|den|bin|ibn|al|el|of|mc|mac)"

    NAME_REGEX = re.compile(
        rf"\b{_WORD}(?:[-']{_WORD})?(?:[ \t]+(?:{_CONNECTOR}[ \t]+)?{_WORD}(?:[-']{_WORD})?){{1,4}}\b"
    )

    NAME_CONNECTORS: ClassVar[set[str]] = {
        "de",
        "da",
        "do",
        "dos",
        "das",
        "del",
        "de la",
        "du",
        "des",
        "di",
        "della",
        "van",
        "von",
        "der",
        "den",
        "bin",
        "ibn",
        "al",
        "el",
        "of",
        "mc",
        "mac",
        "o'",
    }

    TITLE_PREFIXES: ClassVar[set[str]] = {
        "mr",
        "mr.",
        "mrs",
        "mrs.",
        "ms",
        "ms.",
        "miss",
        "dr",
        "dr.",
        "dra",
        "dra.",
        "prof",
        "prof.",
        "herr",
        "frau",
        "sir",
        "lord",
        "lady",
        "m.",
        "mme",
        "rev",
        "rev.",
        "adv",
        "adv.",
    }

    # Domain-Agnostic Multilingual Web UI / Forum Stopwords (English, Russian, German, French, Spanish, Portuguese)
    WEB_UI_STOPWORDS: ClassVar[set[str]] = {
        # English / General Forum & Web Navigation
        "home",
        "index",
        "member",
        "members",
        "page",
        "pages",
        "user",
        "users",
        "profile",
        "profiles",
        "author",
        "authors",
        "account",
        "accounts",
        "login",
        "logout",
        "register",
        "signup",
        "sign",
        "password",
        "search",
        "download",
        "upload",
        "submit",
        "cancel",
        "reply",
        "quote",
        "thread",
        "threads",
        "forum",
        "forums",
        "post",
        "posts",
        "topic",
        "topics",
        "category",
        "categories",
        "dashboard",
        "settings",
        "options",
        "privacy",
        "terms",
        "policy",
        "faq",
        "help",
        "support",
        "contact",
        "about",
        "rules",
        "security",
        "cart",
        "checkout",
        "buy",
        "sell",
        "order",
        "orders",
        "market",
        "vendor",
        "feedback",
        "escrow",
        "message",
        "messages",
        "inbox",
        "view",
        "more",
        "next",
        "prev",
        "previous",
        "all",
        "online",
        "offline",
        "moderator",
        "staff",
        "admin",
        "administrator",
        "banned",
        "default",
        "copyright",
        # Contact and Communication Field Headers
        "phone",
        "telephone",
        "mobile",
        "cellphone",
        "email",
        "mail",
        "tel",
        "fax",
        "address",
        # Common Street, Architectural, and Spatial Designators (Avoids false positive names like Baker Street)
        "street",
        "avenue",
        "road",
        "boulevard",
        "drive",
        "lane",
        "way",
        "court",
        "place",
        "square",
        "terrace",
        "highway",
        "parkway",
        "alley",
        "circle",
        "bureau",
        "office",
        "safehouse",
        "building",
        "center",
        "centre",
        "hotel",
        "bank",
        "hospital",
        "club",
        "station",
        "airport",
        "university",
        "school",
        "church",
        "city",
        "state",
        "country",
        # Romance languages (Portuguese / Spanish / French / Italian)
        "inicio",
        "acesso",
        "entrar",
        "sair",
        "cadastro",
        "cadastre",
        "senha",
        "buscar",
        "pesquisa",
        "contato",
        "ajuda",
        "suporte",
        "termos",
        "privacidade",
        "painel",
        "configuracoes",
        "usuario",
        "usuarios",
        "perfil",
        "mensagem",
        "mensagens",
        "topico",
        "topicos",
        "respostas",
        "carrinho",
        "comprar",
        "vender",
        "accueil",
        "connexion",
        "deconnexion",
        "inscription",
        "recherche",
        "aide",
        "confidentialite",
        "parametres",
        "utilisateur",
        "utilisateurs",
        "sujets",
        "panier",
        # German
        "startseite",
        "anmelden",
        "abmelden",
        "registrieren",
        "suche",
        "hilfe",
        "kontakt",
        "datenschutz",
        "einstellungen",
        "benutzer",
        "nachrichten",
        "themen",
        "beiträge",
        "warenkorb",
        # Russian
        "главная",
        "вход",
        "выход",
        "регистрация",
        "поиск",
        "помощь",
        "контакты",
        "настройки",
        "профиль",
        "пользователь",
        "сообщения",
        "темы",
        "корзина",
        "форум",
        "правила",
        "отзывы",
        "гарант",
        "сделка",
    }

    FORBIDDEN_WORDS: ClassVar[set[str]] = WEB_UI_STOPWORDS
    FORBIDDEN_WORDS_LOWER: ClassVar[set[str]] = {w.lower() for w in WEB_UI_STOPWORDS}

    @classmethod
    def clean_name(cls, name: str) -> str:
        """Sanitizes candidate name by removing non-alphabetic/punctuation and collapsing spaces."""
        if not name:
            return ""
        cleaned = re.sub(r"[^\w\s\-']+", " ", name)
        cleaned = re.sub(r"[\d_]+", " ", cleaned)
        return " ".join(cleaned.split()).strip()

    @classmethod
    def is_valid_name(cls, candidate: str) -> str | None:
        """Validates if a candidate is an authentic human name using dictionary datasets and linguistic rules."""
        words = candidate.split()
        if not words or len(words) < 2:
            return None

        if words[0].lower() in cls.TITLE_PREFIXES:
            words = words[1:]

        if len(words) < 2:
            return None

        if any(w.lower() in cls.FORBIDDEN_WORDS_LOWER for w in words):
            return None

        nd = get_names_dataset()
        if not nd:
            return " ".join(words)

        def _check_token(token: str) -> tuple[bool, bool]:
            res = nd.search(token)
            if not res:
                # Handle hyphenated parts (e.g. Jean-Pierre)
                subparts = token.split("-")
                if len(subparts) > 1 and all(nd.search(sp) for sp in subparts):
                    return True, True
                return False, False

            fn = res.get("first_name")
            ln = res.get("last_name")
            is_fn = False
            is_ln = False

            # Strict rank thresholding to eliminate obscure dictionary noun collisions
            if fn and fn.get("rank"):
                ranks = [r for r in fn["rank"].values() if r is not None]
                if ranks and min(ranks) <= 4000:
                    is_fn = True
            elif fn and fn.get("country"):
                # Meaningful population presence
                is_fn = sum(fn["country"].values()) > 0.05

            if ln and ln.get("rank"):
                ranks = [r for r in ln["rank"].values() if r is not None]
                if ranks and min(ranks) <= 4000:
                    is_ln = True
            elif ln and ln.get("country"):
                is_ln = sum(ln["country"].values()) > 0.05

            return is_fn, is_ln

        valid_words: list[str] = []
        has_first_name = False

        for idx, word in enumerate(words):
            w_lower = word.lower()
            if w_lower in cls.FORBIDDEN_WORDS_LOWER:
                break

            if w_lower in cls.NAME_CONNECTORS:
                if valid_words:
                    valid_words.append(word)
                continue

            try:
                is_first, is_last = _check_token(word)
            except Exception as e:
                logger.debug("Error querying name dataset for word '%s': %s", word, e)
                is_first, is_last = False, False

            if idx == 0 and is_first:
                has_first_name = True
                valid_words.append(word)
            elif is_first or is_last:
                valid_words.append(word)
            else:
                break

        while valid_words and valid_words[-1].lower() in cls.NAME_CONNECTORS:
            valid_words.pop()

        if len(valid_words) >= 2 and has_first_name:
            return " ".join(valid_words)

        return None

    @classmethod
    def extract_names(cls, text: str, extra_candidates: set[str] | None = None) -> set[str]:
        """Extracts and verifies human names from document text and metadata candidates."""
        candidates = set(cls.NAME_REGEX.findall(text))
        if extra_candidates:
            candidates.update(extra_candidates)

        refined_names: set[str] = set()
        for candidate in candidates:
            cleaned = cls.clean_name(candidate)
            if cleaned:
                valid = cls.is_valid_name(cleaned)
                if valid:
                    refined_names.add(valid)

        return refined_names
