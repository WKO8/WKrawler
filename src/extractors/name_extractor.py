"""Forensic Name Extractor with NLP filtering and dictionary validation."""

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
    """Extracts and refines person names from text while eliminating noisy UI words."""

    NAME_REGEX = re.compile(
        r"\b[A-ZÀ-Ú][a-zà-ú]{1,15}(?:[\s\-_./]+(?:de|da|do|dos|das|van|von|bin|al|du|del|la|le|di|of|[\s\-_./]+)?[A-ZÀ-Ú][a-zà-ú]{1,15}){1,4}\b"
    )

    NAME_CONNECTORS: ClassVar[set[str]] = {
        "de",
        "da",
        "do",
        "dos",
        "das",
        "van",
        "von",
        "bin",
        "al",
        "du",
        "del",
        "la",
        "le",
        "di",
        "of",
    }

    TITLE_PREFIXES: ClassVar[set[str]] = {"adv", "adv.", "dr", "dr.", "dra", "dra.", "prof", "prof."}

    FORBIDDEN_WORDS: ClassVar[set[str]] = {
        "Acesso",
        "Entrar",
        "Login",
        "Menu",
        "Início",
        "Home",
        "Contato",
        "Sobre",
        "Serviços",
        "Servicos",
        "Produtos",
        "Blog",
        "Aprenda",
        "Curso",
        "Cursos",
        "Política",
        "Privacidade",
        "Termos",
        "Uso",
        "Direitos",
        "Reservados",
        "Copyright",
        "Dashboard",
        "Register",
        "Sign",
        "Search",
        "Download",
        "Submit",
        "Cancel",
        "Fechar",
        "Procurar",
        "Buscar",
        "Ver",
        "Mais",
        "Leia",
        "Saiba",
        "Todas",
        "Todos",
        "Aqui",
        "Voltar",
        "Avance",
        "Segunda",
        "Terça",
        "Quarta",
        "Quinta",
        "Sexta",
        "Sábado",
        "Domingo",
        "Janeiro",
        "Fevereiro",
        "Março",
        "Abril",
        "Maio",
        "Junho",
        "Julho",
        "Agosto",
        "Setembro",
        "Outubro",
        "Novembro",
        "Dezembro",
        "Plataforma",
        "Comunidade",
        "Aulas",
        "Aviso",
        "Suporte",
        "Ajuda",
        "Dúvidas",
        "Duvidas",
        "Perguntas",
        "Frequentes",
        "Queremos",
        "Informações",
        "Informacoes",
        "Atendimento",
        "Carrinho",
        "Checkout",
        "Minha",
        "Conta",
        "Senha",
        "Obrigatório",
        "Obrigatorio",
        "Conecte",
        "Simples",
        "Online",
        "Solução",
        "Solucao",
        "Imóveis",
        "Imoveis",
        "Entrega",
        "Solicite",
        "Envio",
        "Exterior",
        "Internacional",
        "Nacional",
        "Disponível",
        "Disponivel",
        "Comentários",
        "Comentarios",
        "Documentos",
        "Serviço",
        "Servico",
        "Brasil",
        "Agora",
        "Pela",
        "Internet",
        "Municipais",
        "Estaduais",
        "Federais",
        "Estadual",
        "Federal",
        "Testamento",
        "Tradução",
        "Traducao",
        "Juramentada",
        "Bens",
        "Nada",
        "Consta",
        "Hora",
        "Unid",
        "Funciona",
        "Como",
        "Negativa",
        "Agendamento",
        "Consulta",
        "Certidão",
        "Certidao",
        "Certidoes",
        "Certidões",
        "Emitir",
        "Emitindo",
        "Emitidas",
        "Urgente",
        "Pesquisa",
        "Empresa",
        "Registro",
        "Registros",
        "Cartoriais",
        "Cartório",
        "Cartorio",
        "Ouro",
        "Preto",
        "Sensacional",
        "Roma",
        "Itália",
        "Italia",
        "Cuiabá",
        "Cuiaba",
        "Manaus",
        "Salvador",
        "Porto",
        "Alegre",
        "Paulo",
        "Rio",
        "São",
        "Sao",
        "Rocketseat",
        "Sua",
        "Seu",
        "Nossa",
        "Nosso",
        "Para",
        "Com",
        "Sem",
        "Por",
    }

    FORBIDDEN_WORDS_LOWER: ClassVar[set[str]] = {w.lower() for w in FORBIDDEN_WORDS}

    @classmethod
    def clean_name(cls, name: str) -> str:
        """Sanitizes candidate name by removing punctuation and collapsing spaces."""
        if not name:
            return ""
        cleaned = re.sub(r"[^a-zA-ZÀ-ÿ\s]+", " ", name)
        return " ".join(cleaned.split()).strip()

    @classmethod
    def is_valid_name(cls, candidate: str) -> str | None:
        """Validates if a candidate is a human name using dictionary datasets and linguistic rules."""
        words = candidate.split()
        if not words or len(words) < 2:
            return None

        if words[0].lower() in cls.TITLE_PREFIXES:
            words = words[1:]

        if len(words) < 2:
            return None

        nd = get_names_dataset()
        if not nd:
            if any(w.lower() in cls.FORBIDDEN_WORDS_LOWER for w in words):
                return None
            return " ".join(words)

        valid_words = []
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
                res = nd.search(word)
                is_first = bool(res and res.get("first_name"))
                is_last = bool(res and res.get("last_name"))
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
