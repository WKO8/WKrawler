"""Excel Cell Sanitization and Chunking Utilities for OpenXML (32,767 character safety limit)."""

from __future__ import annotations

import re
from typing import Any

# Caracteres de controle ASCII proibidos pelo padrão OpenXML/Excel (exceto \t, \n, \r)
ILLEGAL_EXCEL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x84\x86-\x9f]")

# Limite de segurança de caracteres por célula no Excel (teto máximo oficial é 32.767)
SAFE_EXCEL_CELL_LIMIT = 30000


def sanitize_excel_value(val: Any, max_len: int | None = SAFE_EXCEL_CELL_LIMIT) -> str:
    """Higieniza o valor para inserção em célula de planilha Excel (.xlsx).

    1. Converte para string preservando formatação essencial.
    2. Remove caracteres de controle binários incompatíveis com XML/OpenXML.
    3. Opcionalmente limita o tamanho máximo respeitando a margem de segurança.
    """
    if val is None:
        return ""

    text = str(val)
    text = ILLEGAL_EXCEL_CHARS_RE.sub("", text)

    if max_len is not None and len(text) > max_len:
        return text[:max_len]
    return text


def chunk_text(text: str, max_chunk: int = SAFE_EXCEL_CELL_LIMIT) -> list[str]:
    """Divide um texto longo em blocos com tamanho máximo definido por max_chunk."""
    clean_text = ILLEGAL_EXCEL_CHARS_RE.sub("", str(text or ""))
    if not clean_text:
        return [""]

    if len(clean_text) <= max_chunk:
        return [clean_text]

    chunks: list[str] = []
    remaining = clean_text

    while len(remaining) > max_chunk:
        split_idx = remaining.rfind("\n", 0, max_chunk)
        if split_idx == -1 or split_idx < max_chunk // 2:
            split_idx = remaining.rfind(" ", 0, max_chunk)
        if split_idx == -1 or split_idx < max_chunk // 2:
            split_idx = max_chunk

        chunk = remaining[:split_idx].strip("\r\n")
        if chunk:
            chunks.append(chunk)
        remaining = remaining[split_idx:].lstrip("\r\n ")

    if remaining:
        chunks.append(remaining)

    return chunks or [clean_text[:max_chunk]]


def chunk_list_to_strings(
    items: list[str],
    delimiter: str = "; ",
    max_chunk: int = SAFE_EXCEL_CELL_LIMIT,
) -> list[str]:
    """Agrupa uma lista de strings em blocos concatenados por `delimiter`.

    Garante que nenhuma string resultante ultrapasse `max_chunk`.
    """
    if not items:
        return [""]

    chunks: list[str] = []
    current_items: list[str] = []
    current_length = 0
    delim_len = len(delimiter)

    for item in items:
        sanitized = ILLEGAL_EXCEL_CHARS_RE.sub("", str(item))
        item_len = len(sanitized)

        if item_len > max_chunk:
            if current_items:
                chunks.append(delimiter.join(current_items))
                current_items = []
                current_length = 0
            sub_chunks = chunk_text(sanitized, max_chunk)
            chunks.extend(sub_chunks)
            continue

        cost = item_len if not current_items else delim_len + item_len

        if current_length + cost > max_chunk:
            chunks.append(delimiter.join(current_items))
            current_items = [sanitized]
            current_length = item_len
        else:
            current_items.append(sanitized)
            current_length += cost

    if current_items:
        chunks.append(delimiter.join(current_items))

    return chunks
