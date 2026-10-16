"""Pydantic V2 Models for Extracted Forensic Evidence Data."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class PageData(BaseModel):
    """Pydantic model representing forensic entities extracted from a crawled web page."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    url: str
    parent_url: str | None = None
    depth: int
    engine_used: str = "native"
    html_sha256: str | None = None
    trace_sha256: str | None = None
    emails: set[str] = Field(default_factory=set)
    phones: set[str] = Field(default_factory=set)
    cnpjs: set[str] = Field(default_factory=set)
    cpfs: set[str] = Field(default_factory=set)
    ssns: set[str] = Field(default_factory=set)  # USA (Social Security Number)
    dnis: set[str] = Field(default_factory=set)  # Espanha (DNI / NIE)
    codice_fiscale: set[str] = Field(default_factory=set)  # Itália
    ninos: set[str] = Field(default_factory=set)  # Reino Unido (NINO)
    snils: set[str] = Field(default_factory=set)  # Rússia (СНИЛС)
    inns: set[str] = Field(default_factory=set)  # Rússia (ИНН)
    usernames: set[str] = Field(default_factory=set)
    names: set[str] = Field(default_factory=set)
    addresses: set[str] = Field(default_factory=set)
    btc_wallets: set[str] = Field(default_factory=set)
    eth_wallets: set[str] = Field(default_factory=set)
    sol_wallets: set[str] = Field(default_factory=set)
    doge_wallets: set[str] = Field(default_factory=set)
    xmr_wallets: set[str] = Field(default_factory=set)
    trx_wallets: set[str] = Field(default_factory=set)
    ltc_wallets: set[str] = Field(default_factory=set)
    xrp_wallets: set[str] = Field(default_factory=set)
    pgp_keys: set[str] = Field(default_factory=set)
    onion_addresses: set[str] = Field(default_factory=set)
    ip_addresses: set[str] = Field(default_factory=set)
    ssh_keys: set[str] = Field(default_factory=set)
    password_hashes: set[str] = Field(default_factory=set)
    screenshot_path: str | None = None
    downloaded_files_metadata: list[dict[str, Any]] = Field(default_factory=list)
    found_terms: dict[str, int] = Field(default_factory=dict)
    links: set[str] = Field(default_factory=set)
    related_links: set[str] = Field(default_factory=set)
