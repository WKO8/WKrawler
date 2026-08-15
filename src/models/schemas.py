from typing import Any, Dict, List, Optional, Set
from pydantic import BaseModel, ConfigDict, Field


class PageData(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)

    url: str
    parent_url: Optional[str] = None
    depth: int
    engine_used: str = "native"
    html_sha256: Optional[str] = None
    trace_sha256: Optional[str] = None
    emails: Set[str] = Field(default_factory=set)
    phones: Set[str] = Field(default_factory=set)
    cnpjs: Set[str] = Field(default_factory=set)
    usernames: Set[str] = Field(default_factory=set)
    names: Set[str] = Field(default_factory=set)
    addresses: Set[str] = Field(default_factory=set)
    btc_wallets: Set[str] = Field(default_factory=set)
    eth_wallets: Set[str] = Field(default_factory=set)
    sol_wallets: Set[str] = Field(default_factory=set)
    doge_wallets: Set[str] = Field(default_factory=set)
    xmr_wallets: Set[str] = Field(default_factory=set)
    trx_wallets: Set[str] = Field(default_factory=set)
    ltc_wallets: Set[str] = Field(default_factory=set)
    xrp_wallets: Set[str] = Field(default_factory=set)
    pgp_keys: Set[str] = Field(default_factory=set)
    onion_addresses: Set[str] = Field(default_factory=set)
    ip_addresses: Set[str] = Field(default_factory=set)
    ssh_keys: Set[str] = Field(default_factory=set)
    password_hashes: Set[str] = Field(default_factory=set)
    screenshot_path: Optional[str] = None
    downloaded_files_metadata: List[Dict[str, Any]] = Field(default_factory=list)
    found_terms: Dict[str, int] = Field(default_factory=dict)
    links: Set[str] = Field(default_factory=set)
    related_links: Set[str] = Field(default_factory=set)

