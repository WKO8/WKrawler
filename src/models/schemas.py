from pydantic import BaseModel, Field
from typing import List, Dict, Optional, Set

class PageData(BaseModel):
    url: str
    parent_url: Optional[str] = None
    depth: int
    emails: Set[str] = Field(default_factory=set)
    phones: Set[str] = Field(default_factory=set)
    cnpjs: Set[str] = Field(default_factory=set)
    usernames: Set[str] = Field(default_factory=set)
    names: Set[str] = Field(default_factory=set)
    addresses: Set[str] = Field(default_factory=set)
    found_terms: Dict[str, int] = Field(default_factory=dict)
    links: Set[str] = Field(default_factory=set)
    related_links: Set[str] = Field(default_factory=set)

    class Config:
        arbitrary_types_allowed = True
