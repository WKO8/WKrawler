"""Compact first-name / last-name lookup used to validate person names.

The name filter used to load the whole ``names_dataset`` package (about 1.8 GB of RAM) in order to ask
one question per word: "is this a common first name, or a common last name?". The answer only depends
on two thresholds, so it is computed once offline (``scripts/build_name_data.py``) and only the names
that pass are shipped, as a small gzip file (``data/name_flags.tsv.gz``, one ``name<TAB>flag`` per line,
flag ``f`` = first name, ``l`` = last name, ``b`` = both).

A word counts as a first (or last) name when, in the dataset entry:
* its best rank in any country is at most ``RANK_THRESHOLD``; or
* there is no rank information and its share of population across countries exceeds
  ``POPULATION_THRESHOLD``.
"""

from __future__ import annotations

import functools
import gzip
import logging
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

RANK_THRESHOLD = 4000
POPULATION_THRESHOLD = 0.05
DATA_FILE = Path(__file__).parent / "data" / "name_flags.tsv.gz"


def classify_entry(entry: dict[str, Any] | None) -> bool:
    """Decide whether one ``names_dataset`` entry ({"rank": ..., "country": ...}) is a common name."""
    if not entry:
        return False
    if entry.get("rank"):
        ranks = [r for r in entry["rank"].values() if r is not None]
        return bool(ranks) and min(ranks) <= RANK_THRESHOLD
    if entry.get("country"):
        return sum(entry["country"].values()) > POPULATION_THRESHOLD
    return False


class NameLookup:
    """Membership test for common first and last names (keys are title-cased, as in the dataset)."""

    def __init__(self, first_names: set[str], last_names: set[str]) -> None:
        self._first_names = first_names
        self._last_names = last_names
        self._size: int | None = None

    @classmethod
    def from_file(cls, path: Path = DATA_FILE) -> NameLookup:
        first: set[str] = set()
        last: set[str] = set()
        with gzip.open(path, "rt", encoding="utf-8") as f:
            for line in f:
                name, _, flag = line.rstrip("\n").partition("\t")
                if flag in ("f", "b"):
                    first.add(name)
                if flag in ("l", "b"):
                    last.add(name)
        return cls(first, last)

    @staticmethod
    def _key(token: str) -> str:
        return token.strip().title()

    def is_first_name(self, token: str) -> bool:
        return self._key(token) in self._first_names

    def is_last_name(self, token: str) -> bool:
        return self._key(token) in self._last_names

    def __len__(self) -> int:
        # Computed once: the union of both sets is large, and `if lookup:` calls this on every name candidate.
        if self._size is None:
            self._size = len(self._first_names | self._last_names)
        return self._size

    def __bool__(self) -> bool:
        return bool(self._first_names or self._last_names)


@functools.cache
def get_name_lookup() -> NameLookup | None:
    """Lazily load the shipped name table; None (heuristic fallback) if the file is missing."""
    try:
        return NameLookup.from_file()
    except (OSError, EOFError) as err:
        logger.warning("Name table %s could not be loaded, using heuristic name filtering: %s", DATA_FILE, err)
        return None
