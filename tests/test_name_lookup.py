"""The compact name table must answer like the thresholds it was built from, and be small."""

from __future__ import annotations

import gzip

from src.extractors.name_extractor import ForensicNameExtractor
from src.extractors.name_lookup import DATA_FILE, NameLookup, classify_entry, get_name_lookup


def test_classify_entry_thresholds():
    assert classify_entry(None) is False
    assert classify_entry({"rank": {"BR": 3999, "US": None}, "country": {}}) is True
    assert classify_entry({"rank": {"BR": 4001}, "country": {"BR": 0.9}}) is False  # rank wins over share
    assert classify_entry({"rank": {"US": None}, "country": {"US": 0.9}}) is False
    assert classify_entry({"rank": {}, "country": {"BR": 0.06}}) is True
    assert classify_entry({"rank": {}, "country": {"BR": 0.04}}) is False


def test_lookup_flags_from_file(tmp_path):
    path = tmp_path / "t.tsv.gz"
    with gzip.open(path, "wt", encoding="utf-8") as f:
        f.write("Maria\tf\nSilva\tl\nAndrade\tb\n")
    lk = NameLookup.from_file(path)
    assert lk.is_first_name("maria") and not lk.is_last_name("Maria")
    assert lk.is_last_name(" SILVA ") and not lk.is_first_name("Silva")
    assert lk.is_first_name("Andrade") and lk.is_last_name("Andrade")
    assert not lk.is_first_name("Xyzzyq")
    assert len(lk) == 3


def test_shipped_table_is_small_and_plausible():
    assert DATA_FILE.stat().st_size < 3 * 1024 * 1024
    lk = get_name_lookup()
    assert lk is not None and len(lk) > 100_000
    assert lk.is_first_name("Maria") and lk.is_last_name("Silva")
    assert not lk.is_first_name("Download")


def test_extractor_uses_table():
    names = ForensicNameExtractor.extract_names("Contato: Maria Silva e João Pereira. Clique Aqui para Download.")
    assert {"Maria Silva", "João Pereira"} <= names
