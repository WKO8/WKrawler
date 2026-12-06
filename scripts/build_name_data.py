"""Regenerate ``src/extractors/data/name_flags.tsv.gz`` from the ``names_dataset`` package.

Needs ``pip install names-dataset`` (about 1.8 GB of RAM while it runs). The WKrawler runtime does not
need that package: it only reads the generated file.

Usage: python scripts/build_name_data.py
"""

from __future__ import annotations

import gzip
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from names_dataset import NameDataset  # noqa: E402

from src.extractors.name_lookup import DATA_FILE, classify_entry  # noqa: E402


def main() -> None:
    nd = NameDataset()
    # Queries are always title-cased, so only title-cased keys of the dataset can ever be found.
    keys = sorted({k for k in [*nd.first_names, *nd.last_names] if k == k.strip().title()})
    rows: list[str] = []
    for key in keys:
        found = nd.search(key)
        is_first = classify_entry(found["first_name"])
        is_last = classify_entry(found["last_name"])
        if is_first or is_last:
            rows.append(f"{key}\t{'b' if is_first and is_last else 'f' if is_first else 'l'}\n")
    DATA_FILE.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(DATA_FILE, "wt", encoding="utf-8", compresslevel=9) as f:
        f.writelines(rows)
    print(f"{len(rows)} names written to {DATA_FILE} ({DATA_FILE.stat().st_size / 1024:.0f} KiB)")


if __name__ == "__main__":
    main()
