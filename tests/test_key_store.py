"""The generated Ed25519 private key must be stored outside the evidence package."""

from __future__ import annotations

import json
import os
import stat
import sys

import pytest

from src.forensics import key_store
from src.utils.forensics import ForensicUtils


def _make_case(tmp_path):
    evidence = tmp_path / "case_2026-12-05" / "evidence"
    evidence.mkdir(parents=True)
    (evidence / "req_0001_body.html").write_text("<html>evidence</html>", encoding="utf-8")
    return evidence


def test_key_dir_resolution_order(tmp_path, monkeypatch):
    monkeypatch.delenv(key_store.KEY_DIR_ENV_VAR, raising=False)
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    default = key_store.resolve_key_dir()
    expected_root = tmp_path / ("local" if sys.platform == "win32" else "xdg")
    assert expected_root in default.parents

    monkeypatch.setenv(key_store.KEY_DIR_ENV_VAR, str(tmp_path / "from_env"))
    assert key_store.resolve_key_dir() == tmp_path / "from_env"
    assert key_store.resolve_key_dir(tmp_path / "explicit") == tmp_path / "explicit"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
def test_private_key_file_is_private_and_never_overwritten(tmp_path):
    path = key_store.write_private_key(b"PEM", "case_a", tmp_path / "keys")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(path.parent).st_mode) == 0o700
    with pytest.raises(FileExistsError):
        key_store.write_private_key(b"OTHER", "case_a", tmp_path / "keys")
    assert path.read_bytes() == b"PEM"


def test_seal_writes_private_key_outside_evidence(tmp_path):
    evidence = _make_case(tmp_path)
    key_dir = tmp_path / "keys"

    seal = ForensicUtils.seal_integrity_manifest(str(evidence), None, None, None, key_dir=str(key_dir))

    private_key = key_dir / "case_2026-12-05_ed25519_private.pem"
    assert private_key.is_file()
    assert seal["private_key_path"] == str(private_key)
    assert not any("private" in p.name for p in evidence.iterdir())
    assert b"PRIVATE KEY" in private_key.read_bytes()

    # Nothing in the package reveals the key or where it is kept.
    for artifact in evidence.iterdir():
        if artifact.is_file() and artifact.suffix in {".sig", ".pem", ".sha256", ".sha512"}:
            content = artifact.read_text(encoding="utf-8", errors="ignore")
            assert "PRIVATE KEY" not in content
            assert str(key_dir) not in content
    assert "private_key_path" not in json.loads((evidence / "integrity.sha256.sig").read_text(encoding="utf-8"))

    assert ForensicUtils.verify_integrity_seal(
        str(evidence / "integrity.sha256"), str(evidence / "integrity.sha256.sig")
    )


def test_supplied_key_is_not_written_anywhere(tmp_path):
    evidence = _make_case(tmp_path)
    key_dir = tmp_path / "keys"

    seal = ForensicUtils.seal_integrity_manifest(str(evidence), "investigator secret", None, None, key_dir=str(key_dir))

    assert "private_key_path" not in seal
    assert not key_dir.exists()
