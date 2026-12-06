"""Shared pytest fixtures."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True, scope="session")
def isolated_key_dir(tmp_path_factory):
    """Keep private keys generated during tests out of the real per-user key directory.

    Session scope on purpose: module-scoped fixtures (e.g. the crawler in test_tampering) run before any
    function-scoped fixture and would otherwise write into the user's real key directory.
    """
    patcher = pytest.MonkeyPatch()
    patcher.setenv("WKRAWLER_KEY_DIR", str(tmp_path_factory.mktemp("keys")))
    yield
    patcher.undo()
