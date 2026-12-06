"""Storage of generated Ed25519 private keys, kept apart from the evidence package.

A signature only proves anything if the signing key is not handed over together with the signed data:
whoever receives the evidence folder must not receive the key that can re-sign it. When the sealer has
to generate a key, it is therefore written to a per-user directory outside the case folder.

Resolution order for the directory:
1. the explicit ``key_dir`` argument (CLI ``--key-dir``);
2. the ``WKRAWLER_KEY_DIR`` environment variable;
3. the per-user data directory of the platform:
   - Windows: ``%LOCALAPPDATA%\\WKrawler\\keys``
   - Linux/macOS: ``$XDG_DATA_HOME/wkrawler/keys`` (``~/.local/share/wkrawler/keys`` when unset).

For real casework the key should live on removable or hardware-backed media and be supplied with
``--sign-key``; the directory above is only the safe default when no key is supplied.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

KEY_DIR_ENV_VAR = "WKRAWLER_KEY_DIR"


def default_key_dir() -> Path:
    """Return the per-user default directory for generated private keys."""
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "WKrawler" / "keys"
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "wkrawler" / "keys"


def resolve_key_dir(key_dir: str | Path | None = None) -> Path:
    """Resolve the key directory: explicit argument, then environment variable, then the default."""
    if key_dir:
        return Path(key_dir).expanduser()
    from_env = os.environ.get(KEY_DIR_ENV_VAR)
    if from_env:
        return Path(from_env).expanduser()
    return default_key_dir()


def write_private_key(pem: bytes, case_name: str, key_dir: str | Path | None = None) -> Path:
    """Write a private-key PEM as ``<case_name>_ed25519_private.pem`` and return its path.

    The directory is created private to the user (0700) and the file is created exclusively with
    mode 0600, so an existing key is never overwritten. On Windows the POSIX modes have no effect and
    the access control inherited from the user profile applies.
    """
    target_dir = resolve_key_dir(key_dir)
    target_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = target_dir / f"{case_name}_ed25519_private.pem"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    return path
