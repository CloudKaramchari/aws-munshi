"""The installation's secret key: signs sign-in tokens and encrypts stored credentials.

The key comes from MUNSHI_SECRET_KEY, or from ``secret.key`` in MUNSHI_DATA_DIR, which is created on first use. It is kept
apart from the database on purpose: a copy of the database alone does not reveal any AWS key, AI key or mail password.
If the key is lost, those have to be entered again; everything else stays.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
from functools import lru_cache
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from .config import get_settings


class VaultError(RuntimeError):
    pass


def data_dir() -> Path:
    return Path(os.environ.get("MUNSHI_DATA_DIR") or Path(__file__).resolve().parents[2] / "data")


@lru_cache(maxsize=1)
def _master() -> bytes:
    value = os.environ.get("MUNSHI_SECRET_KEY", "").strip()
    if value:
        if len(value) < 32:
            raise VaultError("MUNSHI_SECRET_KEY must have at least 32 characters, for example from: openssl rand -hex 32")
        return value.encode()
    if get_settings().db_backend == "mongomock":  # nothing outlives the process, so neither does the key
        return secrets.token_bytes(32)
    path = data_dir() / "secret.key"
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        value = path.read_text().strip()
        if len(value) < 32:
            raise VaultError(f"{path} is empty or damaged. Restore it from a backup")
        return value.encode()
    with os.fdopen(fd, "w") as f:
        value = secrets.token_hex(32)
        f.write(value + "\n")
    return value.encode()


def key_for(purpose: str) -> bytes:
    """A separate 32-byte key for each purpose."""
    return hmac.new(_master(), purpose.encode(), hashlib.sha256).digest()


def _fernet() -> Fernet:
    return Fernet(base64.urlsafe_b64encode(key_for("credentials")))


def encrypt(value: dict) -> str:
    return _fernet().encrypt(json.dumps(value).encode()).decode()


def decrypt(token: str) -> dict:
    try:
        return json.loads(_fernet().decrypt(token.encode()))
    except InvalidToken:
        raise VaultError("The stored credentials were encrypted with another secret key. Restore secret.key (or MUNSHI_SECRET_KEY), "
                         "or enter the credentials again") from None


def reset() -> None:
    _master.cache_clear()
