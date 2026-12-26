"""Database settings that the Settings page can change, for a Munshi that was not given a database by its environment.

The choice is saved in the data directory (munshi.env, readable only by its owner) and applies after a restart. The connection
string contains a password: it is never returned by the API, never logged, and removed from error messages.
"""
from __future__ import annotations

import os
import re
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, Optional
from urllib.parse import unquote

from . import db as dbmod
from .config import get_settings

MEMORY, MONGODB = "memory", "mongodb"
KEYS = ("MUNSHI_STORAGE", "MONGODB_URI", "MUNSHI_DB_NAME")
DB_NAME = re.compile(r"[A-Za-z0-9_-]{1,38}")  # Atlas allows 38

_file: Optional[Path] = None
_restart: Optional[Callable[[], None]] = None
_lock = threading.Lock()


class DatabaseSettingsError(ValueError):
    pass


def configure(file: Path, restart: Callable[[], None]) -> None:
    global _file, _restart
    _file, _restart = file, restart


def editable() -> bool:
    return _file is not None


def read_file(path: Path) -> Dict[str, str]:
    """KEY=VALUE lines; values may be quoted."""
    out = {}
    for line in path.read_text().splitlines() if path.exists() else []:
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            out[key.strip()] = value.strip().strip('"').strip("'")
    return out


def _write_file(path: Path, values: Dict[str, str]) -> None:
    """Replace only the given keys; comments and every other line stay. Atomic, and private to the user (0600)."""
    left = dict(values)
    lines = []
    for line in path.read_text().splitlines() if path.exists() else ["# Written by the Settings page. Contains the database password."]:
        key = line.split("=", 1)[0].strip()
        if "=" in line and not line.lstrip().startswith("#") and key in values:
            if key in left:
                lines.append(f'{key}="{left.pop(key)}"')
            continue
        lines.append(line)
    lines += [f'{k}="{v}"' for k, v in left.items()]
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".munshi-")  # mkstemp creates it as 0600
    try:
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(lines) + "\n")
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def _parts(uri: str) -> dict:
    m = re.match(r"mongodb(?:\+srv)?://(?:([^/@]*)@)?([^/?]+)", uri or "")
    if not m:
        return {"host": None, "username": None}
    return {"host": m.group(2), "username": unquote((m.group(1) or "").split(":")[0]) or None}


def status() -> dict:
    s = get_settings()
    active = MEMORY if s.db_backend == "mongomock" else MONGODB
    out: Dict[str, Any] = {"editable": editable(), "active": active, "active_name": None if active == MEMORY else s.db_name,
                           "active_host": None if active == MEMORY else _parts(s.mongodb_uri or "")["host"]}
    if editable():
        saved = read_file(_file)
        out["saved"] = {"storage": MONGODB if saved.get("MUNSHI_STORAGE") == MONGODB else MEMORY,
                        "name": saved.get("MUNSHI_DB_NAME") or "munshi", "has_connection": bool(saved.get("MONGODB_URI")),
                        **_parts(saved.get("MONGODB_URI", ""))}
    return out


# ---------------------------------------------------------------------- testing
def _client(uri: str):
    from pymongo import MongoClient

    return MongoClient(uri, appname="munshi", tz_aware=True, serverSelectionTimeoutMS=8000, connectTimeoutMS=8000)


def _explain(exc: Exception, uri: str) -> str:
    from pymongo import errors

    text = f"{exc}"
    code = getattr(exc, "code", None)
    if code in (18, 8000) or "auth" in text.lower() and isinstance(exc, errors.OperationFailure) and code != 13:
        return "The username or password is wrong. In Atlas, check Database Access."
    if code == 13:
        return ("Signed in, but this database user may not create data. the user needs "
                "'Read and write' on Munshi's database.")
    if isinstance(exc, errors.ServerSelectionTimeoutError):
        return "The database did not answer. In Atlas, open Network Access and allow this computer's IP address, and check the cluster is running."
    if isinstance(exc, errors.ConfigurationError) and "dns" in text.lower():
        return "The host name in the connection string was not found. Copy the string again from Atlas (Connect > Drivers)."
    secret = re.match(r"[^/]+://[^/@:]*:([^/]*)@", uri)
    for hidden in filter(None, (uri, secret and secret.group(1), secret and unquote(secret.group(1)))):
        text = text.replace(hidden, "[hidden]")
    return f"{type(exc).__name__}: {text}"[:300]


def _resolve(connection_string: Optional[str], name: Optional[str]) -> tuple:
    uri = (connection_string or "").strip() or read_file(_file).get("MONGODB_URI", "")
    name = (name or "").strip()
    if not uri:
        raise DatabaseSettingsError("Enter the connection string")
    if not re.match(r"mongodb(\+srv)?://", uri):
        raise DatabaseSettingsError("The connection string must start with mongodb+srv:// or mongodb://")
    if re.search(r"[<>]", uri):
        raise DatabaseSettingsError("Replace <db_password> in the connection string with the database user's real password")
    if re.search(r"[\s\"'\x00-\x1f]", uri):
        raise DatabaseSettingsError("The connection string contains spaces or quotes. Special characters in the password must be URL-encoded")
    if not DB_NAME.fullmatch(name):
        raise DatabaseSettingsError("The database name can have up to 38 letters, digits, - and _")
    return uri, name


def _check(client, name: str) -> dict:
    """Sign in, and prove that data can be written: write something, then remove it."""
    client.admin.command("ping")
    probe = client[name][f"conncheck_{uuid.uuid4().hex[:8]}"]
    try:
        probe.insert_one({"ok": True})
    finally:
        try:
            probe.drop()
        except Exception:
            pass
    return {"has_data": client[name]["users"].find_one({}, {"_id": 1}) is not None}


def test(connection_string: Optional[str], name: Optional[str]) -> dict:
    uri, name = _resolve(connection_string, name)
    client = None
    try:
        client = _client(uri)
        return {"ok": True, **_parts(uri), "name": name, **_check(client, name)}
    except Exception as exc:
        raise DatabaseSettingsError(_explain(exc, uri)) from None
    finally:
        if client is not None:
            client.close()


# ----------------------------------------------------------------------- saving
def save(storage: str, connection_string: Optional[str], name: Optional[str], user_id: Optional[str]) -> None:
    """Save the choice for the next start. A database that does not work is never saved."""
    if storage == MEMORY:
        with _lock:
            _write_file(_file, {"MUNSHI_STORAGE": MEMORY})  # the connection stays saved, to switch back easily
        return
    if storage != MONGODB:
        raise DatabaseSettingsError("Storage must be 'memory' or 'mongodb'")
    uri, name = _resolve(connection_string, name)
    client = None
    try:
        client = _client(uri)
        _check(client, name)
        _copy_login(client[name], user_id)
    except Exception as exc:
        raise DatabaseSettingsError(_explain(exc, uri)) from None
    finally:
        if client is not None:
            client.close()
    with _lock:
        _write_file(_file, {"MUNSHI_STORAGE": MONGODB, "MONGODB_URI": uri, "MUNSHI_DB_NAME": name})


def _copy_login(target, user_id: Optional[str]) -> None:
    """Take the current user's login along to an empty database, or they would have to set Munshi up again."""
    from .users import ORGANIZATION, USERS, organization

    login = dbmod.get_db()[USERS].find_one({"_id": user_id})
    if login and not target[USERS].find_one({}, {"_id": 1}):
        organization()
        target[USERS].insert_one(login)
        target[dbmod.META].replace_one({"_id": ORGANIZATION}, dbmod.get_db()[dbmod.META].find_one({"_id": ORGANIZATION}), upsert=True)


def restart_soon(delay: float = 1.0) -> None:
    """Restart after the response has been sent."""
    def run():
        time.sleep(delay)
        _restart()
    threading.Thread(target=run, daemon=True).start()
