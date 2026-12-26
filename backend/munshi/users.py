"""The organisation and its users.

There is no sign-up. The first person creates the owner's login once, with the setup code from the server's log; after that,
owners and admins add people, who get a temporary password and choose their own at the first sign-in.

  owner  - everything, including the database settings and other owners
  admin  - connections, scans, audits, settings, and adding users
  viewer - read only
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
import uuid

from . import db as dbmod
from . import vault

USERS = "users"
ORGANIZATION = "organization"  # document id in the meta collection
ROLES = ("owner", "admin", "viewer")
ROLE_RANK = {"viewer": 0, "admin": 1, "owner": 2}
EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
TOKEN_TTL_S = 12 * 3600
_HASH_ROUNDS = 600_000
_setup_lock = threading.Lock()


class UserError(ValueError):
    """User-facing error (maps to an HTTP status)."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


def _c():
    return dbmod.get_db()[USERS]


# -------------------------------------------------------------- organisation
def organization() -> dict:
    """The organisation's name and its ExternalId for AWS roles, which stays the same for good."""
    meta = dbmod.get_db()[dbmod.META]
    doc = meta.find_one({"_id": ORGANIZATION}) or {}
    if not doc.get("external_id"):
        meta.update_one({"_id": ORGANIZATION, "external_id": {"$exists": False}}, {"$set": {"external_id": f"munshi-{secrets.token_hex(16)}"}},
                        upsert=not doc)
        doc = meta.find_one({"_id": ORGANIZATION})
    return {"name": doc.get("name") or "My organisation", "external_id": doc["external_id"]}


def rename_organization(name: str) -> str:
    name = (name or "").strip()
    if not 2 <= len(name) <= 80:
        raise UserError("The organisation's name must have 2-80 characters")
    organization()
    dbmod.get_db()[dbmod.META].update_one({"_id": ORGANIZATION}, {"$set": {"name": name}})
    return name


# ----------------------------------------------------------------- passwords
def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _hash(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    return f"{_b64(salt)}${_b64(hashlib.pbkdf2_hmac('sha256', password.encode(), salt, _HASH_ROUNDS))}"


def _matches(password: str, stored: str) -> bool:
    return hmac.compare_digest(_hash(password, _unb64(stored.split("$")[0])), stored)


_NOBODY = f"{_b64(b'0' * 16)}${_b64(b'0' * 32)}"


def check_password_rules(password: str) -> None:
    if not 14 <= len(password) <= 200:
        raise UserError("The password must have 14-200 characters")
    if not re.search(r"[^A-Za-z0-9]", password):
        raise UserError("The password must include a symbol (for example ! @ # -)")


def _temporary_password() -> str:
    return "-".join(secrets.token_hex(3) for _ in range(3))  # 72 random bits, and it meets the rules above


# --------------------------------------------------------------------- users
def public(user: dict) -> dict:
    return {"id": user["_id"], "email": user["email"], "role": user["role"], "created_at": user.get("created_at"),
            "last_login_at": user.get("last_login_at"), "must_change_password": bool(user.get("must_change_password"))}


def get(user_id: str) -> dict | None:
    return _c().find_one({"_id": user_id})


def find(email: str) -> dict | None:
    return _c().find_one({"email": (email or "").strip().lower()})


def everyone() -> list[dict]:
    return sorted((public(u) for u in _c().find()), key=lambda u: (-ROLE_RANK[u["role"]], u["email"]))


def admin_emails() -> list[str]:
    return [u["email"] for u in _c().find({"role": {"$in": ["owner", "admin"]}}, {"email": 1})]


def create(email: str, password: str, role: str, must_change: bool = False) -> dict:
    from pymongo.errors import DuplicateKeyError

    email = (email or "").strip().lower()
    if not EMAIL.match(email) or len(email) > 200:
        raise UserError("Enter a valid email address")
    if role not in ROLES:
        raise UserError("Unknown role")
    check_password_rules(password)
    _c().create_index("email", unique=True)
    user = {"_id": str(uuid.uuid4()), "email": email, "password": _hash(password), "role": role, "version": 1,
            "must_change_password": must_change, "created_at": utcnow()}
    try:
        _c().insert_one(user)
    except DuplicateKeyError:
        raise UserError(f"{email} already has a login", 409) from None
    return user


def add(email: str, role: str, actor_role: str) -> tuple[dict, str]:
    """A new user and their temporary password, which is shown once."""
    if role == "owner" and actor_role != "owner":
        raise UserError("Only an owner can add another owner", 403)
    password = _temporary_password()
    return create(email, password, role, must_change=True), password


def _target(user_id: str, actor_role: str) -> dict:
    user = get(user_id)
    if not user:
        raise UserError("User not found", 404)
    if user["role"] == "owner" and actor_role != "owner":
        raise UserError("Only an owner can change an owner", 403)
    return user


def _keep_one_owner(user: dict) -> None:
    if user["role"] == "owner" and _c().count_documents({"role": "owner"}) <= 1:
        raise UserError("Munshi needs at least one owner. Make someone else an owner first")


def set_role(user_id: str, role: str, actor_role: str) -> None:
    if role not in ROLES:
        raise UserError("Unknown role")
    user = _target(user_id, actor_role)
    if role == "owner" and actor_role != "owner":
        raise UserError("Only an owner can make someone an owner", 403)
    if role != "owner":
        _keep_one_owner(user)
    _c().update_one({"_id": user_id}, {"$set": {"role": role}})


def remove(user_id: str, actor_role: str) -> None:
    user = _target(user_id, actor_role)
    _keep_one_owner(user)
    _c().delete_one({"_id": user_id})


def _set_password(user_id: str, password: str, must_change: bool) -> None:
    """The new version number ends every session that was signed in with the old password."""
    _c().update_one({"_id": user_id}, {"$set": {"password": _hash(password), "must_change_password": must_change}, "$inc": {"version": 1}})


def reset_password(user_id: str, actor_role: str) -> str:
    _target(user_id, actor_role)
    password = _temporary_password()
    _set_password(user_id, password, must_change=True)
    return password


def change_password(user_id: str, current: str, new: str) -> dict:
    user = get(user_id)
    if not user or not _matches(current, user["password"]):
        raise UserError("Your current password is not correct")
    check_password_rules(new)
    if new == current:
        raise UserError("Choose a password that is different from the current one")
    _set_password(user_id, new, must_change=False)
    return get(user_id)


def authenticate(email: str, password: str) -> dict | None:
    user = find(email)
    ok = _matches(password, user["password"] if user else _NOBODY)  # same work either way: do not reveal who has a login
    if not user or not ok:
        return None
    _c().update_one({"_id": user["_id"]}, {"$set": {"last_login_at": utcnow()}})
    return user


# --------------------------------------------------------------- first start
_setup_code: str | None = None


def setup_required() -> bool:
    return _c().find_one({}, {"_id": 1}) is None


def setup_code() -> str:
    """Printed in the server's log, so only someone who runs the server can create the owner."""
    global _setup_code
    if _setup_code is None:
        _setup_code = secrets.token_hex(4)
    return _setup_code


def first_owner(code: str, name: str, email: str, password: str) -> dict:
    with _setup_lock:
        if not setup_required():
            raise UserError("Munshi is already set up. Sign in instead", 409)
        if not hmac.compare_digest((code or "").strip().lower().encode(), setup_code().encode()):
            raise UserError("The setup code is not correct. It is in the server's log", 403)
        if not 2 <= len((name or "").strip()) <= 80:
            raise UserError("The organisation's name must have 2-80 characters")
        user = create(email, password, "owner")
        rename_organization(name)
        _c().update_one({"_id": user["_id"]}, {"$set": {"last_login_at": utcnow()}})
        return user


# -------------------------------------------------------------------- tokens
def _sign(text: str) -> str:
    return _b64(hmac.new(vault.key_for("sign-in tokens"), text.encode(), hashlib.sha256).digest())


def issue_token(user: dict) -> str:
    now = int(time.time())
    head = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = _b64(json.dumps({"sub": user["_id"], "ver": user["version"], "iat": now, "exp": now + TOKEN_TTL_S}).encode())
    return f"{head}.{body}.{_sign(f'{head}.{body}')}"


def user_for_token(token: str) -> dict | None:
    """The user as they are now: removing someone, or changing their role or password, applies to their next request."""
    try:
        head, body, signature = token.split(".")
        if not hmac.compare_digest(signature.encode(), _sign(f"{head}.{body}").encode()):
            return None
        claims = json.loads(_unb64(body))
    except (ValueError, UnicodeError):
        return None
    if claims.get("exp", 0) <= time.time():
        return None
    user = get(claims.get("sub"))
    return user if user and user["version"] == claims.get("ver") else None
