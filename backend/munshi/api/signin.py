"""First-time setup, sign-in and changing one's password. There is no sign-up."""
from __future__ import annotations

import threading
import time
from collections import defaultdict

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from .. import users
from ..audit import client_ip
from ..config import get_settings
from .auth import User, signed_in

router = APIRouter(prefix="/api/auth")

ATTEMPTS, WINDOW_S = 10, 15 * 60
_failures: dict[str, list[float]] = defaultdict(list)
_lock = threading.Lock()


def _limit(key: str) -> None:
    with _lock:
        now = time.time()
        for k in [k for k, times in _failures.items() if now - times[-1] > WINDOW_S]:
            del _failures[k]
        if sum(now - t < WINDOW_S for t in _failures.get(key, [])) >= ATTEMPTS:
            raise HTTPException(429, "Too many failed attempts. Try again in 15 minutes")


def _failed(key: str) -> None:
    with _lock:
        _failures[key] = _failures[key][-ATTEMPTS:] + [time.time()]


class SetupIn(BaseModel):
    # Every field has a default: a "missing field" error would echo the whole body, password included.
    code: str = ""
    organization: str = ""
    email: str = ""
    password: str = ""


class LoginIn(BaseModel):
    email: str = ""
    password: str = ""


class PasswordIn(BaseModel):
    current: str = ""
    new: str = ""


@router.get("/state")
def state():
    return {"setup_required": users.setup_required(), "demo": get_settings().demo}


@router.post("/setup", status_code=201)
def setup(body: SetupIn, request: Request):
    key = f"setup {client_ip(request.scope)}"
    _limit(key)
    try:
        return {"token": users.issue_token(users.first_owner(body.code, body.organization, body.email, body.password))}
    except users.UserError as exc:
        if exc.status == 403:
            _failed(key)
        raise HTTPException(exc.status, str(exc))


@router.post("/login")
def login(body: LoginIn, request: Request):
    key = f"{body.email.strip().lower()[:200]} {client_ip(request.scope)}"
    _limit(key)
    user = users.authenticate(body.email, body.password)
    if not user:
        _failed(key)
        raise HTTPException(401, "Incorrect email or password")
    return {"token": users.issue_token(user)}


@router.post("/password")
def change_password(body: PasswordIn, user: User = Depends(signed_in)):
    _limit(user.id)
    try:
        return {"token": users.issue_token(users.change_password(user.id, body.current, body.new))}
    except users.UserError as exc:
        _failed(user.id)
        raise HTTPException(exc.status, str(exc))
