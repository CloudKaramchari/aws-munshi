"""Who is calling, and what they may do. The user is read from the database on every request."""
from __future__ import annotations

from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request

from .. import users


@dataclass
class User:
    id: str
    email: str
    role: str
    must_change_password: bool = False

    @property
    def is_admin(self) -> bool:
        return self.role in ("owner", "admin")

    @property
    def is_owner(self) -> bool:
        return self.role == "owner"


def authenticate(request: Request) -> User:
    header = request.headers.get("authorization", "")
    user = users.user_for_token(header[7:]) if header.lower().startswith("bearer ") else None
    if not user:
        raise HTTPException(401, "Sign in required")
    return User(user["_id"], user["email"], user["role"], bool(user.get("must_change_password")))


def signed_in(request: Request) -> User:
    """Anyone signed in, also with a temporary password: only for /me and changing the password."""
    user = authenticate(request)
    request.state.audit_user = user  # the activity log's "who"
    return user


async def current_user(request: Request, user: User = Depends(signed_in)) -> User:
    if user.must_change_password:
        raise HTTPException(403, "Choose your own password first")
    from .. import audit

    await audit.lookup_target(request)  # name the target before the request changes it
    return user


def require_admin(user: User = Depends(current_user)) -> User:
    if not user.is_admin:
        raise HTTPException(403, "Admin role required")
    return user


def require_owner(user: User = Depends(current_user)) -> User:
    if not user.is_owner:
        raise HTTPException(403, "Owner role required")
    return user
