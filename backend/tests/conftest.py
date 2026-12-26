import os

import mongomock
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

os.environ.update(
    {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_SESSION_TOKEN": "testing",
        "AWS_DEFAULT_REGION": "us-east-1",
        "MUNSHI_DB_BACKEND": "mongomock",
        "ASSUME_ROLES": "false",
        "USE_SERVER_CREDENTIALS": "true",
        "SCAN_REGIONS": "us-east-1",
        # Tests only talk to moto. Without this, botocore asks macOS for system proxy settings on every client (slow).
        "NO_PROXY": "*",
        "no_proxy": "*",
    }
)

from munshi import db as dbmod
from munshi import users
from munshi.api import auth, signin
from munshi.config import reset_settings

PASSWORD = "Correct-horse-battery!"
LOCAL = "local@munshi.test"
_authenticate = auth.authenticate


@pytest.fixture()
def real_sign_in(monkeypatch):
    """Without this, a request with no Authorization header counts as the owner LOCAL (tests only; see below)."""
    monkeypatch.setattr(auth, "authenticate", _authenticate)


@pytest.fixture(autouse=True)
def _signed_in_as_owner(monkeypatch):
    def authenticate(request):
        try:
            return _authenticate(request)
        except HTTPException:
            if "authorization" in request.headers:
                raise
            return auth.User("local", LOCAL, "owner")

    monkeypatch.setattr(auth, "authenticate", authenticate)
    monkeypatch.setattr(users, "_HASH_ROUNDS", 1000)
    monkeypatch.setattr(users, "_setup_code", None)
    signin._failures.clear()


@pytest.fixture()
def db():
    reset_settings()
    client = mongomock.MongoClient(tz_aware=True)
    dbmod.set_client(client)
    client["munshi"][users.USERS].insert_one({"_id": "local", "email": LOCAL, "role": "owner", "password": "a$b", "version": 1})
    yield client["munshi"]
    dbmod.set_client(None)
    reset_settings()


@pytest.fixture()
def api(db):
    from munshi.api.app import create_app

    return TestClient(create_app())


def sign_in(email, role):
    """Headers of a signed-in user, who is created if needed."""
    user = users.find(email) or users.create(email, PASSWORD, role)
    return {"Authorization": f"Bearer {users.issue_token(user)}"}
