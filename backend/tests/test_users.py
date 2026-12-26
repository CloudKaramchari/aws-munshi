"""No sign-up: one owner is created with the setup code, everyone else is added by an admin. Every route checks the caller."""
import json
import re
import time

import pytest
from fastapi.testclient import TestClient

from munshi import credstore, users, vault
from munshi import db as dbmod
from munshi.api.app import create_app, router

from .conftest import PASSWORD, sign_in

SETUP = {"organization": "Acme", "email": "Asha@acme.io", "password": PASSWORD}


@pytest.fixture()
def fresh(db, real_sign_in):
    db[users.USERS].delete_many({})
    return TestClient(create_app())


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def test_first_owner_needs_the_code_and_happens_once(fresh, db):
    assert fresh.get("/api/auth/state").json() == {"setup_required": True, "demo": False}
    assert fresh.post("/api/auth/setup", json={**SETUP, "code": "wrong"}).status_code == 403
    assert fresh.post("/api/auth/setup", json={**SETUP, "code": users.setup_code(), "password": "short"}).status_code == 400
    assert users.setup_required()
    r = fresh.post("/api/auth/setup", json={**SETUP, "code": users.setup_code()})
    assert r.status_code == 201
    me = fresh.get("/api/me", headers=bearer(r.json()["token"])).json()
    assert me["email"] == "asha@acme.io" and me["role"] == "owner" and me["organization"] == "Acme"
    again = {**SETUP, "code": users.setup_code(), "email": "eve@evil.io"}
    assert fresh.post("/api/auth/setup", json=again).status_code == 409 and db[users.USERS].count_documents({}) == 1
    log = json.dumps(list(db["audit_log"].find()), default=str)
    assert "Set up Munshi" in log and PASSWORD not in log


def test_there_is_no_sign_up(fresh):
    for path in ("/api/auth/signup", "/api/auth/register", "/api/workspaces", "/api/auth/verify"):
        assert fresh.post(path, json=SETUP).status_code in (404, 405)


def test_every_route_needs_a_sign_in(fresh):
    checked = 0
    for r in router.routes:
        for method in r.methods:
            assert fresh.request(method, re.sub(r"\{.*?\}", "x", r.path), json={}).status_code == 401, (method, r.path)
            checked += 1
    assert checked > 80


def test_viewers_change_nothing(api, db):
    viewer = sign_in("v@acme.io", "viewer")
    allowed = {"/api/assistant/chat", "/api/assistant/chats/{conversation_id}", "/api/notifications/read"}  # their own chats and bell
    for r in router.routes:
        for method in r.methods - {"GET", "HEAD"}:
            if r.path not in allowed:
                res = api.request(method, re.sub(r"\{.*?\}", "x", r.path), json={}, headers=viewer)
                assert res.status_code in (403, 422), (method, r.path, res.status_code)
    assert api.get("/api/organization", headers=viewer).json()["external_id"] is None


def test_added_user_must_choose_a_password(api, db):
    r = api.post("/api/users", json={"email": "ravi@acme.io", "role": "viewer"})
    temporary = r.json()["temporary_password"]
    assert r.status_code == 201 and temporary not in json.dumps([list(db[c].find()) for c in db.list_collection_names()], default=str)
    assert api.post("/api/users", json={"email": "RAVI@acme.io"}).status_code == 409
    token = api.post("/api/auth/login", json={"email": "ravi@acme.io", "password": temporary}).json()["token"]
    h = bearer(token)
    assert api.get("/api/me", headers=h).json()["must_change_password"] is True
    assert api.get("/api/accounts", headers=h).status_code == 403
    change = {"current": temporary, "new": "My-own-password-1"}
    assert api.post("/api/auth/password", json={**change, "current": "x"}, headers=h).status_code == 400
    assert api.post("/api/auth/password", json={**change, "new": temporary}, headers=h).status_code == 400
    new = api.post("/api/auth/password", json=change, headers=h).json()["token"]
    assert api.get("/api/accounts", headers=bearer(new)).status_code == 200
    assert api.get("/api/accounts", headers=h).status_code == 401  # the old session ended


def test_roles_apply_at_once_and_owners_are_protected(api):
    owner, admin = sign_in("asha@acme.io", "owner"), sign_in("adi@acme.io", "admin")
    ids = {u["email"]: u["id"] for u in api.get("/api/users", headers=admin).json()}
    asha, adi = ids["asha@acme.io"], ids["adi@acme.io"]
    assert api.patch(f"/api/users/{adi}", json={"role": "owner"}, headers=admin).status_code == 403
    assert api.post("/api/users", json={"email": "x@acme.io", "role": "owner"}, headers=admin).status_code == 403
    for method, path, body in (("DELETE", "", None), ("PATCH", "", {"role": "viewer"}), ("POST", "/reset-password", None)):
        assert api.request(method, f"/api/users/{asha}{path}", json=body, headers=admin).status_code == 403
    assert api.patch(f"/api/users/{adi}", json={"role": "viewer"}, headers=owner).status_code == 200
    assert api.post("/api/scans", json={}, headers=admin).status_code == 403  # same session, new role
    assert api.delete(f"/api/users/{adi}", headers=owner).status_code == 200
    assert api.get("/api/accounts", headers=admin).status_code == 401
    assert api.delete("/api/users/local", headers=owner).status_code == 200
    assert api.delete(f"/api/users/{asha}", headers=owner).status_code == 400  # the last owner stays
    assert api.patch(f"/api/users/{asha}", json={"role": "admin"}, headers=owner).status_code == 400


def test_bad_tokens(fresh, monkeypatch):
    good = sign_in("a@acme.io", "owner")["Authorization"][7:]
    head, body, sig = good.split(".")
    assert fresh.get("/api/me", headers=bearer(good)).status_code == 200
    unsigned = users._b64(b'{"alg":"none"}')
    for bad in ("", "x", f"{head}.{body}.", f"{unsigned}.{body}.", f"{unsigned}.{body}.{sig}", good[:-3] + "abc"):
        assert fresh.get("/api/me", headers=bearer(bad)).status_code == 401
    now = time.time()
    monkeypatch.setattr(users.time, "time", lambda: now + users.TOKEN_TTL_S + 5)
    assert fresh.get("/api/me", headers=bearer(good)).status_code == 401


def test_password_guessing_is_limited(fresh, db):
    sign_in("a@acme.io", "owner")
    codes = [fresh.post("/api/auth/login", json={"email": "a@acme.io", "password": "nope"},
                        headers={"X-Forwarded-For": f"10.0.0.{i}"}).status_code for i in range(12)]
    assert codes == [401] * 10 + [429] * 2  # a made-up address does not help
    assert "nope" not in json.dumps(list(db["audit_log"].find()), default=str)


def test_stored_secrets_are_encrypted(db, monkeypatch, tmp_path):
    monkeypatch.setenv("MUNSHI_SECRET_KEY", "a" * 32)
    vault.reset()
    try:
        credstore.put("c1", {"secret_access_key": "TOP-SECRET"})
        assert "TOP-SECRET" not in str(list(db[credstore.SECRETS_COLLECTION].find()))
        assert credstore.get("c1") == {"secret_access_key": "TOP-SECRET"} and credstore.get("none") is None
        monkeypatch.setenv("MUNSHI_SECRET_KEY", "b" * 32)
        vault.reset()
        with pytest.raises(credstore.CredentialStoreError, match="another secret key"):
            credstore.get("c1")
        # With a real database and no key in the environment, a key file is created once and reused.
        monkeypatch.delenv("MUNSHI_SECRET_KEY")
        monkeypatch.setenv("MUNSHI_DATA_DIR", str(tmp_path / "data"))
        monkeypatch.setenv("MUNSHI_DB_BACKEND", "mongodb")
        dbmod.get_settings.cache_clear()
        vault.reset()
        first = vault.key_for("x")
        vault.reset()
        assert vault.key_for("x") == first and (tmp_path / "data" / "secret.key").stat().st_mode & 0o777 == 0o600
    finally:
        monkeypatch.undo()
        dbmod.get_settings.cache_clear()
        vault.reset()
