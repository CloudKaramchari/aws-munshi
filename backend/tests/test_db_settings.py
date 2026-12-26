"""Database settings: only without MONGODB_URI, owners only, and the password never leaves the file."""
import json
import stat

import mongomock
import pytest
from pymongo import errors

from munshi import db_settings, users

from .conftest import sign_in

URI = "mongodb+srv://munshi:p%40ssw0rd-SECRET@cluster0.example.mongodb.net/?retryWrites=true"


@pytest.fixture()
def local(api, db, tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text("# keep me\nOTHER=1\nMONGODB_URI=mongodb://old\n")
    restarts, target = [], mongomock.MongoClient(tz_aware=True)
    monkeypatch.setattr(db_settings, "_file", env)
    monkeypatch.setattr(db_settings, "restart_soon", lambda: restarts.append(1))
    monkeypatch.setattr(db_settings, "_client", lambda uri: target)
    monkeypatch.setattr(target, "close", lambda: None)
    monkeypatch.setattr(target.admin, "command", lambda *a: {"ok": 1}, raising=False)
    owner = sign_in("a@x.io", "owner")
    return api, db, owner, env, target, restarts


def test_save_keeps_the_password_private(local):
    api, db, owner, env, _, restarts = local
    body = {"connection_string": URI, "name": "munshi"}
    assert api.post("/api/settings/database/test", json=body, headers=owner).json()["ok"] is True
    assert "MONGODB_URI=mongodb://old" in env.read_text() and not restarts  # testing saves nothing
    assert api.put("/api/settings/database", json=body, headers=owner).json() == {"restarting": True}
    assert restarts == [1]
    text = env.read_text()
    assert text.startswith("# keep me\nOTHER=1\n") and text.count("MONGODB_URI") == 1
    saved = db_settings.read_file(env)
    assert saved["MONGODB_URI"] == URI and saved["MUNSHI_STORAGE"] == "mongodb"
    assert stat.S_IMODE(env.stat().st_mode) == 0o600
    out = api.get("/api/settings/database", headers=owner)
    assert out.json()["saved"]["host"] == "cluster0.example.mongodb.net" and out.json()["saved"]["username"] == "munshi"
    log = json.dumps(list(db["audit_log"].find()), default=str)
    assert "Changed the database" in log and "SECRET" not in log + out.text

    # An empty connection string keeps the saved one; memory keeps it for later.
    api.put("/api/settings/database", json={"name": "other"}, headers=owner)
    api.put("/api/settings/database", json={"storage": "memory"}, headers=owner)
    saved = db_settings.read_file(env)
    assert saved["MONGODB_URI"] == URI and saved["MUNSHI_DB_NAME"] == "other" and saved["MUNSHI_STORAGE"] == "memory"


@pytest.mark.parametrize("exc,expected", [
    (errors.OperationFailure("bad auth", 8000), "username or password"),
    (errors.OperationFailure("not authorized", 13), "Read and write"),
    (errors.ServerSelectionTimeoutError("timed out"), "Network Access"),
    (errors.InvalidURI(f"cannot parse {URI} p@ssw0rd-SECRET"), "InvalidURI"),
])
def test_failures_are_explained_and_not_saved(local, monkeypatch, exc, expected):
    api, _, owner, env, _, restarts = local
    before = env.read_text()

    def boom(uri):
        raise exc
    monkeypatch.setattr(db_settings, "_client", boom)
    r = api.put("/api/settings/database", json={"connection_string": URI}, headers=owner)
    assert r.status_code == 400 and expected in r.json()["detail"] and "SECRET" not in r.text
    assert env.read_text() == before and not restarts


@pytest.mark.parametrize("body", [
    {"connection_string": "postgres://x"}, {"connection_string": "mongodb+srv://u:<db_password>@h"},
    {"connection_string": 'mongodb://h/"\nEVIL=1'}, {"connection_string": URI, "name": "a b"}, {"connection_string": URI, "name": "x" * 39},
    {"storage": "mysql"},
])
def test_bad_input(local, body):
    api, _, owner, env, _, _ = local
    assert api.put("/api/settings/database", json=body, headers=owner).status_code == 400
    assert "EVIL" not in env.read_text()


def test_only_owners_and_only_when_not_set_by_the_server(local, monkeypatch):
    api, _, owner, *_ = local
    admin = sign_in("admin@x.io", "admin")
    assert api.put("/api/settings/database", json={"storage": "memory"}, headers=admin).status_code == 403
    assert api.get("/api/settings/database", headers=admin).json() == {"editable": False}
    monkeypatch.setattr(db_settings, "_file", None)
    assert api.put("/api/settings/database", json={"storage": "memory"}, headers=owner).status_code == 404


def test_login_and_organisation_move_to_an_empty_database(local):
    _, db, _, _, target, _ = local
    users.rename_organization("Acme")
    user = users.find("a@x.io")
    for _ in range(2):
        db_settings.save("mongodb", URI, "munshi", user["_id"])
    assert [u["_id"] for u in target["munshi"][users.USERS].find()] == [user["_id"]]
    assert target["munshi"]["meta"].find_one({"_id": "organization"})["name"] == "Acme"
