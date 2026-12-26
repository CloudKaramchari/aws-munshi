"""User activity log: who did what, when, why, and whether it worked; secrets never stored."""
import json
import urllib.parse

from munshi import audit

from .conftest import PASSWORD, sign_in


def _log(db):
    return list(db[audit.AUDIT].find().sort("at", 1))


def test_actions_are_logged_with_who_what_why(api, db):
    owner = sign_in("asha@acme.io", "owner")

    # A secret in the request is hidden; the action is labelled and attributed.
    r = api.post("/api/assistant/models", headers=owner,
                 json={"provider": "openai", "model": "gpt-x", "api_key": "sk-live-SECRET-1234567890"})
    assert r.status_code == 201
    model_id = r.json()["id"]
    # Why: the reason header; the target is named before it is deleted.
    reason = urllib.parse.quote("Key leaked in a screenshot — rotating")
    assert api.delete(f"/api/assistant/models/{model_id}", headers={**owner, "X-Munshi-Reason": reason}).status_code == 200
    # A failed attempt is logged with its error.
    assert api.put("/api/assistant/settings", headers=owner, json={"enabled": "maybe"}).status_code == 422
    assert api.put("/api/assistant/settings", headers=owner, json={"enabled": True}).status_code == 200
    # Reads are not logged; downloads are.
    api.get("/api/accounts", headers=owner)
    api.get("/api/exposure/export.csv", headers=owner)

    rows = _log(db)
    raw = json.dumps(rows, default=str)
    assert "SECRET" not in raw and "sk-live" not in raw
    by_action = {r["action"]: r for r in rows}
    add = by_action["Added an AI model"]
    assert add["actor"] == "asha@acme.io" and add["actor_role"] == "owner" and add["outcome"] == "success"
    assert add["details"]["body"]["api_key"] == "[hidden]" and add["target"] == "gpt-x"
    dele = by_action["Deleted an AI model and its key"]
    assert dele["reason"] == "Key leaked in a screenshot — rotating" and dele["target"]
    toggles = [r for r in rows if r["route"] == "/api/assistant/settings"]
    assert [t["outcome"] for t in toggles] == ["failure", "success"] and toggles[0]["status"] == 422
    assert toggles[1]["summary"] == "Turned on"
    assert "Downloaded the internet-facing asset register (CSV)" in by_action
    assert not any(r["route"] == "/api/accounts" for r in rows)

    # Read it back through the API, with filters.
    out = api.get("/api/activity", headers=owner, params={"days": 0}).json()
    assert out["all_users"] and out["total"] >= 5 and out["items"][0]["at"] >= out["items"][-1]["at"]
    fails = api.get("/api/activity", headers=owner, params={"outcome": "failure", "days": 0}).json()
    assert fails["total"] == 1 and fails["items"][0]["error"]
    found = api.get("/api/activity", headers=owner, params={"q": "screenshot", "days": 0}).json()
    assert found["total"] == 1
    csv = api.get("/api/activity/export.csv", headers=owner, params={"days": 0}).text
    assert "Key leaked in a screenshot" in csv and "SECRET" not in csv


def test_viewers_see_only_their_own_activity(api, db):
    owner, ravi = sign_in("asha@acme.io", "owner"), sign_in("ravi@acme.io", "viewer")
    api.put("/api/assistant/settings", headers=owner, json={"enabled": False})
    api.put("/api/assistant/settings", headers=ravi, json={"enabled": True})  # refused: viewers are not admins
    mine = api.get("/api/activity", headers=ravi, params={"days": 0}).json()
    assert not mine["all_users"] and mine["items"] and {i["actor"] for i in mine["items"]} == {"ravi@acme.io"}
    refused = [i for i in mine["items"] if i["route"] == "/api/assistant/settings"][0]
    assert refused["outcome"] == "failure" and refused["status"] == 403


def test_sign_ins_and_users_are_logged_without_passwords(api, db):
    owner = sign_in("a@acme.io", "owner")
    api.post("/api/auth/login", json={"email": "a@acme.io", "password": "wrong-password!!"})
    api.post("/api/auth/login", json={"email": "a@acme.io", "password": PASSWORD})
    added = api.post("/api/users", json={"email": "b@acme.io"}, headers=owner).json()
    api.delete(f"/api/users/{added['user']['id']}", headers=owner)
    rows = _log(db)
    text = json.dumps(rows, default=str)
    assert PASSWORD not in text and "wrong-password" not in text and added["temporary_password"] not in text
    assert [r["outcome"] for r in rows if r["action"] == "Signed in"] == ["failure", "success"]
    assert next(r for r in rows if r["action"] == "Removed a user")["target"] == "b@acme.io"
    out = api.get("/api/activity", headers=owner, params={"category": "Sign-in", "days": 0}).json()
    assert out["total"] == 2


def test_proxy_headers_count_only_when_trusted(db, monkeypatch):
    from munshi.config import reset_settings

    scope = {"headers": [(b"x-forwarded-for", b"6.6.6.6, 9.9.9.9")], "client": ("1.2.3.4", 5)}
    assert audit.client_ip(scope) == "1.2.3.4"
    monkeypatch.setenv("MUNSHI_TRUST_PROXY", "true")
    reset_settings()
    assert audit.client_ip(scope) == "9.9.9.9"
