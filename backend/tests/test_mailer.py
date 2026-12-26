"""SMTP settings: the password stays private, unsafe servers are refused, and notifications are emailed."""
import json
import smtplib

import pytest

from munshi import iam_audit, mailer

from .conftest import sign_in

BODY = {"host": "smtp.example.com", "port": 587, "security": "starttls", "username": "bot", "password": "pw-SECRET",
        "from_email": "munshi@example.com", "extra_to": ["Ops@example.com"], "app_url": "https://munshi.example.com"}


class FakeServer:
    def __init__(self, box, fail=None):
        self.box, self.fail = box, fail

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def login(self, user, password):
        if self.fail:
            raise self.fail
        self.box.append(("login", user, password))

    def send_message(self, msg):
        self.box.append((msg["To"], msg["Subject"], msg.get_content()))


@pytest.fixture()
def mail(api, db, monkeypatch):
    box = []
    monkeypatch.setattr(mailer, "_connect", lambda cfg: FakeServer(box))
    monkeypatch.setattr(mailer, "_address", lambda host, port: "203.0.113.1")
    monkeypatch.setattr(mailer, "notify", mailer._deliver_safely)  # no thread, so the result can be checked
    return api, db, sign_in("a@x.io", "owner"), box


def test_settings_keep_the_password_private(mail):
    api, db, h, box = mail
    r = api.put("/api/settings/email", json=BODY, headers=h)
    assert r.status_code == 200 and r.json()["has_password"] is True
    out = r.text + api.get("/api/settings/email", headers=h).text
    out += json.dumps([list(db[c].find()) for c in ("meta", "audit_log")], default=str)
    assert "SECRET" not in out and "Changed the email (SMTP) settings" in out
    # The saved password is used when left empty, but only for the same server and username.
    again = {**BODY, "password": None}
    assert api.post("/api/settings/email/test", json={**again, "to": "me@x.io"}, headers=h).json() == {"sent_to": "me@x.io"}
    assert box[0] == ("login", "bot", "pw-SECRET") and box[1][0] == "me@x.io"
    for change in ({"host": "evil.example.net"}, {"username": "other"}, {"port": 25}):
        for method, path in (("PUT", ""), ("POST", "/test")):
            r = api.request(method, f"/api/settings/email{path}", json={**again, **change, "to": "me@x.io"}, headers=h)
            assert r.status_code == 400 and "again" in r.json()["detail"]


@pytest.mark.parametrize("change", [
    {"host": ""}, {"host": "a b"}, {"port": 0}, {"security": "maybe"}, {"from_email": "nope"}, {"from_email": "a@b.io\r\nBcc: x@y.io"},
    {"security": "none"}, {"extra_to": ["bad"]}, {"password": None}, {"app_url": "javascript:alert(1)"}, {"from_name": "a\nb"}])
def test_bad_settings(mail, change):
    api, _, h, _ = mail
    assert api.put("/api/settings/email", json={**BODY, **change}, headers=h).status_code == 400


def test_only_admins(mail):
    api, _, _, _ = mail
    v = sign_in("v@x.io", "viewer")
    assert api.get("/api/settings/email", headers=v).status_code == 403
    assert api.put("/api/settings/email", json=BODY, headers=v).status_code == 403


def test_audit_notifications_are_emailed(mail, monkeypatch):
    api, db, h, box = mail
    api.put("/api/settings/email", json=BODY, headers=h)
    audit = {"_id": "a1", "name": "Review", "owner": "a@x.io", "requested_by": "demo@munshi.dev"}
    iam_audit.notify(db, audit, "started", "info", "Audit started:\r\nBcc: x@y.io", "Text")
    sent = [m for m in box if m[0] != "login"]
    assert [m[0] for m in sent] == ["a@x.io", "ops@example.com"]  # and never the demo login
    assert "\n" not in sent[0][1] and "https://munshi.example.com/audits/a1" in sent[0][2]
    assert mailer.get(db)["last_sent_at"]
    # A mail problem is recorded; the notification itself still exists.
    monkeypatch.setattr(mailer, "_connect", lambda cfg: FakeServer(box, smtplib.SMTPAuthenticationError(535, b"no")))
    iam_audit.notify(db, audit, "ready", "warn", "Ready", "Text")
    assert "username or password" in mailer.get(db)["last_error"]
    assert db[iam_audit.NOTIFICATIONS].count_documents({}) == 2
    # Switched off: nothing is sent.
    api.put("/api/settings/email", json={**BODY, "enabled": False}, headers=h)
    box.clear()
    iam_audit.notify(db, audit, "closed", "good", "Closed", "Text")
    assert box == []


@pytest.mark.parametrize("ip,allowed", [("8.8.8.8", True), ("10.0.0.5", True), ("127.0.0.1", True), ("169.254.169.254", False)])
def test_cloud_metadata_is_refused(monkeypatch, ip, allowed):
    monkeypatch.setattr(mailer.socket, "getaddrinfo", lambda *a, **k: [(0, 0, 0, "", (ip, 587))])
    if allowed:
        assert mailer._address("mail", 587) == ip
    else:
        with pytest.raises(mailer.MailError):
            mailer._address("mail", 587)
