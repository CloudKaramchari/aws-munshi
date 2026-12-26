"""IAM audits: schedule, snapshot, privileged activity, follow-up and closing."""
import datetime as dt
import io
import json

import boto3
import pytest
from fastapi.testclient import TestClient
from moto import mock_aws

from munshi import aws_activity as aa
from munshi import connections, iam_audit, scanner
from munshi import db as dbmod
from munshi.api.app import create_app

from .conftest import sign_in
from .test_aws_activity import FakeSession, ct

ACCT = "123456789012"
OPTS = {"name": "Quarterly IAM review", "account_ids": [], "activity_days": 30, "due_days": 7, "remind_days": 2, "owner": "local@munshi.test"}
UTC = dt.UTC


def policy(action):
    return json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": action, "Resource": "*"}]})


def identity(name):
    return {"type": "IAMUser", "userName": name, "accountId": ACCT, "arn": f"arn:aws:iam::{ACCT}:user/{name}"}


class Session:
    """moto for IAM, canned events for CloudTrail."""

    def __init__(self, events, calls):
        self.real, self.fake = boto3.Session(region_name="us-east-1"), FakeSession({"us-east-1": events}, calls)

    def client(self, service, region_name=None, config=None):
        return self.fake.client(service, region_name, config) if service == "cloudtrail" else self.real.client(service, region_name=region_name)


@pytest.fixture()
def org(db, monkeypatch):
    with mock_aws():
        iam = boto3.client("iam")
        for name in ("root-admin", "custom-admin", "group-admin", "power", "normal"):
            iam.create_user(UserName=name)
        # Policies are matched by name, so moto needs no AWS-managed ones.
        custom = iam.create_policy(PolicyName="ops-everything", PolicyDocument=policy("*"))["Policy"]["Arn"]
        limited = iam.create_policy(PolicyName="ops-limited", PolicyDocument=policy("ec2:Describe*"))["Policy"]["Arn"]
        iam.put_user_policy(UserName="root-admin", PolicyName="all", PolicyDocument=policy("*"))
        iam.attach_user_policy(UserName="custom-admin", PolicyArn=custom)
        iam.create_group(GroupName="ops")
        iam.attach_group_policy(GroupName="ops", PolicyArn=custom)
        iam.add_user_to_group(GroupName="ops", UserName="group-admin")
        iam.attach_user_policy(UserName="normal", PolicyArn=limited)
        power = iam.create_policy(PolicyName="PowerUserAccess", PolicyDocument=policy("s3:*"))["Policy"]["Arn"]
        iam.attach_user_policy(UserName="power", PolicyArn=power)
        now = dt.datetime.now(UTC)
        events = [ct("e1", "CreateUser", "iam.amazonaws.com", identity("root-admin"), when=now - dt.timedelta(days=1)),
                  ct("e2", "StopLogging", "cloudtrail.amazonaws.com", identity("custom-admin"), when=now - dt.timedelta(days=25)),
                  ct("e3", "CreateTags", "ec2.amazonaws.com", identity("normal"), when=now - dt.timedelta(days=1)),
                  ct("e4", "CreateTags", "ec2.amazonaws.com", identity("power"), when=now - dt.timedelta(days=60))]
        calls = []
        db[connections.CONNECTIONS].insert_one({"_id": "c1", "name": "acme", "type": "role", "enabled": True, "account_id": ACCT})
        db[dbmod.ACCOUNTS].insert_one({"_id": ACCT, "name": "prod", "connection_id": "c1"})
        monkeypatch.setattr(connections, "session_for", lambda conn, acct: Session(events, calls))
        monkeypatch.setattr(scanner, "enabled_regions", lambda s, allow=None, exclude=None: ["us-east-1"])
        yield db, TestClient(create_app()), calls


def start(api, **extra):
    r = api.post("/api/iam-audits", json={**OPTS, **extra})
    assert r.status_code == 202, r.text
    return r.json()["id"]


def kinds(db):
    return [n["kind"] for n in db[iam_audit.NOTIFICATIONS].find().sort("at", 1)]


def test_audit_from_start_to_close(org):
    db, api, _ = org
    aid = start(api)
    audit = api.get(f"/api/iam-audits/{aid}").json()
    assert audit["status"] == "in_review", audit
    assert audit["warnings"] == [] and audit["accounts"][0]["source"] == "live"
    users = {u["user_name"]: u for u in api.get(f"/api/iam-audits/{aid}/users").json()["items"]}
    # Admin through an inline policy, a custom managed policy, and a group with one.
    assert {n: u["category"] for n, u in users.items()} == {
        "root-admin": "admin", "custom-admin": "admin", "group-admin": "admin", "power": "privileged", "normal": "normal"}
    assert users["custom-admin"]["admin_via"] == ["policy:ops-everything"]
    # The event from day 25 is found although a first sync normally reads 14 days; day 60 and normal users are out.
    assert users["custom-admin"]["activity"]["risky"] == 1 and users["root-admin"]["activity"]["events"] == 1
    assert users["power"]["activity"]["events"] == 0 and users["normal"]["activity"] is None
    events = api.get(f"/api/iam-audits/{aid}/activity").json()
    assert {e["event_name"] for e in events["items"]} == {"CreateUser", "StopLogging"}
    assert api.get(f"/api/iam-audits/{aid}/activity", params={"user_id": users["root-admin"]["id"]}).json()["total"] == 1
    assert kinds(db) == ["started", "ready"]
    bell = api.get("/api/notifications").json()
    assert bell["unread"] == 2 and bell["items"][0]["link"] == f"/audits/{aid}"
    api.post("/api/notifications/read", json={})
    assert api.get("/api/notifications").json()["unread"] == 0

    def decide(name, decision, **kw):
        return api.patch(f"/api/iam-audits/{aid}/users", json={"user_id": users[name]["id"], "decision": decision, **kw})

    assert api.post(f"/api/iam-audits/{aid}/close", json={"note": "all fine"}).status_code == 400  # nothing reviewed
    for n in ("root-admin", "group-admin", "power"):
        assert decide(n, "keep").status_code == 200
    assert decide("custom-admin", "maybe").status_code == 400
    decide("custom-admin", "remove", note="Left the team")
    r = api.post(f"/api/iam-audits/{aid}/close", json={})
    assert r.status_code == 400 and "not finished" in r.json()["detail"]
    decide("custom-admin", "remove", note="Left the team", done=True)
    assert api.post(f"/api/iam-audits/{aid}/close", json={}).json()["status"] == "closed"
    assert decide("normal", "keep").status_code == 400  # closed audits do not change
    assert kinds(db)[-1] == "closed"

    elevated = api.get(f"/api/iam-audits/{aid}/users/export.csv", params={"group": "elevated"}).text
    normal = api.get(f"/api/iam-audits/{aid}/users/export.csv", params={"group": "normal"}).text
    assert "custom-admin" in elevated and "Left the team" in elevated and "ops-limited" not in elevated
    assert "ops-limited" in normal and "custom-admin" not in normal
    assert "StopLogging" in api.get(f"/api/iam-audits/{aid}/activity/export.csv").text
    from openpyxl import load_workbook

    wb = load_workbook(io.BytesIO(api.get(f"/api/iam-audits/{aid}/export.xlsx").content))
    assert wb.sheetnames == ["Summary", "Admin & privileged", "Normal users", "Privileged activity"]
    assert [wb[s].max_row for s in wb.sheetnames[1:]] == [5, 2, 3]


def test_unreachable_account_is_reported_not_hidden(org, monkeypatch):
    db, api, _ = org

    def boom(conn, acct):
        raise RuntimeError("not trusted")
    monkeypatch.setattr(connections, "session_for", boom)
    failed = api.get(f"/api/iam-audits/{start(api)}").json()
    assert failed["status"] == "failed" and "not trusted" in failed["error"] and kinds(db) == ["started", "failed"]
    # With users from an earlier scan the audit runs, and says so.
    db[dbmod.RESOURCES].insert_one({"_id": "u", "resource_type": "AWS::IAM::User", "status": "active", "account_id": ACCT, "arn": "u",
                                    "resource_id": "old", "config": {"flags": ["admin"]}})
    audit = api.get(f"/api/iam-audits/{start(api)}").json()
    assert audit["status"] == "in_review" and audit["accounts"][0]["source"] == "last_scan"
    assert any("could not be read live" in w for w in audit["warnings"]) and any("activity is missing" in w for w in audit["warnings"])


def test_truncated_activity_is_a_warning(org, monkeypatch):
    _, api, _ = org
    monkeypatch.setattr(aa, "_lookup", lambda c, s, e, cap: ([ct("n1", "CreateUser", "iam.amazonaws.com", identity("root-admin"), when=e)], True))
    warnings = api.get(f"/api/iam-audits/{start(api)}").json()["warnings"]
    assert len(warnings) == 1 and "complete only from" in warnings[0]


def test_schedule_runs_once_and_reminds_until_closed(org, monkeypatch):
    db, api, _ = org
    body = {**OPTS, "frequency": "monthly", "day": 1, "time": "09:00", "timezone": "Asia/Kolkata"}
    s = api.post("/api/iam-audits/schedules", json=body)
    assert s.status_code == 201, s.text
    assert iam_audit.tick(db) == 0
    db[iam_audit.SCHEDULES].update_one({}, {"$set": {"next_run_at": dt.datetime.now(UTC) - dt.timedelta(days=70)}})
    assert iam_audit.tick(db) == 1 and iam_audit.tick(db) == 0  # two missed dates, one run
    audit = db[iam_audit.AUDITS].find_one()
    assert audit["trigger"] == "schedule" and audit["status"] == "in_review"

    real = iam_audit.utcnow()
    seen = len(kinds(db))
    for days, expected in ((1, []), (2.1, ["reminder"]), (3, []), (7.1, ["reminder", "overdue"]), (7.5, []), (8.2, ["overdue"])):
        monkeypatch.setattr(iam_audit, "utcnow", lambda d=days: real + dt.timedelta(days=d))
        db[iam_audit.SCHEDULES].update_many({}, {"$set": {"enabled": False}})
        iam_audit.tick(db)
        new = kinds(db)[seen:]
        seen += len(new)
        assert new == expected[-1:], (days, new)


@pytest.mark.parametrize("timing,after,expected", [
    ({"frequency": "weekly", "weekday": 0}, "2026-12-25T00:00", "2026-12-28T03:30"),
    ({"frequency": "monthly", "day": 25}, "2026-12-25T03:29", "2026-12-25T03:30"),
    ({"frequency": "monthly", "day": 25}, "2026-12-25T03:30", "2027-01-25T03:30"),
    ({"frequency": "quarterly", "day": 1}, "2027-01-02T00:00", "2027-04-01T03:30"),
    ({"frequency": "once", "run_date": "2026-12-26"}, "2026-12-25T00:00", "2026-12-26T03:30"),
    ({"frequency": "once", "run_date": "2026-12-20"}, "2026-12-25T00:00", None),
])
def test_next_run(timing, after, expected):
    s = iam_audit.clean_timing({**timing, "time": "09:00", "timezone": "Asia/Kolkata"})
    got = iam_audit.next_run(s, dt.datetime.fromisoformat(after).replace(tzinfo=UTC))
    assert got == (dt.datetime.fromisoformat(expected).replace(tzinfo=UTC) if expected else None)


def test_dst_keeps_local_hour():
    s = iam_audit.clean_timing({"frequency": "weekly", "weekday": 0, "time": "09:00", "timezone": "America/New_York"})
    assert iam_audit.next_run(s, dt.datetime(2026, 3, 3, tzinfo=UTC)).hour == 13  # after the clocks change
    assert iam_audit.next_run(s, dt.datetime(2026, 2, 24, tzinfo=UTC)).hour == 14


def test_roles(api):
    """Viewers can read but not act; owners of an audit must be admins; only the people concerned are notified."""
    a, v = sign_in("a@x.io", "owner"), sign_in("v@x.io", "viewer")
    body = {"name": "Review"}
    assert api.post("/api/iam-audits", json=body, headers=v).status_code == 403
    assert api.post("/api/iam-audits", json={**body, "owner": "v@x.io"}, headers=a).status_code == 400
    r = api.post("/api/iam-audits", json=body, headers=a)
    assert r.status_code == 202 and r.json()["owner"] == "a@x.io"
    assert api.get(f"/api/iam-audits/{r.json()['id']}", headers=v).status_code == 200
    unread = lambda h: api.get("/api/notifications", headers=h).json()["unread"]
    assert unread(a) == 2 and unread(v) == 0
