"""AWS activity (CloudTrail event history): parsing, risk flags, incremental sync, API."""
import datetime as dt
import json

from fastapi.testclient import TestClient

from munshi import aws_activity as aa
from munshi import db as dbmod

NOW = dt.datetime(2026, 12, 20, 10, 0, tzinfo=dt.UTC)


def ct(event_id, name, source, identity, *, params=None, error=None, extra=None, ua="aws-cli/2.15 Python/3.11", ip="203.0.113.9",
       response=None, when=NOW, resources=None, region="us-east-1", account="111111111111", console=False):
    body = {"eventName": name, "eventSource": source, "userIdentity": identity, "sourceIPAddress": ip, "userAgent": ua,
            "awsRegion": region, "recipientAccountId": account, "requestParameters": params, "responseElements": response,
            "additionalEventData": extra or {}, "eventType": "AwsApiCall", "managementEvent": True}
    if error:
        body["errorCode"], body["errorMessage"] = error, "User is not authorized"
    if console:
        body["sessionCredentialFromConsole"] = "true"
    return {"EventId": event_id, "EventName": name, "EventSource": source, "EventTime": when, "ReadOnly": "false",
            "Username": identity.get("userName"), "Resources": resources or [], "CloudTrailEvent": json.dumps(body)}


USER = {"type": "IAMUser", "userName": "dev.malhotra", "arn": "arn:aws:iam::111111111111:user/dev.malhotra", "accountId": "111111111111"}
SSO = {"type": "AssumedRole", "arn": "arn:aws:sts::111111111111:assumed-role/AWSReservedSSO_AdministratorAccess_0123456789abcdef/priya@acme.io",
       "accountId": "111111111111", "sessionContext": {"sessionIssuer": {"userName": "AWSReservedSSO_AdministratorAccess_0123456789abcdef"},
                                                       "attributes": {"mfaAuthenticated": "false"}}}
ROOT = {"type": "Root", "arn": "arn:aws:iam::111111111111:root", "accountId": "111111111111"}
CI = {"type": "AssumedRole", "arn": "arn:aws:sts::111111111111:assumed-role/github-deploy/GitHubActions", "accountId": "111111111111",
      "sessionContext": {"sessionIssuer": {"userName": "github-deploy"}}}


def test_normalise_names_people_and_flags_risk():
    sso = aa.normalise(ct("e1", "StopLogging", "cloudtrail.amazonaws.com", SSO, console=True, ua="console.amazonaws.com"), "111111111111", "us-east-1")
    assert sso["actor"] == "priya@acme.io" and sso["actor_type"] == "SSOUser" and sso["actor_detail"] == "SSO · AdministratorAccess"
    assert sso["via"] == "Console" and sso["mfa"] is False and sso["risk"] == "critical" and sso["action"] == "Stop logging"

    root = aa.normalise(ct("e2", "ConsoleLogin", "signin.amazonaws.com", ROOT, extra={"MFAUsed": "No"}, response={"ConsoleLogin": "Success"}), "1", "us-east-1")
    assert root["actor"] == "root" and {f["kind"] for f in root["flags"]} == {"root", "mfa"} and root["risk"] == "high"

    sg = aa.normalise(ct("e3", "AuthorizeSecurityGroupIngress", "ec2.amazonaws.com", CI, ua="APN/1.0 HashiCorp/1.0 Terraform/1.7.0",
                         params={"groupId": "sg-1", "ipPermissions": {"items": [{"ipProtocol": "tcp", "fromPort": 22, "toPort": 22,
                                                                                  "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}), "1", "us-east-1")
    assert sg["actor"] == "github-deploy (GitHubActions)" and sg["via"] == "Terraform"
    assert sg["risk"] == "high" and "SSH (22)" in sg["flags"][0]["text"]

    admin = aa.normalise(ct("e4", "AttachUserPolicy", "iam.amazonaws.com", USER, params={"userName": "x", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}), "1", "us-east-1")
    assert admin["risk"] == "high" and admin["flags"][0]["kind"] == "admin"

    denied = aa.normalise(ct("e5", "DeleteBucket", "s3.amazonaws.com", USER, error="AccessDenied"), "1", "us-east-1")
    assert denied["outcome"] == "failure" and denied["risk"] == "low"   # refused: not a deletion

    key = aa.normalise(ct("e6", "CreateAccessKey", "iam.amazonaws.com", USER,
                          response={"accessKey": {"accessKeyId": "AKIA1", "secretAccessKey": "SHOULD-NOT-STORE", "status": "Active", "userName": "x"}}), "1", "us-east-1")
    assert "SHOULD-NOT-STORE" not in json.dumps(key, default=str) and key["risk"] == "high"

    quiet = aa.normalise(ct("e7", "CreateTags", "ec2.amazonaws.com", USER), "1", "us-east-1")
    assert quiet["risk"] is None and quiet["risk_rank"] == 9


class FakeCT:
    def __init__(self, events, calls):
        self.events, self.calls = events, calls

    def lookup_events(self, **kw):
        self.calls.append(kw)
        assert kw["LookupAttributes"] == [{"AttributeKey": "ReadOnly", "AttributeValue": "false"}]
        rows = [e for e in self.events if kw["StartTime"] <= e["EventTime"] <= kw["EndTime"]]
        start = int(kw.get("NextToken") or 0)
        nxt = start + kw["MaxResults"]
        return {"Events": rows[start:nxt], **({"NextToken": str(nxt)} if nxt < len(rows) else {})}


class FakeSession:
    def __init__(self, by_region, calls):
        self.by_region, self.calls = by_region, calls

    def client(self, service, region_name=None, config=None):
        assert service == "cloudtrail"
        return FakeCT(self.by_region.get(region_name, []), self.calls)


def test_sync_is_incremental_and_api_filters(db, monkeypatch):
    from munshi import connections, scanner

    db[connections.CONNECTIONS].insert_one({"_id": "c1", "name": "acme", "type": "role", "enabled": True, "account_id": "111111111111"})
    db[dbmod.ACCOUNTS].insert_one({"_id": "111111111111", "name": "prod", "connection_id": "c1"})
    now = dt.datetime.now(dt.UTC)
    events = {"us-east-1": [ct(f"u{i}", "CreateTags", "ec2.amazonaws.com", USER, when=now - dt.timedelta(hours=i)) for i in range(120)],
              "eu-west-1": [ct("x1", "StopLogging", "cloudtrail.amazonaws.com", SSO, when=now - dt.timedelta(hours=2), region="eu-west-1")]}
    calls = []
    monkeypatch.setattr(connections, "session_for", lambda conn, acct: FakeSession(events, calls))
    monkeypatch.setattr(scanner, "enabled_regions", lambda s, allow=None, exclude=None: ["eu-west-1", "us-east-1"])

    out = aa.sync(db)
    assert out["new_events"] == 121 and not out["errors"] and db[aa.EVENTS].count_documents({}) == 121
    assert set(out["cursors"]) == {"111111111111:us-east-1", "111111111111:eu-west-1"}
    first_calls = len(calls)
    # Second sync only asks for the time since the last one (minus a small overlap).
    aa.sync(db)
    assert all(c["StartTime"] >= now - aa.OVERLAP - dt.timedelta(minutes=1) for c in calls[first_calls:])
    assert db[aa.EVENTS].count_documents({}) == 121  # no duplicates

    from munshi.api.app import create_app

    api = TestClient(create_app())
    r = api.get("/api/aws-activity", params={"days": 7}).json()
    assert r["overview"]["total"] == 121 and r["overview"]["risky"] == 1 and r["items"][0]["account_name"] == "prod"
    assert all(i["_id"] for i in r["items"])
    risky = api.get("/api/aws-activity", params={"risk": "high+"}).json()
    assert [i["event_name"] for i in risky["items"]] == ["StopLogging"] and risky["items"][0]["actor"] == "priya@acme.io"
    assert api.get("/api/aws-activity", params={"q": "priya", "days": 0}).json()["overview"]["total"] == 1
    # Review = the "why" that CloudTrail does not record.
    rv = api.patch("/api/aws-activity/events/x1", json={"status": "expected", "note": "Planned trail migration, CHG-1042"}).json()
    assert rv["review"]["status"] == "expected" and rv["review"]["note"].startswith("Planned")
    assert api.patch("/api/aws-activity/events/x1", json={"status": "fine"}).status_code == 400
    assert api.get("/api/aws-activity", params={"risk": "high+", "review": "none"}).json()["overview"]["total"] == 0
    csv = api.get("/api/aws-activity/export.csv", params={"risk": "high+"}).text
    assert "StopLogging" in csv and "CHG-1042" in csv


def test_sync_reports_denied_accounts(db, monkeypatch):
    from botocore.exceptions import ClientError

    from munshi import connections, scanner

    db[connections.CONNECTIONS].insert_one({"_id": "c1", "name": "acme", "type": "role", "enabled": True, "account_id": "111111111111"})

    class Denied:
        def client(self, *a, **k):
            class C:
                def lookup_events(self, **kw):
                    raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "no"}}, "LookupEvents")
            return C()

    monkeypatch.setattr(connections, "session_for", lambda conn, acct: Denied())
    monkeypatch.setattr(scanner, "enabled_regions", lambda s, allow=None, exclude=None: ["us-east-1"])
    out = aa.sync(db)
    assert "cloudtrail:LookupEvents" in out["errors"]["111111111111:us-east-1"] and out["new_events"] == 0
