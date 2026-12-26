import json

from botocore.exceptions import ClientError
from fastapi.testclient import TestClient
from moto import mock_aws

from munshi import connections as conns
from munshi import db as dbmod
from munshi import permissions
from munshi.api.app import create_app

KEY = {"access_key_id": "AKIAIOSFODNN7EXAMPLE", "secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}


def _denied(op):
    def call(_session):
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": f"User: arn:aws:iam::123456789012:user/munshi "
                                     f"is not authorized to perform: {op}"}}, op)
    return call


def _replace(monkeypatch, attr, keys, call):
    probes = [permissions.Probe(p.key, p.label, p.actions, p.feature, p.needed, call(p) if p.key in keys else p.call, p.why)
              for p in getattr(permissions, attr)]
    monkeypatch.setattr(permissions, attr, probes)


@mock_aws
def test_permission_check_all_ok_then_missing(db, monkeypatch):
    monkeypatch.setenv("USE_SERVER_CREDENTIALS", "false")
    dbmod.get_settings.cache_clear()
    # Calls the AWS mock does not implement (they work on real AWS).
    _replace(monkeypatch, "ACCOUNT_PROBES", {"ssm", "cloudtrail_events"}, lambda p: (lambda s: None))  # moto lacks these calls
    _replace(monkeypatch, "PAYER_PROBES", {"ce_forecast", "ce_commitments"}, lambda p: (lambda s: None))
    client = TestClient(create_app())
    assert client.get("/api/permissions").json() == {"status": "never", "has_connections": False}
    assert client.post("/api/permissions/check").status_code == 400  # no connection yet

    assert client.post("/api/connections", json={"name": "sandbox", "type": "access_key", "scan_now": False, **KEY}).status_code == 201
    r = client.post("/api/permissions/check")
    assert r.status_code == 202
    res = client.get("/api/permissions").json()
    assert res["status"] == "done", res
    s = res["summary"]
    assert s["all_ok"] and s["required_ok"] and s["missing_required"] == 0 and s["accounts"] == 1, s
    acct = res["accounts"][0]
    assert acct["reachable"] and acct["account_id"] == "123456789012" and acct["fix"] is None
    assert {c["key"] for c in acct["checks"]} >= {"ec2_instances", "s3", "iam", "rds"}
    assert {c["key"] for c in res["connections"][0]["checks"]} >= {"ce_costs", "sso"}

    # Two permissions removed: one required, one recommended. Fix policy lists exactly those actions.
    _replace(monkeypatch, "ACCOUNT_PROBES", {"rds", "guardduty"}, lambda p: _denied(p.actions[0]))
    client.post("/api/permissions/check")
    res = client.get("/api/permissions").json()
    s = res["summary"]
    assert not s["all_ok"] and not s["required_ok"] and s["missing_required"] == 1 and s["missing_recommended"] == 1
    fix = res["accounts"][0]["fix"]
    assert fix["actions"] == ["guardduty:ListDetectors", "rds:DescribeDBInstances"]
    assert json.loads(fix["policy"])["Statement"][0]["Action"] == fix["actions"]
    assert fix["principal_kind"] == "user" and fix["cli"].startswith("aws iam put-user-policy --user-name ")


def test_probe_classification_and_fix():
    p = permissions.Probe("x", "X", ["s3:ListAllMyBuckets"], "Inventory", "required", _denied("s3:ListAllMyBuckets"))
    assert permissions.run_probe(p, None)["status"] == "missing"

    def scp(_):
        raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "... with an explicit deny in a service control policy"}}, "op")
    out = permissions.run_probe(permissions.Probe("x", "X", ["a:b"], "F", "required", scp), None)
    assert out["status"] == "missing" and "Service Control Policy" in out["hint"]
    assert permissions.fix_for("arn:aws:sts::1:assumed-role/MunshiReadOnly/munshi-scan", [out]) is None  # SCP: no role fix

    def throttled(_):
        raise ClientError({"Error": {"Code": "Throttling", "Message": "Rate exceeded"}}, "op")
    assert permissions.run_probe(permissions.Probe("x", "X", ["a:b"], "F", "required", throttled), None)["status"] == "error"

    def none_found(_):
        raise ClientError({"Error": {"Code": "NoSuchEntity", "Message": "no password policy"}}, "op")
    assert permissions.run_probe(permissions.Probe("x", "X", ["a:b"], "F", "required", none_found), None)["status"] == "ok"

    fix = permissions.fix_for("arn:aws:sts::111122223333:assumed-role/MunshiReadOnly/munshi-scan",
                              [{"status": "missing", "actions": ["apigateway:GET"], "hint": None},
                               {"status": "missing", "actions": ["eks:ListClusters"], "hint": None}])
    assert fix["principal_kind"] == "role" and fix["principal_name"] == "MunshiReadOnly"
    assert "--role-name MunshiReadOnly" in fix["cli"]
    stmts = json.loads(fix["policy"])["Statement"]
    assert stmts[0]["Action"] == ["eks:ListClusters"] and stmts[1]["Resource"][0].endswith("/restapis")


@mock_aws
def test_unreachable_member_gets_access_steps(db, monkeypatch):
    from munshi.connections import utcnow  # noqa: F401

    conn = {"_id": "c1", "name": "org", "type": "access_key", "organization": True, "account_id": "123456789012",
            "member_role_name": "MunshiReadOnly", "principal_arn": "arn:aws:iam::123456789012:user/munshi"}

    def boom(c, account_id):
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "not authorized to perform: sts:AssumeRole"}}, "AssumeRole")
    monkeypatch.setattr(conns, "session_for", boom)
    out = permissions._check_account(conn, {"_id": "222233334444", "name": "dev"}, own_billing=True)
    assert not out["reachable"] and out["principal_arn"] == "arn:aws:iam::222233334444:role/MunshiReadOnly"
    assert all(c["status"] == "skipped" for c in out["checks"])
    assert any("MunshiReadOnly" in step for step in out["access_fix"])
    assert any("user/munshi" in step for step in out["access_fix"])
