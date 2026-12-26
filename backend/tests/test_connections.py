"""Connections added from the dashboard: validation, secrets handling, scanning through them."""
import boto3
import pytest
from fastapi.testclient import TestClient
from moto import mock_aws

from munshi import connections as conns
from munshi import credstore
from munshi import db as dbmod
from munshi.api.app import create_app
from munshi.config import reset_settings

KEY = {"access_key_id": "AKIAIOSFODNN7EXAMPLE", "secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}


def test_validation_errors():
    with pytest.raises(conns.ConnectionError_):
        conns.validate({"type": "role", "name": "x", "role_arn": "not-an-arn"})
    with pytest.raises(conns.ConnectionError_):
        conns.validate({"type": "access_key", "name": "x", "access_key_id": "bad", "secret_access_key": "y"})
    with pytest.raises(conns.ConnectionError_):
        conns.validate({"type": "role", "name": "", "role_arn": "arn:aws:iam::123456789012:role/R"})
    ok = conns.validate({"type": "role", "name": "prod", "role_arn": "arn:aws:iam::123456789012:role/MunshiReadOnly"})
    assert ok["account_id"] == "123456789012"


@mock_aws
def test_access_key_connection_api_flow(db, monkeypatch):
    monkeypatch.setenv("USE_SERVER_CREDENTIALS", "false")
    reset_settings()
    boto3.client("ec2", region_name="us-east-1").create_volume(AvailabilityZone="us-east-1a", Size=10)
    client = TestClient(create_app())

    # Scanning without a connection is refused in demo mode
    assert client.post("/api/scans", json={}).status_code == 400

    test = client.post("/api/connections/test", json={"name": "sandbox", "type": "access_key", **KEY}).json()
    assert test["ok"] and test["account_id"] == "123456789012"

    r = client.post("/api/connections", json={"name": "sandbox", "type": "access_key", "regions": ["us-east-1"], **KEY})
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["scan_started"] is True
    conn = body["connection"]
    assert conn["access_key_id"] == "AKIA…MPLE"
    assert "secret_access_key" not in str(body)

    # Secret lives only in the credential store, never in the connection document
    raw = db[conns.CONNECTIONS].find_one({"_id": conn["id"]})
    assert "secret_access_key" not in raw
    assert credstore.get(conn["id"])["secret_access_key"] == KEY["secret_access_key"]

    # Background scan ran through the connection (TestClient runs background tasks)
    scans = client.get("/api/scans").json()
    assert scans[0]["status"].startswith("completed"), scans[0]
    vols = client.get("/api/inventory", params={"resource_type": "AWS::EC2::Volume"}).json()
    assert vols["total"] == 1
    assert db[dbmod.ACCOUNTS].find_one({"_id": "123456789012"})["connection_id"] == conn["id"]
    assert set(db[dbmod.RESOURCES].distinct("region")) <= {"global", "us-east-1"}  # region allow-list respected

    listed = client.get("/api/connections").json()
    assert len(listed) == 1 and "secret" not in str(listed).lower().replace("has_external_id", "")
    assert client.post(f"/api/connections/{conn['id']}/test").json()["ok"]

    assert client.delete(f"/api/connections/{conn['id']}", params={"purge": "true"}).json()["purged_documents"] > 0
    assert credstore.get(conn["id"]) is None
    assert client.get("/api/connections").json() == []


@mock_aws
def test_role_connection_and_scan(db):
    iam = boto3.client("iam")
    role = iam.create_role(RoleName="MunshiReadOnly", AssumeRolePolicyDocument="{}")["Role"]["Arn"]
    conn, result = conns.create({"name": "prod", "type": "role", "role_arn": role, "external_id": "abc123abc123abc123",
                                 "regions": ["us-east-1"]}, "tester")
    assert result["ok"] and conn["account_id"] == "123456789012"

    from munshi.scanner import dispatch_scan

    scan_id = dispatch_scan(db, connection_ids=[conn["_id"]])
    run = db[dbmod.SCANS].find_one({"_id": scan_id})
    assert run["jobs_total"] == 2 and run["status"].startswith("completed"), run
    assert db[dbmod.RESOURCES].count_documents({"resource_type": "AWS::IAM::Role"}) >= 1


def test_setup_info_has_template():
    info = conns.setup_info()
    assert len(info["external_id"]) > 32 and info["external_id"] == conns.setup_info()["external_id"]
    assert info["external_id"] in info["template"]
    assert "SecurityAudit" in info["template"]


def test_region_validation():
    assert conns.clean_regions([" us-east-1", "us-east-1"], ["EU-WEST-1"]) == (["us-east-1"], ["eu-west-1"])
    with pytest.raises(conns.ConnectionError_):
        conns.clean_regions([], ["useast1"])
    with pytest.raises(conns.ConnectionError_):  # nothing left to scan
        conns.clean_regions(["us-east-1"], ["us-east-1"])
    doc = conns.validate({"type": "role", "name": "p", "role_arn": "arn:aws:iam::123456789012:role/R",
                          "excluded_regions": ["ap-south-1"]})
    assert doc["regions"] == [] and doc["excluded_regions"] == ["ap-south-1"]


@mock_aws
def test_region_opt_out_skips_and_purges(db, monkeypatch):
    monkeypatch.setenv("USE_SERVER_CREDENTIALS", "false")
    reset_settings()
    for region in ("us-east-1", "eu-west-1"):
        boto3.client("ec2", region_name=region).create_volume(AvailabilityZone=f"{region}a", Size=10)
    client = TestClient(create_app())
    r = client.post("/api/connections", json={"name": "sb", "type": "access_key", "regions": ["us-east-1", "eu-west-1"], **KEY})
    conn_id = r.json()["connection"]["id"]
    scopes = lambda: set(db[dbmod.RESOURCES].distinct("scan_scope"))
    assert scopes() == {"global", "us-east-1", "eu-west-1"}
    global_before = db[dbmod.RESOURCES].count_documents({"scan_scope": "global"})

    assert client.put(f"/api/connections/{conn_id}/regions", json={"excluded_regions": ["bogus"]}).status_code == 400
    assert client.put("/api/connections/nope/regions", json={}).status_code == 404

    r = client.put(f"/api/connections/{conn_id}/regions",
                   json={"regions": ["us-east-1", "eu-west-1"], "excluded_regions": ["eu-west-1"], "purge": True})
    assert r.status_code == 200, r.text
    assert r.json()["connection"]["excluded_regions"] == ["eu-west-1"] and r.json()["purged"]["resources"] >= 1
    assert scopes() == {"global", "us-east-1"}
    assert db[dbmod.RESOURCES].count_documents({"scan_scope": "global"}) == global_before  # account-wide data kept
    assert db[dbmod.FINDINGS].count_documents({"scan_scope": "eu-west-1"}) == 0
    assert db[dbmod.ACCOUNTS].find_one({"_id": "123456789012"})["regions"] == ["us-east-1"]

    # The next scan never visits the opted-out region.
    assert client.post(f"/api/connections/{conn_id}/scan").status_code == 202
    run = client.get("/api/scans").json()[0]
    assert run["jobs_total"] == 2 and run["status"].startswith("completed"), run
    assert scopes() == {"global", "us-east-1"}


@mock_aws
def test_enabled_regions_respects_env_opt_out(db, monkeypatch):
    from munshi.config import reset_settings
    from munshi.scanner import enabled_regions

    monkeypatch.setenv("SCAN_REGIONS", "")
    monkeypatch.setenv("EXCLUDE_REGIONS", "us-west-1,eu-north-1")
    reset_settings()
    regions = enabled_regions(boto3.Session(region_name="us-east-1"), exclude=["ap-south-1"])
    assert "us-east-1" in regions and not {"us-west-1", "eu-north-1", "ap-south-1"} & set(regions)
    reset_settings()
