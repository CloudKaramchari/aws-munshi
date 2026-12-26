"""End-to-end scan against moto-mocked AWS, persisted to mongomock."""

import boto3
import pytest
from moto import mock_aws

from munshi import db as dbmod
from munshi.scanner import dispatch_scan, run_job, start_scan_run


def _seed_aws():
    ec2 = boto3.client("ec2", region_name="us-east-1")
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    sg = ec2.create_security_group(GroupName="open-ssh", Description="bad", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg, IpPermissions=[{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
    )
    ami = ec2.describe_images()["Images"][0]["ImageId"]
    ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1, InstanceType="m4.large", SecurityGroupIds=[sg],
                      TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "web-1"}]}])
    ec2.create_volume(AvailabilityZone="us-east-1a", Size=100, VolumeType="gp2")
    ec2.allocate_address(Domain="vpc")

    iam = boto3.client("iam")
    iam.create_user(UserName="alice")
    iam.create_login_profile(UserName="alice", Password="Sup3r-secret-pass!")
    pol = iam.create_policy(PolicyName="AdministratorAccess", PolicyDocument='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}')
    iam.attach_user_policy(UserName="alice", PolicyArn=pol["Policy"]["Arn"])
    iam.create_access_key(UserName="alice")
    # bob: admin only through a group; ci-bot: admin through an inline policy, two keys
    iam.create_group(GroupName="Admins")
    iam.attach_group_policy(GroupName="Admins", PolicyArn=pol["Policy"]["Arn"])
    iam.create_user(UserName="bob", Tags=[{"Key": "Owner", "Value": "platform"}])
    iam.add_user_to_group(GroupName="Admins", UserName="bob")
    iam.create_user(UserName="ci-bot")
    iam.put_user_policy(UserName="ci-bot", PolicyName="deploy-all",
                        PolicyDocument='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}')
    iam.create_access_key(UserName="ci-bot")
    iam.create_access_key(UserName="ci-bot")

    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="munshi-test-bucket")


def _rules(db):
    return {f["rule_id"] for f in db[dbmod.FINDINGS].find({"status": "open"})}


@mock_aws
def test_full_scan_inline(db):
    _seed_aws()
    scan_id = dispatch_scan(db, trigger="test")

    run = db[dbmod.SCANS].find_one({"_id": scan_id})
    assert run["jobs_total"] == 2  # global + us-east-1
    assert run["jobs_done"] == 2
    assert run["status"].startswith("completed"), run

    types = {r["resource_type"] for r in db[dbmod.RESOURCES].find({"status": "active"})}
    for expected in ["AWS::EC2::Instance", "AWS::EC2::Volume", "AWS::EC2::EIP", "AWS::EC2::SecurityGroup",
                     "AWS::IAM::User", "AWS::S3::Bucket", "AWS::Account::Settings", "AWS::Region::Settings"]:
        assert expected in types, expected

    rules = _rules(db)
    for expected in ["SG_OPEN_ADMIN", "EBS_UNATTACHED", "EIP_UNASSOCIATED", "IAM_USER_NO_MFA", "IAM_USER_ADMIN",
                     "ROOT_MFA_DISABLED", "EC2_IMDSV1", "EC2_PREVIOUS_GEN", "MISSING_REQUIRED_TAGS"]:
        assert expected in rules, (expected, rules)

    vol = db[dbmod.FINDINGS].find_one({"rule_id": "EBS_UNATTACHED"})
    assert vol["est_monthly_savings"] == 10.0  # 100 GiB gp2


@mock_aws
def test_reconciliation_marks_deleted_and_resolves(db):
    _seed_aws()
    first = dispatch_scan(db, trigger="test")
    vol = db[dbmod.RESOURCES].find_one({"resource_type": "AWS::EC2::Volume", "state": "available"})
    boto3.client("ec2", region_name="us-east-1").delete_volume(VolumeId=vol["resource_id"])

    second = dispatch_scan(db, trigger="test")
    assert first != second
    assert db[dbmod.RESOURCES].find_one({"_id": vol["_id"]})["status"] == "deleted"
    f = db[dbmod.FINDINGS].find_one({"rule_id": "EBS_UNATTACHED", "resource_key": vol["_id"]})
    assert f["status"] == "resolved"


@mock_aws
def test_suppressed_findings_stay_suppressed(db):
    _seed_aws()
    dispatch_scan(db, trigger="test")
    f = db[dbmod.FINDINGS].find_one({"rule_id": "SG_OPEN_ADMIN"})
    db[dbmod.FINDINGS].update_one({"_id": f["_id"]}, {"$set": {"status": "suppressed", "suppression": {"reason": "bastion"}}})
    dispatch_scan(db, trigger="test")
    assert db[dbmod.FINDINGS].find_one({"_id": f["_id"]})["status"] == "suppressed"


@mock_aws
def test_failed_collector_does_not_delete(db, monkeypatch):
    _seed_aws()
    dispatch_scan(db, trigger="test")
    before = db[dbmod.RESOURCES].count_documents({"resource_type": "AWS::EC2::Instance", "status": "active"})
    assert before == 1

    from munshi.collectors import REGISTRY

    col = next(c for c in REGISTRY if c.name == "ec2_instances")

    def boom(ctx):
        raise RuntimeError("AccessDenied simulation")

    idx = REGISTRY.index(col)
    REGISTRY[idx] = type(col)(col.name, col.scope, col.types, boom)
    try:
        scan_id = start_scan_run(db, "test")
        db[dbmod.SCANS].update_one({"_id": scan_id}, {"$set": {"jobs_total": 1}})
        run_job(db, {"scan_id": scan_id, "account_id": "123456789012", "scope": "us-east-1"})
    finally:
        REGISTRY[idx] = col
    assert db[dbmod.RESOURCES].count_documents({"resource_type": "AWS::EC2::Instance", "status": "active"}) == 1
    run = db[dbmod.SCANS].find_one({"_id": scan_id})
    assert run["status"] == "completed_with_errors"
    assert any(e["collector"] == "ec2_instances" for e in run["errors"])


@mock_aws
def test_iam_user_inventory(db):
    _seed_aws()
    dispatch_scan(db, trigger="test")
    users = {u["resource_id"]: u for u in db[dbmod.RESOURCES].find({"resource_type": "AWS::IAM::User"})}
    assert set(users) == {"alice", "bob", "ci-bot"}

    alice = users["alice"]["config"]
    assert alice["console_access"] is True and alice["mfa_active"] is False
    assert alice["admin_via"] == ["policy:AdministratorAccess"]
    assert len(alice["access_keys"]) == 1 and alice["access_keys"][0]["id"].startswith("AKIA")
    assert {"admin", "no_mfa", "direct_policies", "no_owner"} <= set(alice["flags"])

    bob = users["bob"]
    assert bob["config"]["groups"] == ["Admins"]
    assert bob["config"]["admin_via"] == ["group:Admins/AdministratorAccess"]
    assert "no_owner" not in bob["config"]["flags"] and bob["tags"]["Owner"] == "platform"

    bot = users["ci-bot"]["config"]
    assert bot["admin_via"] == ["inline:deploy-all"]
    assert bot["active_key_count"] == 2 and "multiple_keys" in bot["flags"]

    rules = {(f["resource_id"], f["rule_id"]) for f in db[dbmod.FINDINGS].find({"resource_type": "AWS::IAM::User"})}
    assert ("bob", "IAM_USER_ADMIN") in rules and ("ci-bot", "IAM_USER_MULTIPLE_KEYS") in rules
    assert ("alice", "IAM_USER_NO_MFA") in rules
    admin_alice = db[dbmod.FINDINGS].find_one({"resource_id": "alice", "rule_id": "IAM_USER_ADMIN"})
    assert admin_alice["severity"] == "high"  # admin + console without MFA + active key

    from fastapi.testclient import TestClient

    from munshi.api.app import create_app

    client = TestClient(create_app())
    summary = client.get("/api/identity/summary").json()
    assert summary["users"] == 3 and summary["flags"]["admin"] == 3 and summary["active_keys"] == 3
    assert summary["root_accounts"][0]["account_id"] == "123456789012"
    assert client.get("/api/identity/users", params={"flag": "admin,no_mfa"}).json()["total"] == 1
    assert client.get("/api/identity/users", params={"q": "Admins"}).json()["items"][0]["user_name"] == "bob"
    assert len(client.get("/api/identity/users.csv").text.strip().splitlines()) == 4


TRUST_GITHUB_ANY = """{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":
"arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity",
"Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"}}}]}"""
TRUST_GITHUB_PINNED = TRUST_GITHUB_ANY.replace('"sts.amazonaws.com"}', '"sts.amazonaws.com"},"StringLike":{"token.actions.githubusercontent.com:sub":"repo:acme/app:*"}')
TRUST_VENDOR = """{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::999988887777:root"},"Action":"sts:AssumeRole"}]}"""
TRUST_LAMBDA = """{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}"""


@mock_aws
def test_iam_roles_and_identity_center(db):
    iam = boto3.client("iam")
    admin = iam.create_policy(PolicyName="AdministratorAccess",
                              PolicyDocument='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}')["Policy"]["Arn"]
    iam.create_role(RoleName="gha-deploy", AssumeRolePolicyDocument=TRUST_GITHUB_ANY)
    iam.attach_role_policy(RoleName="gha-deploy", PolicyArn=admin)
    iam.create_role(RoleName="gha-pinned", AssumeRolePolicyDocument=TRUST_GITHUB_PINNED)
    iam.create_role(RoleName="vendor-audit", AssumeRolePolicyDocument=TRUST_VENDOR)
    iam.create_role(RoleName="fn-exec", AssumeRolePolicyDocument=TRUST_LAMBDA)

    sso = boto3.client("sso-admin", region_name="us-east-1")
    inst = sso.list_instances()["Instances"][0]
    arn, store = inst["InstanceArn"], inst["IdentityStoreId"]
    ids = boto3.client("identitystore", region_name="us-east-1")
    asha = ids.create_user(IdentityStoreId=store, UserName="asha", DisplayName="Asha R", Name={"GivenName": "Asha", "FamilyName": "R"},
                           Emails=[{"Value": "asha@acme.io", "Primary": True}])["UserId"]
    ravi = ids.create_user(IdentityStoreId=store, UserName="ravi", DisplayName="Ravi K", Name={"GivenName": "Ravi", "FamilyName": "K"})["UserId"]
    grp = ids.create_group(IdentityStoreId=store, DisplayName="PlatformAdmins")["GroupId"]
    ids.create_group_membership(IdentityStoreId=store, GroupId=grp, MemberId={"UserId": asha})
    ps_admin = sso.create_permission_set(InstanceArn=arn, Name="AdministratorAccess", SessionDuration="PT12H")["PermissionSet"]["PermissionSetArn"]
    sso.attach_managed_policy_to_permission_set(InstanceArn=arn, PermissionSetArn=ps_admin, ManagedPolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")
    ps_ro = sso.create_permission_set(InstanceArn=arn, Name="ReadOnly", SessionDuration="PT4H")["PermissionSet"]["PermissionSetArn"]
    sso.create_account_assignment(InstanceArn=arn, TargetId="123456789012", TargetType="AWS_ACCOUNT", PermissionSetArn=ps_admin,
                                  PrincipalType="GROUP", PrincipalId=grp)
    sso.create_account_assignment(InstanceArn=arn, TargetId="123456789012", TargetType="AWS_ACCOUNT", PermissionSetArn=ps_ro,
                                  PrincipalType="USER", PrincipalId=ravi)

    dispatch_scan(db, trigger="test")
    res = db[dbmod.RESOURCES]
    roles = {r["resource_id"]: r["config"] for r in res.find({"resource_type": "AWS::IAM::Role", "status": "active"})}
    assert roles["gha-deploy"]["role_kind"] == "federated"
    assert roles["gha-deploy"]["oidc_unrestricted"] == ["token.actions.githubusercontent.com"]
    assert {"admin", "oidc_unrestricted", "no_boundary_admin"} <= set(roles["gha-deploy"]["flags"])
    assert roles["gha-pinned"]["oidc_unrestricted"] == []
    assert roles["vendor-audit"]["external_accounts"] == ["999988887777"]
    assert {"external_trust", "no_external_id"} <= set(roles["vendor-audit"]["flags"])
    assert roles["fn-exec"]["role_kind"] == "service" and roles["fn-exec"]["trusted_services"] == ["lambda.amazonaws.com"]

    users = {u["name"]: u["config"] for u in res.find({"resource_type": "AWS::SSO::User", "status": "active"})}
    assert users["asha"]["is_admin"] and users["asha"]["groups"] == ["PlatformAdmins"]
    assert users["asha"]["assignments"][0]["via"] == "group:PlatformAdmins"
    assert users["asha"]["email"] == "asha@acme.io"
    assert users["ravi"]["permission_sets"] == ["ReadOnly"] and "direct_assignment" in users["ravi"]["flags"]
    psets = {p["name"]: p["config"] for p in res.find({"resource_type": "AWS::SSO::PermissionSet", "status": "active"})}
    assert psets["AdministratorAccess"]["is_admin"] and "long_session" in psets["AdministratorAccess"]["flags"]
    assert res.count_documents({"resource_type": "AWS::SSO::Group", "status": "active"}) == 1

    rules = _rules(db)
    for expected in ["IAM_ROLE_OIDC_UNRESTRICTED", "IAM_ROLE_EXTERNAL_TRUST", "IAM_ROLE_NO_EXTERNAL_ID",
                     "SSO_USER_ADMIN", "SSO_DIRECT_ASSIGNMENT", "SSO_LONG_SESSION"]:
        assert expected in rules, (expected, rules)
    oidc = db[dbmod.FINDINGS].find_one({"rule_id": "IAM_ROLE_OIDC_UNRESTRICTED"})
    assert oidc["resource_name"] == "gha-deploy" if "resource_name" in oidc else True


def test_identity_center_skipped_in_member_account(monkeypatch):
    """A member account sees the Organization's instance but may not read it: no error, nothing collected."""
    from botocore.exceptions import ClientError

    from munshi.collectors import ScanContext
    from munshi.collectors import global_services as gs

    calls = []

    class FakeSSO:
        def list_instances(self):
            return {"Instances": [{"InstanceArn": "arn:aws:sso:::instance/ssoins-1", "IdentityStoreId": "d-1",
                                   "OwnerAccountId": "111111111111"}]}

        def list_permission_sets(self, **kw):
            calls.append(kw)
            raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "not authorized"}}, "ListPermissionSets")

    ctx = ScanContext(session=None, account_id="222222222222", region="global")
    monkeypatch.setattr(ScanContext, "client", lambda self, service, region=None: FakeSSO())
    monkeypatch.setattr(gs, "_find_sso_instance", lambda c: (FakeSSO().list_instances()["Instances"][0], "us-east-1"))
    assert list(gs.collect_identity_center(ctx)) == []
    assert len(calls) == 1  # one cheap probe, then stop

    # Any other failure is still reported.
    FakeSSO.list_permission_sets = lambda self, **kw: (_ for _ in ()).throw(
        ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow down"}}, "ListPermissionSets"))
    with pytest.raises(ClientError):
        list(gs.collect_identity_center(ctx))


@mock_aws
def test_scan_checklist(db, monkeypatch):
    import datetime as _dt

    from fastapi.testclient import TestClient

    from munshi.api.app import create_app
    from munshi.collectors import REGISTRY

    _seed_aws()
    col = next(c for c in REGISTRY if c.name == "ec2_instances")
    idx = REGISTRY.index(col)
    REGISTRY[idx] = type(col)(col.name, col.scope, col.types, lambda ctx: (_ for _ in ()).throw(RuntimeError("AccessDenied simulation")))
    try:
        scan_id = dispatch_scan(db, trigger="test")
    finally:
        REGISTRY[idx] = col

    client = TestClient(create_app())
    assert client.get("/api/scans/nope/checklist").status_code == 404
    cl = client.get("/api/scans/latest/checklist").json()
    assert cl["scan"]["id"] == scan_id
    acct = cl["accounts"][0]
    assert acct["account_id"] == "123456789012" and acct["status"] == "partial"
    assert acct["regions"] == ["us-east-1"] and acct["errors"] == 1
    scopes = {s["scope"]: s for s in acct["scopes"]}
    assert list(scopes) == ["global", "us-east-1"]
    assert scopes["global"]["status"] == "done"
    assert len(scopes["global"]["collectors"]) == scopes["global"]["collectors_expected"] == len(cl["collectors"]["global"])
    region = scopes["us-east-1"]
    assert region["status"] == "partial" and region["resources"] > 0
    failed = [c for c in region["collectors"] if c["status"] == "error"]
    assert [c["name"] for c in failed] == ["ec2_instances"] and "AccessDenied simulation" in failed[0]["error"]
    ok = {c["name"]: c for c in region["collectors"] if c["status"] == "ok"}
    assert ok["ebs_volumes"]["resources"] >= 1
    assert cl["summary"]["jobs"] == {"done": 1, "partial": 1} and cl["summary"]["collectors"]["error"] == 1

    # A job queued but never picked up stays "pending"; one running for too long is reported as "stalled".
    now = _dt.datetime.now(_dt.UTC)
    db[dbmod.SCAN_JOBS].insert_many([
        {"_id": f"{scan_id}#222222222222#global", "scan_id": scan_id, "account_id": "222222222222", "scope": "global", "status": "pending"},
        {"_id": f"{scan_id}#333333333333#global", "scan_id": scan_id, "account_id": "333333333333", "scope": "global",
         "status": "running", "started_at": now - _dt.timedelta(hours=1)},
    ])
    cl = client.get(f"/api/scans/{scan_id}/checklist").json()
    status = {a["account_id"]: a["status"] for a in cl["accounts"]}
    assert status == {"123456789012": "partial", "222222222222": "pending", "333333333333": "stalled"}
    assert [a["account_id"] for a in cl["accounts"]][0] == "333333333333"  # worst first


@mock_aws
def test_failed_job_recorded_in_checklist(db):
    scan_id = start_scan_run(db, "test")
    db[dbmod.SCANS].update_one({"_id": scan_id}, {"$set": {"jobs_total": 1}})
    run_job(db, {"scan_id": scan_id, "account_id": "444444444444", "scope": "global", "connection_id": "gone"})
    job = db[dbmod.SCAN_JOBS].find_one({"_id": f"{scan_id}#444444444444#global"})
    assert job["status"] == "failed" and "no longer exists" in job["error"] and job["attempts"] == 1


@mock_aws
def test_stop_scan(db):
    from fastapi.testclient import TestClient

    from munshi.api.app import create_app
    from munshi.collectors import REGISTRY
    from munshi.scanner import cancel_scan

    _seed_aws()
    first = dispatch_scan(db, trigger="test")  # a normal scan, to have data on record
    active_before = db[dbmod.RESOURCES].count_documents({"status": "active"})

    # Second scan: an admin presses "Stop" while the global scope's IAM collector is running.
    col = next(c for c in REGISTRY if c.name == "iam")
    idx = REGISTRY.index(col)

    def stop_midway(ctx):
        cancel_scan(db, ctx.scan_id, "admin@acme.io")
        return list(col.fn(ctx))

    REGISTRY[idx] = type(col)(col.name, col.scope, col.types, stop_midway)
    try:
        second = dispatch_scan(db, trigger="test")
    finally:
        REGISTRY[idx] = col

    run = db[dbmod.SCANS].find_one({"_id": second})
    assert run["status"] == "cancelled" and run["cancelled_by"] == "admin@acme.io" and run["finished_at"]
    job = db[dbmod.SCAN_JOBS].find_one({"scan_id": second, "scope": "global"})
    assert job["status"] == "cancelled" and "nothing from it was saved" in job["error"]
    # Regional jobs were never queued, and nothing was marked deleted by the half-finished scope.
    assert db[dbmod.SCAN_JOBS].count_documents({"scan_id": second}) == 1
    assert db[dbmod.RESOURCES].count_documents({"status": "active"}) == active_before

    # A job delivered after the stop (e.g. still in SQS) does nothing.
    from munshi.scanner import run_job as rj
    assert rj(db, {"scan_id": second, "account_id": "123456789012", "scope": "us-east-1"}) == {"cancelled": True}
    assert db[dbmod.SCAN_JOBS].find_one({"_id": f"{second}#123456789012#us-east-1"})["status"] == "cancelled"
    assert db[dbmod.SCANS].find_one({"_id": second})["status"] == "cancelled"  # never flipped to completed

    client = TestClient(create_app())
    assert client.post("/api/scans/nope/cancel").status_code == 404
    assert client.post(f"/api/scans/{first}/cancel").status_code == 409  # already finished
    cl = client.get(f"/api/scans/{second}/checklist").json()
    assert cl["accounts"][0]["status"] == "cancelled"

    # Running scan stopped through the API frees the slot for a new scan.
    third = start_scan_run(db, "manual")
    r = client.post(f"/api/scans/{third}/cancel")
    assert r.status_code == 200 and r.json()["status"] == "cancelled"
    assert client.post("/api/scans", json={}).status_code == 202


@mock_aws
def test_resume_scan(db):
    from fastapi.testclient import TestClient

    from munshi.api.app import create_app
    from munshi.collectors import REGISTRY
    from munshi.scanner import cancel_scan, run_job

    _seed_aws()
    col = next(c for c in REGISTRY if c.name == "iam")
    idx = REGISTRY.index(col)

    def stop_midway(ctx):
        cancel_scan(db, ctx.scan_id, "admin@acme.io")
        return list(col.fn(ctx))

    REGISTRY[idx] = type(col)(col.name, col.scope, col.types, stop_midway)
    try:
        scan = dispatch_scan(db, trigger="test")
    finally:
        REGISTRY[idx] = col
    assert db[dbmod.SCANS].find_one({"_id": scan})["status"] == "cancelled"

    client = TestClient(create_app())
    assert client.post("/api/scans/nope/resume").status_code == 404
    r = client.post(f"/api/scans/{scan}/resume")
    assert r.status_code == 202 and r.json()["jobs_resumed"] == 1
    run = db[dbmod.SCANS].find_one({"_id": scan})
    # The stopped global job ran again, queued its regions, and the scan completed under the same id.
    assert run["status"] in ("completed", "completed_with_errors") and run["resumed_by"] and run["generation"] == 1
    assert run["jobs_done"] == run["jobs_total"] == db[dbmod.SCAN_JOBS].count_documents({"scan_id": scan})
    assert not db[dbmod.SCAN_JOBS].find_one({"scan_id": scan, "status": {"$ne": "done"}})
    assert db[dbmod.RESOURCES].count_documents({"status": "active"}) > 0
    assert client.post(f"/api/scans/{scan}/resume").status_code == 409  # not stopped any more

    # A copy of the old attempt delivered late does not touch the resumed job's record.
    before = db[dbmod.SCAN_JOBS].find_one({"scan_id": scan, "scope": "global"})
    assert run_job(db, {"scan_id": scan, "account_id": before["account_id"], "scope": "global"}) == {"cancelled": True}
    assert db[dbmod.SCAN_JOBS].find_one({"_id": before["_id"]})["status"] == "done"

    # Only the latest scan can be resumed: an older stopped scan is refused once a newer one exists.
    db[dbmod.SCANS].update_one({"_id": scan}, {"$set": {"status": "cancelled"}})
    db[dbmod.SCAN_JOBS].update_one({"_id": before["_id"]}, {"$set": {"status": "cancelled"}})
    start_scan_run(db, "manual")
    r = client.post(f"/api/scans/{scan}/resume")
    assert r.status_code == 409 and "newer scan" in r.json()["detail"]
