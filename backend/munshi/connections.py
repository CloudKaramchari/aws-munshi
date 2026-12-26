"""AWS connections added from the dashboard.

A connection is how Munshi reaches one AWS account (or a whole Organization):

  type = "role"        assume an IAM role (recommended; trust + ExternalId)
  type = "access_key"  an IAM user's access key (quick start / local testing)

With ``organization=True`` the connection points at the management account:
Munshi lists every member account and assumes ``member_role_name`` in each
(the StackSet role), chained from the connection's own session.
"""
from __future__ import annotations

import datetime as dt
import re
import uuid
from typing import Dict, List, Optional, Tuple

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from . import credstore
from . import db as dbmod
from .aws_session import BOTO_CONFIG, assume_role, member_role_arn

CONNECTIONS = "connections"
ROLE_ARN_RE = re.compile(r"^arn:aws[a-z-]*:iam::(\d{12}):role/[\w+=,.@/-]{1,512}$")
ACCESS_KEY_RE = re.compile(r"^(AKIA|ASIA)[A-Z0-9]{16}$")
REGION_RE = re.compile(r"^[a-z]{2}(-gov|-iso[a-z]?)?-[a-z]+-\d{1,2}$")

_base_cache: Dict[Tuple[str, str], boto3.Session] = {}


class ConnectionError_(ValueError):
    pass


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


# ------------------------------------------------------------------ sessions
def base_session(conn: dict) -> boto3.Session:
    """Session for the connection's own account."""
    if conn["type"] == "role":
        return assume_role(conn["role_arn"], "munshi", conn.get("external_id"))
    if conn["type"] == "access_key":
        key = (conn["_id"], str(conn.get("updated_at")))
        if key not in _base_cache:
            secret = credstore.get(conn["_id"]) or {}
            if not secret.get("secret_access_key"):
                raise ConnectionError_("Stored secret access key not found for this connection")
            _base_cache[key] = boto3.Session(
                aws_access_key_id=conn["access_key_id"],
                aws_secret_access_key=secret["secret_access_key"],
                aws_session_token=secret.get("session_token") or None,
            )
        return _base_cache[key]
    raise ConnectionError_(f"Unknown connection type {conn['type']}")


def session_for(conn: dict, account_id: str) -> boto3.Session:
    base = base_session(conn)
    if conn.get("organization") and account_id != conn.get("account_id"):
        return assume_role(member_role_arn(account_id, conn.get("member_role_name")), "munshi-scan",
                           conn.get("member_external_id") or conn.get("external_id"), base=base)
    return base


def accounts_for(conn: dict) -> List[dict]:
    """Accounts this connection covers."""
    own = {"_id": conn["account_id"], "name": conn.get("name") or conn["account_id"], "status": "ACTIVE",
           "source": "connection", "connection_id": conn["_id"]}
    if not conn.get("organization"):
        return [own]
    org = base_session(conn).client("organizations", config=BOTO_CONFIG)
    accounts = []
    for page in org.get_paginator("list_accounts").paginate():
        for acct in page["Accounts"]:
            if acct.get("Status", "ACTIVE") != "ACTIVE":
                continue
            item = {"_id": acct["Id"], "name": acct.get("Name"), "email": acct.get("Email"), "status": "ACTIVE",
                    "source": "organization", "connection_id": conn["_id"], "joined_at": acct.get("JoinedTimestamp")}
            try:
                parents = org.list_parents(ChildId=acct["Id"]).get("Parents", [])
                if parents and parents[0]["Type"] == "ORGANIZATIONAL_UNIT":
                    item["ou"] = org.describe_organizational_unit(OrganizationalUnitId=parents[0]["Id"])["OrganizationalUnit"]["Name"]
                else:
                    item["ou"] = "Root"
            except ClientError:
                pass
            accounts.append(item)
    return accounts or [own]


# ------------------------------------------------------------------- testing
def _probe(name: str, fn, required: bool = True) -> dict:
    try:
        detail = fn()
        return {"check": name, "ok": True, "required": required, "detail": detail}
    except (ClientError, BotoCoreError, ConnectionError_, credstore.CredentialStoreError) as exc:
        msg = exc.response["Error"].get("Message", str(exc)) if isinstance(exc, ClientError) else str(exc)
        code = exc.response["Error"].get("Code") if isinstance(exc, ClientError) else type(exc).__name__
        return {"check": name, "ok": False, "required": required, "detail": f"{code}: {msg}"[:300]}


def test_session(session: boto3.Session, organization: bool = False) -> dict:
    """Probe the permissions Munshi needs. Read-only calls only."""
    identity: dict = {}

    def who():
        identity.update(session.client("sts", config=BOTO_CONFIG).get_caller_identity())
        return identity["Arn"]

    checks = [_probe("Authenticate (sts:GetCallerIdentity)", who)]
    if not checks[0]["ok"]:
        return {"ok": False, "account_id": None, "arn": None, "checks": checks}

    ec2 = session.client("ec2", region_name="us-east-1", config=BOTO_CONFIG)
    checks += [
        _probe("List regions (ec2:DescribeRegions)", lambda: f"{len(ec2.describe_regions()['Regions'])} regions enabled"),
        _probe("Read EC2 (ec2:DescribeInstances)", lambda: f"{sum(len(r['Instances']) for r in ec2.describe_instances(MaxResults=50)['Reservations'])} instances in us-east-1 (sample)"),
        _probe("Read IAM (iam:GetAccountSummary)", lambda: f"{session.client('iam', config=BOTO_CONFIG).get_account_summary()['SummaryMap'].get('Users', 0)} IAM users"),
        _probe("Read S3 (s3:ListAllMyBuckets)", lambda: f"{len(session.client('s3', config=BOTO_CONFIG).list_buckets()['Buckets'])} buckets"),
        _probe("Read RDS (rds:DescribeDBInstances)", lambda: f"{len(session.client('rds', region_name='us-east-1', config=BOTO_CONFIG).describe_db_instances()['DBInstances'])} DB instances in us-east-1"),
    ]

    def ce():
        today = dt.date.today()
        session.client("ce", region_name="us-east-1", config=BOTO_CONFIG).get_cost_and_usage(
            TimePeriod={"Start": (today - dt.timedelta(days=1)).isoformat(), "End": today.isoformat()},
            Granularity="DAILY", Metrics=["UnblendedCost"])
        return "Cost data readable"

    checks.append(_probe("Read costs (ce:GetCostAndUsage)", ce, required=False))
    if organization:
        org = session.client("organizations", config=BOTO_CONFIG)
        checks.append(_probe("List accounts (organizations:ListAccounts)",
                             lambda: f"{sum(len(p['Accounts']) for p in org.get_paginator('list_accounts').paginate())} accounts"))
    ok = all(c["ok"] for c in checks if c["required"])
    return {"ok": ok, "account_id": identity.get("Account"), "arn": identity.get("Arn"), "checks": checks}


# ---------------------------------------------------------------- validation
def clean_regions(regions, excluded) -> Tuple[List[str], List[str]]:
    """Validate the allow-list and the opt-out list. Returns (regions, excluded_regions), sorted and unique."""
    def norm(items, what):
        out = sorted({(r or "").strip().lower() for r in (items or []) if (r or "").strip()})
        bad = [r for r in out if not REGION_RE.match(r)]
        if bad:
            raise ConnectionError_(f"Not an AWS region code in {what}: {', '.join(bad[:5])}")
        return out

    regions, excluded = norm(regions, "regions"), norm(excluded, "excluded regions")
    if regions and not set(regions) - set(excluded):
        raise ConnectionError_("Every selected region is also opted out: nothing would be scanned")
    return regions, excluded


def update_regions(conn_id: str, regions, excluded) -> dict:
    """Change which regions a connection scans (allow-list and/or opt-out list)."""
    regions, excluded = clean_regions(regions, excluded)
    db = dbmod.get_db()
    if not db[CONNECTIONS].find_one({"_id": conn_id}):
        raise ConnectionError_("Connection not found")
    db[CONNECTIONS].update_one({"_id": conn_id}, {"$set": {"regions": regions, "excluded_regions": excluded, "updated_at": utcnow()}})
    return db[CONNECTIONS].find_one({"_id": conn_id})


def purge_unscanned_regions(conn: dict) -> dict:
    """Delete inventory and findings that regional scans collected in regions this connection no longer scans.

    Account-wide data (IAM, S3, account settings: scan scope "global") is kept, because the global scan
    still runs; it would reappear on the next scan anyway. Costs are untouched: billing is not per region scan."""
    db = dbmod.get_db()
    account_ids = {a["_id"] for a in db["accounts"].find({"connection_id": conn["_id"]}, {"_id": 1})}
    account_ids.add(conn["account_id"])
    excluded, allow = conn.get("excluded_regions") or [], conn.get("regions") or []
    if allow:  # everything outside the allow-list (and opted-out regions inside it)
        scope = {"$nin": ["global", *[r for r in allow if r not in excluded]]}
    elif excluded:
        scope = {"$in": excluded}
    else:
        return {"resources": 0, "findings": 0}
    match = {"account_id": {"$in": sorted(account_ids)}, "scan_scope": scope}
    out = {"resources": db[dbmod.RESOURCES].delete_many(match).deleted_count,
           "findings": db[dbmod.FINDINGS].delete_many(match).deleted_count}
    skip = set(excluded)
    for acct in db["accounts"].find({"_id": {"$in": sorted(account_ids)}}, {"regions": 1}):
        kept = [r for r in acct.get("regions") or [] if r not in skip and (not allow or r in allow)]
        db["accounts"].update_one({"_id": acct["_id"]}, {"$set": {"regions": kept}})
    return out


def validate(payload: dict) -> dict:
    ctype = payload.get("type")
    name = (payload.get("name") or "").strip()
    if not name:
        raise ConnectionError_("Give the connection a name")
    regions, excluded = clean_regions(payload.get("regions"), payload.get("excluded_regions"))
    doc = {"name": name[:80], "type": ctype, "regions": regions, "excluded_regions": excluded,
           "organization": bool(payload.get("organization")),
           "member_role_name": (payload.get("member_role_name") or "MunshiReadOnly").strip(),
           "enabled": True}
    if ctype == "role":
        role_arn = (payload.get("role_arn") or "").strip()
        match = ROLE_ARN_RE.match(role_arn)
        if not match:
            raise ConnectionError_("Role ARN must look like arn:aws:iam::123456789012:role/MunshiReadOnly")
        doc.update(role_arn=role_arn, account_id=match.group(1), external_id=_external_id_for(payload))
    elif ctype == "access_key":
        akid = (payload.get("access_key_id") or "").strip()
        if not ACCESS_KEY_RE.match(akid):
            raise ConnectionError_("Access key ID should start with AKIA (or ASIA for temporary keys) and be 20 characters")
        if not (payload.get("secret_access_key") or "").strip():
            raise ConnectionError_("Secret access key is required")
        doc.update(access_key_id=akid)
    else:
        raise ConnectionError_("type must be 'role' or 'access_key'")
    return doc


def _external_id_for(payload: dict) -> Optional[str]:
    return (payload.get("external_id") or "").strip() or None


def session_from_payload(payload: dict) -> boto3.Session:
    if payload["type"] == "role":
        return assume_role(payload["role_arn"].strip(), "munshi-test", _external_id_for(payload))
    return boto3.Session(
        aws_access_key_id=payload["access_key_id"].strip(),
        aws_secret_access_key=payload["secret_access_key"].strip(),
        aws_session_token=(payload.get("session_token") or "").strip() or None,
    )


def create(payload: dict, user: str) -> Tuple[dict, dict]:
    """Validate, test and save. Returns (connection, test_result). Raises on failure."""
    doc = validate(payload)
    try:
        result = test_session(session_from_payload(payload), doc["organization"])
    except (ClientError, BotoCoreError) as exc:
        raise ConnectionError_(f"Could not connect: {exc}") from exc
    if not result["ok"]:
        failed = "; ".join(c["detail"] for c in result["checks"] if not c["ok"] and c["required"])
        raise ConnectionError_(f"Connection test failed: {failed}")
    if result["arn"] and result["arn"].endswith(":root"):
        raise ConnectionError_("Root user access keys are not accepted. Create a dedicated read-only IAM role or user.")
    if doc["type"] == "access_key":
        doc["account_id"] = result["account_id"]

    db = dbmod.get_db()
    existing = db[CONNECTIONS].find_one({"account_id": doc["account_id"], "type": doc["type"]})
    conn_id = existing["_id"] if existing else uuid.uuid4().hex[:12]
    now = utcnow()
    doc.update(_id=conn_id, identity_arn=result["arn"], status="connected", last_tested_at=now,
               last_test=result["checks"], updated_at=now, created_by=user)
    if doc["type"] == "access_key":
        credstore.put(conn_id, {"secret_access_key": payload["secret_access_key"].strip(),
                                "session_token": (payload.get("session_token") or "").strip() or None})
    db[CONNECTIONS].update_one({"_id": conn_id}, {"$set": doc, "$setOnInsert": {"created_at": now}}, upsert=True)
    return db[CONNECTIONS].find_one({"_id": conn_id}), result


def retest(conn: dict) -> dict:
    try:
        result = test_session(base_session(conn), conn.get("organization", False))
    except (ClientError, BotoCoreError, ConnectionError_, credstore.CredentialStoreError) as exc:
        result = {"ok": False, "account_id": None, "arn": None,
                  "checks": [{"check": "Authenticate", "ok": False, "required": True, "detail": str(exc)[:300]}]}
    dbmod.get_db()[CONNECTIONS].update_one(
        {"_id": conn["_id"]},
        {"$set": {"status": "connected" if result["ok"] else "error", "last_tested_at": utcnow(), "last_test": result["checks"]}},
    )
    return result


def remove(conn_id: str) -> None:
    db = dbmod.get_db()
    credstore.delete(conn_id)
    db[CONNECTIONS].delete_one({"_id": conn_id})


def public(conn: dict) -> dict:
    """API-safe view (never includes secrets)."""
    out = {k: v for k, v in conn.items() if k not in ("external_id", "member_external_id")}
    out["has_external_id"] = bool(conn.get("external_id"))
    if conn.get("access_key_id"):
        out["access_key_id"] = conn["access_key_id"][:4] + "…" + conn["access_key_id"][-4:]
    return out


def enabled_connections(db, ids: Optional[List[str]] = None) -> List[dict]:
    query: dict = {"enabled": True}
    if ids:
        query["_id"] = {"$in": list(ids)}
    return list(db[CONNECTIONS].find(query))


# ------------------------------------------------------------------- setup
def hub_principal() -> Optional[dict]:
    """Identity of the Munshi process itself - the principal a member role must trust."""
    try:
        ident = boto3.client("sts", config=BOTO_CONFIG).get_caller_identity()
        return {"account_id": ident["Account"], "arn": ident["Arn"]}
    except Exception:
        return None


def setup_info() -> dict:
    hub = hub_principal()
    from .users import organization

    external_id = organization()["external_id"]
    hub_account = hub["account_id"] if hub else "<YOUR-MUNSHI-ACCOUNT-ID>"
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{hub_account}:root"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"sts:ExternalId": external_id}},
        }],
    }
    return {
        "hub": hub,
        "external_id": external_id,
        "trust_policy": trust,
        "managed_policies": ["arn:aws:iam::aws:policy/SecurityAudit", "arn:aws:iam::aws:policy/job-function/ViewOnlyAccess"],
        "cost_policy_actions": ["ce:GetCostAndUsage", "ce:GetCostForecast", "ce:GetSavingsPlansCoverage",
                                "ce:GetSavingsPlansUtilization", "ce:GetReservationCoverage"],
        "template": role_template(hub_account, external_id),
        "cli": (
            "aws cloudformation deploy --stack-name munshi-readonly-role "
            "--template-file munshi-role.yaml --capabilities CAPABILITY_NAMED_IAM"
        ),
    }


def role_template(hub_account: str, external_id: str) -> str:
    return f"""AWSTemplateFormatVersion: "2010-09-09"
Description: Munshi read-only role (inventory, FinOps, security posture). No data-plane access.
Resources:
  MunshiReadOnly:
    Type: AWS::IAM::Role
    Properties:
      RoleName: MunshiReadOnly
      MaxSessionDuration: 3600
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal:
              AWS: arn:aws:iam::{hub_account}:root
            Action: sts:AssumeRole
            Condition:
              StringEquals:
                sts:ExternalId: "{external_id}"
      ManagedPolicyArns:
        - arn:aws:iam::aws:policy/SecurityAudit
        - arn:aws:iam::aws:policy/job-function/ViewOnlyAccess
      Policies:
        - PolicyName: MunshiCostAndMetrics
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action:
                  - ce:GetCostAndUsage
                  - ce:GetCostForecast
                  - ce:GetSavingsPlansCoverage
                  - ce:GetSavingsPlansUtilization
                  - ce:GetReservationCoverage
                  - cloudwatch:GetMetricData
                  - iam:GenerateCredentialReport
                  - iam:GetCredentialReport
                  - organizations:ListAccounts
                  - organizations:ListParents
                  - organizations:DescribeOrganizationalUnit
                  - ssm:DescribeInstanceInformation
                  - ssm:DescribeInstancePatchStates
                  - acm:ListCertificates
                  - acm:DescribeCertificate
                  - acm:ListTagsForCertificate
                  - cloudfront:ListDistributions
                  - cloudfront:ListTagsForResource
                  - route53:ListHostedZones
                  - route53:ListResourceRecordSets
                Resource: "*"
              - Effect: Allow
                Action: apigateway:GET
                Resource:
                  - arn:aws:apigateway:*::/restapis
                  - arn:aws:apigateway:*::/apis
                  - arn:aws:apigateway:*::/domainnames
              - Effect: Deny
                Action: apigateway:GET
                Resource:
                  - arn:aws:apigateway:*::/apikeys
                  - arn:aws:apigateway:*::/apikeys/*
              - Effect: Deny
                Action:
                  - s3:GetObject*
                  - secretsmanager:GetSecretValue
                  - ssm:GetParameter*
                  - dynamodb:GetItem
                  - dynamodb:Query
                  - dynamodb:Scan
                  - kms:Decrypt
                Resource: "*"
Outputs:
  RoleArn:
    Value: !GetAtt MunshiReadOnly.Arn
  ExternalId:
    Value: "{external_id}"
"""
