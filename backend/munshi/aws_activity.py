"""AWS activity: who changed what in your AWS accounts, when, from where, and how risky it was.

Source: CloudTrail event history (cloudtrail:LookupEvents, included in the SecurityAudit policy Munshi's role
already has). Every account has it, free, for the last 90 days, with no trail or S3 bucket to set up.

Munshi copies *write* events (changes, sign-ins; ReadOnly=false) from every account and enabled region into the
database, incrementally: each sync continues from where the last one stopped. Read-only calls (Describe*,
List*, Get*) are not copied: they are most of the volume and rarely answer "who changed this?".

Each event is turned into a readable row: the person behind it (IAM user, SSO user behind an AWSReservedSSO role,
root, or an AWS service), how they did it (console, CLI, SDK, Terraform, AWS service), MFA, source IP, the result
(and error), the resources touched, and risk flags for the events that matter (logging turned off, root use,
admin rights granted, sign-in without MFA, ports opened to the internet...).

CloudTrail records no reason. Reviewers can mark an event as expected or suspicious with a note: that is the "why".
"""
from __future__ import annotations

import datetime as dt
import json
import logging
import os
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, Iterable, List, Optional, Tuple

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from . import db as dbmod

log = logging.getLogger(__name__)

EVENTS = "aws_events"
META_ID = "aws_activity_sync"
STALE_MINUTES = 30
OVERLAP = dt.timedelta(minutes=20)  # CloudTrail can show events up to ~15 minutes late: re-read a little
CT_CONFIG = Config(retries={"max_attempts": 10, "mode": "adaptive"}, connect_timeout=5, read_timeout=30,
                   user_agent_extra="munshi-activity/0.1")
MAX_PARAMS = 4000


def _int_env(name: str, default: int, lo: int, hi: int) -> int:
    try:
        return min(hi, max(lo, int(os.environ.get(name, default))))
    except ValueError:
        return default


def initial_days() -> int:  # first sync: how far back to start (CloudTrail keeps 90 days)
    return _int_env("AWS_ACTIVITY_INITIAL_DAYS", 14, 1, 90)


def max_events_per_region() -> int:  # per account x region per sync; LookupEvents allows 2 calls/second
    return _int_env("AWS_ACTIVITY_MAX_EVENTS", 5000, 50, 50000)


def retention_days() -> int:
    return _int_env("AWS_ACTIVITY_RETENTION_DAYS", 365, 30, 3650)


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _aware(v):
    if isinstance(v, dt.datetime) and v.tzinfo is None:
        return v.replace(tzinfo=dt.timezone.utc)
    return v


def ensure_indexes(db) -> None:
    c = db[EVENTS]
    c.create_index("event_time", expireAfterSeconds=retention_days() * 86400)
    c.create_index([("account_id", 1), ("event_time", -1)])
    c.create_index([("actor", 1), ("event_time", -1)])
    c.create_index([("risk_rank", 1), ("event_time", -1)])
    c.create_index([("event_name", 1), ("event_time", -1)])


# ----------------------------------------------------------------- risk rules
RISK_LEVELS = ["critical", "high", "medium", "low"]
_RANK = {lvl: i for i, lvl in enumerate(RISK_LEVELS)}
_RANK[None] = 9

LOGGING_OFF = {
    "StopLogging": "CloudTrail logging was stopped",
    "DeleteTrail": "A CloudTrail trail was deleted",
    "UpdateTrail": "A CloudTrail trail was changed",
    "PutEventSelectors": "What CloudTrail records was changed",
    "DeleteFlowLogs": "VPC flow logs were deleted",
    "DeleteDetector": "GuardDuty was turned off",
    "DisassociateFromMasterAccount": "GuardDuty member left its administrator",
    "StopMonitoringMembers": "GuardDuty monitoring of members was stopped",
    "DisableSecurityHub": "Security Hub was turned off",
    "StopConfigurationRecorder": "AWS Config recording was stopped",
    "DeleteConfigurationRecorder": "AWS Config recorder was deleted",
    "DeleteDeliveryChannel": "AWS Config delivery was deleted",
    "DisableOrganizationAdminAccount": "A delegated security administrator was removed",
}
CRITICAL_OTHER = {
    "LeaveOrganization": "The account left the AWS Organization",
    "DeleteOrganization": "The AWS Organization was deleted",
    "ScheduleKeyDeletion": "A KMS key was scheduled for deletion (data encrypted with it becomes unreadable)",
}
IAM_HIGH = {
    "CreateAccessKey": "A new access key was created",
    "CreateUser": "A new IAM user was created",
    "CreateLoginProfile": "Console password added to an IAM user",
    "UpdateLoginProfile": "An IAM user's console password was changed",
    "DeactivateMFADevice": "MFA was removed from a user",
    "DeleteVirtualMFADevice": "An MFA device was deleted",
    "UpdateAssumeRolePolicy": "Who can assume a role was changed",
    "CreateSAMLProvider": "A new SAML identity provider was added",
    "CreateOpenIDConnectProvider": "A new OIDC identity provider was added",
    "PutRolePermissionsBoundary": None, "DeleteRolePermissionsBoundary": "A permissions boundary was removed",
    "DeleteUserPermissionsBoundary": "A permissions boundary was removed",
    "DisableKey": "A KMS key was disabled",
    "DeleteAccountPasswordPolicy": "The account password policy was deleted",
    "CreatePolicyVersion": "A managed policy got a new version",
    "SetDefaultPolicyVersion": "A managed policy's active version was changed",
}
POLICY_ATTACH = {"AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy", "PutUserPolicy", "PutRolePolicy", "PutGroupPolicy",
                 "AddUserToGroup", "CreatePermissionSet", "AttachManagedPolicyToPermissionSet", "PutInlinePolicyToPermissionSet",
                 "CreateAccountAssignment"}
PUBLIC_DATA = {
    "PutBucketPolicy": "An S3 bucket policy was changed",
    "PutBucketAcl": "An S3 bucket ACL was changed",
    "DeleteBucketPolicy": None,
    "DeletePublicAccessBlock": "S3 Block Public Access was removed",
    "DeleteAccountPublicAccessBlock": "Account-wide S3 Block Public Access was removed",
    "ModifySnapshotAttribute": "EBS snapshot sharing was changed",
    "ModifyDBSnapshotAttribute": "RDS snapshot sharing was changed",
    "ModifyImageAttribute": "AMI sharing was changed",
    "PutKeyPolicy": "A KMS key policy was changed",
    "SetRepositoryPolicy": "An ECR repository policy was changed",
    "AddPermission": "A resource policy grant was added",
}
DESTRUCTIVE = re.compile(r"^(Delete(Bucket|DBInstance|DBCluster|Table|FileSystem|Volume|Snapshot|DBSnapshot|Stack|Cluster|Function|Repository|"
                         r"Secret|LoadBalancer|NatGateway|Vpc|Subnet|HostedZone|Backup.*|RecoveryPoint)|TerminateInstances|"
                         r"DeregisterImage|ScheduleKeyDeletion)$")
DENIED = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "Client.UnauthorizedOperation", "UnauthorizedAccess",
          "AuthorizationError", "Forbidden"}
ADMIN_POLICY = re.compile(r"AdministratorAccess|IAMFullAccess|PowerUserAccess|\"Action\":\s*\"\*\"|'Action':\s*'\*'", re.I)
WORLD = ("0.0.0.0/0", "::/0")
RISKY_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 1521: "Oracle", 27017: "MongoDB",
               6379: "Redis", 9200: "Elasticsearch", 23: "Telnet", 445: "SMB", 5900: "VNC"}


def _flag(flags: List[dict], level: str, text: str, kind: str) -> None:
    flags.append({"level": level, "text": text, "kind": kind})


def _world_ingress(params: dict) -> Optional[str]:
    perms = ((params.get("ipPermissions") or {}).get("items") or params.get("ipPermissions") or [])
    if isinstance(perms, dict):
        perms = [perms]
    found = []
    for p in perms if isinstance(perms, list) else []:
        ranges = [r.get("cidrIp") for r in ((p.get("ipRanges") or {}).get("items") or [])] + \
                 [r.get("cidrIpv6") for r in ((p.get("ipv6Ranges") or {}).get("items") or [])]
        if not any(r in WORLD for r in ranges):
            continue
        lo, hi, proto = p.get("fromPort"), p.get("toPort"), str(p.get("ipProtocol"))
        if proto == "-1" or lo in (None, -1) or (lo == 0 and hi == 65535):
            found.append("all ports")
        else:
            names = [f"{RISKY_PORTS[x]} ({x})" for x in RISKY_PORTS if lo is not None and hi is not None and lo <= x <= hi]
            found.append(", ".join(names) if names else (f"port {lo}" if lo == hi else f"ports {lo}-{hi}"))
    if params.get("cidrIp") in WORLD:  # older call shape
        found.append(f"port {params.get('fromPort')}")
    return "; ".join(found) or None


def assess(e: dict) -> List[dict]:
    """Risk flags for one normalised event."""
    flags: List[dict] = []
    name, params, err = e["event_name"], e.get("request") or {}, e.get("error_code")
    ok = not err
    if e["actor_type"] == "Root":
        _flag(flags, "critical" if name != "ConsoleLogin" else "high",
              "The root user was used" if name != "ConsoleLogin" else ("Root user signed in" if ok else "Failed root sign-in"), "root")
    if name == "ConsoleLogin":
        if not ok or (e.get("login_result") == "Failure"):
            _flag(flags, "medium", f"Failed console sign-in{': ' + e['error_message'] if e.get('error_message') else ''}", "signin")
        elif e.get("mfa") is False and e["actor_type"] in ("IAMUser", "Root"):
            _flag(flags, "high", "Console sign-in without MFA", "mfa")
    if name in LOGGING_OFF and ok:
        _flag(flags, "critical", LOGGING_OFF[name] + ": activity may go unrecorded", "logging")
    if name in CRITICAL_OTHER and ok:
        _flag(flags, "critical", CRITICAL_OTHER[name], "critical")
    if name in IAM_HIGH and ok and IAM_HIGH[name]:
        _flag(flags, "high", IAM_HIGH[name], "iam")
    if name in POLICY_ATTACH and ok:
        blob = json.dumps(params)[:20000]
        if ADMIN_POLICY.search(blob):
            _flag(flags, "high", "Administrator-level permissions were granted", "admin")
        else:
            _flag(flags, "medium", "Permissions were granted or changed", "iam")
    if name in ("AuthorizeSecurityGroupIngress", "ModifySecurityGroupRules") and ok:
        world = _world_ingress(params)
        if world:
            _flag(flags, "high", f"Opened to the whole internet (0.0.0.0/0): {world}", "network")
    if name in PUBLIC_DATA and ok and PUBLIC_DATA[name]:
        level = "high" if name in ("DeletePublicAccessBlock", "DeleteAccountPublicAccessBlock") else "medium"
        _flag(flags, level, PUBLIC_DATA[name] + ": check it is not public", "data")
    if name == "PutBucketPublicAccessBlock" and ok:
        cfg = params.get("PublicAccessBlockConfiguration") or {}
        if cfg and not all(cfg.get(k, True) for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")):
            _flag(flags, "high", "S3 Block Public Access was weakened", "data")
    if DESTRUCTIVE.match(name) and ok and e["actor_type"] != "AWSService" and not any(f["kind"] == "critical" for f in flags):
        _flag(flags, "medium", "Something was deleted or terminated", "delete")
    if err in DENIED or (err or "").endswith("AccessDenied"):
        what = LOGGING_OFF.get(name) or CRITICAL_OTHER.get(name)
        if what:  # blocked, but someone tried to switch off security monitoring
            _flag(flags, "high", f"Refused, but someone tried this: {what}", "attempt")
        else:
            _flag(flags, "low", "Refused: not allowed by IAM, an SCP or a resource policy", "denied")
    return flags


# ----------------------------------------------------------------- normalising
SERVICE_NAMES = {
    "iam": "IAM", "sts": "STS", "signin": "Sign-in", "ec2": "EC2", "s3": "S3", "rds": "RDS", "lambda": "Lambda", "kms": "KMS",
    "cloudtrail": "CloudTrail", "guardduty": "GuardDuty", "securityhub": "Security Hub", "config": "AWS Config",
    "organizations": "Organizations", "sso": "IAM Identity Center", "sso-directory": "IAM Identity Center", "identitystore": "IAM Identity Center",
    "elasticloadbalancing": "Load balancing", "route53": "Route 53", "cloudformation": "CloudFormation", "dynamodb": "DynamoDB",
    "eks": "EKS", "ecs": "ECS", "ecr": "ECR", "secretsmanager": "Secrets Manager", "ssm": "Systems Manager", "logs": "CloudWatch Logs",
    "monitoring": "CloudWatch", "autoscaling": "Auto Scaling", "cloudfront": "CloudFront", "apigateway": "API Gateway",
    "acm": "Certificate Manager", "backup": "AWS Backup", "sns": "SNS", "sqs": "SQS", "events": "EventBridge", "wafv2": "WAF",
}


def _service(source: str) -> str:
    key = (source or "").replace(".amazonaws.com", "")
    return SERVICE_NAMES.get(key, key.upper() if len(key) <= 4 else key.replace("-", " ").title())


def humanize(event_name: str) -> str:
    """CreateAccessKey -> Create access key"""
    words = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", " ", event_name or "").split()
    if not words:
        return event_name
    return " ".join([words[0]] + [w if w.isupper() and len(w) > 1 else w.lower() for w in words[1:]])


def _via(ua: str, identity: dict, from_console: bool) -> str:
    ua = ua or ""
    if identity.get("invokedBy") or identity.get("type") == "AWSService":
        return "AWS service"
    if from_console or ua.startswith(("signin.amazonaws.com", "console.", "AWS Internal")) or "console.amazonaws.com" in ua:
        return "Console"
    low = ua.lower()
    for key, label in (("terraform", "Terraform"), ("pulumi", "Pulumi"), ("aws-cdk", "CDK"), ("cloudformation", "CloudFormation"),
                       ("aws-cli", "AWS CLI"), ("boto3", "Python SDK"), ("botocore", "Python SDK"), ("aws-sdk-go", "Go SDK"),
                       ("aws-sdk-java", "Java SDK"), ("aws-sdk-js", "JavaScript SDK"), ("aws-sdk-dotnet", ".NET SDK"),
                       ("aws-internal", "AWS service"), (".amazonaws.com", "AWS service")):
        if key in low:
            return label
    return "API" if ua else "Unknown"


SSO_ROLE = re.compile(r"^AWSReservedSSO_(.+)_[0-9a-f]{16}$")


def actor_of(identity: dict, username: Optional[str]) -> Tuple[str, str, Optional[str]]:
    """(who, type, detail): the person or service behind the call, as readable as possible."""
    t = identity.get("type") or "Unknown"
    if t == "Root":
        return "root", "Root", "Root user"
    if t == "IAMUser":
        return identity.get("userName") or username or "IAM user", "IAMUser", "IAM user"
    if t == "AWSService":
        return identity.get("invokedBy") or "AWS service", "AWSService", "AWS service"
    if t == "AssumedRole":
        issuer = ((identity.get("sessionContext") or {}).get("sessionIssuer") or {})
        parts = (identity.get("arn") or "").split("/")  # arn:aws:sts::123:assumed-role/RoleName/SessionName
        role = issuer.get("userName") or (parts[1] if len(parts) >= 3 else None)
        session = parts[-1] if len(parts) >= 3 else None
        m = SSO_ROLE.match(role or "")
        if m:
            return session or role or "SSO user", "SSOUser", f"SSO · {m.group(1)}"
        if identity.get("invokedBy"):
            return identity["invokedBy"], "AWSService", f"role {role}"
        return (f"{role} ({session})" if session and session != role else role) or "role", "AssumedRole", f"Role {role}"
    if t == "FederatedUser":
        return (identity.get("arn") or "").rsplit("/", 1)[-1] or "federated user", "FederatedUser", "Federated user"
    if t in ("SAMLUser", "WebIdentityUser"):
        return identity.get("userName") or username or t, t, t
    return username or identity.get("principalId") or t, t, None


def _trim(obj: Any, limit: int = MAX_PARAMS) -> Any:
    if obj is None:
        return None
    text = json.dumps(obj, default=str)
    if len(text) <= limit:
        return obj
    return {"_truncated": True, "preview": text[:limit]}


def normalise(raw: dict, account_id: str, region: str) -> dict:
    """One LookupEvents record -> the stored, readable event."""
    try:
        ct = json.loads(raw.get("CloudTrailEvent") or "{}")
    except ValueError:
        ct = {}
    identity = ct.get("userIdentity") or {}
    who, actor_type, actor_detail = actor_of(identity, raw.get("Username"))
    attrs = ((identity.get("sessionContext") or {}).get("attributes") or {})
    extra = ct.get("additionalEventData") or {}
    mfa: Optional[bool] = None
    if "MFAUsed" in extra:
        mfa = extra.get("MFAUsed") == "Yes"
    elif "mfaAuthenticated" in attrs:
        mfa = str(attrs.get("mfaAuthenticated")).lower() == "true"
    login = ((ct.get("responseElements") or {}) or {}).get("ConsoleLogin") if ct.get("eventName") == "ConsoleLogin" else None
    error_code = ct.get("errorCode") or (("Failure" if login == "Failure" else None))
    resources = [{"type": r.get("ResourceType"), "name": r.get("ResourceName")} for r in raw.get("Resources") or []][:20]
    when = _aware(raw.get("EventTime")) or utcnow()
    e = {
        "_id": raw["EventId"],
        "event_time": when,
        "event_name": raw.get("EventName") or ct.get("eventName"),
        "event_source": raw.get("EventSource") or ct.get("eventSource"),
        "account_id": ct.get("recipientAccountId") or account_id,
        "region": ct.get("awsRegion") or region,
        "actor": who,
        "actor_type": actor_type,
        "actor_detail": actor_detail,
        "actor_arn": identity.get("arn"),
        "actor_account": identity.get("accountId"),
        "access_key_id": raw.get("AccessKeyId") or identity.get("accessKeyId"),
        "via": _via(ct.get("userAgent"), identity, bool(ct.get("sessionCredentialFromConsole"))),
        "user_agent": (ct.get("userAgent") or "")[:300] or None,
        "source_ip": ct.get("sourceIPAddress"),
        "mfa": mfa,
        "login_result": login,
        "error_code": error_code,
        "error_message": (ct.get("errorMessage") or "")[:500] or None,
        "event_type": ct.get("eventType"),
        "management": ct.get("managementEvent", True),
        "resources": resources,
        "request": _trim(ct.get("requestParameters")),
        "response": _trim(ct.get("responseElements"), 1500) if ct.get("eventName") in ("ConsoleLogin", "CreateAccessKey") else None,
    }
    if e["response"] and e["event_name"] == "CreateAccessKey":  # never keep a secret key, even though CloudTrail redacts it
        e["response"] = {"accessKey": {k: v for k, v in ((e["response"] or {}).get("accessKey") or {}).items() if k in ("accessKeyId", "status", "userName")}}
    e["service"] = _service(e["event_source"])
    e["action"] = humanize(e["event_name"])
    e["outcome"] = "failure" if error_code else "success"
    e["flags"] = assess(e)
    top = min((_RANK[f["level"]] for f in e["flags"]), default=9)
    e["risk"] = RISK_LEVELS[top] if top < 9 else None
    e["risk_rank"] = top
    return e


# ----------------------------------------------------------------- syncing
def _targets(db, account_ids: Optional[Iterable[str]] = None) -> List[Tuple[dict, dict]]:
    """(connection, account) pairs to read, from the accounts the scans found."""
    from .connections import accounts_for, enabled_connections

    out = []
    for conn in enabled_connections(db):
        accounts = list(db[dbmod.ACCOUNTS].find({"connection_id": conn["_id"]}, {"name": 1}))
        if not accounts:
            try:
                accounts = accounts_for(conn)
            except Exception:
                accounts = [{"_id": conn["account_id"], "name": conn.get("name")}]
        out += [(conn, a) for a in accounts if not account_ids or a["_id"] in account_ids]
    return out


def _regions(conn: dict, session) -> List[str]:
    from .scanner import enabled_regions

    try:
        regions = enabled_regions(session, conn.get("regions") or None, conn.get("excluded_regions"))
    except (ClientError, BotoCoreError):
        regions = []
    return regions or ["us-east-1"]


def _lookup(client, start: dt.datetime, end: dt.datetime, cap: int) -> Tuple[List[dict], bool]:
    events, token = [], None
    while True:
        kwargs = {"LookupAttributes": [{"AttributeKey": "ReadOnly", "AttributeValue": "false"}],
                  "StartTime": start, "EndTime": end, "MaxResults": 50}
        if token:
            kwargs["NextToken"] = token
        page = client.lookup_events(**kwargs)
        events += page.get("Events", [])
        token = page.get("NextToken")
        if not token:
            return events, False
        if len(events) >= cap:
            return events, True


def _err(exc: Exception) -> str:
    if isinstance(exc, ClientError):
        code = exc.response["Error"].get("Code")
        msg = exc.response["Error"].get("Message", "")
        if code in DENIED:
            return f"{code}: Munshi's role needs cloudtrail:LookupEvents in this account (it is in the SecurityAudit policy). {msg}"[:400]
        return f"{code}: {msg}"[:400]
    return f"{type(exc).__name__}: {exc}"[:400]


def _sync_region(db, conn, account_id: str, session, region: str, cursors: dict, now: dt.datetime,
                 coverage: Optional[dict] = None, since: Optional[dt.datetime] = None) -> dict:
    key = f"{account_id}:{region}"
    start = _aware(cursors.get(key))
    start = (start - OVERLAP) if start else now - dt.timedelta(days=initial_days())
    covered = _aware((coverage or {}).get(key))  # history is complete from here on
    if since and (covered is None or covered > since):  # an audit asks for an older period: read back to it
        start = min(start, since)
    try:
        client = session.client("cloudtrail", region_name=region, config=CT_CONFIG)
        raw, truncated = _lookup(client, start, now, max_events_per_region())
    except (ClientError, BotoCoreError) as exc:
        return {"key": key, "ok": False, "error": _err(exc)}
    docs = [normalise(r, account_id, region) for r in raw if r.get("EventId")]
    if docs:
        dbmod.bulk_upsert(db[EVENTS], [({"_id": d["_id"]}, {"$set": {k: v for k, v in d.items() if k != "_id"}, "$setOnInsert": {"first_synced": now}})
                                       for d in docs])
    if truncated:  # newest events come first: complete only back to the oldest one received
        covered = min(d["event_time"] for d in docs) if docs else now
    else:
        covered = min(covered, start) if covered else start
    return {"key": key, "ok": True, "events": len(docs), "truncated": truncated, "cursor": now, "covered_from": covered}


def _sync_account(db, conn: dict, acct: dict, cursors: dict, now: dt.datetime, coverage: Optional[dict] = None,
                  since: Optional[dt.datetime] = None) -> List[dict]:
    from .connections import session_for

    try:
        session = session_for(conn, acct["_id"])
        regions = _regions(conn, session)
    except Exception as exc:  # role missing / not trusted
        return [{"key": f"{acct['_id']}:*", "ok": False, "error": _err(exc)}]
    with ThreadPoolExecutor(max_workers=4) as pool:  # different regions have separate LookupEvents limits
        return list(pool.map(lambda r: _sync_region(db, conn, acct["_id"], session, r, cursors, now, coverage, since), regions))


def sync(db, user: Optional[str] = None, account_ids: Optional[Iterable[str]] = None, since: Optional[dt.datetime] = None) -> dict:
    """Copy new events. ``account_ids`` limits the accounts; ``since`` also reads back to that date where history is missing."""
    ensure_indexes(db)
    meta = db[dbmod.META].find_one({"_id": META_ID}) or {}
    cursors = dict(meta.get("cursors") or {})
    coverage = dict(meta.get("coverage") or {})
    now = utcnow()
    results: List[dict] = []
    lock = threading.Lock()
    targets = _targets(db, account_ids)

    def one(pair):
        conn, acct = pair
        out = _sync_account(db, conn, acct, cursors, now, coverage, since)
        with lock:
            results.extend(out)

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(one, targets))
    for r in results:
        if r.get("ok"):
            cursors[r["key"]] = r["cursor"]
            coverage[r["key"]] = r["covered_from"]
    errors = {r["key"]: r["error"] for r in results if not r.get("ok")}
    if account_ids:  # a partial sync must not hide the problems of the accounts it left out
        errors = {**{k: v for k, v in (meta.get("errors") or {}).items() if k.split(":")[0] not in account_ids}, **errors}
    summary = {
        "status": "done", "finished_at": utcnow(), "cursors": cursors, "coverage": coverage, "errors": errors,
        "accounts": len(targets), "regions": len({r["key"].split(":")[1] for r in results if r.get("ok")}),
        "new_events": sum(r.get("events", 0) for r in results), "truncated": sorted(r["key"] for r in results if r.get("truncated")),
        "last_success": now if any(r.get("ok") for r in results) else meta.get("last_success"),
    }
    db[dbmod.META].update_one({"_id": META_ID}, {"$set": summary}, upsert=True)
    return summary


def start(db, user: Optional[str]) -> bool:
    now = utcnow()
    cur = db[dbmod.META].find_one({"_id": META_ID}, {"status": 1, "started_at": 1}) or {}
    started = _aware(cur.get("started_at"))
    if cur.get("status") == "running" and started and now - started < dt.timedelta(minutes=STALE_MINUTES):
        return False
    db[dbmod.META].update_one({"_id": META_ID}, {"$set": {"status": "running", "started_at": now, "requested_by": user}}, upsert=True)
    return True


def run_safely(db, user: Optional[str] = None) -> None:
    try:
        sync(db, user)
    except Exception as exc:
        log.exception("AWS activity sync failed")
        db[dbmod.META].update_one({"_id": META_ID}, {"$set": {"status": "failed", "error": f"{exc}"[:500], "finished_at": utcnow()}})


def status(db) -> dict:
    m = db[dbmod.META].find_one({"_id": META_ID}) or {}
    return {k: m.get(k) for k in ("status", "started_at", "finished_at", "last_success", "errors", "accounts", "regions", "new_events",
                                  "truncated", "error", "requested_by")} | {
        "initial_days": initial_days(), "retention_days": retention_days(), "events": db[EVENTS].estimated_document_count()}


# ----------------------------------------------------------------- reading
def query(account_id=None, region=None, actor=None, actor_type=None, service=None, risk=None, outcome=None, review=None,
          q=None, since=None, until=None, flag=None, event_name=None) -> dict:
    f: Dict[str, Any] = {}
    for key, val in (("account_id", account_id), ("region", region), ("actor", actor), ("actor_type", actor_type),
                     ("service", service), ("outcome", outcome), ("event_name", event_name)):
        if val:
            f[key] = val
    if risk == "any":
        f["risk_rank"] = {"$lt": 9}
    elif risk == "high+":
        f["risk_rank"] = {"$lte": 1}
    elif risk:
        f["risk"] = risk
    if flag:
        f["flags.kind"] = flag
    if review == "none":
        f["review.status"] = {"$exists": False}
    elif review:
        f["review.status"] = review
    if since or until:
        f["event_time"] = {**({"$gte": since} if since else {}), **({"$lte": until} if until else {})}
    if q:
        rx = {"$regex": re.escape(q), "$options": "i"}
        f["$or"] = [{"actor": rx}, {"event_name": rx}, {"action": rx}, {"resources.name": rx}, {"source_ip": rx},
                    {"actor_arn": rx}, {"access_key_id": rx}, {"_id": q}, {"review.note": rx}]
    return f


def _count_by(db, match: dict, field: str, limit: int = 10) -> List[dict]:
    rows = db[EVENTS].aggregate([{"$match": match}, {"$group": {"_id": f"${field}", "n": {"$sum": 1}}}, {"$sort": {"n": -1}}, {"$limit": limit}])
    return [{"key": r["_id"], "count": r["n"]} for r in rows if r["_id"] is not None]


def overview(db, match: dict) -> dict:
    c = db[EVENTS]
    return {
        "total": c.count_documents(match),
        "risky": c.count_documents({**match, "risk_rank": {"$lte": 1}}),
        "denied": c.count_documents({**match, "outcome": "failure"}),
        "people": len(c.distinct("actor", {**match, "actor_type": {"$in": ["IAMUser", "SSOUser", "Root", "FederatedUser", "SAMLUser"]}})),
        "sign_ins": c.count_documents({**match, "event_name": "ConsoleLogin"}),
        "root": c.count_documents({**match, "actor_type": "Root"}),
        "unreviewed_risky": c.count_documents({**match, "risk_rank": {"$lte": 1}, "review.status": {"$exists": False}}),
        "top_actors": _count_by(db, match, "actor"),
        "top_actions": _count_by(db, match, "event_name"),
        "by_risk": {r["key"]: r["count"] for r in _count_by(db, {**match, "risk": {"$ne": None}}, "risk", 5)},
    }


REVIEW_STATES = {"expected": "Expected", "suspicious": "Suspicious", "investigating": "Investigating"}


def review(db, event_id: str, status: Optional[str], note: Optional[str], user: str) -> dict:
    if status and status not in REVIEW_STATES:
        raise ValueError(f"status must be one of {', '.join(REVIEW_STATES)}")
    if not db[EVENTS].find_one({"_id": event_id}, {"_id": 1}):
        raise LookupError("Event not found")
    if status:
        db[EVENTS].update_one({"_id": event_id}, {"$set": {"review": {"status": status, "note": (note or "").strip()[:1000] or None,
                                                                     "by": user, "at": utcnow()}}})
    else:
        db[EVENTS].update_one({"_id": event_id}, {"$unset": {"review": ""}})
    return db[EVENTS].find_one({"_id": event_id})
