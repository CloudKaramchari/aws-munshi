"""Permission check: can Munshi do everything it needs with the credentials it was given?

Every check makes one small read-only AWS call (the same kind the scanner makes) and classifies the outcome:

* ``ok``       the call worked
* ``missing``  AWS refused it (AccessDenied & co.): the identity lacks the permission, or an SCP blocks it
* ``error``    something else went wrong (network, throttling, service not enabled); not a permission problem
* ``skipped``  not checked, because the account could not be reached at all

For every identity with missing permissions the result carries a ready-to-paste IAM policy and the CLI command that
attaches it, so the fix is copy & paste. Results are stored in ``meta/permission_check``: the page reads the last one.
"""
from __future__ import annotations

import datetime as dt
import json
import logging
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from . import db as dbmod

log = logging.getLogger(__name__)

META_ID = "permission_check"
PROBE_CONFIG = Config(retries={"max_attempts": 2, "mode": "standard"}, connect_timeout=5, read_timeout=20,
                      user_agent_extra="munshi/0.1 permission-check")
REGION = "us-east-1"
STALE_MINUTES = 15  # a "running" check older than this is considered dead

DENIED_CODES = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AuthorizationError",
                "UnauthorizedAccess", "AuthorizationErrorException", "UnauthorizedException", "Forbidden",
                "UnrecognizedClientException", "InvalidClientTokenId", "SignatureDoesNotMatch", "ExpiredToken"}
# "Not found" style answers prove the call was allowed.
OK_CODES = {"NoSuchEntity", "ReportNotPresent", "ReportExpired", "ReportInProgress", "ResourceNotFoundException"}

REQUIRED, RECOMMENDED = "required", "recommended"


@dataclass(frozen=True)
class Probe:
    key: str
    label: str
    actions: List[str]
    feature: str
    needed: str
    call: Callable[[boto3.Session], Any]
    why: str = ""


def _c(session: boto3.Session, service: str, region: Optional[str] = REGION):
    return session.client(service, region_name=region, config=PROBE_CONFIG)


def _cost_period():
    today = dt.date.today()
    return {"Start": (today - dt.timedelta(days=2)).isoformat(), "End": today.isoformat()}


def _metric_data(s):
    now = dt.datetime.now(dt.timezone.utc)
    return _c(s, "cloudwatch").get_metric_data(
        MetricDataQueries=[{"Id": "m", "MetricStat": {"Metric": {"Namespace": "AWS/EC2", "MetricName": "CPUUtilization"},
                                                      "Period": 3600, "Stat": "Average"}}],
        StartTime=now - dt.timedelta(hours=2), EndTime=now)


# ------------------------------------------------------------ what every scanned account needs (member role)
ACCOUNT_PROBES: List[Probe] = [
    Probe("ec2_regions", "List enabled regions", ["ec2:DescribeRegions"], "Inventory", REQUIRED,
          lambda s: _c(s, "ec2").describe_regions(), "Finds the regions to scan."),
    Probe("ec2_instances", "EC2 instances", ["ec2:DescribeInstances"], "Inventory", REQUIRED,
          lambda s: _c(s, "ec2").describe_instances(MaxResults=5)),
    Probe("ec2_volumes", "EBS volumes & snapshots", ["ec2:DescribeVolumes", "ec2:DescribeSnapshots"], "Inventory", REQUIRED,
          lambda s: (_c(s, "ec2").describe_volumes(MaxResults=5), _c(s, "ec2").describe_snapshots(OwnerIds=["self"], MaxResults=5))),
    Probe("ec2_network", "VPCs, security groups, IPs, NAT", ["ec2:DescribeVpcs", "ec2:DescribeSecurityGroups",
          "ec2:DescribeAddresses", "ec2:DescribeNatGateways", "ec2:DescribeNetworkInterfaces"], "Inventory", REQUIRED,
          lambda s: (_c(s, "ec2").describe_vpcs(MaxResults=5), _c(s, "ec2").describe_security_groups(MaxResults=5),
                     _c(s, "ec2").describe_addresses(), _c(s, "ec2").describe_nat_gateways(MaxResults=5),
                     _c(s, "ec2").describe_network_interfaces(MaxResults=5))),
    Probe("ec2_settings", "Region security settings", ["ec2:GetEbsEncryptionByDefault", "ec2:DescribeFlowLogs"], "Risk", RECOMMENDED,
          lambda s: (_c(s, "ec2").get_ebs_encryption_by_default(), _c(s, "ec2").describe_flow_logs(MaxResults=5)),
          "Default EBS encryption and VPC flow log findings."),
    Probe("rds", "RDS databases", ["rds:DescribeDBInstances"], "Inventory", REQUIRED,
          lambda s: _c(s, "rds").describe_db_instances(MaxRecords=20)),
    Probe("lambda", "Lambda functions", ["lambda:ListFunctions"], "Inventory", REQUIRED,
          lambda s: _c(s, "lambda").list_functions(MaxItems=1)),
    Probe("elb", "Load balancers", ["elasticloadbalancing:DescribeLoadBalancers"], "Inventory", REQUIRED,
          lambda s: _c(s, "elbv2").describe_load_balancers(PageSize=1)),
    Probe("dynamodb", "DynamoDB tables", ["dynamodb:ListTables"], "Inventory", REQUIRED,
          lambda s: _c(s, "dynamodb").list_tables(Limit=1)),
    Probe("eks", "EKS clusters", ["eks:ListClusters"], "Inventory", REQUIRED,
          lambda s: _c(s, "eks").list_clusters(maxResults=1)),
    Probe("acm", "TLS certificates (ACM)", ["acm:ListCertificates"], "Inventory", RECOMMENDED,
          lambda s: _c(s, "acm").list_certificates(MaxItems=1), "Certificate expiry and internet-edge view."),
    Probe("apigateway", "API Gateway", ["apigateway:GET"], "Inventory", RECOMMENDED,
          lambda s: (_c(s, "apigateway").get_rest_apis(limit=1), _c(s, "apigatewayv2").get_apis(MaxResults="1"))),
    Probe("cloudfront", "CloudFront distributions", ["cloudfront:ListDistributions"], "Inventory", RECOMMENDED,
          lambda s: _c(s, "cloudfront", None).list_distributions(MaxItems="1")),
    Probe("route53", "Route 53 zones", ["route53:ListHostedZones"], "Inventory", RECOMMENDED,
          lambda s: _c(s, "route53", None).list_hosted_zones(MaxItems="1")),
    Probe("s3", "S3 buckets", ["s3:ListAllMyBuckets"], "Inventory", REQUIRED,
          lambda s: _c(s, "s3").list_buckets()),
    Probe("iam", "IAM users & roles", ["iam:ListUsers", "iam:ListRoles", "iam:GetAccountSummary", "iam:GetAccountPasswordPolicy"],
          "Identity", REQUIRED,
          lambda s: (_c(s, "iam", None).list_users(MaxItems=1), _c(s, "iam", None).list_roles(MaxItems=1),
                     _c(s, "iam", None).get_account_summary(), _c(s, "iam", None).get_account_password_policy())),
    Probe("iam_report", "IAM credential report", ["iam:GenerateCredentialReport", "iam:GetCredentialReport"], "Identity", RECOMMENDED,
          lambda s: (_c(s, "iam", None).generate_credential_report(), _c(s, "iam", None).get_credential_report()),
          "Password and access key age, MFA and last-used findings."),
    Probe("cloudwatch", "CloudWatch metrics", ["cloudwatch:GetMetricData"], "FinOps", RECOMMENDED, _metric_data,
          "CPU utilisation for idle and right-sizing findings."),
    Probe("ssm", "Systems Manager (OS & patches)", ["ssm:DescribeInstanceInformation"], "Inventory", RECOMMENDED,
          lambda s: _c(s, "ssm").describe_instance_information(MaxResults=5)),
    Probe("guardduty", "GuardDuty status", ["guardduty:ListDetectors"], "Risk", RECOMMENDED,
          lambda s: _c(s, "guardduty").list_detectors(MaxResults=1)),
    Probe("cloudtrail", "CloudTrail status", ["cloudtrail:DescribeTrails"], "Risk", RECOMMENDED,
          lambda s: _c(s, "cloudtrail").describe_trails()),
    Probe("cloudtrail_events", "AWS activity (CloudTrail event history)", ["cloudtrail:LookupEvents"], "AWS activity", RECOMMENDED,
          lambda s: _c(s, "cloudtrail").lookup_events(MaxResults=1),
          "The AWS activity page: who changed what in this account, and when."),
]
OWN_BILLING = Probe("own_billing", "Own billing (Cost Explorer)", ["ce:GetCostAndUsage"], "Billing", RECOMMENDED,
                    lambda s: _c(s, "ce").get_cost_and_usage(TimePeriod=_cost_period(), Granularity="DAILY", Metrics=["UnblendedCost"]),
                    "\"Member accounts' own billing\" source, and costs from before the account joined the Organization.")

# ------------------------------------------------ what the connection's own credentials need (management account)
ORG_PROBES: List[Probe] = [
    Probe("org_list", "List member accounts", ["organizations:ListAccounts", "organizations:DescribeOrganization"],
          "Organization", REQUIRED,
          lambda s: (_c(s, "organizations").describe_organization(), _c(s, "organizations").list_accounts(MaxResults=1)),
          "Discovers every account in the Organization."),
    Probe("org_ous", "Organizational units", ["organizations:ListRoots", "organizations:ListParents",
          "organizations:DescribeOrganizationalUnit"], "Organization", RECOMMENDED,
          lambda s: _c(s, "organizations").list_roots(), "Shows the OU of each account."),
]
PAYER_PROBES: List[Probe] = [
    Probe("ce_costs", "Costs of all accounts (Cost Explorer)", ["ce:GetCostAndUsage"], "FinOps & Billing", REQUIRED,
          lambda s: _c(s, "ce").get_cost_and_usage(TimePeriod=_cost_period(), Granularity="DAILY", Metrics=["UnblendedCost"],
                                                   GroupBy=[{"Type": "DIMENSION", "Key": "LINKED_ACCOUNT"}]),
          "Daily costs, anomalies and the monthly billing report."),
    Probe("ce_forecast", "Cost forecast", ["ce:GetCostForecast"], "FinOps", RECOMMENDED,
          lambda s: _c(s, "ce").get_cost_forecast(
              TimePeriod={"Start": dt.date.today().isoformat(), "End": (dt.date.today() + dt.timedelta(days=7)).isoformat()},
              Metric="UNBLENDED_COST", Granularity="MONTHLY")),
    Probe("ce_commitments", "Savings Plans & RI coverage",
          ["ce:GetSavingsPlansCoverage", "ce:GetSavingsPlansUtilization", "ce:GetReservationCoverage"], "FinOps", RECOMMENDED,
          lambda s: (_c(s, "ce").get_savings_plans_coverage(TimePeriod=_cost_period()),
                     _c(s, "ce").get_reservation_coverage(TimePeriod=_cost_period()))),
]
SSO_PROBE = Probe("sso", "IAM Identity Center users & permission sets",
                  ["sso:ListInstances", "sso:ListPermissionSets", "identitystore:ListUsers"], "Identity", RECOMMENDED,
                  lambda s: _sso(s), "Who can sign in to which account through Identity Center.")


def _sso(s):
    sso = _c(s, "sso-admin")
    instances = sso.list_instances().get("Instances", [])
    if not instances:
        return "No Identity Center instance in us-east-1"
    inst = instances[0]
    sso.list_permission_sets(InstanceArn=inst["InstanceArn"], MaxResults=1)
    _c(s, "identitystore").list_users(IdentityStoreId=inst["IdentityStoreId"], MaxResults=1)
    return None


# ------------------------------------------------------------------- running
def _hint(code: str, message: str, probe: Probe) -> Optional[str]:
    m = message.lower()
    if "service control policy" in m:
        return "Blocked by a Service Control Policy (SCP) in AWS Organizations, not by the role: allow it in the SCP."
    if "permissions boundary" in m:
        return "Blocked by a permissions boundary on this identity: allow it in the boundary policy."
    if probe.key == "own_billing" and ("not enabled for cost explorer" in m or "linked account" in m):
        return ("Member accounts are not allowed to use Cost Explorer: in the management account open Billing and Cost "
                "Management > Cost Management preferences and allow member (linked) account access.")
    if code in ("UnrecognizedClientException", "InvalidClientTokenId", "SignatureDoesNotMatch", "ExpiredToken"):
        return "The credentials themselves are invalid or expired: update the access key on the Connections page."
    return None


def run_probe(probe: Probe, session: boto3.Session) -> dict:
    out = {"key": probe.key, "label": probe.label, "actions": probe.actions, "feature": probe.feature,
           "needed": probe.needed, "why": probe.why}
    try:
        detail = probe.call(session)
        return {**out, "status": "ok", "detail": detail if isinstance(detail, str) else None}
    except ClientError as exc:
        err = exc.response.get("Error", {})
        code, message = err.get("Code", ""), err.get("Message", str(exc))
        if code in OK_CODES:
            return {**out, "status": "ok", "detail": None}
        if code == "DataUnavailableException":
            return {**out, "status": "ok", "detail": "Allowed; Cost Explorer has no data yet"}
        if code in DENIED_CODES or "not authorized" in message.lower() or "access denied" in message.lower() \
                or "not enabled for cost explorer" in message.lower():
            return {**out, "status": "missing", "detail": f"{code}: {message}"[:400], "hint": _hint(code, message, probe)}
        return {**out, "status": "error", "detail": f"{code}: {message}"[:400], "hint": _hint(code, message, probe)}
    except (BotoCoreError, Exception) as exc:  # network, timeouts, a service not available in the region
        return {**out, "status": "error", "detail": f"{type(exc).__name__}: {exc}"[:400]}


def _principal(arn: Optional[str]) -> dict:
    """Kind and name of the IAM identity behind an ARN (assumed-role sessions resolve to their role)."""
    if not arn:
        return {"kind": None, "name": None}
    m = re.match(r"arn:aws[a-z-]*:(?:iam|sts)::\d{12}:(user|role|assumed-role)/(?:.*/)?([^/]+?)(?:/[^/]+)?$", arn)
    if not m:
        return {"kind": None, "name": None}
    kind, name = m.group(1), m.group(2)
    if kind == "assumed-role":
        kind, name = "role", arn.split(":", 5)[5].split("/")[1]
    return {"kind": kind, "name": name}


def fix_for(principal_arn: Optional[str], checks: List[dict], policy_name: str = "MunshiPermissionFix") -> Optional[dict]:
    """Policy + commands that add every missing permission of one identity."""
    missing = [c for c in checks if c["status"] == "missing" and not (c.get("hint") or "").startswith(("Blocked", "Member accounts", "The credentials"))]
    actions = sorted({a for c in missing for a in c["actions"]})
    if not actions:
        return None
    statements: List[dict] = [{"Sid": "MunshiReadOnlyMissing", "Effect": "Allow",
                               "Action": [a for a in actions if a != "apigateway:GET"], "Resource": "*"}]
    if "apigateway:GET" in actions:
        statements.append({"Sid": "ApiGatewayListOnly", "Effect": "Allow", "Action": "apigateway:GET",
                           "Resource": ["arn:aws:apigateway:*::/restapis", "arn:aws:apigateway:*::/apis",
                                        "arn:aws:apigateway:*::/domainnames"]})
        if not statements[0]["Action"]:
            statements.pop(0)
    policy = {"Version": "2012-10-17", "Statement": statements}
    who = _principal(principal_arn)
    doc = json.dumps(policy, indent=2)
    cli = None
    if who["kind"] == "user":
        cli = f"aws iam put-user-policy --user-name {who['name']} --policy-name {policy_name} --policy-document file://munshi-fix.json"
    elif who["kind"] == "role":
        cli = f"aws iam put-role-policy --role-name {who['name']} --policy-name {policy_name} --policy-document file://munshi-fix.json"
    return {"actions": actions, "policy": doc, "cli": cli, "principal_kind": who["kind"], "principal_name": who["name"],
            "policy_name": policy_name}


def _identity(session: boto3.Session) -> str:
    return _c(session, "sts").get_caller_identity()["Arn"]


def _check_account(conn: dict, acct: dict, own_billing: bool) -> dict:
    from .connections import member_role_arn, session_for

    account_id = acct["_id"]
    is_base = account_id == conn.get("account_id") or not conn.get("organization")
    expected = None if is_base else member_role_arn(account_id, conn.get("member_role_name"))
    out: Dict[str, Any] = {"account_id": account_id, "name": acct.get("name") or account_id, "ou": acct.get("ou"),
                           "connection_id": conn["_id"], "connection": conn.get("name"), "management": is_base and bool(conn.get("organization")),
                           "principal_arn": expected, "reachable": False, "checks": []}
    probes = list(ACCOUNT_PROBES) + ([OWN_BILLING] if own_billing and not is_base else [])
    try:
        session = session_for(conn, account_id)
        out["principal_arn"] = _identity(session)
        out["reachable"] = True
    except (ClientError, BotoCoreError, Exception) as exc:
        msg = exc.response["Error"].get("Message", str(exc)) if isinstance(exc, ClientError) else str(exc)
        code = exc.response["Error"].get("Code", "") if isinstance(exc, ClientError) else type(exc).__name__
        out["access_error"] = f"{code}: {msg}"[:400]
        out["checks"] = [{"key": p.key, "label": p.label, "actions": p.actions, "feature": p.feature, "needed": p.needed,
                          "why": p.why, "status": "skipped", "detail": "Account not reachable"} for p in probes]
        out["access_fix"] = _access_fix(conn, account_id, expected, code, msg)
        return out
    with ThreadPoolExecutor(max_workers=8) as pool:
        out["checks"] = list(pool.map(lambda p: run_probe(p, session), probes))
    out["fix"] = fix_for(out["principal_arn"], out["checks"])
    return out


def _access_fix(conn: dict, account_id: str, role_arn: Optional[str], code: str, message: str) -> List[str]:
    if role_arn is None:
        return ["The connection's own credentials do not work: open Connections, check the access key or role, and press Test."]
    role = role_arn.split("/")[-1]
    steps = [f"In account {account_id}, open IAM > Roles and check that the role {role} exists "
             f"(deploy aws/member-role-org.yaml as a StackSet to all member accounts, or create it by hand)."]
    if conn["type"] == "access_key":
        steps.append(f"Its trust policy must allow the management account's IAM user ({conn.get('principal_arn') or 'the user on this connection'}) "
                     "to call sts:AssumeRole. With the template: set ManagementPrincipal to user/<that user's name>.")
        steps.append("The IAM user in the management account needs sts:AssumeRole on "
                     f"arn:aws:iam::*:role/{role} in its own policy.")
    else:
        steps.append("Its trust policy must allow the management-account role used by this connection to call sts:AssumeRole.")
    if "externalid" in message.lower().replace(" ", ""):
        steps.append("The ExternalId in the trust policy must match the one configured on the connection (or be removed on both sides).")
    return steps


def _check_connection(conn: dict) -> dict:
    """The connection's own identity: Organizations, payer Cost Explorer, Identity Center."""
    from .connections import base_session

    out: Dict[str, Any] = {"connection_id": conn["_id"], "name": conn.get("name"), "type": conn["type"],
                           "organization": bool(conn.get("organization")), "account_id": conn.get("account_id"),
                           "principal_arn": None, "reachable": False, "checks": []}
    probes = (ORG_PROBES if conn.get("organization") else []) + PAYER_PROBES + [SSO_PROBE]
    if conn.get("organization"):
        probes = probes + [Probe("assume_member", "Reach member accounts", ["sts:AssumeRole"], "Organization", REQUIRED,
                                 lambda s: None, "Checked per account below.")]
    try:
        session = base_session(conn)
        out["principal_arn"] = _identity(session)
        out["reachable"] = True
    except Exception as exc:  # bad keys, role not assumable
        msg = exc.response["Error"].get("Message", str(exc)) if isinstance(exc, ClientError) else str(exc)
        out["access_error"] = f"{type(exc).__name__}: {msg}"[:400]
        out["access_fix"] = _access_fix(conn, conn.get("account_id") or "", None, "", msg)
        out["checks"] = [{"key": p.key, "label": p.label, "actions": p.actions, "feature": p.feature, "needed": p.needed,
                          "why": p.why, "status": "skipped", "detail": "Credentials not usable"} for p in probes]
        return out
    with ThreadPoolExecutor(max_workers=6) as pool:
        out["checks"] = list(pool.map(lambda p: run_probe(p, session), [p for p in probes if p.key != "assume_member"]))
    out["fix"] = fix_for(out["principal_arn"], out["checks"])
    return out


def _summary(result: dict) -> dict:
    checks = [c for x in result["connections"] + result["accounts"] for c in x["checks"]]
    unreachable = [a for a in result["accounts"] if not a["reachable"]] + [c for c in result["connections"] if not c["reachable"]]
    s = {
        "checks": len(checks),
        "ok": sum(c["status"] == "ok" for c in checks),
        "missing_required": sum(c["status"] == "missing" and c["needed"] == REQUIRED for c in checks),
        "missing_recommended": sum(c["status"] == "missing" and c["needed"] == RECOMMENDED for c in checks),
        "errors": sum(c["status"] == "error" for c in checks),
        "unreachable": len(unreachable),
        "accounts": len(result["accounts"]),
        "accounts_ok": sum(1 for a in result["accounts"] if a["reachable"] and all(c["status"] == "ok" for c in a["checks"])),
    }
    s["all_ok"] = s["checks"] > 0 and s["ok"] == s["checks"] and not s["unreachable"]
    s["required_ok"] = not s["missing_required"] and not s["unreachable"]
    return s


def run_check(db, user: Optional[str] = None) -> dict:
    """Check every enabled connection and every account it covers. Stores and returns the result."""
    from .connections import accounts_for, enabled_connections

    started = dt.datetime.now(dt.timezone.utc)
    result: Dict[str, Any] = {"connections": [], "accounts": []}
    conns = enabled_connections(db)
    for conn in conns:
        c = _check_connection(conn)
        result["connections"].append(c)
        if not c["reachable"]:
            continue
        conn = {**conn, "principal_arn": c["principal_arn"]}
        try:
            accounts = accounts_for(conn)
        except Exception as exc:
            c["accounts_error"] = f"{exc}"[:400]
            accounts = [{"_id": conn["account_id"], "name": conn.get("name")}]
        own_billing = bool(conn.get("organization"))
        with ThreadPoolExecutor(max_workers=4) as pool:
            result["accounts"].extend(pool.map(lambda a: _check_account(conn, a, own_billing), accounts))
    result["accounts"].sort(key=lambda a: (not a.get("management"), a["reachable"],
                                           -sum(c["status"] == "missing" for c in a["checks"]), a["name"] or ""))
    doc = {"status": "done", "started_at": started, "finished_at": dt.datetime.now(dt.timezone.utc), "requested_by": user,
           "no_connections": not conns, **result, "summary": _summary(result)}
    db[dbmod.META].replace_one({"_id": META_ID}, {"_id": META_ID, **doc}, upsert=True)
    return doc


def start(db, user: Optional[str]) -> bool:
    """Mark a check as running; False if one is already running."""
    now = dt.datetime.now(dt.timezone.utc)
    current = db[dbmod.META].find_one({"_id": META_ID}, {"status": 1, "started_at": 1}) or {}
    started = current.get("started_at")
    if started is not None and started.tzinfo is None:
        started = started.replace(tzinfo=dt.timezone.utc)
    if current.get("status") == "running" and started and now - started < dt.timedelta(minutes=STALE_MINUTES):
        return False
    db[dbmod.META].update_one({"_id": META_ID}, {"$set": {"status": "running", "started_at": now, "requested_by": user}},
                              upsert=True)
    return True


def run_safely(db, user: Optional[str] = None) -> None:
    try:
        run_check(db, user)
    except Exception as exc:  # never leave the check "running" forever
        log.exception("permission check failed")
        db[dbmod.META].update_one({"_id": META_ID}, {"$set": {"status": "failed", "error": f"{exc}"[:500],
                                                             "finished_at": dt.datetime.now(dt.timezone.utc)}})
