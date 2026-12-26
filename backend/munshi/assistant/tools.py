"""Read-only tools the chat assistant can call. Each one queries the organisation's data.

The tools never touch AWS and never change anything: they read what scans and cost imports already stored.
Results are trimmed so one call cannot flood the model's context.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

MAX_RESULT_CHARS = 14000


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    parameters: Dict[str, Any]  # JSON Schema (object)
    fn: Callable[[dict], Any]
    label: str  # short past-tense text for the chat UI, e.g. "Searched inventory"


def _app():
    from ..api import app as A  # lazy: avoids an import cycle with the API module
    return A


def _limit(args: dict, default: int = 20, top: int = 50) -> int:
    try:
        return max(1, min(int(args.get("limit") or default), top))
    except (TypeError, ValueError):
        return default


def _s(args: dict, key: str) -> Optional[str]:
    v = args.get(key)
    return str(v).strip() if v not in (None, "") else None


# ------------------------------------------------------------------- tools
def overview(_args: dict) -> Any:
    return _app().summary()


def list_accounts(_args: dict) -> Any:
    keep = ("account_id", "id", "name", "ou", "email", "resources", "monthly_cost", "mtd_cost", "findings", "risk_score",
            "grade", "last_scan_at", "regions", "status")
    return [{k: a[k] for k in keep if k in a} for a in _app().accounts()]


def inventory_facets(_args: dict) -> Any:
    return _app().inventory_facets("active")


def search_inventory(args: dict) -> Any:
    sort = _s(args, "sort") or "resource_type"
    if sort not in ("resource_type", "name", "region", "account_id", "-monthly_cost", "monthly_cost", "-created_at", "-last_seen"):
        sort = "resource_type"
    res = _app().inventory(account_id=_s(args, "account_id"), region=_s(args, "region"), resource_type=_s(args, "resource_type"),
                           status=_s(args, "status") or "active", q=_s(args, "query"), tag=_s(args, "tag"), sort=sort,
                           page=1, page_size=_limit(args))
    keep = ("resource_type", "resource_id", "name", "account_id", "region", "state", "monthly_cost", "tags", "created_at",
            "last_seen", "status", "arn")
    items = []
    for d in res["items"]:
        item = {k: d[k] for k in keep if d.get(k) not in (None, "", {}, [])}
        cfg = d.get("config") or {}
        small = {k: v for k, v in cfg.items() if isinstance(v, (str, int, float, bool)) and len(str(v)) <= 120}
        if small:
            item["config"] = dict(list(small.items())[:15])
        items.append(item)
    return {"total": res["total"], "returned": len(items), "items": items}


def list_findings(args: dict) -> Any:
    sort = _s(args, "sort") or "severity"
    res = _app().findings(category=_s(args, "category"), severity=_s(args, "severity"), account_id=_s(args, "account_id"),
                          status="open", rule_id=_s(args, "rule_id"), resource_type=_s(args, "resource_type"), q=_s(args, "query"),
                          sort=sort if sort in ("severity", "savings", "recent") else "severity", page=1, page_size=_limit(args))
    keep = ("rule_id", "title", "category", "severity", "account_id", "account_name", "region", "resource_type", "resource_id",
            "resource_name", "message", "detail", "est_monthly_savings", "remediation", "first_seen")
    return {"total_open": res["total"], "returned": len(res["items"]),
            "items": [{k: f[k] for k in keep if f.get(k) not in (None, "")} for f in res["items"]]}


def findings_summary(args: dict) -> Any:
    category = _s(args, "category") or "security"
    if category not in ("security", "cost", "governance"):
        category = "security"
    return _app().findings_summary(category)


def cost_breakdown(args: dict) -> Any:
    group = "account_id" if _s(args, "group_by") == "account" else "service"
    rows = _app().cost_breakdown(group)
    return {"note": "mtd = this month so far; prev_same_period = same days last month; last_month = full last month (USD)",
            "rows": rows[:30]}


def cost_trend(args: dict) -> Any:
    days = max(7, min(int(args.get("days") or 30), 400))
    group = "account_id" if _s(args, "group_by") == "account" else "service"
    return _app().cost_trend(days=days, group_by=group, top=8)


def cost_anomalies(args: dict) -> Any:
    days = max(1, min(int(args.get("days") or 30), 180))
    return _app().cost_anomalies(days=days)[:30]


def monthly_billing(args: dict) -> Any:
    source = "member" if _s(args, "source") == "member" else "organization"
    months = _s(args, "months")
    A = _app()
    billing, picked, accounts = A._billing_args(months, _s(args, "account_id"), source)
    rep = billing.monthly_report(A.db(), picked, accounts, source)
    detail = bool(accounts)
    return {
        "months": [m["month"] for m in rep["months"]], "source": rep["source_label"], "currency": rep["currency"],
        "metric": rep["metric"], "totals_by_month": rep["totals"], "grand_total": rep["grand_total"],
        "accounts": [{"account_id": a["account_id"], "name": a["name"], "months": a["months"], "total": a["total"],
                      **({"services": a["services"][:15]} if detail else {"top_services": [s["service"] for s in a["services"][:3]]}),
                      **({"differs_from_other_source_by": a["compare"]["difference"]} if a.get("compare") else {})}
                     for a in rep["accounts"]],
        "services": rep["services"][:15],
        "available_months": [m["month"] for m in billing.available_months(A.db(), source)][:24],
    }


def finops_overview(_args: dict) -> Any:
    return _app().finops_overview()


def identity_summary(_args: dict) -> Any:
    return _app().identity_summary()


def iam_users(args: dict) -> Any:
    res = _app().identity_users(account_id=_s(args, "account_id"), q=_s(args, "query"), flag=_s(args, "flag"), console=None, has_keys=None,
                                sort="risk", page=1, page_size=_limit(args))
    keep = ("user_name", "account_id", "account_name", "owner", "flags", "console_access", "mfa_active", "admin_via", "privileged_policies",
            "active_key_count", "oldest_active_key_days", "last_activity", "days_since_activity")
    return {"total": res["total"], "returned": len(res["items"]),
            "items": [{k: u[k] for k in keep if u.get(k) not in (None, "", [])} for u in res["items"]]}


def iam_audits(_args: dict) -> Any:
    res = _app().iam_audits()
    keep = ("id", "name", "status", "owner", "started_at", "finished_at", "due_at", "closed_at", "closed_by", "close_note", "error", "summary",
            "progress")
    when = ("name", "enabled", "frequency", "time", "timezone", "next_run_at", "owner")
    return {"total": len(res["audits"]), "audits": [{k: a[k] for k in keep if a.get(k) is not None} for a in res["audits"][:10]],
            "schedules": [{k: s[k] for k in when if s.get(k) is not None} for s in res["schedules"]]}


def iam_audit_users(args: dict) -> Any:
    A = _app()
    audit_id = _s(args, "audit_id")
    if not audit_id:
        latest = next((a for a in A.iam_audits()["audits"] if a["status"] in ("in_review", "closed")), None)
        if not latest:
            return {"total": 0, "items": [], "note": "No IAM audit has finished yet"}
        audit_id = latest["id"]
    audit = A.iam_audit_detail(audit_id)
    group = _s(args, "group")
    res = A.iam_audit_users(audit_id, group=group if group in ("admin", "privileged", "normal", "elevated") else None, q=_s(args, "query"),
                            pending=args.get("pending") is True, page=1, page_size=_limit(args))
    keep = ("user_name", "account_name", "account_id", "category", "admin_via", "privileged_policies", "console_access", "mfa_active",
            "active_key_count", "last_activity", "flags", "activity", "review")
    return {"audit": {k: audit.get(k) for k in ("id", "name", "status", "due_at", "period_start", "period_end", "warnings")},
            "total": res["total"], "returned": len(res["items"]),
            "items": [{k: u[k] for k in keep if u.get(k) not in (None, "", [], {})} for u in res["items"]]}


def aws_activity(args: dict) -> Any:
    days = args.get("days")
    try:
        days = max(0, min(int(days), 3650)) if days not in (None, "") else 7
    except (TypeError, ValueError):
        days = 7
    res = _app().aws_activity_list(account_id=_s(args, "account_id"), region=_s(args, "region"), actor=None, actor_type=_s(args, "identity_type"),
                                   service=_s(args, "service"), risk=_s(args, "risk"), outcome=_s(args, "outcome"), review=_s(args, "review"),
                                   q=_s(args, "query"), flag=None, event_name=_s(args, "event_name"), days=days, page=1, page_size=_limit(args, 25))
    keep = ("event_time", "account_name", "account_id", "region", "actor", "actor_detail", "via", "source_ip", "mfa", "service", "event_name",
            "resources", "outcome", "error_code", "risk", "flags", "review")
    o = res["overview"]
    return {"period_days": days or "all", "total": o["total"], "critical_or_high": o["risky"], "unreviewed_critical_or_high": o["unreviewed_risky"],
            "refused": o["denied"], "root_events": o["root"], "top_actors": o["top_actors"][:5], "top_events": o["top_actions"][:5],
            "last_synced": res["status"].get("last_success"), "items": [{k: e.get(k) for k in keep} for e in res["items"]]}


def scan_status(_args: dict) -> Any:
    A = _app()
    runs = A.scans(limit=5)
    latest = None
    if runs:
        try:
            cl = A.scan_checklist("latest")
            latest = {"scan": cl["scan"], "summary": cl["summary"], "problems": cl.get("problems", [])[:15]}
        except Exception:
            latest = None
    return {"recent_scans": runs, "latest_checklist": latest}


def permission_check(_args: dict) -> Any:
    res = _app().permission_check_result()
    if res.get("status") != "done":
        return res
    problems = []
    for t in (res.get("connections") or []) + (res.get("accounts") or []):
        bad = [{"label": c["label"], "actions": c["actions"], "needed": c["needed"], "status": c["status"], "hint": c.get("hint")}
               for c in t["checks"] if c["status"] in ("missing", "error")]
        if bad or not t.get("reachable", True):
            problems.append({"name": t.get("name"), "account_id": t.get("account_id"), "principal": t.get("principal_arn"),
                             "reachable": t.get("reachable"), "access_error": t.get("access_error"), "problems": bad})
    return {"checked_at": res.get("finished_at"), "summary": res.get("summary"), "identities_with_problems": problems}


S = lambda **props: {"type": "object", "properties": props}  # noqa: E731
STR = lambda d: {"type": "string", "description": d}  # noqa: E731
INT = lambda d: {"type": "integer", "description": d}  # noqa: E731

TOOLS: List[Tool] = [
    Tool("get_overview", "Headline numbers for the whole organisation: accounts, resources, regions, cost this month vs last month, "
         "forecast, open findings by severity, potential savings.", S(), overview, "Read the overview"),
    Tool("list_accounts", "All AWS accounts Munshi tracks, with OU, resource count, cost, risk grade and last scan.",
         S(), list_accounts, "Listed accounts"),
    Tool("inventory_facets", "Which resource types, regions and accounts exist, with counts. Use it to learn the exact "
         "resource_type names (e.g. AWS::EC2::Instance) before search_inventory.", S(), inventory_facets, "Read inventory facets"),
    Tool("search_inventory", "Search AWS resources found by scans (EC2, EBS, RDS, S3, Lambda, load balancers, IAM, etc.).",
         S(query=STR("Free text matched against name, id, ARN and tags"),
           resource_type=STR("Exact CloudFormation-style type, e.g. AWS::EC2::Instance, AWS::S3::Bucket, AWS::RDS::DBInstance"),
           account_id=STR("12-digit AWS account id"), region=STR("e.g. us-east-1, or 'global'"),
           tag=STR("Tag filter 'Key' or 'Key=Value'"), status=STR("active (default) or deleted"),
           sort=STR("resource_type, name, region, account_id, -monthly_cost (most expensive first), -created_at"),
           limit=INT("Max items, 1-50 (default 20)")), search_inventory, "Searched inventory"),
    Tool("list_findings", "Open findings from Munshi's rules: security risks, cost savings and governance issues, each with "
         "remediation. category: security | cost | governance. severity: critical, high, medium, low, info (comma-separated ok).",
         S(category=STR("security, cost or governance"), severity=STR("e.g. critical,high"), account_id=STR("12-digit account id"),
           resource_type=STR("e.g. AWS::S3::Bucket"), rule_id=STR("A specific rule id"), query=STR("Free text"),
           sort=STR("severity (default), savings (biggest monthly savings first) or recent"), limit=INT("Max items, 1-50")),
         list_findings, "Looked up findings"),
    Tool("findings_summary", "Counts of open findings per severity, rule and account for one category.",
         S(category=STR("security (default), cost or governance")), findings_summary, "Summarised findings"),
    Tool("finops_overview", "FinOps view: savings opportunities by rule, Savings Plans / RI coverage and utilisation, idle resources.",
         S(), finops_overview, "Read the FinOps overview"),
    Tool("cost_breakdown", "This month's AWS cost so far by service or by account, compared with the same days last month and "
         "with all of last month. Use for 'what costs the most', 'why did costs go up'.",
         S(group_by=STR("service (default) or account")), cost_breakdown, "Read cost breakdown"),
    Tool("cost_trend", "Daily cost over the last N days for the top services or accounts.",
         S(days=INT("7-400, default 30"), group_by=STR("service (default) or account")), cost_trend, "Read the cost trend"),
    Tool("cost_anomalies", "Unusual daily cost spikes detected per account and service.", S(days=INT("Look back 1-180 days, default 30")),
         cost_anomalies, "Checked cost anomalies"),
    Tool("monthly_billing", "Month-wise bill per account (and per service when account_id is given), e.g. for 'May and June', "
         "'last 3 months', 'June bill of prod'. Without months: the latest 3.",
         S(months=STR("Comma-separated YYYY-MM, e.g. 2026-05,2026-06"), account_id=STR("12-digit account id (comma-separated ok)"),
           source=STR("organization (default, management account view) or member (each account's own Cost Explorer)")),
         monthly_billing, "Read the monthly bill"),
    Tool("identity_summary", "IAM posture summary: users, admins, users without MFA, old or unused access keys, risky roles.",
         S(), identity_summary, "Read the IAM summary"),
    Tool("iam_users", "IAM users ranked by risk, with flags (admin, no_mfa, stale_key, unused_key, inactive, multiple_keys, "
         "direct_policies, no_owner, privileged).",
         S(flag=STR("Only users with this flag"), account_id=STR("12-digit account id"), query=STR("Name contains"),
           limit=INT("Max items, 1-50")), iam_users, "Looked up IAM users"),
    Tool("iam_audits", "IAM audits run in Munshi: status (running, in_review, closed, failed), owner, due date, number of admin, privileged and "
         "normal users, review progress, and the audit schedules.", S(), iam_audits, "Read the IAM audits"),
    Tool("iam_audit_users", "Users in one IAM audit report: why they are admin or privileged, MFA, keys, what they did in AWS in the period "
         "(event counts) and the reviewer's decision. Without audit_id: the latest finished audit.",
         S(audit_id=STR("Audit id from iam_audits"), group=STR("admin, privileged, normal or elevated (admin and privileged)"),
           query=STR("User, account or group name contains"),
           pending={"type": "boolean", "description": "Only users still to be reviewed, or whose agreed change is not done"},
           limit=INT("Max users, 1-50")), iam_audit_users, "Read an IAM audit report"),
    Tool("aws_activity", "AWS activity from CloudTrail: who changed what in the AWS accounts, when, from where (IP), how (console, CLI, "
         "Terraform...), with MFA or not, the result, and risk flags (root use, logging stopped, admin granted, ports opened to the "
         "internet, sign-in without MFA). Only changes and sign-ins, not read-only calls. Use query to find a person, resource name, IP "
         "or access key.",
         S(query=STR("Person, resource name, IP or access key id contains"), account_id=STR("12-digit account id"),
           region=STR("AWS region"), event_name=STR("Exact CloudTrail event name, e.g. DeleteBucket, ConsoleLogin"),
           service=STR("Service, e.g. IAM, EC2, S3"), identity_type=STR("SSOUser, IAMUser, Root, AssumedRole or AWSService"),
           risk=STR("any, high+ (critical and high), critical, high, medium or low"), outcome=STR("success or failure"),
           review=STR("none (not reviewed), expected, suspicious or investigating"), days=INT("Look back this many days (0 = all synced)"),
           limit=INT("Max events, 1-50")), aws_activity, "Looked up AWS activity"),
    Tool("scan_status", "Recent inventory scans and the latest scan's checklist: what was scanned, failed or is pending.",
         S(), scan_status, "Checked scan status"),
    Tool("permission_check", "Result of the last permission check: which AWS permissions Munshi is missing, in which account, "
         "for which identity.", S(), permission_check, "Read the permission check"),
]
BY_NAME = {t.name: t for t in TOOLS}


def run_tool(name: str, args: Any) -> str:
    """Run a tool and return JSON text for the model (errors are returned, not raised)."""
    tool = BY_NAME.get(name)
    if not tool:
        return json.dumps({"error": f"Unknown tool {name}"})
    if not isinstance(args, dict):
        args = {}
    try:
        text = json.dumps(tool.fn(args), default=str)
    except Exception as exc:  # bad arguments, missing data
        detail = getattr(exc, "detail", None) or str(exc)
        return json.dumps({"error": f"{type(exc).__name__}: {detail}"[:500]})
    if len(text) > MAX_RESULT_CHARS:
        text = text[:MAX_RESULT_CHARS] + ' ... [truncated: ask for fewer items or add filters]'
    return text
