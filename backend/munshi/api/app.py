"""REST API consumed by the dashboard."""
from __future__ import annotations

import csv
import datetime as dt
import io
import os
import re
from collections import defaultdict
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, FastAPI, HTTPException, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from .. import __version__
from .. import connections as conns
from .. import credstore
from .. import db as dbmod
from ..config import get_settings
from ..risk.scoring import grade, risk_score
from ..rules import rule_catalog
from .. import exposure
from .. import users
from .auth import User, current_user, require_admin, require_owner, signed_in

router = APIRouter(prefix="/api", dependencies=[Depends(current_user)])

SEV_ORDER = ["critical", "high", "medium", "low", "info"]


def db():
    return dbmod.get_db()


def _clean(doc: Optional[dict]) -> Optional[dict]:
    """Make Mongo documents JSON friendly (datetimes -> ISO)."""
    if doc is None:
        return None

    def conv(v):
        if isinstance(v, dt.datetime):
            if v.tzinfo is None:
                v = v.replace(tzinfo=dt.timezone.utc)
            return v.isoformat()
        if isinstance(v, dict):
            return {k: conv(x) for k, x in v.items()}
        if isinstance(v, list):
            return [conv(x) for x in v]
        return v

    out = conv(doc)
    if "_id" in out:
        out["id"] = out.pop("_id")
    return out


class _SafeCsv:
    """csv.writer that neutralises spreadsheet formulas in cell values (resource names and tags are
    set by whoever can tag a resource in the customer's cloud)."""

    def __init__(self, buf):
        self._w = csv.writer(buf)

    def writerow(self, row):
        self._w.writerow([exposure.csv_safe(v) if isinstance(v, str) else v for v in row])


def _month_bounds(today: dt.date):
    month_start = today.replace(day=1)
    prev_end = month_start - dt.timedelta(days=1)
    prev_start = prev_end.replace(day=1)
    days_in_month = ((month_start + dt.timedelta(days=32)).replace(day=1) - month_start).days
    return month_start, prev_start, prev_end, days_in_month


def _sum_costs(match: dict, group: Optional[str] = None) -> Any:
    pipeline = [{"$match": match}, {"$group": {"_id": f"${group}" if group else None, "total": {"$sum": "$amount"}}}]
    rows = list(db()[dbmod.COSTS].aggregate(pipeline))
    if group:
        return {r["_id"]: round(r["total"], 2) for r in rows}
    return round(rows[0]["total"], 2) if rows else 0.0


def _account_names() -> Dict[str, str]:
    return {a["_id"]: a.get("name") or a["_id"] for a in db()[dbmod.ACCOUNTS].find({}, {"name": 1})}


def _security_counts_by_account() -> Dict[str, Dict[str, int]]:
    rows = db()[dbmod.FINDINGS].aggregate(
        [
            {"$match": {"category": "security", "status": "open"}},
            {"$group": {"_id": {"a": "$account_id", "s": "$severity"}, "n": {"$sum": 1}}},
        ]
    )
    out: Dict[str, Dict[str, int]] = defaultdict(lambda: {s: 0 for s in SEV_ORDER})
    for r in rows:
        out[r["_id"]["a"]][r["_id"]["s"]] = r["n"]
    return out


# --------------------------------------------------------------------- meta
account = APIRouter(prefix="/api")  # also for someone who still has to replace their temporary password


@account.get("/me")
def me(user: User = Depends(signed_in)):
    return {"id": user.id, "email": user.email, "role": user.role, "is_admin": user.is_admin, "version": __version__,
            "must_change_password": user.must_change_password, "organization": users.organization()["name"]}


# --------------------------------------------------------- organisation and users
def _user_call(fn, *args):
    try:
        return fn(*args)
    except users.UserError as exc:
        raise HTTPException(exc.status, str(exc))


class OrganizationIn(BaseModel):
    name: str


@router.get("/organization")
def organization(user: User = Depends(current_user)):
    org = users.organization()
    return {"name": org["name"], "external_id": org["external_id"] if user.is_admin else None}


@router.patch("/organization")
def rename_organization(body: OrganizationIn, user: User = Depends(require_owner)):
    return {"name": _user_call(users.rename_organization, body.name)}


class UserIn(BaseModel):
    email: str
    role: str = "viewer"


class RoleIn(BaseModel):
    role: str


@router.get("/users")
def list_users():
    return _clean({"u": users.everyone()})["u"]


@router.post("/users", status_code=201)
def add_user(body: UserIn, user: User = Depends(require_admin)):
    """The temporary password is in this answer only; it is stored as a hash."""
    added, password = _user_call(users.add, body.email, body.role, user.role)
    return {"user": _clean(users.public(added)), "temporary_password": password}


@router.patch("/users/{user_id}")
def change_role(user_id: str, body: RoleIn, user: User = Depends(require_admin)):
    _user_call(users.set_role, user_id, body.role, user.role)
    return {"id": user_id, "role": body.role}


@router.post("/users/{user_id}/reset-password")
def reset_user_password(user_id: str, user: User = Depends(require_admin)):
    if user_id == user.id:
        raise HTTPException(400, "Use Change password for your own login")
    return {"temporary_password": _user_call(users.reset_password, user_id, user.role)}


@router.delete("/users/{user_id}")
def remove_user(user_id: str, user: User = Depends(require_admin)):
    _user_call(users.remove, user_id, user.role)
    return {"removed": user_id}


@router.get("/rules")
def rules():
    return rule_catalog()


# ------------------------------------------------------------------ summary
@router.get("/summary")
def summary():
    today = dt.date.today()
    month_start, prev_start, prev_end, days_in_month = _month_bounds(today)
    mtd = _sum_costs({"date": {"$gte": month_start.isoformat()}})
    same_period_end = min(prev_start + dt.timedelta(days=today.day - 2), prev_end) if today.day > 1 else prev_start
    last_month_same = _sum_costs({"date": {"$gte": prev_start.isoformat(), "$lte": same_period_end.isoformat()}}) if today.day > 1 else 0.0
    last_month = _sum_costs({"date": {"$gte": prev_start.isoformat(), "$lte": prev_end.isoformat()}})

    meta = db()[dbmod.META].find_one({"_id": "finops"}) or {}
    forecast = None
    fc = meta.get("forecast")
    if fc and fc.get("month") == today.strftime("%Y-%m"):
        forecast = round(mtd + fc["remaining_month"], 2)
    elif today.day > 1 and mtd:
        forecast = round(mtd / (today.day - 1) * days_in_month, 2)

    f = db()[dbmod.FINDINGS]
    by_cat_sev = defaultdict(lambda: defaultdict(int))
    for r in f.aggregate([{"$match": {"status": "open"}}, {"$group": {"_id": {"c": "$category", "s": "$severity"}, "n": {"$sum": 1}}}]):
        by_cat_sev[r["_id"]["c"]][r["_id"]["s"]] = r["n"]
    savings_rows = list(f.aggregate([{"$match": {"status": "open", "category": "cost"}}, {"$group": {"_id": None, "t": {"$sum": "$est_monthly_savings"}}}]))
    savings = round(savings_rows[0]["t"], 2) if savings_rows else 0.0

    res = db()[dbmod.RESOURCES]
    resources_by_type = {
        r["_id"]: r["n"]
        for r in res.aggregate([{"$match": {"status": "active"}}, {"$group": {"_id": "$resource_type", "n": {"$sum": 1}}}])
    }
    accounts = list(db()[dbmod.ACCOUNTS].find({}, {"_id": 1}))
    counts = _security_counts_by_account()
    scores = [risk_score(counts.get(a["_id"], {})) for a in accounts]
    last_scan = db()[dbmod.SCANS].find_one(sort=[("started_at", -1)])

    return {
        "accounts": len(accounts),
        "resources": sum(resources_by_type.values()),
        "resources_by_type": resources_by_type,
        "regions": len(res.distinct("region", {"status": "active"})),
        "cost": {
            "mtd": mtd,
            "last_month_same_period": last_month_same,
            "last_month": last_month,
            "forecast": forecast,
            "currency": "USD",
            "metric": meta.get("cost_metric"),
            "ingested_at": _clean({"t": meta.get("costs_ingested_at")})["t"],
            "commitments": meta.get("commitments") or {},
        },
        "savings_monthly": savings,
        "findings": {cat: dict(v) for cat, v in by_cat_sev.items()},
        "risk": {
            "score": int(sum(scores) / len(scores)) if scores else 100,
            "grade": grade(int(sum(scores) / len(scores)) if scores else 100),
            "accounts_at_risk": sum(1 for s in scores if s < 60),
        },
        "connections": db()[conns.CONNECTIONS].count_documents({}),
        "demo_data": db()[dbmod.ACCOUNTS].count_documents({"source": "demo"}) > 0,
        "anomalies_7d": db()[dbmod.ANOMALIES].count_documents({"date": {"$gte": (today - dt.timedelta(days=7)).isoformat()}}),
        "last_scan": _clean(last_scan),
    }


# ----------------------------------------------------------------- accounts
@router.get("/accounts")
def accounts():
    today = dt.date.today()
    month_start, *_ = _month_bounds(today)
    mtd = _sum_costs({"date": {"$gte": month_start.isoformat()}}, "account_id")
    res_counts = {
        r["_id"]: r["n"]
        for r in db()[dbmod.RESOURCES].aggregate([{"$match": {"status": "active"}}, {"$group": {"_id": "$account_id", "n": {"$sum": 1}}}])
    }
    savings = {
        r["_id"]: round(r["t"], 2)
        for r in db()[dbmod.FINDINGS].aggregate(
            [{"$match": {"status": "open", "category": "cost"}}, {"$group": {"_id": "$account_id", "t": {"$sum": "$est_monthly_savings"}}}]
        )
    }
    counts = _security_counts_by_account()
    out = []
    for acct in db()[dbmod.ACCOUNTS].find().sort("name", 1):
        c = counts.get(acct["_id"], {s: 0 for s in SEV_ORDER})
        score = risk_score(c)
        row = _clean(acct)
        row.update(
            {
                "resources": res_counts.get(acct["_id"], 0),
                "mtd_cost": mtd.get(acct["_id"], 0.0),
                "savings_monthly": savings.get(acct["_id"], 0.0),
                "security_findings": dict(c),
                "risk_score": score,
                "risk_grade": grade(score),
            }
        )
        out.append(row)
    return out


# ---------------------------------------------------------------- inventory
def _inventory_query(account_id, region, resource_type, status, q, tag) -> dict:
    query: Dict[str, Any] = {}
    if account_id:
        query["account_id"] = account_id
    if region:
        query["region"] = region
    if resource_type:
        query["resource_type"] = resource_type
    if status != "all":
        query["status"] = status
    if q:
        rx = {"$regex": re.escape(q), "$options": "i"}
        query["$or"] = [{"name": rx}, {"resource_id": rx}, {"arn": rx}]
    if tag:
        key, _, value = tag.partition("=")
        query[f"tags.{key}"] = value if value else {"$exists": True}
    return query


@router.get("/inventory")
def inventory(
    account_id: Optional[str] = None,
    region: Optional[str] = None,
    resource_type: Optional[str] = None,
    status: str = "active",
    q: Optional[str] = None,
    tag: Optional[str] = Query(None, description="Key or Key=Value"),
    sort: str = "resource_type",
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=500),
):
    query = _inventory_query(account_id, region, resource_type, status, q, tag)
    coll = db()[dbmod.RESOURCES]
    direction = -1 if sort.startswith("-") else 1
    field = sort.lstrip("-")
    if field not in ("resource_type", "name", "region", "account_id", "monthly_cost", "created_at", "last_seen"):
        field = "resource_type"
    cursor = coll.find(query).sort([(field, direction), ("_id", 1)]).skip((page - 1) * page_size).limit(page_size)
    return {"total": coll.count_documents(query), "page": page, "page_size": page_size, "items": [_clean(d) for d in cursor]}


@router.get("/inventory/facets")
def inventory_facets(status: str = "active"):
    match = {} if status == "all" else {"status": status}
    coll = db()[dbmod.RESOURCES]

    def facet(field):
        rows = coll.aggregate([{"$match": match}, {"$group": {"_id": f"${field}", "n": {"$sum": 1}}}, {"$sort": {"n": -1}}])
        return [{"value": r["_id"], "count": r["n"]} for r in rows if r["_id"]]

    names = _account_names()
    accounts = facet("account_id")
    for a in accounts:
        a["label"] = names.get(a["value"], a["value"])
    return {"resource_type": facet("resource_type"), "region": facet("region"), "account_id": accounts}


@router.get("/inventory/export.csv")
def inventory_export(
    account_id: Optional[str] = None, region: Optional[str] = None, resource_type: Optional[str] = None,
    status: str = "active", q: Optional[str] = None, tag: Optional[str] = None,
):
    query = _inventory_query(account_id, region, resource_type, status, q, tag)
    required = get_settings().required_tags

    def rows():
        buf = io.StringIO()
        writer = _SafeCsv(buf)
        writer.writerow(["account_id", "region", "resource_type", "resource_id", "name", "state", "arn",
                         "est_monthly_cost_usd", "created_at", "first_seen", "last_seen", *[f"tag:{t}" for t in required]])
        yield buf.getvalue()
        for d in db()[dbmod.RESOURCES].find(query).sort([("account_id", 1), ("resource_type", 1)]):
            buf.seek(0)
            buf.truncate()
            tags = d.get("tags") or {}
            writer.writerow([d.get("account_id"), d.get("region"), d.get("resource_type"), d.get("resource_id"), d.get("name"),
                             d.get("state"), d.get("arn") or "", d.get("monthly_cost") if d.get("monthly_cost") is not None else "",
                             d.get("created_at") or "", d.get("first_seen") or "", d.get("last_seen") or "",
                             *[tags.get(t, "") for t in required]])
            yield buf.getvalue()

    name = f"munshi-inventory-{dt.date.today().isoformat()}.csv"
    return StreamingResponse(rows(), media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="{name}"'})


# ------------------------------------------------------- internet-facing assets
class AssetFields(BaseModel):
    key: Optional[str] = None
    name: Optional[str] = None
    asset_type: Optional[str] = None
    kind: Optional[str] = None
    public_ips: Optional[Any] = None
    fqdns: Optional[Any] = None
    ports: Optional[str] = None
    technology: Optional[str] = None
    hosting: Optional[str] = None
    patch_status: Optional[str] = None
    tls_expiry: Optional[str] = None
    tls_issuer: Optional[str] = None
    purpose: Optional[str] = None
    owner: Optional[str] = None
    support_team: Optional[str] = None
    criticality: Optional[str] = None
    lifecycle: Optional[str] = None
    notes: Optional[str] = None


def _exposure_call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except exposure.ExposureError as exc:
        raise HTTPException(400 if "not found" not in str(exc) else 404, str(exc))


@router.get("/exposure")
def exposure_list(q: Optional[str] = None, asset_type: Optional[str] = None, criticality: Optional[str] = None,
                  account_id: Optional[str] = None, flag: Optional[str] = None, status: Optional[str] = None):
    assets = exposure.build()
    items = exposure.filter_assets(assets, q, asset_type, criticality, account_id, flag, status)
    return {"summary": exposure.summary(assets), "total": len(items), "items": [_clean(a) for a in items],
            "options": {"asset_types": exposure.ASSET_TYPES, "criticality": exposure.CRITICALITY, "lifecycle": exposure.LIFECYCLE}}


@router.get("/exposure/export.csv")
def exposure_export(q: Optional[str] = None, asset_type: Optional[str] = None, criticality: Optional[str] = None,
                    account_id: Optional[str] = None, flag: Optional[str] = None, status: Optional[str] = None):
    items = exposure.filter_assets(exposure.build(), q, asset_type, criticality, account_id, flag, status)
    buf = io.StringIO()
    writer = _SafeCsv(buf)
    writer.writerow(exposure.CSV_HEADER)
    for a in items:
        writer.writerow(exposure.csv_row(a))
    name = f"munshi-internet-facing-assets-{dt.date.today().isoformat()}.csv"
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.put("/exposure/assets")
def exposure_update(body: AssetFields, user: User = Depends(require_admin)):
    """Business context for any asset; manual assets also accept their technical fields."""
    fields = body.model_dump(exclude_unset=True)
    key = fields.pop("key", None) or ""
    if key.startswith("manual:"):
        _exposure_call(exposure.save_manual, fields, user.email, key[len("manual:"):])
    else:
        if not db()[dbmod.RESOURCES].find_one({"_id": key}, {"_id": 1}):
            raise HTTPException(404, "Asset not found")
        _exposure_call(exposure.set_business_fields, key, fields, user.email)
    return {"updated": key}


@router.post("/exposure/assets", status_code=201)
def exposure_create(body: AssetFields, user: User = Depends(require_admin)):
    fields = body.model_dump(exclude_unset=True)
    fields.pop("key", None)
    asset_id = _exposure_call(exposure.save_manual, fields, user.email)
    return {"key": f"manual:{asset_id}"}


@router.delete("/exposure/assets/{asset_id}")
def exposure_delete(asset_id: str, user: User = Depends(require_admin)):
    _exposure_call(exposure.delete_manual, asset_id)
    return {"deleted": f"manual:{asset_id}"}


@router.get("/inventory/{resource_key:path}")
def inventory_item(resource_key: str):
    doc = db()[dbmod.RESOURCES].find_one({"_id": resource_key})
    if not doc:
        raise HTTPException(404, "Resource not found")
    findings = db()[dbmod.FINDINGS].find({"resource_key": resource_key}).sort([("status", 1), ("severity_rank", 1)])
    return {"resource": _clean(doc), "findings": [_clean(f) for f in findings]}


# -------------------------------------------------------------------- costs
@router.get("/costs/trend")
def cost_trend(days: int = Query(90, ge=7, le=400), group_by: str = Query("service", pattern="^(service|account_id)$"), top: int = Query(8, ge=1, le=20)):
    since = (dt.date.today() - dt.timedelta(days=days)).isoformat()
    rows = db()[dbmod.COSTS].aggregate(
        [
            {"$match": {"date": {"$gte": since}}},
            {"$group": {"_id": {"d": "$date", "k": f"${group_by}"}, "t": {"$sum": "$amount"}}},
        ]
    )
    by_key: Dict[str, Dict[str, float]] = defaultdict(lambda: defaultdict(float))
    dates = set()
    for r in rows:
        by_key[r["_id"]["k"]][r["_id"]["d"]] += r["t"]
        dates.add(r["_id"]["d"])
    dates_sorted = sorted(dates)
    totals = sorted(by_key.items(), key=lambda kv: -sum(kv[1].values()))
    names = _account_names() if group_by == "account_id" else {}
    series = []
    for key, values in totals[:top]:
        series.append({"key": key, "label": names.get(key, key), "total": round(sum(values.values()), 2),
                       "values": [round(values.get(d, 0.0), 2) for d in dates_sorted]})
    if len(totals) > top:
        other = defaultdict(float)
        for _, values in totals[top:]:
            for d, v in values.items():
                other[d] += v
        series.append({"key": "Other", "label": "Other", "total": round(sum(other.values()), 2),
                       "values": [round(other.get(d, 0.0), 2) for d in dates_sorted]})
    return {"dates": dates_sorted, "series": series}


@router.get("/costs/breakdown")
def cost_breakdown(group_by: str = Query("service", pattern="^(service|account_id)$")):
    today = dt.date.today()
    month_start, prev_start, prev_end, _ = _month_bounds(today)
    current = _sum_costs({"date": {"$gte": month_start.isoformat()}}, group_by)
    same_end = min(prev_start + dt.timedelta(days=max(today.day - 2, 0)), prev_end)
    previous = _sum_costs({"date": {"$gte": prev_start.isoformat(), "$lte": same_end.isoformat()}}, group_by)
    last_full = _sum_costs({"date": {"$gte": prev_start.isoformat(), "$lte": prev_end.isoformat()}}, group_by)
    names = _account_names() if group_by == "account_id" else {}
    keys = set(current) | set(previous)
    out = []
    for k in keys:
        cur, prev = current.get(k, 0.0), previous.get(k, 0.0)
        out.append({"key": k, "label": names.get(k, k), "mtd": cur, "prev_same_period": prev, "last_month": last_full.get(k, 0.0),
                    "delta": round(cur - prev, 2), "delta_pct": round((cur - prev) / prev * 100, 1) if prev else None})
    return sorted(out, key=lambda r: -r["mtd"])


@router.get("/costs/anomalies")
def cost_anomalies(days: int = Query(30, ge=1, le=180)):
    since = (dt.date.today() - dt.timedelta(days=days)).isoformat()
    names = _account_names()
    rows = db()[dbmod.ANOMALIES].find({"date": {"$gte": since}}).sort([("date", -1), ("delta", -1)])
    return [{**_clean(r), "account_name": names.get(r["account_id"], r["account_id"])} for r in rows]


# ------------------------------------------------------- monthly billing
SOURCE_Q = Query("organization", pattern="^(organization|member)$",
                 description="organization = management account's view; member = each account's own Cost Explorer")


def _billing_args(months: Optional[str], account_id: Optional[str], source: str = "organization"):
    from ..finops import billing

    try:
        picked = billing.parse_months(months)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    if not picked:
        picked = sorted(m["month"] for m in billing.available_months(db(), source)[:3])
    accounts = [a.strip() for a in (account_id or "").split(",") if a.strip()] or None
    return billing, picked, accounts


@router.get("/costs/months")
def billing_months(source: str = SOURCE_Q):
    """Months with billing data, newest first."""
    from ..finops import billing

    meta = db()[dbmod.META].find_one({"_id": "finops"}) or {}
    own = meta.get("own_billing") or {}
    return {"months": billing.available_months(db(), source), "ingested_at": _clean({"t": meta.get("costs_ingested_at")})["t"],
            "metric": meta.get("cost_metric"),
            "own_billing": {"accounts_ok": sum(1 for v in own.values() if v.get("ok")),
                            "accounts_failed": sum(1 for v in own.values() if not v.get("ok"))}}


@router.get("/costs/monthly")
def billing_report(months: Optional[str] = Query(None, description="Comma-separated YYYY-MM; default: latest 3"),
                   account_id: Optional[str] = Query(None, description="Comma-separated account IDs"),
                   source: str = SOURCE_Q):
    billing, picked, accounts = _billing_args(months, account_id, source)
    return billing.monthly_report(db(), picked, accounts, source)


@router.get("/costs/monthly/export.xlsx")
def billing_export(months: Optional[str] = None, account_id: Optional[str] = None, source: str = SOURCE_Q):
    billing, picked, accounts = _billing_args(months, account_id, source)
    report = billing.monthly_report(db(), picked, accounts, source)
    data = billing.to_xlsx(report, users.organization()["name"])
    span = f"{picked[0]}_to_{picked[-1]}" if len(picked) > 1 else (picked[0] if picked else "empty")
    if source == "member":
        span += "-own-billing"
    return StreamingResponse(
        io.BytesIO(data),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="munshi-billing-{span}.xlsx"'},
    )


@router.get("/finops/overview")
def finops_overview():
    f = db()[dbmod.FINDINGS]
    by_rule = [
        {"rule_id": r["_id"]["rule"], "title": r["_id"]["title"], "count": r["n"], "savings": round(r["t"], 2)}
        for r in f.aggregate([
            {"$match": {"status": "open", "category": "cost"}},
            {"$group": {"_id": {"rule": "$rule_id", "title": "$title"}, "n": {"$sum": 1}, "t": {"$sum": "$est_monthly_savings"}}},
        ])
    ]
    by_rule.sort(key=lambda r: -r["savings"])
    from ..rules.governance import TAGGABLE

    taggable = db()[dbmod.RESOURCES].count_documents({"status": "active", "resource_type": {"$in": TAGGABLE}})
    untagged = f.count_documents({"status": "open", "rule_id": "MISSING_REQUIRED_TAGS"})
    meta = db()[dbmod.META].find_one({"_id": "finops"}) or {}
    unallocated = list(db()[dbmod.RESOURCES].aggregate([
        {"$match": {"status": "active", "resource_type": {"$in": TAGGABLE}}},
        {"$group": {"_id": None, "t": {"$sum": {"$ifNull": ["$monthly_cost", 0]}}}},
    ]))
    return {
        "savings_by_rule": by_rule,
        "total_savings": round(sum(r["savings"] for r in by_rule), 2),
        "tag_compliance": {
            "required_tags": get_settings().required_tags,
            "taggable_resources": taggable,
            "non_compliant": untagged,
            "compliance_pct": round((taggable - untagged) / taggable * 100, 1) if taggable else 100.0,
        },
        "estimated_run_rate": round(unallocated[0]["t"], 2) if unallocated else 0.0,
        "commitments": meta.get("commitments") or {},
        "cost_metric": meta.get("cost_metric"),
    }


# ----------------------------------------------------------------- findings
def _findings_query(category, severity, account_id, status, rule_id, resource_type, q) -> dict:
    query: Dict[str, Any] = {}
    if category:
        query["category"] = {"$in": category.split(",")}
    if severity:
        query["severity"] = {"$in": severity.split(",")}
    if account_id:
        query["account_id"] = account_id
    if status != "all":
        query["status"] = status
    if rule_id:
        query["rule_id"] = rule_id
    if resource_type:
        query["resource_type"] = resource_type
    if q:
        rx = {"$regex": re.escape(q), "$options": "i"}
        query["$or"] = [{"resource_name": rx}, {"resource_id": rx}, {"title": rx}]
    return query


@router.get("/findings")
def findings(
    category: Optional[str] = None, severity: Optional[str] = None, account_id: Optional[str] = None,
    status: str = "open", rule_id: Optional[str] = None, resource_type: Optional[str] = None, q: Optional[str] = None,
    sort: str = "severity", page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=500),
):
    query = _findings_query(category, severity, account_id, status, rule_id, resource_type, q)
    order = {
        "severity": [("severity_rank", 1), ("est_monthly_savings", -1), ("_id", 1)],
        "savings": [("est_monthly_savings", -1), ("severity_rank", 1), ("_id", 1)],
        "recent": [("first_seen", -1), ("_id", 1)],
    }.get(sort, [("severity_rank", 1), ("_id", 1)])
    coll = db()[dbmod.FINDINGS]
    names = _account_names()
    items = [
        {**_clean(d), "account_name": names.get(d["account_id"], d["account_id"])}
        for d in coll.find(query).sort(order).skip((page - 1) * page_size).limit(page_size)
    ]
    return {"total": coll.count_documents(query), "page": page, "page_size": page_size, "items": items}


@router.get("/findings/summary")
def findings_summary(category: str = "security"):
    f = db()[dbmod.FINDINGS]
    match = {"status": "open", "category": {"$in": category.split(",")}}
    by_sev = {r["_id"]: r["n"] for r in f.aggregate([{"$match": match}, {"$group": {"_id": "$severity", "n": {"$sum": 1}}}])}
    by_rule = [
        {"rule_id": r["_id"]["r"], "title": r["_id"]["t"], "severity": r["_id"]["s"], "count": r["n"]}
        for r in f.aggregate([{"$match": match}, {"$group": {"_id": {"r": "$rule_id", "t": "$title", "s": "$severity"}, "n": {"$sum": 1}}}])
    ]
    by_rule.sort(key=lambda r: (SEV_ORDER.index(r["severity"]) if r["severity"] in SEV_ORDER else 9, -r["count"]))
    by_type = {r["_id"]: r["n"] for r in f.aggregate([{"$match": match}, {"$group": {"_id": "$resource_type", "n": {"$sum": 1}}}])}
    week_ago = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=7)
    return {
        "by_severity": {s: by_sev.get(s, 0) for s in SEV_ORDER},
        "by_rule": by_rule,
        "by_resource_type": by_type,
        "new_7d": f.count_documents({**match, "first_seen": {"$gte": week_ago}}),
        "resolved_7d": f.count_documents({"category": match["category"], "status": "resolved", "resolved_at": {"$gte": week_ago}}),
        "suppressed": f.count_documents({"category": match["category"], "status": "suppressed"}),
    }


class FindingAction(BaseModel):
    action: str  # "suppress" | "reopen"
    reason: Optional[str] = None
    expires_at: Optional[dt.datetime] = None


@router.patch("/findings/{finding_id}")
def update_finding(finding_id: str, body: FindingAction, user: User = Depends(require_admin)):
    coll = db()[dbmod.FINDINGS]
    if not coll.find_one({"_id": finding_id}, {"_id": 1}):
        raise HTTPException(404, "Finding not found")
    now = dt.datetime.now(dt.timezone.utc)
    event = {"action": body.action, "by": user.email, "at": now, "reason": body.reason}
    if body.action == "suppress":
        if not body.reason or len(body.reason.strip()) < 5:
            raise HTTPException(400, "A justification of at least 5 characters is required")
        update = {"$set": {"status": "suppressed", "suppression": {"by": user.email, "at": now, "reason": body.reason.strip(),
                                                                  "expires_at": body.expires_at}}}
    elif body.action == "reopen":
        update = {"$set": {"status": "open"}, "$unset": {"suppression": ""}}
    else:
        raise HTTPException(400, "action must be 'suppress' or 'reopen'")
    update["$push"] = {"history": event}
    coll.update_one({"_id": finding_id}, update)
    return _clean(coll.find_one({"_id": finding_id}))


@router.get("/risk/scores")
def risk_scores():
    counts = _security_counts_by_account()
    names = _account_names()
    out = []
    for account_id in names:
        c = counts.get(account_id, {s: 0 for s in SEV_ORDER})
        score = risk_score(c)
        out.append({"account_id": account_id, "account_name": names[account_id], "score": score, "grade": grade(score), "counts": dict(c)})
    return sorted(out, key=lambda r: r["score"])


# ----------------------------------------------------------------- identity
IAM_USER = "AWS::IAM::User"


def _identity_query(account_id, q, flag, console, has_keys=None) -> dict:
    query: Dict[str, Any] = {"resource_type": IAM_USER, "status": "active"}
    if has_keys is not None:
        query["config.active_key_count"] = {"$gt": 0} if has_keys else {"$in": [0, None]}
    if account_id:
        query["account_id"] = account_id
    if flag:
        query["config.flags"] = {"$all": flag.split(",")}
    if console is not None:
        query["config.console_access"] = console
    if q:
        rx = {"$regex": re.escape(q), "$options": "i"}
        query["$or"] = [{"name": rx}, {"arn": rx}, {"config.access_keys.id": rx}, {"tags.Owner": rx}, {"config.groups": rx}]
    return query


def _identity_row(d: dict, names: Dict[str, str]) -> dict:
    cfg = d.get("config") or {}
    row = _clean({
        "_id": d["_id"], "account_id": d["account_id"], "account_name": names.get(d["account_id"], d["account_id"]),
        "user_name": d.get("resource_id"), "arn": d.get("arn"), "created_at": d.get("created_at"),
        "owner": (d.get("tags") or {}).get("Owner"), "tags": d.get("tags") or {}, "last_seen": d.get("last_seen"),
        **{k: cfg.get(k) for k in (
            "console_access", "mfa_active", "mfa_types", "mfa_devices", "password_last_used", "password_last_changed",
            "access_keys", "active_key_count", "oldest_active_key_days", "groups", "attached_policies", "inline_policies",
            "admin_via", "is_admin", "privileged_policies", "permissions_boundary", "last_activity", "days_since_activity",
            "signing_certificates", "flags")},
    })
    return row


@router.get("/identity/summary")
def identity_summary():
    from ..identity import FLAG_LABELS

    res = db()[dbmod.RESOURCES]
    names = _account_names()
    users = list(res.find({"resource_type": IAM_USER, "status": "active"},
                          {"account_id": 1, "config.flags": 1, "config.console_access": 1, "config.mfa_active": 1,
                           "config.active_key_count": 1, "config.is_admin": 1}))
    flags: Dict[str, int] = defaultdict(int)
    per_account: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
    console = console_mfa = keys = 0
    for u in users:
        cfg = u.get("config") or {}
        acct = per_account[u["account_id"]]
        acct["users"] += 1
        for f in cfg.get("flags") or []:
            flags[f] += 1
            acct[f] += 1
        if cfg.get("console_access"):
            console += 1
            console_mfa += 1 if cfg.get("mfa_active") else 0
        keys += cfg.get("active_key_count") or 0
    roots = []
    for a in res.find({"resource_type": "AWS::Account::Settings", "status": "active"}):
        cfg = a.get("config") or {}
        roots.append(_clean({"account_id": a["account_id"], "account_name": names.get(a["account_id"], a["account_id"]),
                             "root_mfa_enabled": cfg.get("root_mfa_enabled"), "root_access_keys_present": cfg.get("root_access_keys_present"),
                             "root_password_last_used": cfg.get("root_password_last_used"), "password_policy": cfg.get("password_policy"),
                             "iam_roles": cfg.get("iam_roles")}))
    roots.sort(key=lambda r: (bool(r["root_mfa_enabled"]), not r["root_access_keys_present"]))
    return {
        "users": len(users),
        "console_users": console,
        "mfa_coverage_pct": round(console_mfa / console * 100, 1) if console else 100.0,
        "active_keys": keys,
        "flags": {f: flags.get(f, 0) for f in FLAG_LABELS},
        "flag_labels": FLAG_LABELS,
        "root_accounts": roots,
        "by_account": sorted(
            [{"account_id": k, "account_name": names.get(k, k), **dict(v)} for k, v in per_account.items()],
            key=lambda r: (-r.get("admin", 0), -r.get("no_mfa", 0), -r["users"])),
    }


@router.get("/identity/users")
def identity_users(
    account_id: Optional[str] = None, q: Optional[str] = None, flag: Optional[str] = None,
    console: Optional[bool] = None, sort: str = "risk", has_keys: Optional[bool] = None,
    page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=500),
):
    query = _identity_query(account_id, q, flag, console, has_keys)
    coll = db()[dbmod.RESOURCES]
    names = _account_names()
    if sort == "risk":
        # Rank in Python: admin without MFA first, then by number of flags (user counts are small).
        weight = {"admin": 50, "no_mfa": 40, "stale_key": 15, "unused_key": 10, "inactive": 10, "privileged": 8,
                  "multiple_keys": 5, "direct_policies": 2, "no_owner": 1}
        docs = list(coll.find(query))
        docs.sort(key=lambda d: (-sum(weight.get(f, 0) for f in (d.get("config") or {}).get("flags") or []), d.get("name") or ""))
        page_docs = docs[(page - 1) * page_size: page * page_size]
        total = len(docs)
    else:
        order = {"name": [("name", 1)], "activity": [("config.days_since_activity", -1)], "key_age": [("config.oldest_active_key_days", -1)],
                 "created": [("created_at", -1)]}.get(sort, [("name", 1)])
        page_docs = list(coll.find(query).sort(order + [("_id", 1)]).skip((page - 1) * page_size).limit(page_size))
        total = coll.count_documents(query)
    return {"total": total, "page": page, "page_size": page_size, "items": [_identity_row(d, names) for d in page_docs]}


@router.get("/identity/users.csv")
def identity_users_csv(account_id: Optional[str] = None, q: Optional[str] = None, flag: Optional[str] = None, console: Optional[bool] = None,
                       has_keys: Optional[bool] = None):
    query = _identity_query(account_id, q, flag, console, has_keys)
    names = _account_names()

    def fmt(v):
        if isinstance(v, dt.datetime):
            return v.isoformat()
        return "" if v is None else v

    def rows():
        buf = io.StringIO()
        w = _SafeCsv(buf)
        w.writerow(["account_id", "account_name", "user_name", "arn", "owner", "created_at", "console_access", "mfa_active", "mfa_types",
                    "password_last_used", "last_activity", "days_since_activity", "active_keys", "oldest_active_key_days",
                    "access_key_ids", "keys_last_used", "groups", "attached_policies", "inline_policies", "admin_via",
                    "permissions_boundary", "flags"])
        yield buf.getvalue()
        for d in db()[dbmod.RESOURCES].find(query).sort([("account_id", 1), ("name", 1)]):
            buf.seek(0)
            buf.truncate()
            c = d.get("config") or {}
            keys = [k for k in c.get("access_keys") or [] if k.get("status") == "Active"]
            w.writerow([d["account_id"], names.get(d["account_id"], ""), d.get("resource_id"), d.get("arn"), (d.get("tags") or {}).get("Owner", ""),
                        fmt(d.get("created_at")), c.get("console_access"), c.get("mfa_active"), ";".join(c.get("mfa_types") or []),
                        fmt(c.get("password_last_used")), fmt(c.get("last_activity")), fmt(c.get("days_since_activity")),
                        c.get("active_key_count", 0), fmt(c.get("oldest_active_key_days")), ";".join(k["id"] for k in keys),
                        ";".join(fmt(k.get("last_used")) or "never" for k in keys), ";".join(c.get("groups") or []),
                        ";".join(c.get("attached_policies") or []), ";".join(c.get("inline_policies") or []),
                        ";".join(c.get("admin_via") or []), c.get("permissions_boundary") or "", ";".join(c.get("flags") or [])])
            yield buf.getvalue()

    return StreamingResponse(rows(), media_type="text/csv",
                             headers={"Content-Disposition": f'attachment; filename="munshi-iam-users-{dt.date.today()}.csv"'})


IAM_ROLE, SSO_USER, SSO_GROUP, SSO_PS = "AWS::IAM::Role", "AWS::SSO::User", "AWS::SSO::Group", "AWS::SSO::PermissionSet"
ROLE_WEIGHT = {"wildcard_trust": 100, "oidc_unrestricted": 90, "external_trust": 30, "no_external_id": 20, "admin": 25,
               "no_boundary_admin": 10, "privileged": 8, "unused": 5}
SSO_WEIGHT = {"admin": 30, "privileged": 10, "direct_assignment": 4, "no_access": 2, "local_user": 1}


def _flag_query(rtype: str, account_id, q, flag, extra: Optional[dict] = None, search=("name", "arn")) -> dict:
    query: Dict[str, Any] = {"resource_type": rtype, "status": "active", **(extra or {})}
    if account_id:
        query["account_id"] = account_id
    if flag:
        query["config.flags"] = {"$all": flag.split(",")}
    if q:
        rx = {"$regex": re.escape(q), "$options": "i"}
        query["$or"] = [{f: rx} for f in search]
    return query


def _ranked(query: dict, weight: Dict[str, int], page: int, page_size: int, sort: str, orders: Dict[str, list]):
    coll = db()[dbmod.RESOURCES]
    if sort == "risk":
        docs = list(coll.find(query))
        docs.sort(key=lambda d: (-sum(weight.get(f, 0) for f in (d.get("config") or {}).get("flags") or []), d.get("name") or ""))
        return len(docs), docs[(page - 1) * page_size: page * page_size]
    order = orders.get(sort, [("name", 1)])
    return coll.count_documents(query), list(coll.find(query).sort(order + [("_id", 1)]).skip((page - 1) * page_size).limit(page_size))


def _base_row(d: dict, names: Dict[str, str]) -> dict:
    return {"_id": d["_id"], "account_id": d["account_id"], "account_name": names.get(d["account_id"], d["account_id"]),
            "name": d.get("name"), "arn": d.get("arn"), "created_at": d.get("created_at"), "tags": d.get("tags") or {},
            "region": d.get("region"), "last_seen": d.get("last_seen")}


@router.get("/identity/roles")
def identity_roles(
    account_id: Optional[str] = None, q: Optional[str] = None, flag: Optional[str] = None, kind: Optional[str] = None,
    sort: str = "risk", page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=500),
):
    extra = {"config.role_kind": kind} if kind else {}
    query = _flag_query(IAM_ROLE, account_id, q, flag, extra,
                        ("name", "arn", "config.trusted_principals", "config.attached_policies"))
    total, docs = _ranked(query, ROLE_WEIGHT, page, page_size, sort,
                          {"last_used": [("config.days_since_used", -1)], "created": [("created_at", -1)]})
    names = _account_names()
    items = [_clean({**_base_row(d, names), **(d.get("config") or {})}) for d in docs]
    return {"total": total, "page": page, "page_size": page_size, "items": items}


@router.get("/identity/sso/users")
def identity_sso_users(
    account_id: Optional[str] = None, target_account: Optional[str] = None, q: Optional[str] = None, flag: Optional[str] = None,
    permission_set: Optional[str] = None, sort: str = "risk",
    page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=500),
):
    extra: Dict[str, Any] = {}
    if target_account:
        extra["config.accounts"] = target_account
    if permission_set:
        extra["config.permission_sets"] = permission_set
    query = _flag_query(SSO_USER, account_id, q, flag, extra,
                        ("name", "config.display_name", "config.email", "config.groups", "config.permission_sets"))
    total, docs = _ranked(query, SSO_WEIGHT, page, page_size, sort, {"accounts": [("config.accounts", -1)]})
    names = _account_names()
    items = []
    for d in docs:
        cfg = dict(d.get("config") or {})
        cfg["assignments"] = [dict(a, account_name=names.get(a.get("account_id"), a.get("account_id"))) for a in cfg.get("assignments") or []]
        items.append(_clean({**_base_row(d, names), **cfg}))
    return {"total": total, "page": page, "page_size": page_size, "items": items}


@router.get("/identity/sso/permission-sets")
def identity_permission_sets():
    names = _account_names()
    out = []
    for d in db()[dbmod.RESOURCES].find({"resource_type": SSO_PS, "status": "active"}).sort("name", 1):
        cfg = dict(d.get("config") or {})
        users = db()[dbmod.RESOURCES].count_documents({"resource_type": SSO_USER, "status": "active", "config.permission_sets": d.get("name")})
        cfg["assignments"] = [dict(a, account_name=names.get(a.get("account_id"), a.get("account_id"))) for a in cfg.get("assignments") or []]
        out.append(_clean({**_base_row(d, names), **cfg, "users": users}))
    out.sort(key=lambda p: (not p.get("is_admin"), -len(p.get("accounts") or []), p.get("name") or ""))
    groups = [_clean({**_base_row(d, names), **(d.get("config") or {})})
              for d in db()[dbmod.RESOURCES].find({"resource_type": SSO_GROUP, "status": "active"}).sort("name", 1)]
    return {"permission_sets": out, "groups": groups}


@router.get("/identity/overview")
def identity_overview():
    """Counts for the Identity page tabs: IAM roles + Identity Center."""
    from ..identity import PERMISSION_SET_FLAG_LABELS, ROLE_FLAG_LABELS, SSO_FLAG_LABELS

    res = db()[dbmod.RESOURCES]

    def flag_counts(rtype, labels):
        counts = {f: 0 for f in labels}
        total = 0
        for d in res.find({"resource_type": rtype, "status": "active"}, {"config.flags": 1}):
            total += 1
            for f in (d.get("config") or {}).get("flags") or []:
                if f in counts:
                    counts[f] += 1
        return total, counts

    roles, role_flags = flag_counts(IAM_ROLE, ROLE_FLAG_LABELS)
    kinds: Dict[str, int] = defaultdict(int)
    for d in res.find({"resource_type": IAM_ROLE, "status": "active"}, {"config.role_kind": 1}):
        kinds[(d.get("config") or {}).get("role_kind") or "internal"] += 1
    sso_users, sso_flags = flag_counts(SSO_USER, SSO_FLAG_LABELS)
    psets, ps_flags = flag_counts(SSO_PS, PERMISSION_SET_FLAG_LABELS)
    instance = res.find_one({"resource_type": SSO_USER, "status": "active"}, {"account_id": 1, "region": 1})
    return {
        "roles": {"total": roles, "flags": role_flags, "labels": ROLE_FLAG_LABELS, "kinds": dict(kinds)},
        "sso": {"enabled": bool(psets or sso_users), "users": sso_users, "flags": sso_flags, "labels": SSO_FLAG_LABELS,
                "groups": res.count_documents({"resource_type": SSO_GROUP, "status": "active"}),
                "permission_sets": psets, "ps_flags": ps_flags, "ps_labels": PERMISSION_SET_FLAG_LABELS,
                "home_account": (instance or {}).get("account_id"), "home_region": (instance or {}).get("region")},
    }


# -------------------------------------------------------------------- scans
@router.get("/scans")
def scans(limit: int = Query(20, ge=1, le=100)):
    return [_clean(s) for s in db()[dbmod.SCANS].find().sort("started_at", -1).limit(limit)]


STALL_MINUTES = 20  # a job "running" longer than this most likely died (Lambda timeout, container restart)
ACCOUNT_STATUS_ORDER = ["failed", "stalled", "partial", "running", "pending", "cancelled", "skipped", "done"]


@router.get("/scans/{scan_id}/checklist")
def scan_checklist(scan_id: str):
    """What a scan covered: every account x scope (global + each region) x collector, with its status."""
    from ..collectors import REGISTRY

    runs = db()[dbmod.SCANS]
    run = runs.find_one(sort=[("started_at", -1)]) if scan_id == "latest" else runs.find_one({"_id": scan_id})
    if not run:
        raise HTTPException(404, "Scan not found")
    now = dt.datetime.now(dt.timezone.utc)
    names = _account_names()
    by_account: Dict[str, List[dict]] = defaultdict(list)
    for j in db()[dbmod.SCAN_JOBS].find({"scan_id": run["_id"]}):
        started = j.get("started_at")
        if started is not None and started.tzinfo is None:
            started = started.replace(tzinfo=dt.timezone.utc)
        if j["status"] == "running" and started and now - started > dt.timedelta(minutes=STALL_MINUTES):
            j["status"] = "stalled"
        by_account[j["account_id"]].append(j)

    collectors_by_scope = {"global": [c.name for c in REGISTRY if c.scope == "global"],
                           "regional": [c.name for c in REGISTRY if c.scope == "regional"]}
    counts: Dict[str, int] = defaultdict(int)
    collector_counts: Dict[str, int] = defaultdict(int)
    accounts = []
    for account_id, jobs in by_account.items():
        jobs.sort(key=lambda j: (j["scope"] != "global", j["scope"]))
        scopes = []
        for j in jobs:
            counts[j["status"]] += 1
            cols = j.get("collectors") or []
            for c in cols:
                collector_counts[c["status"]] += 1
            scopes.append(_clean({
                "scope": j["scope"], "status": j["status"], "started_at": j.get("started_at"), "finished_at": j.get("finished_at"),
                "resources": j.get("resources"), "error": j.get("error"), "attempts": j.get("attempts", 0),
                "collectors": cols, "collectors_expected": len(collectors_by_scope["global" if j["scope"] == "global" else "regional"]),
            }))
        statuses = {s["status"] for s in scopes}
        status = next((st for st in ACCOUNT_STATUS_ORDER if st in statuses), "done")
        glob = next((j for j in jobs if j["scope"] == "global"), {})
        accounts.append({
            "account_id": account_id, "name": names.get(account_id, account_id), "status": status,
            "regions": glob.get("regions"), "opted_out_regions": glob.get("opted_out_regions") or [],
            "resources": sum(s.get("resources") or 0 for s in scopes),
            "errors": sum(1 for s in scopes for c in s["collectors"] if c["status"] == "error") +
                      sum(1 for s in scopes if s["status"] in ("failed", "stalled")),
            "scopes": scopes,
        })
    accounts.sort(key=lambda a: (ACCOUNT_STATUS_ORDER.index(a["status"]), a["name"]))
    meta = db()[dbmod.META].find_one({"_id": "finops"}) or {}
    problems = [e for e in run.get("errors") or [] if e.get("scope") in ("discovery", "plan")]
    return {
        "scan": _clean(run),
        "summary": {"jobs": dict(counts), "collectors": dict(collector_counts),
                    "accounts": {st: sum(1 for a in accounts if a["status"] == st) for st in ACCOUNT_STATUS_ORDER}},
        "accounts": accounts,
        "problems": problems,
        "collectors": collectors_by_scope,
        "costs": {"ingested_at": _clean({"t": meta.get("costs_ingested_at")})["t"], "errors": meta.get("cost_errors") or []},
    }


class ScanRequest(BaseModel):
    account_ids: Optional[List[str]] = None
    connection_ids: Optional[List[str]] = None


def _in_background(fn, *args):
    return lambda: fn(dbmod.get_db(), *args)


def _start_scan(background: BackgroundTasks, user: User, account_ids=None, connection_ids=None) -> None:
    running = db()[dbmod.SCANS].find_one({"status": "running", "started_at": {"$gte": dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=2)}})
    if running:
        raise HTTPException(409, f"Scan {running['_id']} is already running")
    if not get_settings().use_server_credentials and not db()[conns.CONNECTIONS].count_documents({"enabled": True}):
        raise HTTPException(400, "Add an AWS connection first (Connections page).")
    from ..scanner import dispatch_scan

    background.add_task(_in_background(dispatch_scan, "manual", user.email, account_ids, connection_ids))


def _start_costs(background: BackgroundTasks, user: User) -> None:
    from ..finops.cost import ingest_all

    background.add_task(_in_background(ingest_all))


# ---------------------------------------------------------------- assistant
class LLMModelIn(BaseModel):
    provider: Optional[str] = None
    model: Optional[str] = None
    label: Optional[str] = None
    base_url: Optional[str] = None
    api_key: Optional[str] = None
    clear_key: bool = False
    default: bool = False


class ModelListIn(BaseModel):
    provider: Optional[str] = None
    base_url: Optional[str] = None
    api_key: Optional[str] = None
    model_id: Optional[str] = None


class AssistantSettingsIn(BaseModel):
    enabled: bool


class ChatIn(BaseModel):
    message: str
    conversation_id: Optional[str] = None
    model_id: Optional[str] = None


def _assistant_errors(fn, *args, **kwargs):
    from ..assistant.providers import LLMError

    try:
        return fn(*args, **kwargs)
    except LookupError as exc:
        raise HTTPException(404, str(exc))
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    except LLMError as exc:
        raise HTTPException(502, str(exc))
    except credstore.CredentialStoreError as exc:
        raise HTTPException(500, str(exc))


@router.get("/assistant/providers")
def assistant_providers():
    from ..assistant.providers import PROVIDERS

    return [{"id": k, **v} for k, v in PROVIDERS.items()]


@router.get("/assistant/models")
def assistant_models():
    from .. import assistant

    return _clean({"m": assistant.list_configs(db())})["m"]


@router.post("/assistant/models", status_code=201)
def assistant_model_create(body: LLMModelIn, user: User = Depends(require_admin)):
    from .. import assistant

    return _clean(_assistant_errors(assistant.save_config, db(), body.dict(), user.email))


@router.put("/assistant/models/{model_id}")
def assistant_model_update(model_id: str, body: LLMModelIn, user: User = Depends(require_admin)):
    from .. import assistant

    return _clean(_assistant_errors(assistant.save_config, db(), body.dict(exclude_unset=True), user.email, model_id))


@router.delete("/assistant/models/{model_id}")
def assistant_model_delete(model_id: str, user: User = Depends(require_admin)):
    from .. import assistant

    _assistant_errors(assistant.delete_config, db(), model_id)
    return {"deleted": model_id}


@router.post("/assistant/models/{model_id}/default")
def assistant_model_default(model_id: str, user: User = Depends(require_admin)):
    from .. import assistant

    _assistant_errors(assistant.set_default, db(), model_id)
    return {"default": model_id}


@router.post("/assistant/models/{model_id}/test")
def assistant_model_test(model_id: str, user: User = Depends(require_admin)):
    from .. import assistant

    return _assistant_errors(assistant.test_config, db(), model_id)


@router.post("/assistant/available-models")
def assistant_available_models(body: ModelListIn, user: User = Depends(require_admin)):
    """Model ids the given key (or the saved key of model_id) can use, from the provider's own model list."""
    from .. import assistant

    return {"models": _assistant_errors(assistant.available_models, db(), body.dict(), body.model_id)}


@router.get("/assistant/settings")
def assistant_settings():
    from .. import assistant

    return _clean(assistant.get_settings_doc(db()))


@router.put("/assistant/settings")
def assistant_settings_update(body: AssistantSettingsIn, user: User = Depends(require_admin)):
    from .. import assistant

    return _clean(assistant.set_enabled(db(), body.enabled, user.email or "admin"))


@router.post("/assistant/chat")
def assistant_chat(body: ChatIn, user: User = Depends(current_user)):
    from .. import assistant

    if not assistant.is_enabled(db()):
        raise HTTPException(403, "The AI assistant is turned off. An admin can turn it on in Settings.")
    assistant.ensure_indexes(db())
    return _clean(_assistant_errors(assistant.chat, db(), user.email or "anonymous", body.message, body.conversation_id,
                                    body.model_id, users.organization()["name"]))


@router.get("/assistant/chats")
def assistant_chats(user: User = Depends(current_user)):
    from .. import assistant

    return _clean({"c": assistant.list_chats(db(), user.email or "anonymous")})["c"]


@router.get("/assistant/chats/{conversation_id}")
def assistant_chat_get(conversation_id: str, user: User = Depends(current_user)):
    from .. import assistant

    return _clean(_assistant_errors(assistant.get_chat, db(), user.email or "anonymous", conversation_id))


@router.delete("/assistant/chats/{conversation_id}")
def assistant_chat_delete(conversation_id: str, user: User = Depends(current_user)):
    from .. import assistant

    _assistant_errors(assistant.delete_chat, db(), user.email or "anonymous", conversation_id)
    return {"deleted": conversation_id}


# ------------------------------------------------------------- AWS activity (CloudTrail)
class EventReviewIn(BaseModel):
    status: Optional[str] = None  # expected | suspicious | investigating | None (clear)
    note: Optional[str] = None


def _aws_activity_filter(account_id, region, actor, actor_type, service, risk, outcome, review, q, days, flag, event_name):
    from .. import aws_activity

    since = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days) if days else None
    return aws_activity.query(account_id=account_id, region=region, actor=actor, actor_type=actor_type, service=service, risk=risk,
                              outcome=outcome, review=review, q=q, since=since, flag=flag, event_name=event_name)


def _aws_event_row(e: dict, names: Dict[str, str]) -> dict:
    row = _clean(e)
    row["_id"] = e["_id"]  # the page reviews events by id
    row["account_name"] = names.get(e.get("account_id"), e.get("account_id"))
    return row


@router.get("/aws-activity")
def aws_activity_list(
    account_id: Optional[str] = None, region: Optional[str] = None, actor: Optional[str] = None, actor_type: Optional[str] = None,
    service: Optional[str] = None, risk: Optional[str] = None, outcome: Optional[str] = None, review: Optional[str] = None,
    q: Optional[str] = None, flag: Optional[str] = None, event_name: Optional[str] = None,
    days: Optional[int] = Query(7, ge=0, le=3650), page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=500),
):
    from .. import aws_activity

    coll = db()[aws_activity.EVENTS]
    match = _aws_activity_filter(account_id, region, actor, actor_type, service, risk, outcome, review, q, days, flag, event_name)
    names = _account_names()
    items = list(coll.find(match, {"response": 0}).sort([("event_time", -1), ("_id", 1)]).skip((page - 1) * page_size).limit(page_size))
    period = _aws_activity_filter(None, None, None, None, None, None, None, None, None, days, None, None)
    return {
        "page": page, "page_size": page_size, "items": [_aws_event_row(e, names) for e in items],
        "overview": aws_activity.overview(db(), match),
        "facets": {
            "accounts": [{"id": a, "name": names.get(a, a)} for a in sorted(coll.distinct("account_id", period), key=lambda a: names.get(a, a))],
            "regions": sorted(r for r in coll.distinct("region", period) if r),
            "services": sorted(r for r in coll.distinct("service", period) if r),
        },
        "status": _clean(aws_activity.status(db())),
    }


@router.get("/aws-activity/events/{event_id}")
def aws_activity_event(event_id: str):
    from .. import aws_activity

    e = db()[aws_activity.EVENTS].find_one({"_id": event_id})
    if not e:
        raise HTTPException(404, "Event not found")
    return _aws_event_row(e, _account_names())


@router.patch("/aws-activity/events/{event_id}")
def aws_activity_review(event_id: str, body: EventReviewIn, user: User = Depends(require_admin)):
    from .. import aws_activity

    try:
        e = aws_activity.review(db(), event_id, body.status, body.note, user.email or "admin")
    except LookupError as exc:
        raise HTTPException(404, str(exc))
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return _aws_event_row(e, _account_names())


@router.post("/aws-activity/sync", status_code=202)
def aws_activity_sync(background: BackgroundTasks, user: User = Depends(require_admin)):
    from .. import aws_activity

    if not db()[conns.CONNECTIONS].count_documents({"enabled": True}):
        raise HTTPException(400, "Add an AWS connection first (Connections page).")
    if not aws_activity.start(db(), user.email):
        raise HTTPException(409, "AWS activity is already being synced")
    background.add_task(_in_background(aws_activity.run_safely, user.email))
    return {"status": "running"}


@router.get("/aws-activity/export.csv")
def aws_activity_csv(
    account_id: Optional[str] = None, region: Optional[str] = None, actor: Optional[str] = None, actor_type: Optional[str] = None,
    service: Optional[str] = None, risk: Optional[str] = None, outcome: Optional[str] = None, review: Optional[str] = None,
    q: Optional[str] = None, flag: Optional[str] = None, event_name: Optional[str] = None, days: Optional[int] = Query(7, ge=0, le=3650),
):
    from .. import aws_activity

    match = _aws_activity_filter(account_id, region, actor, actor_type, service, risk, outcome, review, q, days, flag, event_name)
    names = _account_names()
    cursor = db()[aws_activity.EVENTS].find(match, {"response": 0, "request": 0}).sort("event_time", -1).limit(100000)

    def gen():
        buf = io.StringIO()
        w = _SafeCsv(buf)
        w.writerow(["Time (UTC)", "Account", "Account ID", "Region", "Who", "Identity type", "Identity detail", "IAM ARN", "Service", "Event",
                    "Resources", "Result", "Error", "Via", "Source IP", "MFA", "Risk", "Risk reasons", "Review", "Review note", "Reviewed by", "Event ID"])
        for e in cursor:
            rv = e.get("review") or {}
            w.writerow([_aware_iso(e["event_time"]), names.get(e["account_id"], e["account_id"]), e["account_id"], e.get("region"), e.get("actor"),
                        e.get("actor_type"), e.get("actor_detail") or "", e.get("actor_arn") or "", e.get("service"), e.get("event_name"),
                        "; ".join(f"{r.get('type') or ''} {r.get('name') or ''}".strip() for r in e.get("resources") or []),
                        e.get("outcome"), e.get("error_code") or "", e.get("via"), e.get("source_ip") or "",
                        {True: "yes", False: "no"}.get(e.get("mfa"), ""), e.get("risk") or "", "; ".join(f["text"] for f in e.get("flags") or []),
                        rv.get("status") or "", rv.get("note") or "", rv.get("by") or "", e["_id"]])
            if buf.tell() > 65536:
                yield buf.getvalue()
                buf.seek(0)
                buf.truncate(0)
        yield buf.getvalue()

    return StreamingResponse(gen(), media_type="text/csv",
                             headers={"Content-Disposition": f'attachment; filename="munshi-aws-activity-{dt.date.today().isoformat()}.csv"'})


def _aware_iso(v) -> str:
    if isinstance(v, dt.datetime) and v.tzinfo is None:
        v = v.replace(tzinfo=dt.timezone.utc)
    return v.isoformat() if isinstance(v, dt.datetime) else str(v)


# ------------------------------------------------------------- activity log
def _activity_filters(user: User, actor, category, outcome, q, days) -> dict:
    since = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days) if days else None
    if not user.is_admin:
        actor = user.email  # viewers see only their own activity
    return {"actor": actor or None, "category": category or None, "outcome": outcome or None, "q": q or None, "since": since}


@router.get("/activity")
def activity(
    actor: Optional[str] = None, category: Optional[str] = None, outcome: Optional[str] = None, q: Optional[str] = None,
    days: Optional[int] = Query(30, ge=0, le=3650), page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=500),
    user: User = Depends(current_user),
):
    from .. import audit

    audit.ensure_indexes(db())
    rows = audit.entries(db(), **_activity_filters(user, actor, category, outcome, q, days))
    facets = audit.facets(db()) if user.is_admin else {"actors": [user.email], "categories": [], "retention_days": audit.retention_days()}
    if not user.is_admin:
        facets["categories"] = sorted({r["category"] for r in rows})
    stats = {"failures": sum(r.get("outcome") == "failure" for r in rows), "people": len({r.get("actor") for r in rows}),
             "sign_ins": sum(r.get("category") == "Sign-in" and r.get("outcome") == "success" for r in rows),
             "downloads": sum(r.get("category") == "Downloads" for r in rows)}
    return {"total": len(rows), "page": page, "page_size": page_size, "all_users": user.is_admin, "stats": stats, **facets,
            "items": [_clean(r) for r in rows[(page - 1) * page_size: page * page_size]]}


@router.get("/activity/export.csv")
def activity_csv(
    actor: Optional[str] = None, category: Optional[str] = None, outcome: Optional[str] = None, q: Optional[str] = None,
    days: Optional[int] = Query(30, ge=0, le=3650), user: User = Depends(current_user),
):
    from .. import audit

    rows = audit.entries(db(), limit=50000, **_activity_filters(user, actor, category, outcome, q, days))

    def gen():
        buf = io.StringIO()
        w = _SafeCsv(buf)
        w.writerow(["When (UTC)", "Who", "Role", "Category", "What", "Target", "Detail", "Why (reason)", "Result", "Error", "IP address", "Browser"])
        for r in rows:
            w.writerow([r["at"].isoformat(), r.get("actor"), r.get("actor_role") or "", r.get("category"), r.get("action"), r.get("target") or "",
                        r.get("summary") or "", r.get("reason") or "", f"{r.get('outcome')} ({r.get('status')})", r.get("error") or "",
                        r.get("ip") or "", r.get("user_agent") or ""])
        yield buf.getvalue()

    return StreamingResponse(gen(), media_type="text/csv",
                             headers={"Content-Disposition": f'attachment; filename="munshi-activity-{dt.date.today().isoformat()}.csv"'})


# ------------------------------------------------------------- IAM audits
class IamAuditIn(BaseModel):
    name: str
    account_ids: List[str] = []  # empty = every account
    activity_days: int = 30
    due_days: int = 7
    remind_days: int = 2
    owner: Optional[str] = None  # default: whoever creates it


class IamAuditScheduleIn(IamAuditIn):
    frequency: str  # once | weekly | monthly | quarterly
    time: str
    timezone: str
    run_date: Optional[str] = None
    weekday: Optional[int] = None
    day: Optional[int] = None
    enabled: bool = True


class IamAuditReviewIn(BaseModel):
    user_id: str
    decision: Optional[str] = None  # keep | reduce | remove | None (clear)
    note: Optional[str] = None
    done: bool = False


class IamAuditCloseIn(BaseModel):
    note: Optional[str] = None


class NotificationsReadIn(BaseModel):
    ids: Optional[List[str]] = None  # None = all


def _iam_audit_call(fn, *args, **kwargs):
    from .. import iam_audit

    try:
        return fn(*args, **kwargs)
    except LookupError as exc:
        raise HTTPException(404, str(exc))
    except iam_audit.AuditError as exc:
        raise HTTPException(400, str(exc))


def _get_iam_audit(audit_id: str) -> dict:
    from .. import iam_audit

    audit = db()[iam_audit.AUDITS].find_one({"_id": audit_id})
    if not audit:
        raise HTTPException(404, "Audit not found")
    return audit


def _launch_iam_audit(background: BackgroundTasks, user: User, options: dict, schedule_id: Optional[str] = None) -> dict:
    from .. import iam_audit

    audit = iam_audit.create(db(), options, "manual", user.email, schedule_id)
    background.add_task(_in_background(iam_audit.run_safely, audit["_id"]))
    return _clean(audit)


@router.get("/iam-audits")
def iam_audits():
    from .. import iam_audit

    audits = []
    for a in db()[iam_audit.AUDITS].find({}, {"warnings": 0, "accounts": 0}).sort("started_at", -1).limit(100):
        audits.append({**_clean(a), "progress": iam_audit.progress(db(), a["_id"])})
    return {"audits": audits, "schedules": [_clean(s) for s in db()[iam_audit.SCHEDULES].find().sort("created_at", 1)],
            "accounts": [{"id": k, "name": v} for k, v in sorted(_account_names().items(), key=lambda kv: kv[1])],
            "owners": users.admin_emails()}


@router.post("/iam-audits", status_code=202)
def iam_audit_run(body: IamAuditIn, background: BackgroundTasks, user: User = Depends(require_admin)):
    from .. import iam_audit

    options = _iam_audit_call(iam_audit.clean_options, {**body.dict(), "owner": body.owner or user.email})
    _iam_audit_call(iam_audit.check_owner, options["owner"])
    return _launch_iam_audit(background, user, options)


@router.post("/iam-audits/schedules", status_code=201)
def iam_audit_schedule_create(body: IamAuditScheduleIn, user: User = Depends(require_admin)):
    from .. import iam_audit

    _iam_audit_call(iam_audit.check_owner, (body.owner or user.email).strip().lower())
    return _clean(_iam_audit_call(iam_audit.save_schedule, db(), body.dict(), user.email))


@router.put("/iam-audits/schedules/{schedule_id}")
def iam_audit_schedule_update(schedule_id: str, body: IamAuditScheduleIn, user: User = Depends(require_admin)):
    from .. import iam_audit

    _iam_audit_call(iam_audit.check_owner, (body.owner or user.email).strip().lower())
    return _clean(_iam_audit_call(iam_audit.save_schedule, db(), body.dict(), user.email, schedule_id))


@router.delete("/iam-audits/schedules/{schedule_id}")
def iam_audit_schedule_delete(schedule_id: str, user: User = Depends(require_admin)):
    from .. import iam_audit

    if not db()[iam_audit.SCHEDULES].delete_one({"_id": schedule_id}).deleted_count:
        raise HTTPException(404, "Schedule not found")
    return {"deleted": schedule_id}  # audits it already produced are kept


@router.post("/iam-audits/schedules/{schedule_id}/run", status_code=202)
def iam_audit_schedule_run(schedule_id: str, background: BackgroundTasks, user: User = Depends(require_admin)):
    from .. import iam_audit

    schedule = db()[iam_audit.SCHEDULES].find_one({"_id": schedule_id})
    if not schedule:
        raise HTTPException(404, "Schedule not found")
    return _launch_iam_audit(background, user, schedule, schedule_id)


@router.get("/iam-audits/{audit_id}")
def iam_audit_detail(audit_id: str):
    from .. import iam_audit

    return {**_clean(_get_iam_audit(audit_id)), "progress": iam_audit.progress(db(), audit_id)}


IAM_AUDIT_GROUP = Query(None, pattern="^(admin|privileged|normal|elevated)$")


@router.get("/iam-audits/{audit_id}/users")
def iam_audit_users(audit_id: str, group: Optional[str] = IAM_AUDIT_GROUP, q: Optional[str] = None, pending: bool = False,
                    page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=500)):
    from .. import iam_audit

    _get_iam_audit(audit_id)
    coll, query = db()[iam_audit.USERS], iam_audit.users_query(audit_id, group, q, pending)
    rows = coll.find(query).sort(iam_audit.USER_SORT).skip((page - 1) * page_size).limit(page_size)
    return {"total": coll.count_documents(query), "page": page, "page_size": page_size, "items": [_clean(r) for r in rows]}


@router.get("/iam-audits/{audit_id}/activity")
def iam_audit_activity(audit_id: str, user_id: Optional[str] = None, risky: bool = False,
                       page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=500)):
    from .. import aws_activity, iam_audit

    match = iam_audit.activity_query(db(), _get_iam_audit(audit_id), user_id, risky)
    coll, names = db()[aws_activity.EVENTS], _account_names()
    rows = coll.find(match, {"response": 0, "request": 0}).sort([("event_time", -1), ("_id", 1)]).skip((page - 1) * page_size).limit(page_size)
    return {"total": coll.count_documents(match), "page": page, "page_size": page_size, "items": [_aws_event_row(e, names) for e in rows]}


@router.patch("/iam-audits/{audit_id}/users")
def iam_audit_review(audit_id: str, body: IamAuditReviewIn, user: User = Depends(require_admin)):
    from .. import iam_audit

    return _clean(_iam_audit_call(iam_audit.review, db(), audit_id, body.user_id, body.decision, body.note, body.done, user.email))


@router.post("/iam-audits/{audit_id}/close")
def iam_audit_close(audit_id: str, body: IamAuditCloseIn, user: User = Depends(require_admin)):
    from .. import iam_audit

    return _clean(_iam_audit_call(iam_audit.close, db(), audit_id, body.note, user.email))


def _csv_response(head: List[str], rows, filename: str) -> StreamingResponse:
    def gen():
        buf = io.StringIO()
        w = _SafeCsv(buf)
        w.writerow(head)
        for r in rows:
            w.writerow(["" if v is None else v for v in r])
            if buf.tell() > 65536:
                yield buf.getvalue()
                buf.seek(0)
                buf.truncate(0)
        yield buf.getvalue()

    return StreamingResponse(gen(), media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@router.get("/iam-audits/{audit_id}/users/export.csv")
def iam_audit_users_csv(audit_id: str, group: Optional[str] = IAM_AUDIT_GROUP):
    from .. import iam_audit

    _get_iam_audit(audit_id)
    rows = db()[iam_audit.USERS].find(iam_audit.users_query(audit_id, group)).sort(iam_audit.USER_SORT)
    return _csv_response(iam_audit.USER_HEAD, (iam_audit.user_row(u) for u in rows), f"munshi-iam-audit-{audit_id}-{group or 'all'}-users.csv")


@router.get("/iam-audits/{audit_id}/activity/export.csv")
def iam_audit_activity_csv(audit_id: str, user_id: Optional[str] = None, risky: bool = False):
    from .. import aws_activity, iam_audit

    match = iam_audit.activity_query(db(), _get_iam_audit(audit_id), user_id, risky)
    rows = db()[aws_activity.EVENTS].find(match, {"response": 0, "request": 0}).sort("event_time", -1)
    return _csv_response(iam_audit.EVENT_HEAD, (iam_audit.event_row(e) for e in rows), f"munshi-iam-audit-{audit_id}-activity.csv")


@router.get("/iam-audits/{audit_id}/export.xlsx")
def iam_audit_xlsx(audit_id: str):
    from .. import iam_audit

    audit = _get_iam_audit(audit_id)
    if audit["status"] not in ("in_review", "closed"):
        raise HTTPException(409, "The report is available once the audit has finished running")
    return StreamingResponse(io.BytesIO(iam_audit.to_xlsx(db(), audit, users.organization()["name"])),
                             media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                             headers={"Content-Disposition": f'attachment; filename="munshi-iam-audit-{audit_id}.xlsx"'})


# ------------------------------------------------------------- notifications
@router.get("/notifications")
def notifications(user: User = Depends(current_user)):
    from .. import iam_audit

    out = iam_audit.notifications(db(), user.email, user.is_admin)
    return {"unread": out["unread"], "items": [_clean(n) for n in out["items"]]}


@router.post("/notifications/read")
def notifications_read(body: NotificationsReadIn, user: User = Depends(current_user)):
    from .. import iam_audit

    iam_audit.mark_read(db(), user.email, user.is_admin, body.ids)
    return {"ok": True}


# ------------------------------------------------------------- database
class DatabaseIn(BaseModel):
    # Every field has a default: a "missing field" error would echo the whole body, password included.
    storage: str = "mongodb"  # mongodb | memory
    connection_string: Optional[str] = None  # empty = keep the saved one
    name: Optional[str] = "munshi"


def _database_owner(user: User = Depends(require_owner)) -> User:
    from .. import db_settings

    if not db_settings.editable():
        raise HTTPException(404, "The database of this installation is set by its server configuration")
    return user


def _database_call(fn, *args):
    from .. import db_settings

    try:
        return fn(*args)
    except db_settings.DatabaseSettingsError as exc:
        raise HTTPException(400, str(exc))


@router.get("/settings/database")
def database_settings(user: User = Depends(current_user)):
    from .. import db_settings

    if not db_settings.editable() or not user.is_owner:
        return {"editable": False}
    return db_settings.status()


@router.post("/settings/database/test")
def database_test(body: DatabaseIn, user: User = Depends(_database_owner)):
    from .. import db_settings

    return _database_call(db_settings.test, body.connection_string, body.name)


@router.put("/settings/database")
def database_save(body: DatabaseIn, user: User = Depends(_database_owner)):
    """Test, save and restart."""
    from .. import db_settings

    _database_call(db_settings.save, body.storage, body.connection_string, body.name, user.id)
    db_settings.restart_soon()
    return {"restarting": True}


# ------------------------------------------------------------- email (SMTP)
class EmailIn(BaseModel):
    # Every field has a default: a "missing field" error would echo the whole body, password included.
    host: str = ""
    port: int = 587
    security: str = "starttls"  # starttls | ssl | none
    username: Optional[str] = None
    password: Optional[str] = None  # empty = keep the saved one
    from_email: str = ""
    from_name: Optional[str] = None
    extra_to: List[str] = []
    app_url: Optional[str] = None  # used for links in the emails
    enabled: bool = True


class EmailTestIn(EmailIn):
    to: str = ""


def _email_call(fn, *args):
    from .. import mailer

    try:
        return fn(*args)
    except (mailer.MailError, credstore.CredentialStoreError) as exc:
        raise HTTPException(400, str(exc))


@router.get("/settings/email")
def email_settings(user: User = Depends(require_admin)):
    from .. import mailer

    return _clean(mailer.get(db()))


@router.put("/settings/email")
def email_settings_save(body: EmailIn, user: User = Depends(require_admin)):
    from .. import mailer

    return _clean(_email_call(mailer.save, db(), body.dict(), user.email))


@router.post("/settings/email/test")
def email_settings_test(body: EmailTestIn, user: User = Depends(require_admin)):
    from .. import mailer

    return _email_call(mailer.test, db(), body.dict(), body.to)


# ------------------------------------------------------------- permission check
@router.get("/permissions")
def permission_check_result():
    """The last permission check (``status``: never | running | done | failed)."""
    from .. import permissions

    doc = db()[dbmod.META].find_one({"_id": permissions.META_ID})
    if not doc:
        return {"status": "never", "has_connections": bool(db()[conns.CONNECTIONS].count_documents({"enabled": True}))}
    return _clean(doc)


@router.post("/permissions/check", status_code=202)
def permission_check_start(background: BackgroundTasks, user: User = Depends(require_admin)):
    """Check every connection and every member account for the permissions Munshi needs (read-only AWS calls)."""
    from .. import permissions

    if not db()[conns.CONNECTIONS].count_documents({"enabled": True}):
        raise HTTPException(400, "Add an AWS connection first (Connections page).")
    if not permissions.start(db(), user.email):
        raise HTTPException(409, "A permission check is already running")
    background.add_task(_in_background(permissions.run_safely, user.email))
    return {"status": "running"}


@router.post("/scans/{scan_id}/resume", status_code=202)
def resume_scan_route(scan_id: str, background: BackgroundTasks, user: User = Depends(require_admin)):
    """Start a stopped scan again: only its stopped account x region jobs run; finished ones keep their results."""
    from ..scanner import resume_scan, send_jobs

    try:
        jobs = resume_scan(db(), scan_id, user.email)
    except LookupError as exc:
        raise HTTPException(404, str(exc))
    except ValueError as exc:
        raise HTTPException(409, str(exc))
    background.add_task(_in_background(send_jobs, jobs))
    return {"scan_id": scan_id, "status": "running", "jobs_resumed": len(jobs)}


@router.post("/scans/{scan_id}/cancel")
def stop_scan(scan_id: str, user: User = Depends(require_admin)):
    from ..scanner import cancel_scan

    try:
        return cancel_scan(db(), scan_id, user.email)
    except LookupError as exc:
        raise HTTPException(404, str(exc))
    except ValueError as exc:
        raise HTTPException(409, str(exc))


@router.post("/scans", status_code=202)
def trigger_scan(body: ScanRequest, background: BackgroundTasks, user: User = Depends(require_admin)):
    _start_scan(background, user, body.account_ids, body.connection_ids)
    from .. import aws_activity

    if aws_activity.start(db(), user.email):  # every scan also brings AWS activity (CloudTrail) up to date
        background.add_task(_in_background(aws_activity.run_safely, user.email))
    return {"status": "accepted"}


@router.post("/costs/refresh", status_code=202)
def refresh_costs(background: BackgroundTasks, user: User = Depends(require_admin)):
    if not get_settings().use_server_credentials and not db()[conns.CONNECTIONS].count_documents({"enabled": True}):
        raise HTTPException(400, "Add an AWS connection first (Connections page).")
    _start_costs(background, user)
    return {"status": "accepted"}


# -------------------------------------------------------------- connections
class ConnectionIn(BaseModel):
    name: str
    type: str  # "role" | "access_key"
    role_arn: Optional[str] = None
    external_id: Optional[str] = None
    access_key_id: Optional[str] = None
    secret_access_key: Optional[str] = None
    session_token: Optional[str] = None
    organization: bool = False
    member_role_name: Optional[str] = None
    regions: Optional[List[str]] = None
    excluded_regions: Optional[List[str]] = None
    scan_now: bool = True


class RegionsIn(BaseModel):
    regions: List[str] = []           # allow-list; empty = every enabled region
    excluded_regions: List[str] = []  # opt-out: never scanned
    purge: bool = False               # delete data already collected in regions no longer scanned


@router.get("/connections")
def list_connections():
    return [_clean(conns.public(c)) for c in db()[conns.CONNECTIONS].find().sort("created_at", 1)]


@router.get("/connections/setup")
def connection_setup(user: User = Depends(require_admin)):
    return conns.setup_info()


@router.post("/connections/test")
def test_connection(body: ConnectionIn, user: User = Depends(require_admin)):
    payload = body.model_dump()
    try:
        conns.validate(payload)
        return conns.test_session(conns.session_from_payload(payload), body.organization)
    except conns.ConnectionError_ as exc:
        raise HTTPException(400, str(exc))
    except Exception as exc:
        return {"ok": False, "account_id": None, "arn": None,
                "checks": [{"check": "Authenticate", "ok": False, "required": True, "detail": str(exc)[:300]}]}


@router.post("/connections", status_code=201)
def create_connection(body: ConnectionIn, background: BackgroundTasks, user: User = Depends(require_admin)):
    payload = body.model_dump()
    try:
        conn, result = conns.create(payload, user.email)
    except (conns.ConnectionError_, credstore.CredentialStoreError) as exc:
        raise HTTPException(400, str(exc))
    scan_started = False
    if body.scan_now:
        try:
            _start_scan(background, user, connection_ids=[conn["_id"]])
            _start_costs(background, user)
            scan_started = True
        except HTTPException:
            pass
    return {"connection": _clean(conns.public(conn)), "test": result, "scan_started": scan_started}


@router.post("/connections/{conn_id}/test")
def retest_connection(conn_id: str, user: User = Depends(require_admin)):
    conn = db()[conns.CONNECTIONS].find_one({"_id": conn_id})
    if not conn:
        raise HTTPException(404, "Connection not found")
    return conns.retest(conn)


@router.put("/connections/{conn_id}/regions")
def set_connection_regions(conn_id: str, body: RegionsIn, user: User = Depends(require_admin)):
    if not db()[conns.CONNECTIONS].find_one({"_id": conn_id}):
        raise HTTPException(404, "Connection not found")
    try:
        conn = conns.update_regions(conn_id, body.regions, body.excluded_regions)
    except conns.ConnectionError_ as exc:
        raise HTTPException(400, str(exc))
    purged = conns.purge_unscanned_regions(conn) if body.purge else None
    return {"connection": _clean(conns.public(conn)), "purged": purged}


@router.post("/connections/{conn_id}/scan", status_code=202)
def scan_connection(conn_id: str, background: BackgroundTasks, user: User = Depends(require_admin)):
    if not db()[conns.CONNECTIONS].find_one({"_id": conn_id}):
        raise HTTPException(404, "Connection not found")
    _start_scan(background, user, connection_ids=[conn_id])
    _start_costs(background, user)
    return {"status": "accepted"}


@router.delete("/connections/{conn_id}")
def delete_connection(conn_id: str, purge: bool = False, user: User = Depends(require_admin)):
    conn = db()[conns.CONNECTIONS].find_one({"_id": conn_id})
    if not conn:
        raise HTTPException(404, "Connection not found")
    conns.remove(conn_id)
    purged = 0
    if purge:
        ids = [a["_id"] for a in db()[dbmod.ACCOUNTS].find({"connection_id": conn_id}, {"_id": 1})]
        for coll in (dbmod.RESOURCES, dbmod.FINDINGS, dbmod.COSTS, dbmod.COSTS_MONTHLY, dbmod.COSTS_MONTHLY_OWN, dbmod.ANOMALIES):
            purged += db()[coll].delete_many({"account_id": {"$in": ids}}).deleted_count
        db()[dbmod.ACCOUNTS].delete_many({"_id": {"$in": ids}})
    return {"deleted": conn_id, "purged_documents": purged}


@router.post("/demo/clear")
def clear_demo(user: User = Depends(require_admin)):
    ids = [a["_id"] for a in db()[dbmod.ACCOUNTS].find({"source": "demo"}, {"_id": 1})]
    removed = 0
    for coll in (dbmod.RESOURCES, dbmod.FINDINGS, dbmod.COSTS, dbmod.COSTS_MONTHLY, dbmod.COSTS_MONTHLY_OWN, dbmod.ANOMALIES):
        removed += db()[coll].delete_many({"account_id": {"$in": ids}}).deleted_count
    db()[dbmod.ACCOUNTS].delete_many({"_id": {"$in": ids}})
    db()[dbmod.SCANS].delete_many({"_id": {"$regex": "^demo-"}})
    db()[exposure.MANUAL].delete_many({"created_by": "demo"})
    if not db()[conns.CONNECTIONS].count_documents({}):
        db()[dbmod.META].delete_one({"_id": "finops"})
    return {"removed_accounts": len(ids), "removed_documents": removed}


def create_app() -> FastAPI:
    app = FastAPI(title="AWS Munshi API", version=__version__, docs_url="/api/docs", openapi_url="/api/openapi.json")
    from .signin import router as signin_router

    app.include_router(signin_router)
    app.include_router(account)
    app.include_router(router)

    @app.get("/api/health", include_in_schema=False)
    def health():
        return {"ok": True}

    @app.middleware("http")
    async def security_headers(request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Content-Security-Policy"] = "frame-ancestors 'none'; base-uri 'self'; object-src 'none'"
        return response

    from ..audit import AuditMiddleware

    app.add_middleware(AuditMiddleware)  # user activity log (see munshi/audit.py)

    if os.environ.get("CORS_ORIGINS"):
        from fastapi.middleware.cors import CORSMiddleware

        app.add_middleware(CORSMiddleware, allow_origins=os.environ["CORS_ORIGINS"].split(","), allow_methods=["*"], allow_headers=["*"])
    return app


app = create_app()
