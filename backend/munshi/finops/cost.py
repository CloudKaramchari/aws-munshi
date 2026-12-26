"""Cost Explorer ingestion, forecast, commitment coverage and anomaly detection."""
from __future__ import annotations

import datetime as dt
import logging
import statistics
from collections import defaultdict
from typing import Dict, List, Optional, Tuple


from .. import db as dbmod
from ..aws_session import BOTO_CONFIG, org_session
from ..config import get_settings

log = logging.getLogger(__name__)


def _ce():
    # Cost Explorer is a global service served from us-east-1.
    return org_session().client("ce", region_name="us-east-1", config=BOTO_CONFIG)


def _fetch_costs(ce, start: dt.date, end: dt.date, metric: str, source: str = "payer") -> list:
    ops, token = [], None
    while True:
        params = {
            "TimePeriod": {"Start": start.isoformat(), "End": end.isoformat()},
            "Granularity": "DAILY",
            "Metrics": [metric],
            "GroupBy": [{"Type": "DIMENSION", "Key": "LINKED_ACCOUNT"}, {"Type": "DIMENSION", "Key": "SERVICE"}],
        }
        if token:
            params["NextPageToken"] = token
        resp = ce.get_cost_and_usage(**params)
        for period in resp.get("ResultsByTime", []):
            day = period["TimePeriod"]["Start"]
            for group in period.get("Groups", []):
                account_id, service = group["Keys"]
                amount = float(group["Metrics"][metric]["Amount"])
                ops.append((
                    {"_id": f"{day}#{account_id}#{service}"},
                    {"$set": {"date": day, "account_id": account_id, "service": service, "amount": round(amount, 4),
                              "unit": group["Metrics"][metric].get("Unit", "USD"), "metric": metric,
                              "estimated": period.get("Estimated", False), "source": source}},
                ))
        token = resp.get("NextPageToken")
        if not token:
            break
    return ops


def month_start_back(today: dt.date, months: int) -> dt.date:
    """First day of the month ``months`` months before ``today``'s month."""
    index = today.year * 12 + (today.month - 1) - months
    return dt.date(index // 12, index % 12 + 1, 1)


def _fetch_monthly(ce, start: dt.date, end: dt.date, metric: str, source: str = "payer") -> Tuple[list, Dict[str, str]]:
    """Monthly cost per linked (member) account and service, plus account names Cost Explorer reports.

    Run from the management (payer) account this covers every member account in the Organization."""
    ops, names, token = [], {}, None
    while True:
        params = {
            "TimePeriod": {"Start": start.isoformat(), "End": end.isoformat()},
            "Granularity": "MONTHLY",
            "Metrics": [metric],
            "GroupBy": [{"Type": "DIMENSION", "Key": "LINKED_ACCOUNT"}, {"Type": "DIMENSION", "Key": "SERVICE"}],
        }
        if token:
            params["NextPageToken"] = token
        resp = ce.get_cost_and_usage(**params)
        for attr in resp.get("DimensionValueAttributes", []):
            name = (attr.get("Attributes") or {}).get("description")
            if name:
                names[attr["Value"]] = name
        for period in resp.get("ResultsByTime", []):
            month = period["TimePeriod"]["Start"][:7]
            for group in period.get("Groups", []):
                account_id, service = group["Keys"]
                amount = float(group["Metrics"][metric]["Amount"])
                ops.append((
                    {"_id": f"{month}#{account_id}#{service}"},
                    {"$set": {"month": month, "account_id": account_id, "service": service, "amount": round(amount, 4),
                              "unit": group["Metrics"][metric].get("Unit", "USD"), "metric": metric,
                              "estimated": period.get("Estimated", False), "source": source}},
                ))
        token = resp.get("NextPageToken")
        if not token:
            break
    return ops, names


def _next_month(d: dt.date) -> dt.date:
    return (d.replace(day=28) + dt.timedelta(days=4)).replace(day=1)


def _replace_with_member_rows(coll, account_id: str, ops: list, period_field: str) -> int:
    """Swap the Organization's (partial) rows of one account for the account's own rows, period by period."""
    ops = [op for op in ops if op[1]["$set"]["account_id"] == account_id]  # drop any old linked accounts of its own
    periods = sorted({op[1]["$set"][period_field] for op in ops})
    if periods:
        coll.delete_many({"account_id": account_id, period_field: {"$in": periods}})
        dbmod.bulk_upsert(coll, ops, chunk=1000)
    return len(ops)


def ingest_member_history(db, conn: dict, today: Optional[dt.date] = None, lookback_days: Optional[int] = None) -> dict:
    """Read every account's *own* Cost Explorer (members through the member role).

    1. Own billing: each account's monthly bill as its own Cost Explorer reports it, for the whole billing window,
       stored in ``costs_monthly_own`` (the Billing page's "member accounts' own billing" source).
    2. Pre-Organization history: the management account's Cost Explorer only shows a member's costs from the day
       it joined; the earlier history stays in the member's own Cost Explorer. For members that joined inside a
       window, the Organization view is completed with the member's own figures up to and including the join
       month (monthly) and join day (daily). Later periods keep the Organization's data: nothing is counted twice."""
    from ..connections import accounts_for, session_for

    settings = get_settings()
    today = today or dt.date.today()
    metric = settings.cost_metric
    monthly_start = month_start_back(today, settings.billing_months)
    monthly_end = max(today, monthly_start + dt.timedelta(days=1))
    daily_start = today - dt.timedelta(days=lookback_days or settings.cost_lookback_days)
    out = {"accounts": 0, "rows": 0, "daily_rows": 0, "own_rows": 0, "errors": []}
    try:
        members = accounts_for(conn)
    except Exception as exc:
        out["errors"].append({"source": f"{conn['name']} (member accounts)", "error": f"{exc}"[:300]})
        return out
    status: Dict[str, dict] = {}
    for acct in members:
        account_id = acct["_id"]
        label = acct.get("name") or account_id
        try:
            ce = session_for(conn, account_id).client("ce", region_name="us-east-1", config=BOTO_CONFIG)
            ops, _ = _fetch_monthly(ce, monthly_start, monthly_end, metric, source="member_account")
        except Exception as exc:  # role missing ce:GetCostAndUsage, or member Cost Explorer access disabled
            out["errors"].append({"source": f"{label} (own billing)", "error": f"{exc}"[:300]})
            status[account_id] = {"ok": False, "error": f"{exc}"[:300], "at": dt.datetime.now(dt.timezone.utc)}
            continue
        ops = [op for op in ops if op[1]["$set"]["account_id"] == account_id]  # e.g. the payer also sees its members
        own = db[dbmod.COSTS_MONTHLY_OWN]
        own.delete_many({"account_id": account_id, "month": {"$gte": monthly_start.strftime("%Y-%m")}})
        dbmod.bulk_upsert(own, ops, chunk=1000)
        out["own_rows"] += len(ops)
        status[account_id] = {"ok": True, "error": None, "at": dt.datetime.now(dt.timezone.utc)}
        out["accounts"] += 1

        # Pre-Organization history, members only (the management account's own history is in the payer view).
        joined = acct.get("joined_at")
        if not conn.get("organization") or account_id == conn.get("account_id") or not joined:
            continue
        joined = joined.date() if isinstance(joined, dt.datetime) else dt.date.fromisoformat(str(joined)[:10])
        join_month = joined.strftime("%Y-%m")
        if joined >= monthly_start:
            pre = [op for op in ops if op[1]["$set"]["month"] <= join_month]
            out["rows"] += _replace_with_member_rows(db[dbmod.COSTS_MONTHLY], account_id, pre, "month")
        daily_end = min(joined + dt.timedelta(days=1), today)  # through the join day (CE End is exclusive)
        if joined >= daily_start and daily_end > daily_start:
            try:
                dops = _fetch_costs(ce, daily_start, daily_end, metric, source="member_account")
                out["daily_rows"] += _replace_with_member_rows(db[dbmod.COSTS], account_id, dops, "date")
            except Exception as exc:
                out["errors"].append({"source": f"{label} (pre-Organization daily costs)", "error": f"{exc}"[:300]})
    if status:
        db[dbmod.META].update_one({"_id": "finops"}, {"$set": {f"own_billing.{k}": v for k, v in status.items()}}, upsert=True)
    return out


def ingest_costs(db, ce=None, today: Optional[dt.date] = None, lookback_days: Optional[int] = None) -> dict:
    """Ingest daily costs. ``ce`` may be one Cost Explorer client or a list of (label, client)."""
    settings = get_settings()
    today = today or dt.date.today()
    lookback = lookback_days or settings.cost_lookback_days
    start, end = today - dt.timedelta(days=lookback), today  # End is exclusive in CE.
    metric = settings.cost_metric
    clients = ce if isinstance(ce, list) else [("default", ce or _ce())]

    # Monthly billing: the current month plus the previous N full months (Cost Explorer keeps 13 by default).
    monthly_start = month_start_back(today, settings.billing_months)
    monthly_end = max(today, monthly_start + dt.timedelta(days=1))

    rows, monthly_rows, errors, billing_names = 0, 0, [], {}
    forecast_total, forecast_month, commitments = 0.0, None, {}
    for label, client in clients:
        try:
            ops = _fetch_costs(client, start, end, metric)
        except Exception as exc:
            errors.append({"source": label, "error": f"{exc}"[:300]})
            continue
        dbmod.bulk_upsert(db[dbmod.COSTS], ops, chunk=1000)
        rows += len(ops)
        try:
            mops, names = _fetch_monthly(client, monthly_start, monthly_end, metric)
            dbmod.bulk_upsert(db[dbmod.COSTS_MONTHLY], mops, chunk=1000)
            monthly_rows += len(mops)
            billing_names.update(names)
        except Exception as exc:  # e.g. months older than Cost Explorer's retention
            errors.append({"source": f"{label} (monthly)", "error": f"{exc}"[:300]})
        fc = _forecast(client, today, metric)
        if fc:
            forecast_total += fc["remaining_month"]
            forecast_month = fc["month"]
        if not commitments:
            commitments = _commitments(client, today)

    meta = {"_id": "finops", "cost_metric": metric, "costs_ingested_at": dt.datetime.now(dt.timezone.utc),
            "cost_range": [start.isoformat(), end.isoformat()], "cost_errors": errors,
            "forecast": {"remaining_month": round(forecast_total, 2), "month": forecast_month} if forecast_month else None,
            "commitments": commitments,
            "billing_range": [monthly_start.strftime("%Y-%m"), today.strftime("%Y-%m")]}
    if billing_names:
        meta["billing_account_names"] = billing_names
    db[dbmod.META].update_one({"_id": "finops"}, {"$set": {k: v for k, v in meta.items() if k != "_id"}}, upsert=True)

    anomalies = detect_anomalies(db, today)
    return {"rows": rows, "monthly_rows": monthly_rows, "anomalies": len(anomalies), "errors": errors}


def ingest_all(db, lookback_days: Optional[int] = None) -> dict:
    """Ingest costs for every dashboard connection, or the env-configured payer account."""
    from ..connections import base_session, enabled_connections

    from .. import db as dbmod

    conns = enabled_connections(db)
    if not conns:
        if not get_settings().use_server_credentials:
            return {"rows": 0, "errors": [], "skipped": "no connections"}
        return ingest_costs(db, lookback_days=lookback_days)
    clients, errors = [], []
    for conn in conns:
        try:
            clients.append((conn["name"], base_session(conn).client("ce", region_name="us-east-1", config=BOTO_CONFIG)))
        except Exception as exc:
            errors.append({"source": conn["name"], "error": f"{exc}"[:300]})
    result = ingest_costs(db, ce=clients, lookback_days=lookback_days)
    # Organizations created recently: add members' pre-Organization months from their own Cost Explorer.
    history = {"accounts": 0, "rows": 0, "daily_rows": 0, "own_rows": 0}
    for conn in conns:
        h = ingest_member_history(db, conn, lookback_days=lookback_days)
        for k in history:
            history[k] += h[k]
        errors += h["errors"]
    result["member_history"] = history
    if history["daily_rows"]:  # baselines changed: re-evaluate spikes on the completed daily history
        result["anomalies"] = len(detect_anomalies(db))
    result["errors"] = errors + result["errors"]
    if errors:
        db[dbmod.META].update_one({"_id": "finops"}, {"$set": {"cost_errors": result["errors"]}}, upsert=True)
    return result


def _forecast(ce, today: dt.date, metric: str) -> Optional[dict]:
    month_end = (today.replace(day=28) + dt.timedelta(days=4)).replace(day=1)
    if (month_end - today).days < 1:
        return None
    try:
        resp = ce.get_cost_forecast(
            TimePeriod={"Start": today.isoformat(), "End": month_end.isoformat()},
            Metric={"UnblendedCost": "UNBLENDED_COST", "AmortizedCost": "AMORTIZED_COST", "BlendedCost": "BLENDED_COST",
                    "NetUnblendedCost": "NET_UNBLENDED_COST", "NetAmortizedCost": "NET_AMORTIZED_COST"}.get(metric, "UNBLENDED_COST"),
            Granularity="MONTHLY",
        )
        return {"remaining_month": round(float(resp["Total"]["Amount"]), 2), "month": today.strftime("%Y-%m")}
    except Exception as exc:  # optional data: never fail ingestion over it
        log.info("forecast unavailable: %s", exc)
        return None


def _commitments(ce, today: dt.date) -> dict:
    start = (today.replace(day=1) - dt.timedelta(days=1)).replace(day=1) if today.day == 1 else today.replace(day=1)
    period = {"Start": start.isoformat(), "End": today.isoformat()}
    out: Dict[str, Optional[float]] = {}
    try:
        cov = ce.get_savings_plans_coverage(TimePeriod=period)["SavingsPlansCoverages"]
        if cov:
            out["savings_plans_coverage_pct"] = round(float(cov[-1]["Coverage"]["CoveragePercentage"]), 1)
            out["on_demand_cost"] = round(float(cov[-1]["Coverage"]["OnDemandCost"]), 2)
    except Exception:
        pass
    try:
        util = ce.get_savings_plans_utilization(TimePeriod=period)["Total"]["Utilization"]
        out["savings_plans_utilization_pct"] = round(float(util["UtilizationPercentage"]), 1)
    except Exception:
        pass
    try:
        ri = ce.get_reservation_coverage(TimePeriod=period)["Total"]["CoverageHours"]
        out["reservation_coverage_pct"] = round(float(ri["CoverageHoursPercentage"]), 1)
    except Exception:
        pass
    return out


def detect_anomalies(db, today: Optional[dt.date] = None, window: int = 30) -> List[dict]:
    """Flag account/service pairs whose latest complete day is far above their baseline."""
    settings = get_settings()
    today = today or dt.date.today()
    latest = (today - dt.timedelta(days=1)).isoformat()
    since = (today - dt.timedelta(days=window + 1)).isoformat()
    series: Dict[Tuple[str, str], Dict[str, float]] = defaultdict(dict)
    for row in db[dbmod.COSTS].find({"date": {"$gte": since, "$lte": latest}}, {"date": 1, "account_id": 1, "service": 1, "amount": 1}):
        series[(row["account_id"], row["service"])][row["date"]] = row["amount"]

    baseline_days = [(today - dt.timedelta(days=d)).isoformat() for d in range(2, window + 1)]
    found = []
    for (account_id, service), values in series.items():
        current = values.get(latest, 0.0)
        history = [values.get(d, 0.0) for d in baseline_days]
        mean = statistics.fmean(history) if history else 0.0
        stdev = statistics.pstdev(history) if len(history) > 1 else 0.0
        delta = current - mean
        if delta < settings.anomaly_min_usd:
            continue
        if current <= mean + 3 * max(stdev, mean * 0.1):
            continue
        found.append(
            {
                "_id": f"{latest}#{account_id}#{service}",
                "date": latest,
                "account_id": account_id,
                "service": service,
                "amount": round(current, 2),
                "baseline": round(mean, 2),
                "delta": round(delta, 2),
                "pct_change": round(delta / mean * 100, 1) if mean else None,
                "severity": "high" if delta >= 10 * settings.anomaly_min_usd else "medium",
                "detected_at": dt.datetime.now(dt.timezone.utc),
            }
        )
    if found:
        dbmod.bulk_upsert(db[dbmod.ANOMALIES], [({"_id": a["_id"]}, {"$set": {k: v for k, v in a.items() if k != "_id"}}) for a in found])
    return found
