"""IAM audits: a scheduled, reviewable report on every IAM user, followed up until someone closes it.

Lifecycle: ``running`` -> ``in_review`` -> ``closed`` (or ``failed``).

* A run takes a snapshot of every IAM user, read live from AWS where the account can be reached and otherwise from the
  last scan (the report says which). The snapshot does not change afterwards.
* Users are split into ``admin``, ``privileged`` and ``normal``. For the first two, the changes and sign-ins they made
  are taken from AWS activity (CloudTrail) for the audit period.
* The audit's owner decides on every admin and privileged user (keep / reduce / remove). Munshi is read-only: the
  change itself is made in AWS, then ticked off here.
* The owner is notified when the audit starts, when it is ready, and again every few days until it is closed.

What it cannot see is written into the report as warnings, never silently left out.
"""
from __future__ import annotations

import datetime as dt
import io
import logging
import re
import time
import uuid
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, List, Optional, Tuple
from zoneinfo import ZoneInfo

from . import aws_activity
from . import mailer
from . import users
from . import db as dbmod
from .exposure import csv_safe

log = logging.getLogger(__name__)

SCHEDULES = "iam_audit_schedules"
AUDITS = "iam_audits"
USERS = "iam_audit_users"  # one document per audited user and audit
NOTIFICATIONS = "notifications"

IAM_USER = "AWS::IAM::User"
CATEGORIES = ("admin", "privileged", "normal")
ELEVATED = ("admin", "privileged")
DECISIONS = {"keep": "Keep access", "reduce": "Reduce access", "remove": "Remove access"}
FREQUENCIES = ("once", "weekly", "monthly", "quarterly")
STALE = dt.timedelta(minutes=60)  # a run older than this died
NOTIFICATION_DAYS = 90
XLSX_EVENTS = 20000  # keeps the file below the API's response limit

USER_FIELDS = ("console_access", "mfa_active", "mfa_types", "password_last_used", "access_keys", "active_key_count",
               "oldest_active_key_days", "groups", "attached_policies", "inline_policies", "admin_via", "privileged_policies",
               "unreadable_policies", "permissions_boundary", "last_activity", "days_since_activity", "flags")


class AuditError(ValueError):
    pass


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


_aware = aws_activity._aware


def ensure_indexes(db) -> None:
    db[AUDITS].create_index([("started_at", -1)])
    db[AUDITS].create_index([("status", 1)])
    db[USERS].create_index([("audit_id", 1), ("category", 1)])
    db[SCHEDULES].create_index([("enabled", 1), ("next_run_at", 1)])
    db[NOTIFICATIONS].create_index("at", expireAfterSeconds=NOTIFICATION_DAYS * 86400)
    db[aws_activity.EVENTS].create_index([("actor_arn", 1), ("event_time", -1)])


# --------------------------------------------------------------- options and schedules
def _int(value: Any, name: str, lo: int, hi: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not lo <= value <= hi:
        raise AuditError(f"{name} must be between {lo} and {hi}")
    return value


def clean_options(o: dict) -> dict:
    """The settings shared by a schedule and a one-off audit."""
    name = (o.get("name") or "").strip()
    if not 2 <= len(name) <= 100:
        raise AuditError("Give the audit a name (2-100 characters)")
    accounts = sorted(set(o.get("account_ids") or []))
    if any(not re.fullmatch(r"\d{12}", a) for a in accounts):
        raise AuditError("Account IDs have 12 digits")
    return {"name": name, "account_ids": accounts,
            "activity_days": _int(o.get("activity_days", 30), "Activity period (days)", 1, 90),
            "due_days": _int(o.get("due_days", 7), "Days to close", 1, 90),
            "remind_days": _int(o.get("remind_days", 2), "Reminder interval (days)", 1, 30),
            "owner": (o.get("owner") or "").strip().lower() or None}


def clean_timing(o: dict) -> dict:
    freq = o.get("frequency")
    if freq not in FREQUENCIES:
        raise AuditError(f"Frequency must be one of: {', '.join(FREQUENCIES)}")
    if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", o.get("time") or ""):
        raise AuditError("Time must look like 09:30")
    try:
        ZoneInfo(o.get("timezone") or "")
    except Exception:
        raise AuditError("Unknown time zone")
    out = {"frequency": freq, "time": o["time"], "timezone": o["timezone"], "run_date": None, "weekday": None, "day": None}
    if freq == "once":
        try:
            out["run_date"] = dt.date.fromisoformat(o.get("run_date") or "").isoformat()
        except ValueError:
            raise AuditError("Choose the date to run on")
    elif freq == "weekly":
        out["weekday"] = _int(o.get("weekday"), "Weekday", 0, 6)  # Monday = 0
    else:
        out["day"] = _int(o.get("day"), "Day of the month", 1, 28)
    return out


def next_run(s: dict, after: dt.datetime) -> Optional[dt.datetime]:
    """First run strictly after ``after``, in UTC. The hour is local to the schedule, so it survives clock changes."""
    tz = ZoneInfo(s["timezone"])
    hour, minute = map(int, s["time"].split(":"))

    def at(day: dt.date) -> dt.datetime:
        return dt.datetime(day.year, day.month, day.day, hour, minute, tzinfo=tz).astimezone(dt.timezone.utc)

    if s["frequency"] == "once":
        when = at(dt.date.fromisoformat(s["run_date"]))
        return when if when > after else None
    day = after.astimezone(tz).date()
    for _ in range(100):  # a quarter is at most 92 days away
        matches = day.weekday() == s["weekday"] if s["frequency"] == "weekly" else \
            day.day == s["day"] and (s["frequency"] == "monthly" or day.month in (1, 4, 7, 10))
        if matches and at(day) > after:
            return at(day)
        day += dt.timedelta(days=1)
    return None


def save_schedule(db, body: dict, user: str, schedule_id: Optional[str] = None) -> dict:
    ensure_indexes(db)
    doc = {**clean_options({**body, "owner": body.get("owner") or user}), **clean_timing(body), "enabled": bool(body.get("enabled", True))}
    now = utcnow()
    doc["next_run_at"] = next_run(doc, now) if doc["enabled"] else None
    if doc["enabled"] and doc["next_run_at"] is None:
        raise AuditError("That date and time has already passed")
    doc.update(updated_at=now, updated_by=user)
    if schedule_id is None:
        doc.update(_id=uuid.uuid4().hex[:12], created_at=now, created_by=user)
        db[SCHEDULES].insert_one(doc)
        return doc
    if not db[SCHEDULES].update_one({"_id": schedule_id}, {"$set": doc}).matched_count:
        raise LookupError("Schedule not found")
    return db[SCHEDULES].find_one({"_id": schedule_id})


# ------------------------------------------------------------------------- notifications
def check_owner(email: Optional[str]) -> None:
    if email not in users.admin_emails():
        raise AuditError("The audit owner must be an owner or admin of Munshi")


def notify(db, audit: dict, kind: str, level: str, title: str, text: str, everyone: bool = False) -> None:
    admins = users.admin_emails()
    to = [e for e in {audit.get("owner"), audit.get("requested_by")} if e in admins]  # someone who left gets nothing
    if everyone or audit.get("owner") not in to:
        to = admins
    db[NOTIFICATIONS].insert_one({"_id": uuid.uuid4().hex, "at": utcnow(), "kind": kind, "level": level, "title": title, "text": text,
                                  "audit_id": audit["_id"], "link": f"/audits/{audit['_id']}", "to": sorted(to), "read_by": []})
    mailer.notify(db, to, title, text, f"/audits/{audit['_id']}")


def _mine(email: str, is_admin: bool) -> dict:
    return {"$or": [{"to": email}, {"to": []}]} if is_admin else {"to": email}


def notifications(db, email: str, is_admin: bool, limit: int = 30) -> dict:
    match = _mine(email, is_admin)
    rows = list(db[NOTIFICATIONS].find(match).sort("at", -1).limit(limit))
    for r in rows:
        r["read"] = email in r.pop("read_by", [])
        r.pop("to", None)
    return {"items": rows, "unread": db[NOTIFICATIONS].count_documents({**match, "read_by": {"$ne": email}})}


def mark_read(db, email: str, is_admin: bool, ids: Optional[List[str]] = None) -> None:
    db[NOTIFICATIONS].update_many({**_mine(email, is_admin), **({"_id": {"$in": ids}} if ids is not None else {})},
                                  {"$addToSet": {"read_by": email}})


# ------------------------------------------------------------------------------ running
def create(db, options: dict, trigger: str, user: Optional[str], schedule_id: Optional[str] = None) -> dict:
    """Record the audit as running and tell its owner. The work itself is done by ``run_safely``."""
    ensure_indexes(db)
    now = utcnow()
    audit = {"_id": now.strftime("%Y%m%d") + "-" + uuid.uuid4().hex[:8],
             **{k: options.get(k) for k in ("name", "account_ids", "activity_days", "due_days", "remind_days", "owner")},
             "status": "running", "trigger": trigger, "requested_by": user, "schedule_id": schedule_id, "started_at": now,
             "period_start": now - dt.timedelta(days=options["activity_days"]), "period_end": now,
             "due_at": now + dt.timedelta(days=options["due_days"]), "last_reminder_at": now}
    db[AUDITS].insert_one(audit)
    notify(db, audit, "started", "info", f"IAM audit started: {audit['name']}",
           "Munshi is reading IAM users and their AWS activity. You will be told when it is ready to review.")
    return audit


def _fail(db, audit: dict, error: str) -> None:
    done = db[AUDITS].update_one({"_id": audit["_id"], "status": "running"},
                                 {"$set": {"status": "failed", "error": error[:500], "finished_at": utcnow()}})
    if done.modified_count:
        notify(db, audit, "failed", "bad", f"IAM audit failed: {audit['name']}", error[:300])


def run_safely(db, audit_id: str) -> None:
    audit = db[AUDITS].find_one({"_id": audit_id, "status": "running"})
    if not audit:
        return
    try:
        run(db, audit)
    except Exception as exc:
        log.exception("IAM audit %s failed", audit_id)
        _fail(db, audit, f"{type(exc).__name__}: {exc}")


def _live_users(conn: dict, account_id: str) -> List[dict]:
    from .collectors.base import GLOBAL, ScanContext
    from .collectors.global_services import collect_iam_users
    from .connections import session_for
    from .identity import enrich_user

    users = list(collect_iam_users(ScanContext(session=session_for(conn, account_id), account_id=account_id, region=GLOBAL)))
    for u in users:
        enrich_user(u)
    return users


def _read_accounts(db, audit: dict) -> Tuple[List[dict], List[dict]]:
    """(accounts, users) of the audit."""
    wanted = set(audit["account_ids"])
    known = {a["_id"]: a for a in db[dbmod.ACCOUNTS].find({}, {"name": 1, "source": 1, "last_scan_at": 1})}
    connected: Dict[str, Tuple[dict, dict]] = {}
    for conn, acct in aws_activity._targets(db, wanted):
        connected.setdefault(acct["_id"], (conn, acct))
    ids = sorted(i for i in set(known) | set(connected) | wanted if not wanted or i in wanted)

    def one(account_id: str) -> Tuple[dict, List[dict]]:
        conn, acct = connected.get(account_id, (None, {}))
        info = known.get(account_id) or acct
        row = {"account_id": account_id, "account_name": info.get("name") or account_id, "source": "live", "as_of": utcnow(),
               "error": None, "demo": info.get("source") == "demo"}
        if conn:
            try:
                users = _live_users(conn, account_id)
                return {**row, "users": len(users)}, users
            except Exception as exc:
                row["error"] = f"{type(exc).__name__}: {exc}"[:400]
        elif not row["demo"]:
            row["error"] = "No enabled AWS connection covers this account"
        users = list(db[dbmod.RESOURCES].find({"resource_type": IAM_USER, "status": "active", "account_id": account_id}))
        scanned = _aware(info.get("last_scan_at"))
        return {**row, "source": "last_scan" if users or scanned else "none", "as_of": scanned, "users": len(users)}, users

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(one, ids))
    return [r[0] for r in results], [u for r in results for u in r[1]]


def _sync_activity(db, audit: dict, account_ids: List[str]) -> Optional[str]:
    """Bring AWS activity up to date for the audit period. Returns a warning when that was not possible."""
    for _ in range(60):
        if aws_activity.start(db, audit.get("requested_by") or "IAM audit"):
            break
        time.sleep(5)  # another sync is running: let it finish
    else:
        return "Another AWS activity sync was still running, so the newest events may be missing."
    try:
        aws_activity.sync(db, audit.get("requested_by"), account_ids=account_ids, since=_aware(audit["period_start"]))
    except Exception as exc:
        log.exception("activity sync for IAM audit failed")
        db[dbmod.META].update_one({"_id": aws_activity.META_ID}, {"$set": {"status": "failed", "error": f"{exc}"[:500], "finished_at": utcnow()}})
        return f"AWS activity could not be updated: {type(exc).__name__}: {exc}"[:400]
    return None


def _category(user: dict) -> str:
    flags = (user.get("config") or {}).get("flags") or []
    return "admin" if "admin" in flags else "privileged" if "privileged" in flags else "normal"


def _event_match(audit: dict, arns: List[str]) -> dict:
    return {"actor_arn": {"$in": arns}, "event_time": {"$gte": _aware(audit["period_start"]), "$lte": _aware(audit["period_end"])}}


def _activity_by_user(db, audit: dict, arns: List[str]) -> Dict[str, dict]:
    out: Dict[str, dict] = defaultdict(lambda: {"events": 0, "risky": 0, "failed": 0, "last_event": None, "top": []})
    if not arns:
        return out
    coll, match = db[aws_activity.EVENTS], _event_match(audit, arns)
    for r in coll.aggregate([{"$match": match}, {"$group": {"_id": {"a": "$actor_arn", "e": "$event_name"}, "n": {"$sum": 1},
                                                            "last": {"$max": "$event_time"}}}]):
        u, last = out[r["_id"]["a"]], _aware(r["last"])
        u["events"] += r["n"]
        u["top"].append({"event": r["_id"]["e"], "count": r["n"]})
        u["last_event"] = max(u["last_event"], last) if u["last_event"] else last
    for field, extra in (("risky", {"risk_rank": {"$lte": 1}}), ("failed", {"outcome": "failure"})):
        for r in coll.aggregate([{"$match": {**match, **extra}}, {"$group": {"_id": "$actor_arn", "n": {"$sum": 1}}}]):
            out[r["_id"]][field] = r["n"]
    for u in out.values():
        u["top"] = sorted(u["top"], key=lambda t: -t["count"])[:5]
    return out


def _warnings(db, audit: dict, accounts: List[dict], users: List[dict], sync_warning: Optional[str]) -> List[str]:
    out = [sync_warning] if sync_warning else []
    for a in accounts:
        if a["error"]:
            used = "nothing could be reported for it" if a["source"] == "none" else \
                f"users come from the last scan ({a['as_of']:%Y-%m-%d %H:%M} UTC)" if a["as_of"] else "users come from an earlier scan"
            out.append(f"{a['account_name']} ({a['account_id']}): IAM could not be read live, {used}. {a['error']}")
    meta = db[dbmod.META].find_one({"_id": aws_activity.META_ID}) or {}
    coverage, errors = meta.get("coverage") or {}, meta.get("errors") or {}
    start = _aware(audit["period_start"])
    for a in accounts:
        if a["demo"] or a["source"] == "none":
            continue
        aid = a["account_id"]
        label = f"{a['account_name']} ({aid})"
        failed = {k.split(":", 1)[1]: e for k, e in errors.items() if k.startswith(f"{aid}:")}
        if failed:
            regions = "every region" if "*" in failed else ", ".join(sorted(failed))
            out.append(f"{label}: AWS activity is missing for {regions}. {next(iter(failed.values()))}")
        if "*" in failed:
            continue
        if f"{aid}:us-east-1" not in coverage and "us-east-1" not in failed:
            out.append(f"{label}: us-east-1 was not read. IAM changes and many sign-ins are recorded only there.")
        short = {k.split(":", 1)[1]: _aware(v) for k, v in coverage.items()
                 if k.startswith(f"{aid}:") and _aware(v) > start + dt.timedelta(hours=1)}
        if short:
            out.append(f"{label}: too many events to read the whole period; activity is complete only from "
                       + ", ".join(f"{v:%Y-%m-%d %H:%M} UTC in {r}" for r, v in sorted(short.items())) + ".")
    unreadable = [u for u in users if (u.get("config") or {}).get("unreadable_policies")]
    if unreadable:
        out.append(f"{len(unreadable)} user(s) have policies Munshi was not allowed to read, so they may have more access than shown: "
                   + ", ".join(u["resource_id"] for u in unreadable[:10]) + ("…" if len(unreadable) > 10 else ""))
    return out


def run(db, audit: dict) -> None:
    accounts, users = _read_accounts(db, audit)
    if not accounts:
        raise AuditError("There are no accounts to audit. Add an AWS connection first.")
    if all(a["source"] == "none" for a in accounts):
        raise AuditError("No account could be read. " + (accounts[0]["error"] or ""))
    live = [a["account_id"] for a in accounts if not a["demo"]]
    sync_warning = _sync_activity(db, audit, live) if live else None

    names = {a["account_id"]: a["account_name"] for a in accounts}
    activity = _activity_by_user(db, audit, [u["arn"] for u in users if u.get("arn") and _category(u) in ELEVATED])
    rows = []
    for u in users:
        cfg = u.get("config") or {}
        category = _category(u)
        rows.append({"_id": f"{audit['_id']}:{u['arn'] or u['_id']}", "audit_id": audit["_id"], "arn": u.get("arn"),
                     "account_id": u["account_id"], "account_name": names.get(u["account_id"], u["account_id"]),
                     "user_name": u["resource_id"], "created_at": u.get("created_at"), "tags": u.get("tags") or {},
                     "category": category, "category_rank": CATEGORIES.index(category), **{k: cfg.get(k) for k in USER_FIELDS},
                     "activity": activity[u["arn"]] if category in ELEVATED else None, "review": None})
    dbmod.bulk_upsert(db[USERS], [({"_id": r["_id"]}, {"$set": {k: v for k, v in r.items() if k != "_id"}}) for r in rows])

    count = {c: sum(r["category"] == c for r in rows) for c in CATEGORIES}
    flagged = lambda f: sum(f in (r["flags"] or []) for r in rows)  # noqa: E731
    summary = {"accounts": len(accounts), "users": len(rows), **count, "no_mfa": flagged("no_mfa"), "stale_key": flagged("stale_key"),
               "inactive": flagged("inactive"), "events": sum(a["events"] for a in activity.values()),
               "risky_events": sum(a["risky"] for a in activity.values())}
    now = utcnow()
    done = db[AUDITS].update_one({"_id": audit["_id"], "status": "running"}, {"$set": {
        "status": "in_review", "finished_at": now, "last_reminder_at": now, "summary": summary, "accounts": accounts,
        "warnings": _warnings(db, audit, accounts, users, sync_warning)}})
    if done.modified_count:
        notify(db, audit, "ready", "warn", f"Ready to review: {audit['name']}",
               f"{count['admin']} admin, {count['privileged']} privileged and {count['normal']} normal users. "
               f"Review and close it by {_aware(audit['due_at']):%d %b %Y}.")


# ------------------------------------------------------------------- schedule and follow-up
def tick(db, may_start: Callable[[], bool] = lambda: True) -> int:
    """Run what is due and send reminders. Safe to call from several processes: each step is claimed atomically."""
    now = utcnow()
    for a in db[AUDITS].find({"status": "running", "started_at": {"$lt": now - STALE}}):
        _fail(db, a, "The audit stopped before it finished. Run it again.")
    _remind(db, now)
    started = 0
    for s in list(db[SCHEDULES].find({"enabled": True, "next_run_at": {"$lte": now}})):
        if not may_start():
            break
        # After downtime a schedule runs once, not once per missed date.
        upcoming = next_run(s, now)
        claimed = db[SCHEDULES].update_one({"_id": s["_id"], "enabled": True, "next_run_at": s["next_run_at"]},
                                           {"$set": {"next_run_at": upcoming, "last_run_at": now, "enabled": upcoming is not None}})
        if claimed.modified_count:
            started += 1
            run_safely(db, create(db, s, "schedule", s.get("created_by"), s["_id"])["_id"])
    return started


def _remind(db, now: dt.datetime) -> None:
    for a in list(db[AUDITS].find({"status": "in_review"})):
        due = _aware(a["due_at"])
        overdue = now > due
        last = _aware(a["last_reminder_at"])
        first_overdue = overdue and last <= due
        if not first_overdue and now - last < dt.timedelta(days=1 if overdue else a["remind_days"]):
            continue
        if not db[AUDITS].update_one({"_id": a["_id"], "status": "in_review", "last_reminder_at": a["last_reminder_at"]},
                                     {"$set": {"last_reminder_at": now}}).modified_count:
            continue
        p = progress(db, a["_id"])
        left = f"{p['to_review']} user(s) to review, {p['open_actions']} change(s) to finish."
        if overdue:
            notify(db, a, "overdue", "bad", f"Overdue: {a['name']}", f"It was due on {due:%d %b %Y}. {left}", everyone=True)
        else:
            notify(db, a, "reminder", "warn", f"Still open: {a['name']}", f"Due on {due:%d %b %Y}. {left}")


# ------------------------------------------------------------------------ review and close
def progress(db, audit_id: str) -> dict:
    c = db[USERS]
    elevated = {"audit_id": audit_id, "category": {"$in": list(ELEVATED)}}
    changes = {"audit_id": audit_id, "review.decision": {"$in": ["reduce", "remove"]}}
    total = c.count_documents(elevated)
    to_review = c.count_documents({**elevated, "review": None})
    return {"elevated": total, "reviewed": total - to_review, "to_review": to_review, "actions": c.count_documents(changes),
            "open_actions": c.count_documents({**changes, "review.done": {"$ne": True}})}


def _open_audit(db, audit_id: str) -> dict:
    audit = db[AUDITS].find_one({"_id": audit_id})
    if not audit:
        raise LookupError("Audit not found")
    if audit["status"] != "in_review":
        raise AuditError("Only an audit that is in review can be changed")
    return audit


def review(db, audit_id: str, user_id: str, decision: Optional[str], note: Optional[str], done: bool, by: str) -> dict:
    _open_audit(db, audit_id)
    if decision is not None and decision not in DECISIONS:
        raise AuditError(f"Decision must be one of: {', '.join(DECISIONS)}")
    value = None if decision is None else {"decision": decision, "note": (note or "").strip()[:1000] or None,
                                           "done": bool(done) and decision != "keep", "by": by, "at": utcnow()}
    if not db[USERS].update_one({"_id": user_id, "audit_id": audit_id}, {"$set": {"review": value}}).matched_count:
        raise LookupError("User not found in this audit")
    return db[USERS].find_one({"_id": user_id})


def close(db, audit_id: str, note: Optional[str], by: str) -> dict:
    audit = _open_audit(db, audit_id)
    note = (note or "").strip()[:2000]
    p = progress(db, audit_id)
    if p["to_review"]:
        raise AuditError(f"Review every admin and privileged user first: {p['to_review']} left")
    if p["open_actions"] and len(note) < 3:
        raise AuditError(f"{p['open_actions']} change(s) are not finished. Finish them, or explain in the closing note why you are closing anyway")
    res = db[AUDITS].update_one({"_id": audit_id, "status": "in_review"}, {"$set": {
        "status": "closed", "closed_at": utcnow(), "closed_by": by, "close_note": note or None, "open_actions_at_close": p["open_actions"]}})
    if res.modified_count:
        notify(db, audit, "closed", "good", f"IAM audit closed: {audit['name']}", f"Closed by {by}.")
    return db[AUDITS].find_one({"_id": audit_id})


# --------------------------------------------------------------------------------- reading
def users_query(audit_id: str, group: Optional[str] = None, q: Optional[str] = None, pending: bool = False) -> dict:
    query: Dict[str, Any] = {"audit_id": audit_id}
    if group == "elevated":
        query["category"] = {"$in": list(ELEVATED)}
    elif group:
        query["category"] = group
    if pending:
        query["$and"] = [{"$or": [{"review": None}, {"review.decision": {"$in": ["reduce", "remove"]}, "review.done": {"$ne": True}}]}]
    if q:
        rx = {"$regex": re.escape(q), "$options": "i"}
        query["$or"] = [{"user_name": rx}, {"account_name": rx}, {"account_id": rx}, {"groups": rx}]
    return query


USER_SORT = [("category_rank", 1), ("account_name", 1), ("user_name", 1)]


def activity_query(db, audit: dict, user_id: Optional[str] = None, risky: bool = False) -> dict:
    query = {**users_query(audit["_id"], "elevated"), **({"_id": user_id} if user_id else {})}
    match = _event_match(audit, [u["arn"] for u in db[USERS].find(query, {"arn": 1})])
    return {**match, "risk_rank": {"$lte": 1}} if risky else match


# --------------------------------------------------------------------------------- reports
def _day(v) -> str:
    return f"{_aware(v):%Y-%m-%d %H:%M}" if isinstance(v, dt.datetime) else ""


USER_HEAD = ["Account", "Account ID", "User", "Type", "Why elevated", "Console access", "MFA", "Active keys", "Oldest key (days)",
             "Last activity (UTC)", "Groups", "Policies", "Flags", "Changes and sign-ins in period", "Risky events", "Denied or failed events",
             "Decision", "Note", "Change done", "Reviewed by", "ARN"]


def user_row(u: dict) -> list:
    r, act = u.get("review") or {}, u.get("activity") or {}
    yes = {True: "yes", False: "no"}
    return [u["account_name"], u["account_id"], u["user_name"], u["category"],
            "; ".join((u.get("admin_via") or []) or (u.get("privileged_policies") or [])),
            yes.get(u.get("console_access"), "unknown"), yes.get(u.get("mfa_active"), "unknown"), u.get("active_key_count") or 0,
            u.get("oldest_active_key_days"), _day(u.get("last_activity")), "; ".join(u.get("groups") or []),
            "; ".join((u.get("attached_policies") or []) + (u.get("inline_policies") or [])), "; ".join(u.get("flags") or []),
            act.get("events"), act.get("risky"), act.get("failed"), DECISIONS.get(r.get("decision"), ""), r.get("note") or "",
            yes[bool(r.get("done"))] if r.get("decision") in ("reduce", "remove") else "", r.get("by") or "", u.get("arn") or ""]


EVENT_HEAD = ["Time (UTC)", "Account ID", "User", "Region", "Service", "Event", "Resources", "Result", "Error", "Via", "Source IP", "MFA",
              "Risk", "Risk reasons", "Event ID"]


def event_row(e: dict) -> list:
    return [_day(e["event_time"]), e.get("account_id"), e.get("actor"), e.get("region"), e.get("service"), e.get("event_name"),
            "; ".join(f"{r.get('type') or ''} {r.get('name') or ''}".strip() for r in e.get("resources") or []), e.get("outcome"),
            e.get("error_code") or "", e.get("via") or "", e.get("source_ip") or "", {True: "yes", False: "no"}.get(e.get("mfa"), ""),
            e.get("risk") or "", "; ".join(f["text"] for f in e.get("flags") or []), e["_id"]]


def to_xlsx(db, audit: dict, organization: Optional[str] = None) -> bytes:
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill
    from openpyxl.utils import get_column_letter

    def cells(row):
        return [csv_safe(v) if isinstance(v, str) else v for v in row]

    wb = Workbook()
    ws = wb.active
    ws.title = "Summary"
    ws.append(cells([f"IAM audit: {audit['name']}"]))
    ws["A1"].font = Font(bold=True, size=13)
    s, p = audit.get("summary") or {}, progress(db, audit["_id"])
    for row in [["Organisation", organization or ""], ["Audit ID", audit["_id"]], ["Status", audit["status"].replace("_", " ")],
                ["Owner", audit.get("owner") or ""], ["Started (UTC)", _day(audit["started_at"])], ["Due (UTC)", _day(audit["due_at"])],
                ["Activity period (UTC)", f"{_day(audit['period_start'])} to {_day(audit['period_end'])}"],
                ["Closed", f"{_day(audit.get('closed_at'))} by {audit.get('closed_by')}" if audit.get("closed_at") else "not closed"],
                ["Closing note", audit.get("close_note") or ""], [], ["Accounts", s.get("accounts")], ["IAM users", s.get("users")],
                ["Admin users", s.get("admin")], ["Privileged users", s.get("privileged")], ["Normal users", s.get("normal")],
                ["Console users without MFA", s.get("no_mfa")], ["Users with an old access key", s.get("stale_key")],
                ["Inactive users", s.get("inactive")], ["Changes and sign-ins by admin/privileged users", s.get("events")],
                ["Risky events", s.get("risky_events")], ["Reviewed", f"{p['reviewed']} of {p['elevated']}"],
                ["Changes not finished", p["open_actions"]], [], ["Limits of this report"],
                *[[w] for w in audit.get("warnings") or []],
                ["Activity covers changes and sign-ins. Read-only calls, and actions taken after switching to an IAM role, are not included."]]:
        ws.append(cells(row))
    ws.column_dimensions["A"].width, ws.column_dimensions["B"].width = 46, 60

    def table(title: str, head: List[str], rows) -> Any:
        sheet = wb.create_sheet(title)
        sheet.append(head)
        for c in sheet[1]:
            c.font, c.fill = Font(bold=True, color="FFFFFF"), PatternFill("solid", fgColor="1F3A5F")
        for r in rows:
            sheet.append(cells(r))
        for i in range(1, len(head) + 1):
            sheet.column_dimensions[get_column_letter(i)].width = 22
        sheet.freeze_panes = "A2"
        sheet.auto_filter.ref = sheet.dimensions
        return sheet

    for title, group in (("Admin & privileged", "elevated"), ("Normal users", "normal")):
        table(title, USER_HEAD, (user_row(u) for u in db[USERS].find(users_query(audit["_id"], group)).sort(USER_SORT)))
    match = activity_query(db, audit)
    events = table("Privileged activity", EVENT_HEAD, (event_row(e) for e in db[aws_activity.EVENTS].find(
        match, {"request": 0, "response": 0}).sort("event_time", -1).limit(XLSX_EVENTS)))
    if db[aws_activity.EVENTS].count_documents(match) > XLSX_EVENTS:
        events.append([f"Only the newest {XLSX_EVENTS} events are shown here. Download the activity CSV for all of them."])
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()
