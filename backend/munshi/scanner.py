"""Scan orchestration: discovery, per-(account, scope) scan, persistence.

Scopes: each account gets one "global" job (IAM, S3, account settings) and
one job per enabled region. The global job discovers the account's enabled
regions and fans out the regional jobs, so opt-in regions are handled per
account without central configuration.
"""
from __future__ import annotations

import datetime as dt
import logging
import traceback
import uuid
from typing import Any, Dict, Iterable, List, Optional

import boto3
from botocore.exceptions import ClientError
from . import db as dbmod
from .aws_session import BOTO_CONFIG, org_session, session_for_account
from .collectors import GLOBAL, ScanContext, collectors_for
from .config import get_settings
from .finops.pricing import estimate_monthly_cost
from .rules import evaluate

log = logging.getLogger(__name__)


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


# ------------------------------------------------------------------ discovery
def discover_accounts() -> List[dict]:
    settings = get_settings()
    if settings.static_accounts:
        return [{"_id": a, "name": a, "status": "ACTIVE", "source": "static"} for a in settings.static_accounts]
    session = org_session()
    org = session.client("organizations", config=BOTO_CONFIG)
    accounts = []
    try:
        for page in org.get_paginator("list_accounts").paginate():
            for acct in page["Accounts"]:
                if acct.get("Status") != "ACTIVE" and acct.get("State") not in (None, "ACTIVE"):
                    continue
                accounts.append(
                    {
                        "_id": acct["Id"],
                        "name": acct.get("Name"),
                        "email": acct.get("Email"),
                        "status": "ACTIVE",
                        "joined_at": acct.get("JoinedTimestamp"),
                        "source": "organizations",
                    }
                )
        for acct in accounts:
            try:
                parents = org.list_parents(ChildId=acct["_id"]).get("Parents", [])
                if parents and parents[0]["Type"] == "ORGANIZATIONAL_UNIT":
                    ou = org.describe_organizational_unit(OrganizationalUnitId=parents[0]["Id"])
                    acct["ou"] = ou["OrganizationalUnit"]["Name"]
                else:
                    acct["ou"] = "Root"
                tags = org.list_tags_for_resource(ResourceId=acct["_id"]).get("Tags", [])
                acct["tags"] = {t["Key"]: t["Value"] for t in tags}
            except ClientError:
                pass
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("AWSOrganizationsNotInUseException", "AccessDeniedException"):
            raise
        accounts = []
    if not accounts:  # standalone account (no Organizations access)
        ident = session.client("sts").get_caller_identity()
        accounts = [{"_id": ident["Account"], "name": ident["Account"], "status": "ACTIVE", "source": "caller"}]
    return accounts


def enabled_regions(session: boto3.Session, allow: Optional[List[str]] = None,
                    exclude: Optional[List[str]] = None) -> List[str]:
    """Regions enabled in the account, narrowed to ``allow`` (if any), minus opted-out regions."""
    settings = get_settings()
    allow = allow or settings.regions
    regions = [
        r["RegionName"]
        for r in session.client("ec2", region_name="us-east-1", config=BOTO_CONFIG).describe_regions(
            Filters=[{"Name": "opt-in-status", "Values": ["opt-in-not-required", "opted-in"]}]
        )["Regions"]
    ]
    if allow:
        regions = [r for r in regions if r in allow]
    skip = set(exclude or []) | set(settings.excluded_regions)
    return sorted(r for r in regions if r not in skip)


# ----------------------------------------------------------------- scan runs
def start_scan_run(db, trigger: str, user: Optional[str] = None) -> str:
    scan_id = utcnow().strftime("%Y%m%dT%H%M%S") + "-" + uuid.uuid4().hex[:6]
    db[dbmod.SCANS].insert_one(
        {
            "_id": scan_id,
            "trigger": trigger,
            "requested_by": user,
            "status": "running",
            "started_at": utcnow(),
            "jobs_total": 0,
            "jobs_done": 0,
            "jobs_failed": 0,
            "errors": [],
        }
    )
    return scan_id


class ScanCancelled(Exception):
    """Raised inside a job when its scan has been stopped."""


def is_cancelled(db, scan_id: str, generation: Optional[int] = None) -> bool:
    """True when the scan was stopped, or (given the job's generation) when it was resumed after this job was
    queued: a worker still busy with the old attempt then stops instead of running alongside the new one."""
    if generation is not None:
        run = db[dbmod.SCANS].find_one({"_id": scan_id}, {"status": 1, "generation": 1}) or {}
        return run.get("status") == "cancelled" or (run.get("generation") or 0) > generation
    return _is_stopped(db, scan_id)


def _is_stopped(db, scan_id: str) -> bool:
    return db[dbmod.SCANS].count_documents({"_id": scan_id, "status": "cancelled"}, limit=1) > 0


def cancel_scan(db, scan_id: str, user: Optional[str] = None) -> dict:
    """Stop a scan: the run is marked cancelled at once, its pending/running jobs are marked cancelled, and
    workers check this flag before every job and every collector, so they stop within one collector.
    Raises LookupError (unknown scan) or ValueError (already finished)."""
    run = db[dbmod.SCANS].find_one({"_id": scan_id})
    if not run:
        raise LookupError("Scan not found")
    if run.get("status") != "running":
        raise ValueError(f"Scan {scan_id} is not running (status: {run.get('status')})")
    now = utcnow()
    db[dbmod.SCANS].update_one({"_id": scan_id, "status": "running"},
                               {"$set": {"status": "cancelled", "finished_at": now, "cancelled_by": user, "cancelled_at": now}})
    stopped = db[dbmod.SCAN_JOBS].update_many(
        {"scan_id": scan_id, "status": {"$in": ["pending", "running"]}},
        {"$set": {"status": "cancelled", "finished_at": now, "error": f"Stopped by {user or 'an admin'}"}},
    ).modified_count
    return {"scan_id": scan_id, "status": "cancelled", "jobs_stopped": stopped}


def resume_scan(db, scan_id: str, user: Optional[str] = None) -> List[dict]:
    """Restart a stopped scan: only the account x region jobs that were stopped run again; finished ones keep their
    results. Returns the jobs to send (pass them to ``send_jobs``). Raises LookupError or ValueError."""
    run = db[dbmod.SCANS].find_one({"_id": scan_id})
    if not run:
        raise LookupError("Scan not found")
    if run.get("status") != "cancelled":
        raise ValueError(f"Only a stopped scan can be resumed (status: {run.get('status')})")
    newer = db[dbmod.SCANS].find_one({"started_at": {"$gt": run["started_at"]}}, {"_id": 1})
    if newer:
        raise ValueError(f"A newer scan ({newer['_id']}) exists: use Run scan now instead")
    other = db[dbmod.SCANS].find_one({"status": "running", "_id": {"$ne": scan_id}}, {"_id": 1})
    if other:
        raise ValueError(f"Scan {other['_id']} is already running")
    stopped = list(db[dbmod.SCAN_JOBS].find({"scan_id": scan_id, "status": "cancelled"}))
    if not stopped:
        raise ValueError("Nothing to resume: every job of this scan finished")
    generation = (run.get("generation") or 0) + 1
    now = utcnow()
    db[dbmod.SCAN_JOBS].update_many(
        {"_id": {"$in": [j["_id"] for j in stopped]}},
        {"$set": {"status": "pending", "queued_at": now, "error": None, "generation": generation, "collectors": []},
         "$unset": {"started_at": "", "finished_at": ""}},
    )
    db[dbmod.SCANS].update_one({"_id": scan_id}, {
        "$set": {"status": "running", "generation": generation, "resumed_by": user, "resumed_at": now},
        "$unset": {"finished_at": "", "cancelled_by": "", "cancelled_at": ""},
        "$push": {"resumes": {"by": user, "at": now, "jobs": len(stopped)}},
    })
    return [{"scan_id": scan_id, "account_id": j["account_id"], "scope": j["scope"], "connection_id": j.get("connection_id"),
             "generation": generation} for j in stopped]


def _job_done(db, scan_id: str, errors: List[dict], failed: bool = False) -> None:
    update: Dict[str, Any] = {"$inc": {"jobs_done": 1, "jobs_failed": 1 if failed else 0}}
    if errors:
        update["$push"] = {"errors": {"$each": errors[:20], "$slice": -200}}
    run = db[dbmod.SCANS].find_one_and_update({"_id": scan_id}, update, return_document=True)
    if run and run["jobs_done"] >= run["jobs_total"] and run.get("status") == "running":
        db[dbmod.SCANS].update_one(
            {"_id": scan_id, "status": "running"},
            {"$set": {"status": "completed_with_errors" if run.get("errors") or run.get("jobs_failed") else "completed",
                      "finished_at": utcnow()}},
        )


def enqueue(db, jobs: List[dict]) -> None:
    """Record jobs and run them."""
    if not jobs:
        return
    db[dbmod.SCANS].update_one({"_id": jobs[0]["scan_id"]}, {"$inc": {"jobs_total": len(jobs)}})
    now = utcnow()
    dbmod.bulk_upsert(db[dbmod.SCAN_JOBS], [
        ({"_id": job_id(j)}, {"$setOnInsert": {"scan_id": j["scan_id"], "account_id": j["account_id"], "scope": j["scope"],
                                               "connection_id": j.get("connection_id"), "status": "pending", "queued_at": now}})
        for j in jobs
    ])
    send_jobs(db, jobs)


def send_jobs(db, jobs: List[dict]) -> None:
    """Run already-recorded jobs, one after the other."""
    for job in jobs:
        run_job(db, job)


def dispatch_scan(db, trigger: str = "schedule", user: Optional[str] = None, account_ids: Optional[Iterable[str]] = None,
                  connection_ids: Optional[Iterable[str]] = None) -> str:
    """Start a scan. Accounts come from dashboard connections when any exist, otherwise from
    the environment configuration (ORG_ROLE_ARN / STATIC_ACCOUNTS / ambient credentials)."""
    from .connections import accounts_for, enabled_connections

    dbmod.ensure_indexes(db)
    scan_id = start_scan_run(db, trigger, user)
    conns = enabled_connections(db, list(connection_ids) if connection_ids else None)
    errors: List[dict] = []
    if conns or connection_ids or not get_settings().use_server_credentials:
        accounts = []
        seen = set()
        for conn in conns:
            try:
                for acct in accounts_for(conn):
                    if acct["_id"] not in seen:
                        seen.add(acct["_id"])
                        accounts.append(acct)
            except Exception as exc:
                errors.append({"account_id": conn.get("account_id"), "scope": "discovery", "collector": f"connection:{conn.get('name')}",
                               "error": f"{exc!r}"[:500]})
        if errors:
            db[dbmod.SCANS].update_one({"_id": scan_id}, {"$push": {"errors": {"$each": errors}}})
    else:
        accounts = discover_accounts()
    if account_ids:
        wanted = set(account_ids)
        accounts = [a for a in accounts if a["_id"] in wanted]
    dbmod.bulk_upsert(db[dbmod.ACCOUNTS], [
        ({"_id": a["_id"]}, {"$set": {**{k: v for k, v in a.items() if k != "_id"}, "last_seen": utcnow()}})
        for a in accounts
    ])
    enqueue(db, [{"scan_id": scan_id, "account_id": a["_id"], "scope": GLOBAL, "connection_id": a.get("connection_id")} for a in accounts])
    if not accounts:
        db[dbmod.SCANS].update_one({"_id": scan_id}, {"$set": {"status": "completed_with_errors" if errors else "completed",
                                                              "finished_at": utcnow()}})
    return scan_id


# ---------------------------------------------------------------------- jobs
def job_id(job: dict) -> str:
    return f"{job['scan_id']}#{job['account_id']}#{job['scope']}"


def _job_update(db, job: dict, fields: dict, inc: Optional[dict] = None) -> None:
    update: Dict[str, Any] = {"$set": fields}
    if inc:
        update["$inc"] = inc
    db[dbmod.SCAN_JOBS].update_one({"_id": job_id(job)}, update, upsert=True)


def run_job(db, job: dict, session: Optional[boto3.Session] = None) -> dict:
    scan_id, account_id, scope = job["scan_id"], job["account_id"], job["scope"]
    errors: List[dict] = []
    conn_id = job.get("connection_id")
    collectors: List[dict] = []
    generation = job.get("generation") or 0
    if is_cancelled(db, scan_id, generation):  # queued before the scan was stopped (or resumed): do nothing
        if not _is_stopped(db, scan_id):
            return {"cancelled": True}  # an older copy of a resumed job: the new attempt owns the record
        _job_update(db, job, {"scan_id": scan_id, "account_id": account_id, "scope": scope, "status": "cancelled",
                              "finished_at": utcnow()})
        return {"cancelled": True}
    _job_update(db, job, {"scan_id": scan_id, "account_id": account_id, "scope": scope, "status": "running",
                          "started_at": utcnow(), "error": None}, inc={"attempts": 1})
    try:
        conn = db["connections"].find_one({"_id": conn_id}) if conn_id else None
        if conn_id and not conn:
            raise RuntimeError(f"connection {conn_id} no longer exists")
        if session is None:
            if conn:
                from .connections import session_for

                session = session_for(conn, account_id)
            else:
                session = session_for_account(account_id)
        stats = scan_scope(db, session, account_id, scope, scan_id, errors, collectors, generation)
        extra: Dict[str, Any] = {}
        if scope == GLOBAL:
            if is_cancelled(db, scan_id, generation):
                raise ScanCancelled()
            try:
                regions = enabled_regions(session, (conn or {}).get("regions") or None, (conn or {}).get("excluded_regions"))
            except ClientError as exc:
                errors.append({"account_id": account_id, "scope": scope, "collector": "regions", "error": str(exc)[:500]})
                skip = set((conn or {}).get("excluded_regions") or []) | set(get_settings().excluded_regions)
                regions = [r for r in ((conn or {}).get("regions") or get_settings().regions or ["us-east-1"]) if r not in skip]
            db[dbmod.ACCOUNTS].update_one({"_id": account_id}, {"$set": {"regions": regions}})
            extra = {"regions": regions,
                     "opted_out_regions": sorted(set((conn or {}).get("excluded_regions") or []) | set(get_settings().excluded_regions))}
            enqueue(db, [{"scan_id": scan_id, "account_id": account_id, "scope": r, "connection_id": conn_id,
                          "generation": generation} for r in regions])
        db[dbmod.ACCOUNTS].update_one({"_id": account_id}, {"$set": {"last_scan_at": utcnow(), "last_scan_id": scan_id}}, upsert=True)
        _job_update(db, job, {"status": "partial" if errors else "done", "finished_at": utcnow(), "collectors": collectors,
                              "resources": stats["resources"], "errors": len(errors), **extra})
        _job_done(db, scan_id, errors)
        return stats
    except ScanCancelled:
        if not _is_stopped(db, scan_id):
            return {"cancelled": True}  # superseded by a resume: the new attempt owns this job's record
        _job_update(db, job, {"status": "cancelled", "finished_at": utcnow(), "collectors": collectors,
                              "error": "Stopped before this scope finished; nothing from it was saved"})
        return {"cancelled": True}
    except Exception as exc:  # assume-role failure etc.
        log.exception("job failed: %s", job)
        errors.append({"account_id": account_id, "scope": scope, "collector": "job", "error": f"{exc!r}"[:500]})
        _job_update(db, job, {"status": "failed", "finished_at": utcnow(), "collectors": collectors,
                              "error": f"{type(exc).__name__}: {exc}"[:500], "errors": len(errors)})
        _job_done(db, scan_id, errors, failed=True)
        return {"error": str(exc), "trace": traceback.format_exc()[-2000:]}


def scan_scope(db, session: boto3.Session, account_id: str, scope: str, scan_id: str, errors: List[dict],
               results: Optional[List[dict]] = None, generation: Optional[int] = None) -> dict:
    """Run every collector of the scope. ``results`` (if given) receives one entry per collector for the checklist."""
    ctx = ScanContext(session=session, account_id=account_id, region=scope, scan_id=scan_id)
    resources: List[dict] = []
    ok_types: List[str] = []
    for col in collectors_for(scope):
        if is_cancelled(db, scan_id, generation):
            # Do not persist a half-scanned scope: reconciliation would mark everything not yet collected as deleted.
            raise ScanCancelled()
        started = utcnow()
        try:
            batch = list(col.fn(ctx))
            resources.extend(batch)
            ok_types.extend(col.types)
            entry = {"name": col.name, "status": "ok", "resources": len(batch)}
        except Exception as exc:
            code = exc.response["Error"]["Code"] if isinstance(exc, ClientError) else type(exc).__name__
            errors.append({"account_id": account_id, "scope": scope, "collector": col.name, "error": f"{code}: {exc}"[:500]})
            log.warning("collector %s failed in %s/%s: %s", col.name, account_id, scope, exc)
            entry = {"name": col.name, "status": "error", "resources": 0, "code": code, "error": f"{code}: {exc}"[:500]}
        if results is not None:
            results.append({**entry, "types": list(col.types), "ms": int((utcnow() - started).total_seconds() * 1000)})

    _enrich_costs(resources, {a["_id"] for a in db[dbmod.ACCOUNTS].find({}, {"_id": 1})})
    persist(db, account_id, scope, scan_id, resources, ok_types, ctx.now)
    return {"account_id": account_id, "scope": scope, "resources": len(resources), "errors": len(errors)}


def _enrich_costs(resources: List[dict], known_accounts: Optional[set] = None) -> None:
    """Per-resource cost estimates plus derived posture fields (IAM user / role flags)."""
    from .identity import enrich_role, enrich_user

    for res in resources:
        res["monthly_cost"] = estimate_monthly_cost(res)
        if res["resource_type"] == "AWS::IAM::User":
            enrich_user(res)
        elif res["resource_type"] == "AWS::IAM::Role":
            enrich_role(res, known_accounts=known_accounts)
    volumes = {r["resource_id"]: r for r in resources if r["resource_type"] == "AWS::EC2::Volume"}
    for res in resources:
        if res["resource_type"] == "AWS::EC2::Instance":
            ids = res["config"].get("volume_ids", [])
            res["attached_storage_cost"] = round(sum((volumes.get(v) or {}).get("monthly_cost") or 0 for v in ids), 2)


def persist(db, account_id: str, scope: str, scan_id: str, resources: List[dict], ok_types: List[str], now: dt.datetime) -> None:
    # Resources --------------------------------------------------------------
    ops = []
    for res in resources:
        doc = {k: v for k, v in res.items() if k != "_id"}
        doc.update({"status": "active", "last_seen": now, "last_scan_id": scan_id})
        ops.append(({"_id": res["_id"]}, {"$set": doc, "$setOnInsert": {"first_seen": now}, "$unset": {"deleted_at": ""}}))
    dbmod.bulk_upsert(db[dbmod.RESOURCES], ops)
    if ok_types:
        db[dbmod.RESOURCES].update_many(
            {"account_id": account_id, "scan_scope": scope, "resource_type": {"$in": ok_types},
             "status": "active", "last_scan_id": {"$ne": scan_id}},
            {"$set": {"status": "deleted", "deleted_at": now}},
        )

    # Findings ----------------------------------------------------------------
    findings = evaluate(resources, now=now)
    existing = {
        f["_id"]: f
        for f in db[dbmod.FINDINGS].find({"_id": {"$in": [f["_id"] for f in findings]}}, {"status": 1, "suppression": 1})
    }
    fops = []
    for f in findings:
        prev = existing.get(f["_id"])
        status = "open"
        if prev and prev.get("status") == "suppressed":
            sup = prev.get("suppression") or {}
            expires = sup.get("expires_at")
            if expires and expires.tzinfo is None:
                expires = expires.replace(tzinfo=dt.timezone.utc)
            status = "suppressed" if not expires or expires > now else "open"
        doc = {k: v for k, v in f.items() if k != "_id"}
        doc.update({"status": status, "last_seen": now, "last_scan_id": scan_id})
        update = {"$set": doc, "$setOnInsert": {"first_seen": now}}
        if status == "open":
            update["$unset"] = {"resolved_at": ""}
        fops.append(({"_id": f["_id"]}, update))
    dbmod.bulk_upsert(db[dbmod.FINDINGS], fops)
    if ok_types:
        db[dbmod.FINDINGS].update_many(
            {"account_id": account_id, "scan_scope": scope, "resource_type": {"$in": ok_types},
             "status": {"$in": ["open", "suppressed"]}, "last_scan_id": {"$ne": scan_id}},
            {"$set": {"status": "resolved", "resolved_at": now}},
        )
