"""MongoDB access (any MongoDB, including Atlas). One client is shared by the whole process."""
from __future__ import annotations

import logging
from typing import Any, Optional

from .config import get_settings

log = logging.getLogger(__name__)

_client: Any = None

RESOURCES = "resources"
FINDINGS = "findings"
COSTS = "costs"
COSTS_MONTHLY = "costs_monthly"  # month x linked account x service, for billing reports (Organization view)
COSTS_MONTHLY_OWN = "costs_monthly_own"  # the same, read from each account's own Cost Explorer
ACCOUNTS = "accounts"
SCANS = "scan_runs"
SCAN_JOBS = "scan_jobs"  # one per (scan, account, scope): the scan checklist
ANOMALIES = "cost_anomalies"
META = "meta"


def _resolve_uri() -> str:
    settings = get_settings()
    if settings.mongodb_uri:
        return settings.mongodb_uri
    raise RuntimeError("Set MONGODB_URI")


def get_client() -> Any:
    global _client
    if _client is None:
        settings = get_settings()
        if settings.db_backend == "mongomock":
            import mongomock

            _client = mongomock.MongoClient(tz_aware=True)
        else:
            from pymongo import MongoClient

            _client = MongoClient(
                _resolve_uri(),
                appname="munshi",
                tz_aware=True,
                retryWrites=True,
                serverSelectionTimeoutMS=8000,
                maxPoolSize=10,
            )
    return _client


def get_db() -> Any:
    return get_client()[get_settings().db_name]


def set_client(client: Optional[Any]) -> None:
    """Inject a client (tests) or clear the cached one."""
    global _client
    _client = client


def ensure_indexes(db: Any = None) -> None:
    db = db if db is not None else get_db()
    db[RESOURCES].create_index([("account_id", 1), ("scan_scope", 1), ("resource_type", 1), ("status", 1)])
    db[RESOURCES].create_index([("resource_type", 1), ("status", 1)])
    db[RESOURCES].create_index([("region", 1)])
    db[RESOURCES].create_index([("name", "text"), ("resource_id", "text")], name="resource_text")
    db[FINDINGS].create_index([("account_id", 1), ("scan_scope", 1), ("status", 1)])
    db[FINDINGS].create_index([("category", 1), ("status", 1), ("severity", 1)])
    db[FINDINGS].create_index([("rule_id", 1), ("status", 1)])
    db[FINDINGS].create_index([("resource_key", 1)])
    db[COSTS].create_index([("date", 1), ("account_id", 1)])
    db[COSTS].create_index([("service", 1), ("date", 1)])
    db[COSTS_MONTHLY].create_index([("month", 1), ("account_id", 1)])
    db[COSTS_MONTHLY_OWN].create_index([("month", 1), ("account_id", 1)])
    db[ANOMALIES].create_index([("date", -1)])
    db[SCANS].create_index([("started_at", -1)])
    db[SCAN_JOBS].create_index([("scan_id", 1), ("account_id", 1)])
    db[SCAN_JOBS].create_index([("queued_at", 1)], expireAfterSeconds=60 * 24 * 3600)  # keep 60 days of checklists


def bulk_upsert(coll: Any, ops: list, chunk: int = 500) -> None:
    """ops: [(filter, update), ...]. Uses bulk_write on real MongoDB; mongomock lacks
    support for current pymongo UpdateOne objects, so fall back to update_one there."""
    if not ops:
        return
    if type(coll).__module__.startswith("mongomock"):
        for flt, upd in ops:
            coll.update_one(flt, upd, upsert=True)
        return
    from pymongo import UpdateOne

    for i in range(0, len(ops), chunk):
        coll.bulk_write([UpdateOne(f, u, upsert=True) for f, u in ops[i : i + chunk]], ordered=False)
