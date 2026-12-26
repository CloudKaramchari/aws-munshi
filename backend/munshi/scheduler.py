"""Background work: IAM audits that are due, and a daily scan and cost update.

SCAN_TIME (HH:MM, UTC, default 02:00) sets the daily run; SCAN_TIME=off turns it off. A run missed while Munshi was stopped
happens once at the next start.
"""
from __future__ import annotations

import datetime as dt
import logging
import threading
import time

from . import db as dbmod
from . import iam_audit
from .config import get_settings
from .finops.cost import ingest_all
from .scanner import dispatch_scan

log = logging.getLogger(__name__)
DAILY = "daily_run"  # document id in the meta collection


def due(now: dt.datetime, last: dt.datetime | None, at: str) -> bool:
    if at.lower() == "off":
        return False
    hour, minute = map(int, at.split(":"))
    slot = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if slot > now:
        slot -= dt.timedelta(days=1)
    return last is None or last < slot


def daily(db, now: dt.datetime | None = None) -> bool:
    now = now or dt.datetime.now(dt.UTC)
    meta = db[dbmod.META].find_one({"_id": DAILY})
    if not db["connections"].count_documents({"enabled": True}):
        return False
    if meta is None:  # adding a connection scans it straight away: the first daily run is the next one
        db[dbmod.META].insert_one({"_id": DAILY, "at": now})
        return False
    last = meta["at"] if meta["at"].tzinfo else meta["at"].replace(tzinfo=dt.UTC)
    if not due(now, last, get_settings().scan_time):
        return False
    if db[dbmod.SCANS].find_one({"status": "running", "started_at": {"$gte": now - dt.timedelta(hours=2)}}):
        return False  # try again at the next check
    db[dbmod.META].update_one({"_id": DAILY}, {"$set": {"at": now}})
    for step in (lambda: dispatch_scan(db, trigger="schedule"), lambda: ingest_all(db)):
        try:
            step()
        except Exception:
            log.exception("daily run")
    return True


def _loop(step, interval: int) -> None:
    while True:
        try:
            step(dbmod.get_db())
        except Exception:
            log.exception("scheduler")
        time.sleep(interval)


def start() -> None:
    """Two threads, so that a long scan does not hold up an audit."""
    for name, step in (("iam-audits", iam_audit.tick), ("daily-scan", daily)):
        threading.Thread(target=_loop, args=(step, 30), name=name, daemon=True).start()
