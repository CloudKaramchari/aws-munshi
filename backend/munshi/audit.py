"""User activity (audit) log: who did what, when, why, from where, and whether it worked.

An ASGI middleware records every request that changes something (POST/PUT/PATCH/DELETE) and every download, after
the response is sent. Nothing is added to each endpoint: new endpoints are logged automatically, with a readable
label when they are listed in ACTIONS below.

- Who: the signed-in user and their role (set on the request by the auth dependency).
- What: a plain-English label, the target (connection name, member email...) and safe request fields.
- When: server time (UTC).
- Why: the reason the user typed (X-Munshi-Reason header, or a reason/justification field in the request body).
- Result: HTTP status, and the error message when it failed.

Secrets never reach the log: fields whose names look like passwords, keys or tokens are replaced by "[hidden]",
and the assistant's chat messages are not stored (only their length).
Entries are append-only (there is no API to change or delete them) and expire after AUDIT_RETENTION_DAYS.
"""
from __future__ import annotations

import datetime as dt
import json
import logging
import os
import re
import urllib.parse
import uuid
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import db as dbmod
from .config import get_settings

log = logging.getLogger(__name__)

AUDIT = "audit_log"
MAX_BODY = 64 * 1024
MAX_VALUE = 300
REASON_HEADER = "x-munshi-reason"

SECRET_WORDS = ("password", "secret", "token", "api_key", "apikey", "credential", "session", "private", "access_key", "connection_string")
DROP_FIELDS = {"message"}  # assistant chat text stays private to its author

# (method, route template) -> (category, label, target_from)
# target_from: a path parameter, a body field, or a callable (db, path_params, body) -> str, looked up before the
# request runs so that deleted things still have a name in the log.
Lookup = Callable[[Any, Dict[str, str], dict], Optional[str]]


def _name(coll: str, key: str, field: str = "name") -> Lookup:
    def get(db, params, body):
        doc = db[coll].find_one({"_id": params.get(key)}, {field: 1})
        return (doc or {}).get(field)
    return get


def _user(db, params, body):
    return (db["users"].find_one({"_id": params.get("user_id")}, {"email": 1}) or {}).get("email")


def _finding(db, params, body):
    f = db["findings"].find_one({"_id": params.get("finding_id")}, {"title": 1, "resource_name": 1, "resource_id": 1})
    if not f:
        return None
    return f"{f.get('title')} · {f.get('resource_name') or f.get('resource_id') or ''}".strip(" ·")


def _aws_event(db, params, body):
    e = db["aws_events"].find_one({"_id": params.get("event_id")}, {"event_name": 1, "actor": 1, "account_id": 1})
    return f"{e.get('event_name')} by {e.get('actor')} in {e.get('account_id')}" if e else params.get("event_id")


def _audited_user(db, params, body):
    u = db["iam_audit_users"].find_one({"_id": body.get("user_id"), "audit_id": params.get("audit_id")}, {"user_name": 1, "account_name": 1})
    return f"{u['user_name']} in {u['account_name']}" if u else None


ACTIONS: Dict[Tuple[str, str], Tuple[str, str, Any]] = {
    # sign-in
    ("POST", "/api/auth/login"): ("Sign-in", "Signed in", None),
    ("POST", "/api/auth/setup"): ("Sign-in", "Set up Munshi and created the owner", "organization"),
    ("POST", "/api/auth/password"): ("Sign-in", "Changed their password", None),
    # organisation & users
    ("PATCH", "/api/organization"): ("Settings", "Renamed the organisation", "name"),
    ("POST", "/api/users"): ("Users", "Added a user", "email"),
    ("PATCH", "/api/users/{user_id}"): ("Users", "Changed a user's role", _user),
    ("DELETE", "/api/users/{user_id}"): ("Users", "Removed a user", _user),
    ("POST", "/api/users/{user_id}/reset-password"): ("Users", "Reset a user's password", _user),
    # connections & scans
    ("POST", "/api/connections/test"): ("Connections", "Tested AWS credentials", "name"),
    ("POST", "/api/connections"): ("Connections", "Added an AWS connection", "name"),
    ("POST", "/api/connections/{conn_id}/test"): ("Connections", "Tested a connection", _name("connections", "conn_id")),
    ("PUT", "/api/connections/{conn_id}/regions"): ("Connections", "Changed the regions scanned", _name("connections", "conn_id")),
    ("POST", "/api/connections/{conn_id}/scan"): ("Scans", "Started a scan of one connection", _name("connections", "conn_id")),
    ("DELETE", "/api/connections/{conn_id}"): ("Connections", "Removed an AWS connection", _name("connections", "conn_id")),
    ("POST", "/api/scans"): ("Scans", "Started a scan", None),
    ("POST", "/api/scans/{scan_id}/cancel"): ("Scans", "Stopped a scan", "scan_id"),
    ("POST", "/api/scans/{scan_id}/resume"): ("Scans", "Resumed a scan", "scan_id"),
    ("POST", "/api/costs/refresh"): ("Costs", "Refreshed cost data", None),
    ("POST", "/api/permissions/check"): ("Permissions", "Ran the permission check", None),
    ("POST", "/api/aws-activity/sync"): ("AWS activity", "Synced AWS activity (CloudTrail)", None),
    ("PATCH", "/api/aws-activity/events/{event_id}"): ("AWS activity", "Reviewed an AWS event", _aws_event),
    ("POST", "/api/settings/database/test"): ("Settings", "Tested a database connection", None),
    ("PUT", "/api/settings/database"): ("Settings", "Changed the database", None),
    ("PUT", "/api/settings/email"): ("Settings", "Changed the email (SMTP) settings", "host"),
    ("POST", "/api/settings/email/test"): ("Settings", "Sent a test email", "to"),
    # IAM audits
    ("POST", "/api/iam-audits"): ("IAM audit", "Started an IAM audit", "name"),
    ("POST", "/api/iam-audits/schedules"): ("IAM audit", "Scheduled an IAM audit", "name"),
    ("PUT", "/api/iam-audits/schedules/{schedule_id}"): ("IAM audit", "Changed an IAM audit schedule", "name"),
    ("DELETE", "/api/iam-audits/schedules/{schedule_id}"): ("IAM audit", "Deleted an IAM audit schedule", _name("iam_audit_schedules", "schedule_id")),
    ("POST", "/api/iam-audits/schedules/{schedule_id}/run"): ("IAM audit", "Started an IAM audit", _name("iam_audit_schedules", "schedule_id")),
    ("PATCH", "/api/iam-audits/{audit_id}/users"): ("IAM audit", "Reviewed an IAM user", _audited_user),
    ("POST", "/api/iam-audits/{audit_id}/close"): ("IAM audit", "Closed an IAM audit", _name("iam_audits", "audit_id")),
    ("POST", "/api/demo/clear"): ("Settings", "Removed the demo data", None),
    # findings & assets
    ("PATCH", "/api/findings/{finding_id}"): ("Findings", "Changed a finding", _finding),
    ("PUT", "/api/exposure/assets"): ("Assets", "Edited an internet-facing asset", "name"),
    ("POST", "/api/exposure/assets"): ("Assets", "Added an internet-facing asset", "name"),
    ("DELETE", "/api/exposure/assets/{asset_id}"): ("Assets", "Removed an internet-facing asset", _name("external_assets", "asset_id")),
    # assistant
    ("PUT", "/api/assistant/settings"): ("Assistant", "Turned the AI assistant on or off", None),
    ("POST", "/api/assistant/models"): ("Assistant", "Added an AI model", "model"),
    ("PUT", "/api/assistant/models/{model_id}"): ("Assistant", "Edited an AI model", _name("llm_models", "model_id", "label")),
    ("DELETE", "/api/assistant/models/{model_id}"): ("Assistant", "Deleted an AI model and its key", _name("llm_models", "model_id", "label")),
    ("POST", "/api/assistant/models/{model_id}/default"): ("Assistant", "Changed the default AI model", _name("llm_models", "model_id", "label")),
    ("POST", "/api/assistant/models/{model_id}/test"): ("Assistant", "Tested an AI model", _name("llm_models", "model_id", "label")),
    ("POST", "/api/assistant/chat"): ("Assistant", "Asked the AI assistant", None),
    ("DELETE", "/api/assistant/chats/{conversation_id}"): ("Assistant", "Deleted an assistant conversation", None),
}
SKIP = {("POST", "/api/assistant/available-models"),  # model list lookups while filling a form: noise
        ("POST", "/api/notifications/read")}

DOWNLOADS = {
    "/api/costs/monthly/export": "Downloaded the monthly bill (Excel)",
    "/api/identity/users.csv": "Downloaded the IAM users list (CSV)",
    "/api/exposure/export.csv": "Downloaded the internet-facing asset register (CSV)",
    "/api/activity/export.csv": "Downloaded the activity log (CSV)",
    "/api/aws-activity/export.csv": "Downloaded AWS activity (CSV)",
    "/api/iam-audits/{audit_id}/export.xlsx": "Downloaded an IAM audit report (Excel)",
    "/api/iam-audits/{audit_id}/users/export.csv": "Downloaded the users of an IAM audit (CSV)",
    "/api/iam-audits/{audit_id}/activity/export.csv": "Downloaded the activity of an IAM audit (CSV)",
}


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def retention_days() -> int:
    try:
        return max(7, int(os.environ.get("AUDIT_RETENTION_DAYS", "365")))
    except ValueError:
        return 365


def ensure_indexes(db) -> None:
    db[AUDIT].create_index("at", expireAfterSeconds=retention_days() * 86400)
    db[AUDIT].create_index([("actor", 1), ("at", -1)])
    db[AUDIT].create_index([("category", 1), ("at", -1)])


def _secret_key(name: str) -> bool:
    n = name.lower().replace("-", "_")
    return n == "key" or any(w in n for w in SECRET_WORDS)


def redact(value: Any, depth: int = 0) -> Any:
    """Copy of a request body that is safe to keep: secrets hidden, long values cut, depth limited."""
    if depth > 4:
        return "…"
    if isinstance(value, dict):
        out = {}
        for k, v in list(value.items())[:40]:
            if k in DROP_FIELDS and isinstance(v, str):
                out[f"{k}_chars"] = len(v)
            elif _secret_key(str(k)):
                out[k] = "[hidden]" if v not in (None, "", False) else v
            else:
                out[k] = redact(v, depth + 1)
        return out
    if isinstance(value, list):
        return [redact(v, depth + 1) for v in value[:20]] + (["…"] if len(value) > 20 else [])
    if isinstance(value, str):
        return value if len(value) <= MAX_VALUE else value[:MAX_VALUE] + "…"
    return value


def client_ip(scope) -> Optional[str]:
    """The caller's address. Proxy headers count only with MUNSHI_TRUST_PROXY: otherwise any caller could choose their own."""
    if get_settings().trust_proxy:
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers") or []}
        # The last hop is the one our own proxy added; earlier ones are whatever the caller sent.
        found = headers.get("x-real-ip") or headers.get("x-forwarded-for", "").split(",")[-1]
        if found.strip():
            return found.strip()[:64]
    client = scope.get("client")
    return client[0] if client else None


def _describe(method: str, template: Optional[str], path: str) -> Optional[Tuple[str, str, Any]]:
    if method == "GET":
        label = DOWNLOADS.get(template or path)
        if label:
            return ("Downloads", label, None)
        if path.endswith(".csv") or path.endswith("/export") or "/export" in path:
            return ("Downloads", f"Downloaded {path.removeprefix('/api/')}", None)
        return None
    if (method, template) in SKIP:
        return None
    found = ACTIONS.get((method, template or ""))
    if found:
        return found
    return ("Other", f"{method} {template or path}", None)


def _summary(template: str, body: dict, query: dict) -> Optional[str]:
    """A few actions read better with their key value in the label."""
    if template == "/api/findings/{finding_id}":
        return {"suppress": "Suppressed (accepted the risk)", "reopen": "Reopened"}.get(body.get("action"))
    if template == "/api/aws-activity/events/{event_id}":
        return f"Marked {body['status']}" if body.get("status") else "Review cleared"
    if template == "/api/iam-audits/{audit_id}/users":
        done = " (done)" if body.get("done") else ""
        return {"keep": "Keep access", "reduce": f"Reduce access{done}", "remove": f"Remove access{done}"}.get(body.get("decision"), "Review cleared")
    if template == "/api/assistant/settings":
        return "Turned on" if body.get("enabled") else "Turned off"
    if template == "/api/users/{user_id}" and body.get("role"):
        return f"New role: {body['role']}"
    if template == "/api/users" and body.get("role"):
        return f"As {body['role']}"
    if template == "/api/connections/{conn_id}" and query.get("purge") in ("true", "1"):
        return "Also deleted its inventory, findings and costs"
    if template == "/api/costs/monthly/export" and query.get("months"):
        return f"Months {query['months']}" + (f" · {query['source']}" if query.get("source") else "")
    return None


def _write(entry: dict) -> None:
    try:
        dbmod.get_db()[AUDIT].insert_one(entry)
    except Exception:  # never fail a user's request because the log could not be written
        log.exception("could not write the audit log entry for %s", entry.get("action"))


class AuditMiddleware:
    """Pure ASGI middleware (no body buffering for the app: it only copies what passes through)."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not scope.get("path", "").startswith("/api/") or scope["method"] in ("OPTIONS", "HEAD"):
            return await self.app(scope, receive, send)
        method = scope["method"]
        if method == "GET" and not ("export" in scope["path"] or scope["path"].endswith(".csv")):
            return await self.app(scope, receive, send)

        body = bytearray()
        resp = {"status": 500, "body": bytearray()}
        state = scope.setdefault("state", {})

        async def recv():
            msg = await receive()
            if msg["type"] == "http.request" and len(body) < MAX_BODY:
                body.extend(msg.get("body", b"")[: MAX_BODY - len(body)])
            return msg

        async def snd(msg):
            if msg["type"] == "http.response.start":
                resp["status"] = msg["status"]
            elif msg["type"] == "http.response.body" and resp["status"] >= 400 and len(resp["body"]) < 4096:
                resp["body"].extend(msg.get("body", b"")[:4096])
            await send(msg)

        started = utcnow()
        try:
            await self.app(scope, recv, snd)
        finally:
            try:
                from anyio import to_thread

                await to_thread.run_sync(self._record, scope, state, bytes(body), resp, started)
            except Exception:
                log.exception("audit log failed")

    def _record(self, scope, state, body: bytes, resp, started) -> None:
        route = scope.get("route")
        template = getattr(route, "path", None)
        method, path = scope["method"], scope["path"]
        what = _describe(method, template, path)
        if not what:
            return
        category, label, target_from = what
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers") or []}
        query = dict(urllib.parse.parse_qsl(scope.get("query_string", b"").decode("latin-1")))
        try:
            parsed = json.loads(body) if body else {}
        except ValueError:
            parsed = {}
        if not isinstance(parsed, dict):
            parsed = {"value": parsed}
        params = {k: str(v) for k, v in (scope.get("path_params") or {}).items()}
        user = state.get("audit_user")
        if not user and not (template or "").startswith("/api/auth/"):  # not signed in, or no such page: nobody to name
            return
        status = resp["status"]
        error = None
        if status >= 400:
            try:
                detail = json.loads(bytes(resp["body"])).get("detail")
                error = detail.get("message") if isinstance(detail, dict) else str(detail)
            except Exception:
                error = bytes(resp["body"][:300]).decode("utf-8", "replace") or None
        reason = urllib.parse.unquote(headers.get(REASON_HEADER, "")).strip() or None
        reason = reason or next((str(parsed[k]).strip() for k in ("reason", "justification") if parsed.get(k)), None)
        target = None
        if callable(target_from):
            target = state.get("audit_target")
        elif isinstance(target_from, str):
            target = params.get(target_from) or (parsed.get(target_from) if isinstance(parsed.get(target_from), str) else None)
        actor = getattr(user, "email", None) or (parsed.get("email") or "").strip().lower() or "unknown"
        entry = {
            "_id": uuid.uuid4().hex,
            "at": started,
            "actor": actor,
            "actor_role": getattr(user, "role", None),
            "category": category,
            "action": label,
            "summary": _summary(template or "", parsed, query),
            "target": (target[:MAX_VALUE] if isinstance(target, str) else target),
            "reason": reason[:1000] if reason else None,
            "outcome": "success" if status < 400 else "failure",
            "status": status,
            "error": error[:500] if error else None,
            "method": method,
            "path": path,
            "route": template,
            "details": {k: v for k, v in {"body": redact(parsed) if parsed else None, "query": redact(query) if query else None}.items() if v},
            "ip": client_ip(scope),
            "user_agent": (headers.get("user-agent") or "")[:200] or None,
        }
        _write(entry)


async def lookup_target(request) -> None:
    """Called by the auth dependency: name the target before the request changes it."""
    route = request.scope.get("route")
    template = getattr(route, "path", None)
    what = ACTIONS.get((request.method, template or ""))
    if not what or not callable(what[2]):
        return
    try:
        raw = await request.body()
        body = json.loads(raw) if raw else {}
    except Exception:
        body = {}
    try:
        from anyio import to_thread

        request.state.audit_target = await to_thread.run_sync(
            lambda: what[2](dbmod.get_db(), {k: str(v) for k, v in request.path_params.items()}, body if isinstance(body, dict) else {}))
    except Exception:
        log.debug("audit target lookup failed", exc_info=True)


# ---------------------------------------------------------------- reading the log
def _query(actor=None, category=None, outcome=None, q=None, since=None, until=None) -> dict:
    query: Dict[str, Any] = {}
    if actor:
        query["actor"] = actor
    if category:
        query["category"] = category
    if outcome:
        query["outcome"] = outcome
    if since or until:
        query["at"] = {**({"$gte": since} if since else {}), **({"$lte": until} if until else {})}
    if q:
        rx = {"$regex": re.escape(q), "$options": "i"}
        query["$or"] = [{"action": rx}, {"target": rx}, {"reason": rx}, {"actor": rx}, {"summary": rx}, {"error": rx}, {"ip": rx}]
    return query


def entries(db, limit: int = 5000, **filters) -> List[dict]:
    """Newest first."""
    return list(db[AUDIT].find(_query(**filters)).sort("at", -1).limit(limit))


def facets(db) -> dict:
    actors = set(db[AUDIT].distinct("actor")) | {u["email"] for u in db["users"].find({}, {"email": 1})}
    return {"actors": sorted(a for a in actors if a), "categories": sorted(set(db[AUDIT].distinct("category")) | {"Sign-in"}),
            "retention_days": retention_days()}
