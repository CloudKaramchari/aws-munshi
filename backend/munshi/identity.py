"""IAM user posture: derived fields and flags used by the Identity page, rules and filters."""
from __future__ import annotations

import datetime as dt
from typing import List, Optional

from .config import Settings, get_settings

FLAG_LABELS = {
    "admin": "Administrator",
    "no_mfa": "Console without MFA",
    "stale_key": "Key not rotated",
    "unused_key": "Unused active key",
    "inactive": "Inactive user",
    "multiple_keys": "2 active keys",
    "direct_policies": "Direct policies",
    "no_owner": "No owner tag",
    "privileged": "Privileged policies",
}


def _ts(value) -> Optional[dt.datetime]:
    if isinstance(value, dt.datetime):
        return value if value.tzinfo else value.replace(tzinfo=dt.timezone.utc)
    if isinstance(value, str):
        try:
            return _ts(dt.datetime.fromisoformat(value.replace("Z", "+00:00")))
        except ValueError:
            return None
    return None


def _days(now: dt.datetime, value) -> Optional[int]:
    ts = _ts(value)
    return None if ts is None else int((now - ts).total_seconds() // 86400)


def enrich_user(res: dict, now: Optional[dt.datetime] = None, settings: Optional[Settings] = None) -> None:
    settings = settings or get_settings()
    now = now or dt.datetime.now(dt.timezone.utc)
    cfg = res["config"]
    keys = cfg.get("access_keys") or []
    active = [k for k in keys if k.get("status") == "Active"]

    activity = [_ts(cfg.get("password_last_used"))] + [_ts(k.get("last_used")) for k in keys]
    activity = [a for a in activity if a]
    last_activity = max(activity) if activity else None
    created_days = _days(now, res.get("created_at"))

    flags: List[str] = []
    if cfg.get("admin_via"):
        flags.append("admin")
    elif cfg.get("privileged_policies"):
        flags.append("privileged")
    if cfg.get("console_access") and not cfg.get("mfa_active"):
        flags.append("no_mfa")
    if any((_days(now, k.get("created")) or 0) > settings.access_key_max_age_days for k in active):
        flags.append("stale_key")
    unused_limit = settings.unused_credential_days
    for k in active:
        last = k.get("last_used")
        age = _days(now, last) if last else _days(now, k.get("created"))
        if age is not None and age > (unused_limit if last else 7):
            flags.append("unused_key")
            break
    has_credentials = bool(cfg.get("console_access") or active)
    idle_days = _days(now, last_activity) if last_activity else created_days
    if has_credentials and idle_days is not None and idle_days > unused_limit:
        flags.append("inactive")
    if len(active) > 1:
        flags.append("multiple_keys")
    if cfg.get("attached_policies") or cfg.get("inline_policies"):
        flags.append("direct_policies")
    if not any(k.lower() in ("owner", "team", "email") for k in (res.get("tags") or {})):
        flags.append("no_owner")

    cfg.update(
        {
            "last_activity": last_activity,
            "days_since_activity": _days(now, last_activity) if last_activity else None,
            "active_key_count": len(active),
            "oldest_active_key_days": max((_days(now, k.get("created")) or 0 for k in active), default=None),
            "mfa_types": sorted({d.get("type") for d in cfg.get("mfa_devices") or [] if d.get("type")}),
            "is_admin": bool(cfg.get("admin_via")),
            "flags": flags,
        }
    )


ROLE_FLAG_LABELS = {
    "admin": "Administrator",
    "privileged": "Privileged policies",
    "wildcard_trust": "Anyone can assume",
    "oidc_unrestricted": "OIDC without subject",
    "external_trust": "Trusts unknown account",
    "no_external_id": "Cross-account, no conditions",
    "unused": "Unused role",
    "no_boundary_admin": "Admin, no boundary",
}

SSO_FLAG_LABELS = {
    "admin": "Admin permission set",
    "privileged": "Privileged policies",
    "direct_assignment": "Assigned directly",
    "no_access": "No account access",
    "local_user": "Not from IdP",
}

PERMISSION_SET_FLAG_LABELS = {
    "admin": "Administrator",
    "long_session": "Session > 8 h",
    "unassigned": "Not assigned",
}


def enrich_role(res: dict, now: Optional[dt.datetime] = None, settings: Optional[Settings] = None,
                known_accounts: Optional[set] = None) -> None:
    """Role posture. ``known_accounts`` = accounts Munshi knows (your org); others count as external."""
    settings = settings or get_settings()
    now = now or dt.datetime.now(dt.timezone.utc)
    cfg = res["config"]
    known = set(known_accounts or ()) | {res.get("account_id")}
    external = [a for a in cfg.get("trusted_accounts") or [] if a not in known]

    flags: List[str] = []
    if cfg.get("admin_via"):
        flags.append("admin")
        if not cfg.get("permissions_boundary") and cfg.get("role_kind") in ("cross_account", "federated"):
            flags.append("no_boundary_admin")
    elif cfg.get("privileged_policies"):
        flags.append("privileged")
    if cfg.get("trust_wildcard_unconditioned"):
        flags.append("wildcard_trust")
    if cfg.get("oidc_unrestricted"):
        flags.append("oidc_unrestricted")
    if external:
        flags.append("external_trust")
    if any(a in external for a in cfg.get("cross_account_no_external_id") or []):
        flags.append("no_external_id")
    last = cfg.get("last_used")
    idle = _days(now, last) if last else _days(now, res.get("created_at"))
    if cfg.get("role_kind") != "service" and idle is not None and idle > settings.unused_credential_days:
        flags.append("unused")

    cfg.update({
        "external_accounts": external,
        "days_since_used": _days(now, last) if last else None,
        "is_admin": bool(cfg.get("admin_via")),
        "flags": flags,
    })
