"""Cross-account session helpers."""
from __future__ import annotations

import datetime as dt
from typing import Dict, Optional, Tuple

import boto3
from botocore.config import Config

from .config import get_settings

BOTO_CONFIG = Config(retries={"max_attempts": 10, "mode": "adaptive"}, user_agent_extra="munshi/0.1")

# (role_arn, external_id, base id) -> (session, expires_at, base). The base is kept so that its id cannot be reused.
_cache: Dict[Tuple[str, Optional[str], int], Tuple[boto3.Session, dt.datetime, Optional[boto3.Session]]] = {}


def assume_role(
    role_arn: str,
    session_name: str = "munshi",
    external_id: Optional[str] = None,
    base: Optional[boto3.Session] = None,
) -> boto3.Session:
    """Assume a role (optionally from a base session, i.e. role chaining). Cached until 5 min before expiry."""
    key = (role_arn, external_id, id(base) if base is not None else 0)
    now = dt.datetime.now(dt.timezone.utc)
    cached = _cache.get(key)
    if cached and cached[1] - now > dt.timedelta(minutes=5):
        return cached[0]
    params = {"RoleArn": role_arn, "RoleSessionName": session_name, "DurationSeconds": 3600}
    if external_id:
        params["ExternalId"] = external_id
    sts = (base or boto3).client("sts", config=BOTO_CONFIG)
    try:
        creds = sts.assume_role(**params)["Credentials"]
    except Exception as exc:
        # Role chaining caps sessions at 1h; some roles cap lower. Retry with the default duration.
        if "DurationSeconds" in str(exc):
            params.pop("DurationSeconds")
            creds = sts.assume_role(**params)["Credentials"]
        else:
            raise
    session = boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
    )
    expires = creds.get("Expiration") or now + dt.timedelta(hours=1)
    if isinstance(expires, dt.datetime) and expires.tzinfo is None:
        expires = expires.replace(tzinfo=dt.timezone.utc)
    _cache[key] = (session, expires, base)
    return session


def member_role_arn(account_id: str, role_name: Optional[str] = None) -> str:
    return f"arn:aws:iam::{account_id}:role/{role_name or get_settings().member_role_name}"


def session_for_account(account_id: str) -> boto3.Session:
    """Legacy/env-configured mode (no connection record)."""
    settings = get_settings()
    if not settings.assume_roles:
        return boto3.Session()
    return assume_role(member_role_arn(account_id), "munshi-scan", settings.external_id)


def org_session() -> boto3.Session:
    """Session in the management account (Organizations + Cost Explorer), env-configured mode."""
    settings = get_settings()
    if settings.org_role_arn and settings.assume_roles:
        return assume_role(settings.org_role_arn, "munshi-org", settings.external_id)
    return boto3.Session()


def clear_cache() -> None:
    _cache.clear()
