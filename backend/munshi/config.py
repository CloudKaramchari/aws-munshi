"""Runtime configuration, read from environment variables.

Every setting has a safe default so the same code runs in Docker, locally,
and in tests. Call ``reset_settings()`` after changing env vars in tests.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import lru_cache
from typing import List, Optional


def _env(name: str, default: Optional[str] = None) -> Optional[str]:
    value = os.environ.get(name)
    return value if value not in (None, "") else default


def _list(name: str, default: str = "") -> List[str]:
    raw = _env(name, default) or ""
    return [item.strip() for item in raw.split(",") if item.strip()]


def _bool(name: str, default: bool) -> bool:
    raw = _env(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Settings:
    # --- Database -------------------------------------------------------
    # "mongodb" (Atlas / any MongoDB) or "mongomock" (in-memory, local demo/tests)
    db_backend: str = "mongodb"
    db_name: str = "munshi"
    mongodb_uri: Optional[str] = None

    # --- Account discovery ----------------------------------------------
    # Role in the management (payer) account used for Organizations + Cost Explorer.
    org_role_arn: Optional[str] = None
    # Role name deployed in every member account (via StackSet).
    member_role_name: str = "MunshiReadOnly"
    external_id: Optional[str] = None
    # Explicit accounts (comma separated) when Organizations is not used.
    static_accounts: List[str] = field(default_factory=list)
    # If false, use the ambient credentials for every account (local single-account mode).
    assume_roles: bool = True
    # Without dashboard connections, scan with the server's own AWS credentials and the settings above.
    use_server_credentials: bool = False

    # --- Scanning ---------------------------------------------------------
    # Allow-list of regions. Empty = every region enabled in each account.
    regions: List[str] = field(default_factory=list)
    # Regions never scanned (opt-out), applied on top of every allow-list.
    excluded_regions: List[str] = field(default_factory=list)
    # Daily scan and cost update, HH:MM in UTC, or "off".
    scan_time: str = "02:00"
    collect_metrics: bool = True
    metrics_lookback_days: int = 14

    # --- FinOps -------------------------------------------------------------
    cost_metric: str = "UnblendedCost"
    cost_lookback_days: int = 90
    # Full months of monthly billing kept for reports, besides the current month (Cost Explorer: 13 months by default).
    billing_months: int = 12
    required_tags: List[str] = field(default_factory=lambda: ["Owner", "CostCenter", "Environment"])
    idle_cpu_threshold: float = 3.0
    snapshot_max_age_days: int = 180
    stopped_instance_max_days: int = 30
    anomaly_min_usd: float = 50.0
    eks_min_standard_version: str = "1.32"

    # --- Risk ---------------------------------------------------------------
    access_key_max_age_days: int = 90
    unused_credential_days: int = 90
    sso_region: str = ""

    # --- API ------------------------------------------------------------------
    demo: bool = False  # sample data: the sign-in page shows the demo login
    trust_proxy: bool = False  # behind a reverse proxy: take the caller's address from X-Real-IP / X-Forwarded-For


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    defaults = Settings()
    return Settings(
        db_backend=_env("MUNSHI_DB_BACKEND", defaults.db_backend),
        db_name=_env("MUNSHI_DB_NAME", defaults.db_name),
        mongodb_uri=_env("MONGODB_URI"),
        org_role_arn=_env("ORG_ROLE_ARN"),
        member_role_name=_env("MEMBER_ROLE_NAME", defaults.member_role_name),
        external_id=_env("EXTERNAL_ID"),
        static_accounts=_list("STATIC_ACCOUNTS"),
        assume_roles=_bool("ASSUME_ROLES", True),
        use_server_credentials=_bool("USE_SERVER_CREDENTIALS", False),
        regions=_list("SCAN_REGIONS"),
        excluded_regions=_list("EXCLUDE_REGIONS"),
        scan_time=_env("SCAN_TIME", defaults.scan_time),
        collect_metrics=_bool("COLLECT_METRICS", True),
        metrics_lookback_days=int(_env("METRICS_LOOKBACK_DAYS", "14")),
        cost_metric=_env("COST_METRIC", defaults.cost_metric),
        cost_lookback_days=int(_env("COST_LOOKBACK_DAYS", "90")),
        billing_months=max(0, min(int(_env("BILLING_MONTHS", "12")), 37)),
        required_tags=_list("REQUIRED_TAGS", "Owner,CostCenter,Environment"),
        idle_cpu_threshold=float(_env("IDLE_CPU_THRESHOLD", "3.0")),
        snapshot_max_age_days=int(_env("SNAPSHOT_MAX_AGE_DAYS", "180")),
        stopped_instance_max_days=int(_env("STOPPED_INSTANCE_MAX_DAYS", "30")),
        anomaly_min_usd=float(_env("ANOMALY_MIN_USD", "50")),
        eks_min_standard_version=_env("EKS_MIN_STANDARD_VERSION", defaults.eks_min_standard_version),
        access_key_max_age_days=int(_env("ACCESS_KEY_MAX_AGE_DAYS", "90")),
        unused_credential_days=int(_env("UNUSED_CREDENTIAL_DAYS", "90")),
        sso_region=_env("SSO_REGION", ""),
        demo=_bool("MUNSHI_DEMO", False),
        trust_proxy=_bool("MUNSHI_TRUST_PROXY", False),
    )


def reset_settings() -> None:
    get_settings.cache_clear()
