"""Rule engine.

Rules are pure functions over a resource document. They return ``None``
(pass) or a dict with ``details`` and optionally ``savings`` (USD/month).
Categories:
  * security   - feeds the risk dashboard and risk score
  * cost       - FinOps waste / optimisation, carries estimated savings
  * governance - tagging and hygiene that block cost allocation
"""
from __future__ import annotations

import datetime as dt
import hashlib
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Optional

from ..config import Settings, get_settings

SEVERITIES = ("critical", "high", "medium", "low", "info")


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    category: str
    severity: str
    resource_types: tuple
    remediation: str
    fn: Callable[[dict, "RuleContext"], Optional[dict]]
    frameworks: tuple = ()


@dataclass
class RuleContext:
    settings: Settings
    now: dt.datetime

    def age_days(self, value) -> Optional[float]:
        if not isinstance(value, dt.datetime):
            return None
        if value.tzinfo is None:
            value = value.replace(tzinfo=dt.timezone.utc)
        return (self.now - value).total_seconds() / 86400


RULES: List[Rule] = []


def rule(id: str, title: str, category: str, severity: str, types: Iterable[str], remediation: str, frameworks: Iterable[str] = ()):
    assert severity in SEVERITIES, severity
    assert category in ("security", "cost", "governance"), category

    def wrap(fn):
        RULES.append(Rule(id, title, category, severity, tuple(types), remediation, fn, tuple(frameworks)))
        return fn

    return wrap


def finding_id(rule_id: str, resource_key: str) -> str:
    return hashlib.sha1(f"{rule_id}|{resource_key}".encode()).hexdigest()


def _rules_by_type() -> Dict[str, List[Rule]]:
    out: Dict[str, List[Rule]] = {}
    for r in RULES:
        for t in r.resource_types:
            out.setdefault(t, []).append(r)
    return out


def evaluate(resources: Iterable[dict], now: Optional[dt.datetime] = None, settings: Optional[Settings] = None) -> List[dict]:
    """Run every applicable rule and return finding documents (without status bookkeeping)."""
    ctx = RuleContext(settings or get_settings(), now or dt.datetime.now(dt.timezone.utc))
    by_type = _rules_by_type()
    findings = []
    for res in resources:
        for r in by_type.get(res["resource_type"], []) + by_type.get("*", []):
            try:
                result = r.fn(res, ctx)
            except Exception as exc:  # a broken rule must not break the scan
                result = None
                print(f"rule {r.id} failed on {res['_id']}: {exc!r}")
            if not result:
                continue
            severity = result.get("severity", r.severity)
            findings.append(
                {
                    "_id": finding_id(r.id, res["_id"]),
                    "rule_id": r.id,
                    "title": r.title,
                    "category": r.category,
                    "severity": severity,
                    "severity_rank": SEVERITIES.index(severity),
                    "frameworks": list(r.frameworks),
                    "remediation": r.remediation,
                    "details": result.get("details", ""),
                    "est_monthly_savings": round(float(result.get("savings") or 0), 2),
                    "account_id": res["account_id"],
                    "region": res["region"],
                    "scan_scope": res["scan_scope"],
                    "resource_key": res["_id"],
                    "resource_id": res["resource_id"],
                    "resource_name": res.get("name"),
                    "resource_type": res["resource_type"],
                }
            )
    return findings


def rule_catalog() -> List[dict]:
    return [
        {
            "id": r.id,
            "title": r.title,
            "category": r.category,
            "severity": r.severity,
            "resource_types": list(r.resource_types),
            "remediation": r.remediation,
            "frameworks": list(r.frameworks),
        }
        for r in RULES
    ]
