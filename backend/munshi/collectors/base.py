"""Collector framework.

A collector is a function ``fn(ctx) -> Iterable[resource dict]`` registered
with the resource types it is authoritative for. If a collector fails, the
worker skips reconciliation for those types so a transient AccessDenied
never marks real resources as deleted.
"""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional

import boto3

from ..aws_session import BOTO_CONFIG

GLOBAL = "global"


@dataclass
class ScanContext:
    session: boto3.Session
    account_id: str
    region: str  # an AWS region or "global"
    scan_id: str = "local"
    now: dt.datetime = field(default_factory=lambda: dt.datetime.now(dt.timezone.utc))
    _clients: Dict[Any, Any] = field(default_factory=dict)

    def client(self, service: str, region: Optional[str] = None) -> Any:
        region = region or (self.region if self.region != GLOBAL else "us-east-1")
        key = (service, region)
        if key not in self._clients:
            self._clients[key] = self.session.client(service, region_name=region, config=BOTO_CONFIG)
        return self._clients[key]


@dataclass(frozen=True)
class Collector:
    name: str
    scope: str  # "regional" | "global"
    types: List[str]
    fn: Callable[[ScanContext], Iterable[dict]]


REGISTRY: List[Collector] = []


def collector(name: str, scope: str, types: List[str]):
    def wrap(fn: Callable[[ScanContext], Iterable[dict]]):
        REGISTRY.append(Collector(name, scope, types, fn))
        return fn

    return wrap


def tags_to_dict(tags: Optional[list]) -> Dict[str, str]:
    if not tags:
        return {}
    if isinstance(tags, dict):
        return {str(k): str(v) for k, v in tags.items()}
    return {t.get("Key", t.get("key")): t.get("Value", t.get("value", "")) for t in tags}


def iso(value: Any) -> Any:
    if isinstance(value, dt.datetime):
        return value if value.tzinfo else value.replace(tzinfo=dt.timezone.utc)
    return value


def make_resource(
    ctx: ScanContext,
    resource_type: str,
    resource_id: str,
    *,
    service: str,
    region: Optional[str] = None,
    arn: Optional[str] = None,
    name: Optional[str] = None,
    tags: Optional[Dict[str, str]] = None,
    state: Optional[str] = None,
    created_at: Any = None,
    config: Optional[dict] = None,
) -> dict:
    region = region or ctx.region
    key = arn or f"{ctx.account_id}:{region}:{resource_type}:{resource_id}"
    tags = tags or {}
    return {
        "_id": key,
        "account_id": ctx.account_id,
        "region": region,
        "scan_scope": ctx.region,
        "service": service,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "arn": arn,
        "name": name or tags.get("Name") or resource_id,
        "tags": tags,
        "state": state,
        "created_at": iso(created_at),
        "config": config or {},
    }


def paginate(client: Any, op: str, key: str, **kwargs) -> Iterable[dict]:
    for page in client.get_paginator(op).paginate(**kwargs):
        for item in page.get(key, []):
            yield item
