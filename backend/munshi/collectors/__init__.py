"""Importing this package registers every collector."""
from . import ec2, edge, global_services, services  # noqa: F401
from .base import GLOBAL, REGISTRY, Collector, ScanContext


def collectors_for(scope_region: str):
    scope = "global" if scope_region == GLOBAL else "regional"
    return [c for c in REGISTRY if c.scope == scope]


__all__ = ["GLOBAL", "REGISTRY", "Collector", "ScanContext", "collectors_for"]
