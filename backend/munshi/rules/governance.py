"""Governance rules: cost-allocation tagging."""
from __future__ import annotations

from .engine import rule

TAGGABLE = [
    "AWS::EC2::Instance", "AWS::EC2::Volume", "AWS::EC2::NatGateway", "AWS::RDS::DBInstance",
    "AWS::Lambda::Function", "AWS::ElasticLoadBalancingV2::LoadBalancer", "AWS::DynamoDB::Table",
    "AWS::EKS::Cluster", "AWS::S3::Bucket",
]


@rule("MISSING_REQUIRED_TAGS", "Missing cost-allocation tags", "governance", "low", TAGGABLE,
      "Apply the required tags (enforce with Tag Policies and SCPs) so spend can be allocated.")
def missing_tags(r, ctx):
    tags = {k.lower(): v for k, v in (r.get("tags") or {}).items() if v}
    missing = [t for t in ctx.settings.required_tags if t.lower() not in tags]
    if missing and r.get("state") not in ("terminated", "deleted"):
        return {"details": "Missing: " + ", ".join(missing)}
