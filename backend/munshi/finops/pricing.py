"""Approximate on-demand monthly cost estimates (us-east-1 list prices, Linux).

These estimates power per-resource cost and savings figures. Actual spend
always comes from Cost Explorer; estimates are labelled as such in the UI.
Swap this module for the AWS Price List API if you need region-exact rates.
"""
from __future__ import annotations

import re
from typing import Optional

HOURS_PER_MONTH = 730

EC2_HOURLY = {
    "t2.micro": 0.0116, "t2.small": 0.023, "t2.medium": 0.0464, "t2.large": 0.0928, "t2.xlarge": 0.1856,
    "t3.nano": 0.0052, "t3.micro": 0.0104, "t3.small": 0.0208, "t3.medium": 0.0416, "t3.large": 0.0832,
    "t3.xlarge": 0.1664, "t3.2xlarge": 0.3328, "t3a.medium": 0.0376, "t3a.large": 0.0752,
    "t4g.micro": 0.0084, "t4g.small": 0.0168, "t4g.medium": 0.0336, "t4g.large": 0.0672,
    "m4.large": 0.10, "m4.xlarge": 0.20, "m4.2xlarge": 0.40,
    "m5.large": 0.096, "m5.xlarge": 0.192, "m5.2xlarge": 0.384, "m5.4xlarge": 0.768,
    "m6i.large": 0.096, "m6i.xlarge": 0.192, "m6i.2xlarge": 0.384, "m6g.large": 0.077, "m6g.xlarge": 0.154,
    "m7i.large": 0.1008, "m7g.large": 0.0816, "m7g.xlarge": 0.1632,
    "c4.large": 0.10, "c5.large": 0.085, "c5.xlarge": 0.17, "c5.2xlarge": 0.34,
    "c6i.large": 0.085, "c6g.large": 0.068, "c7g.large": 0.0725,
    "r4.large": 0.133, "r5.large": 0.126, "r5.xlarge": 0.252, "r6i.large": 0.126, "r6g.large": 0.1008,
}
_SIZE_FACTOR = {
    "nano": 0.0625, "micro": 0.125, "small": 0.25, "medium": 0.5, "large": 1, "xlarge": 2,
}
_FAMILY_LARGE_HOURLY = {"t": 0.083, "m": 0.096, "c": 0.085, "r": 0.126, "i": 0.156, "g": 0.526, "p": 3.06, "x": 0.834, "z": 0.186, "d": 0.69}

EBS_GB_MONTH = {"gp2": 0.10, "gp3": 0.08, "io1": 0.125, "io2": 0.125, "st1": 0.045, "sc1": 0.015, "standard": 0.05}
SNAPSHOT_GB_MONTH = 0.05
SNAPSHOT_ARCHIVE_GB_MONTH = 0.0125
PUBLIC_IPV4_MONTH = 0.005 * HOURS_PER_MONTH
NAT_GATEWAY_MONTH = 0.045 * HOURS_PER_MONTH
ALB_MONTH = 0.0225 * HOURS_PER_MONTH
NLB_MONTH = 0.0225 * HOURS_PER_MONTH
EKS_STANDARD_MONTH = 0.10 * HOURS_PER_MONTH
EKS_EXTENDED_MONTH = 0.60 * HOURS_PER_MONTH

RDS_HOURLY = {
    "db.t3.micro": 0.017, "db.t3.small": 0.034, "db.t3.medium": 0.068, "db.t3.large": 0.136,
    "db.t4g.micro": 0.016, "db.t4g.small": 0.032, "db.t4g.medium": 0.065, "db.t4g.large": 0.129,
    "db.m5.large": 0.171, "db.m5.xlarge": 0.342, "db.m5.2xlarge": 0.684,
    "db.m6g.large": 0.152, "db.m6i.large": 0.171, "db.r5.large": 0.24, "db.r5.xlarge": 0.48,
    "db.r6g.large": 0.215, "db.r6i.large": 0.24,
}
RDS_STORAGE_GB_MONTH = {"gp2": 0.115, "gp3": 0.115, "io1": 0.125, "io2": 0.125, "standard": 0.10}

PREVIOUS_GENERATION = {"t1", "t2", "m1", "m2", "m3", "m4", "c1", "c3", "c4", "r3", "r4", "i2", "d2", "g2", "g3", "p2"}


def _size_factor(size: str) -> float:
    if size in _SIZE_FACTOR:
        return _SIZE_FACTOR[size]
    if size.endswith("xlarge"):
        prefix = size[: -len("xlarge")]
        try:
            return 2 * float(prefix)
        except ValueError:
            return 2
    if size == "metal":
        return 48
    return 1


def ec2_hourly(instance_type: Optional[str]) -> Optional[float]:
    if not instance_type:
        return None
    if instance_type in EC2_HOURLY:
        return EC2_HOURLY[instance_type]
    family, _, size = instance_type.partition(".")
    base = _FAMILY_LARGE_HOURLY.get(family[:1])
    if base is None:
        return None
    if is_graviton(instance_type):  # Graviton ~20% cheaper
        base *= 0.8
    return round(base * _size_factor(size), 4)


def instance_family(instance_type: Optional[str]) -> str:
    return (instance_type or "").split(".")[0]


def is_graviton(instance_type: Optional[str]) -> bool:
    """m6g, c7gn, r6gd ... (a 'g' in the suffix after the generation digit)."""
    match = re.match(r"^[a-z]+\d+([a-z-]*)$", instance_family(instance_type))
    return bool(match and "g" in match.group(1))


def is_previous_generation(instance_type: Optional[str]) -> bool:
    return instance_family(instance_type) in PREVIOUS_GENERATION


def ebs_monthly(size_gb: Optional[float], volume_type: Optional[str]) -> float:
    return round((size_gb or 0) * EBS_GB_MONTH.get(volume_type or "gp2", 0.10), 2)


def rds_monthly(cfg: dict) -> Optional[float]:
    hourly = RDS_HOURLY.get(cfg.get("instance_class") or "")
    if hourly is None:
        cls = (cfg.get("instance_class") or "").replace("db.", "")
        hourly = ec2_hourly(cls)
        hourly = hourly * 1.75 if hourly else None
    if hourly is None:
        return None
    compute = hourly * HOURS_PER_MONTH * (2 if cfg.get("multi_az") else 1)
    storage = (cfg.get("storage_gb") or 0) * RDS_STORAGE_GB_MONTH.get(cfg.get("storage_type") or "gp2", 0.115)
    return round(compute + storage, 2)


def estimate_monthly_cost(resource: dict) -> Optional[float]:
    rtype = resource["resource_type"]
    cfg = resource.get("config") or {}
    state = resource.get("state")
    if rtype == "AWS::EC2::Instance":
        if state != "running":
            return 0.0
        hourly = ec2_hourly(cfg.get("instance_type"))
        return round(hourly * HOURS_PER_MONTH, 2) if hourly is not None else None
    if rtype == "AWS::EC2::Volume":
        return ebs_monthly(cfg.get("size_gb"), cfg.get("volume_type"))
    if rtype == "AWS::EC2::Snapshot":
        rate = SNAPSHOT_ARCHIVE_GB_MONTH if cfg.get("storage_tier") == "archive" else SNAPSHOT_GB_MONTH
        return round((cfg.get("volume_size_gb") or 0) * rate, 2)
    if rtype == "AWS::EC2::EIP":
        return round(PUBLIC_IPV4_MONTH, 2)
    if rtype == "AWS::EC2::NatGateway":
        return round(NAT_GATEWAY_MONTH, 2)
    if rtype == "AWS::ElasticLoadBalancingV2::LoadBalancer":
        return round(NLB_MONTH if cfg.get("type") == "network" else ALB_MONTH, 2)
    if rtype == "AWS::RDS::DBInstance":
        if state == "stopped":
            return round((cfg.get("storage_gb") or 0) * 0.115, 2)
        return rds_monthly(cfg)
    if rtype == "AWS::EKS::Cluster":
        return round(EKS_STANDARD_MONTH, 2)
    return None
