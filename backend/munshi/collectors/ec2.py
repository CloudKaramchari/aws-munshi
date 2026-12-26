"""EC2, EBS, VPC networking collectors."""
from __future__ import annotations

import datetime as dt
import re
from typing import Dict, Iterable, List

from botocore.exceptions import ClientError

from .base import ScanContext, collector, make_resource, paginate, tags_to_dict

_STOP_RE = re.compile(r"\((\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) GMT\)")


def _stopped_at(reason: str):
    match = _STOP_RE.search(reason or "")
    if not match:
        return None
    return dt.datetime.strptime(match.group(1), "%Y-%m-%d %H:%M:%S").replace(tzinfo=dt.timezone.utc)


def _ssm_info(ctx: ScanContext, instance_ids: List[str]) -> Dict[str, dict]:
    """OS and patch compliance from Systems Manager, for instances that run the SSM agent.

    Optional data: a missing permission or an unmanaged fleet must never fail the EC2 collector."""
    if not instance_ids:
        return {}
    out: Dict[str, dict] = {}
    try:
        ssm = ctx.client("ssm")
        for info in paginate(ssm, "describe_instance_information", "InstanceInformationList"):
            iid = info.get("InstanceId")
            if iid in instance_ids:
                out[iid] = {"ssm_managed": True, "ssm_ping": info.get("PingStatus"),
                            "os_name": info.get("PlatformName"), "os_version": info.get("PlatformVersion")}
        managed = [i for i in instance_ids if i in out]
        for i in range(0, len(managed), 50):
            states = ssm.describe_instance_patch_states(InstanceIds=managed[i : i + 50]).get("InstancePatchStates", [])
            for st in states:
                out[st["InstanceId"]]["patch"] = {
                    "missing": st.get("MissingCount", 0),
                    "critical_missing": st.get("CriticalNonCompliantCount", 0),
                    "security_missing": st.get("SecurityNonCompliantCount", 0),
                    "failed": st.get("FailedCount", 0),
                    "pending_reboot": st.get("InstalledPendingRebootCount", 0),
                    "last_operation": st.get("Operation"),
                    "last_scan_at": st.get("OperationEndTime"),
                    "baseline_id": st.get("BaselineId"),
                }
    except Exception:  # AccessDenied, SSM not in use, or not supported by the endpoint
        return out
    return out


def _cpu_stats(ctx: ScanContext, instance_ids: List[str]) -> Dict[str, dict]:
    """Average and max daily CPU over the lookback window (one API call per 250 instances)."""
    from ..config import get_settings

    settings = get_settings()
    if not settings.collect_metrics or not instance_ids:
        return {}
    cw = ctx.client("cloudwatch")
    end = ctx.now
    start = end - dt.timedelta(days=settings.metrics_lookback_days)
    out: Dict[str, dict] = {}
    for i in range(0, len(instance_ids), 250):
        chunk = instance_ids[i : i + 250]
        queries = []
        for n, iid in enumerate(chunk):
            for stat in ("Average", "Maximum"):
                queries.append(
                    {
                        "Id": f"{stat[0].lower()}{n}",
                        "MetricStat": {
                            "Metric": {
                                "Namespace": "AWS/EC2",
                                "MetricName": "CPUUtilization",
                                "Dimensions": [{"Name": "InstanceId", "Value": iid}],
                            },
                            "Period": 86400,
                            "Stat": stat,
                        },
                    }
                )
        try:
            pages = cw.get_paginator("get_metric_data").paginate(
                MetricDataQueries=queries, StartTime=start, EndTime=end
            )
            for page in pages:
                for result in page.get("MetricDataResults", []):
                    values = result.get("Values") or []
                    if not values:
                        continue
                    iid = chunk[int(result["Id"][1:])]
                    entry = out.setdefault(iid, {})
                    if result["Id"].startswith("a"):
                        entry["cpu_avg"] = round(sum(values) / len(values), 2)
                        entry["metric_days"] = len(values)
                    else:
                        entry["cpu_max"] = round(max(values), 2)
        except ClientError:
            return out
    return out


@collector("ec2_instances", "regional", ["AWS::EC2::Instance"])
def collect_instances(ctx: ScanContext) -> Iterable[dict]:
    ec2 = ctx.client("ec2")
    instances = []
    for reservation in paginate(ec2, "describe_instances", "Reservations"):
        instances.extend(reservation.get("Instances", []))
    running = [i["InstanceId"] for i in instances if i["State"]["Name"] == "running"]
    cpu = _cpu_stats(ctx, running)
    ssm = _ssm_info(ctx, [i["InstanceId"] for i in instances if i["State"]["Name"] != "terminated"])
    for inst in instances:
        state = inst["State"]["Name"]
        if state == "terminated":
            continue
        iid = inst["InstanceId"]
        stopped_at = _stopped_at(inst.get("StateTransitionReason", "")) if state == "stopped" else None
        yield make_resource(
            ctx,
            "AWS::EC2::Instance",
            iid,
            service="ec2",
            arn=f"arn:aws:ec2:{ctx.region}:{ctx.account_id}:instance/{iid}",
            tags=tags_to_dict(inst.get("Tags")),
            state=state,
            created_at=inst.get("LaunchTime"),
            config={
                "instance_type": inst.get("InstanceType"),
                "platform": inst.get("PlatformDetails") or inst.get("Platform") or "Linux/UNIX",
                "lifecycle": inst.get("InstanceLifecycle", "on-demand"),
                "vpc_id": inst.get("VpcId"),
                "subnet_id": inst.get("SubnetId"),
                "private_ip": inst.get("PrivateIpAddress"),
                "public_ip": inst.get("PublicIpAddress"),
                "public_dns": inst.get("PublicDnsName") or None,
                "image_id": inst.get("ImageId"),
                **ssm.get(iid, {"ssm_managed": False}),
                "security_groups": [g["GroupId"] for g in inst.get("SecurityGroups", [])],
                "imds_v2_required": (inst.get("MetadataOptions") or {}).get("HttpTokens") == "required",
                "iam_instance_profile": (inst.get("IamInstanceProfile") or {}).get("Arn"),
                "volume_ids": [
                    m["Ebs"]["VolumeId"] for m in inst.get("BlockDeviceMappings", []) if "Ebs" in m
                ],
                "stopped_at": stopped_at,
                **cpu.get(iid, {}),
            },
        )


@collector("ebs_volumes", "regional", ["AWS::EC2::Volume"])
def collect_volumes(ctx: ScanContext) -> Iterable[dict]:
    for vol in paginate(ctx.client("ec2"), "describe_volumes", "Volumes"):
        vid = vol["VolumeId"]
        yield make_resource(
            ctx,
            "AWS::EC2::Volume",
            vid,
            service="ec2",
            arn=f"arn:aws:ec2:{ctx.region}:{ctx.account_id}:volume/{vid}",
            tags=tags_to_dict(vol.get("Tags")),
            state=vol.get("State"),
            created_at=vol.get("CreateTime"),
            config={
                "size_gb": vol.get("Size"),
                "volume_type": vol.get("VolumeType"),
                "iops": vol.get("Iops"),
                "throughput": vol.get("Throughput"),
                "encrypted": vol.get("Encrypted", False),
                "attached_to": [a.get("InstanceId") for a in vol.get("Attachments", [])],
            },
        )


@collector("ebs_snapshots", "regional", ["AWS::EC2::Snapshot"])
def collect_snapshots(ctx: ScanContext) -> Iterable[dict]:
    for snap in paginate(ctx.client("ec2"), "describe_snapshots", "Snapshots", OwnerIds=["self"]):
        sid = snap["SnapshotId"]
        yield make_resource(
            ctx,
            "AWS::EC2::Snapshot",
            sid,
            service="ec2",
            arn=f"arn:aws:ec2:{ctx.region}:{ctx.account_id}:snapshot/{sid}",
            tags=tags_to_dict(snap.get("Tags")),
            state=snap.get("State"),
            created_at=snap.get("StartTime"),
            config={
                "volume_size_gb": snap.get("VolumeSize"),
                "volume_id": snap.get("VolumeId"),
                "encrypted": snap.get("Encrypted", False),
                "description": (snap.get("Description") or "")[:256],
                "storage_tier": snap.get("StorageTier", "standard"),
            },
        )


@collector("elastic_ips", "regional", ["AWS::EC2::EIP"])
def collect_eips(ctx: ScanContext) -> Iterable[dict]:
    for addr in ctx.client("ec2").describe_addresses().get("Addresses", []):
        aid = addr.get("AllocationId") or addr.get("PublicIp")
        associated = bool(addr.get("AssociationId") or addr.get("InstanceId") or addr.get("NetworkInterfaceId"))
        yield make_resource(
            ctx,
            "AWS::EC2::EIP",
            aid,
            service="ec2",
            tags=tags_to_dict(addr.get("Tags")),
            state="associated" if associated else "unassociated",
            config={
                "public_ip": addr.get("PublicIp"),
                "instance_id": addr.get("InstanceId"),
                "network_interface_id": addr.get("NetworkInterfaceId"),
            },
        )


def _rule_summary(perm: dict) -> dict:
    return {
        "protocol": perm.get("IpProtocol"),
        "from_port": perm.get("FromPort"),
        "to_port": perm.get("ToPort"),
        "cidrs": [r["CidrIp"] for r in perm.get("IpRanges", [])]
        + [r["CidrIpv6"] for r in perm.get("Ipv6Ranges", [])],
        "source_groups": [g.get("GroupId") for g in perm.get("UserIdGroupPairs", [])],
    }


@collector("security_groups", "regional", ["AWS::EC2::SecurityGroup"])
def collect_security_groups(ctx: ScanContext) -> Iterable[dict]:
    ec2 = ctx.client("ec2")
    in_use = set()
    for eni in paginate(ec2, "describe_network_interfaces", "NetworkInterfaces"):
        for group in eni.get("Groups", []):
            in_use.add(group["GroupId"])
    for sg in paginate(ec2, "describe_security_groups", "SecurityGroups"):
        gid = sg["GroupId"]
        yield make_resource(
            ctx,
            "AWS::EC2::SecurityGroup",
            gid,
            service="ec2",
            arn=f"arn:aws:ec2:{ctx.region}:{ctx.account_id}:security-group/{gid}",
            name=sg.get("GroupName"),
            tags=tags_to_dict(sg.get("Tags")),
            state="in-use" if gid in in_use else "unused",
            config={
                "vpc_id": sg.get("VpcId"),
                "description": sg.get("Description"),
                "ingress": [_rule_summary(p) for p in sg.get("IpPermissions", [])],
                "in_use": gid in in_use,
            },
        )


@collector("nat_gateways", "regional", ["AWS::EC2::NatGateway"])
def collect_nat_gateways(ctx: ScanContext) -> Iterable[dict]:
    for nat in paginate(ctx.client("ec2"), "describe_nat_gateways", "NatGateways"):
        if nat.get("State") in ("deleted", "deleting", "failed"):
            continue
        nid = nat["NatGatewayId"]
        yield make_resource(
            ctx,
            "AWS::EC2::NatGateway",
            nid,
            service="ec2",
            tags=tags_to_dict(nat.get("Tags")),
            state=nat.get("State"),
            created_at=nat.get("CreateTime"),
            config={"vpc_id": nat.get("VpcId"), "subnet_id": nat.get("SubnetId")},
        )


@collector("vpcs", "regional", ["AWS::EC2::VPC"])
def collect_vpcs(ctx: ScanContext) -> Iterable[dict]:
    ec2 = ctx.client("ec2")
    flow_logged = set()
    try:
        for fl in paginate(ec2, "describe_flow_logs", "FlowLogs"):
            flow_logged.add(fl.get("ResourceId"))
    except ClientError:
        pass
    for vpc in paginate(ec2, "describe_vpcs", "Vpcs"):
        vid = vpc["VpcId"]
        yield make_resource(
            ctx,
            "AWS::EC2::VPC",
            vid,
            service="ec2",
            tags=tags_to_dict(vpc.get("Tags")),
            state=vpc.get("State"),
            config={
                "cidr": vpc.get("CidrBlock"),
                "is_default": vpc.get("IsDefault", False),
                "flow_logs_enabled": vid in flow_logged,
            },
        )


@collector("region_settings", "regional", ["AWS::Region::Settings"])
def collect_region_settings(ctx: ScanContext) -> Iterable[dict]:
    config: dict = {}
    try:
        config["ebs_encryption_by_default"] = ctx.client("ec2").get_ebs_encryption_by_default()[
            "EbsEncryptionByDefault"
        ]
    except ClientError:
        config["ebs_encryption_by_default"] = None
    try:
        gd = ctx.client("guardduty")
        detectors = gd.list_detectors().get("DetectorIds", [])
        enabled = False
        for det in detectors:
            if gd.get_detector(DetectorId=det).get("Status") == "ENABLED":
                enabled = True
        config["guardduty_enabled"] = enabled
    except ClientError:
        config["guardduty_enabled"] = None
    yield make_resource(
        ctx,
        "AWS::Region::Settings",
        f"{ctx.account_id}-{ctx.region}",
        service="account",
        name=f"Region settings ({ctx.region})",
        config=config,
    )
