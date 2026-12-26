"""FinOps rules: waste and optimisation opportunities with estimated savings."""
from __future__ import annotations

from ..finops import pricing
from .engine import rule


@rule("EBS_UNATTACHED", "Unattached EBS volume", "cost", "medium", ["AWS::EC2::Volume"],
      "Snapshot if needed, then delete the volume.")
def ebs_unattached(r, ctx):
    if r.get("state") == "available":
        cost = r.get("monthly_cost") or 0
        return {"details": f"{r['config'].get('size_gb')} GiB {r['config'].get('volume_type')} volume attached to nothing.",
                "savings": cost}


@rule("EBS_GP2_TO_GP3", "gp2 volume can move to gp3", "cost", "low", ["AWS::EC2::Volume"],
      "Modify the volume type to gp3 online (no downtime); ~20% cheaper with baseline 3000 IOPS.")
def gp2(r, ctx):
    cfg = r["config"]
    if cfg.get("volume_type") == "gp2" and r.get("state") != "available":
        size = cfg.get("size_gb") or 0
        savings = pricing.ebs_monthly(size, "gp2") - pricing.ebs_monthly(size, "gp3")
        if savings > 0:
            return {"details": f"{size} GiB gp2 volume.", "savings": savings}


@rule("EBS_OLD_SNAPSHOT", "Old EBS snapshot", "cost", "low", ["AWS::EC2::Snapshot"],
      "Delete snapshots outside your retention policy, or move them to the archive tier; manage with Data Lifecycle Manager.")
def old_snapshot(r, ctx):
    age = ctx.age_days(r.get("created_at"))
    limit = ctx.settings.snapshot_max_age_days
    if age is not None and age > limit and r["config"].get("storage_tier") != "archive":
        return {"details": f"Snapshot is {int(age)} days old (policy {limit}). Savings is an upper bound: snapshots are incremental.",
                "savings": r.get("monthly_cost") or 0}


@rule("EIP_UNASSOCIATED", "Unassociated Elastic IP", "cost", "low", ["AWS::EC2::EIP"],
      "Release the Elastic IP if it is not reserved for a reason.")
def eip(r, ctx):
    if r.get("state") == "unassociated":
        return {"details": f"{r['config'].get('public_ip')} is billed but not used.", "savings": r.get("monthly_cost") or 0}


@rule("EC2_IDLE", "Idle EC2 instance", "cost", "high", ["AWS::EC2::Instance"],
      "Stop, schedule, or downsize the instance; consider Instance Scheduler for non-prod.")
def ec2_idle(r, ctx):
    cfg = r["config"]
    if r.get("state") != "running" or cfg.get("cpu_max") is None:
        return None
    if (cfg.get("metric_days") or 0) < 7:
        return None
    threshold = ctx.settings.idle_cpu_threshold
    if cfg["cpu_max"] < max(threshold * 3, 10) and (cfg.get("cpu_avg") or 0) < threshold:
        return {"details": f"{cfg.get('instance_type')}: avg CPU {cfg.get('cpu_avg')}%, peak {cfg['cpu_max']}% over {cfg.get('metric_days')} days.",
                "savings": r.get("monthly_cost") or 0}


@rule("EC2_UNDERUTILIZED", "Over-provisioned EC2 instance", "cost", "medium", ["AWS::EC2::Instance"],
      "Downsize one instance size (validate memory with the CloudWatch agent or Compute Optimizer first).")
def ec2_rightsize(r, ctx):
    cfg = r["config"]
    if r.get("state") != "running" or cfg.get("cpu_max") is None or (cfg.get("metric_days") or 0) < 7:
        return None
    threshold = ctx.settings.idle_cpu_threshold
    if cfg["cpu_max"] < max(threshold * 3, 10) and (cfg.get("cpu_avg") or 0) < threshold:
        return None  # already reported as idle
    itype = cfg.get("instance_type") or ""
    if cfg["cpu_max"] < 40 and not itype.endswith((".nano", ".micro")):
        return {"details": f"{itype}: peak CPU {cfg['cpu_max']}% over {cfg.get('metric_days')} days; one size down halves the cost.",
                "savings": round((r.get("monthly_cost") or 0) / 2, 2)}


@rule("EC2_STOPPED_LONG", "Instance stopped for a long time", "cost", "low", ["AWS::EC2::Instance"],
      "Create an AMI and terminate, or delete the attached volumes you no longer need.")
def stopped(r, ctx):
    if r.get("state") != "stopped":
        return None
    age = ctx.age_days(r["config"].get("stopped_at"))
    limit = ctx.settings.stopped_instance_max_days
    if age is not None and age > limit:
        return {"details": f"Stopped for {int(age)} days; attached EBS volumes are still billed.",
                "savings": r.get("attached_storage_cost") or 0}


@rule("EC2_PREVIOUS_GEN", "Previous-generation instance type", "cost", "low", ["AWS::EC2::Instance"],
      "Move to the current generation (or Graviton) for better price/performance.")
def prev_gen(r, ctx):
    itype = r["config"].get("instance_type")
    if r.get("state") == "running" and pricing.is_previous_generation(itype):
        return {"details": f"{itype} is a previous generation family.", "savings": round((r.get("monthly_cost") or 0) * 0.1, 2)}


@rule("ELB_NO_TARGETS", "Load balancer with no targets", "cost", "medium", ["AWS::ElasticLoadBalancingV2::LoadBalancer"],
      "Delete the load balancer if nothing is meant to be behind it.")
def idle_lb(r, ctx):
    if r["config"].get("registered_targets") == 0:
        return {"details": f"{r['config'].get('type')} load balancer has no registered targets.", "savings": r.get("monthly_cost") or 0}


@rule("RDS_STOPPED", "Stopped RDS instance", "cost", "low", ["AWS::RDS::DBInstance"],
      "RDS restarts stopped instances after 7 days; snapshot and delete if unused.")
def rds_stopped(r, ctx):
    if r.get("state") == "stopped":
        return {"details": "Storage is billed and the instance will auto-start in 7 days.", "savings": r.get("monthly_cost") or 0}


@rule("RDS_PREVIOUS_GEN", "Previous-generation RDS class", "cost", "low", ["AWS::RDS::DBInstance"],
      "Modify to a current-generation (or Graviton) class during a maintenance window.")
def rds_prev(r, ctx):
    cls = (r["config"].get("instance_class") or "").replace("db.", "")
    if r.get("state") == "available" and pricing.is_previous_generation(cls):
        return {"details": f"db.{cls} is a previous generation class.", "savings": round((r.get("monthly_cost") or 0) * 0.1, 2)}


@rule("EKS_EXTENDED_SUPPORT", "EKS cluster on extended-support version", "cost", "high", ["AWS::EKS::Cluster"],
      "Upgrade the cluster; extended support costs 6x the standard control-plane price.")
def eks_extended(r, ctx):
    version = r["config"].get("version")
    if not version:
        return None
    try:
        current = tuple(int(x) for x in version.split("."))
        minimum = tuple(int(x) for x in ctx.settings.eks_min_standard_version.split("."))
    except ValueError:
        return None
    if current < minimum:
        return {"details": f"Kubernetes {version} is below {ctx.settings.eks_min_standard_version} (standard support).",
                "savings": round(pricing.EKS_EXTENDED_MONTH - pricing.EKS_STANDARD_MONTH, 2)}


@rule("LAMBDA_X86", "Lambda can move to arm64", "cost", "info", ["AWS::Lambda::Function"],
      "Switch the architecture to arm64 (Graviton) for ~20% lower duration cost after testing.")
def lambda_arm(r, ctx):
    if "arm64" not in (r["config"].get("architectures") or []) and str(r["config"].get("runtime", "")).startswith(("python", "nodejs")):
        return {"details": "Interpreted runtime on x86_64."}


@rule("S3_NO_LIFECYCLE", "S3 bucket without lifecycle policy", "cost", "info", ["AWS::S3::Bucket"],
      "Add lifecycle rules (Intelligent-Tiering, expire noncurrent versions and incomplete multipart uploads).")
def s3_lifecycle(r, ctx):
    if r["config"].get("lifecycle_rules") == 0 and r.get("state") != "unreadable":
        return {"details": "Objects never transition to cheaper storage classes."}
