"""Regional managed-service collectors: RDS, Lambda, ELBv2, DynamoDB, EKS."""
from __future__ import annotations

from typing import Iterable

from botocore.exceptions import ClientError

from .base import ScanContext, collector, make_resource, paginate, tags_to_dict


@collector("rds_instances", "regional", ["AWS::RDS::DBInstance"])
def collect_rds(ctx: ScanContext) -> Iterable[dict]:
    for db in paginate(ctx.client("rds"), "describe_db_instances", "DBInstances"):
        yield make_resource(
            ctx,
            "AWS::RDS::DBInstance",
            db["DBInstanceIdentifier"],
            service="rds",
            arn=db.get("DBInstanceArn"),
            tags=tags_to_dict(db.get("TagList")),
            state=db.get("DBInstanceStatus"),
            created_at=db.get("InstanceCreateTime"),
            config={
                "instance_class": db.get("DBInstanceClass"),
                "engine": db.get("Engine"),
                "engine_version": db.get("EngineVersion"),
                "multi_az": db.get("MultiAZ", False),
                "storage_gb": db.get("AllocatedStorage"),
                "storage_type": db.get("StorageType"),
                "encrypted": db.get("StorageEncrypted", False),
                "publicly_accessible": db.get("PubliclyAccessible", False),
                "backup_retention_days": db.get("BackupRetentionPeriod", 0),
                "deletion_protection": db.get("DeletionProtection", False),
                "iam_auth": db.get("IAMDatabaseAuthenticationEnabled", False),
                "cluster_id": db.get("DBClusterIdentifier"),
                "endpoint": (db.get("Endpoint") or {}).get("Address"),
                "port": (db.get("Endpoint") or {}).get("Port"),
                "security_groups": [g["VpcSecurityGroupId"] for g in db.get("VpcSecurityGroups", []) if g.get("Status") == "active"],
            },
        )


@collector("lambda_functions", "regional", ["AWS::Lambda::Function"])
def collect_lambda(ctx: ScanContext) -> Iterable[dict]:
    lam = ctx.client("lambda")
    for fn in paginate(lam, "list_functions", "Functions"):
        arn = fn["FunctionArn"]
        try:
            tags = lam.list_tags(Resource=arn).get("Tags", {})
        except ClientError:
            tags = {}
        yield make_resource(
            ctx,
            "AWS::Lambda::Function",
            fn["FunctionName"],
            service="lambda",
            arn=arn,
            tags=tags_to_dict(tags),
            state=fn.get("State", "Active"),
            config={
                "runtime": fn.get("Runtime") or fn.get("PackageType"),
                "memory_mb": fn.get("MemorySize"),
                "timeout_s": fn.get("Timeout"),
                "architectures": fn.get("Architectures", ["x86_64"]),
                "last_modified": fn.get("LastModified"),
                "code_size": fn.get("CodeSize"),
            },
        )


@collector("load_balancers", "regional", ["AWS::ElasticLoadBalancingV2::LoadBalancer"])
def collect_elbv2(ctx: ScanContext) -> Iterable[dict]:
    elb = ctx.client("elbv2")
    lbs = list(paginate(elb, "describe_load_balancers", "LoadBalancers"))
    tags_by_arn = {}
    for i in range(0, len(lbs), 20):
        arns = [lb["LoadBalancerArn"] for lb in lbs[i : i + 20]]
        try:
            for desc in elb.describe_tags(ResourceArns=arns).get("TagDescriptions", []):
                tags_by_arn[desc["ResourceArn"]] = tags_to_dict(desc.get("Tags"))
        except ClientError:
            pass
    for lb in lbs:
        arn = lb["LoadBalancerArn"]
        targets = 0
        try:
            for tg in elb.describe_target_groups(LoadBalancerArn=arn).get("TargetGroups", []):
                health = elb.describe_target_health(TargetGroupArn=tg["TargetGroupArn"])
                targets += len(health.get("TargetHealthDescriptions", []))
        except ClientError:
            targets = None
        listeners = []
        try:
            listeners = [{"port": l.get("Port"), "protocol": l.get("Protocol"), "ssl_policy": l.get("SslPolicy"),
                          "certificates": [c["CertificateArn"] for c in l.get("Certificates", []) if c.get("CertificateArn")]}
                         for l in elb.describe_listeners(LoadBalancerArn=arn).get("Listeners", [])]
        except ClientError:
            pass
        yield make_resource(
            ctx,
            "AWS::ElasticLoadBalancingV2::LoadBalancer",
            lb["LoadBalancerName"],
            service="elb",
            arn=arn,
            tags=tags_by_arn.get(arn, {}),
            state=(lb.get("State") or {}).get("Code"),
            created_at=lb.get("CreatedTime"),
            config={
                "type": lb.get("Type"),
                "scheme": lb.get("Scheme"),
                "dns_name": lb.get("DNSName"),
                "vpc_id": lb.get("VpcId"),
                "registered_targets": targets,
                "listener_protocols": [l["protocol"] for l in listeners],
                "listeners": listeners,
                "security_groups": lb.get("SecurityGroups", []),
            },
        )


@collector("dynamodb_tables", "regional", ["AWS::DynamoDB::Table"])
def collect_dynamodb(ctx: ScanContext) -> Iterable[dict]:
    ddb = ctx.client("dynamodb")
    for name in paginate(ddb, "list_tables", "TableNames"):
        table = ddb.describe_table(TableName=name)["Table"]
        arn = table["TableArn"]
        try:
            pitr = ddb.describe_continuous_backups(TableName=name)["ContinuousBackupsDescription"][
                "PointInTimeRecoveryDescription"
            ]["PointInTimeRecoveryStatus"] == "ENABLED"
        except (ClientError, KeyError):
            pitr = None
        try:
            tags = ddb.list_tags_of_resource(ResourceArn=arn).get("Tags", [])
        except ClientError:
            tags = []
        yield make_resource(
            ctx,
            "AWS::DynamoDB::Table",
            name,
            service="dynamodb",
            arn=arn,
            tags=tags_to_dict(tags),
            state=table.get("TableStatus"),
            created_at=table.get("CreationDateTime"),
            config={
                "billing_mode": (table.get("BillingModeSummary") or {}).get("BillingMode", "PROVISIONED"),
                "item_count": table.get("ItemCount"),
                "size_bytes": table.get("TableSizeBytes"),
                "read_capacity": (table.get("ProvisionedThroughput") or {}).get("ReadCapacityUnits"),
                "write_capacity": (table.get("ProvisionedThroughput") or {}).get("WriteCapacityUnits"),
                "pitr_enabled": pitr,
                "sse": (table.get("SSEDescription") or {}).get("SSEType", "AWS_OWNED"),
            },
        )


@collector("eks_clusters", "regional", ["AWS::EKS::Cluster"])
def collect_eks(ctx: ScanContext) -> Iterable[dict]:
    eks = ctx.client("eks")
    for name in paginate(eks, "list_clusters", "clusters"):
        cluster = eks.describe_cluster(name=name)["cluster"]
        vpc = cluster.get("resourcesVpcConfig") or {}
        logging_enabled = [
            t
            for entry in (cluster.get("logging") or {}).get("clusterLogging", [])
            if entry.get("enabled")
            for t in entry.get("types", [])
        ]
        yield make_resource(
            ctx,
            "AWS::EKS::Cluster",
            name,
            service="eks",
            arn=cluster.get("arn"),
            tags=tags_to_dict(cluster.get("tags")),
            state=cluster.get("status"),
            created_at=cluster.get("createdAt"),
            config={
                "version": cluster.get("version"),
                "endpoint_public": vpc.get("endpointPublicAccess", True),
                "public_cidrs": vpc.get("publicAccessCidrs", []),
                "control_plane_logging": logging_enabled,
                "upgrade_policy": (cluster.get("upgradePolicy") or {}).get("supportType"),
            },
        )
