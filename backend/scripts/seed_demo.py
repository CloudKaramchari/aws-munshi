"""Generate a realistic demo organisation and run it through the real rule engine.

    python -m scripts.seed_demo            # into MONGODB_URI (e.g. a dev Atlas cluster)
    (used automatically by scripts.dev_server with mongomock)
"""
from __future__ import annotations

import datetime as dt
import random

from munshi import db as dbmod
from munshi.finops.cost import detect_anomalies
from munshi.collectors.global_services import _role_kind, analyze_trust
from munshi.scanner import _enrich_costs, persist

ACCOUNTS = [
    ("401122334455", "prod-core", "Production", {"Environment": "prod"}),
    ("401122334466", "prod-data", "Production", {"Environment": "prod"}),
    ("401122334477", "staging", "NonProd", {"Environment": "staging"}),
    ("401122334488", "dev-sandbox", "Sandbox", {"Environment": "dev"}),
    ("401122334499", "security-tooling", "Security", {"Environment": "prod"}),
    ("401122334400", "shared-services", "Infrastructure", {"Environment": "prod"}),
]
REGIONS = ["us-east-1", "us-west-2", "eu-west-1"]
TYPES = ["t3.medium", "t3.large", "m5.large", "m5.xlarge", "m6i.large", "c5.xlarge", "r5.large", "m4.large", "t2.medium", "m7g.large"]
SERVICES = {
    "Amazon Elastic Compute Cloud - Compute": 0.34, "Amazon Relational Database Service": 0.18,
    "Amazon Simple Storage Service": 0.08, "EC2 - Other": 0.1, "Amazon Elastic Kubernetes Service": 0.06,
    "Amazon CloudFront": 0.04, "AWS Lambda": 0.03, "Amazon DynamoDB": 0.05, "Amazon Virtual Private Cloud": 0.04,
    "Amazon CloudWatch": 0.03, "AWS Key Management Service": 0.01, "Elastic Load Balancing": 0.04,
}
TEAMS = ["payments", "checkout", "search", "platform", "data-eng", "identity"]


def _tags(rng, base, name, compliant_rate):
    tags = {"Name": name}
    if rng.random() < compliant_rate:
        tags.update({"Owner": rng.choice(TEAMS), "CostCenter": f"CC-{rng.randint(100, 140)}", **base})
    elif rng.random() < 0.5:
        tags.update({"Owner": rng.choice(TEAMS)})
    return tags


def build_resources(rng: random.Random, now: dt.datetime):
    out = []
    for account_id, name, ou, base in ACCOUNTS:
        compliant = 0.85 if "prod" in name else 0.45
        size = 2.5 if name == "prod-core" else 1.5 if "prod" in name else 1.0
        regions = REGIONS if "prod" in name else REGIONS[:2]

        def res(scope, region, rtype, rid, service, state=None, tags=None, created=None, **cfg):
            out.append({"_id": f"{account_id}:{region}:{rtype}:{rid}", "account_id": account_id, "region": region,
                        "scan_scope": scope, "service": service, "resource_type": rtype, "resource_id": rid,
                        "arn": None, "name": (tags or {}).get("Name", rid), "tags": tags or {}, "state": state,
                        "created_at": created or now - dt.timedelta(days=rng.randint(5, 900)), "config": cfg})

        res("global", "global", "AWS::Account::Settings", account_id, "account", name=name,
            root_mfa_enabled=name != "dev-sandbox", root_access_keys_present=name == "staging",
            password_policy={"MinimumPasswordLength": 14 if "prod" in name else 8},
            cloudtrail_multi_region_logging=True, s3_account_public_access_block=name != "dev-sandbox")
        out[-1]["name"] = name
        people = ["asha.rao", "vikram.singh", "priya.nair", "rahul.mehta", "neha.kapoor", "arjun.das", "meera.iyer",
                  "kabir.shah", "ananya.joshi", "rohan.verma", "isha.patel", "dev.malhotra"]
        machines = ["ci-deployer", "terraform-runner", "backup-agent", "datadog-integration", "legacy-etl", "jenkins"]
        groups_catalog = {"Admins": ["AdministratorAccess"], "Developers": ["PowerUserAccess"], "ReadOnly": ["ReadOnlyAccess"],
                          "Billing": ["Billing"], "SecurityAudit": ["SecurityAudit"]}
        n_people = rng.randint(3, 8) if "prod" in name or name == "shared-services" else rng.randint(2, 5)
        for uname in rng.sample(people, n_people) + rng.sample(machines, rng.randint(1, 3)):
            human = "." in uname
            console = human and rng.random() < 0.9
            mfa = console and rng.random() < 0.78
            groups = rng.sample(["Developers", "ReadOnly", "Billing", "SecurityAudit"], rng.choice([1, 1, 2])) if human else []
            if (human and rng.random() < 0.15) or (not human and rng.random() < 0.2):
                groups = ["Admins"] + groups[:1]
            attached = ["AdministratorAccess"] if rng.random() < 0.08 else (["AmazonS3FullAccess"] if not human and rng.random() < 0.4 else [])
            inline = ["deploy-everything"] if uname == "terraform-runner" else []
            admin_via = [f"group:{g}/AdministratorAccess" for g in groups if g == "Admins"]
            admin_via += [f"policy:{p}" for p in attached if p == "AdministratorAccess"]
            admin_via += ["inline:deploy-everything"] if inline else []
            keys = []
            for k in range((0 if human and rng.random() < 0.55 else 1) + (1 if rng.random() < 0.12 else 0)):
                created = now - dt.timedelta(days=rng.randint(5, 720))
                used = None if rng.random() < 0.1 else now - dt.timedelta(days=rng.choice([0, 0, 1, 2, 5, 30, 120, 300]))
                if used and used < created:
                    used = created + dt.timedelta(days=1)
                keys.append({"id": f"AKIA{rng.getrandbits(64):016X}"[:20], "status": "Active" if rng.random() < 0.92 else "Inactive",
                             "created": created, "last_used": used,
                             "last_used_service": rng.choice(["s3", "ec2", "sts", "dynamodb", "ecr", "cloudformation"]) if used else None,
                             "last_used_region": rng.choice(["us-east-1", "us-west-2", "eu-west-1"]) if used else None})
            mfa_devices = [{"serial": f"arn:aws:iam::{account_id}:mfa/{uname}" if rng.random() < 0.7 else f"arn:aws:iam::{account_id}:u2f/user/{uname}/key",
                            "type": None, "enabled_at": now - dt.timedelta(days=rng.randint(10, 400))}] if mfa else []
            for d in mfa_devices:
                d["type"] = "security-key" if ":u2f/" in d["serial"] else "virtual"
            tags = {"Owner": rng.choice(TEAMS)} if rng.random() < 0.6 else {}
            res("global", "global", "AWS::IAM::User", uname, "iam", "active", tags=tags,
                created=now - dt.timedelta(days=rng.randint(30, 1500)),
                user_id=f"AIDA{rng.getrandbits(64):016X}"[:21], path="/",
                console_access=console, mfa_active=mfa, mfa_devices=mfa_devices,
                password_last_used=(now - dt.timedelta(days=rng.choice([0, 1, 3, 10, 45, 140, 400]))) if console else None,
                password_last_changed=(now - dt.timedelta(days=rng.randint(10, 500))) if console else None,
                access_keys=keys, signing_certificates=0, groups=groups, attached_policies=attached, inline_policies=inline,
                admin_via=admin_via, privileged_policies=sorted({p for p in attached if p != "AdministratorAccess"} | ({"PowerUserAccess"} if "Developers" in groups else set())),
                permissions_boundary=f"arn:aws:iam::{account_id}:policy/DeveloperBoundary" if "Developers" in groups and rng.random() < 0.5 else None)
            out[-1]["arn"] = f"arn:aws:iam::{account_id}:user/{uname}"
        # IAM roles: workloads, SSO-reserved, cross-account, CI/CD federation
        mgmt = "401122334400"
        role_specs = [
            ("OrganizationAccountAccessRole", [{"AWS": f"arn:aws:iam::{mgmt}:root"}], ["AdministratorAccess"], {}),
            ("MunshiReadOnly", [{"AWS": f"arn:aws:iam::{mgmt}:role/Munshi-Worker"}], ["SecurityAudit", "ViewOnlyAccess"], {"StringEquals": {"sts:ExternalId": "x"}}),
            ("eks-node-role", [{"Service": "ec2.amazonaws.com"}], ["AmazonEKSWorkerNodePolicy", "AmazonEC2ContainerRegistryReadOnly"], {}),
            ("lambda-orders-exec", [{"Service": "lambda.amazonaws.com"}], ["AWSLambdaBasicExecutionRole"], {}),
            ("ecs-task-checkout", [{"Service": "ecs-tasks.amazonaws.com"}], ["AmazonS3FullAccess"], {}),
        ]
        for ps in ["AdministratorAccess", "ReadOnlyAccess", "PowerUserAccess"] + (["BillingAdmin"] if name == "shared-services" else []):
            role_specs.append((f"AWSReservedSSO_{ps}_{rng.getrandbits(32):08x}", [{"Federated": f"arn:aws:iam::{account_id}:saml-provider/AWSSSO_1a2b_DO_NOT_DELETE"}],
                               ["AdministratorAccess" if ps == "AdministratorAccess" else ps], {"StringEquals": {"SAML:aud": "https://signin.aws.amazon.com/saml"}}))
        gh = f"arn:aws:iam::{account_id}:oidc-provider/token.actions.githubusercontent.com"
        if name in ("prod-core", "staging", "dev-sandbox"):
            pinned = {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"},
                      "StringLike": {"token.actions.githubusercontent.com:sub": "repo:acme/checkout:ref:refs/heads/main"}}
            role_specs.append(("github-actions-deploy", [{"Federated": gh}], ["PowerUserAccess"], pinned))
        if name == "staging":
            role_specs.append(("gha-terraform", [{"Federated": gh}], ["AdministratorAccess"],
                               {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}}))
        if name in ("prod-core", "security-tooling"):
            role_specs.append(("DatadogIntegrationRole", [{"AWS": "arn:aws:iam::464622532012:root"}], ["SecurityAudit"],
                               {"StringEquals": {"sts:ExternalId": "dd-7f3a"}}))
        if name == "prod-data":
            role_specs.append(("vendor-etl-access", [{"AWS": "arn:aws:iam::777711112222:root"}], ["AmazonS3FullAccess"], {}))
        if name == "dev-sandbox":
            role_specs.append(("legacy-debug-role", ["*"], ["AdministratorAccess"], {}))
            role_specs.append(("old-migration-role", [{"AWS": f"arn:aws:iam::{account_id}:root"}], ["AdministratorAccess"], {}))
        for rname, principals, policies, cond in role_specs:
            stmts = [{"Effect": "Allow", "Principal": p, "Action": "sts:AssumeRole", **({"Condition": cond} if cond else {})} for p in principals]
            path = "/aws-reserved/sso.amazonaws.com/" if rname.startswith("AWSReservedSSO") else "/"
            trust = analyze_trust({"Statement": stmts}, account_id)
            created = now - dt.timedelta(days=rng.randint(20, 1100))
            idle = rng.choice([0, 0, 0, 1, 2, 7, 20, 60]) if rname != "old-migration-role" else 400
            last_used = None if rname == "legacy-debug-role" else now - dt.timedelta(days=min(idle, (now - created).days))
            res("global", "global", "AWS::IAM::Role", rname, "iam", "active", created=created,
                tags={"Owner": rng.choice(TEAMS)} if rng.random() < 0.5 else {}, path=path, description=None,
                role_kind=_role_kind(path, trust), trust=trust, trusted_principals=[t["principal"] for t in trust],
                trusted_services=sorted({t["principal"] for t in trust if t["kind"] == "service"}),
                trusted_accounts=sorted({t["account_id"] for t in trust if t["kind"] == "cross_account" and t.get("account_id")}),
                federated_providers=sorted({t.get("provider") or t["principal"] for t in trust if t["kind"] in ("oidc", "saml")}),
                trust_wildcard_unconditioned=any(t["kind"] == "wildcard" and not t["restricted"] for t in trust),
                oidc_unrestricted=sorted({t["provider"] for t in trust if t["kind"] == "oidc" and not t["subject_restricted"]}),
                cross_account_no_external_id=sorted({t["account_id"] for t in trust if t["kind"] == "cross_account" and t.get("account_id") and not t["conditions"]}),
                last_used=last_used, last_used_region=rng.choice(REGIONS) if last_used else None,
                attached_policies=policies, inline_policies=[],
                admin_via=[f"policy:{p}" for p in policies if p == "AdministratorAccess"],
                privileged_policies=sorted({p for p in policies if p in ("PowerUserAccess", "AmazonS3FullAccess")}),
                permissions_boundary=None, max_session_s=3600)
            out[-1]["arn"] = f"arn:aws:iam::{account_id}:role{path}{rname}"
        for b in range(int(rng.randint(4, 12) * size)):
            public = rng.random() < 0.04
            res("global", rng.choice(regions), "AWS::S3::Bucket", f"{name}-bucket-{b:02d}", "s3", "active",
                tags=_tags(rng, base, f"{name}-bucket-{b:02d}", compliant), public_access_block=not public and rng.random() < 0.8,
                policy_public=public, acl_public=False, is_public=public,
                versioning="Enabled" if rng.random() < 0.6 else "Disabled", lifecycle_rules=rng.choice([0, 0, 1, 2]))

        for region in regions:
            scope = region
            res(scope, region, "AWS::Region::Settings", f"{account_id}-{region}", "account",
                ebs_encryption_by_default=rng.random() < 0.7, guardduty_enabled=rng.random() < 0.85)
            sgs = []
            for g in range(int(rng.randint(4, 10) * size)):
                ingress = [{"protocol": "tcp", "from_port": 443, "to_port": 443, "cidrs": ["0.0.0.0/0"]}]
                roll = rng.random()
                if roll < 0.08:
                    ingress.append({"protocol": "tcp", "from_port": 22, "to_port": 22, "cidrs": ["0.0.0.0/0"]})
                elif roll < 0.11:
                    ingress.append({"protocol": "tcp", "from_port": 5432, "to_port": 5432, "cidrs": ["0.0.0.0/0"]})
                elif roll < 0.13:
                    ingress.append({"protocol": "-1", "from_port": None, "to_port": None, "cidrs": ["0.0.0.0/0"]})
                sid = f"sg-{rng.getrandbits(40):010x}"
                sgs.append(sid)
                used = rng.random() < 0.8
                res(scope, region, "AWS::EC2::SecurityGroup", sid, "ec2", "in-use" if used else "unused",
                    tags={"Name": f"{name}-sg-{g}"}, ingress=ingress, in_use=used)
            for v in range(rng.randint(1, 3)):
                res(scope, region, "AWS::EC2::VPC", f"vpc-{rng.getrandbits(32):08x}", "ec2", "available",
                    is_default=v == 0, flow_logs_enabled=rng.random() < 0.6, cidr=f"10.{rng.randint(0, 255)}.0.0/16")

            for i in range(int(rng.randint(6, 16) * size)):
                iid = f"i-{rng.getrandbits(60):015x}"
                itype = rng.choice(TYPES)
                state = "running" if rng.random() < 0.85 else "stopped"
                profile = rng.random()
                cpu_avg, cpu_max = (rng.uniform(0.3, 2.5), rng.uniform(3, 8)) if profile < 0.12 else \
                    (rng.uniform(5, 15), rng.uniform(20, 38)) if profile < 0.3 else (rng.uniform(20, 60), rng.uniform(60, 98))
                vols = []
                for _ in range(rng.choice([1, 1, 2])):
                    vid = f"vol-{rng.getrandbits(60):015x}"
                    vols.append(vid)
                    gb = rng.choice([20, 50, 100, 200, 500])
                    vtype = rng.choice(["gp3", "gp3", "gp2", "io1"])
                    res(scope, region, "AWS::EC2::Volume", vid, "ec2", "in-use", tags=_tags(rng, base, f"{name}-vol", compliant),
                        size_gb=gb, volume_type=vtype, encrypted=rng.random() < 0.85, attached_to=[iid])
                res(scope, region, "AWS::EC2::Instance", iid, "ec2", state, tags=_tags(rng, base, f"{name}-app-{i}", compliant),
                    instance_type=itype, platform="Linux/UNIX", vpc_id="vpc-1", security_groups=[rng.choice(sgs)],
                    imds_v2_required=rng.random() < 0.7, public_ip="54.0.0.1" if rng.random() < 0.2 else None, volume_ids=vols,
                    stopped_at=now - dt.timedelta(days=rng.randint(1, 120)) if state == "stopped" else None,
                    **({"cpu_avg": round(cpu_avg, 2), "cpu_max": round(cpu_max, 2), "metric_days": 14} if state == "running" else {}))
            for _ in range(rng.randint(0, 5)):
                res(scope, region, "AWS::EC2::Volume", f"vol-{rng.getrandbits(60):015x}", "ec2", "available",
                    tags=_tags(rng, base, f"{name}-orphan", compliant * 0.5), size_gb=rng.choice([8, 50, 100, 250, 1000]),
                    volume_type=rng.choice(["gp2", "gp3", "io1"]), encrypted=rng.random() < 0.6, attached_to=[])
            for _ in range(int(rng.randint(5, 25) * size)):
                res(scope, region, "AWS::EC2::Snapshot", f"snap-{rng.getrandbits(60):015x}", "ec2", "completed",
                    tags={}, created=now - dt.timedelta(days=rng.randint(1, 900)), volume_size_gb=rng.choice([20, 50, 100, 500]),
                    encrypted=True, storage_tier="standard")
            for _ in range(rng.randint(0, 3)):
                assoc = rng.random() < 0.6
                res(scope, region, "AWS::EC2::EIP", f"eipalloc-{rng.getrandbits(40):010x}", "ec2",
                    "associated" if assoc else "unassociated", public_ip=f"3.{rng.randint(1, 250)}.{rng.randint(1, 250)}.{rng.randint(1, 250)}")
            for _ in range(rng.randint(1, 2)):
                res(scope, region, "AWS::EC2::NatGateway", f"nat-{rng.getrandbits(60):015x}", "ec2", "available",
                    tags=_tags(rng, base, f"{name}-nat", compliant), vpc_id="vpc-1")
            for lb in range(rng.randint(1, 4)):
                res(scope, region, "AWS::ElasticLoadBalancingV2::LoadBalancer", f"{name}-alb-{lb}", "elb", "active",
                    tags=_tags(rng, base, f"{name}-alb-{lb}", compliant), type="application", scheme="internet-facing",
                    registered_targets=0 if rng.random() < 0.15 else rng.randint(2, 12), listener_protocols=["HTTPS"])
            for d in range(int(rng.randint(1, 4) * size)):
                res(scope, region, "AWS::RDS::DBInstance", f"{name}-db-{d}", "rds", "available" if rng.random() < 0.92 else "stopped",
                    tags=_tags(rng, base, f"{name}-db-{d}", compliant),
                    instance_class=rng.choice(["db.t3.medium", "db.m5.large", "db.r5.large", "db.m4.large", "db.r6g.large"]),
                    engine=rng.choice(["postgres", "mysql", "aurora-postgresql"]), multi_az="prod" in name,
                    storage_gb=rng.choice([20, 100, 500]), storage_type="gp3", encrypted=rng.random() < 0.9,
                    publicly_accessible=rng.random() < 0.06, backup_retention_days=rng.choice([0, 7, 7, 14]),
                    deletion_protection="prod" in name)
            for f in range(int(rng.randint(5, 20) * size)):
                res(scope, region, "AWS::Lambda::Function", f"{name}-fn-{f}", "lambda", "Active",
                    tags=_tags(rng, base, f"{name}-fn-{f}", compliant),
                    runtime=rng.choice(["python3.12", "python3.11", "nodejs20.x", "nodejs16.x", "python3.8", "java21"]),
                    memory_mb=rng.choice([128, 256, 512, 1024]), architectures=[rng.choice(["x86_64", "arm64"])])
            for t in range(rng.randint(0, 4)):
                res(scope, region, "AWS::DynamoDB::Table", f"{name}-table-{t}", "dynamodb", "ACTIVE",
                    tags=_tags(rng, base, f"{name}-table-{t}", compliant), billing_mode="PAY_PER_REQUEST", pitr_enabled=rng.random() < 0.6)
            if region == "us-east-1" and name in ("prod-core", "staging", "prod-data"):
                res(scope, region, "AWS::EKS::Cluster", f"{name}-eks", "eks", "ACTIVE", tags=_tags(rng, base, f"{name}-eks", compliant),
                    version=rng.choice(["1.29", "1.31", "1.33", "1.34"]), endpoint_public=True,
                    public_cidrs=["0.0.0.0/0"] if name == "staging" else ["10.0.0.0/8"])
    out.extend(_sso_demo(rng, now))
    return out


def _sso_demo(rng: random.Random, now: dt.datetime) -> list:
    """IAM Identity Center in shared-services (delegated admin), users synced from an IdP."""
    home, region, store = "401122334400", "us-east-1", "d-9067a1b2c3"
    prod = ["401122334455", "401122334466"]
    nonprod = ["401122334477", "401122334488"]
    allacc = [a[0] for a in ACCOUNTS]
    psets = {  # name: (managed policies, session, is_admin)
        "AdministratorAccess": (["AdministratorAccess"], "PT12H", True),
        "PowerUserAccess": (["PowerUserAccess"], "PT8H", False),
        "ReadOnlyAccess": (["ReadOnlyAccess"], "PT4H", False),
        "BillingAdmin": (["Billing"], "PT4H", False),
        "SecurityAudit": (["SecurityAudit"], "PT8H", False),
        "BreakGlass": (["AdministratorAccess"], "PT1H", True),
    }
    groups = {  # group: [(accounts, permission set)]
        "platform-admins": [(allacc, "AdministratorAccess")],
        "developers": [(nonprod, "PowerUserAccess"), (prod, "ReadOnlyAccess")],
        "sre": [(prod + nonprod, "PowerUserAccess")],
        "finance": [(allacc, "BillingAdmin")],
        "security": [(allacc, "SecurityAudit")],
        "contractors": [(["401122334488"], "PowerUserAccess")],
    }
    people = [("asha.rao", "Asha Rao", ["platform-admins"]), ("vikram.singh", "Vikram Singh", ["sre"]),
              ("priya.nair", "Priya Nair", ["developers"]), ("rahul.mehta", "Rahul Mehta", ["developers", "sre"]),
              ("neha.kapoor", "Neha Kapoor", ["finance"]), ("arjun.das", "Arjun Das", ["security"]),
              ("meera.iyer", "Meera Iyer", ["developers"]), ("kabir.shah", "Kabir Shah", ["platform-admins", "security"]),
              ("ananya.joshi", "Ananya Joshi", ["developers"]), ("rohan.verma", "Rohan Verma", ["contractors"]),
              ("isha.patel", "Isha Patel", ["sre"]), ("dev.malhotra", "Dev Malhotra", []),
              ("sana.qureshi", "Sana Qureshi", ["developers"]), ("tarun.bose", "Tarun Bose", ["finance", "developers"]),
              ("ext.auditor", "External Auditor", [])]
    direct = {"rohan.verma": [(["401122334455"], "AdministratorAccess")], "ext.auditor": [(allacc, "ReadOnlyAccess")],
              "vikram.singh": [(prod, "BreakGlass")]}
    ps_arn = {n: f"arn:aws:sso:::permissionSet/ssoins-72231a1b2c3d4e5f/ps-{i:016x}" for i, n in enumerate(psets)}
    ps_assign = {n: [] for n in psets}
    out = []

    def doc(rtype, rid, name, created=None, arn=None, tags=None, **cfg):
        out.append({"_id": arn or f"{home}:{region}:{rtype}:{rid}", "account_id": home, "region": region, "scan_scope": "global",
                    "service": "sso", "resource_type": rtype, "resource_id": rid, "arn": arn, "name": name, "tags": tags or {},
                    "state": "active", "created_at": created or now - dt.timedelta(days=rng.randint(60, 700)), "config": cfg})

    def expand(entries, via):
        return [{"account_id": a, "permission_set": ps, "permission_set_arn": ps_arn[ps], "is_admin": psets[ps][2], "via": via}
                for accts, ps in entries for a in accts]

    members = {g: [] for g in groups}
    for uname, display, ugroups in people:
        for g in ugroups:
            members[g].append(uname)
    for g, entries in groups.items():
        assigned = expand(entries, f"group:{g}")
        for a in assigned:
            ps_assign[a["permission_set"]].append({"account_id": a["account_id"], "principal": g, "type": "GROUP"})
        gid = f"g-{rng.getrandbits(48):012x}"
        doc("AWS::SSO::Group", gid, g, group_id=gid, description=None, identity_store_id=store, members=len(members[g]),
            assignments=assigned, accounts=sorted({a["account_id"] for a in assigned}),
            permission_sets=sorted({a["permission_set"] for a in assigned}), is_admin=any(a["is_admin"] for a in assigned))
    for uname, display, ugroups in people:
        d_entries = direct.get(uname, [])
        access = expand(d_entries, "direct")
        for a in access:
            ps_assign[a["permission_set"]].append({"account_id": a["account_id"], "principal": uname, "type": "USER"})
        for g in ugroups:
            access += expand(groups[g], f"group:{g}")
        admin_accounts = sorted({a["account_id"] for a in access if a["is_admin"]})
        privileged = sorted({"PowerUserAccess" for a in access if a["permission_set"] == "PowerUserAccess"})
        local = uname in ("ext.auditor", "dev.malhotra")
        flags = (["admin"] if admin_accounts else ["privileged"] if privileged else [])
        flags += ["direct_assignment"] if d_entries else []
        flags += ["no_access"] if not access else []
        flags += ["local_user"] if local else []
        uid = f"{rng.getrandbits(32):08x}-{rng.getrandbits(16):04x}-4{rng.getrandbits(12):03x}-a{rng.getrandbits(12):03x}-{rng.getrandbits(48):012x}"
        doc("AWS::SSO::User", uid, uname, user_id=uid, user_name=uname, display_name=display,
            email=f"{uname}@acme.io" if not uname.startswith("ext.") else "audit@kpmg-partner.example",
            identity_store_id=store, instance_arn="arn:aws:sso:::instance/ssoins-72231a1b2c3d4e5f",
            source="identity_center" if local else "external_idp", groups=sorted(ugroups), assignments=access,
            accounts=sorted({a["account_id"] for a in access}), permission_sets=sorted({a["permission_set"] for a in access}),
            admin_accounts=admin_accounts, is_admin=bool(admin_accounts), privileged_policies=privileged,
            direct_assignments=len(access and [a for a in access if a["via"] == "direct"]), flags=flags)
    for n, (managed, session, admin) in psets.items():
        hours = int(session[2:-1])
        assigned = ps_assign[n]
        flags = (["admin"] if admin else []) + (["long_session"] if hours > 8 else []) + ([] if assigned else ["unassigned"])
        doc("AWS::SSO::PermissionSet", ps_arn[n].rsplit("/", 1)[-1], n, arn=ps_arn[n],
            description=None, session_duration=session, session_hours=hours, managed_policies=managed, customer_policies=[],
            has_inline=False, admin_via=[f"policy:{p}" for p in managed if p == "AdministratorAccess"], is_admin=admin,
            privileged_policies=[p for p in managed if p == "PowerUserAccess"], assignments=assigned,
            accounts=sorted({a["account_id"] for a in assigned}), flags=flags)
    return out


OS_IMAGES = [("Amazon Linux", "2023"), ("Ubuntu", "22.04"), ("Ubuntu", "20.04"), ("Microsoft Windows Server 2019 Datacenter", "10.0.17763"),
             ("Red Hat Enterprise Linux", "9.4")]
ZONE = "acme-demo.com"


def add_edge(resources: list, rng: random.Random, now: dt.datetime) -> list:
    """Internet edge for the demo: OS/patch data, LB listeners + certificates, CloudFront, API Gateway, a public
    Route 53 zone (with records pointing at on-premises and SaaS targets). Separate RNG: the rest of the demo stays as is."""
    out = []
    names = {a[0]: a[1] for a in ACCOUNTS}

    def doc(account_id, region, rtype, rid, service, state="active", tags=None, arn=None, name=None, created=None, **cfg):
        scope = "global" if region == "global" else region
        out.append({"_id": arn or f"{account_id}:{region}:{rtype}:{rid}", "account_id": account_id, "region": region,
                    "scan_scope": scope, "service": service, "resource_type": rtype, "resource_id": rid, "arn": arn,
                    "name": name or (tags or {}).get("Name", rid), "tags": tags or {}, "state": state,
                    "created_at": created or now - dt.timedelta(days=rng.randint(30, 700)), "config": cfg})
        return out[-1]

    def cert(account_id, region, domain, days_left, ctype="AMAZON_ISSUED"):
        arn = f"arn:aws:acm:{region}:{account_id}:certificate/{rng.getrandbits(64):016x}-{rng.getrandbits(32):08x}"
        doc(account_id, region, "AWS::ACM::Certificate", arn.rsplit("/", 1)[-1], "acm", "ISSUED" if days_left >= 0 else "EXPIRED",
            arn=arn, name=domain, domain=domain, sans=[domain, f"*.{domain}"] if domain.count(".") == 1 else [domain],
            not_before=now - dt.timedelta(days=365 - days_left), not_after=now + dt.timedelta(days=days_left), type=ctype,
            issuer="Amazon" if ctype == "AMAZON_ISSUED" else "DigiCert Inc", key_algorithm="RSA_2048", in_use_by=[],
            renewal_eligibility="ELIGIBLE" if ctype == "AMAZON_ISSUED" else "INELIGIBLE")
        return arn

    # EC2: unique public IPs, OS, SSM patch state
    public = []
    for r in resources:
        if r["resource_type"] != "AWS::EC2::Instance":
            continue
        c = r["config"]
        os_name, os_ver = rng.choice(OS_IMAGES)
        c.update(os_name=os_name, os_version=os_ver, image_id=f"ami-{rng.getrandbits(60):017x}", ssm_managed=rng.random() < 0.82)
        if c["ssm_managed"]:
            missing = 0 if rng.random() < 0.65 else rng.randint(1, 23)
            c["patch"] = {"missing": missing, "critical_missing": min(missing, rng.randint(0, 3)) if missing else 0,
                          "security_missing": min(missing, rng.randint(0, 4)) if missing else 0,
                          "failed": 1 if rng.random() < 0.04 else 0, "pending_reboot": rng.choice([0, 0, 0, 1]),
                          "last_operation": "Scan", "last_scan_at": now - dt.timedelta(days=rng.randint(0, 9))}
        if c.get("public_ip"):
            ip = f"54.{rng.randint(80, 240)}.{rng.randint(1, 254)}.{rng.randint(1, 254)}"
            c["public_ip"] = ip
            c["public_dns"] = f"ec2-{ip.replace('.', '-')}.compute-1.amazonaws.com"
            public.append(r)
    # A few prod bastions/hosts get business tags
    for r in public[:6]:
        if names[r["account_id"]].startswith("prod"):
            r["tags"].update({"Purpose": "Bastion / admin jump host", "Criticality": "High", "SupportTeam": "platform-oncall"})

    # Load balancers: DNS, listeners, certificates
    services = ["checkout", "search", "accounts", "partners", "admin", "payments", "media", "careers"]
    alb_dns = {}
    for r in resources:
        if r["resource_type"] != "AWS::ElasticLoadBalancingV2::LoadBalancer":
            continue
        c = r["config"]
        c["dns_name"] = f"{r['resource_id']}-{rng.randint(10**8, 10**9 - 1)}.{r['region']}.elb.amazonaws.com"
        svc = rng.choice(services)
        roll = rng.random()
        days = -4 if roll < 0.04 else rng.randint(6, 25) if roll < 0.14 else rng.randint(40, 380)
        arn = cert(r["account_id"], r["region"], f"{svc}.{ZONE}", days, "IMPORTED" if roll < 0.14 else "AMAZON_ISSUED")
        http_only = rng.random() < 0.05
        c["listeners"] = [{"port": 80, "protocol": "HTTP", "certificates": []}] + \
            ([] if http_only else [{"port": 443, "protocol": "HTTPS", "certificates": [arn], "ssl_policy": "ELBSecurityPolicy-TLS13-1-2-2021-06"}])
        c["listener_protocols"] = [l["protocol"] for l in c["listeners"]]
        if names[r["account_id"]].startswith("prod"):
            r["tags"].setdefault("Purpose", f"{svc.capitalize()} web front end")
            r["tags"].setdefault("Criticality", rng.choice(["Critical", "High", "High", "Medium"]))
            r["tags"].setdefault("SupportTeam", f"{svc}-sre")
        alb_dns.setdefault(svc, c["dns_name"])

    for r in resources:
        if r["resource_type"] == "AWS::RDS::DBInstance":
            engine = r["config"].get("engine", "postgres")
            r["config"].update(endpoint=f"{r['resource_id']}.c{rng.getrandbits(40):010x}.{r['region']}.rds.amazonaws.com",
                               port=3306 if "mysql" in engine else 5432, engine_version="15.4" if "postgres" in engine else "8.0.35")

    core, shared = "401122334455", "401122334400"
    cf_cert = cert(core, "us-east-1", ZONE, 211)
    www = doc(core, "global", "AWS::CloudFront::Distribution", "E2DEMO7WWW", "cloudfront", "enabled",
              tags={"Name": "www", "Purpose": "Public website", "Criticality": "Critical", "Owner": "marketing-web",
                    "SupportTeam": "web-platform"},
              arn=f"arn:aws:cloudfront::{core}:distribution/E2DEMO7WWW", domain_name="d1demo7www.cloudfront.net",
              aliases=[f"www.{ZONE}", ZONE], acm_certificate_arn=cf_cert, default_certificate=False, min_tls="TLSv1.2_2021",
              origins=[alb_dns.get("checkout", "origin.example.com")], web_acl="arn:aws:wafv2:us-east-1:401122334455:global/webacl/edge",
              status="Deployed")
    doc(core, "global", "AWS::CloudFront::Distribution", "E2DEMO7MEDIA", "cloudfront", "enabled", tags={"Name": "media-cdn"},
        arn=f"arn:aws:cloudfront::{core}:distribution/E2DEMO7MEDIA", domain_name="d2demo7media.cloudfront.net", aliases=[],
        acm_certificate_arn=None, default_certificate=True, min_tls="TLSv1", origins=["prod-core-bucket-01.s3.amazonaws.com"],
        web_acl=None, status="Deployed")
    api_cert = cert(core, "us-east-1", f"api.{ZONE}", 143)
    doc(core, "us-east-1", "AWS::ApiGateway::RestApi", "a1b2c3d4e5", "apigateway", tags={"Purpose": "Partner REST API", "Owner": "partners",
        "Criticality": "High", "SupportTeam": "Integrations team"}, name="partner-api",
        arn="arn:aws:apigateway:us-east-1::/restapis/a1b2c3d4e5", endpoint_types=["REGIONAL"],
        endpoint="a1b2c3d4e5.execute-api.us-east-1.amazonaws.com", execute_api_disabled=False, protocol="REST")
    doc(core, "us-east-1", "AWS::ApiGatewayV2::Api", "f6g7h8i9j0", "apigateway", name="mobile-backend-http",
        arn="arn:aws:apigateway:us-east-1::/apis/f6g7h8i9j0", endpoint_types=["REGIONAL"],
        endpoint="f6g7h8i9j0.execute-api.us-east-1.amazonaws.com", execute_api_disabled=False, protocol="HTTP")
    api_dom = doc(core, "us-east-1", "AWS::ApiGateway::DomainName", f"api.{ZONE}", "apigateway", "available", name=f"api.{ZONE}",
                  tags={"Purpose": "Public API custom domain", "Criticality": "High", "Owner": "partners"},
                  domain=f"api.{ZONE}", target_domain="d-demo1234.execute-api.us-east-1.amazonaws.com",
                  certificate_arn=api_cert, endpoint_type="REGIONAL", security_policy="TLS_1_2")

    zone_id = "Z0DEMO5ACME"

    def rec(fqdn, rtype, values=(), alias=None):
        doc(shared, "global", "AWS::Route53::RecordSet", f"{zone_id}/{fqdn}/{rtype}", "route53", name=fqdn, zone_id=zone_id, zone=ZONE,
            fqdn=fqdn, type=rtype, ttl=None if alias else 300, values=list(values), alias_target=alias, set_identifier=None)

    rec(ZONE, "A", alias=www["config"]["domain_name"])
    rec(f"www.{ZONE}", "A", alias=www["config"]["domain_name"])
    rec(f"api.{ZONE}", "A", alias=api_dom["config"]["target_domain"])
    for svc, dns in alb_dns.items():
        rec(f"{svc}.{ZONE}", "A", alias=dns)
    rec(f"shop.{ZONE}", "CNAME", [f"checkout.{ZONE}"])  # chain: shop -> checkout -> ALB
    for i, r in enumerate(public[:3]):
        rec(f"bastion{i + 1}.{ZONE}", "A", [r["config"]["public_ip"]])
    rec(f"vpn.{ZONE}", "A", ["203.0.113.10"])           # on-premises firewall (added manually below)
    rec(f"mail.{ZONE}", "CNAME", ["ghs.googlehosted.com"])
    rec(f"status.{ZONE}", "CNAME", ["acme-demo.statuspage.io"])
    rec(f"legacy-crm.{ZONE}", "A", ["198.51.100.77"])     # nobody knows what this is: a finding in itself
    rec(f"old-promo.{ZONE}", "CNAME", ["acme-promo-2021.herokuapp.com"])
    return out


DEMO_MANUAL_ASSETS = [
    {"_id": "demofw0001", "name": "HQ edge firewall (FortiGate 600E)", "asset_type": "Network/security device", "kind": "Firewall / VPN gateway",
     "public_ips": ["203.0.113.10"], "fqdns": [], "ports": "443/tcp, 500/udp, 4500/udp", "technology": "FortiOS 7.2.8",
     "hosting": "On-premises · Mumbai HQ data center", "patch_status": "7.2.8 installed; 7.2.10 available (security fixes)",
     "tls_expiry": None, "purpose": "Site-to-site and remote-access VPN", "owner": "IT infrastructure", "support_team": "NetOps / Fortinet partner",
     "criticality": "Critical", "lifecycle": "Active", "notes": "Added manually: not visible to AWS scans."},
]


def seed(db, seed_value: int = 42) -> None:
    rng = random.Random(seed_value)
    for coll in (dbmod.RESOURCES, dbmod.FINDINGS, dbmod.COSTS, dbmod.COSTS_MONTHLY, dbmod.COSTS_MONTHLY_OWN, dbmod.ACCOUNTS, dbmod.SCANS, dbmod.SCAN_JOBS, dbmod.ANOMALIES, dbmod.META):
        db[coll].delete_many({})
    dbmod.ensure_indexes(db)
    now = dt.datetime.now(dt.timezone.utc)
    today = now.date()

    for account_id, name, ou, _ in ACCOUNTS:
        db[dbmod.ACCOUNTS].insert_one({"_id": account_id, "name": name, "ou": ou, "status": "ACTIVE",
                                       "email": f"aws+{name}@example.com", "source": "demo", "last_scan_at": now,
                                       "regions": REGIONS if "prod" in name else REGIONS[:2]})

    resources = build_resources(rng, now)
    resources += add_edge(resources, random.Random(seed_value + 1), now)
    from munshi.exposure import MANUAL, META

    db[META].delete_many({})
    db[MANUAL].delete_many({})
    for asset in DEMO_MANUAL_ASSETS:
        db[MANUAL].insert_one({**asset, "created_by": "demo", "created_at": now, "updated_by": "demo", "updated_at": now})
    _enrich_costs(resources, {a[0] for a in ACCOUNTS})
    by_scope = {}
    for r in resources:
        by_scope.setdefault((r["account_id"], r["scan_scope"]), []).append(r)
    for (account_id, scope), items in by_scope.items():
        persist(db, account_id, scope, "demo-scan", items, [], now)

    # Backdate first_seen a little so "new this week" is meaningful.
    for f in db[dbmod.FINDINGS].find({}, {"_id": 1}):
        db[dbmod.FINDINGS].update_one({"_id": f["_id"]}, {"$set": {"first_seen": now - dt.timedelta(days=rng.randint(0, 60))}})

    # 120 days of daily costs per account & service, with growth, weekly seasonality and one spike.
    weights = {"prod-core": 14000, "prod-data": 9000, "staging": 3500, "dev-sandbox": 1800, "security-tooling": 1200, "shared-services": 2600}
    for day_offset in range(120, 0, -1):
        day = today - dt.timedelta(days=day_offset)
        for account_id, name, _, _ in ACCOUNTS:
            monthly = weights[name] * (1 + 0.0015 * (120 - day_offset))
            for service, share in SERVICES.items():
                daily = monthly / 30 * share
                weekly = 0.85 if day.weekday() >= 5 and "prod" not in name else 1.0
                amount = daily * weekly * rng.uniform(0.93, 1.07)
                if day_offset == 1 and name == "dev-sandbox" and service.startswith("Amazon Elastic Compute"):
                    amount *= 6.5  # someone left GPU instances running
                if day_offset == 1 and name == "prod-data" and service == "Amazon Simple Storage Service":
                    amount *= 4.0
                db[dbmod.COSTS].insert_one({"_id": f"{day}#{account_id}#{service}", "date": day.isoformat(), "account_id": account_id,
                                            "service": service, "amount": round(amount, 4), "metric": "UnblendedCost"})
    detect_anomalies(db, today)

    # 13 months of monthly billing (12 full months + month to date) per account & service.
    from munshi.finops.cost import month_start_back

    days_in = lambda d: ((d.replace(day=28) + dt.timedelta(days=4)).replace(day=1) - d).days  # noqa: E731
    for back in range(12, -1, -1):
        start = month_start_back(today, back)
        month = start.strftime("%Y-%m")
        fraction = (today.day - 1) / days_in(start) if back == 0 else 1.0
        for account_id, name, _, _ in ACCOUNTS:
            base = weights[name] * (1 + 0.035 * (12 - back)) * (1.08 if start.month in (11, 12) else 1.0)
            for service, share in SERVICES.items():
                amount = base * share * fraction * rng.uniform(0.94, 1.06)
                db[dbmod.COSTS_MONTHLY].insert_one({"_id": f"{month}#{account_id}#{service}", "month": month, "account_id": account_id,
                                                    "service": service, "amount": round(amount, 4), "metric": "UnblendedCost",
                                                    "estimated": back == 0})
                # Each account's own Cost Explorer: identical, except dev-sandbox (own billing not readable) and
                # prod-core, whose compute is covered by a Savings Plan bought in another account.
                if name != "dev-sandbox":
                    own = amount * (0.94 if name == "prod-core" and service.startswith("Amazon Elastic Compute") else 1.0)
                    db[dbmod.COSTS_MONTHLY_OWN].insert_one({"_id": f"{month}#{account_id}#{service}", "month": month,
                                                            "account_id": account_id, "service": service, "amount": round(own, 4),
                                                            "metric": "UnblendedCost", "estimated": back == 0, "source": "member_account"})
    db[dbmod.META].insert_one({"_id": "finops", "cost_metric": "UnblendedCost", "costs_ingested_at": now,
                               "commitments": {"savings_plans_coverage_pct": 58.4, "savings_plans_utilization_pct": 96.2,
                                               "reservation_coverage_pct": 31.0, "on_demand_cost": 12480.0},
                               "own_billing": {a: ({"ok": False, "at": now, "error": "AccessDeniedException: User: arn:aws:sts::401122334488:"
                                                    "assumed-role/MunshiReadOnly/munshi-scan is not authorized to perform: ce:GetCostAndUsage"}
                                                   if n == "dev-sandbox" else {"ok": True, "at": now, "error": None})
                                               for a, n, _, _ in ACCOUNTS}})
    for i, status in enumerate(["completed", "completed_with_errors", "completed"]):
        started = now - dt.timedelta(days=i, minutes=7)
        db[dbmod.SCANS].insert_one({"_id": f"demo-{i}", "trigger": "schedule", "status": status, "started_at": started,
                                    "finished_at": started + dt.timedelta(minutes=6, seconds=12), "jobs_total": 22,
                                    "jobs_done": 22, "jobs_failed": 0,
                                    "errors": [{"account_id": "401122334488", "scope": "us-west-2", "collector": "eks_clusters",
                                                "error": "AccessDeniedException: eks:ListClusters"}] if status != "completed" else []})
        _seed_scan_jobs(db, f"demo-{i}", started, with_error=status != "completed", rng=rng)
        n = db[dbmod.SCAN_JOBS].count_documents({"scan_id": f"demo-{i}"})
        db[dbmod.SCANS].update_one({"_id": f"demo-{i}"}, {"$set": {"jobs_total": n, "jobs_done": n}})
    _seed_permission_check(db, now)
    _seed_aws_activity(db, now, random.Random(seed_value + 7))


def _seed_aws_activity(db, now: dt.datetime, rng: random.Random) -> None:
    """CloudTrail-style events for the AWS activity page: routine changes plus a few that a reviewer should look at."""
    import json as _json

    from munshi import aws_activity as aa

    db[aa.EVENTS].delete_many({})
    acct = {name: aid for aid, name, _, _ in ACCOUNTS}
    sso_people = ["asha.rao", "vikram.singh", "priya.nair", "rahul.mehta", "neha.kapoor", "arjun.das"]
    counter = [0]

    def sso(person, perm="PowerUserAccess", account="prod-core"):
        return {"type": "AssumedRole", "accountId": acct[account],
                "arn": f"arn:aws:sts::{acct[account]}:assumed-role/AWSReservedSSO_{perm}_{rng.getrandbits(64):016x}/{person}@acme-demo.com",
                "sessionContext": {"sessionIssuer": {"userName": f"AWSReservedSSO_{perm}_a1b2c3d4e5f60718"},
                                   "attributes": {"mfaAuthenticated": "true"}}}

    def user(name, account):
        return {"type": "IAMUser", "userName": name, "accountId": acct[account], "arn": f"arn:aws:iam::{acct[account]}:user/{name}",
                "accessKeyId": "AKIA" + "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16))}

    def role(name, session, account):
        return {"type": "AssumedRole", "accountId": acct[account], "arn": f"arn:aws:sts::{acct[account]}:assumed-role/{name}/{session}",
                "sessionContext": {"sessionIssuer": {"userName": name}}}

    def service(svc, account):
        return {"type": "AWSService", "invokedBy": svc, "accountId": acct[account]}

    def add(name, source, identity, account, when, *, region=None, params=None, error=None, extra=None, ua=None, ip=None,
            resources=None, response=None, console=False):
        counter[0] += 1
        region = region or rng.choice(REGIONS)
        body = {"eventName": name, "eventSource": source, "userIdentity": identity, "awsRegion": region, "recipientAccountId": acct[account],
                "sourceIPAddress": ip or (identity.get("invokedBy") or rng.choice(["203.0.113.24", "203.0.113.41", "198.51.100.17", "10.20.4.9"])),
                "userAgent": ua or ("console.amazonaws.com" if console else "aws-cli/2.17.4 Python/3.11.8 Darwin/23.5.0"),
                "requestParameters": params, "responseElements": response, "additionalEventData": extra or {}, "eventType": "AwsApiCall",
                "managementEvent": True}
        if console:
            body["sessionCredentialFromConsole"] = "true"
        if error:
            body["errorCode"], body["errorMessage"] = error, "User is not authorized to perform this operation (explicit deny in a service control policy)"
        raw = {"EventId": f"demo-{counter[0]:05d}-{rng.getrandbits(32):08x}", "EventName": name, "EventSource": source, "EventTime": when,
               "Resources": resources or [], "CloudTrailEvent": _json.dumps(body)}
        return aa.normalise(raw, acct[account], region)

    events = []
    # Routine work across 30 days.
    routine = [
        ("CreateTags", "ec2.amazonaws.com", "AWS::EC2::Instance"), ("RunInstances", "ec2.amazonaws.com", "AWS::EC2::Instance"),
        ("ModifyDBInstance", "rds.amazonaws.com", "AWS::RDS::DBInstance"), ("UpdateFunctionCode20150331v2", "lambda.amazonaws.com", "AWS::Lambda::Function"),
        ("UpdateStack", "cloudformation.amazonaws.com", "AWS::CloudFormation::Stack"), ("PutMetricAlarm", "monitoring.amazonaws.com", "AWS::CloudWatch::Alarm"),
        ("CreateLogGroup", "logs.amazonaws.com", None), ("PutParameter", "ssm.amazonaws.com", None),
        ("UpdateService", "ecs.amazonaws.com", "AWS::ECS::Service"), ("ChangeResourceRecordSets", "route53.amazonaws.com", None),
    ]
    for _ in range(420):
        when = now - dt.timedelta(minutes=rng.randint(30, 30 * 24 * 60))
        account = rng.choice(list(acct))
        name, source, rtype = rng.choice(routine)
        who = rng.random()
        if who < 0.45:
            ident, ua, console = sso(rng.choice(sso_people), rng.choice(["PowerUserAccess", "Developer", "ReadOnlyPlus"]), account), None, rng.random() < 0.6
        elif who < 0.7:
            ident, ua, console = role("github-deploy", "GitHubActions", account), "aws-sdk-js/3.600.0 ua/2.0 os/linux", False
        elif who < 0.85:
            ident, ua, console = user("terraform-runner", account), "APN/1.0 HashiCorp/1.0 Terraform/1.8.5 (+https://www.terraform.io) terraform-provider-aws/5.60.0", False
        else:
            ident, ua, console = service("autoscaling.amazonaws.com", account), "autoscaling.amazonaws.com", False
            name, source, rtype = rng.choice([("RunInstances", "ec2.amazonaws.com", "AWS::EC2::Instance"), ("TerminateInstances", "ec2.amazonaws.com", "AWS::EC2::Instance")])
        res = [{"ResourceType": rtype, "ResourceName": f"{'i-' if 'Instance' in (rtype or '') else ''}{rng.getrandbits(40):010x}"}] if rtype else []
        events.append(add(name, source, ident, account, when, ua=ua, console=console, resources=res))
    for person in sso_people:  # sign-ins
        for _ in range(rng.randint(6, 14)):
            events.append(add("ConsoleLogin", "signin.amazonaws.com", sso(person, "PowerUserAccess", rng.choice(list(acct))), rng.choice(list(acct)),
                              now - dt.timedelta(minutes=rng.randint(60, 30 * 24 * 60)), region="us-east-1", console=True,
                              ua="Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 Safari/605.1.15",
                              extra={"MFAUsed": "Yes"}, response={"ConsoleLogin": "Success"}))
    for _ in range(8):  # refused by an SCP
        events.append(add("PutBucketPolicy", "s3.amazonaws.com", role("github-deploy", "GitHubActions", "prod-data"), "prod-data",
                          now - dt.timedelta(hours=rng.randint(2, 600)), error="AccessDenied", ua="aws-sdk-js/3.600.0",
                          resources=[{"ResourceType": "AWS::S3::Bucket", "ResourceName": "acme-prod-data-exports"}]))

    # Events that need a look.
    h = lambda hours: now - dt.timedelta(hours=hours)  # noqa: E731
    events.append(add("StopLogging", "cloudtrail.amazonaws.com", sso("vikram.singh", "BreakGlass", "staging"), "staging", h(52), region="us-east-1",
                      console=True, params={"name": "arn:aws:cloudtrail:us-east-1:401122334477:trail/org-trail"},
                      resources=[{"ResourceType": "AWS::CloudTrail::Trail", "ResourceName": "org-trail"}]))
    events.append(add("StartLogging", "cloudtrail.amazonaws.com", sso("vikram.singh", "BreakGlass", "staging"), "staging", h(51), region="us-east-1",
                      console=True, params={"name": "arn:aws:cloudtrail:us-east-1:401122334477:trail/org-trail"},
                      resources=[{"ResourceType": "AWS::CloudTrail::Trail", "ResourceName": "org-trail"}]))
    events.append(add("AuthorizeSecurityGroupIngress", "ec2.amazonaws.com", user("dev.malhotra", "dev-sandbox"), "dev-sandbox", h(20), region="us-west-2",
                      console=True, params={"groupId": "sg-0a1b2c3d4e5f60718", "ipPermissions": {"items": [
                          {"ipProtocol": "tcp", "fromPort": 22, "toPort": 22, "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0", "description": "temp debug"}]}}]}},
                      resources=[{"ResourceType": "AWS::EC2::SecurityGroup", "ResourceName": "sg-0a1b2c3d4e5f60718"}]))
    root_login = add("ConsoleLogin", "signin.amazonaws.com", {"type": "Root", "accountId": acct["prod-core"], "arn": f"arn:aws:iam::{acct['prod-core']}:root"},
                     "prod-core", h(150), region="us-east-1", console=True, ip="49.36.112.8", extra={"MFAUsed": "No"}, response={"ConsoleLogin": "Success"},
                     ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36")
    root_login["review"] = {"status": "expected", "note": "Finance updated the billing contact (CHG-2291). Root MFA being re-enrolled.",
                            "by": "asha.rao@acme-demo.com", "at": h(140)}
    events.append(root_login)
    events.append(add("CreateAccessKey", "iam.amazonaws.com", sso("meera.iyer", "AdministratorAccess", "shared-services"), "shared-services", h(30), region="us-east-1",
                      params={"userName": "terraform-runner"}, response={"accessKey": {"accessKeyId": "AKIADEMO4NEWKEY00001", "status": "Active", "userName": "terraform-runner"}},
                      resources=[{"ResourceType": "AWS::IAM::User", "ResourceName": "terraform-runner"}]))
    admin = add("AttachUserPolicy", "iam.amazonaws.com", sso("priya.nair", "AdministratorAccess", "prod-data"), "prod-data", h(9), region="us-east-1", console=True,
                params={"userName": "legacy-etl", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
                resources=[{"ResourceType": "AWS::IAM::User", "ResourceName": "legacy-etl"}])
    admin["review"] = {"status": "investigating", "note": "Asked Priya why legacy-etl needs admin; ticket SEC-318.", "by": "asha.rao@acme-demo.com", "at": h(7)}
    events.append(admin)
    events.append(add("DeleteDetector", "guardduty.amazonaws.com", user("legacy-etl", "security-tooling"), "security-tooling", h(8), region="eu-west-1",
                      error="AccessDeniedException", params={"detectorId": "a2b4c6d8e0f2a4b6c8d0e2f4a6b8c0d2"}))
    for i in range(5):
        events.append(add("ConsoleLogin", "signin.amazonaws.com", {"type": "IAMUser", "userName": "meera.iyer", "accountId": acct["shared-services"],
                                                                 "arn": f"arn:aws:iam::{acct['shared-services']}:user/meera.iyer"},
                          "shared-services", h(4) + dt.timedelta(minutes=i), region="us-east-1", ip="185.220.101.47", console=True,
                          error="Failed authentication", response={"ConsoleLogin": "Failure"},
                          ua="Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"))
    events.append(add("DeletePublicAccessBlock", "s3.amazonaws.com", user("dev.malhotra", "dev-sandbox"), "dev-sandbox", h(19), region="us-west-2",
                      params={"bucketName": "acme-dev-share"}, resources=[{"ResourceType": "AWS::S3::Bucket", "ResourceName": "acme-dev-share"}]))
    events.append(add("DeleteDBSnapshot", "rds.amazonaws.com", user("backup-agent", "prod-data"), "prod-data", h(70), region="us-east-1",
                      params={"dBSnapshotIdentifier": "orders-pre-migration-2026-10"},
                      resources=[{"ResourceType": "AWS::RDS::DBSnapshot", "ResourceName": "orders-pre-migration-2026-10"}]))
    dbmod.bulk_upsert(db[aa.EVENTS], [({"_id": e["_id"]}, {"$set": {k: v for k, v in e.items() if k != "_id"}}) for e in events])
    aa.ensure_indexes(db)
    db[dbmod.META].update_one({"_id": aa.META_ID}, {"$set": {
        "status": "done", "started_at": now - dt.timedelta(minutes=13), "finished_at": now - dt.timedelta(minutes=12),
        "last_success": now - dt.timedelta(minutes=12), "accounts": len(ACCOUNTS), "regions": len(REGIONS), "new_events": 37,
        "errors": {}, "truncated": [], "cursors": {}}}, upsert=True)


def _seed_permission_check(db, now: dt.datetime) -> None:
    """A permission check result with every state the page can show (the demo has no real AWS connection)."""
    from munshi import permissions as perm

    mgmt = "401122334400"
    user_arn = f"arn:aws:iam::{mgmt}:user/munshi-reader"

    def checks(probes, missing=(), errors=()):
        out = []
        for p in probes:
            c = {"key": p.key, "label": p.label, "actions": p.actions, "feature": p.feature, "needed": p.needed, "why": p.why,
                 "status": "ok", "detail": None}
            if p.key in missing:
                c.update(status="missing", detail=missing[p.key][0], hint=missing[p.key][1])
            elif p.key in errors:
                c.update(status="error", detail=errors[p.key])
            out.append(c)
        return out

    conn_checks = checks(perm.ORG_PROBES + perm.PAYER_PROBES + [perm.SSO_PROBE], missing={
        "ce_commitments": (f"AccessDeniedException: User: {user_arn} is not authorized to perform: ce:GetSavingsPlansCoverage", None)})
    connection = {"connection_id": "demo-org", "name": "Acme Organization", "type": "access_key", "organization": True,
                  "account_id": mgmt, "principal_arn": user_arn, "reachable": True, "checks": conn_checks,
                  "fix": perm.fix_for(user_arn, conn_checks)}
    accounts = []
    for account_id, name, ou, _ in ACCOUNTS:
        is_mgmt = account_id == mgmt
        role_arn = f"arn:aws:sts::{account_id}:assumed-role/MunshiReadOnly/munshi-scan"
        probes = perm.ACCOUNT_PROBES + ([] if is_mgmt else [perm.OWN_BILLING])
        missing, errors = {}, {}
        if name == "dev-sandbox":
            deny = lambda op: f"AccessDeniedException: User: {role_arn} is not authorized to perform: {op}"  # noqa: E731
            missing = {"eks": (deny("eks:ListClusters"), None),
                       "ec2_settings": (deny("ec2:GetEbsEncryptionByDefault"), None),
                       "own_billing": ("AccessDeniedException: User not enabled for cost explorer access",
                                       "Member accounts are not allowed to use Cost Explorer: in the management account open Billing "
                                       "and Cost Management > Cost Management preferences and allow member (linked) account access.")}
        if name == "staging":
            missing = {"guardduty": (f"AccessDeniedException: User: {role_arn} is not authorized to perform: guardduty:ListDetectors "
                                     "with an explicit deny in a service control policy",
                                     "Blocked by a Service Control Policy (SCP) in AWS Organizations, not by the role: allow it in the SCP.")}
        if name == "security-tooling":
            accounts.append({"account_id": account_id, "name": name, "ou": ou, "connection_id": "demo-org", "connection": "Acme Organization",
                             "management": False, "principal_arn": f"arn:aws:iam::{account_id}:role/MunshiReadOnly", "reachable": False,
                             "access_error": f"AccessDenied: User: {user_arn} is not authorized to perform: sts:AssumeRole on resource: "
                                             f"arn:aws:iam::{account_id}:role/MunshiReadOnly",
                             "access_fix": perm._access_fix({"type": "access_key", "principal_arn": user_arn}, account_id,
                                                            f"arn:aws:iam::{account_id}:role/MunshiReadOnly", "AccessDenied", ""),
                             "checks": [{**c, "status": "skipped", "detail": "Account not reachable"} for c in checks(probes)]})
            continue
        cs = checks(probes, missing, errors)
        accounts.append({"account_id": account_id, "name": name, "ou": ou, "connection_id": "demo-org", "connection": "Acme Organization",
                         "management": is_mgmt, "principal_arn": user_arn if is_mgmt else role_arn, "reachable": True, "checks": cs,
                         "fix": perm.fix_for(user_arn if is_mgmt else role_arn, cs)})
    result = {"connections": [connection], "accounts": accounts}
    result["accounts"].sort(key=lambda a: (not a.get("management"), a["reachable"],
                                           -sum(c["status"] == "missing" for c in a["checks"]), a["name"]))
    db[dbmod.META].replace_one({"_id": perm.META_ID}, {"_id": perm.META_ID, "status": "done", "started_at": now - dt.timedelta(minutes=3),
                                                       "finished_at": now - dt.timedelta(minutes=2), "requested_by": "demo@munshi.dev",
                                                       "demo": True, **result, "summary": perm._summary(result)}, upsert=True)


def _seed_scan_jobs(db, scan_id: str, started: dt.datetime, with_error: bool, rng: random.Random) -> None:
    """Checklist entries for a demo scan: one job per account x scope, one entry per collector."""
    from munshi.collectors import REGISTRY

    counts: dict = {}
    for r in db[dbmod.RESOURCES].aggregate([{"$group": {"_id": {"a": "$account_id", "s": "$scan_scope", "t": "$resource_type"}, "n": {"$sum": 1}}}]):
        counts[(r["_id"]["a"], r["_id"]["s"], r["_id"]["t"])] = r["n"]
    t = started + dt.timedelta(seconds=5)
    for account_id, name, _, _ in ACCOUNTS:
        regions = REGIONS if "prod" in name else REGIONS[:2]
        for scope in ["global", *regions]:
            cols = []
            for col in REGISTRY:
                if col.scope != ("global" if scope == "global" else "regional"):
                    continue
                n = sum(counts.get((account_id, scope, ty), 0) for ty in col.types)
                entry = {"name": col.name, "status": "ok", "resources": n, "types": list(col.types), "ms": rng.randint(120, 4200)}
                if with_error and account_id == "401122334488" and scope == "us-west-2" and col.name == "eks_clusters":
                    entry.update(status="error", resources=0, code="AccessDeniedException",
                                 error="AccessDeniedException: User: arn:aws:sts::401122334488:assumed-role/MunshiReadOnly/munshi-scan "
                                       "is not authorized to perform: eks:ListClusters")
                cols.append(entry)
            took = dt.timedelta(seconds=rng.randint(8, 70))
            doc = {"_id": f"{scan_id}#{account_id}#{scope}", "scan_id": scan_id, "account_id": account_id, "scope": scope,
                   "status": "partial" if any(c["status"] == "error" for c in cols) else "done", "attempts": 1,
                   "queued_at": t, "started_at": t, "finished_at": t + took, "collectors": cols,
                   "resources": sum(c["resources"] for c in cols), "errors": sum(c["status"] == "error" for c in cols)}
            if scope == "global":
                doc.update(regions=regions, opted_out_regions=[])
            db[dbmod.SCAN_JOBS].insert_one(doc)


if __name__ == "__main__":
    seed(dbmod.get_db())
    print("demo data loaded")
