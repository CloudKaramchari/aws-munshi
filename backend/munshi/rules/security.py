"""Security rules -> risk dashboard."""
from __future__ import annotations

from .engine import rule

CIS = "CIS AWS Foundations"
FSBP = "AWS Foundational Security Best Practices"

ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
DATA_PORTS = {3306: "MySQL", 5432: "PostgreSQL", 1433: "MSSQL", 1521: "Oracle", 27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch", 5601: "Kibana", 11211: "Memcached"}
OPEN_CIDRS = {"0.0.0.0/0", "::/0"}

DEPRECATED_RUNTIMES = {
    "python2.7", "python3.6", "python3.7", "python3.8", "nodejs", "nodejs4.3", "nodejs6.10", "nodejs8.10",
    "nodejs10.x", "nodejs12.x", "nodejs14.x", "nodejs16.x", "ruby2.5", "ruby2.7", "java8", "dotnetcore1.0",
    "dotnetcore2.0", "dotnetcore2.1", "dotnetcore3.1", "dotnet5.0", "dotnet6", "go1.x",
}


# --------------------------------------------------------------------- account
@rule("ROOT_MFA_DISABLED", "Root user has no MFA", "security", "critical", ["AWS::Account::Settings"],
      "Enable a hardware or virtual MFA device on the root user.", [CIS, FSBP])
def root_mfa(r, ctx):
    if r["config"].get("root_mfa_enabled") is False:
        return {"details": "The root user can sign in with a password alone."}


@rule("ROOT_ACCESS_KEYS", "Root user has active access keys", "security", "critical", ["AWS::Account::Settings"],
      "Delete root access keys; use IAM roles instead.", [CIS, FSBP])
def root_keys(r, ctx):
    if r["config"].get("root_access_keys_present"):
        return {"details": "Programmatic root credentials exist."}


@rule("ROOT_RECENTLY_USED", "Root user used in the last 30 days", "security", "high", ["AWS::Account::Settings"],
      "Investigate root usage and move tasks to federated roles.", [CIS])
def root_used(r, ctx):
    age = ctx.age_days(r["config"].get("root_password_last_used"))
    if age is not None and age <= 30:
        return {"details": f"Root console login {int(age)} days ago."}


@rule("NO_CLOUDTRAIL", "No active multi-region CloudTrail", "security", "high", ["AWS::Account::Settings"],
      "Create a multi-region (or organization) trail delivering to a locked-down S3 bucket.", [CIS, FSBP])
def cloudtrail(r, ctx):
    if r["config"].get("cloudtrail_multi_region_logging") is False:
        return {"details": "API activity is not being recorded in every region."}


@rule("WEAK_PASSWORD_POLICY", "IAM password policy is missing or weak", "security", "low", ["AWS::Account::Settings"],
      "Require 14+ characters and prevent reuse of the last 24 passwords.", [CIS])
def password_policy(r, ctx):
    policy = r["config"].get("password_policy")
    if policy is None:
        return {"details": "No account password policy is set."}
    if (policy.get("MinimumPasswordLength") or 0) < 14:
        return {"details": f"Minimum length is {policy.get('MinimumPasswordLength')}."}


@rule("S3_ACCOUNT_PAB_OFF", "S3 account-level Block Public Access is off", "security", "medium", ["AWS::Account::Settings"],
      "Turn on all four S3 Block Public Access settings at the account level.", [CIS, FSBP])
def s3_account_pab(r, ctx):
    if r["config"].get("s3_account_public_access_block") is False:
        return {"details": "Buckets can be made public by policy or ACL."}


@rule("EBS_DEFAULT_ENCRYPTION_OFF", "EBS encryption by default is off", "security", "low", ["AWS::Region::Settings"],
      "Enable EBS encryption by default in this region.", [CIS, FSBP])
def ebs_default(r, ctx):
    if r["config"].get("ebs_encryption_by_default") is False:
        return {"details": f"New volumes in {r['region']} are not encrypted automatically."}


@rule("GUARDDUTY_OFF", "GuardDuty is not enabled", "security", "medium", ["AWS::Region::Settings"],
      "Enable GuardDuty (ideally org-wide from a delegated admin account).", [FSBP])
def guardduty(r, ctx):
    if r["config"].get("guardduty_enabled") is False:
        return {"details": f"No threat detection in {r['region']}."}


# ------------------------------------------------------------------------ IAM
@rule("IAM_USER_NO_MFA", "Console user without MFA", "security", "high", ["AWS::IAM::User"],
      "Enforce MFA for every IAM user with a console password, or move to SSO.", [CIS, FSBP])
def user_mfa(r, ctx):
    cfg = r["config"]
    if cfg.get("console_access") and not cfg.get("mfa_active"):
        return {"details": "User can sign in to the console without MFA."}


def _active_keys(r):
    return [k for k in r["config"].get("access_keys") or [] if k.get("status") == "Active"]


@rule("IAM_KEY_NOT_ROTATED", "Access key older than policy", "security", "medium", ["AWS::IAM::User"],
      "Rotate the key or replace it with role-based access.", [CIS, FSBP])
def key_age(r, ctx):
    limit = ctx.settings.access_key_max_age_days
    old = []
    for key in _active_keys(r):
        age = ctx.age_days(key.get("created"))
        if age is not None and age > limit:
            old.append(f"{key['id']} is {int(age)} days old")
    if old:
        return {"details": "; ".join(old) + f" (limit {limit})."}


@rule("IAM_UNUSED_CREDENTIALS", "Unused credentials still active", "security", "low", ["AWS::IAM::User"],
      "Disable passwords and keys that have not been used recently.", [CIS])
def unused_creds(r, ctx):
    limit = ctx.settings.unused_credential_days
    stale = []
    cfg = r["config"]
    if cfg.get("console_access"):
        last = cfg.get("password_last_used")
        age = ctx.age_days(last) if last else ctx.age_days(r.get("created_at"))
        if age is not None and age > limit:
            stale.append("console password")
    for key in _active_keys(r):
        if key.get("last_used"):
            age = ctx.age_days(key["last_used"])
            if age is not None and age > limit:
                stale.append(f"access key {key['id']}")
    if stale:
        return {"details": f"Unused for {limit}+ days: {', '.join(stale)}."}


@rule("IAM_KEY_NEVER_USED", "Access key never used", "security", "low", ["AWS::IAM::User"],
      "Delete keys that were created but never used; avoid creating keys at user setup.", [CIS])
def key_never_used(r, ctx):
    never = [k["id"] for k in _active_keys(r) if not k.get("last_used") and (ctx.age_days(k.get("created")) or 0) > 7]
    if never:
        return {"details": "Never used: " + ", ".join(never)}


@rule("IAM_USER_MULTIPLE_KEYS", "User has two active access keys", "security", "low", ["AWS::IAM::User"],
      "Keep at most one active key per user (only overlap briefly during rotation).", [CIS])
def multiple_keys(r, ctx):
    keys = _active_keys(r)
    if len(keys) > 1:
        return {"details": "Active keys: " + ", ".join(k["id"] for k in keys)}


@rule("IAM_USER_ADMIN", "IAM user has administrator access", "security", "medium", ["AWS::IAM::User"],
      "Grant admin through SSO permission sets or assumable roles, not long-lived users.", [CIS])
def user_admin(r, ctx):
    via = r["config"].get("admin_via") or []
    if via:
        cfg = r["config"]
        exposed = (cfg.get("console_access") and not cfg.get("mfa_active")) or bool(_active_keys(r))
        return {"severity": "high" if exposed else "medium",
                "details": "Admin via " + ", ".join(via) + ("; has long-lived credentials" if exposed else "")}


@rule("IAM_USER_DIRECT_POLICIES", "Policies attached directly to user", "governance", "low", ["AWS::IAM::User"],
      "Attach permissions to groups or roles instead of individual users.", [CIS])
def direct_policies(r, ctx):
    cfg = r["config"]
    names = (cfg.get("attached_policies") or []) + [f"{p} (inline)" for p in cfg.get("inline_policies") or []]
    if names:
        return {"details": ", ".join(names[:10])}


@rule("IAM_ROLE_PUBLIC_TRUST", "Role can be assumed by anyone", "security", "critical", ["AWS::IAM::Role"],
      "Restrict the trust policy to specific principals and add conditions (ExternalId, PrincipalOrgID).", [FSBP])
def role_public(r, ctx):
    if r["config"].get("trust_wildcard_unconditioned"):
        return {"details": "Trust policy allows Principal '*' without conditions."}


@rule("IAM_ROLE_OIDC_UNRESTRICTED", "OIDC role assumable by any subject", "security", "critical", ["AWS::IAM::Role"],
      "Add a condition on the provider's ':sub' claim (e.g. token.actions.githubusercontent.com:sub = repo:org/repo:ref:refs/heads/main).")
def role_oidc(r, ctx):
    providers = r["config"].get("oidc_unrestricted") or []
    if providers:
        return {"details": "No subject condition for " + ", ".join(providers)
                + " - any repository or workload on that provider can assume this role."}


@rule("IAM_ROLE_EXTERNAL_TRUST", "Role trusted by an account outside your organization", "security", "medium", ["AWS::IAM::Role"],
      "Confirm the external account is a known vendor; remove the trust if not, and require sts:ExternalId.", [FSBP])
def role_external(r, ctx):
    cfg = r["config"]
    external = cfg.get("external_accounts") or []
    if external:
        return {"severity": "high" if cfg.get("admin_via") else "medium",
                "details": "Trusts " + ", ".join(external) + ("; role has admin access" if cfg.get("admin_via") else "")}


@rule("IAM_ROLE_NO_EXTERNAL_ID", "Third-party role without ExternalId", "security", "medium", ["AWS::IAM::Role"],
      "Require sts:ExternalId (or aws:PrincipalOrgID) in the trust policy to prevent confused-deputy access.")
def role_no_external_id(r, ctx):
    cfg = r["config"]
    missing = [a for a in cfg.get("cross_account_no_external_id") or [] if a in (cfg.get("external_accounts") or [])]
    if missing:
        return {"details": "Unconditioned trust for " + ", ".join(missing)}


@rule("IAM_ROLE_UNUSED", "Role not used recently", "security", "low", ["AWS::IAM::Role"],
      "Delete roles nobody uses; unused permissions are pure attack surface.", [CIS])
def role_unused(r, ctx):
    cfg = r["config"]
    if "unused" in (cfg.get("flags") or []):
        days = cfg.get("days_since_used")
        when = f"last used {days} days ago" if days is not None else "never used"
        return {"severity": "medium" if cfg.get("admin_via") else "low", "details": when.capitalize()}


@rule("SSO_USER_ADMIN", "SSO user with administrator access", "security", "info", ["AWS::SSO::User"],
      "Review admin assignments regularly; prefer just-in-time elevation over standing admin.")
def sso_admin(r, ctx):
    accts = r["config"].get("admin_accounts") or []
    if accts:
        return {"details": f"Admin in {len(accts)} account(s): " + ", ".join(accts[:10])}


@rule("SSO_DIRECT_ASSIGNMENT", "Permission set assigned directly to a user", "governance", "low", ["AWS::SSO::User"],
      "Assign permission sets to groups (synced from your IdP) so access follows joiner/mover/leaver.")
def sso_direct(r, ctx):
    n = r["config"].get("direct_assignments") or 0
    if n:
        return {"details": f"{n} direct assignment(s)"}


@rule("SSO_LONG_SESSION", "Permission set session longer than 8 hours", "security", "low", ["AWS::SSO::PermissionSet"],
      "Keep session duration at 1-8 hours, shortest for admin permission sets.")
def sso_long_session(r, ctx):
    cfg = r["config"]
    if (cfg.get("session_hours") or 0) > 8:
        return {"severity": "medium" if cfg.get("is_admin") else "low", "details": f"Session duration {cfg.get('session_duration')}"}


# ------------------------------------------------------------------- network
def _open_ports(rules):
    hits = []
    for perm in rules:
        if not OPEN_CIDRS.intersection(perm.get("cidrs", [])):
            continue
        proto = str(perm.get("protocol"))
        if proto == "-1":
            hits.append(("all", None))
            continue
        lo, hi = perm.get("from_port"), perm.get("to_port")
        if lo is None or hi is None:
            continue
        if lo == 0 and hi >= 65535:
            hits.append(("all", None))
            continue
        for port in list(ADMIN_PORTS) + list(DATA_PORTS):
            if lo <= port <= hi:
                hits.append((port, ADMIN_PORTS.get(port) or DATA_PORTS.get(port)))
    return hits


@rule("SG_OPEN_ALL", "Security group open to the internet on all ports", "security", "critical", ["AWS::EC2::SecurityGroup"],
      "Replace 0.0.0.0/0 with specific CIDRs or security-group references.", [CIS, FSBP])
def sg_all(r, ctx):
    if any(p == "all" for p, _ in _open_ports(r["config"].get("ingress", []))):
        sev = "critical" if r["config"].get("in_use") else "medium"
        return {"severity": sev, "details": "Inbound traffic from 0.0.0.0/0 allowed on every port."}


@rule("SG_OPEN_ADMIN", "SSH/RDP open to the internet", "security", "high", ["AWS::EC2::SecurityGroup"],
      "Use SSM Session Manager or a VPN; remove 0.0.0.0/0 on 22/3389.", [CIS, FSBP])
def sg_admin(r, ctx):
    hits = [f"{name} ({p})" for p, name in _open_ports(r["config"].get("ingress", [])) if p in ADMIN_PORTS]
    if hits:
        sev = "high" if r["config"].get("in_use") else "low"
        return {"severity": sev, "details": "Open to the internet: " + ", ".join(sorted(set(hits)))}


@rule("SG_OPEN_DATABASE", "Database port open to the internet", "security", "high", ["AWS::EC2::SecurityGroup"],
      "Keep data stores in private subnets and allow only application security groups.", [FSBP])
def sg_db(r, ctx):
    hits = [f"{name} ({p})" for p, name in _open_ports(r["config"].get("ingress", [])) if p in DATA_PORTS]
    if hits:
        sev = "high" if r["config"].get("in_use") else "low"
        return {"severity": sev, "details": "Open to the internet: " + ", ".join(sorted(set(hits)))}


@rule("VPC_NO_FLOW_LOGS", "VPC flow logs disabled", "security", "low", ["AWS::EC2::VPC"],
      "Enable VPC flow logs to CloudWatch Logs or S3.", [CIS, FSBP])
def flow_logs(r, ctx):
    cfg = r["config"]
    if not cfg.get("flow_logs_enabled") and not cfg.get("is_default"):
        return {"details": "No network traffic logging for incident response."}


# ----------------------------------------------------------------- compute
@rule("EC2_IMDSV1", "Instance allows IMDSv1", "security", "medium", ["AWS::EC2::Instance"],
      "Set HttpTokens=required (IMDSv2) on the instance and in launch templates.", [CIS, FSBP])
def imdsv1(r, ctx):
    if r.get("state") == "running" and not r["config"].get("imds_v2_required"):
        return {"details": "Instance metadata is reachable without a session token (SSRF risk)."}


@rule("EBS_UNENCRYPTED", "EBS volume not encrypted", "security", "medium", ["AWS::EC2::Volume"],
      "Snapshot, copy with encryption, and replace the volume; enable encryption by default.", [CIS, FSBP])
def ebs_unencrypted(r, ctx):
    if not r["config"].get("encrypted"):
        return {"details": f"{r['config'].get('size_gb')} GiB volume stored unencrypted."}


@rule("LAMBDA_DEPRECATED_RUNTIME", "Lambda on a deprecated runtime", "security", "medium", ["AWS::Lambda::Function"],
      "Upgrade to a supported runtime; deprecated runtimes get no security patches.", [FSBP])
def lambda_runtime(r, ctx):
    runtime = r["config"].get("runtime")
    if runtime in DEPRECATED_RUNTIMES:
        return {"details": f"Runtime {runtime} is deprecated."}


@rule("EKS_PUBLIC_ENDPOINT", "EKS API endpoint open to the internet", "security", "medium", ["AWS::EKS::Cluster"],
      "Disable public endpoint access or restrict publicAccessCidrs.", [FSBP])
def eks_public(r, ctx):
    cfg = r["config"]
    if cfg.get("endpoint_public") and (not cfg.get("public_cidrs") or OPEN_CIDRS.intersection(cfg["public_cidrs"])):
        return {"details": "Kubernetes API reachable from 0.0.0.0/0."}


# -------------------------------------------------------------------- data
@rule("S3_PUBLIC_BUCKET", "S3 bucket is public", "security", "critical", ["AWS::S3::Bucket"],
      "Turn on Block Public Access; serve public content through CloudFront with OAC.", [CIS, FSBP])
def s3_public(r, ctx):
    cfg = r["config"]
    if cfg.get("is_public"):
        via = [v for v, on in (("bucket policy", cfg.get("policy_public")), ("ACL", cfg.get("acl_public"))) if on]
        return {"details": "Publicly readable via " + " and ".join(via) + "."}


@rule("S3_NO_BPA", "S3 bucket without Block Public Access", "security", "low", ["AWS::S3::Bucket"],
      "Enable all four Block Public Access settings on the bucket.", [FSBP])
def s3_bpa(r, ctx):
    cfg = r["config"]
    if not cfg.get("public_access_block") and not cfg.get("is_public") and r.get("state") != "unreadable":
        return {"details": "Nothing prevents this bucket from becoming public."}


@rule("S3_VERSIONING_OFF", "S3 versioning disabled", "security", "low", ["AWS::S3::Bucket"],
      "Enable versioning (and a lifecycle rule for noncurrent versions) for ransomware recovery.", [FSBP])
def s3_versioning(r, ctx):
    if r["config"].get("versioning") not in ("Enabled",) and r.get("state") != "unreadable":
        return {"details": "Deleted or overwritten objects cannot be recovered."}


@rule("RDS_PUBLIC", "RDS instance publicly accessible", "security", "high", ["AWS::RDS::DBInstance"],
      "Set PubliclyAccessible=false and place the instance in private subnets.", [FSBP])
def rds_public(r, ctx):
    if r["config"].get("publicly_accessible"):
        return {"details": "Database has a public endpoint."}


@rule("RDS_UNENCRYPTED", "RDS storage not encrypted", "security", "high", ["AWS::RDS::DBInstance"],
      "Restore from an encrypted snapshot copy to enable encryption at rest.", [CIS, FSBP])
def rds_unencrypted(r, ctx):
    if not r["config"].get("encrypted"):
        return {"details": "Data at rest is not encrypted."}


@rule("RDS_NO_BACKUPS", "RDS automated backups disabled", "security", "medium", ["AWS::RDS::DBInstance"],
      "Set a backup retention period of at least 7 days.", [FSBP])
def rds_backups(r, ctx):
    if not r["config"].get("cluster_id") and (r["config"].get("backup_retention_days") or 0) == 0:
        return {"details": "No point-in-time recovery possible."}


@rule("DYNAMODB_NO_PITR", "DynamoDB point-in-time recovery off", "security", "low", ["AWS::DynamoDB::Table"],
      "Enable PITR on tables holding business data.", [FSBP])
def ddb_pitr(r, ctx):
    if r["config"].get("pitr_enabled") is False:
        return {"details": "Table cannot be restored to an earlier point in time."}
