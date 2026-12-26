"""Account-wide collectors: IAM, S3, CloudTrail, account settings."""
from __future__ import annotations

import csv
import json
import datetime as dt
import io
import re
import time
from typing import Dict, Iterable, List, Optional, Tuple

from botocore.exceptions import ClientError

from .base import GLOBAL, ScanContext, collector, make_resource, paginate, tags_to_dict


def _parse_ts(value: Optional[str]):
    if not value or value in ("N/A", "not_supported", "no_information"):
        return None
    try:
        return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _credential_report(iam) -> Dict[str, dict]:
    for _ in range(15):
        state = iam.generate_credential_report().get("State")
        if state == "COMPLETE":
            break
        time.sleep(2)
    content = iam.get_credential_report()["Content"]
    if isinstance(content, bytes):
        content = content.decode("utf-8")
    return {row["user"]: row for row in csv.DictReader(io.StringIO(content))}


def _bool(value: Optional[str]) -> bool:
    return str(value).lower() == "true"


def collect_iam_users(ctx: ScanContext, report: Optional[dict] = None) -> Iterable[dict]:
    """Every IAM user of the account. Also called on its own by IAM audits, which need fresh users but not roles."""
    iam = ctx.client("iam")
    report = _credential_report(iam) if report is None else report
    group_cache: Dict[str, dict] = {}
    policy_cache: Dict[str, Optional[bool]] = {}
    for user in paginate(iam, "list_users", "Users"):
        yield _iam_user(ctx, iam, user, report.get(user["UserName"], {}), group_cache, policy_cache)


@collector("iam", GLOBAL, ["AWS::IAM::User", "AWS::IAM::Role", "AWS::Account::Settings"])
def collect_iam(ctx: ScanContext) -> Iterable[dict]:
    iam = ctx.client("iam")
    report = _credential_report(iam)
    yield from collect_iam_users(ctx, report)

    for role in paginate(iam, "list_roles", "Roles"):
        if role.get("Path", "").startswith("/aws-service-role/"):
            continue
        yield _iam_role(ctx, iam, role)

    summary = iam.get_account_summary().get("SummaryMap", {})
    try:
        policy = iam.get_account_password_policy().get("PasswordPolicy", {})
    except ClientError:
        policy = None
    root = report.get("<root_account>", {})
    aliases = iam.list_account_aliases().get("AccountAliases", [])

    cloudtrail_logging = False
    trails = []
    try:
        ct = ctx.client("cloudtrail")
        for trail in ct.describe_trails(includeShadowTrails=True).get("trailList", []):
            try:
                logging_on = ct.get_trail_status(Name=trail["TrailARN"]).get("IsLogging", False)
            except ClientError:
                logging_on = None
            trails.append(trail.get("Name"))
            if trail.get("IsMultiRegionTrail") and logging_on:
                cloudtrail_logging = True
    except ClientError:
        cloudtrail_logging = None

    s3_account_pab = None
    try:
        pab = ctx.client("s3control").get_public_access_block(AccountId=ctx.account_id)
        conf = pab.get("PublicAccessBlockConfiguration", {})
        s3_account_pab = all(conf.get(k) for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"))
    except ClientError:
        s3_account_pab = False

    yield make_resource(
        ctx,
        "AWS::Account::Settings",
        ctx.account_id,
        service="account",
        region=GLOBAL,
        name=aliases[0] if aliases else f"Account {ctx.account_id}",
        config={
            "root_mfa_enabled": bool(summary.get("AccountMFAEnabled")) or _bool(root.get("mfa_active")),
            "root_access_keys_present": bool(summary.get("AccountAccessKeysPresent"))
            or _bool(root.get("access_key_1_active"))
            or _bool(root.get("access_key_2_active")),
            "root_password_last_used": _parse_ts(root.get("password_last_used")),
            "password_policy": policy,
            "cloudtrail_multi_region_logging": cloudtrail_logging,
            "cloudtrail_trails": trails,
            "s3_account_public_access_block": s3_account_pab,
            "iam_users": summary.get("Users"),
            "iam_roles": summary.get("Roles"),
        },
    )


def _s3_call(fn, missing_codes, default=None, **kwargs):
    try:
        return fn(**kwargs)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") in missing_codes:
            return default
        raise


@collector("s3_buckets", GLOBAL, ["AWS::S3::Bucket"])
def collect_s3(ctx: ScanContext) -> Iterable[dict]:
    s3 = ctx.client("s3")
    for bucket in s3.list_buckets().get("Buckets", []):
        name = bucket["Name"]
        try:
            region = s3.get_bucket_location(Bucket=name).get("LocationConstraint") or "us-east-1"
            if region == "EU":
                region = "eu-west-1"
            client = ctx.client("s3", region)
            pab = _s3_call(client.get_public_access_block, {"NoSuchPublicAccessBlockConfiguration"}, {}, Bucket=name)
            pab_conf = (pab or {}).get("PublicAccessBlockConfiguration", {})
            policy_status = _s3_call(client.get_bucket_policy_status, {"NoSuchBucketPolicy"}, {}, Bucket=name)
            acl = client.get_bucket_acl(Bucket=name)
            public_acl = any(
                g.get("Grantee", {}).get("URI", "").endswith(("/AllUsers", "/AuthenticatedUsers"))
                for g in acl.get("Grants", [])
            )
            versioning = client.get_bucket_versioning(Bucket=name).get("Status", "Disabled")
            enc = _s3_call(
                client.get_bucket_encryption, {"ServerSideEncryptionConfigurationNotFoundError"}, None, Bucket=name
            )
            enc_alg = None
            if enc:
                rules = enc.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
                if rules:
                    enc_alg = rules[0].get("ApplyServerSideEncryptionByDefault", {}).get("SSEAlgorithm")
            tagging = _s3_call(client.get_bucket_tagging, {"NoSuchTagSet"}, {}, Bucket=name)
            lifecycle = _s3_call(
                client.get_bucket_lifecycle_configuration, {"NoSuchLifecycleConfiguration"}, None, Bucket=name
            )
            logging_conf = client.get_bucket_logging(Bucket=name).get("LoggingEnabled")
        except ClientError as exc:
            yield make_resource(
                ctx, "AWS::S3::Bucket", name, service="s3", region="unknown", arn=f"arn:aws:s3:::{name}",
                created_at=bucket.get("CreationDate"), state="unreadable",
                config={"error": exc.response.get("Error", {}).get("Code")},
            )
            continue
        pab_all = all(pab_conf.get(k) for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"))
        policy_public = bool((policy_status or {}).get("PolicyStatus", {}).get("IsPublic"))
        yield make_resource(
            ctx,
            "AWS::S3::Bucket",
            name,
            service="s3",
            region=region,
            arn=f"arn:aws:s3:::{name}",
            tags=tags_to_dict((tagging or {}).get("TagSet")),
            state="active",
            created_at=bucket.get("CreationDate"),
            config={
                "public_access_block": pab_all,
                "policy_public": policy_public,
                "acl_public": public_acl,
                "is_public": (policy_public or public_acl) and not pab_all,
                "versioning": versioning,
                "encryption": enc_alg or "SSE-S3 (default)",
                "lifecycle_rules": len((lifecycle or {}).get("Rules", [])),
                "access_logging": bool(logging_conf),
            },
        )


ADMIN_POLICIES = {"AdministratorAccess"}
PRIVILEGED_POLICIES = {"AdministratorAccess", "PowerUserAccess", "IAMFullAccess", "AWSOrganizationsFullAccess",
                       "AmazonS3FullAccess", "AmazonEC2FullAccess", "SecretsManagerReadWrite", "AWSKeyManagementServicePowerUser"}


def _statements(doc) -> list:
    if not isinstance(doc, dict):
        return []
    stmts = doc.get("Statement", [])
    return stmts if isinstance(stmts, list) else [stmts]


def _is_admin_document(doc) -> bool:
    """Allow * on * (or iam:* on *) without conditions = effectively admin."""
    for stmt in _statements(doc):
        if stmt.get("Effect") != "Allow" or stmt.get("Condition"):
            continue
        actions = stmt.get("Action", [])
        actions = actions if isinstance(actions, list) else [actions]
        resources = stmt.get("Resource", [])
        resources = resources if isinstance(resources, list) else [resources]
        if "*" in resources and any(a in ("*", "iam:*") for a in actions):
            return True
    return False


def _inline_admin(iam, kind: str, name: str) -> List[str]:
    """Names of inline policies on a user/group that grant admin-equivalent access."""
    list_op, get_op, key = {
        "user": ("list_user_policies", "get_user_policy", "UserName"),
        "group": ("list_group_policies", "get_group_policy", "GroupName"),
        "role": ("list_role_policies", "get_role_policy", "RoleName"),
    }[kind]
    found = []
    for pname in paginate(iam, list_op, "PolicyNames", **{key: name}):
        try:
            doc = getattr(iam, get_op)(**{key: name, "PolicyName": pname}).get("PolicyDocument")
            if _is_admin_document(doc):
                found.append(pname)
        except ClientError:
            continue
    return found


def _custom_admin(iam, attached: List[dict], cache: Dict[str, Optional[bool]]) -> Tuple[List[str], List[str]]:
    """(admin-equivalent, unreadable) names among attached customer-managed policies. AWS-managed ones go by name."""
    admin, unreadable = [], []
    for p in attached:
        arn = p["PolicyArn"]
        if ":iam::aws:policy/" in arn or p["PolicyName"] in ADMIN_POLICIES:
            continue
        if arn not in cache:
            try:
                version = iam.get_policy(PolicyArn=arn)["Policy"]["DefaultVersionId"]
                cache[arn] = _is_admin_document(iam.get_policy_version(PolicyArn=arn, VersionId=version)["PolicyVersion"]["Document"])
            except ClientError:
                cache[arn] = None
        if cache[arn] is None:
            unreadable.append(p["PolicyName"])
        elif cache[arn]:
            admin.append(p["PolicyName"])
    return admin, unreadable


def _group_info(iam, group: str, cache: Dict[str, dict], policy_cache: Dict[str, Optional[bool]]) -> dict:
    if group not in cache:
        try:
            policies = list(paginate(iam, "list_attached_group_policies", "AttachedPolicies", GroupName=group))
            attached = [p["PolicyName"] for p in policies]
            custom_admin, unreadable = _custom_admin(iam, policies, policy_cache)
            inline = list(paginate(iam, "list_group_policies", "PolicyNames", GroupName=group))
            cache[group] = {"attached": attached, "inline": inline, "inline_admin": _inline_admin(iam, "group", group),
                            "custom_admin": custom_admin, "unreadable": unreadable}
        except ClientError:
            cache[group] = {"attached": [], "inline": [], "inline_admin": [], "custom_admin": [], "unreadable": ["(group policies)"]}
    return cache[group]


def _mfa_type(serial: str) -> str:
    if ":u2f/" in serial:
        return "security-key"
    if ":mfa/" in serial:
        return "virtual"
    return "hardware"


def _iam_user(ctx: ScanContext, iam, user: dict, row: dict, group_cache: Dict[str, dict],
              policy_cache: Dict[str, Optional[bool]]) -> dict:
    uname = user["UserName"]
    try:
        detail = iam.get_user(UserName=uname)["User"]  # tags + permissions boundary
    except ClientError:
        detail = user
    policies = list(paginate(iam, "list_attached_user_policies", "AttachedPolicies", UserName=uname))
    attached = [p["PolicyName"] for p in policies]
    custom_admin, unreadable = _custom_admin(iam, policies, policy_cache)
    inline = list(paginate(iam, "list_user_policies", "PolicyNames", UserName=uname))
    inline_admin = _inline_admin(iam, "user", uname) if inline else []
    groups = [g["GroupName"] for g in paginate(iam, "list_groups_for_user", "Groups", UserName=uname)]

    admin_via: List[str] = [f"policy:{p}" for p in attached if p in ADMIN_POLICIES]
    admin_via += [f"policy:{p}" for p in custom_admin]
    admin_via += [f"inline:{p}" for p in inline_admin]
    privileged = sorted({p for p in attached if p in PRIVILEGED_POLICIES})
    for g in groups:
        info = _group_info(iam, g, group_cache, policy_cache)
        admin_via += [f"group:{g}/{p}" for p in info["attached"] if p in ADMIN_POLICIES]
        admin_via += [f"group:{g}/{p}" for p in info["custom_admin"]]
        admin_via += [f"group:{g}/inline:{p}" for p in info["inline_admin"]]
        unreadable += [f"group:{g}/{p}" for p in info["unreadable"]]
        privileged += [p for p in info["attached"] if p in PRIVILEGED_POLICIES and p not in privileged]

    mfa_devices = [{"serial": d["SerialNumber"], "type": _mfa_type(d["SerialNumber"]), "enabled_at": d.get("EnableDate")}
                   for d in paginate(iam, "list_mfa_devices", "MFADevices", UserName=uname)]

    keys = []
    for key in paginate(iam, "list_access_keys", "AccessKeyMetadata", UserName=uname):
        entry = {"id": key["AccessKeyId"], "status": key.get("Status"), "created": key.get("CreateDate"),
                 "last_used": None, "last_used_service": None, "last_used_region": None}
        try:
            used = iam.get_access_key_last_used(AccessKeyId=key["AccessKeyId"]).get("AccessKeyLastUsed", {})
            entry.update(last_used=used.get("LastUsedDate"),
                         last_used_service=None if used.get("ServiceName") in (None, "N/A") else used.get("ServiceName"),
                         last_used_region=None if used.get("Region") in (None, "N/A") else used.get("Region"))
        except ClientError:
            pass
        keys.append(entry)

    certs = sum(1 for n in ("1", "2") if _bool(row.get(f"cert_{n}_active")))
    return make_resource(
        ctx,
        "AWS::IAM::User",
        uname,
        service="iam",
        region=GLOBAL,
        arn=user["Arn"],
        tags=tags_to_dict(detail.get("Tags")),
        state="active",
        created_at=user.get("CreateDate"),
        config={
            "user_id": user.get("UserId"),
            "path": user.get("Path"),
            "console_access": _bool(row.get("password_enabled")) if row else None,
            "password_last_used": _parse_ts(row.get("password_last_used")) or user.get("PasswordLastUsed"),
            "password_last_changed": _parse_ts(row.get("password_last_changed")),
            "mfa_active": bool(mfa_devices) or _bool(row.get("mfa_active")),
            "mfa_devices": mfa_devices,
            "access_keys": keys,
            "signing_certificates": certs,
            "groups": groups,
            "attached_policies": attached,
            "inline_policies": inline,
            "admin_via": admin_via,
            "privileged_policies": privileged,
            "unreadable_policies": unreadable,
            "permissions_boundary": (detail.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn"),
        },
    )


# ------------------------------------------------------------------ IAM roles
def _listify(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _principal_account(value: str) -> Optional[str]:
    if value.isdigit() and len(value) == 12:
        return value
    parts = value.split(":")
    if len(parts) > 4 and parts[4].isdigit():
        return parts[4]
    return None


def analyze_trust(doc, account_id: str) -> List[dict]:
    """Break a role trust policy into who-can-assume entries.

    kind: service | same_account | cross_account | wildcard | oidc | saml
    """
    if isinstance(doc, str):
        try:
            doc = json.loads(doc)
        except ValueError:
            return []
    entries: List[dict] = []
    for stmt in _statements(doc):
        if stmt.get("Effect") != "Allow":
            continue
        cond = stmt.get("Condition") or {}
        cond_keys = sorted({k.lower() for op in cond.values() if isinstance(op, dict) for k in op})
        principal = stmt.get("Principal")
        items = [("AWS", "*")] if principal == "*" else [
            (kind, v) for kind, vals in (principal.items() if isinstance(principal, dict) else []) for v in _listify(vals)]
        for kind, value in items:
            entry = {"principal": value, "conditions": cond_keys, "external_id": "sts:externalid" in cond_keys,
                     "actions": _listify(stmt.get("Action"))}
            if kind == "Service":
                entry["kind"] = "service"
            elif kind == "Federated":
                if "saml-provider" in value:
                    entry["kind"] = "saml"
                else:
                    provider = value.split("oidc-provider/")[-1]
                    entry.update(kind="oidc", provider=provider,
                                 subject_restricted=any(k.endswith(":sub") for k in cond_keys))
            elif value == "*":
                entry.update(kind="wildcard", restricted=bool(cond_keys))
            else:
                acct = _principal_account(str(value))
                entry.update(kind="same_account" if acct == account_id else "cross_account", account_id=acct)
            entries.append(entry)
    return entries


def _role_kind(path: str, trust: List[dict]) -> str:
    kinds = {t["kind"] for t in trust}
    if path.startswith("/aws-reserved/sso.amazonaws.com/"):
        return "sso"
    if kinds & {"oidc", "saml"}:
        return "federated"
    if kinds & {"cross_account", "wildcard"}:
        return "cross_account"
    if kinds and kinds <= {"service"}:
        return "service"
    return "internal"


def _iam_role(ctx: ScanContext, iam, role: dict) -> dict:
    rname = role["RoleName"]
    try:
        detail = iam.get_role(RoleName=rname)["Role"]  # RoleLastUsed, tags, boundary
    except ClientError:
        detail = role
    trust = analyze_trust(detail.get("AssumeRolePolicyDocument") or role.get("AssumeRolePolicyDocument") or {}, ctx.account_id)
    attached = [p["PolicyName"] for p in paginate(iam, "list_attached_role_policies", "AttachedPolicies", RoleName=rname)]
    inline = list(paginate(iam, "list_role_policies", "PolicyNames", RoleName=rname))
    admin_via = [f"policy:{p}" for p in attached if p in ADMIN_POLICIES]
    admin_via += [f"inline:{p}" for p in (_inline_admin(iam, "role", rname) if inline else [])]
    last_used = detail.get("RoleLastUsed") or {}
    path = role.get("Path") or "/"
    return make_resource(
        ctx,
        "AWS::IAM::Role",
        rname,
        service="iam",
        region=GLOBAL,
        arn=role["Arn"],
        tags=tags_to_dict(detail.get("Tags")),
        state="active",
        created_at=role.get("CreateDate"),
        config={
            "path": path,
            "description": detail.get("Description"),
            "role_kind": _role_kind(path, trust),
            "trust": trust[:40],
            "trusted_principals": [t["principal"] for t in trust][:50],
            "trusted_services": sorted({t["principal"] for t in trust if t["kind"] == "service"}),
            "trusted_accounts": sorted({t["account_id"] for t in trust if t["kind"] == "cross_account" and t.get("account_id")}),
            "federated_providers": sorted({t.get("provider") or t["principal"] for t in trust if t["kind"] in ("oidc", "saml")}),
            "trust_wildcard_unconditioned": any(t["kind"] == "wildcard" and not t["restricted"] for t in trust),
            "oidc_unrestricted": sorted({t["provider"] for t in trust if t["kind"] == "oidc" and not t["subject_restricted"]}),
            "cross_account_no_external_id": sorted({t["account_id"] for t in trust
                                                    if t["kind"] == "cross_account" and t.get("account_id") and not t["conditions"]}),
            "last_used": last_used.get("LastUsedDate"),
            "last_used_region": last_used.get("Region"),
            "attached_policies": attached,
            "inline_policies": inline,
            "admin_via": admin_via,
            "privileged_policies": sorted({p for p in attached if p in PRIVILEGED_POLICIES}),
            "permissions_boundary": (detail.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn"),
            "max_session_s": role.get("MaxSessionDuration"),
        },
    )


# ------------------------------------------------- IAM Identity Center (SSO)
SSO_TYPES = ["AWS::SSO::User", "AWS::SSO::Group", "AWS::SSO::PermissionSet"]


def _find_sso_instance(ctx: ScanContext):
    """Identity Center lives in one home region; find it (SSO_REGION overrides the search)."""
    from ..config import get_settings

    preferred = get_settings().sso_region
    if preferred:
        regions = [preferred]
    else:
        try:
            regions = sorted(r["RegionName"] for r in ctx.client("ec2", "us-east-1").describe_regions()["Regions"])
        except ClientError:
            regions = ["us-east-1"]
        regions.sort(key=lambda r: r != "us-east-1")
    for region in regions:
        try:
            instances = ctx.client("sso-admin", region).list_instances().get("Instances", [])
        except ClientError:
            continue
        except Exception:  # endpoint not available in this partition/region
            continue
        if instances:
            return instances[0], region
    return None, None


def _duration_hours(iso_duration: Optional[str]) -> Optional[float]:
    m = re.fullmatch(r"PT(?:(\d+)H)?(?:(\d+)M)?", iso_duration or "")
    if not m:
        return None
    return int(m.group(1) or 0) + int(m.group(2) or 0) / 60


def _safe(fn, default=None, **kwargs):
    """Optional enrichment call: never let it fail the whole collector."""
    try:
        return fn(**kwargs)
    except Exception:  # ClientError, unsupported API, moto NotImplementedError
        return default


@collector("identity_center", GLOBAL, SSO_TYPES)
def collect_identity_center(ctx: ScanContext) -> Iterable[dict]:
    inst, home = _find_sso_instance(ctx)
    if not inst:
        return
    sso, ids = ctx.client("sso-admin", home), ctx.client("identitystore", home)
    arn, store = inst["InstanceArn"], inst["IdentityStoreId"]
    org_instance = inst.get("OwnerAccountId") in (None, ctx.account_id)
    if not org_instance:
        # Member accounts can see the Organization's instance in ListInstances, but only the management
        # account and a delegated administrator can read it. Anywhere else this collector has nothing to do:
        # the management account's scan covers Identity Center.
        try:
            sso.list_permission_sets(InstanceArn=arn, MaxResults=1)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") in ("AccessDeniedException", "AccessDenied", "UnauthorizedException"):
                return
            raise

    psets: Dict[str, dict] = {}
    for ps_arn in paginate(sso, "list_permission_sets", "PermissionSets", InstanceArn=arn):
        d = sso.describe_permission_set(InstanceArn=arn, PermissionSetArn=ps_arn)["PermissionSet"]
        managed = [p["Name"] for p in paginate(sso, "list_managed_policies_in_permission_set", "AttachedManagedPolicies",
                                                InstanceArn=arn, PermissionSetArn=ps_arn)]
        customer = [p["Name"] for p in (_safe(sso.list_customer_managed_policy_references_in_permission_set, {},
                                                InstanceArn=arn, PermissionSetArn=ps_arn) or {}).get("CustomerManagedPolicyReferences", [])]
        inline_raw = (_safe(sso.get_inline_policy_for_permission_set, {}, InstanceArn=arn, PermissionSetArn=ps_arn) or {}).get("InlinePolicy")
        try:
            inline_doc = json.loads(inline_raw) if inline_raw else None
        except ValueError:
            inline_doc = None
        tags = (_safe(sso.list_tags_for_resource, {}, InstanceArn=arn, ResourceArn=ps_arn) or {}).get("Tags")
        admin_via = [f"policy:{p}" for p in managed if p in ADMIN_POLICIES] + (["inline"] if _is_admin_document(inline_doc) else [])
        psets[ps_arn] = {
            "name": d.get("Name"), "description": d.get("Description"), "created": d.get("CreatedDate"),
            "session_duration": d.get("SessionDuration"), "session_hours": _duration_hours(d.get("SessionDuration")),
            "managed_policies": managed, "customer_policies": customer, "has_inline": bool(inline_raw),
            "admin_via": admin_via, "is_admin": bool(admin_via),
            "privileged_policies": sorted({p for p in managed if p in PRIVILEGED_POLICIES}),
            "tags": tags_to_dict(tags), "assignments": [],
        }

    groups = {g["GroupId"]: g for g in paginate(ids, "list_groups", "Groups", IdentityStoreId=store)}
    members: Dict[str, List[str]] = {}
    group_members: Dict[str, List[str]] = {}
    for gid in groups:
        for m in paginate(ids, "list_group_memberships", "GroupMemberships", IdentityStoreId=store, GroupId=gid):
            uid = (m.get("MemberId") or {}).get("UserId")
            if uid:
                members.setdefault(uid, []).append(gid)
                group_members.setdefault(gid, []).append(uid)

    def assignments_for(pid: str, ptype: str) -> List[dict]:
        if not org_instance:
            return []
        out = []
        try:
            for a in paginate(sso, "list_account_assignments_for_principal", "AccountAssignments",
                              InstanceArn=arn, PrincipalId=pid, PrincipalType=ptype):
                ps = psets.get(a.get("PermissionSetArn"), {})
                out.append({"account_id": a.get("AccountId"), "permission_set_arn": a.get("PermissionSetArn"),
                            "permission_set": ps.get("name"), "is_admin": ps.get("is_admin", False)})
        except ClientError:
            pass
        return out

    group_assign = {gid: assignments_for(gid, "GROUP") for gid in groups}
    for gid, assigned in group_assign.items():
        for a in assigned:
            if a["permission_set_arn"] in psets:
                psets[a["permission_set_arn"]]["assignments"].append({"account_id": a["account_id"], "principal": groups[gid].get("DisplayName"), "type": "GROUP"})

    for user in paginate(ids, "list_users", "Users", IdentityStoreId=store):
        uid = user["UserId"]
        direct = assignments_for(uid, "USER")
        for a in direct:
            if a["permission_set_arn"] in psets:
                psets[a["permission_set_arn"]]["assignments"].append({"account_id": a["account_id"], "principal": user.get("UserName"), "type": "USER"})
        access = [dict(a, via="direct") for a in direct]
        for gid in members.get(uid, []):
            access += [dict(a, via=f"group:{groups[gid].get('DisplayName')}") for a in group_assign.get(gid, [])]
        emails = user.get("Emails") or []
        email = next((e.get("Value") for e in emails if e.get("Primary")), emails[0].get("Value") if emails else None)
        admin_accounts = sorted({a["account_id"] for a in access if a["is_admin"]})
        privileged = sorted({p for a in access for p in psets.get(a["permission_set_arn"], {}).get("privileged_policies", [])})
        flags = []
        if admin_accounts:
            flags.append("admin")
        elif privileged:
            flags.append("privileged")
        if direct:
            flags.append("direct_assignment")
        if org_instance and not access:
            flags.append("no_access")
        if not user.get("ExternalIds"):
            flags.append("local_user")
        yield make_resource(
            ctx, "AWS::SSO::User", uid, service="sso", region=home, name=user.get("UserName"), state="active",
            config={
                "user_id": uid, "user_name": user.get("UserName"), "display_name": user.get("DisplayName"),
                "email": email, "identity_store_id": store, "instance_arn": arn,
                "source": "external_idp" if user.get("ExternalIds") else "identity_center",
                "groups": sorted(groups[g].get("DisplayName") for g in members.get(uid, []) if g in groups),
                "assignments": access[:500],
                "accounts": sorted({a["account_id"] for a in access}),
                "permission_sets": sorted({a["permission_set"] for a in access if a.get("permission_set")}),
                "admin_accounts": admin_accounts, "is_admin": bool(admin_accounts), "privileged_policies": privileged,
                "direct_assignments": len(direct), "flags": flags,
            },
        )

    for gid, g in groups.items():
        assigned = group_assign.get(gid, [])
        yield make_resource(
            ctx, "AWS::SSO::Group", gid, service="sso", region=home, name=g.get("DisplayName"), state="active",
            config={"group_id": gid, "description": g.get("Description"), "identity_store_id": store,
                    "members": len(group_members.get(gid, [])), "assignments": assigned[:500],
                    "accounts": sorted({a["account_id"] for a in assigned}),
                    "permission_sets": sorted({a["permission_set"] for a in assigned if a.get("permission_set")}),
                    "is_admin": any(a["is_admin"] for a in assigned)},
        )

    for ps_arn, ps in psets.items():
        flags = []
        if ps["is_admin"]:
            flags.append("admin")
        if (ps["session_hours"] or 0) > 8:
            flags.append("long_session")
        if org_instance and not ps["assignments"]:
            flags.append("unassigned")
        yield make_resource(
            ctx, "AWS::SSO::PermissionSet", ps_arn.rsplit("/", 1)[-1], service="sso", region=home, arn=ps_arn,
            name=ps["name"], tags=ps.pop("tags"), state="active", created_at=ps.pop("created"),
            config={**ps, "accounts": sorted({a["account_id"] for a in ps["assignments"]}), "flags": flags},
        )
