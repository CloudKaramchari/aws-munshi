"""Internet-facing asset inventory (external attack surface).

Built at read time from the latest scan, so it is always consistent with the inventory:

  * AWS resources reachable from the internet: EC2 with a public IP, Elastic IPs,
    internet-facing load balancers, publicly accessible RDS, public EKS endpoints,
    CloudFront, API Gateway (non-private) and its custom domains, public S3 buckets.
  * Public Route 53 records are matched to those assets (A/AAAA by IP, CNAME/alias by
    host name, following CNAME chains). Records pointing anywhere else become their own
    "DNS name" assets: on-premises, a SaaS vendor, or a dangling record.
  * Assets Munshi cannot see (on-premises firewalls, VPN concentrators, colo servers) are
    added by hand and stored in `external_assets`.

Business context (purpose, owner, support team, criticality, lifecycle) comes from tags
and can be overridden per asset in the dashboard (`asset_meta`).
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import re
import secrets
from typing import Any, Dict, Iterable, List, Optional

from . import db as dbmod
from .collectors.edge import norm_host

META = "asset_meta"
MANUAL = "external_assets"

ASSET_TYPES = ["Server", "Network/security device", "Application", "API", "Cloud resource", "Domain", "Other"]
CRITICALITY = ["Critical", "High", "Medium", "Low"]
LIFECYCLE = ["Active", "Inactive", "Planned", "Planned for decommissioning", "Decommissioned"]
BUSINESS_FIELDS = ("purpose", "owner", "support_team", "criticality", "lifecycle", "notes")
MANUAL_FIELDS = BUSINESS_FIELDS + ("name", "asset_type", "kind", "public_ips", "fqdns", "ports", "technology", "hosting",
                                   "patch_status", "tls_expiry", "tls_issuer")

TAG_KEYS = {
    "owner": ["Owner", "owner", "BusinessOwner", "SystemOwner", "business-owner"],
    "support_team": ["SupportTeam", "Support", "Team", "team", "Vendor", "ManagedBy", "support-team"],
    "purpose": ["Purpose", "purpose", "Application", "Service", "App", "Description"],
    "criticality": ["Criticality", "criticality", "BusinessCriticality", "Tier", "tier"],
    "lifecycle": ["Lifecycle", "lifecycle", "Status"],
}
_CRIT_ALIASES = {
    "Critical": {"critical", "crit", "tier0", "tier-0", "tier 0", "p0", "mission-critical", "mission critical"},
    "High": {"high", "tier1", "tier-1", "tier 1", "p1"},
    "Medium": {"medium", "med", "moderate", "tier2", "tier-2", "tier 2", "p2"},
    "Low": {"low", "tier3", "tier-3", "tier 3", "p3"},
}

WORLD = {"0.0.0.0/0", "::/0"}
PORT_NAMES = {
    20: "FTP data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 135: "MS RPC",
    139: "NetBIOS", 143: "IMAP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "SMTP submission",
    636: "LDAPS", 993: "IMAPS", 995: "POP3S", 1433: "SQL Server", 1521: "Oracle", 2049: "NFS", 2375: "Docker API",
    2379: "etcd", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5601: "Kibana", 5900: "VNC", 6379: "Redis",
    6443: "Kubernetes API", 8080: "HTTP alt", 8443: "HTTPS alt", 9200: "Elasticsearch", 11211: "Memcached",
    27017: "MongoDB",
}
ADMIN_PORTS = {22, 23, 3389, 5900, 2375, 6443, 135, 139, 445}
DATA_PORTS = {1433, 1521, 2049, 2379, 3306, 5432, 5601, 6379, 9200, 11211, 27017}
CERT_WARN_DAYS = 30

AWS_TYPES = [
    "AWS::EC2::Instance", "AWS::EC2::EIP", "AWS::EC2::SecurityGroup", "AWS::ElasticLoadBalancingV2::LoadBalancer",
    "AWS::RDS::DBInstance", "AWS::EKS::Cluster", "AWS::CloudFront::Distribution", "AWS::ApiGateway::RestApi",
    "AWS::ApiGatewayV2::Api", "AWS::ApiGateway::DomainName", "AWS::S3::Bucket", "AWS::ACM::Certificate",
    "AWS::Route53::RecordSet",
]


class ExposureError(ValueError):
    pass


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


# ------------------------------------------------------------------ helpers
def _aware(value: Any) -> Optional[dt.datetime]:
    if isinstance(value, str):
        try:
            value = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            try:
                value = dt.datetime.combine(dt.date.fromisoformat(value[:10]), dt.time(), dt.timezone.utc)
            except ValueError:
                return None
    if isinstance(value, dt.date) and not isinstance(value, dt.datetime):
        value = dt.datetime.combine(value, dt.time(), dt.timezone.utc)
    if isinstance(value, dt.datetime):
        return value if value.tzinfo else value.replace(tzinfo=dt.timezone.utc)
    return None


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def normalize_criticality(value: Optional[str]) -> Optional[str]:
    text = (value or "").strip().lower()
    for level, aliases in _CRIT_ALIASES.items():
        if text in aliases:
            return level
    return None


def _from_tags(tags: dict, field: str):
    for key in TAG_KEYS[field]:
        if tags.get(key):
            value = str(tags[key]).strip()
            if field == "criticality":
                level = normalize_criticality(value)
                if level:
                    return level, f"tag:{key}"
                continue
            return value, f"tag:{key}"
    return None, None


def _port(port, protocol: str, source: str) -> dict:
    return {"port": str(port), "protocol": protocol, "service": PORT_NAMES.get(port, "") if isinstance(port, int) else "",
            "source": source}


def world_open_ports(sg_docs: Iterable[dict]) -> List[dict]:
    """Ingress rules open to 0.0.0.0/0 or ::/0, as port entries."""
    out, seen = [], set()
    for sg in sg_docs:
        for rule in (sg.get("config") or {}).get("ingress", []):
            if not WORLD & set(rule.get("cidrs") or []):
                continue
            proto = str(rule.get("protocol") or "-1")
            lo, hi = rule.get("from_port"), rule.get("to_port")
            if proto == "-1" or (proto in ("tcp", "udp", "6", "17") and lo in (None, 0, -1) and hi in (None, 65535, -1)):
                entry = {"port": "all", "protocol": "any" if proto == "-1" else proto, "service": "All ports", "source": "security group"}
            elif proto in ("icmp", "1", "icmpv6", "58"):
                entry = {"port": "-", "protocol": "icmp", "service": "ICMP", "source": "security group"}
            elif lo == hi:
                entry = _port(lo, proto, "security group")
            else:
                entry = {"port": f"{lo}-{hi}", "protocol": proto, "service": "Port range", "source": "security group"}
            key = (entry["port"], entry["protocol"])
            if key not in seen:
                seen.add(key)
                out.append(entry)
    return sorted(out, key=lambda p: (not p["port"].isdigit(), int(p["port"]) if p["port"].isdigit() else 0, p["port"]))


def _port_numbers(ports: List[dict]) -> List[int]:
    nums = []
    for p in ports:
        if p["port"].isdigit():
            nums.append(int(p["port"]))
        elif "-" in p["port"] and p["port"].replace("-", "").isdigit():
            lo, hi = (int(x) for x in p["port"].split("-"))
            nums.extend(n for n in ADMIN_PORTS | DATA_PORTS if lo <= n <= hi)
    return nums


def tls_entry(cert: Optional[dict], now: dt.datetime, label: Optional[str] = None) -> dict:
    if not cert:
        return {"domain": label, "managed_by": "unknown", "expires_at": None, "days_left": None, "state": "unknown"}
    cfg = cert.get("config") or {}
    expires = _aware(cfg.get("not_after"))
    days = (expires - now).days if expires else None
    state = "unknown" if days is None else "expired" if days < 0 else "expiring" if days <= CERT_WARN_DAYS else "valid"
    return {"domain": cfg.get("domain"), "sans": cfg.get("sans", []), "issuer": cfg.get("issuer"), "type": cfg.get("type"),
            "expires_at": expires, "days_left": days, "state": state, "arn": cert.get("arn"),
            "auto_renew": cfg.get("type") == "AMAZON_ISSUED" and cfg.get("renewal_eligibility") == "ELIGIBLE",
            "managed_by": "ACM"}


def _aws_managed_tls(domain: str) -> dict:
    return {"domain": domain, "managed_by": "AWS", "issuer": "Amazon", "expires_at": None, "days_left": None,
            "state": "aws-managed", "auto_renew": True}


# -------------------------------------------------------------------- build
class _Builder:
    def __init__(self, db, now: dt.datetime):
        self.db = db
        self.now = now
        self.assets: List[dict] = []
        self.by_type: Dict[str, List[dict]] = {}
        for r in db[dbmod.RESOURCES].find({"status": "active", "resource_type": {"$in": AWS_TYPES}}):
            self.by_type.setdefault(r["resource_type"], []).append(r)
        self.sgs = {(r["account_id"], r["region"], r["resource_id"]): r for r in self.by_type.get("AWS::EC2::SecurityGroup", [])}
        self.certs = {r["arn"]: r for r in self.by_type.get("AWS::ACM::Certificate", []) if r.get("arn")}
        self.accounts = {a["_id"]: a.get("name") or a["_id"] for a in db[dbmod.ACCOUNTS].find({}, {"name": 1})}

    # -- one asset
    def add(self, r: Optional[dict], *, asset_type: str, kind: str, public_ips=(), hosts=(), ports=(), technology=None,
            patch=None, tls=(), status=None, key=None, name=None, extra=None) -> dict:
        tags = (r or {}).get("tags") or {}
        state = (r or {}).get("state")
        asset = {
            "key": key or r["_id"],
            "source": "aws",
            "name": name or (r or {}).get("name") or (r or {}).get("resource_id"),
            "asset_type": asset_type,
            "kind": kind,
            "resource_type": (r or {}).get("resource_type"),
            "resource_id": (r or {}).get("resource_id"),
            "account_id": (r or {}).get("account_id"),
            "account_name": self.accounts.get((r or {}).get("account_id"), (r or {}).get("account_id")),
            "region": (r or {}).get("region"),
            "public_ips": [ip for ip in dict.fromkeys(public_ips) if ip],
            "fqdns": [],
            "endpoints": [norm_host(h) for h in dict.fromkeys(hosts) if h],
            "ports": list(ports),
            "technology": technology,
            "patch": patch or {"status": "managed", "text": "AWS-managed service"},
            "tls": list(tls),
            "status": status or ("Active" if state not in ("stopped", "disabled") else "Inactive"),
            "tags": tags,
            "last_seen": (r or {}).get("last_seen"),
            "field_sources": {},
            **(extra or {}),
        }
        if asset["account_id"]:
            region = asset["region"] if asset["region"] not in (None, "global", "unknown") else "global"
            asset["hosting"] = f"AWS cloud · {region} · {asset['account_name']} ({asset['account_id']})"
        for field in ("owner", "support_team", "purpose", "criticality", "lifecycle"):
            value, src = _from_tags(tags, field)
            asset[field] = value
            asset["field_sources"][field] = src
        self.assets.append(asset)
        return asset

    def sg_ports(self, r: dict) -> List[dict]:
        docs = [self.sgs[(r["account_id"], r["region"], g)] for g in (r.get("config") or {}).get("security_groups", [])
                if (r["account_id"], r["region"], g) in self.sgs]
        return world_open_ports(docs)

    def tls_for(self, arns: Iterable[Optional[str]]) -> List[dict]:
        out = []
        for arn in dict.fromkeys(a for a in arns if a):
            if ":iam::" in arn:  # IAM server certificate: not in ACM, expiry not tracked
                out.append({"domain": arn.rsplit("/", 1)[-1], "managed_by": "IAM", "expires_at": None, "days_left": None,
                            "state": "unknown", "arn": arn})
            else:
                out.append(tls_entry(self.certs.get(arn), self.now, arn.rsplit("/", 1)[-1]))
        return out

    # -- per resource type
    def build_aws(self) -> None:
        eip_by_instance: Dict[tuple, List[str]] = {}
        for e in self.by_type.get("AWS::EC2::EIP", []):
            iid = (e.get("config") or {}).get("instance_id")
            if iid:
                eip_by_instance.setdefault((e["account_id"], e["region"], iid), []).append(e["config"].get("public_ip"))

        instance_ips = set()
        for r in self.by_type.get("AWS::EC2::Instance", []):
            c = r.get("config") or {}
            ips = [c.get("public_ip"), *eip_by_instance.get((r["account_id"], r["region"], r["resource_id"]), [])]
            if not any(ips):
                continue
            instance_ips.update(ip for ip in ips if ip)
            os_text = " ".join(x for x in (c.get("os_name"), c.get("os_version")) if x) or c.get("platform") or "Unknown OS"
            self.add(r, asset_type="Server", kind="EC2 instance", public_ips=ips, hosts=[c.get("public_dns")],
                     ports=self.sg_ports(r), technology=f"{os_text} · {c.get('instance_type')}" + (f" · {c['image_id']}" if c.get("image_id") else ""),
                     patch=_ec2_patch(c), status="Active" if r.get("state") == "running" else f"Inactive ({r.get('state')})")

        for e in self.by_type.get("AWS::EC2::EIP", []):
            c = e.get("config") or {}
            if c.get("public_ip") in instance_ips:
                continue  # already shown on its instance
            attached = e.get("state") == "associated"
            self.add(e, asset_type="Cloud resource", kind="Elastic IP" + (" (NAT / network interface)" if attached else ""),
                     public_ips=[c.get("public_ip")], name=e.get("name") or c.get("public_ip"),
                     technology="AWS Elastic IP", status="Active" if attached else "Unassociated (not in use)")

        for r in self.by_type.get("AWS::ElasticLoadBalancingV2::LoadBalancer", []):
            c = r.get("config") or {}
            if c.get("scheme") != "internet-facing":
                continue
            listeners = c.get("listeners") or [{"port": {"HTTPS": 443, "HTTP": 80}.get(p, None), "protocol": p, "certificates": []}
                                               for p in c.get("listener_protocols") or []]
            ports = [{"port": str(l.get("port") or "?"), "protocol": (l.get("protocol") or "").lower(),
                      "service": l.get("protocol") or "", "source": "listener"} for l in listeners]
            lb_kind = {"application": "Application load balancer", "network": "Network load balancer",
                       "gateway": "Gateway load balancer"}.get(c.get("type"), "Load balancer")
            self.add(r, asset_type="Cloud resource", kind=lb_kind, hosts=[c.get("dns_name")], ports=ports,
                     technology=f"AWS {lb_kind}", tls=self.tls_for(a for l in listeners for a in l.get("certificates", [])),
                     extra={"http_only": bool(ports) and not any(p["service"] in ("HTTPS", "TLS") for p in ports)})

        for r in self.by_type.get("AWS::RDS::DBInstance", []):
            c = r.get("config") or {}
            if not c.get("publicly_accessible"):
                continue
            port = c.get("port") or {"postgres": 5432, "mysql": 3306, "mariadb": 3306}.get((c.get("engine") or "").split("-")[-1])
            sg_ports = self.sg_ports(r)
            ports = sg_ports or ([_port(port, "tcp", "endpoint")] if port else [])
            self.add(r, asset_type="Cloud resource", kind="RDS database", hosts=[c.get("endpoint")], ports=ports,
                     technology=f"{c.get('engine')} {c.get('engine_version') or ''}".strip(),
                     patch={"status": "managed", "text": f"AWS-managed engine {c.get('engine')} {c.get('engine_version') or ''}".strip()},
                     status="Active" if r.get("state") == "available" else f"Inactive ({r.get('state')})")

        for r in self.by_type.get("AWS::EKS::Cluster", []):
            c = r.get("config") or {}
            if not c.get("endpoint_public", True):
                continue
            cidrs = c.get("public_cidrs") or ["0.0.0.0/0"]
            restricted = not (WORLD & set(cidrs))
            extended = c.get("upgrade_policy") == "EXTENDED"
            self.add(r, asset_type="API", kind="EKS Kubernetes API endpoint",
                     ports=[{**_port(443, "tcp", "endpoint"), "service": "Kubernetes API (HTTPS)"}],
                     technology=f"Kubernetes {c.get('version')}",
                     patch={"status": "missing" if extended else "managed",
                            "text": f"Kubernetes {c.get('version')}" + (" (extended support: upgrade due)" if extended else " (AWS-managed control plane)")},
                     tls=[_aws_managed_tls("EKS API endpoint")],
                     extra={"allowed_cidrs": cidrs, "restricted": restricted})

        for r in self.by_type.get("AWS::CloudFront::Distribution", []):
            c = r.get("config") or {}
            tls = self.tls_for([c.get("acm_certificate_arn")]) if c.get("acm_certificate_arn") else [_aws_managed_tls("*.cloudfront.net")]
            asset = self.add(r, asset_type="Cloud resource", kind="CloudFront distribution (CDN)",
                             hosts=[c.get("domain_name"), *c.get("aliases", [])],
                             ports=[_port(80, "tcp", "edge"), _port(443, "tcp", "edge")],
                             technology="Amazon CloudFront" + (f" · origins: {', '.join(c.get('origins', [])[:3])}" if c.get("origins") else ""),
                             tls=tls, status="Active" if r.get("state") == "enabled" else "Inactive (disabled)")
            asset["fqdns"].extend(norm_host(a) for a in c.get("aliases", []))

        for r in self.by_type.get("AWS::ApiGateway::RestApi", []) + self.by_type.get("AWS::ApiGatewayV2::Api", []):
            c = r.get("config") or {}
            if "PRIVATE" in (c.get("endpoint_types") or []) or c.get("execute_api_disabled"):
                continue
            self.add(r, asset_type="API", kind=f"API Gateway {c.get('protocol') or ''} API".replace("  ", " "),
                     hosts=[c.get("endpoint")], ports=[_port(443, "tcp", "endpoint")],
                     technology=f"Amazon API Gateway ({', '.join(c.get('endpoint_types') or [])})",
                     tls=[_aws_managed_tls("*.execute-api.amazonaws.com")])

        for r in self.by_type.get("AWS::ApiGateway::DomainName", []):
            c = r.get("config") or {}
            asset = self.add(r, asset_type="API", kind="API Gateway custom domain", hosts=[c.get("target_domain")],
                             ports=[_port(443, "tcp", "endpoint")], technology=f"Amazon API Gateway ({c.get('endpoint_type')})",
                             tls=self.tls_for([c.get("certificate_arn")]))
            asset["fqdns"].append(c.get("domain"))

        for r in self.by_type.get("AWS::S3::Bucket", []):
            c = r.get("config") or {}
            if not c.get("is_public"):
                continue
            self.add(r, asset_type="Cloud resource", kind="S3 bucket (public)",
                     hosts=[f"{r['resource_id']}.s3.amazonaws.com"] + ([f"{r['resource_id']}.s3-website-{r['region']}.amazonaws.com"]
                                                                       if r.get("region") not in (None, "unknown", "global") else []),
                     ports=[_port(443, "tcp", "endpoint"), _port(80, "tcp", "endpoint")], technology="Amazon S3",
                     tls=[_aws_managed_tls("*.s3.amazonaws.com")])

    def build_manual(self) -> None:
        for m in self.db[MANUAL].find():
            tls = []
            if m.get("tls_expiry"):
                expires = _aware(m["tls_expiry"])
                days = (expires - self.now).days if expires else None
                tls.append({"domain": (m.get("fqdns") or [None])[0], "issuer": m.get("tls_issuer"), "managed_by": "manual",
                            "expires_at": expires, "days_left": days,
                            "state": "unknown" if days is None else "expired" if days < 0 else "expiring" if days <= CERT_WARN_DAYS else "valid"})
            ports = []
            for part in re.split(r"[,\s]+", m.get("ports") or ""):
                if not part:
                    continue
                port, _, proto = part.partition("/")
                ports.append(_port(int(port) if port.isdigit() else port, (proto or "tcp").lower(), "manual"))
            self.assets.append({
                "key": f"manual:{m['_id']}", "source": "manual", "name": m.get("name"), "asset_type": m.get("asset_type") or "Other",
                "kind": m.get("kind") or "Added manually", "resource_type": None, "resource_id": None, "account_id": None,
                "account_name": None, "region": None, "public_ips": m.get("public_ips") or [], "fqdns": list(m.get("fqdns") or []),
                "endpoints": [norm_host(f) for f in m.get("fqdns") or []], "ports": ports, "technology": m.get("technology"),
                "patch": {"status": "manual", "text": m.get("patch_status") or "Not recorded"} if m.get("patch_status") else
                         {"status": "unknown", "text": "Not recorded"},
                "tls": tls, "hosting": m.get("hosting"), "tags": {}, "last_seen": m.get("updated_at"),
                **{f: m.get(f) for f in BUSINESS_FIELDS},
                "status": m.get("lifecycle") or "Active",
                "field_sources": {f: "manual" if m.get(f) else None for f in BUSINESS_FIELDS},
                "updated_by": m.get("updated_by"), "updated_at": m.get("updated_at"),
            })

    def match_dns(self) -> None:
        """Attach public DNS names to the assets they resolve to; the rest become DNS assets."""
        index: Dict[str, set] = {}
        for i, a in enumerate(self.assets):
            for host in [*a["endpoints"], *a["public_ips"], *a["fqdns"]]:
                index.setdefault(norm_host(host), set()).add(i)
        records = self.by_type.get("AWS::Route53::RecordSet", [])
        pending = list(records)
        for _ in range(4):  # resolve CNAME chains (www -> app -> alb) a few levels deep
            still = []
            for rec in pending:
                c = rec.get("config") or {}
                targets = [norm_host(v) for v in c.get("values", [])] + ([c["alias_target"]] if c.get("alias_target") else [])
                hits = set().union(*[index.get(t, set()) for t in targets]) if targets else set()
                if hits:
                    for i in hits:
                        if c["fqdn"] not in self.assets[i]["fqdns"]:
                            self.assets[i]["fqdns"].append(c["fqdn"])
                    index.setdefault(c["fqdn"], set()).update(hits)
                else:
                    still.append(rec)
            if len(still) == len(pending):
                break
            pending = still
        by_fqdn: Dict[str, List[dict]] = {}
        for rec in pending:
            by_fqdn.setdefault(rec["config"]["fqdn"], []).append(rec)
        for fqdn, recs in sorted(by_fqdn.items()):
            values = [v for rec in recs for v in rec["config"].get("values", [])]
            alias = [rec["config"]["alias_target"] for rec in recs if rec["config"].get("alias_target")]
            ips = [v for v in values if _is_ip(v)]
            others = [norm_host(v) for v in values if not _is_ip(v)] + alias
            first = recs[0]
            asset = self.add(first, asset_type="Domain", kind="DNS name (target outside scanned AWS)", public_ips=ips,
                             hosts=others, name=fqdn, key=first["_id"],
                             technology="Unknown (not an AWS resource in a connected account)",
                             patch={"status": "unknown", "text": "Unknown: target not scanned"}, tls=[],
                             extra={"dns_types": sorted({r["config"]["type"] for r in recs}), "dns_zone": first["config"].get("zone")})
            asset["fqdns"].append(fqdn)
            asset["region"] = None
            asset["hosting"] = ("Outside connected AWS accounts (on-premises, third party, or dangling record)"
                                f" · zone {first['config'].get('zone')} in {asset['account_name']}")

    def finish(self, meta: Dict[str, dict]) -> List[dict]:
        for a in self.assets:
            m = meta.get(a["key"]) or {}
            for f in BUSINESS_FIELDS:
                if m.get(f):
                    a[f] = m[f]
                    a["field_sources"][f] = "manual"
            if a["source"] == "aws" and m.get("lifecycle"):
                a["status"] = m["lifecycle"]
            elif a["source"] == "aws" and a.get("lifecycle") and a["field_sources"].get("lifecycle"):
                a["status"] = a["lifecycle"]
            if m:
                a["updated_by"], a["updated_at"] = m.get("updated_by"), m.get("updated_at")
            a["fqdns"] = sorted(dict.fromkeys(f for f in a["fqdns"] if f))
            a["flags"] = _flags(a)
        return sorted(self.assets, key=lambda a: (CRITICALITY.index(a["criticality"]) if a.get("criticality") in CRITICALITY else 9,
                                                  -len(a["flags"]), (a["name"] or "").lower()))


def _ec2_patch(c: dict) -> dict:
    p = c.get("patch")
    if p:
        bad = (p.get("missing") or 0) + (p.get("failed") or 0)
        when = _aware(p.get("last_scan_at"))
        suffix = f" · last scan {when.date().isoformat()}" if when else ""
        if not bad:
            text = "Up to date" + (f", {p['pending_reboot']} pending reboot" if p.get("pending_reboot") else "")
            return {"status": "ok", "text": text + suffix, **p}
        crit = (p.get("critical_missing") or 0) + (p.get("security_missing") or 0)
        text = f"{p.get('missing', 0)} missing" + (f" ({crit} critical/security)" if crit else "") + \
               (f", {p['failed']} failed" if p.get("failed") else "")
        return {"status": "missing", "text": text + suffix, **p}
    if c.get("ssm_managed"):
        return {"status": "unknown", "text": "Managed by SSM, no patch scan recorded"}
    return {"status": "unknown", "text": "Unknown (SSM agent not reporting)"}


def _flags(a: dict) -> List[dict]:
    flags = []
    nums = set(_port_numbers(a["ports"]))
    if any(p["port"] == "all" for p in a["ports"]):
        flags.append({"id": "all_ports", "level": "critical", "label": "All ports open to the internet"})
    if nums & ADMIN_PORTS and a["asset_type"] != "API":
        flags.append({"id": "admin_port", "level": "high",
                      "label": "Admin port open: " + ", ".join(f"{n} ({PORT_NAMES.get(n, '')})" for n in sorted(nums & ADMIN_PORTS))})
    if nums & DATA_PORTS:
        flags.append({"id": "data_port", "level": "high",
                      "label": "Database/data port open: " + ", ".join(f"{n} ({PORT_NAMES.get(n, '')})" for n in sorted(nums & DATA_PORTS))})
    if a.get("asset_type") == "API" and a.get("kind", "").startswith("EKS") and not a.get("restricted"):
        flags.append({"id": "admin_port", "level": "high", "label": "Kubernetes API open to 0.0.0.0/0"})
    for t in a["tls"]:
        if t["state"] == "expired":
            flags.append({"id": "cert_expired", "level": "critical", "label": f"TLS certificate expired ({t.get('domain')})"})
        elif t["state"] == "expiring" and not t.get("auto_renew"):
            flags.append({"id": "cert_expiring", "level": "high", "label": f"TLS certificate expires in {t['days_left']} days ({t.get('domain')})"})
        elif t["state"] == "expiring":
            flags.append({"id": "cert_expiring", "level": "medium",
                          "label": f"TLS certificate expires in {t['days_left']} days, ACM should auto-renew: check validation"})
    if a.get("http_only"):
        flags.append({"id": "no_tls", "level": "medium", "label": "Served over plain HTTP only"})
    if a["patch"].get("status") == "missing":
        flags.append({"id": "patches", "level": "high", "label": f"Patching: {a['patch']['text']}"})
    if not a.get("owner"):
        flags.append({"id": "no_owner", "level": "low", "label": "No owner recorded"})
    if not a.get("criticality"):
        flags.append({"id": "no_criticality", "level": "low", "label": "No criticality recorded"})
    return flags


def build(db=None, now: Optional[dt.datetime] = None) -> List[dict]:
    db = db if db is not None else dbmod.get_db()
    b = _Builder(db, now or utcnow())
    b.build_aws()
    b.build_manual()
    b.match_dns()
    meta = {m["_id"]: m for m in db[META].find()}
    return b.finish(meta)


def summary(assets: List[dict]) -> dict:
    def count(flag):
        return sum(1 for a in assets if any(f["id"] == flag for f in a["flags"]))

    by_type: Dict[str, int] = {}
    by_crit: Dict[str, int] = {}
    for a in assets:
        by_type[a["asset_type"]] = by_type.get(a["asset_type"], 0) + 1
        by_crit[a.get("criticality") or "Not set"] = by_crit.get(a.get("criticality") or "Not set", 0) + 1
    return {
        "total": len(assets),
        "public_ips": len({ip for a in assets for ip in a["public_ips"]}),
        "fqdns": len({f for a in assets for f in a["fqdns"]}),
        "by_type": by_type,
        "by_criticality": by_crit,
        "risky_ports": sum(1 for a in assets if any(f["id"] in ("all_ports", "admin_port", "data_port") for f in a["flags"])),
        "certs_expiring": count("cert_expiring") + count("cert_expired"),
        "patches_missing": count("patches"),
        "missing_owner": count("no_owner"),
        "missing_criticality": count("no_criticality"),
        "outside_aws": sum(1 for a in assets if a["asset_type"] == "Domain" or a["source"] == "manual"),
    }


def filter_assets(assets: List[dict], q=None, asset_type=None, criticality=None, account_id=None, flag=None, status=None) -> List[dict]:
    out = assets
    if q:
        needle = q.strip().lower()
        out = [a for a in out if needle in " ".join([a["name"] or "", *a["public_ips"], *a["fqdns"], *a["endpoints"],
                                                       a.get("owner") or "", a.get("purpose") or "", a.get("resource_id") or ""]).lower()]
    if asset_type:
        out = [a for a in out if a["asset_type"] == asset_type]
    if criticality:
        out = [a for a in out if (a.get("criticality") or "Not set") == criticality]
    if account_id:
        out = [a for a in out if a.get("account_id") == account_id]
    if flag == "any":
        out = [a for a in out if any(f["level"] in ("critical", "high") for f in a["flags"])]
    elif flag:
        out = [a for a in out if any(f["id"] == flag for f in a["flags"])]
    if status:
        out = [a for a in out if (a.get("status") or "").startswith(status)]
    return out


# ----------------------------------------------------------------- editing
def _clean_text(value: Any, limit: int = 300) -> Optional[str]:
    text = str(value).strip() if value is not None else ""
    return text[:limit] or None


def _validate_business(fields: dict) -> dict:
    out = {}
    for f in BUSINESS_FIELDS:
        if f not in fields:
            continue
        value = _clean_text(fields[f], 2000 if f == "notes" else 300)
        if f == "criticality" and value and value not in CRITICALITY:
            raise ExposureError(f"Criticality must be one of {', '.join(CRITICALITY)}")
        if f == "lifecycle" and value and value not in LIFECYCLE:
            raise ExposureError(f"Status must be one of {', '.join(LIFECYCLE)}")
        out[f] = value
    return out


def set_business_fields(key: str, fields: dict, user: str, db=None) -> None:
    """Override business context for any asset (AWS or manual). Empty values fall back to tags."""
    db = db if db is not None else dbmod.get_db()
    clean = _validate_business(fields)
    if key.startswith("manual:"):
        res = db[MANUAL].update_one({"_id": key[len("manual:"):]}, {"$set": {**clean, "updated_by": user, "updated_at": utcnow()}})
        if not res.matched_count:
            raise ExposureError("Asset not found")
        return
    if len(key) > 1024:
        raise ExposureError("Invalid asset key")
    db[META].update_one({"_id": key}, {"$set": {**clean, "updated_by": user, "updated_at": utcnow()}}, upsert=True)


def _split_list(value: Any) -> List[str]:
    items = value if isinstance(value, list) else re.split(r"[,\s]+", str(value or ""))
    return [str(i).strip().lower().rstrip(".") for i in items if str(i).strip()][:50]


def save_manual(fields: dict, user: str, asset_id: Optional[str] = None, db=None) -> str:
    db = db if db is not None else dbmod.get_db()
    doc = _validate_business(fields)
    name = _clean_text(fields.get("name"), 200)
    if not name and not asset_id:
        raise ExposureError("Give the asset a name")
    if name:
        doc["name"] = name
    if "asset_type" in fields:
        if fields["asset_type"] not in ASSET_TYPES:
            raise ExposureError(f"Asset type must be one of {', '.join(ASSET_TYPES)}")
        doc["asset_type"] = fields["asset_type"]
    if "public_ips" in fields:
        ips = _split_list(fields["public_ips"])
        bad = [ip for ip in ips if not _is_ip(ip)]
        if bad:
            raise ExposureError(f"Not an IP address: {', '.join(bad[:3])}")
        doc["public_ips"] = ips
    if "fqdns" in fields:
        doc["fqdns"] = _split_list(fields["fqdns"])
    for f in ("kind", "technology", "hosting", "patch_status", "tls_issuer"):
        if f in fields:
            doc[f] = _clean_text(fields[f])
    if "ports" in fields:
        ports = _clean_text(fields["ports"]) or ""
        if ports and not re.fullmatch(r"[\w\-/ ,]+", ports):
            raise ExposureError("Ports look like: 443/tcp, 22/tcp, 500/udp")
        doc["ports"] = ports
    if "tls_expiry" in fields:
        value = _clean_text(fields["tls_expiry"])
        if value and not _aware(value):
            raise ExposureError("TLS expiry must be a date (YYYY-MM-DD)")
        doc["tls_expiry"] = value
    doc.update(updated_by=user, updated_at=utcnow())
    if asset_id:
        res = db[MANUAL].update_one({"_id": asset_id}, {"$set": doc})
        if not res.matched_count:
            raise ExposureError("Asset not found")
        return asset_id
    asset_id = secrets.token_hex(6)
    db[MANUAL].insert_one({"_id": asset_id, "created_by": user, "created_at": utcnow(), "asset_type": "Other", **doc})
    return asset_id


def delete_manual(asset_id: str, db=None) -> None:
    db = db if db is not None else dbmod.get_db()
    if not db[MANUAL].delete_one({"_id": asset_id}).deleted_count:
        raise ExposureError("Asset not found")
    db[META].delete_one({"_id": f"manual:{asset_id}"})


# --------------------------------------------------------------------- CSV
CSV_HEADER = [
    "Hostname / asset name", "Public IP address(es)", "Domain / FQDN", "Asset type", "Business purpose / service",
    "Business / system owner", "Support team / vendor", "Hosting location / environment", "Criticality",
    "OS / platform / technology", "Internet-exposed ports / services / protocols", "Patch / update status",
    "SSL/TLS certificate", "SSL/TLS expiry date", "Current status", "Risk flags", "AWS account", "Region", "Resource ID",
]


def csv_row(a: dict) -> List[str]:
    ports = "; ".join(f"{p['port']}/{p['protocol']}" + (f" {p['service']}" if p.get("service") else "") for p in a["ports"])
    certs = "; ".join(f"{t.get('domain') or ''} ({t.get('issuer') or t.get('managed_by')})".strip() for t in a["tls"])
    expiry = "; ".join(
        (t["expires_at"].date().isoformat() + (f" ({t['days_left']} days)" if t.get("days_left") is not None else ""))
        if isinstance(t.get("expires_at"), dt.datetime) else ("Managed by AWS" if t.get("state") == "aws-managed" else "Unknown")
        for t in a["tls"])
    return [
        a["name"] or "", ", ".join(a["public_ips"]), ", ".join(a["fqdns"] or a["endpoints"]), f"{a['asset_type']} ({a['kind']})",
        a.get("purpose") or "", a.get("owner") or "", a.get("support_team") or "", a.get("hosting") or "",
        a.get("criticality") or "Not set", a.get("technology") or "", ports, a["patch"].get("text") or "", certs, expiry,
        a.get("status") or "", "; ".join(f["label"] for f in a["flags"] if f["level"] != "low"),
        f"{a.get('account_name')} ({a['account_id']})" if a.get("account_id") else "", a.get("region") or "",
        a.get("resource_id") or "",
    ]


def csv_safe(value: Any) -> str:
    """Stop spreadsheet apps from running cell text (names and tags come from the customer's cloud) as a formula."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text
