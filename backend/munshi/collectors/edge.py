"""Internet edge: TLS certificates, CloudFront, Route 53 DNS and API Gateway.

These feed the internet-facing asset inventory (see munshi/exposure.py): which names
resolve to which AWS resources, what certificate each endpoint serves and when it expires.
"""
from __future__ import annotations

from typing import Iterable

from botocore.exceptions import ClientError

from .base import GLOBAL, ScanContext, collector, make_resource, paginate, tags_to_dict

ACM_KEY_TYPES = ["RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096", "EC_prime256v1", "EC_secp384r1", "EC_secp521r1"]
DNS_TYPES = {"A", "AAAA", "CNAME"}


def norm_host(value: str) -> str:
    """Lower-case DNS name without the trailing dot or the ELB 'dualstack.' prefix."""
    host = (value or "").strip().lower().rstrip(".")
    return host[len("dualstack."):] if host.startswith("dualstack.") else host


@collector("acm_certificates", "regional", ["AWS::ACM::Certificate"])
def collect_acm(ctx: ScanContext) -> Iterable[dict]:
    acm = ctx.client("acm")
    for summary in paginate(acm, "list_certificates", "CertificateSummaryList", Includes={"keyTypes": ACM_KEY_TYPES}):
        arn = summary["CertificateArn"]
        cert = acm.describe_certificate(CertificateArn=arn)["Certificate"]
        try:
            tags = tags_to_dict(acm.list_tags_for_certificate(CertificateArn=arn).get("Tags"))
        except ClientError:
            tags = {}
        yield make_resource(
            ctx,
            "AWS::ACM::Certificate",
            arn.rsplit("/", 1)[-1],
            service="acm",
            arn=arn,
            name=cert.get("DomainName"),
            tags=tags,
            state=cert.get("Status"),
            created_at=cert.get("CreatedAt") or cert.get("ImportedAt"),
            config={
                "domain": cert.get("DomainName"),
                "sans": cert.get("SubjectAlternativeNames", []),
                "not_before": cert.get("NotBefore"),
                "not_after": cert.get("NotAfter"),
                "type": cert.get("Type"),  # AMAZON_ISSUED | IMPORTED | PRIVATE
                "issuer": cert.get("Issuer"),
                "key_algorithm": cert.get("KeyAlgorithm"),
                "in_use_by": cert.get("InUseBy", []),
                "renewal_eligibility": cert.get("RenewalEligibility"),
            },
        )


@collector("cloudfront_distributions", GLOBAL, ["AWS::CloudFront::Distribution"])
def collect_cloudfront(ctx: ScanContext) -> Iterable[dict]:
    cf = ctx.client("cloudfront", region="us-east-1")
    for page in cf.get_paginator("list_distributions").paginate():
        for dist in (page.get("DistributionList") or {}).get("Items", []) or []:
            arn = dist["ARN"]
            try:
                tags = tags_to_dict(((cf.list_tags_for_resource(Resource=arn).get("Tags") or {}).get("Items")))
            except ClientError:
                tags = {}
            viewer = dist.get("ViewerCertificate") or {}
            yield make_resource(
                ctx,
                "AWS::CloudFront::Distribution",
                dist["Id"],
                service="cloudfront",
                region=GLOBAL,
                arn=arn,
                name=tags.get("Name") or ((dist.get("Aliases") or {}).get("Items") or [dist.get("DomainName")])[0],
                tags=tags,
                state="enabled" if dist.get("Enabled") else "disabled",
                config={
                    "domain_name": dist.get("DomainName"),
                    "aliases": (dist.get("Aliases") or {}).get("Items", []) or [],
                    "acm_certificate_arn": viewer.get("ACMCertificateArn"),
                    "default_certificate": bool(viewer.get("CloudFrontDefaultCertificate")),
                    "min_tls": viewer.get("MinimumProtocolVersion"),
                    "origins": [o.get("DomainName") for o in (dist.get("Origins") or {}).get("Items", [])],
                    "web_acl": dist.get("WebACLId") or None,
                    "http_version": dist.get("HttpVersion"),
                    "status": dist.get("Status"),
                    "comment": dist.get("Comment") or None,
                },
            )


@collector("route53_records", GLOBAL, ["AWS::Route53::RecordSet"])
def collect_route53(ctx: ScanContext) -> Iterable[dict]:
    """Public hosted zones only: private zones are not reachable from the internet."""
    r53 = ctx.client("route53", region="us-east-1")
    for zone in paginate(r53, "list_hosted_zones", "HostedZones"):
        if (zone.get("Config") or {}).get("PrivateZone"):
            continue
        zone_id = zone["Id"].rsplit("/", 1)[-1]
        zone_name = norm_host(zone["Name"])
        for rec in paginate(r53, "list_resource_record_sets", "ResourceRecordSets", HostedZoneId=zone["Id"]):
            if rec.get("Type") not in DNS_TYPES:
                continue
            fqdn = norm_host(rec["Name"].replace("\\052", "*"))
            alias = rec.get("AliasTarget") or {}
            set_id = rec.get("SetIdentifier")
            rid = f"{zone_id}/{fqdn}/{rec['Type']}" + (f"/{set_id}" if set_id else "")
            yield make_resource(
                ctx,
                "AWS::Route53::RecordSet",
                rid,
                service="route53",
                region=GLOBAL,
                name=fqdn,
                state="active",
                config={
                    "zone_id": zone_id,
                    "zone": zone_name,
                    "fqdn": fqdn,
                    "type": rec["Type"],
                    "ttl": rec.get("TTL"),
                    "values": [v["Value"] for v in rec.get("ResourceRecords", [])],
                    "alias_target": norm_host(alias["DNSName"]) if alias.get("DNSName") else None,
                    "set_identifier": set_id,
                },
            )


@collector("api_gateways", "regional", ["AWS::ApiGateway::RestApi", "AWS::ApiGatewayV2::Api", "AWS::ApiGateway::DomainName"])
def collect_api_gateways(ctx: ScanContext) -> Iterable[dict]:
    region = ctx.region
    v1 = ctx.client("apigateway")
    for api in paginate(v1, "get_rest_apis", "items"):
        types = (api.get("endpointConfiguration") or {}).get("types", ["EDGE"])
        yield make_resource(
            ctx,
            "AWS::ApiGateway::RestApi",
            api["id"],
            service="apigateway",
            arn=f"arn:aws:apigateway:{region}::/restapis/{api['id']}",
            name=api.get("name"),
            tags=tags_to_dict(api.get("tags")),
            state="active",
            created_at=api.get("createdDate"),
            config={
                "endpoint_types": types,
                "endpoint": f"{api['id']}.execute-api.{region}.amazonaws.com",
                "execute_api_disabled": bool(api.get("disableExecuteApiEndpoint")),
                "description": api.get("description"),
                "protocol": "REST",
            },
        )
    v2 = ctx.client("apigatewayv2")
    for api in paginate(v2, "get_apis", "Items"):
        yield make_resource(
            ctx,
            "AWS::ApiGatewayV2::Api",
            api["ApiId"],
            service="apigateway",
            arn=f"arn:aws:apigateway:{region}::/apis/{api['ApiId']}",
            name=api.get("Name"),
            tags=tags_to_dict(api.get("Tags")),
            state="active",
            created_at=api.get("CreatedDate"),
            config={
                "endpoint_types": ["REGIONAL"],
                "endpoint": norm_host((api.get("ApiEndpoint") or "").split("://")[-1]),
                "execute_api_disabled": bool(api.get("DisableExecuteApiEndpoint")),
                "description": api.get("Description"),
                "protocol": api.get("ProtocolType"),  # HTTP | WEBSOCKET
            },
        )
    for dom in paginate(v2, "get_domain_names", "Items"):
        cfg = (dom.get("DomainNameConfigurations") or [{}])[0]
        yield make_resource(
            ctx,
            "AWS::ApiGateway::DomainName",
            dom["DomainName"],
            service="apigateway",
            name=dom["DomainName"],
            tags=tags_to_dict(dom.get("Tags")),
            state=(cfg.get("DomainNameStatus") or "AVAILABLE").lower(),
            config={
                "domain": norm_host(dom["DomainName"]),
                "target_domain": norm_host(cfg.get("ApiGatewayDomainName") or ""),
                "certificate_arn": cfg.get("CertificateArn"),
                "endpoint_type": cfg.get("EndpointType"),
                "security_policy": cfg.get("SecurityPolicy"),
            },
        )
