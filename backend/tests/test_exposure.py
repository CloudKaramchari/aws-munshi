"""Internet-facing asset inventory: collectors (moto), DNS matching, editing and CSV export."""
import csv
import io

import boto3
from fastapi.testclient import TestClient
from moto import mock_aws

from munshi import db as dbmod
from munshi import exposure
from munshi.api.app import create_app
from munshi.scanner import dispatch_scan


def _seed_edge():
    ec2 = boto3.client("ec2", region_name="us-east-1")
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    subnets = [s["SubnetId"] for s in ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc]}])["Subnets"]][:2]
    sg = ec2.create_security_group(GroupName="bastion", Description="ssh", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        {"IpProtocol": "tcp", "FromPort": 8080, "ToPort": 8080, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]},  # not public
    ])
    inst = ec2.run_instances(ImageId="ami-12c6146b", MinCount=1, MaxCount=1, InstanceType="t3.micro", SecurityGroupIds=[sg],
                             SubnetId=subnets[0], TagSpecifications=[{"ResourceType": "instance", "Tags": [
                                 {"Key": "Name", "Value": "bastion"}, {"Key": "Owner", "Value": "platform"},
                                 {"Key": "Criticality", "Value": "tier1"}]}])["Instances"][0]
    eip = ec2.allocate_address(Domain="vpc")
    ec2.associate_address(InstanceId=inst["InstanceId"], AllocationId=eip["AllocationId"])

    acm = boto3.client("acm", region_name="us-east-1")
    cert = acm.request_certificate(DomainName="app.example.org", ValidationMethod="DNS")["CertificateArn"]
    elb = boto3.client("elbv2", region_name="us-east-1")
    lb = elb.create_load_balancer(Name="web", Subnets=subnets, SecurityGroups=[sg], Scheme="internet-facing", Type="application")["LoadBalancers"][0]
    tg = elb.create_target_group(Name="web", Protocol="HTTP", Port=80, VpcId=vpc)["TargetGroups"][0]
    elb.create_listener(LoadBalancerArn=lb["LoadBalancerArn"], Protocol="HTTPS", Port=443, Certificates=[{"CertificateArn": cert}],
                        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg["TargetGroupArn"]}])
    boto3.client("elbv2", region_name="us-east-1").create_load_balancer(Name="internal", Subnets=subnets, Scheme="internal")

    boto3.client("apigateway", region_name="us-east-1").create_rest_api(name="public-api", endpointConfiguration={"types": ["REGIONAL"]})
    boto3.client("apigateway", region_name="us-east-1").create_rest_api(name="private-api", endpointConfiguration={"types": ["PRIVATE"]})

    r53 = boto3.client("route53")
    zone = r53.create_hosted_zone(Name="example.org", CallerReference="z1")["HostedZone"]["Id"]
    changes = [
        ("app.example.org", "A", None, {"HostedZoneId": lb["CanonicalHostedZoneId"], "DNSName": f"dualstack.{lb['DNSName']}.", "EvaluateTargetHealth": False}),
        ("www.example.org", "CNAME", "app.example.org", None),  # chain to the ALB
        ("bastion.example.org", "A", eip["PublicIp"], None),
        ("vpn.example.org", "A", "203.0.113.10", None),          # not in AWS
    ]
    batch = []
    for name, rtype, value, alias in changes:
        rrset = {"Name": name, "Type": rtype}
        if alias:
            rrset["AliasTarget"] = alias
        else:
            rrset.update(TTL=300, ResourceRecords=[{"Value": value}])
        batch.append({"Action": "CREATE", "ResourceRecordSet": rrset})
    r53.change_resource_record_sets(HostedZoneId=zone, ChangeBatch={"Changes": batch})
    return {"eip": eip["PublicIp"], "lb_dns": lb["DNSName"].lower()}


@mock_aws
def test_scan_builds_internet_facing_inventory(db):
    aws = _seed_edge()
    scan_id = dispatch_scan(db, trigger="test")
    run = db[dbmod.SCANS].find_one({"_id": scan_id})
    assert run["status"].startswith("completed"), run
    collected = {e["collector"] for e in run.get("errors", [])}
    assert not collected & {"acm_certificates", "route53_records", "api_gateways", "cloudfront_distributions"}, run["errors"]

    assets = {a["name"]: a for a in exposure.build(db)}
    bastion = assets["bastion"]
    assert bastion["asset_type"] == "Server" and aws["eip"] in bastion["public_ips"]
    assert {p["port"] for p in bastion["ports"]} == {"22", "443"}  # 8080 is only open to 10/8
    assert "bastion.example.org" in bastion["fqdns"]
    assert bastion["owner"] == "platform" and bastion["field_sources"]["owner"] == "tag:Owner"
    assert bastion["criticality"] == "High"  # tier1 normalised
    assert any(f["id"] == "admin_port" for f in bastion["flags"])

    web = assets["web"]
    assert web["kind"] == "Application load balancer"
    assert {"app.example.org", "www.example.org"} <= set(web["fqdns"])  # alias + CNAME chain
    assert [p["port"] for p in web["ports"]] == ["443"]
    assert web["tls"][0]["domain"] == "app.example.org"
    assert "internal" not in assets
    assert "public-api" in assets and "private-api" not in assets

    vpn = assets["vpn.example.org"]
    assert vpn["asset_type"] == "Domain" and vpn["public_ips"] == ["203.0.113.10"]
    assert "outside connected AWS" in vpn["hosting"].lower() or "outside" in vpn["hosting"].lower()


def _assets(client, **params):
    return client.get("/api/exposure", params=params).json()


def test_exposure_api_edit_manual_and_csv(db):
    from scripts.seed_demo import seed

    seed(db)
    client = TestClient(create_app())
    body = _assets(client)
    assert body["summary"]["total"] == body["total"] > 50
    assert body["summary"]["certs_expiring"] > 0 and body["summary"]["risky_ports"] > 0

    # The demo firewall (manual) picks up the vpn DNS name from Route 53.
    fw = next(a for a in body["items"] if a["source"] == "manual")
    assert "vpn.acme-demo.com" in fw["fqdns"]

    # Override business fields on an AWS asset; empty values fall back to tags.
    target = next(a for a in body["items"] if a["source"] == "aws" and a["asset_type"] == "Server")
    r = client.put("/api/exposure/assets", json={"key": target["key"], "owner": "secops", "criticality": "Critical",
                                                 "lifecycle": "Planned for decommissioning", "purpose": "Jump host"})
    assert r.status_code == 200, r.text
    edited = next(a for a in _assets(client, q=target["name"])["items"] if a["key"] == target["key"])
    assert edited["owner"] == "secops" and edited["field_sources"]["owner"] == "manual"
    assert edited["criticality"] == "Critical" and edited["status"] == "Planned for decommissioning"
    assert client.put("/api/exposure/assets", json={"key": target["key"], "criticality": "Extreme"}).status_code == 400
    assert client.put("/api/exposure/assets", json={"key": "nope", "owner": "x"}).status_code == 404

    # Manual asset: validated, matched to DNS by IP, removable.
    assert client.post("/api/exposure/assets", json={"name": "bad", "public_ips": "not-an-ip"}).status_code == 400
    r = client.post("/api/exposure/assets", json={"name": "=HYPERLINK(\"http://evil\")", "asset_type": "Server",
                                                  "public_ips": "198.51.100.77", "ports": "22/tcp, 443/tcp", "criticality": "Low"})
    assert r.status_code == 201, r.text
    key = r.json()["key"]
    legacy = next(a for a in _assets(client)["items"] if a["key"] == key)
    assert "legacy-crm.acme-demo.com" in legacy["fqdns"]  # the unknown A record now resolves to this asset
    assert any(f["id"] == "admin_port" for f in legacy["flags"])
    assert not any(a["name"] == "legacy-crm.acme-demo.com" for a in _assets(client)["items"])

    # CSV: the requested columns, and formulas neutralised.
    text = client.get("/api/exposure/export.csv").text
    rows = list(csv.reader(io.StringIO(text)))
    assert rows[0][:4] == ["Hostname / asset name", "Public IP address(es)", "Domain / FQDN", "Asset type"]
    assert any(row[0].startswith("'=HYPERLINK") for row in rows[1:])
    assert len(rows) - 1 == _assets(client)["total"]

    assert client.delete(f"/api/exposure/assets/{key.split(':', 1)[1]}").status_code == 200
    assert client.delete(f"/api/exposure/assets/{key.split(':', 1)[1]}").status_code == 404


def test_world_open_port_parsing():
    sgs = [{"config": {"ingress": [
        {"protocol": "-1", "from_port": None, "to_port": None, "cidrs": ["0.0.0.0/0"]},
        {"protocol": "tcp", "from_port": 3300, "to_port": 3400, "cidrs": ["::/0"]},
        {"protocol": "tcp", "from_port": 22, "to_port": 22, "cidrs": ["10.0.0.0/8"]},
    ]}}]
    ports = exposure.world_open_ports(sgs)
    assert {(p["port"], p["protocol"]) for p in ports} == {("all", "any"), ("3300-3400", "tcp")}
    flags = exposure._flags({"ports": ports, "tls": [], "patch": {"status": "ok"}, "asset_type": "Server", "owner": "x", "criticality": "Low"})
    assert {f["id"] for f in flags} == {"all_ports", "data_port", "admin_port"}  # 3306 MySQL and 3389 RDP fall in 3300-3400
