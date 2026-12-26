import datetime as dt

from fastapi.testclient import TestClient

from munshi import db as dbmod
from munshi.api.app import create_app
from munshi.scanner import persist


def seed(db):
    now = dt.datetime.now(dt.UTC)
    db[dbmod.ACCOUNTS].insert_many([{"_id": "111111111111", "name": "prod"}, {"_id": "222222222222", "name": "dev"}])
    resources = [
        {"_id": "vol-1", "account_id": "111111111111", "region": "us-east-1", "scan_scope": "us-east-1", "service": "ec2",
         "resource_type": "AWS::EC2::Volume", "resource_id": "vol-1", "name": "vol-1", "state": "available", "tags": {},
         "config": {"size_gb": 50, "volume_type": "gp3", "encrypted": False}, "monthly_cost": 4.0},
        {"_id": "acct", "account_id": "111111111111", "region": "global", "scan_scope": "global", "service": "account",
         "resource_type": "AWS::Account::Settings", "resource_id": "111111111111", "name": "prod", "state": None, "tags": {},
         "config": {"root_mfa_enabled": False}, "monthly_cost": None},
    ]
    for scope in ("us-east-1", "global"):
        persist(db, "111111111111", scope, "s1", [r for r in resources if r["scan_scope"] == scope], [], now)
    today = dt.date.today()
    for i in range(1, 40):
        d = (today - dt.timedelta(days=i)).isoformat()
        db[dbmod.COSTS].insert_one({"_id": f"{d}#1#EC2", "date": d, "account_id": "111111111111", "service": "Amazon EC2", "amount": 10.0})


def test_api_endpoints(db):
    seed(db)
    client = TestClient(create_app())
    s = client.get("/api/summary").json()
    assert s["accounts"] == 2 and s["resources"] == 2
    assert s["savings_monthly"] == 4.0
    assert s["findings"]["security"]["critical"] == 1
    assert s["risk"]["score"] < 100

    inv = client.get("/api/inventory", params={"resource_type": "AWS::EC2::Volume"}).json()
    assert inv["total"] == 1
    detail = client.get("/api/inventory/vol-1").json()
    assert {f["rule_id"] for f in detail["findings"]} >= {"EBS_UNATTACHED", "EBS_UNENCRYPTED"}

    csv_text = client.get("/api/inventory/export.csv").text
    assert csv_text.splitlines()[0].startswith("account_id,region")
    assert len(csv_text.strip().splitlines()) == 3

    trend = client.get("/api/costs/trend", params={"days": 30}).json()
    assert trend["series"][0]["key"] == "Amazon EC2"
    assert client.get("/api/costs/breakdown", params={"group_by": "account_id"}).json()[0]["label"] == "prod"

    fo = client.get("/api/finops/overview").json()
    assert fo["total_savings"] == 4.0

    findings = client.get("/api/findings", params={"category": "security"}).json()
    assert findings["items"][0]["severity"] == "critical"
    fid = findings["items"][0]["id"]
    assert client.patch(f"/api/findings/{fid}", json={"action": "suppress"}).status_code == 400
    r = client.patch(f"/api/findings/{fid}", json={"action": "suppress", "reason": "accepted risk, ticket SEC-1"})
    assert r.json()["status"] == "suppressed"

    scores = client.get("/api/risk/scores").json()
    assert {s["account_name"] for s in scores} == {"prod", "dev"}
    assert client.get("/api/findings/summary").json()["suppressed"] == 1
    assert len(client.get("/api/rules").json()) > 30


def test_auth_required(db, real_sign_in):
    client = TestClient(create_app())
    assert client.get("/api/summary").status_code == 401
    assert client.get("/api/health").status_code == 200


def test_monthly_billing_report_and_excel(db):
    import io

    from openpyxl import load_workbook

    db[dbmod.ACCOUNTS].insert_many([{"_id": "111111111111", "name": "prod", "ou": "Production"}])
    db[dbmod.META].insert_one({"_id": "finops", "cost_metric": "UnblendedCost",
                               "billing_account_names": {"333333333333": "member-only-in-billing"}})
    rows = [("2026-05", "111111111111", "Amazon EC2", 3000.0), ("2026-05", "111111111111", "Tax", 0.0),
            ("2026-06", "111111111111", "Amazon EC2", 3100.0), ("2026-06", "333333333333", "Amazon S3", 120.5),
            ("2026-07", "111111111111", "Amazon EC2", 9999.0)]
    for m, a, s, v in rows:
        db[dbmod.COSTS_MONTHLY].insert_one({"_id": f"{m}#{a}#{s}", "month": m, "account_id": a, "service": s, "amount": v})
    client = TestClient(create_app())

    months = client.get("/api/costs/months").json()["months"]
    assert [m["month"] for m in months] == ["2026-07", "2026-06", "2026-05"]

    rep = client.get("/api/costs/monthly", params={"months": "2026-06,2026-05"}).json()
    assert [m["month"] for m in rep["months"]] == ["2026-05", "2026-06"]
    assert rep["grand_total"] == 6220.5 and rep["totals"] == {"2026-05": 3000.0, "2026-06": 3220.5}
    prod, member = rep["accounts"]
    assert prod["name"] == "prod" and prod["ou"] == "Production" and prod["months"] == {"2026-05": 3000.0, "2026-06": 3100.0}
    assert [s["service"] for s in prod["services"]] == ["Amazon EC2"]  # zero-cost Tax row dropped
    assert member["name"] == "member-only-in-billing" and member["total"] == 120.5

    one = client.get("/api/costs/monthly", params={"months": "2026-06", "account_id": "333333333333"}).json()
    assert [a["account_id"] for a in one["accounts"]] == ["333333333333"]
    assert client.get("/api/costs/monthly", params={"months": "2026-13"}).status_code == 400
    assert [m["month"] for m in client.get("/api/costs/monthly").json()["months"]] == ["2026-05", "2026-06", "2026-07"]

    r = client.get("/api/costs/monthly/export.xlsx", params={"months": "2026-05,2026-06"})
    assert r.status_code == 200 and "2026-05_to_2026-06" in r.headers["content-disposition"]
    wb = load_workbook(io.BytesIO(r.content))
    assert wb.sheetnames == ["By account", "By account & service", "By service"]
    ws = wb["By account"]
    assert [c.value for c in ws[4]] == ["Account ID", "Account name", "OU", "May 2026", "Jun 2026", "Total",
                                        "Own billing total", "Difference"]
    assert [c.value for c in ws[5]] == ["111111111111", "prod", "Production", 3000.0, 3100.0, 6100.0, None, None]
    assert ws["A7"].value == "Total" and ws["D7"].value == "=SUM(D5:D6)"


def test_billing_source_member_and_comparison(db):
    db[dbmod.ACCOUNTS].insert_many([{"_id": "111111111111", "name": "prod"}, {"_id": "222222222222", "name": "dev"}])
    db[dbmod.META].insert_one({"_id": "finops", "own_billing": {
        "111111111111": {"ok": True}, "222222222222": {"ok": False, "error": "AccessDenied: ce:GetCostAndUsage"}}})
    for coll, acct, amt in [(dbmod.COSTS_MONTHLY, "111111111111", 1000.0), (dbmod.COSTS_MONTHLY, "222222222222", 50.0),
                            (dbmod.COSTS_MONTHLY_OWN, "111111111111", 940.0)]:
        db[coll].insert_one({"_id": f"2026-06#{acct}#EC2", "month": "2026-06", "account_id": acct, "service": "EC2", "amount": amt})
    client = TestClient(create_app())

    org = client.get("/api/costs/monthly", params={"months": "2026-06"}).json()
    assert org["source"] == "organization" and org["grand_total"] == 1050.0
    prod = next(a for a in org["accounts"] if a["name"] == "prod")
    assert prod["compare"] == {"months": {"2026-06": 940.0}, "total": 940.0, "difference": 60.0}
    assert next(a for a in org["accounts"] if a["name"] == "dev")["compare"] is None

    own = client.get("/api/costs/monthly", params={"months": "2026-06", "source": "member"}).json()
    assert own["source"] == "member" and own["grand_total"] == 940.0 and own["compare_total"] == 1050.0
    assert own["accounts"][0]["compare"]["difference"] == -60.0
    assert own["unavailable"] == [{"account_id": "222222222222", "name": "dev", "other_total": 50.0,
                                   "error": "AccessDenied: ce:GetCostAndUsage"}]
    months = client.get("/api/costs/months", params={"source": "member"}).json()
    assert [m["month"] for m in months["months"]] == ["2026-06"]
    assert months["own_billing"] == {"accounts_ok": 1, "accounts_failed": 1}
    assert client.get("/api/costs/monthly", params={"source": "bogus"}).status_code == 422

    r = client.get("/api/costs/monthly/export.xlsx", params={"months": "2026-06", "source": "member"})
    assert r.status_code == 200 and "own-billing" in r.headers["content-disposition"]
    import io

    from openpyxl import load_workbook
    ws = load_workbook(io.BytesIO(r.content))["By account"]
    assert [c.value for c in ws[4]][-3:] == ["Total", "Organization view total", "Difference"]
    assert [c.value for c in ws[5]][-3:] == [940.0, 1000.0, -60.0]
