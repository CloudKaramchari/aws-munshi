import datetime as dt

from munshi import db as dbmod
from munshi.finops import pricing
from munshi.finops.cost import ingest_costs
from munshi.risk.scoring import grade, risk_score
from munshi.rules import evaluate

NOW = dt.datetime(2026, 11, 9, tzinfo=dt.UTC)


def res(rtype, state="running", **cfg):
    return {"_id": f"k-{rtype}", "account_id": "111111111111", "region": "us-east-1", "scan_scope": "us-east-1",
            "resource_type": rtype, "resource_id": "r", "name": "r", "state": state, "tags": {}, "config": cfg,
            "monthly_cost": 100.0}


def rule_ids(resources):
    return {f["rule_id"] for f in evaluate(resources, now=NOW)}


def test_idle_vs_underutilized():
    idle = res("AWS::EC2::Instance", instance_type="m5.large", cpu_avg=1.0, cpu_max=4.0, metric_days=14, imds_v2_required=True)
    busyish = res("AWS::EC2::Instance", instance_type="m5.large", cpu_avg=15.0, cpu_max=30.0, metric_days=14, imds_v2_required=True)
    assert "EC2_IDLE" in rule_ids([idle]) and "EC2_UNDERUTILIZED" not in rule_ids([idle])
    assert "EC2_UNDERUTILIZED" in rule_ids([busyish]) and "EC2_IDLE" not in rule_ids([busyish])


def test_sg_severity_depends_on_usage():
    ingress = [{"protocol": "tcp", "from_port": 0, "to_port": 65535, "cidrs": ["0.0.0.0/0"]}]
    used = evaluate([res("AWS::EC2::SecurityGroup", "in-use", ingress=ingress, in_use=True)], now=NOW)
    unused = evaluate([res("AWS::EC2::SecurityGroup", "unused", ingress=ingress, in_use=False)], now=NOW)
    assert next(f for f in used if f["rule_id"] == "SG_OPEN_ALL")["severity"] == "critical"
    assert next(f for f in unused if f["rule_id"] == "SG_OPEN_ALL")["severity"] == "medium"


def test_eks_extended_support():
    findings = evaluate([res("AWS::EKS::Cluster", "ACTIVE", version="1.28", endpoint_public=False)], now=NOW)
    f = next(f for f in findings if f["rule_id"] == "EKS_EXTENDED_SUPPORT")
    assert f["est_monthly_savings"] == 365.0


def test_pricing():
    assert pricing.ec2_hourly("m5.large") == 0.096
    assert pricing.ec2_hourly("m5.8xlarge") == round(0.096 * 16, 4)
    assert pricing.is_graviton("m7g.large") and pricing.is_graviton("c7gn.large") and not pricing.is_graviton("g5.xlarge")
    assert pricing.is_previous_generation("m4.large") and not pricing.is_previous_generation("m6i.large")


def test_risk_score():
    assert risk_score({}) == 100
    assert risk_score({"critical": 1}) == 74  # capped
    assert risk_score({"low": 5}) > 90
    assert grade(risk_score({"high": 400})) == "F"


class FakeCE:
    def __init__(self, days):
        self.days = days

    def get_cost_and_usage(self, **kw):
        if kw.get("Granularity") == "MONTHLY":
            return {
                "DimensionValueAttributes": [{"Value": "333333333333", "Attributes": {"description": "member-not-scanned"}}],
                "ResultsByTime": [
                    {"TimePeriod": {"Start": "2026-05-01"}, "Estimated": False, "Groups": [
                        {"Keys": ["111111111111", "Amazon EC2"], "Metrics": {"UnblendedCost": {"Amount": "3000", "Unit": "USD"}}},
                        {"Keys": ["333333333333", "Amazon S3"], "Metrics": {"UnblendedCost": {"Amount": "120.5", "Unit": "USD"}}}]},
                    {"TimePeriod": {"Start": "2026-06-01"}, "Estimated": False, "Groups": [
                        {"Keys": ["111111111111", "Amazon EC2"], "Metrics": {"UnblendedCost": {"Amount": "3100", "Unit": "USD"}}}]},
                ],
            }
        results = []
        for i, day in enumerate(self.days):
            spike = 900.0 if i == len(self.days) - 1 else 0.0
            results.append({"TimePeriod": {"Start": day}, "Estimated": False, "Groups": [
                {"Keys": ["111111111111", "Amazon EC2"], "Metrics": {"UnblendedCost": {"Amount": str(100 + spike), "Unit": "USD"}}},
                {"Keys": ["222222222222", "Amazon S3"], "Metrics": {"UnblendedCost": {"Amount": "5", "Unit": "USD"}}},
            ]})
        return {"ResultsByTime": results}

    def get_cost_forecast(self, **kw):
        return {"Total": {"Amount": "1234.5"}}

    def get_savings_plans_coverage(self, **kw):
        return {"SavingsPlansCoverages": [{"Coverage": {"CoveragePercentage": "62.5", "OnDemandCost": "900"}}]}

    def get_savings_plans_utilization(self, **kw):
        return {"Total": {"Utilization": {"UtilizationPercentage": "97.1"}}}

    def get_reservation_coverage(self, **kw):
        return {"Total": {"CoverageHours": {"CoverageHoursPercentage": "10"}}}


def test_cost_ingest_and_anomaly(db):
    today = dt.date(2026, 11, 9)
    days = [(today - dt.timedelta(days=d)).isoformat() for d in range(31, 0, -1)]
    out = ingest_costs(db, ce=FakeCE(days), today=today, lookback_days=31)
    assert out["rows"] == 62
    anomalies = list(db[dbmod.ANOMALIES].find())
    assert len(anomalies) == 1 and anomalies[0]["service"] == "Amazon EC2" and anomalies[0]["delta"] == 900.0
    meta = db[dbmod.META].find_one({"_id": "finops"})
    assert meta["forecast"]["remaining_month"] == 1234.5
    assert meta["commitments"]["savings_plans_coverage_pct"] == 62.5
    assert out["monthly_rows"] == 3
    may = db[dbmod.COSTS_MONTHLY].find_one({"_id": "2026-05#333333333333#Amazon S3"})
    assert may["month"] == "2026-05" and may["amount"] == 120.5
    assert meta["billing_range"] == ["2025-11", "2026-11"]
    assert meta["billing_account_names"]["333333333333"] == "member-not-scanned"


def test_month_start_back():
    from munshi.finops.cost import month_start_back

    assert month_start_back(dt.date(2026, 12, 21), 12) == dt.date(2025, 12, 1)
    assert month_start_back(dt.date(2026, 3, 5), 3) == dt.date(2025, 12, 1)
    assert month_start_back(dt.date(2026, 3, 5), 0) == dt.date(2026, 3, 1)


def test_member_history_fills_pre_organization_months(db, monkeypatch):
    from munshi import connections
    from munshi.finops.billing import monthly_report
    from munshi.finops.cost import ingest_member_history

    today = dt.date(2026, 12, 21)  # daily window (90 days) starts 2026-09-22
    conn = {"_id": "c1", "name": "org", "account_id": "100000000000", "organization": True}
    monkeypatch.setattr(connections, "accounts_for", lambda c: [
        {"_id": "100000000000", "joined_at": dt.datetime(2026, 9, 1)},                       # management account
        {"_id": "200000000000", "name": "new-member", "joined_at": dt.datetime(2026, 10, 15)},  # joined recently
        {"_id": "250000000000", "name": "mid-member", "joined_at": dt.datetime(2026, 5, 10)},   # monthly window only
        {"_id": "300000000000", "name": "old-member", "joined_at": dt.datetime(2023, 1, 1)},    # before both windows
    ])
    asked = []
    row = lambda acct, svc, amt: {"Keys": [acct, svc], "Metrics": {"UnblendedCost": {"Amount": str(amt), "Unit": "USD"}}}

    class MemberCE:
        def __init__(self, acct):
            self.acct = acct

        def get_cost_and_usage(self, **kw):
            asked.append((self.acct, kw["Granularity"], kw["TimePeriod"]))
            if kw["Granularity"] == "MONTHLY":
                return {"ResultsByTime": [
                    {"TimePeriod": {"Start": "2026-06-01"}, "Groups": [row(self.acct, "Amazon EC2", 180)]},
                    {"TimePeriod": {"Start": "2026-10-01"}, "Groups": [row(self.acct, "Amazon EC2", 200),
                                                                       row("999999999999", "Amazon EC2", 7)]},  # its own old linked account
                ]}
            return {"ResultsByTime": [
                {"TimePeriod": {"Start": "2026-10-01"}, "Groups": [row(self.acct, "Amazon EC2", 6)]},
                {"TimePeriod": {"Start": "2026-10-15"}, "Groups": [row(self.acct, "Amazon EC2", 7)]},
            ]}

    class Session:
        def __init__(self, acct):
            self.acct = acct

        def client(self, *a, **kw):
            return MemberCE(self.acct)

    monkeypatch.setattr(connections, "session_for", lambda c, acct: Session(acct))

    # What the Organization (payer) view already stored: only from the join date.
    for month, svc, amt in [("2026-10", "Amazon EC2", 50.0), ("2026-10", "Amazon S3", 5.0), ("2026-11", "Amazon EC2", 300.0)]:
        db[dbmod.COSTS_MONTHLY].insert_one({"_id": f"{month}#200000000000#{svc}", "month": month, "account_id": "200000000000",
                                            "service": svc, "amount": amt, "source": "payer"})
    for day, amt in [("2026-10-15", 2.0), ("2026-10-16", 9.0)]:
        db[dbmod.COSTS].insert_one({"_id": f"{day}#200000000000#Amazon EC2", "date": day, "account_id": "200000000000",
                                    "service": "Amazon EC2", "amount": amt, "source": "payer"})

    out = ingest_member_history(db, conn, today=today)
    assert out["errors"] == [] and out["accounts"] == 4  # every account's own billing is read once
    full = {"Start": "2025-12-01", "End": "2026-12-21"}
    assert asked == [
        ("100000000000", "MONTHLY", full),
        ("200000000000", "MONTHLY", full),
        ("200000000000", "DAILY", {"Start": "2026-09-22", "End": "2026-10-16"}),  # recent joiner: through the join day
        ("250000000000", "MONTHLY", full),                                          # joined before the daily window
        ("300000000000", "MONTHLY", full),
    ]
    # Own billing is kept separately, for every account.
    own = {(r["account_id"], r["month"]): r["amount"] for r in db[dbmod.COSTS_MONTHLY_OWN].find()}
    assert own[("200000000000", "2026-10")] == 200.0 and ("300000000000", "2026-06") in own
    assert not any(a == "999999999999" for a, _ in own)
    # The Organization view is completed only up to each member's join month, and only for joins inside the window.
    assert not db[dbmod.COSTS_MONTHLY].find_one({"account_id": "300000000000"})
    assert not db[dbmod.COSTS_MONTHLY].find_one({"account_id": "100000000000"})
    status = db[dbmod.META].find_one({"_id": "finops"})["own_billing"]
    assert status["200000000000"]["ok"] is True

    rep = monthly_report(db, ["2026-06", "2026-10", "2026-11"], ["200000000000"])
    acct = rep["accounts"][0]
    assert acct["months"] == {"2026-06": 180.0, "2026-10": 200.0, "2026-11": 300.0}  # no double counting
    assert acct["pre_org_months"] == ["2026-06", "2026-10"]
    assert not db[dbmod.COSTS_MONTHLY].find_one({"account_id": "999999999999"})

    daily = {d["date"]: (d["amount"], d["source"]) for d in db[dbmod.COSTS].find({"account_id": "200000000000"})}
    assert daily == {"2026-10-01": (6.0, "member_account"),   # before joining: only the account itself has it
                     "2026-10-15": (7.0, "member_account"),   # join day: the account's full day replaces the partial one
                     "2026-10-16": (9.0, "payer")}            # after joining: Organization view kept

    # Member role without Cost Explorer access: reported, never fatal.
    def denied(c, acct):
        raise RuntimeError("AccessDenied: ce:GetCostAndUsage")
    monkeypatch.setattr(connections, "session_for", denied)
    out = ingest_member_history(db, conn, today=today)
    assert out["accounts"] == 0 and "(own billing)" in out["errors"][0]["source"]
    status = db[dbmod.META].find_one({"_id": "finops"})["own_billing"]
    assert status["200000000000"]["ok"] is False and "AccessDenied" in status["200000000000"]["error"]
