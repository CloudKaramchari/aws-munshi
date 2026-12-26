import { Link, useNavigate } from "react-router-dom";
import { Account, Summary, useApi } from "../api";
import { HBars, SeverityStrip, SpendChart, Series } from "../components/charts";
import { Card, Delta, ErrorBox, Grade, Kpi, Loading, money, num, shortType, timeAgo } from "../components/ui";
import ScanButton from "./ScanButton";

export default function Overview() {
  const { data: s, error } = useApi<Summary>("/summary");
  const { data: trend } = useApi<{ dates: string[]; series: Series[] }>("/costs/trend", { days: 30, group_by: "service", top: 7 });
  const { data: accounts } = useApi<Account[]>("/accounts");
  const nav = useNavigate();

  if (error) return <ErrorBox error={error} />;
  if (!s) return <Loading />;
  const sec = s.findings.security ?? {};
  const topTypes = Object.entries(s.resources_by_type).sort((a, b) => b[1] - a[1]).slice(0, 8);

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Cloud overview</h1>
          <p>
            {s.accounts} accounts · {s.regions} regions · last scan {timeAgo(s.last_scan?.finished_at ?? s.last_scan?.started_at)}
            {s.last_scan && s.last_scan.status !== "completed" && <> · <Link to="/scans">{s.last_scan.status.replace(/_/g, " ")}</Link></>}
          </p>
        </div>
        <ScanButton />
      </div>

      {(s.demo_data || s.connections === 0) && (
        <div className="card" style={{ marginBottom: 16, display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, flexWrap: "wrap", borderColor: "var(--accent)" }}>
          <div>
            <b>{s.demo_data ? "You are viewing demo data." : "No AWS accounts connected yet."}</b>{" "}
            <span className="muted">Connect your AWS account with a read-only IAM role or an access key to see your own inventory, costs and risks.</span>
          </div>
          <Link className="btn primary" to="/connections" style={{ textDecoration: "none" }}>Connect AWS account</Link>
        </div>
      )}

      <div className="grid kpis">
        <Kpi to="/finops" label="Spend month-to-date" value={money(s.cost.mtd)} hint={<><Delta current={s.cost.mtd} previous={s.cost.last_month_same_period} /> vs same period last month</>} />
        <Kpi to="/billing" label="Forecast this month" value={money(s.cost.forecast)} hint={`Last month ${money(s.cost.last_month)}`} />
        <Kpi to="/finops" label="Potential savings / month" value={money(s.savings_monthly)} hint={<Link to="/finops">{s.cost.forecast ? `${((s.savings_monthly / s.cost.forecast) * 100).toFixed(1)}% of forecast` : "View opportunities"}</Link>} />
        <Kpi to="/risk" label="Risk score" value={<Grade grade={s.risk.grade} score={s.risk.score} />} hint={`${s.risk.accounts_at_risk} accounts below 60`} />
        <Kpi to="/risk?category=security&severity=critical%2Chigh" label="Critical + high findings" value={num((sec.critical ?? 0) + (sec.high ?? 0))} hint={<Link to="/risk">{sec.critical ?? 0} critical</Link>} />
        <Kpi to="/inventory" label="Resources tracked" value={num(s.resources)} hint={s.anomalies_7d ? <Link to="/finops">{s.anomalies_7d} cost anomalies (7d)</Link> : "No cost anomalies (7d)"} />
      </div>

      <div className="grid cols-3" style={{ marginBottom: 16 }}>
        <Card title="Daily spend by service" sub="Last 30 days · Cost Explorer">
          {trend ? <SpendChart dates={trend.dates} series={trend.series} /> : <Loading />}
        </Card>
        <Card title="Open security findings" sub="By severity">
          <SeverityStrip counts={sec} />
          <h2 style={{ marginTop: 20 }}>Inventory by type</h2>
          <p className="sub">Active resources</p>
          <HBars
            rows={topTypes.map(([t, n]) => ({ key: t, label: shortType(t), value: n }))}
            format={num}
            onClick={(t) => nav(`/inventory?resource_type=${encodeURIComponent(t)}`)}
          />
        </Card>
      </div>

      <Card title="Accounts needing attention" sub="Lowest risk score first">
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr><th>Account</th><th>OU</th><th>Risk</th><th className="num">Critical</th><th className="num">High</th><th className="num">Spend MTD</th><th className="num">Savings / mo</th></tr>
            </thead>
            <tbody>
              {(accounts ?? []).slice().sort((a, b) => a.risk_score - b.risk_score).slice(0, 6).map((a) => (
                <tr key={a.id} className="click" onClick={() => nav(`/risk?account_id=${a.id}`)}>
                  <td><b>{a.name}</b> <span className="muted mono">{a.id}</span></td>
                  <td>{a.ou ?? "—"}</td>
                  <td><Grade grade={a.risk_grade} score={a.risk_score} /></td>
                  <td className="num">{a.security_findings.critical}</td>
                  <td className="num">{a.security_findings.high}</td>
                  <td className="num">{money(a.mtd_cost)}</td>
                  <td className="num">{money(a.savings_monthly)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </>
  );
}
