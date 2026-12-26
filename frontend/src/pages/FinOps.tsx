import { useState } from "react";
import { Summary, useApi } from "../api";
import { HBars, SpendChart, Series } from "../components/charts";
import FindingsTable from "../components/FindingsTable";
import { Card, Delta, ErrorBox, Kpi, Loading, money, num, scrollToId, Tabs } from "../components/ui";

interface Overview {
  savings_by_rule: { rule_id: string; title: string; count: number; savings: number }[];
  total_savings: number;
  tag_compliance: { required_tags: string[]; taggable_resources: number; non_compliant: number; compliance_pct: number };
  commitments: Record<string, number>;
  cost_metric: string | null;
}
interface BreakdownRow { key: string; label: string; mtd: number; prev_same_period: number; last_month: number; delta: number; delta_pct: number | null }
interface Anomaly { id: string; date: string; account_name: string; service: string; amount: number; baseline: number; delta: number; pct_change: number | null; severity: string }

export default function FinOps() {
  const [groupBy, setGroupBy] = useState<"service" | "account_id">("service");
  const [days, setDays] = useState(90);
  const [rule, setRule] = useState<string>("");
  const { data: s } = useApi<Summary>("/summary");
  const { data: ov, error } = useApi<Overview>("/finops/overview");
  const { data: trend } = useApi<{ dates: string[]; series: Series[] }>("/costs/trend", { days, group_by: groupBy, top: 7 });
  const { data: breakdown } = useApi<BreakdownRow[]>("/costs/breakdown", { group_by: groupBy });
  const { data: anomalies } = useApi<Anomaly[]>("/costs/anomalies", { days: 30 });

  if (error) return <ErrorBox error={error} />;
  if (!ov || !s) return <Loading />;
  const c = ov.commitments;

  return (
    <>
      <div className="page-head">
        <div>
          <h1>FinOps</h1>
          <p>Actual spend from Cost Explorer ({ov.cost_metric ?? "UnblendedCost"}) plus waste found in the inventory.</p>
        </div>
      </div>

      <div className="grid kpis">
        <Kpi label="Spend month-to-date" value={money(s.cost.mtd)} hint={<><Delta current={s.cost.mtd} previous={s.cost.last_month_same_period} /> vs last month</>}
          onClick={() => scrollToId("finops-mtd")} title="Show spend by service and account" />
        <Kpi label="Forecast" value={money(s.cost.forecast)} hint={`Last month ${money(s.cost.last_month)}`} to="/billing" title="Open the monthly bill" />
        <Kpi label="Identified savings / month" value={money(ov.total_savings)} hint={`${money(ov.total_savings * 12)} annualised`}
          onClick={() => { setRule(""); scrollToId("finops-backlog"); }} title="Show every saving, biggest first" />
        <Kpi onClick={() => scrollToId("finops-savings")} title="Show savings opportunities" label="Savings Plans coverage" value={c.savings_plans_coverage_pct !== undefined ? `${c.savings_plans_coverage_pct}%` : "—"} hint={c.savings_plans_utilization_pct !== undefined ? `${c.savings_plans_utilization_pct}% utilisation` : "No Savings Plans data"} />
        <Kpi to="/inventory" title="Open the inventory (use the Tag filter)" label="Tag compliance" value={`${ov.tag_compliance.compliance_pct}%`} hint={`${num(ov.tag_compliance.non_compliant)} resources missing ${ov.tag_compliance.required_tags.join("/")}`} />
      </div>

      <Card
        title={`Daily spend by ${groupBy === "service" ? "service" : "account"}`}
        sub="Click legend entries to hide a series"
        actions={
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <Tabs value={groupBy} onChange={setGroupBy} options={[{ value: "service", label: "Service" }, { value: "account_id", label: "Account" }]} />
            <Tabs value={String(days)} onChange={(v) => setDays(Number(v))} options={[{ value: "30", label: "30d" }, { value: "90", label: "90d" }, { value: "180", label: "180d" }]} />
          </div>
        }
        style={{ marginBottom: 16 }}
      >
        {trend ? <SpendChart dates={trend.dates} series={trend.series} height={300} /> : <Loading />}
      </Card>

      <div className="grid cols-2" style={{ marginBottom: 16 }}>
        <Card id="finops-savings" title="Savings opportunities" sub="Estimated monthly savings by rule · click to filter">
          <HBars
            rows={ov.savings_by_rule.filter((r) => r.savings > 0).map((r) => ({ key: r.rule_id, label: `${r.title} (${r.count})`, value: r.savings, color: rule === r.rule_id ? "var(--s2)" : "var(--s1)" }))}
            format={(v) => money(v)}
            stacked
            onClick={(k) => setRule(rule === k ? "" : k)}
          />
        </Card>
        <Card title="Cost anomalies" sub="Last 30 days · day-over-baseline spikes">
          {!anomalies ? <Loading /> : anomalies.length === 0 ? <div className="empty">No anomalies detected.</div> : (
            <div className="table-wrap">
              <table className="data">
                <thead><tr><th>Day</th><th>Where</th><th className="num">Spend vs baseline</th></tr></thead>
                <tbody>
                  {anomalies.slice(0, 8).map((a) => (
                    <tr key={a.id}>
                      <td style={{ whiteSpace: "nowrap" }}>{a.date}</td>
                      <td><b>{a.service}</b><div className="muted small">{a.account_name}</div></td>
                      <td className="num" style={{ whiteSpace: "nowrap" }}>
                        {money(a.amount)} <span className="muted">vs {money(a.baseline)}</span>
                        <div className="small delta-up">+{money(a.delta)}{a.pct_change !== null && ` (+${a.pct_change.toFixed(0)}%)`}</div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </div>

      <Card id="finops-mtd" title={`Month-to-date by ${groupBy === "service" ? "service" : "account"}`} sub="Compared with the same days last month" style={{ marginBottom: 16 }}>
        <div className="table-wrap">
          <table className="data">
            <thead><tr><th>{groupBy === "service" ? "Service" : "Account"}</th><th className="num">MTD</th><th className="num">Same period last month</th><th className="num">Change</th><th className="num">Last month total</th></tr></thead>
            <tbody>
              {(breakdown ?? []).slice(0, 15).map((r) => (
                <tr key={r.key}>
                  <td>{r.label}</td>
                  <td className="num">{money(r.mtd)}</td>
                  <td className="num">{money(r.prev_same_period)}</td>
                  <td className={`num ${r.delta > 0 ? "delta-up" : "delta-down"}`}>{r.delta > 0 ? "+" : ""}{money(r.delta)}{r.delta_pct !== null && ` (${r.delta_pct > 0 ? "+" : ""}${r.delta_pct}%)`}</td>
                  <td className="num">{money(r.last_month)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      <Card id="finops-backlog" title="Optimisation backlog" sub={rule ? `Filtered: ${rule} · click the bar again to clear` : "All open cost findings, highest savings first"}>
        <FindingsTable query={{ category: "cost", rule_id: rule || undefined, sort: "savings" }} showSavings />
      </Card>
    </>
  );
}
