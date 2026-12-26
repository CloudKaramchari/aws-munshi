import { useSearchParams } from "react-router-dom";
import { Severity, SEVERITIES, useApi } from "../api";
import { HBars, SEVERITY_COLOR, SeverityStrip } from "../components/charts";
import FindingsTable from "../components/FindingsTable";
import { Card, ErrorBox, Grade, Kpi, Loading, num, scrollToId, SeverityBadge, Tabs } from "../components/ui";

interface Score { account_id: string; account_name: string; score: number; grade: string; counts: Record<Severity, number> }
interface FSummary {
  by_severity: Record<Severity, number>;
  by_rule: { rule_id: string; title: string; severity: Severity; count: number }[];
  new_7d: number;
  resolved_7d: number;
  suppressed: number;
}

export default function Risk() {
  const [params, setParams] = useSearchParams();
  const get = (k: string) => params.get(k) ?? "";
  const set = (k: string, v: string) => {
    const p = new URLSearchParams(params);
    v ? p.set(k, v) : p.delete(k);
    setParams(p, { replace: true });
  };
  const category = get("category") || "security";
  // KPI cards: show the matching findings in the list (click again to go back to all open findings).
  const show = (extra: Record<string, string>) => {
    const p = new URLSearchParams({ category });
    const same = Object.entries(extra).every(([k, v]) => get(k) === v);
    if (!same) Object.entries(extra).forEach(([k, v]) => p.set(k, v));
    setParams(p, { replace: true });
    scrollToId("findings-list");
  };
  const { data: scores, error } = useApi<Score[]>("/risk/scores");
  const { data: sum } = useApi<FSummary>("/findings/summary", { category });

  if (error) return <ErrorBox error={error} />;
  if (!scores || !sum) return <Loading />;
  const avg = scores.length ? Math.round(scores.reduce((a, s) => a + s.score, 0) / scores.length) : 100;

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Risk</h1>
          <p>Security posture across the organisation, mapped to CIS AWS Foundations and AWS FSBP controls.</p>
        </div>
        <Tabs value={category} onChange={(v) => set("category", v)} options={[{ value: "security", label: "Security" }, { value: "governance", label: "Governance" }]} />
      </div>

      <div className="grid kpis">
        <Kpi label="Org risk score" value={<Grade grade={avg >= 90 ? "A" : avg >= 75 ? "B" : avg >= 60 ? "C" : avg >= 40 ? "D" : "F"} score={avg} />} hint="Average across accounts"
          onClick={() => scrollToId("risk-scores")} title="Show the score of each account" />
        <Kpi label="Open findings" value={num(Object.values(sum.by_severity).reduce((a, b) => a + b, 0))} hint={`${sum.by_severity.critical} critical · ${sum.by_severity.high} high`}
          onClick={() => { setParams(new URLSearchParams({ category }), { replace: true }); scrollToId("findings-list"); }} title="Show all open findings" />
        <Kpi label="Critical + high" value={num((sum.by_severity.critical ?? 0) + (sum.by_severity.high ?? 0))} hint="Fix these first"
          onClick={() => show({ severity: "critical,high" })} active={get("severity") === "critical,high"} />
        <Kpi label="New in 7 days" value={num(sum.new_7d)} hint={`${num(sum.resolved_7d)} resolved in 7 days`}
          onClick={() => show({ sort: "recent" })} active={get("sort") === "recent"} title="Newest findings first" />
        <Kpi label="Accepted risks" value={num(sum.suppressed)} hint="Suppressed with justification"
          onClick={() => show({ status: "suppressed" })} active={get("status") === "suppressed"} />
      </div>

      <div className="grid cols-2" style={{ marginBottom: 16 }}>
        <Card id="risk-scores" title="Risk score by account" sub="Lowest first · click to filter findings">
          <div className="table-wrap">
            <table className="data">
              <thead><tr><th>Account</th><th>Score</th>{SEVERITIES.slice(0, 4).map((s) => <th key={s} className="num">{s[0].toUpperCase() + s.slice(1)}</th>)}</tr></thead>
              <tbody>
                {scores.map((s) => (
                  <tr key={s.account_id} className="click" onClick={() => set("account_id", get("account_id") === s.account_id ? "" : s.account_id)}
                    style={get("account_id") === s.account_id ? { outline: "2px solid var(--accent)", outlineOffset: -2 } : undefined}>
                    <td><b>{s.account_name}</b><div className="muted mono small">{s.account_id}</div></td>
                    <td><Grade grade={s.grade} score={s.score} /></td>
                    {SEVERITIES.slice(0, 4).map((sev) => <td key={sev} className="num">{s.counts[sev] ?? 0}</td>)}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
        <Card title="Severity distribution" sub="All open findings in this category">
          <SeverityStrip counts={sum.by_severity} />
          <h2 style={{ marginTop: 20 }}>Top failing controls</h2>
          <p className="sub">Click to filter</p>
          <HBars
            rows={sum.by_rule.slice(0, 10).map((r) => ({
              key: r.rule_id,
              label: <span style={{ display: "inline-flex", gap: 8, alignItems: "center" }}><SeverityBadge severity={r.severity} /> {r.title}</span>,
              value: r.count,
              color: SEVERITY_COLOR[r.severity],
            }))}
            format={num}
            stacked
            onClick={(k) => set("rule_id", get("rule_id") === k ? "" : k)}
          />
        </Card>
      </div>

      <Card
        id="findings-list"
        title="Findings"
        sub={[get("account_id") && `account ${get("account_id")}`, get("rule_id") && `rule ${get("rule_id")}`].filter(Boolean).join(" · ") || "All accounts"}
        actions={
          <div className="filters" style={{ margin: 0 }}>
            <select value={get("severity")} onChange={(e) => set("severity", e.target.value)} aria-label="Severity">
              <option value="">All severities</option>
              <option value="critical,high">Critical + high</option>
              {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
            <select value={get("status") || "open"} onChange={(e) => set("status", e.target.value)} aria-label="Status">
              <option value="open">Open</option><option value="suppressed">Suppressed</option><option value="resolved">Resolved</option><option value="all">All</option>
            </select>
            {(get("account_id") || get("rule_id") || get("sort") || get("severity") || get("status")) && <button className="btn sm" onClick={() => setParams(new URLSearchParams({ category }), { replace: true })}>Clear filters</button>}
          </div>
        }
      >
        <FindingsTable query={{ category, account_id: get("account_id") || undefined, rule_id: get("rule_id") || undefined, severity: get("severity") || undefined, status: get("status") || "open", sort: get("sort") || undefined }} />
      </Card>
    </>
  );
}
