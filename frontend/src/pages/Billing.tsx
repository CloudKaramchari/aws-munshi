import { Fragment, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { download, useApi } from "../api";
import { Card, ErrorBox, Kpi, Loading, money, Tabs, timeAgo } from "../components/ui";

interface MonthInfo { month: string; label: string; total: number; accounts: number; partial: boolean }
interface MonthsResp { months: MonthInfo[]; ingested_at: string | null; metric: string | null; own_billing?: { accounts_ok: number; accounts_failed: number } }
type Source = "organization" | "member";
interface Compare { months: ByMonth; total: number; difference: number }
type ByMonth = Record<string, number>;
interface ServiceRow { service: string; months: ByMonth; total: number }
interface AccountRow { account_id: string; name: string; ou?: string | null; email?: string | null; months: ByMonth; total: number; services: ServiceRow[]; pre_org_months?: string[]; compare?: Compare | null }
interface Report {
  source: Source;
  source_label: string;
  compare_label: string;
  compare_total: number;
  unavailable: { account_id: string; name: string; other_total: number; error?: string | null }[];
  months: { month: string; label: string; partial: boolean }[];
  accounts: AccountRow[];
  services: ServiceRow[];
  totals: ByMonth;
  grand_total: number;
  metric: string;
  currency: string;
}

const thisMonth = () => new Date().toISOString().slice(0, 7);
const shortLabel = (m: string) => new Date(`${m}-01T00:00:00Z`).toLocaleString("en-US", { month: "short", timeZone: "UTC" });

/** Preset -> months, taken from the months that actually have data. */
function preset(all: MonthInfo[], key: string): string[] {
  const full = all.filter((m) => m.month !== thisMonth()).map((m) => m.month); // newest first
  switch (key) {
    case "last": return full.slice(0, 1);
    case "3": return full.slice(0, 3);
    case "6": return full.slice(0, 6);
    case "12": return full.slice(0, 12);
    case "ytd": return all.map((m) => m.month).filter((m) => m.startsWith(thisMonth().slice(0, 4)));
    case "mtd": return all.some((m) => m.month === thisMonth()) ? [thisMonth()] : [];
    default: return [];
  }
}

const PRESETS = [
  { key: "last", label: "Last month" },
  { key: "3", label: "Last 3 months" },
  { key: "6", label: "Last 6 months" },
  { key: "12", label: "Last 12 months" },
  { key: "ytd", label: "This year" },
  { key: "mtd", label: "This month" },
];

/** Difference between this source and the other one for an account (or the total). */
function CompareCell({ compare, label, bold }: { compare?: Compare | null; label: string; bold?: boolean }) {
  if (!compare) return <td className="num muted small" title={`Not in the ${label}`}>not available</td>;
  const d = compare.difference;
  const same = Math.abs(d) < 1;
  return (
    <td className={`num ${same ? "muted" : "delta-attn"}`} title={`${label}: ${money(compare.total, 2)}`}>
      {same ? "✓ same" : (bold ? <b>{d > 0 ? "+" : ""}{money(d, 2)}</b> : <>{d > 0 ? "+" : ""}{money(d, 2)}</>)}
      {!same && <div className="small muted">{label.startsWith("Org") ? "Org" : "own"}: {money(compare.total, 0)}</div>}
    </td>
  );
}

export default function Billing() {
  const [params, setParams] = useSearchParams();
  const source: Source = params.get("source") === "member" ? "member" : "organization";
  const { data: avail, error: availError } = useApi<MonthsResp>("/costs/months", { source });
  const all = avail?.months ?? [];

  // No ?months= in the URL: default to the last 3 full months. ?months= (empty) means "cleared".
  const selected = useMemo(() => {
    if (!params.has("months")) return preset(all, "3").sort();
    return [...new Set((params.get("months") ?? "").split(",").filter(Boolean))].sort();
  }, [params, all]);
  const account = params.get("account") ?? "";

  const update = (months: string[], acct = account, src: Source = source) => {
    const next = new URLSearchParams();
    next.set("months", [...months].sort().join(","));
    if (acct) next.set("account", acct);
    if (src === "member") next.set("source", src);
    setParams(next, { replace: true });
  };
  const toggle = (m: string) => update(selected.includes(m) ? selected.filter((x) => x !== m) : [...selected, m]);
  const activePreset = PRESETS.find((p) => {
    const ms = preset(all, p.key).sort();
    return ms.length > 0 && ms.join() === selected.join();
  })?.key;

  const query = selected.length ? { months: selected.join(","), account_id: account || undefined, source } : null;
  const { data: report, error } = useApi<Report>(query ? "/costs/monthly" : null, query ?? undefined);
  // With one account picked, the dropdown still lists every account billed in these months.
  const { data: unfiltered } = useApi<Report>(query && account ? "/costs/monthly" : null, query ? { months: query.months, source } : undefined);

  const [open, setOpen] = useState<Record<string, boolean>>({});
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState<string | null>(null);
  const exportXlsx = async () => {
    if (!query) return;
    setExporting(true);
    setExportError(null);
    try {
      const span = selected.length > 1 ? `${selected[0]}_to_${selected[selected.length - 1]}` : selected[0];
      await download("/costs/monthly/export.xlsx", query, `munshi-billing-${span}${source === "member" ? "-own-billing" : ""}.xlsx`);
    } catch (e) {
      setExportError(String((e as Error).message ?? e));
    } finally {
      setExporting(false);
    }
  };

  if (availError) return <ErrorBox error={availError} />;
  if (!avail) return <Loading />;

  // Group available months by year for the picker (oldest -> newest inside a year).
  const years = [...new Set(all.map((m) => m.month.slice(0, 4)))].sort().reverse();
  const accountsForFilter = (account ? unfiltered?.accounts : report?.accounts) ?? [];
  const months = report?.months ?? [];
  const avg = months.length ? (report?.grand_total ?? 0) / months.length : 0;
  const last2 = months.slice(-2);
  const change = (row: ByMonth) => {
    if (last2.length < 2) return null;
    const [a, b] = [row[last2[0].month] ?? 0, row[last2[1].month] ?? 0];
    return { delta: b - a, pct: a ? ((b - a) / a) * 100 : null };
  };

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Billing</h1>
          <p>
            Month-wise AWS bill for every member account, from {source === "member" ? "each account's own" : "the management account's"} Cost Explorer ({avail.metric ?? "UnblendedCost"}, USD).
            {avail.ingested_at && <> Updated {timeAgo(avail.ingested_at)}.</>}
          </p>
        </div>
        <button className="btn primary" onClick={exportXlsx} disabled={!report || exporting || !report.accounts.length}>
          {exporting ? "Preparing…" : "Download Excel"}
        </button>
      </div>
      <ErrorBox error={exportError} />

      <Card title="Billing source" style={{ marginBottom: 16 }}
        actions={<Tabs value={source} onChange={(v) => update(selected, account, v)}
          options={[{ value: "organization", label: "Organization view" }, { value: "member", label: "Member accounts' own billing" }]} />}>
        <p className="small" style={{ margin: 0, color: "var(--text-2)" }}>
          {source === "organization"
            ? <>The management (payer) account's Cost Explorer, split by member account. Months before an account joined the Organization come from its own billing (marked ⓘ).</>
            : <>Each account's own Cost Explorer, read through its <span className="mono">MunshiReadOnly</span> role (needs <span className="mono">ce:GetCostAndUsage</span>).
              Shared Savings Plans, Reserved Instances and Organization-level credits can make these differ from the Organization view.</>}
          {avail.own_billing && (avail.own_billing.accounts_ok + avail.own_billing.accounts_failed) > 0 && (
            <span className="muted"> Own billing read for {avail.own_billing.accounts_ok} account{avail.own_billing.accounts_ok === 1 ? "" : "s"}
              {avail.own_billing.accounts_failed > 0 && <span className="delta-up">, failed for {avail.own_billing.accounts_failed}</span>}.</span>
          )}
        </p>
      </Card>

      {all.length === 0 ? (
        <Card>
          <div className="empty">
            <b>No monthly billing data {source === "member" ? "from the accounts' own Cost Explorer " : ""}yet.</b>
            {source === "member" ? <p>Each member's <span className="mono">MunshiReadOnly</span> role needs <span className="mono">ce:GetCostAndUsage</span>, and
              member accounts must be allowed to use Cost Explorer (management account → Billing → Cost Management preferences). Then use <b>Refresh costs</b>.</p> :
            <p>Add a connection to the <b>management (payer) account</b> on the Connections page, then use <b>Refresh costs</b>.
              Its credentials need <span className="mono">ce:GetCostAndUsage</span>. From the management account, Cost Explorer
              returns the bill of every member account.</p>}
          </div>
        </Card>
      ) : (
        <>
          <Card title="Months" sub="Pick a preset, or &quot;Clear months&quot; and click the ones you want (for example May and June). Partial months are marked *." style={{ marginBottom: 16 }}>
            <div className="chips" style={{ marginBottom: 12 }}>
              {PRESETS.map((p) => (
                <button key={p.key} className={`chip ${activePreset === p.key ? "on" : ""}`} onClick={() => update(preset(all, p.key))}
                  disabled={!preset(all, p.key).length}>{p.label}</button>
              ))}
            </div>
            {years.map((y) => (
              <div key={y} className="month-row">
                <span className="muted small month-year">{y}</span>
                <div className="chips">
                  {all.filter((m) => m.month.startsWith(y)).sort((a, b) => a.month.localeCompare(b.month)).map((m) => (
                    <button key={m.month} className={`chip ${selected.includes(m.month) ? "on" : ""}`} onClick={() => toggle(m.month)}
                      title={`${m.label}: ${money(m.total)} across ${m.accounts} account(s)${m.partial ? " · partial / estimated" : ""}`}>
                      {shortLabel(m.month)}{m.partial ? "*" : ""}
                    </button>
                  ))}
                </div>
              </div>
            ))}
            <div style={{ display: "flex", gap: 8, alignItems: "center", marginTop: 12, flexWrap: "wrap" }}>
              <label className="small muted" htmlFor="acct">Account</label>
              <select id="acct" value={account} onChange={(e) => update(selected, e.target.value)}>
                <option value="">All member accounts</option>
                {(account && !accountsForFilter.some((a) => a.account_id === account) ? [{ account_id: account, name: account }] : [])
                  .concat(accountsForFilter.map((a) => ({ account_id: a.account_id, name: a.name })))
                  .map((a) => <option key={a.account_id} value={a.account_id}>{a.name} ({a.account_id})</option>)}
              </select>
              {selected.length > 0 && <button className="btn sm" onClick={() => update([])} title="Deselect all months, then click the ones you want">Clear months</button>}
            </div>
          </Card>

          {!selected.length ? <Card><div className="empty">Click one or more months above.</div></Card> : error ? <ErrorBox error={error} /> : !report ? <Loading /> : (
            <>
              <div className="grid kpis">
                <Kpi label={`Total · ${months.length} month${months.length > 1 ? "s" : ""}`} value={money(report.grand_total)}
                  hint={months.length > 1 ? `${months[0].label} – ${months[months.length - 1].label}` : months[0]?.label} />
                <Kpi label="Average per month" value={money(avg)} />
                <Kpi label="Accounts billed" value={report.accounts.length} />
                <Kpi label="Top account" value={report.accounts[0] ? money(report.accounts[0].total) : "—"} hint={report.accounts[0]?.name} />
              </div>

              <Card title="Bill by account" sub="Click an account to see its services" style={{ marginBottom: 16 }}>
                <div className="table-wrap">
                  <table className="data billing">
                    <thead>
                      <tr>
                        <th>Account</th>
                        {months.map((m) => <th key={m.month} className="num">{m.label}{m.partial ? "*" : ""}</th>)}
                        <th className="num">Total</th>
                        {last2.length === 2 && <th className="num">Change {shortLabel(last2[0].month)}→{shortLabel(last2[1].month)}</th>}
                        <th className="num" title={`Total minus the ${report.compare_label}`}>vs {source === "organization" ? "own billing" : "Organization"}</th>
                        <th className="num">Share</th>
                      </tr>
                    </thead>
                    <tbody>
                      {report.accounts.map((a) => {
                        const c = change(a.months);
                        const isOpen = !!open[a.account_id];
                        return (
                          <Fragment key={a.account_id}>
                            <tr className="click" onClick={() => setOpen({ ...open, [a.account_id]: !isOpen })}>
                              <td>
                                <span className="caret">{isOpen ? "▾" : "▸"}</span> <b>{a.name}</b>
                                <div className="muted small mono">{a.account_id}{a.ou ? ` · ${a.ou}` : ""}</div>
                                {!!a.pre_org_months?.length && (
                                  <div className="small" style={{ color: "var(--text-2)" }} title="AWS shows the management account a member's costs only from the day it joined. These months come from the member account's own Cost Explorer.">
                                    ⓘ {a.pre_org_months.map(shortLabel).join(", ")}: from the account's own billing (before joining the Organization)
                                  </div>
                                )}
                              </td>
                              {months.map((m) => <td key={m.month} className="num">{money(a.months[m.month], 2)}</td>)}
                              <td className="num"><b>{money(a.total, 2)}</b></td>
                              {c && <td className={`num ${c.delta > 0 ? "delta-up" : "delta-down"}`}>{c.delta > 0 ? "+" : ""}{money(c.delta, 0)}{c.pct !== null && ` (${c.pct > 0 ? "+" : ""}${c.pct.toFixed(1)}%)`}</td>}
                              <CompareCell compare={a.compare} label={report.compare_label} />
                              <td className="num muted">{report.grand_total ? ((a.total / report.grand_total) * 100).toFixed(1) : "0.0"}%</td>
                            </tr>
                            {isOpen && a.services.map((s) => (
                              <tr key={s.service} className="sub-row">
                                <td className="small" style={{ paddingLeft: 28 }}>{s.service}</td>
                                {months.map((m) => <td key={m.month} className="num small">{money(s.months[m.month], 2)}</td>)}
                                <td className="num small">{money(s.total, 2)}</td>
                                {last2.length === 2 && (() => { const sc = change(s.months)!; return <td className={`num small ${sc.delta > 0 ? "delta-up" : "delta-down"}`}>{sc.delta > 0 ? "+" : ""}{money(sc.delta, 0)}</td>; })()}
                                <td />
                                <td className="num small muted">{a.total ? ((s.total / a.total) * 100).toFixed(1) : "0.0"}%</td>
                              </tr>
                            ))}
                          </Fragment>
                        );
                      })}
                    </tbody>
                    <tfoot>
                      <tr>
                        <td><b>Total</b></td>
                        {months.map((m) => <td key={m.month} className="num"><b>{money(report.totals[m.month], 2)}</b></td>)}
                        <td className="num"><b>{money(report.grand_total, 2)}</b></td>
                        {(() => { const c = change(report.totals); return c && <td className={`num ${c.delta > 0 ? "delta-up" : "delta-down"}`}><b>{c.delta > 0 ? "+" : ""}{money(c.delta, 0)}</b>{c.pct !== null && ` (${c.pct > 0 ? "+" : ""}${c.pct.toFixed(1)}%)`}</td>; })()}
                        <CompareCell compare={{ months: {}, total: report.compare_total, difference: Math.round((report.grand_total - report.compare_total) * 100) / 100 }} label={report.compare_label} bold />
                        <td className="num muted">100%</td>
                      </tr>
                    </tfoot>
                  </table>
                </div>
                {report.unavailable.length > 0 && (
                  <div className="check-problems" style={{ marginTop: 12 }}>
                    <b>{report.unavailable.length} account{report.unavailable.length > 1 ? "s" : ""} billed in the {report.compare_label} {report.unavailable.length > 1 ? "are" : "is"} missing here</b>
                    {report.unavailable.map((u) => (
                      <div key={u.account_id} className="small">
                        <b>{u.name}</b> <span className="mono muted">{u.account_id}</span> · {money(u.other_total, 2)} in the other source
                        {u.error && <div className="check-error">{u.error}</div>}
                      </div>
                    ))}
                  </div>
                )}
                {months.some((m) => m.partial) && <p className="muted small" style={{ marginBottom: 0 }}>* Month to date or still estimated by AWS: final figures can change until the invoice closes.</p>}
              </Card>

              <Card title="Bill by service" sub="All selected accounts">
                <div className="table-wrap">
                  <table className="data billing">
                    <thead>
                      <tr><th>Service</th>{months.map((m) => <th key={m.month} className="num">{m.label}{m.partial ? "*" : ""}</th>)}<th className="num">Total</th></tr>
                    </thead>
                    <tbody>
                      {report.services.map((s) => (
                        <tr key={s.service}>
                          <td>{s.service}</td>
                          {months.map((m) => <td key={m.month} className="num">{money(s.months[m.month], 2)}</td>)}
                          <td className="num"><b>{money(s.total, 2)}</b></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </Card>
            </>
          )}
        </>
      )}
    </>
  );
}
