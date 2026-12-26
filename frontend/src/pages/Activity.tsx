import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { download, useApi } from "../api";
import { Card, Drawer, ErrorBox, Kpi, Loading, num, Pager, timeAgo } from "../components/ui";

interface Entry {
  _id: string; at: string; actor: string; actor_role?: string | null; category: string; action: string; summary?: string | null;
  target?: string | null; reason?: string | null; outcome: "success" | "failure"; status: number; error?: string | null;
  method: string; path: string; route?: string | null; ip?: string | null; user_agent?: string | null;
  details?: { body?: Record<string, unknown>; query?: Record<string, unknown> };
}
interface ActivityPage {
  total: number; page: number; page_size: number; all_users: boolean; actors: string[]; categories: string[]; retention_days: number;
  stats: { failures: number; people: number; sign_ins: number; downloads: number };
  items: Entry[];
}

const PERIODS = [
  { value: "1", label: "Last 24 hours" }, { value: "7", label: "Last 7 days" }, { value: "30", label: "Last 30 days" },
  { value: "90", label: "Last 90 days" }, { value: "365", label: "Last 12 months" }, { value: "0", label: "All time" },
];

const fmt = (iso: string) => new Date(iso).toLocaleString(undefined, { year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });

/** Short browser description from a user-agent string. */
function browser(ua?: string | null) {
  if (!ua) return "—";
  const b = /Edg\//.test(ua) ? "Edge" : /Chrome\//.test(ua) ? "Chrome" : /Firefox\//.test(ua) ? "Firefox" : /Safari\//.test(ua) ? "Safari" : /python|curl|httpx|testclient/i.test(ua) ? "API client" : "Browser";
  const os = /Mac OS X/.test(ua) ? "macOS" : /Windows/.test(ua) ? "Windows" : /Android/.test(ua) ? "Android" : /iPhone|iPad/.test(ua) ? "iOS" : /Linux/.test(ua) ? "Linux" : "";
  return os ? `${b} on ${os}` : b;
}

export default function Activity() {
  const [params, setParams] = useSearchParams();
  const get = (k: string) => params.get(k) ?? "";
  const set = (k: string, v: string) => {
    const p = new URLSearchParams(params);
    v ? p.set(k, v) : p.delete(k);
    if (k !== "page") p.delete("page");
    setParams(p, { replace: true });
  };
  const days = get("days") || "30";
  const query = { days, actor: get("actor"), category: get("category"), outcome: get("outcome"), q: get("q") };
  const page = Number(get("page") || 1);
  const { data, error, loading } = useApi<ActivityPage>("/activity", { ...query, page, page_size: 50 });
  const [search, setSearch] = useState(get("q"));
  const [selected, setSelected] = useState<Entry | null>(null);
  const [exporting, setExporting] = useState(false);

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const toggle = (k: string, v: string) => set(k, get(k) === v ? "" : v);
  const filtered = !!(query.actor || query.category || query.outcome || query.q);

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Munshi audit log</h1>
          <p>Who did what in Munshi, when, and why: every change, download and sign-in.
            For changes inside your AWS accounts, see <Link to="/aws-activity">AWS activity</Link>.
            {data.all_users ? "" : " You can see your own activity; owners and admins see everyone's."}</p>
        </div>
        <button className="btn" disabled={exporting} onClick={async () => {
          setExporting(true);
          try { await download("/activity/export.csv", query, `munshi-activity-${new Date().toISOString().slice(0, 10)}.csv`); } finally { setExporting(false); }
        }}>{exporting ? "Exporting…" : "Export CSV"}</button>
      </div>

      <div className="grid kpis">
        <Kpi label="Actions" value={num(data.total)} hint={PERIODS.find((p) => p.value === days)?.label} title="Show everything"
          onClick={() => setParams(new URLSearchParams(days !== "30" ? { days } : {}), { replace: true })} />
        <Kpi label="People" value={num(data.stats.people)} hint="Who did something" />
        <Kpi label="Failed or refused" value={num(data.stats.failures)} hint="Errors and denied attempts"
          onClick={() => toggle("outcome", "failure")} active={get("outcome") === "failure"} />
        <Kpi label="Sign-ins" value={num(data.stats.sign_ins)} hint="Successful" onClick={() => toggle("category", "Sign-in")} active={get("category") === "Sign-in"} />
        <Kpi label="Downloads" value={num(data.stats.downloads)} hint="Bills, user lists, registers" onClick={() => toggle("category", "Downloads")} active={get("category") === "Downloads"} />
      </div>

      <Card title="Activity" sub={`Newest first · kept for ${data.retention_days} days · entries cannot be edited or deleted`}
        actions={<span className="muted small">{loading ? "Loading…" : `${num(data.total)} entries`}</span>}>
        <div className="filters">
          <form onSubmit={(e) => { e.preventDefault(); set("q", search); }} style={{ display: "contents" }}>
            <input type="search" placeholder="Search action, target, reason, error, IP" value={search} onChange={(e) => setSearch(e.target.value)} onBlur={() => set("q", search)} />
          </form>
          <select value={days} onChange={(e) => set("days", e.target.value === "30" ? "" : e.target.value)} aria-label="Period">
            {PERIODS.map((p) => <option key={p.value} value={p.value}>{p.label}</option>)}
          </select>
          {data.all_users && (
            <select value={get("actor")} onChange={(e) => set("actor", e.target.value)} aria-label="User">
              <option value="">All users</option>
              {data.actors.map((a) => <option key={a} value={a}>{a}</option>)}
            </select>
          )}
          <select value={get("category")} onChange={(e) => set("category", e.target.value)} aria-label="Area">
            <option value="">All areas</option>
            {data.categories.map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
          <select value={get("outcome")} onChange={(e) => set("outcome", e.target.value)} aria-label="Result">
            <option value="">Any result</option>
            <option value="success">Succeeded</option>
            <option value="failure">Failed or refused</option>
          </select>
          {filtered && <button className="btn sm" onClick={() => { setSearch(""); setParams(new URLSearchParams(days !== "30" ? { days } : {}), { replace: true }); }}>Clear filters</button>}
        </div>

        {data.items.length === 0 ? (
          <div className="empty"><b>No activity {filtered ? "matches these filters" : "in this period"}.</b>
            <p>Changes, downloads and sign-ins appear here as soon as they happen.</p></div>
        ) : (
          <div className="table-wrap">
            <table className="data activity">
              <thead><tr><th style={{ width: 150 }}>When</th><th>Who</th><th>What</th><th>Why</th><th style={{ width: 120 }}>Result</th></tr></thead>
              <tbody>
                {data.items.map((e) => (
                  <tr key={e._id} className="click" onClick={() => setSelected(e)}>
                    <td title={fmt(e.at)}><div>{timeAgo(e.at)}</div><div className="muted small">{fmt(e.at)}</div></td>
                    <td><div className="truncate" style={{ maxWidth: 220 }}>{e.actor}</div>{e.actor_role && <div className="muted small" style={{ textTransform: "capitalize" }}>{e.actor_role}</div>}</td>
                    <td>
                      <div><span className="pill act-cat">{e.category}</span> {e.action}</div>
                      {(e.target || e.summary) && <div className="small">{e.target && <b>{e.target}</b>}{e.target && e.summary ? " · " : ""}{e.summary && <span className="muted">{e.summary}</span>}</div>}
                    </td>
                    <td className="small">{e.reason ? <span className="act-reason">“{e.reason}”</span> : <span className="muted">—</span>}</td>
                    <td>{e.outcome === "success"
                      ? <span className="perm-ok">✓ Done</span>
                      : <><span className="perm-missing">✕ {e.status === 403 || e.status === 401 ? "Refused" : "Failed"}</span>{e.error && <div className="small muted truncate" style={{ maxWidth: 180 }} title={e.error}>{e.error}</div>}</>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <Pager page={data.page} pageSize={data.page_size} total={data.total} onPage={(p) => set("page", String(p))} />
      </Card>

      {selected && (
        <Drawer onClose={() => setSelected(null)}>
          <h3>{selected.action}</h3>
          <dl className="kv">
            <dt>When</dt><dd>{fmt(selected.at)} ({timeAgo(selected.at)})</dd>
            <dt>Who</dt><dd>{selected.actor}{selected.actor_role ? ` · ${selected.actor_role}` : ""}</dd>
            <dt>Area</dt><dd>{selected.category}</dd>
            {selected.target && <><dt>Target</dt><dd>{selected.target}</dd></>}
            {selected.summary && <><dt>Detail</dt><dd>{selected.summary}</dd></>}
            <dt>Why</dt><dd>{selected.reason ?? <span className="muted">No reason given</span>}</dd>
            <dt>Result</dt><dd>{selected.outcome === "success" ? "Succeeded" : "Failed"} (HTTP {selected.status}){selected.error ? `: ${selected.error}` : ""}</dd>
            <dt>From</dt><dd>{selected.ip ?? "—"} · {browser(selected.user_agent)}</dd>
            <dt>Request</dt><dd className="mono small">{selected.method} {selected.path}</dd>
          </dl>
          {selected.details && Object.keys(selected.details).length > 0 && (
            <>
              <h4>What was sent</h4>
              <p className="small muted">Passwords, keys and tokens are never stored: they show as [hidden].</p>
              <pre className="json">{JSON.stringify(selected.details, null, 2)}</pre>
            </>
          )}
        </Drawer>
      )}
    </>
  );
}
