import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, download, useApi } from "../api";
import { useMe } from "../App";
import { HBars } from "../components/charts";
import { Card, Drawer, ErrorBox, Kpi, Loading, num, Pager, scrollToId, timeAgo } from "../components/ui";

type Risk = "critical" | "high" | "medium" | "low";
interface Flag { level: Risk; text: string; kind: string }
interface Review { status: "expected" | "suspicious" | "investigating"; note?: string | null; by: string; at: string }
interface AwsEvent {
  _id: string; event_time: string; event_name: string; action: string; service: string; event_source: string;
  account_id: string; account_name: string; region: string;
  actor: string; actor_type: string; actor_detail?: string | null; actor_arn?: string | null; access_key_id?: string | null;
  via: string; user_agent?: string | null; source_ip?: string | null; mfa?: boolean | null;
  outcome: "success" | "failure"; error_code?: string | null; error_message?: string | null;
  resources: { type?: string | null; name?: string | null }[]; request?: unknown; response?: unknown;
  flags: Flag[]; risk?: Risk | null; review?: Review | null;
}
interface Status {
  status?: string; started_at?: string; finished_at?: string; last_success?: string; errors?: Record<string, string> | null;
  accounts?: number; regions?: number; new_events?: number; truncated?: string[]; error?: string; events: number;
  initial_days: number; retention_days: number;
}
interface Resp {
  page: number; page_size: number; items: AwsEvent[];
  overview: { total: number; risky: number; denied: number; people: number; sign_ins: number; root: number; unreviewed_risky: number;
    top_actors: { key: string; count: number }[]; top_actions: { key: string; count: number }[]; by_risk: Record<string, number> };
  facets: { accounts: { id: string; name: string }[]; regions: string[]; services: string[] };
  status: Status;
}

const PERIODS = [["1", "Last 24 hours"], ["7", "Last 7 days"], ["30", "Last 30 days"], ["90", "Last 90 days"], ["0", "Everything synced"]];
const TYPES: Record<string, string> = { SSOUser: "SSO user", IAMUser: "IAM user", Root: "Root user", AssumedRole: "Role", AWSService: "AWS service", FederatedUser: "Federated user" };
const REVIEW: Record<string, { label: string; cls: string }> = {
  expected: { label: "Expected", cls: "rv-ok" }, investigating: { label: "Investigating", cls: "rv-warn" }, suspicious: { label: "Suspicious", cls: "rv-bad" },
};
const fmt = (iso: string) => new Date(iso).toLocaleString(undefined, { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });

function RiskBadge({ risk }: { risk?: Risk | null }) {
  if (!risk) return null;
  return <span className={`sev ${risk}`}><i aria-hidden />{risk}</span>;
}

export default function AwsActivity() {
  const me = useMe();
  const [params, setParams] = useSearchParams();
  const get = (k: string) => params.get(k) ?? "";
  const set = (k: string, v: string) => {
    const p = new URLSearchParams(params);
    v ? p.set(k, v) : p.delete(k);
    if (k !== "page") p.delete("page");
    setParams(p, { replace: true });
  };
  const only = (pairs: Record<string, string>) => {  // KPI cards: apply one filter (click again to clear)
    const same = Object.entries(pairs).every(([k, v]) => get(k) === v);
    const p = new URLSearchParams(get("days") ? { days: get("days") } : {});
    if (!same) Object.entries(pairs).forEach(([k, v]) => p.set(k, v));
    setParams(p, { replace: true });
    scrollToId("aws-events");
  };
  const days = get("days") || "7";
  const keys = ["account_id", "region", "actor", "actor_type", "service", "risk", "outcome", "review", "q", "event_name", "flag"];
  const query: Record<string, string> = { days };
  keys.forEach((k) => { if (get(k)) query[k] = get(k); });
  const page = Number(get("page") || 1);
  const { data, error, reload } = useApi<Resp>("/aws-activity", { ...query, page, page_size: 50 });
  const [search, setSearch] = useState(get("q"));
  const [selected, setSelected] = useState<AwsEvent | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const running = data?.status.status === "running";

  useEffect(() => {
    if (!running) return;
    const t = setInterval(reload, 5000);
    return () => clearInterval(t);
  }, [running, reload]);

  const sync = async () => {
    setBusy(true);
    setMsg(null);
    try {
      await api("/aws-activity/sync", { method: "POST" });
      setMsg("Syncing AWS activity from every account and region. New events appear here as they arrive.");
      setTimeout(reload, 1500);
    } catch (e) { setMsg((e as Error).message); } finally { setBusy(false); }
  };

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const o = data.overview;
  const st = data.status;
  const errors = Object.entries(st.errors ?? {});
  const filtered = keys.some((k) => get(k));

  return (
    <>
      <div className="page-head">
        <div>
          <h1>AWS activity</h1>
          <p>Who changed what in your AWS accounts, when, from where, and how. From CloudTrail event history in every account and region.
            CloudTrail doesn't record <i>why</i>: reviewers add that by marking events as expected or suspicious.</p>
        </div>
        <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap", justifyContent: "flex-end" }}>
          <span className="muted small" title={st.finished_at ? `Last sync finished ${fmt(st.finished_at)}` : undefined}>
            {running ? <><span className="spin" aria-hidden>↻</span> Syncing…</> : st.last_success ? `Synced ${timeAgo(st.last_success)}` : "Not synced yet"}
            {st.accounts ? ` · ${st.accounts} accounts` : ""}{st.regions ? ` · ${st.regions} regions` : ""}
          </span>
          {me?.is_admin && <button className="btn" onClick={sync} disabled={busy || running}>{running ? "Syncing…" : "Sync now"}</button>}
          <button className="btn" onClick={() => download("/aws-activity/export.csv", query, `munshi-aws-activity-${new Date().toISOString().slice(0, 10)}.csv`)}>Export CSV</button>
        </div>
      </div>

      {msg && <div className="notice" style={{ marginBottom: 12 }}>{msg}</div>}
      {st.status === "failed" && st.error && <ErrorBox error={`The last sync failed: ${st.error}`} />}
      {errors.length > 0 && (
        <div className="notice" style={{ marginBottom: 12 }}>
          <b>{errors.length} account/region{errors.length === 1 ? "" : "s"} could not be read.</b> Their activity is missing until this is fixed.
          <ul className="small" style={{ margin: "6px 0 0 18px" }}>
            {errors.slice(0, 4).map(([k, v]) => <li key={k}><span className="mono">{k}</span>: {v}</li>)}
          </ul>
          {errors.length > 4 && <div className="small muted">…and {errors.length - 4} more.</div>}
          <div className="small" style={{ marginTop: 4 }}><Link to="/permissions">Run the permission check</Link> for the exact fix.</div>
        </div>
      )}
      {(st.truncated?.length ?? 0) > 0 && (
        <div className="notice small" style={{ marginBottom: 12 }}>Very busy: {st.truncated!.join(", ")} had more events than one sync reads. The newest were kept.</div>
      )}

      {st.events === 0 && !running ? (
        <Card>
          <div className="empty">
            <b>No AWS activity yet.</b>
            <p>Munshi reads CloudTrail event history: the last 90 days of changes in every account, built into AWS (no trail needed).
              The first sync goes back {st.initial_days} days. After that, each scan also brings it up to date.</p>
            {me?.is_admin ? <button className="btn primary" onClick={sync} disabled={busy}>Sync AWS activity now</button> : <p>Ask an admin to sync it.</p>}
          </div>
        </Card>
      ) : (
        <>
          <div className="grid kpis">
            <Kpi label="Changes" value={num(o.total)} hint={PERIODS.find((p) => p[0] === days)?.[1]} title="Show all changes"
              onClick={() => { setSearch(""); setParams(new URLSearchParams(get("days") ? { days } : {}), { replace: true }); }} />
            <Kpi label="Need review" value={<span className={o.unreviewed_risky ? "perm-missing" : ""}>{num(o.unreviewed_risky)}</span>} hint="Critical or high, not reviewed"
              onClick={() => only({ risk: "high+", review: "none" })} active={get("risk") === "high+" && get("review") === "none"} />
            <Kpi label="Critical + high" value={num(o.risky)} hint={`${o.by_risk.critical ?? 0} critical`} onClick={() => only({ risk: "high+" })}
              active={get("risk") === "high+" && !get("review")} />
            <Kpi label="Refused" value={num(o.denied)} hint="Errors and access denied" onClick={() => only({ outcome: "failure" })} active={get("outcome") === "failure"} />
            <Kpi label="Console sign-ins" value={num(o.sign_ins)} hint={`${num(o.people)} people active`} onClick={() => only({ event_name: "ConsoleLogin" })}
              active={get("event_name") === "ConsoleLogin"} />
            <Kpi label="Root user" value={<span className={o.root ? "perm-missing" : ""}>{num(o.root)}</span>} hint="Should be almost never"
              onClick={() => only({ actor_type: "Root" })} active={get("actor_type") === "Root"} />
          </div>

          <div className="grid cols-2" style={{ marginBottom: 16 }}>
            <Card title="Who made the most changes" sub="Click to see their changes">
              {o.top_actors.length ? <HBars rows={o.top_actors.map((a) => ({ key: a.key, label: <span className="truncate">{a.key}{get("actor") === a.key && <b> · filtered</b>}</span>, value: a.count }))}
                format={num} onClick={(k) => { set("actor", get("actor") === k ? "" : k); scrollToId("aws-events"); }} /> : <p className="muted">No changes.</p>}
            </Card>
            <Card title="Most frequent changes" sub="Click to filter">
              {o.top_actions.length ? <HBars rows={o.top_actions.map((a) => ({ key: a.key, label: <>{a.key}{get("event_name") === a.key && <b> · filtered</b>}</>, value: a.count, color: "var(--s2)" }))}
                format={num} onClick={(k) => { set("event_name", get("event_name") === k ? "" : k); scrollToId("aws-events"); }} /> : <p className="muted">No changes.</p>}
            </Card>
          </div>

          <Card title="Events" sub="Newest first · changes and sign-ins (read-only calls like Describe and List are not included)"
            actions={<span className="muted small">{num(o.total)} events</span>}>
            <div id="aws-events" className="filters" style={{ scrollMarginTop: 80 }}>
              <form onSubmit={(e) => { e.preventDefault(); set("q", search); }} style={{ display: "contents" }}>
                <input type="search" placeholder="Search person, event, resource, IP, access key" value={search} onChange={(e) => setSearch(e.target.value)} onBlur={() => set("q", search)} />
              </form>
              <select value={days} onChange={(e) => set("days", e.target.value === "7" ? "" : e.target.value)} aria-label="Period">
                {PERIODS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
              </select>
              <select value={get("account_id")} onChange={(e) => set("account_id", e.target.value)} aria-label="Account">
                <option value="">All accounts</option>
                {data.facets.accounts.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
              </select>
              <select value={get("region")} onChange={(e) => set("region", e.target.value)} aria-label="Region">
                <option value="">All regions</option>
                {data.facets.regions.map((r) => <option key={r} value={r}>{r}</option>)}
              </select>
              <select value={get("service")} onChange={(e) => set("service", e.target.value)} aria-label="Service">
                <option value="">All services</option>
                {data.facets.services.map((r) => <option key={r} value={r}>{r}</option>)}
              </select>
              <select value={get("actor_type")} onChange={(e) => set("actor_type", e.target.value)} aria-label="Identity">
                <option value="">Anyone</option>
                {Object.entries(TYPES).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
              </select>
              <select value={get("risk")} onChange={(e) => set("risk", e.target.value)} aria-label="Risk">
                <option value="">Any risk</option>
                <option value="any">Flagged (any risk)</option>
                <option value="high+">Critical + high</option>
                <option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option>
              </select>
              <select value={get("outcome")} onChange={(e) => set("outcome", e.target.value)} aria-label="Result">
                <option value="">Any result</option><option value="success">Succeeded</option><option value="failure">Refused / failed</option>
              </select>
              <select value={get("review")} onChange={(e) => set("review", e.target.value)} aria-label="Review">
                <option value="">Any review</option><option value="none">Not reviewed</option>
                {Object.entries(REVIEW).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}
              </select>
              {filtered && <button className="btn sm" onClick={() => { setSearch(""); setParams(new URLSearchParams(get("days") ? { days } : {}), { replace: true }); }}>Clear filters</button>}
            </div>

            {data.items.length === 0 ? (
              <div className="empty"><b>No events {filtered ? "match these filters" : "in this period"}.</b></div>
            ) : (
              <div className="table-wrap">
                <table className="data activity">
                  <thead><tr><th style={{ width: 120 }}>When</th><th>Who</th><th>What</th><th>Where</th><th style={{ width: 110 }}>Result</th><th style={{ width: 110 }}>Review</th></tr></thead>
                  <tbody>
                    {data.items.map((e) => (
                      <tr key={e._id} className={`click ${e.risk === "critical" || e.risk === "high" ? "row-risk" : ""}`} onClick={() => setSelected(e)}>
                        <td title={fmt(e.event_time)}><div>{timeAgo(e.event_time)}</div><div className="muted small">{fmt(e.event_time)}</div></td>
                        <td>
                          <div className="truncate" style={{ maxWidth: 240 }}><b>{e.actor}</b></div>
                          <div className="muted small">{e.actor_detail ?? TYPES[e.actor_type] ?? e.actor_type} · {e.via}{e.mfa === true ? " · MFA" : e.mfa === false && e.actor_type !== "AWSService" ? " · no MFA" : ""}</div>
                        </td>
                        <td>
                          <div style={{ display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap" }}><RiskBadge risk={e.risk} /> <span>{e.action}</span> <span className="muted small">{e.service}</span></div>
                          {e.flags[0] && <div className="small" style={{ color: e.risk === "low" ? "var(--text-2)" : "var(--bad-ink)" }}>{e.flags[0].text}</div>}
                          {e.resources.length > 0 && <div className="small muted truncate" style={{ maxWidth: 360 }}>{e.resources.map((r) => r.name).filter(Boolean).join(", ")}</div>}
                        </td>
                        <td><div>{e.account_name}</div><div className="muted small">{e.region}</div></td>
                        <td>{e.outcome === "success" ? <span className="perm-ok">✓ Done</span>
                          : <><span className="perm-missing">✕ {/Denied|Unauthorized|Forbidden/i.test(e.error_code ?? "") ? "Refused" : "Failed"}</span><div className="small muted truncate" style={{ maxWidth: 110 }}>{e.error_code}</div></>}</td>
                        <td>{e.review ? <span className={`pill ${REVIEW[e.review.status].cls}`}>{REVIEW[e.review.status].label}</span>
                          : (e.risk === "critical" || e.risk === "high") ? <span className="muted small">Not reviewed</span> : null}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <Pager page={data.page} pageSize={data.page_size} total={o.total} onPage={(p) => set("page", String(p))} />
          </Card>
          <p className="small muted" style={{ marginTop: 8 }}>
            Synced from CloudTrail event history (last 90 days in AWS, kept {st.retention_days} days in Munshi). Events can take up to 15 minutes to appear in AWS.
          </p>
        </>
      )}

      {selected && <EventDrawer e={selected} canReview={!!me?.is_admin} onClose={() => setSelected(null)}
        onActor={(a) => { setSelected(null); setSearch(""); setParams(new URLSearchParams({ ...(get("days") ? { days } : {}), actor: a }), { replace: true }); }}
        onSaved={(e) => { setSelected(e); reload(); }} />}
    </>
  );
}

function EventDrawer({ e, canReview, onClose, onActor, onSaved }: {
  e: AwsEvent; canReview: boolean; onClose: () => void; onActor: (a: string) => void; onSaved: (e: AwsEvent) => void;
}) {
  const { data: full } = useApi<AwsEvent>(`/aws-activity/events/${encodeURIComponent(e._id)}`);
  const [saved, setSaved] = useState<AwsEvent | null>(null);
  const ev = saved ?? full ?? e;
  const [status, setStatus] = useState<string>(e.review?.status ?? "");
  const [note, setNote] = useState(e.review?.note ?? "");
  const [err, setErr] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const save = async (clear = false) => {
    setSaving(true);
    setErr(null);
    try {
      const r = await api<AwsEvent>(`/aws-activity/events/${encodeURIComponent(e._id)}`, { method: "PATCH", body: JSON.stringify(clear ? { status: null } : { status, note }) });
      if (clear) { setStatus(""); setNote(""); }
      setSaved(r);
      onSaved(r);
    } catch (x) { setErr((x as Error).message); } finally { setSaving(false); }
  };

  return (
    <Drawer onClose={onClose}>
      <div style={{ display: "flex", gap: 8, alignItems: "center" }}><RiskBadge risk={ev.risk} /><span className="muted small">{ev.service} · {ev.event_name}</span></div>
      <h3 style={{ marginTop: 6 }}>{ev.action}</h3>
      {ev.flags.length > 0 && (
        <ul className="flag-list">{ev.flags.map((f, i) => <li key={i} className={`fl-${f.level}`}>{f.text}</li>)}</ul>
      )}
      <h4>Who</h4>
      <dl className="kv">
        <dt>Person / identity</dt><dd><b>{ev.actor}</b> <button className="linklike small" onClick={() => onActor(ev.actor)}>All their changes →</button></dd>
        <dt>Type</dt><dd>{ev.actor_detail ?? TYPES[ev.actor_type] ?? ev.actor_type}</dd>
        {ev.actor_arn && <><dt>ARN</dt><dd className="mono small" style={{ wordBreak: "break-all" }}>{ev.actor_arn}</dd></>}
        {ev.access_key_id && <><dt>Access key</dt><dd className="mono small">{ev.access_key_id}</dd></>}
        <dt>MFA</dt><dd>{ev.mfa === true ? "Yes" : ev.mfa === false ? <span className="perm-missing">No</span> : <span className="muted">Not recorded</span>}</dd>
      </dl>
      <h4>When, where and how</h4>
      <dl className="kv">
        <dt>Time</dt><dd>{new Date(ev.event_time).toLocaleString()} ({timeAgo(ev.event_time)})</dd>
        <dt>Account</dt><dd>{ev.account_name} <span className="mono muted small">{ev.account_id}</span> · {ev.region}</dd>
        <dt>Using</dt><dd>{ev.via}{ev.user_agent ? <div className="muted small" style={{ wordBreak: "break-all" }}>{ev.user_agent}</div> : null}</dd>
        <dt>From IP</dt><dd className="mono">{ev.source_ip ?? "—"}</dd>
        <dt>Result</dt><dd>{ev.outcome === "success" ? "Succeeded" : <span className="perm-missing">{ev.error_code}</span>}{ev.error_message ? <div className="small muted">{ev.error_message}</div> : null}</dd>
        {ev.resources.length > 0 && <><dt>Resources</dt><dd>{ev.resources.map((r, i) => <div key={i}><span className="muted small">{r.type}</span> {r.name}</div>)}</dd></>}
        <dt>Event ID</dt><dd className="mono small">{ev._id}</dd>
      </dl>

      <h4>Why: review</h4>
      {ev.review && <p className="small">Marked <b>{REVIEW[ev.review.status].label.toLowerCase()}</b> by {ev.review.by} {timeAgo(ev.review.at)}{ev.review.note ? <>: “{ev.review.note}”</> : ""}</p>}
      {canReview ? (
        <div className="review-box">
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
            {Object.entries(REVIEW).map(([k, v]) => (
              <button key={k} type="button" className={`btn sm ${status === k ? "primary" : ""}`} onClick={() => setStatus(k)}>{v.label}</button>
            ))}
          </div>
          <textarea rows={3} maxLength={1000} value={note} onChange={(x) => setNote(x.target.value)}
            placeholder="Why did this happen? e.g. Planned change CHG-1234, approved by…" />
          <ErrorBox error={err} />
          <div style={{ display: "flex", gap: 8 }}>
            <button className="btn primary" disabled={!status || saving} onClick={() => save()}>{saving ? "Saving…" : "Save review"}</button>
            {ev.review && <button className="btn" disabled={saving} onClick={() => save(true)}>Clear review</button>}
          </div>
          <div className="small muted">Saved with your name and time, and recorded in the Munshi audit log.</div>
        </div>
      ) : !ev.review && <p className="muted small">Not reviewed yet. Owners and admins can review events.</p>}

      {ev.request != null && (<><h4>Request</h4><pre className="json">{JSON.stringify(ev.request, null, 2)}</pre></>)}
      {ev.response != null && (<><h4>Response</h4><pre className="json">{JSON.stringify(ev.response, null, 2)}</pre></>)}
    </Drawer>
  );
}
