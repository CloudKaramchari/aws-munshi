import { FormEvent, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api, download, Page, useApi } from "../api";
import { useMe } from "../App";
import { askReason } from "../components/ReasonDialog";
import { Card, Drawer, ErrorBox, Kpi, Loading, num, Pager, Tabs, timeAgo } from "../components/ui";

type Frequency = "once" | "weekly" | "monthly" | "quarterly";
type Group = "elevated" | "normal" | "activity";
type Decision = "keep" | "reduce" | "remove";

interface Options { name: string; account_ids: string[]; activity_days: number; due_days: number; remind_days: number; owner: string | null }
interface Schedule extends Options {
  id: string; frequency: Frequency; time: string; timezone: string; run_date: string | null; weekday: number | null; day: number | null;
  enabled: boolean; next_run_at: string | null; last_run_at?: string;
}
interface Progress { elevated: number; reviewed: number; to_review: number; actions: number; open_actions: number }
interface Audit extends Options {
  id: string; status: "running" | "in_review" | "closed" | "failed"; trigger: string; started_at: string; due_at: string;
  period_start: string; period_end: string; closed_at?: string; closed_by?: string; close_note?: string | null; error?: string; progress: Progress;
  warnings?: string[];
  summary?: { accounts: number; users: number; admin: number; privileged: number; normal: number; no_mfa: number; stale_key: number; inactive: number; events: number; risky_events: number };
}
interface AuditUser {
  id: string; user_name: string; arn: string; account_id: string; account_name: string; category: "admin" | "privileged" | "normal";
  console_access: boolean | null; mfa_active: boolean | null; active_key_count: number | null; oldest_active_key_days: number | null;
  last_activity: string | null; created_at: string | null; groups: string[] | null; attached_policies: string[] | null; inline_policies: string[] | null;
  admin_via: string[] | null; privileged_policies: string[] | null; permissions_boundary: string | null; flags: string[] | null;
  activity: { events: number; risky: number; failed: number; last_event: string | null; top: { event: string; count: number }[] } | null;
  review: { decision: Decision; note: string | null; done: boolean; by: string; at: string } | null;
}
interface AwsEvent {
  id: string; event_time: string; event_name: string; service: string; account_name: string; region: string; actor: string; outcome: string;
  error_code?: string; via?: string; source_ip?: string; risk?: string | null; flags: { text: string }[]; resources: { type?: string; name?: string }[];
}
interface Overview { audits: Audit[]; schedules: Schedule[]; accounts: { id: string; name: string }[]; owners: string[] | null }

const DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
const FLAGS: Record<string, string> = {
  no_mfa: "Console without MFA", stale_key: "Key not rotated", unused_key: "Unused active key", inactive: "Inactive user",
  multiple_keys: "2 active keys", direct_policies: "Direct policies", no_owner: "No owner tag",
};
const DECISION: Record<Decision, string> = { keep: "Keep access", reduce: "Reduce access", remove: "Remove access" };
const when = (iso?: string | null) => (iso ? new Date(iso).toLocaleString(undefined, { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "—");
const day = (iso: string) => new Date(iso).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

function cadence(s: Schedule) {
  const at = `at ${s.time} (${s.timezone})`;
  if (s.frequency === "once") return `Once on ${s.run_date} ${at}`;
  if (s.frequency === "weekly") return `Every ${DAYS[s.weekday ?? 0]} ${at}`;
  return s.frequency === "monthly" ? `Monthly on day ${s.day} ${at}` : `Quarterly (Jan, Apr, Jul, Oct) on day ${s.day} ${at}`;
}

function Status({ audit }: { audit: Audit }) {
  if (audit.status === "running") return <span className="muted">Running…</span>;
  if (audit.status === "failed") return <span className="perm-missing">✕ Failed</span>;
  if (audit.status === "closed") return <span className="perm-ok">✓ Closed</span>;
  return new Date(audit.due_at) < new Date() ? <span className="perm-missing">Overdue</span> : <span className="perm-warn">In review</span>;
}

export default function IamAudit() {
  const { id } = useParams();
  return id ? <Detail key={id} id={id} /> : <List />;
}

// ------------------------------------------------------------------- list
function List() {
  const isAdmin = useMe()?.is_admin;
  const navigate = useNavigate();
  const { data, error, reload } = useApi<Overview>("/iam-audits");
  const [form, setForm] = useState<Schedule | "new" | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const running = data?.audits.some((a) => a.status === "running");
  useEffect(() => {
    if (!running) return;
    const t = setInterval(reload, 3000);
    return () => clearInterval(t);
  }, [running, reload]);

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const open = data.audits.filter((a) => a.status === "in_review");
  const act = async (fn: () => Promise<unknown>) => {
    setProblem(null);
    try { await fn(); } catch (e) { setProblem(message(e)); }
    reload();
  };
  const remove = async (s: Schedule) => {
    const reason = await askReason({ title: `Delete the schedule "${s.name}"?`, message: "Audits it already produced are kept.", confirmLabel: "Delete schedule", danger: true });
    if (reason !== null) act(() => api(`/iam-audits/schedules/${s.id}`, { method: "DELETE", reason }));
  };

  return (
    <>
      <div className="page-head">
        <div>
          <h1>IAM audits</h1>
          <p>Review who has access to your AWS accounts, what admin and privileged users did, and follow up until the audit is closed.</p>
        </div>
        {isAdmin && <button className="btn primary" onClick={() => setForm("new")}>New audit</button>}
      </div>
      <ErrorBox error={problem} />
      <div className="grid kpis">
        <Kpi label="Open audits" value={num(open.length)} hint="Waiting to be reviewed and closed" />
        <Kpi label="Overdue" value={num(open.filter((a) => new Date(a.due_at) < new Date()).length)} hint="Past their due date" />
        <Kpi label="Users to review" value={num(open.reduce((n, a) => n + a.progress.to_review, 0))} hint="Admin and privileged" />
        <Kpi label="Changes to finish" value={num(open.reduce((n, a) => n + a.progress.open_actions, 0))} hint="Access to reduce or remove" />
      </div>

      <Card title="Schedules" sub="Each schedule starts a new audit at its time and notifies the owner">
        {data.schedules.length === 0 ? <div className="empty">No schedules yet.</div> : (
          <div className="table-wrap"><table className="data">
            <thead><tr><th>Name</th><th>When</th><th>Next run</th><th>Owner</th><th>Accounts</th>{isAdmin && <th />}</tr></thead>
            <tbody>{data.schedules.map((s) => (
              <tr key={s.id}>
                <td><b>{s.name}</b></td>
                <td>{cadence(s)}</td>
                <td>{s.enabled ? when(s.next_run_at) : <span className="muted">{s.frequency === "once" && s.last_run_at ? "Done" : "Paused"}</span>}</td>
                <td>{s.owner}</td>
                <td>{s.account_ids.length || "All"}</td>
                {isAdmin && <td><span style={{ display: "flex", gap: 6, justifyContent: "flex-end" }}>
                  <button className="btn sm" onClick={() => act(() => api(`/iam-audits/schedules/${s.id}/run`, { method: "POST" }))}>Run now</button>
                  <button className="btn sm" onClick={() => setForm(s)}>Edit</button>
                  <button className="btn sm" onClick={() => remove(s)}>Delete</button>
                </span></td>}
              </tr>))}
            </tbody>
          </table></div>
        )}
      </Card>

      <Card title="Audits" sub="Newest first" style={{ marginTop: 16 }}>
        {data.audits.length === 0 ? <div className="empty"><b>No audits yet.</b><p>Start one now, or schedule it.</p></div> : (
          <div className="table-wrap"><table className="data">
            <thead><tr><th>Audit</th><th>Status</th><th className="num">Admin</th><th className="num">Privileged</th><th className="num">Normal</th><th>Reviewed</th><th>Due</th><th>Owner</th></tr></thead>
            <tbody>{data.audits.map((a) => (
              <tr key={a.id} className="click" onClick={() => navigate(`/audits/${a.id}`)}>
                <td><Link to={`/audits/${a.id}`} onClick={(e) => e.stopPropagation()}>{a.name}</Link><div className="muted small">{when(a.started_at)} · {a.trigger === "schedule" ? "scheduled" : "started by hand"}</div></td>
                <td><Status audit={a} /></td>
                <td className="num">{num(a.summary?.admin)}</td><td className="num">{num(a.summary?.privileged)}</td><td className="num">{num(a.summary?.normal)}</td>
                <td>{a.summary ? `${a.progress.reviewed} of ${a.progress.elevated}` : "—"}</td>
                <td>{day(a.due_at)}</td><td>{a.owner}</td>
              </tr>))}
            </tbody>
          </table></div>
        )}
      </Card>
      {form && <AuditForm data={data} edit={form === "new" ? null : form} onClose={() => setForm(null)}
        onSaved={(auditId) => { setForm(null); auditId ? navigate(`/audits/${auditId}`) : reload(); }} />}
    </>
  );
}

function AuditForm({ data, edit, onClose, onSaved }: { data: Overview; edit: Schedule | null; onClose: () => void; onSaved: (auditId?: string) => void }) {
  const me = useMe();
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  const [f, setF] = useState({
    name: edit?.name ?? "IAM access review", frequency: (edit?.frequency ?? "monthly") as Frequency | "now", time: edit?.time ?? "09:00",
    run_date: edit?.run_date ?? "", weekday: edit?.weekday ?? 0, day: edit?.day ?? 1, activity_days: edit?.activity_days ?? 30,
    due_days: edit?.due_days ?? 7, remind_days: edit?.remind_days ?? 2, owner: edit?.owner ?? me?.email ?? "", account_ids: edit?.account_ids ?? [],
    enabled: edit?.enabled ?? true,
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const set = (patch: Partial<typeof f>) => setF((old) => ({ ...old, ...patch }));
  const timezone = edit?.timezone ?? zone;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (f.frequency === "now") {
        onSaved((await api<Audit>("/iam-audits", { method: "POST", body: JSON.stringify(f) })).id);
      } else {
        await api(edit ? `/iam-audits/schedules/${edit.id}` : "/iam-audits/schedules", {
          method: edit ? "PUT" : "POST", body: JSON.stringify({ ...f, timezone, run_date: f.run_date || null }),
        });
        onSaved();
      }
    } catch (err) {
      setError(message(err));
      setBusy(false);
    }
  };
  const number = (label: string, key: "activity_days" | "due_days" | "remind_days" | "day", max: number) => (
    <label className="form-label">{label}
      <input className="form-field" type="number" min={1} max={max} required value={f[key] || ""} onChange={(e) => set({ [key]: Number(e.target.value) })} />
    </label>
  );
  return (
    <div className="modal">
      <form className="box wide" role="dialog" aria-modal="true" aria-label={edit ? "Edit schedule" : "New IAM audit"} onSubmit={submit}
        onKeyDown={(e) => e.key === "Escape" && onClose()}>
        <h3 style={{ marginTop: 0 }}>{edit ? "Edit schedule" : "New IAM audit"}</h3>
        <ErrorBox error={error} />
        <div className="audit-form">
          <label className="form-label">Name<input className="form-field" autoFocus required minLength={2} maxLength={100} value={f.name} onChange={(e) => set({ name: e.target.value })} /></label>
          <label className="form-label">How often
            <select className="form-field" value={f.frequency} onChange={(e) => set({ frequency: e.target.value as Frequency | "now" })}>
              {!edit && <option value="now">Run once, now</option>}
              <option value="once">Once, on a date</option><option value="weekly">Every week</option><option value="monthly">Every month</option><option value="quarterly">Every quarter</option>
            </select>
          </label>
          {f.frequency === "once" && <label className="form-label">Date<input className="form-field" type="date" required value={f.run_date} onChange={(e) => set({ run_date: e.target.value })} /></label>}
          {f.frequency === "weekly" && <label className="form-label">Day
            <select className="form-field" value={f.weekday} onChange={(e) => set({ weekday: Number(e.target.value) })}>{DAYS.map((d, i) => <option key={d} value={i}>{d}</option>)}</select></label>}
          {(f.frequency === "monthly" || f.frequency === "quarterly") && number("Day of the month (1-28)", "day", 28)}
          {f.frequency !== "now" && <label className="form-label">Time ({timezone})<input className="form-field" type="time" required value={f.time} onChange={(e) => set({ time: e.target.value })} /></label>}
          <label className="form-label">Owner (gets the notifications)
            {data.owners ? <select className="form-field" value={f.owner} onChange={(e) => set({ owner: e.target.value })}>
              {!data.owners.includes(f.owner) && <option value={f.owner}>{f.owner} (no longer an admin)</option>}
              {data.owners.map((o) => <option key={o} value={o}>{o}</option>)}</select>
              : <input className="form-field" value={f.owner} onChange={(e) => set({ owner: e.target.value })} />}
          </label>
          {number("AWS activity to include (days, max 90)", "activity_days", 90)}
          {number("Close within (days)", "due_days", 90)}
          {number("Remind every (days)", "remind_days", 30)}
          <label className="form-label">Accounts
            <select className="form-field" multiple size={4} value={f.account_ids} onChange={(e) => set({ account_ids: Array.from(e.target.selectedOptions, (o) => o.value) })}>
              {data.accounts.map((a) => <option key={a.id} value={a.id}>{a.name} ({a.id})</option>)}
            </select>
            <span className="small">{f.account_ids.length ? <>{f.account_ids.length} selected. <button type="button" className="linklike" onClick={() => set({ account_ids: [] })}>Use all accounts</button></> : "None selected: all accounts"}</span>
          </label>
        </div>
        {edit && <label style={{ display: "flex", gap: 8, marginBottom: 12 }}><input type="checkbox" style={{ width: "auto" }} checked={f.enabled} onChange={(e) => set({ enabled: e.target.checked })} /> Schedule is on</label>}
        <div style={{ display: "flex", gap: 8, justifyContent: "flex-end" }}>
          <button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button type="submit" className="btn primary" disabled={busy}>{f.frequency === "now" ? "Start audit" : "Save schedule"}</button>
        </div>
      </form>
    </div>
  );
}

// ----------------------------------------------------------------- one audit
function Detail({ id }: { id: string }) {
  const isAdmin = useMe()?.is_admin;
  const { data: audit, error, reload } = useApi<Audit>(`/iam-audits/${id}`);
  const [tab, setTab] = useState<Group>("elevated");
  const [problem, setProblem] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const status = audit?.status;
  useEffect(() => {
    if (status !== "running") return;
    const t = setInterval(reload, 3000);
    return () => clearInterval(t);
  }, [status, reload]);

  if (error) return <><p><Link to="/audits">← IAM audits</Link></p><ErrorBox error={error} /></>;
  if (!audit) return <Loading />;
  const s = audit.summary;
  const p = audit.progress;
  const save = async (path: string, query: Record<string, string>, file: string) => {
    setBusy(true);
    setProblem(null);
    try { await download(`/iam-audits/${id}${path}`, query, file); } catch (e) { setProblem(message(e)); } finally { setBusy(false); }
  };
  const close = async () => {
    const note = await askReason({
      title: "Close this audit?", confirmLabel: "Close audit", required: p.open_actions > 0,
      message: p.open_actions ? `${p.open_actions} change(s) are not finished. Explain why you are closing anyway.` : "The report is kept and can no longer be changed.",
    });
    if (note === null) return;
    setProblem(null);
    try { await api(`/iam-audits/${id}/close`, { method: "POST", body: JSON.stringify({ note }), reason: note }); reload(); } catch (e) { setProblem(message(e)); }
  };

  return (
    <>
      <p style={{ marginTop: 0 }}><Link to="/audits">← IAM audits</Link></p>
      <div className="page-head">
        <div>
          <h1>{audit.name}</h1>
          <p><Status audit={audit} /> · started {when(audit.started_at)} · due {day(audit.due_at)} · owner {audit.owner}</p>
        </div>
        {s && <div style={{ display: "flex", gap: 8 }}>
          <button className="btn" disabled={busy} onClick={() => save("/export.xlsx", {}, `munshi-iam-audit-${id}.xlsx`)}>{busy ? "Preparing…" : "Download report (Excel)"}</button>
          {isAdmin && audit.status === "in_review" && <button className="btn primary" disabled={p.to_review > 0} title={p.to_review ? "Review every admin and privileged user first" : undefined} onClick={close}>Close audit</button>}
        </div>}
      </div>
      <ErrorBox error={problem} />
      {audit.status === "running" && <div className="notice">Reading IAM users and AWS activity. This can take a few minutes; you can leave this page, a notification tells you when it is ready.</div>}
      {audit.status === "failed" && <ErrorBox error={audit.error ?? "The audit failed"} />}
      {audit.status === "closed" && <div className="notice good">Closed by {audit.closed_by} on {when(audit.closed_at)}{audit.close_note ? `: ${audit.close_note}` : "."}</div>}
      {audit.status === "in_review" && <div className="notice">
        {p.to_review > 0 ? <><b>{p.to_review}</b> of {p.elevated} admin and privileged users still need a decision.</> : "Every admin and privileged user has been reviewed."}
        {p.open_actions > 0 && <> <b>{p.open_actions}</b> change(s) to make in AWS and tick off here.</>}
        <div className="check-progress" style={{ margin: "8px 0 0" }}><div style={{ width: `${p.elevated ? (p.reviewed / p.elevated) * 100 : 100}%` }} /></div>
      </div>}
      {!!audit.warnings?.length && <div className="notice" style={{ borderColor: "var(--warning)" }}><b>This report is not complete</b>
        <ul className="flag-list">{audit.warnings.map((w) => <li key={w}>{w}</li>)}</ul></div>}

      {s && <>
        <div className="grid kpis">
          <Kpi label="Admin users" value={num(s.admin)} hint="Full access" onClick={() => setTab("elevated")} />
          <Kpi label="Privileged users" value={num(s.privileged)} hint="Powerful policies" onClick={() => setTab("elevated")} />
          <Kpi label="Normal users" value={num(s.normal)} hint={`${num(s.users)} users in ${s.accounts} account(s)`} onClick={() => setTab("normal")} />
          <Kpi label="No MFA" value={num(s.no_mfa)} hint="Console sign-in without MFA" />
          <Kpi label="Privileged actions" value={num(s.events)} hint={`${num(s.risky_events)} high risk`} onClick={() => setTab("activity")} />
        </div>
        <div style={{ marginBottom: 12 }}>
          <Tabs<Group> value={tab} onChange={setTab} options={[{ value: "elevated", label: "Admin & privileged users" }, { value: "normal", label: "Normal users" }, { value: "activity", label: "Privileged activity" }]} />
        </div>
        {tab === "activity"
          ? <ActivityTable audit={audit} actions={<button className="btn sm" disabled={busy} onClick={() => save("/activity/export.csv", {}, `munshi-iam-audit-${id}-activity.csv`)}>Export CSV</button>} />
          : <Users key={tab} audit={audit} group={tab} canReview={!!isAdmin && audit.status === "in_review"} onChange={reload}
              actions={<button className="btn sm" disabled={busy} onClick={() => save("/users/export.csv", { group: tab }, `munshi-iam-audit-${id}-${tab}-users.csv`)}>Export CSV</button>} />}
      </>}
    </>
  );
}

function ReviewLabel({ user }: { user: AuditUser }) {
  const r = user.review;
  if (!r) return user.category === "normal" ? <span className="muted">Optional</span> : <span className="perm-warn">To review</span>;
  if (r.decision === "keep") return <span className="perm-ok">✓ Keep access</span>;
  return <span className={r.done ? "perm-ok" : "perm-missing"}>{r.done ? "✓ " : ""}{DECISION[r.decision]}{r.done ? " (done)" : ""}</span>;
}

function Users({ audit, group, canReview, onChange, actions }: { audit: Audit; group: "elevated" | "normal"; canReview: boolean; onChange: () => void; actions: React.ReactNode }) {
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState("");
  const [q, setQ] = useState("");
  const [pending, setPending] = useState(false);
  const [selected, setSelected] = useState<AuditUser | null>(null);
  const { data, error, reload } = useApi<Page<AuditUser>>(`/iam-audits/${audit.id}/users`, { group, page, q, pending: pending || undefined });
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const elevated = group === "elevated";
  return (
    <Card title={elevated ? "Admin and privileged users" : "Normal users"} sub="As they were when the audit ran. Click a user to see details and decide." actions={actions}>
      <form className="filters" onSubmit={(e) => { e.preventDefault(); setQ(search); setPage(1); }}>
        <input type="search" placeholder="Search user, account, group" value={search} onChange={(e) => setSearch(e.target.value)} />
        <button className="btn sm">Search</button>
        {elevated && <button type="button" className={`chip${pending ? " on" : ""}`} aria-pressed={pending} onClick={() => { setPending(!pending); setPage(1); }}>Needs action only</button>}
      </form>
      {data.items.length === 0 ? <div className="empty">No users here.</div> : (
        <div className="table-wrap"><table className="data audit-users">
          <thead><tr><th>User</th><th>Type</th><th>Console / MFA</th><th>Keys</th><th>Last active</th>{elevated && <th className="num">Actions</th>}<th>Issues</th><th>Review</th></tr></thead>
          <tbody>{data.items.map((u) => (
            <tr key={u.id} className="click" onClick={() => setSelected(u)}>
              <td><button className="linklike" onClick={() => setSelected(u)}>{u.user_name}</button><div className="muted small">{u.account_name}</div></td>
              <td><span className="pill">{u.category}</span></td>
              <td>{u.console_access === null ? "Unknown" : u.console_access ? (u.mfa_active ? "Yes, with MFA" : <span className="perm-missing">Yes, no MFA</span>) : "No console"}</td>
              <td className="nowrap">{u.active_key_count ? `${u.active_key_count} · ${u.oldest_active_key_days ?? "?"} days` : "None"}</td>
              <td>{timeAgo(u.last_activity)}</td>
              {elevated && <td className="num">{num(u.activity?.events)}{!!u.activity?.risky && <div className="perm-missing small">{u.activity.risky} high risk</div>}</td>}
              <td className="small">{(u.flags ?? []).filter((f) => FLAGS[f]).map((f) => FLAGS[f]).join(", ") || "—"}</td>
              <td className="nowrap"><ReviewLabel user={u} /></td>
            </tr>))}
          </tbody>
        </table></div>
      )}
      <Pager page={page} pageSize={data.page_size} total={data.total} onPage={setPage} />
      {selected && <Drawer onClose={() => setSelected(null)}>
        <UserDetail audit={audit} user={selected} canReview={canReview} onSaved={() => { setSelected(null); reload(); onChange(); }} />
      </Drawer>}
    </Card>
  );
}

function UserDetail({ audit, user: u, canReview, onSaved }: { audit: Audit; user: AuditUser; canReview: boolean; onSaved: () => void }) {
  const [decision, setDecision] = useState<Decision | "">(u.review?.decision ?? "");
  const [note, setNote] = useState(u.review?.note ?? "");
  const [done, setDone] = useState(u.review?.done ?? false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const save = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api(`/iam-audits/${audit.id}/users`, { method: "PATCH", body: JSON.stringify({ user_id: u.id, decision: decision || null, note, done }) });
      onSaved();
    } catch (err) { setError(message(err)); setBusy(false); }
  };
  const list = (v: string[] | null) => (v?.length ? v.join(", ") : "—");
  return (
    <>
      <h3>{u.user_name}</h3>
      <p className="muted small mono">{u.arn}</p>
      {canReview ? (
        <form onSubmit={save} style={{ display: "grid", gap: 10 }}>
          <ErrorBox error={error} />
          <label className="form-label">Decision
            <select className="form-field" value={decision} onChange={(e) => setDecision(e.target.value as Decision | "")}>
              <option value="">Not decided</option>{(Object.keys(DECISION) as Decision[]).map((d) => <option key={d} value={d}>{DECISION[d]}</option>)}
            </select>
          </label>
          <label className="form-label">Note<textarea className="form-field" rows={2} maxLength={1000} value={note} onChange={(e) => setNote(e.target.value)} placeholder="Why, or a ticket number" /></label>
          {(decision === "reduce" || decision === "remove") && <label style={{ display: "flex", gap: 8 }}><input type="checkbox" checked={done} onChange={(e) => setDone(e.target.checked)} /> The change has been made in AWS (Munshi is read-only and cannot make it)</label>}
          <div><button className="btn primary" disabled={busy}>Save review</button></div>
        </form>
      ) : <p><ReviewLabel user={u} />{u.review && <span className="muted"> · {u.review.by}, {when(u.review.at)}{u.review.note ? ` · ${u.review.note}` : ""}</span>}</p>}
      <dl className="kv">
        <dt>Account</dt><dd>{u.account_name} ({u.account_id})</dd>
        <dt>Type</dt><dd>{u.category}</dd>
        {u.category !== "normal" && <><dt>Because of</dt><dd>{list(u.admin_via?.length ? u.admin_via : u.privileged_policies)}</dd></>}
        <dt>Groups</dt><dd>{list(u.groups)}</dd>
        <dt>Attached policies</dt><dd>{list(u.attached_policies)}</dd>
        <dt>Inline policies</dt><dd>{list(u.inline_policies)}</dd>
        <dt>Permissions boundary</dt><dd>{u.permissions_boundary ?? "None"}</dd>
        <dt>Created</dt><dd>{when(u.created_at)}</dd>
        <dt>Last active</dt><dd>{when(u.last_activity)}</dd>
        <dt>Issues</dt><dd>{list((u.flags ?? []).filter((f) => FLAGS[f]).map((f) => FLAGS[f]))}</dd>
        {u.activity && <><dt>Most used actions</dt><dd>{list(u.activity.top.map((t) => `${t.event} (${t.count})`))}</dd></>}
      </dl>
      {u.activity && <ActivityTable audit={audit} user={u} />}
    </>
  );
}

function ActivityTable({ audit, user, actions }: { audit: Audit; user?: AuditUser; actions?: React.ReactNode }) {
  const [page, setPage] = useState(1);
  const [risky, setRisky] = useState(false);
  const { data, error } = useApi<Page<AwsEvent>>(`/iam-audits/${audit.id}/activity`, { page, page_size: user ? 20 : 50, risky: risky || undefined, user_id: user?.id });
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  return (
    <Card title={user ? "What this user did in AWS" : "What admin and privileged users did in AWS"} actions={actions}
      sub={`${day(audit.period_start)} to ${day(audit.period_end)} · changes and sign-ins from CloudTrail · read-only calls, and actions taken after switching to an IAM role, are not included`}>
      <div className="filters"><button className={`chip${risky ? " on" : ""}`} aria-pressed={risky} onClick={() => { setRisky(!risky); setPage(1); }}>High risk only</button></div>
      {data.items.length === 0 ? <div className="empty">No {risky ? "high-risk " : ""}activity in this period.</div> : (
        <div className="table-wrap"><table className="data">
          <thead><tr><th>When</th>{!user && <th>Who</th>}<th>What</th><th>From</th><th>Result</th></tr></thead>
          <tbody>{data.items.map((e) => (
            <tr key={e.id}>
              <td>{when(e.event_time)}</td>
              {!user && <td>{e.actor}<div className="muted small">{e.account_name}</div></td>}
              <td><b>{e.event_name}</b> <span className="muted small">{e.service} · {e.region}</span>
                {e.resources?.length > 0 && <div className="small truncate">{e.resources.map((r) => r.name).filter(Boolean).join(", ")}</div>}
                {e.flags?.map((f) => <div key={f.text} className="small perm-missing">{f.text}</div>)}</td>
              <td className="small">{e.source_ip ?? "—"}<div className="muted">{e.via}</div></td>
              <td>{e.outcome === "success" ? <span className="perm-ok">✓ Done</span> : <span className="perm-missing">✕ {e.error_code ?? "Failed"}</span>}</td>
            </tr>))}
          </tbody>
        </table></div>
      )}
      <Pager page={page} pageSize={data.page_size} total={data.total} onPage={setPage} />
    </Card>
  );
}
