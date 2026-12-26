import { Fragment, useEffect, useState } from "react";
import { api, useApi } from "../api";
import { useMe } from "../App";
import { Card, ErrorBox, Loading, Tabs, timeAgo } from "./ui";
import { askReason } from "./ReasonDialog";

type Status = "done" | "partial" | "failed" | "stalled" | "running" | "pending" | "cancelled" | "skipped";
interface CollectorResult { name: string; status: "ok" | "error"; resources: number; error?: string; code?: string; ms?: number }
interface ScopeRow {
  scope: string; status: Status; started_at?: string; finished_at?: string; resources?: number; error?: string | null;
  attempts: number; collectors: CollectorResult[]; collectors_expected: number;
}
interface AccountRow {
  account_id: string; name: string; status: Status; regions?: string[] | null; opted_out_regions: string[];
  resources: number; errors: number; scopes: ScopeRow[];
}
interface Checklist {
  scan: { id: string; status: string; started_at: string; finished_at?: string; jobs_total: number; jobs_done: number; cancelled_by?: string };
  summary: { jobs: Partial<Record<Status, number>>; collectors: { ok?: number; error?: number }; accounts: Record<Status, number> };
  accounts: AccountRow[];
  problems: { account_id: string | null; scope: string; collector: string; error: string }[];
  costs: { ingested_at: string | null; errors: { source: string; error: string }[] };
}

const META: Record<Status, { icon: string; label: string; color: string }> = {
  done: { icon: "✓", label: "Scanned", color: "var(--good-ink)" },
  partial: { icon: "⚠", label: "Scanned with errors", color: "var(--serious)" },
  failed: { icon: "✕", label: "Failed", color: "var(--bad-ink)" },
  stalled: { icon: "⏸", label: "Stalled", color: "var(--bad-ink)" },
  running: { icon: "◔", label: "Scanning", color: "var(--accent)" },
  pending: { icon: "○", label: "Pending", color: "var(--text-3)" },
  cancelled: { icon: "■", label: "Stopped", color: "var(--text-2)" },
  skipped: { icon: "–", label: "Skipped", color: "var(--text-3)" },
};
const ORDER: Status[] = ["failed", "stalled", "partial", "running", "pending", "cancelled", "skipped", "done"];
type Filter = "all" | "problems" | "pending" | "done";

/** Stop a running scan (admins). Work in progress is discarded; finished accounts and regions keep their results. */
export function StopScanButton({ scanId, onStopped, size }: { scanId: string; onStopped?: (msg: string) => void; size?: "sm" }) {
  const me = useMe();
  const [busy, setBusy] = useState(false);
  if (!me?.is_admin) return null;
  const stop = async (e: React.MouseEvent) => {
    e.stopPropagation();
    const reason = await askReason({ title: `Stop scan ${scanId}?`, danger: true, confirmLabel: "Stop scan",
      message: "Accounts and regions already finished keep their results. Anything still running or queued is stopped and not saved." });
    if (reason === null) return;
    setBusy(true);
    try {
      const r = await api<{ jobs_stopped: number }>(`/scans/${encodeURIComponent(scanId)}/cancel`, { method: "POST", reason });
      onStopped?.(`Scan stopped (${r.jobs_stopped} pending or running job${r.jobs_stopped === 1 ? "" : "s"} cancelled). You can start a new scan now.`);
    } catch (err) {
      onStopped?.((err as Error).message);
    } finally {
      setBusy(false);
    }
  };
  return <button className={`btn danger ${size ?? ""}`} onClick={stop} disabled={busy}>{busy ? "Stopping…" : "Stop scan"}</button>;
}

/** Start a stopped scan again (admins): only its stopped accounts and regions are scanned; finished ones are kept. */
export function ResumeScanButton({ scanId, onResumed, size }: { scanId: string; onResumed?: (msg: string) => void; size?: "sm" }) {
  const me = useMe();
  const [busy, setBusy] = useState(false);
  if (!me?.is_admin) return null;
  const resume = async (e: React.MouseEvent) => {
    e.stopPropagation();
    const reason = await askReason({ title: `Resume scan ${scanId}?`, confirmLabel: "Resume scan",
      message: "Only the accounts and regions that were stopped are scanned again. Finished ones keep their results." });
    if (reason === null) return;
    setBusy(true);
    try {
      const r = await api<{ jobs_resumed: number }>(`/scans/${encodeURIComponent(scanId)}/resume`, { method: "POST", reason });
      onResumed?.(`Scan resumed: ${r.jobs_resumed} stopped job${r.jobs_resumed === 1 ? "" : "s"} queued again.`);
    } catch (err) {
      onResumed?.((err as Error).message);
    } finally {
      setBusy(false);
    }
  };
  return <button className={`btn primary ${size ?? ""}`} onClick={resume} disabled={busy}>{busy ? "Resuming…" : "Resume scan"}</button>;
}

function Badge({ status }: { status: Status }) {
  const m = META[status];
  return <span className="check-badge" style={{ color: m.color }} title={m.label}><span aria-hidden>{m.icon}</span> {m.label}</span>;
}

const secs = (a?: string, b?: string) => {
  if (!a || !b) return "";
  const s = Math.round((new Date(b).getTime() - new Date(a).getTime()) / 1000);
  return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${s % 60}s`;
};

export default function ScanChecklist({ scanId, latest, onRunning, onChanged }: { scanId: string; latest?: boolean; onRunning?: (running: boolean) => void; onChanged?: (msg: string) => void }) {
  const { data, error, reload } = useApi<Checklist>(`/scans/${encodeURIComponent(scanId)}/checklist`);
  const [filter, setFilter] = useState<Filter>("all");
  const [open, setOpen] = useState<Record<string, boolean>>({});
  const running = data?.scan.status === "running";

  useEffect(() => {
    onRunning?.(!!running);
    if (!running) return;
    const t = setInterval(reload, 3000);
    return () => clearInterval(t);
  }, [running, reload, onRunning]);

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Card title="Scan checklist"><Loading /></Card>;

  const s = data.summary;
  const visible = data.accounts.filter((a) =>
    filter === "all" ? true
      : filter === "problems" ? ["failed", "stalled", "partial"].includes(a.status)
        : filter === "pending" ? ["pending", "running", "cancelled"].includes(a.status)
          : a.status === "done");
  const totalJobs = Object.values(s.jobs).reduce((x, y) => x + (y ?? 0), 0);
  const finishedJobs = (s.jobs.done ?? 0) + (s.jobs.partial ?? 0) + (s.jobs.failed ?? 0) + (s.jobs.skipped ?? 0);
  const stoppedJobs = s.jobs.cancelled ?? 0;

  return (
    <Card
      title="Scan checklist"
      sub={`Scan ${data.scan.id} · started ${timeAgo(data.scan.started_at)}${data.scan.status === "cancelled" ? ` · stopped${data.scan.cancelled_by ? ` by ${data.scan.cancelled_by}` : ""}` : data.scan.finished_at ? ` · took ${secs(data.scan.started_at, data.scan.finished_at)}` : " · in progress, refreshing every 3 s"}`}
      actions={<div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
        {running && <StopScanButton scanId={data.scan.id} size="sm" onStopped={(m) => { reload(); onChanged?.(m); }} />}
        {latest && data.scan.status === "cancelled" && <ResumeScanButton scanId={data.scan.id} size="sm" onResumed={(m) => { reload(); onChanged?.(m); }} />}
        <Tabs value={filter} onChange={setFilter} options={[
        { value: "all", label: `All (${data.accounts.length})` },
        { value: "problems", label: `Errors (${(s.accounts.failed ?? 0) + (s.accounts.stalled ?? 0) + (s.accounts.partial ?? 0)})` },
        { value: "pending", label: `Not finished (${(s.accounts.pending ?? 0) + (s.accounts.running ?? 0) + (s.accounts.cancelled ?? 0)})` },
        { value: "done", label: `Done (${s.accounts.done ?? 0})` },
      ]} /></div>}
      style={{ marginBottom: 16 }}
    >
      <div className="check-summary">
        <div>
          <div className="check-progress"><div style={{ width: `${totalJobs ? (finishedJobs / totalJobs) * 100 : 0}%` }} /></div>
          <div className="small muted">{finishedJobs} of {totalJobs} account × region jobs finished{stoppedJobs ? ` · ${stoppedJobs} stopped` : ""} · {s.collectors.ok ?? 0} checks OK · {s.collectors.error ?? 0} failed</div>
        </div>
        <div className="check-counts">
          {ORDER.filter((st) => s.accounts[st]).map((st) => (
            <span key={st}><Badge status={st} /> <b>{s.accounts[st]}</b></span>
          ))}
        </div>
      </div>

      {data.problems.length > 0 && (
        <div className="check-problems">
          <b>Could not start for some accounts</b>
          {data.problems.map((p, i) => <div key={i} className="small"><span className="mono">{p.collector}</span>: {p.error}</div>)}
        </div>
      )}

      {data.accounts.length === 0 ? (
        <div className="empty">This scan has no per-account checklist (it ran before checklists were recorded, or found no accounts).</div>
      ) : (
        <div className="table-wrap">
          <table className="data checklist">
            <thead><tr><th>Account</th><th>Status</th><th>Regions</th><th className="num">Resources</th><th className="num">Errors</th></tr></thead>
            <tbody>
              {visible.map((a) => {
                const isOpen = open[a.account_id] ?? (filter === "problems" && ["failed", "stalled", "partial"].includes(a.status));
                const done = a.scopes.filter((x) => !["pending", "running"].includes(x.status)).length;
                return (
                  <Fragment key={a.account_id}>
                    <tr className="click" onClick={() => setOpen({ ...open, [a.account_id]: !isOpen })}>
                      <td><span className="caret">{isOpen ? "▾" : "▸"}</span> <b>{a.name}</b> <span className="muted small mono">{a.account_id}</span></td>
                      <td><Badge status={a.status} /></td>
                      <td className="small">
                        {done}/{a.scopes.length} scopes
                        {a.opted_out_regions.length > 0 && <span className="muted"> · opted out: {a.opted_out_regions.join(", ")}</span>}
                      </td>
                      <td className="num">{a.resources.toLocaleString("en-US")}</td>
                      <td className={`num ${a.errors ? "delta-up" : "muted"}`}>{a.errors}</td>
                    </tr>
                    {isOpen && (
                      <tr><td colSpan={5} className="check-detail">
                        {a.scopes.map((sc) => (
                          <div key={sc.scope} className="check-scope">
                            <div className="check-scope-head">
                              <Badge status={sc.status} />
                              <b className="mono">{sc.scope === "global" ? "global (IAM, S3, account-wide)" : sc.scope}</b>
                              <span className="muted small">
                                {sc.resources != null && `${sc.resources} resources`}
                                {sc.finished_at && ` · ${secs(sc.started_at, sc.finished_at)}`}
                                {sc.status === "running" && sc.started_at && ` · started ${timeAgo(sc.started_at)}`}
                                {sc.attempts > 1 && ` · attempt ${sc.attempts}`}
                              </span>
                            </div>
                            {sc.error && <div className="check-error">{sc.error}{sc.status === "stalled" && " — no progress for over 20 minutes; the worker probably timed out. Run the scan again."}</div>}
                            {sc.collectors.length > 0 && (
                              <div className="chips" style={{ marginTop: 6 }}>
                                {sc.collectors.map((c) => (
                                  <span key={c.name} className={`check-col ${c.status}`} title={c.error ?? `${c.resources} resources · ${c.ms ?? 0} ms`}>
                                    {c.status === "ok" ? "✓" : "✕"} {c.name.replace(/_/g, " ")}{c.status === "ok" ? ` · ${c.resources}` : ""}
                                  </span>
                                ))}
                              </div>
                            )}
                            {sc.collectors.filter((c) => c.status === "error").map((c) => (
                              <div key={c.name} className="check-error"><b>{c.name}</b>: {c.error}</div>
                            ))}
                            {["pending", "running"].includes(sc.status) && sc.collectors.length === 0 && (
                              <div className="small muted" style={{ marginTop: 4 }}>{sc.collectors_expected} checks waiting</div>
                            )}
                          </div>
                        ))}
                      </td></tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
          {visible.length === 0 && <div className="empty">Nothing in this filter.</div>}
        </div>
      )}

      <div className="small muted" style={{ marginTop: 12 }}>
        Costs (Cost Explorer): {data.costs.ingested_at ? `last imported ${timeAgo(data.costs.ingested_at)}` : "not imported yet"}
        {data.costs.errors.length > 0 && (
          <div className="check-error" style={{ marginTop: 4 }}>
            {data.costs.errors.map((e, i) => <div key={i}><b>{e.source}</b>: {e.error}</div>)}
          </div>
        )}
      </div>
    </Card>
  );
}
