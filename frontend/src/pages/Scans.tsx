import { Fragment, useEffect, useState } from "react";
import { api, ScanRun, useApi } from "../api";
import { useMe } from "../App";
import { ErrorBox, Loading, timeAgo } from "../components/ui";
import ScanChecklist, { ResumeScanButton, StopScanButton } from "../components/ScanChecklist";
import ScanButton from "./ScanButton";

const duration = (s: ScanRun) => {
  if (!s.finished_at) return "running";
  const secs = (new Date(s.finished_at).getTime() - new Date(s.started_at).getTime()) / 1000;
  return secs < 60 ? `${Math.round(secs)}s` : `${Math.floor(secs / 60)}m ${Math.round(secs % 60)}s`;
};

export default function Scans() {
  const { data, error, reload } = useApi<ScanRun[]>("/scans");
  const [open, setOpen] = useState<string | null>(null);
  const [selected, setSelected] = useState<string>("latest");
  const me = useMe();
  const [msg, setMsg] = useState<string | null>(null);
  const running = data?.some((s) => s.status === "running");
  useEffect(() => {
    if (!running) return;
    const t = setInterval(reload, 3000);
    return () => clearInterval(t);
  }, [running, reload]);

  const refreshCosts = async () => {
    await api("/costs/refresh", { method: "POST" });
    setMsg("Cost ingestion started.");
  };

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Scans</h1>
          <p>Inventory scans run daily from EventBridge; costs are ingested daily from Cost Explorer.</p>
        </div>
        <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
          {msg && <span className="muted small">{msg}</span>}
          {me?.is_admin && <button className="btn" onClick={refreshCosts}>Refresh costs</button>}
          {!me?.is_admin && <span className="muted small">Only admins can start or stop scans.</span>}
          <ScanButton running={running} onDone={(m) => { setMsg(m); setTimeout(reload, 1500); }} />
        </div>
      </div>
      <ErrorBox error={error} />
      {data && data.length > 0 && <ScanChecklist key={`${selected}:${data[0].id}`} scanId={selected} latest={selected === "latest" || selected === data[0].id} onChanged={(m) => { setMsg(m); reload(); }} />}
      <section className="card">
        <h2 style={{ marginBottom: 8 }}>Scan history <span className="muted small" style={{ fontWeight: 400 }}>· click a scan to show its checklist above</span></h2>
        {!data ? <Loading /> : (
          <div className="table-wrap">
            <table className="data">
              <thead><tr><th>Scan</th><th>Status</th><th>Trigger</th><th>Started</th><th>Duration</th><th className="num">Jobs</th><th className="num">Errors</th></tr></thead>
              <tbody>
                {data.map((s) => (
                  <Fragment key={s.id}>
                    <tr className={`click ${(selected === s.id || (selected === "latest" && s.id === data[0]?.id)) ? "selected" : ""}`}
                      onClick={() => { setSelected(s.id === data[0]?.id ? "latest" : s.id); setOpen(open === s.id ? null : s.id); window.scrollTo({ top: 0, behavior: "smooth" }); }}>
                      <td className="mono">{s.id}</td>
                      <td style={{ whiteSpace: "nowrap" }}>
                        <span className="pill">{s.status === "running" ? `running… ${s.jobs_done}/${s.jobs_total}` : s.status === "cancelled" ? "stopped" : s.status.replace(/_/g, " ")}</span>
                        {s.status === "running" && <> <StopScanButton scanId={s.id} size="sm" onStopped={(m) => { setMsg(m); reload(); }} /></>}
                        {s.status === "cancelled" && s.id === data[0]?.id && <> <ResumeScanButton scanId={s.id} size="sm" onResumed={(m) => { setMsg(m); reload(); }} /></>}
                      </td>
                      <td>{s.trigger}{s.requested_by && ` · ${s.requested_by}`}</td>
                      <td>{timeAgo(s.started_at)}</td>
                      <td>{duration(s)}</td>
                      <td className="num">{s.jobs_done}/{s.jobs_total}</td>
                      <td className="num">{s.errors.length}</td>
                    </tr>
                    {open === s.id && s.errors.length > 0 && (
                      <tr>
                        <td colSpan={7} style={{ background: "var(--surface-2)" }}>
                          {s.errors.map((e, i) => (
                            <div key={i} className="small"><span className="mono">{e.account_id} {e.scope}</span> · <b>{e.collector}</b>: {e.error}</div>
                          ))}
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </table>
            {data.length === 0 && <div className="empty">No scans yet.</div>}
          </div>
        )}
      </section>
    </>
  );
}
