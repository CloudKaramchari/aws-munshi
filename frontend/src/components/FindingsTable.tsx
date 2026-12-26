import { useState } from "react";
import { api, Finding, Page, useApi } from "../api";
import { useMe } from "../App";
import { ErrorBox, Loading, money, Pager, SeverityBadge, shortType, timeAgo } from "./ui";

type Query = Record<string, string | number | undefined>;

export default function FindingsTable({ query, showSavings = false }: { query: Query; showSavings?: boolean }) {
  const [page, setPage] = useState(1);
  const key = JSON.stringify(query);
  const [lastKey, setLastKey] = useState(key);
  if (key !== lastKey) {
    setLastKey(key);
    setPage(1);
  }
  const { data, error, loading, reload } = useApi<Page<Finding>>("/findings", { ...query, page, page_size: 25 });
  const [open, setOpen] = useState<string | null>(null);
  const [suppressing, setSuppressing] = useState<Finding | null>(null);
  const me = useMe();

  return (
    <>
      <ErrorBox error={error} />
      {!data && loading ? <Loading /> : (
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr>
                <th>Severity</th><th>Finding</th><th>Resource</th><th>Account</th>
                {showSavings && <th className="num">Savings / mo</th>}
                <th>Age</th><th />
              </tr>
            </thead>
            <tbody>
              {data?.items.map((f) => (
                <FindingRow key={f.id} f={f} open={open === f.id} onToggle={() => setOpen(open === f.id ? null : f.id)}
                  showSavings={showSavings} canEdit={!!me?.is_admin} onSuppress={() => setSuppressing(f)} onChanged={reload} />
              ))}
            </tbody>
          </table>
          {data && data.items.length === 0 && <div className="empty">No findings. 🎉</div>}
        </div>
      )}
      {data && <Pager page={page} pageSize={data.page_size} total={data.total} onPage={setPage} />}
      {suppressing && <SuppressModal f={suppressing} onClose={() => setSuppressing(null)} onDone={() => { setSuppressing(null); reload(); }} />}
    </>
  );
}

function FindingRow({ f, open, onToggle, showSavings, canEdit, onSuppress, onChanged }: {
  f: Finding; open: boolean; onToggle: () => void; showSavings: boolean; canEdit: boolean; onSuppress: () => void; onChanged: () => void;
}) {
  const reopen = async () => {
    await api(`/findings/${f.id}`, { method: "PATCH", body: JSON.stringify({ action: "reopen" }) });
    onChanged();
  };
  const cols = showSavings ? 7 : 6;
  return (
    <>
      <tr className="click" onClick={onToggle}>
        <td><SeverityBadge severity={f.severity} /></td>
        <td><b>{f.title}</b><div className="muted small truncate">{f.details}</div></td>
        <td><div className="truncate">{f.resource_name}</div><div className="muted small">{shortType(f.resource_type)} · {f.region}</div></td>
        <td>{f.account_name}</td>
        {showSavings && <td className="num">{money(f.est_monthly_savings, 2)}</td>}
        <td className="muted">{timeAgo(f.first_seen)}</td>
        <td>{f.status !== "open" && <span className="pill">{f.status}</span>}</td>
      </tr>
      {open && (
        <tr>
          <td colSpan={cols} style={{ background: "var(--surface-2)" }}>
            <div className="grid" style={{ gap: 6 }}>
              <div><b>Details:</b> {f.details}</div>
              <div><b>Remediation:</b> {f.remediation}</div>
              <div className="small muted">Rule <span className="mono">{f.rule_id}</span>{f.frameworks.length > 0 && <> · {f.frameworks.join(" · ")}</>} · Resource <span className="mono">{f.resource_id}</span> · Account <span className="mono">{f.account_id}</span></div>
              {f.suppression && <div className="small">Suppressed by {f.suppression.by}: “{f.suppression.reason}”{f.suppression.expires_at && ` until ${new Date(f.suppression.expires_at).toLocaleDateString()}`}</div>}
              {canEdit && (
                <div>
                  {f.status === "open" && <button className="btn sm" onClick={onSuppress}>Accept risk / suppress…</button>}
                  {f.status === "suppressed" && <button className="btn sm" onClick={reopen}>Reopen</button>}
                </div>
              )}
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

function SuppressModal({ f, onClose, onDone }: { f: Finding; onClose: () => void; onDone: () => void }) {
  const [reason, setReason] = useState("");
  const [expires, setExpires] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const submit = async () => {
    try {
      await api(`/findings/${f.id}`, {
        method: "PATCH",
        body: JSON.stringify({ action: "suppress", reason, expires_at: expires ? new Date(expires).toISOString() : null }),
      });
      onDone();
    } catch (e) {
      setErr((e as Error).message);
    }
  };
  return (
    <div className="modal" onClick={onClose}>
      <div className="box" onClick={(e) => e.stopPropagation()}>
        <h3 style={{ marginTop: 0 }}>Suppress finding</h3>
        <p className="muted small">{f.title} on {f.resource_name}. Suppressions are audited and survive rescans.</p>
        <ErrorBox error={err} />
        <label className="small">Justification (ticket, exception ID…)</label>
        <textarea rows={3} value={reason} onChange={(e) => setReason(e.target.value)} />
        <label className="small" style={{ display: "block", marginTop: 10 }}>Expires (optional)</label>
        <input type="date" value={expires} onChange={(e) => setExpires(e.target.value)} />
        <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, marginTop: 16 }}>
          <button className="btn" onClick={onClose}>Cancel</button>
          <button className="btn primary" disabled={reason.trim().length < 5} onClick={submit}>Suppress</button>
        </div>
      </div>
    </div>
  );
}
