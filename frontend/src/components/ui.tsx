import { ReactNode, useEffect } from "react";
import { useNavigate } from "react-router-dom";
import { Severity } from "../api";

export const money = (v: number | null | undefined, digits = 0) =>
  v === null || v === undefined
    ? "—"
    : v.toLocaleString("en-US", { style: "currency", currency: "USD", maximumFractionDigits: digits, minimumFractionDigits: digits });

export const compactMoney = (v: number) =>
  Math.abs(v) >= 1000 ? `$${(v / 1000).toFixed(v >= 10000 ? 0 : 1)}k` : `$${Math.round(v)}`;

export const num = (v: number | null | undefined) => (v === null || v === undefined ? "—" : v.toLocaleString("en-US"));

export function timeAgo(iso?: string | null): string {
  if (!iso) return "never";
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

export const shortType = (t: string) => t.replace(/^AWS::/, "").replace("ElasticLoadBalancingV2::", "ELB::");

export function Card({ title, sub, actions, children, style, id }: { title?: string; sub?: string; actions?: ReactNode; children: ReactNode; style?: React.CSSProperties; id?: string }) {
  return (
    <section className="card" style={style} id={id}>
      {(title || actions) && (
        <div className="card-head">
          <div>
            {title && <h2>{title}</h2>}
            {sub && <p className="sub">{sub}</p>}
          </div>
          {actions}
        </div>
      )}
      {children}
    </section>
  );
}

/** Scroll a section into view after the next render (used by clickable KPI cards). */
export const scrollToId = (id: string) => setTimeout(() => document.getElementById(id)?.scrollIntoView({ behavior: "smooth", block: "start" }), 60);

/**
 * Summary number card. With `onClick` or `to` the whole card is clickable (keyboard too) and opens the matching list;
 * `active` marks the card whose filter is applied.
 */
export function Kpi({ label, value, hint, onClick, to, active, title }: {
  label: string; value: ReactNode; hint?: ReactNode; onClick?: () => void; to?: string; active?: boolean; title?: string;
}) {
  const navigate = useNavigate();
  const go = onClick ?? (to ? () => navigate(to) : undefined);
  const body = (
    <>
      <div className="label">{label}{go && <span className="kpi-go" aria-hidden>→</span>}</div>
      <div className="value">{value}</div>
      {hint && <div className="hint">{hint}</div>}
    </>
  );
  if (!go) return <div className="card kpi">{body}</div>;
  return (
    <div className={`card kpi kpi-click${active ? " kpi-active" : ""}`} role="button" tabIndex={0} title={title ?? (active ? "Click to clear this filter" : "Click to see the list")}
      aria-pressed={active}
      onClick={(e) => { if ((e.target as HTMLElement).closest("a,button,select,input")) return; go(); }}
      onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); go(); } }}>
      {body}
    </div>
  );
}

export function Delta({ current, previous, invert = false }: { current: number; previous: number; invert?: boolean }) {
  if (!previous) return <span className="muted">no prior period</span>;
  const pct = ((current - previous) / previous) * 100;
  const up = pct >= 0;
  const bad = invert ? !up : up;
  return (
    <span className={bad ? "delta-up" : "delta-down"}>
      {up ? "▲" : "▼"} {Math.abs(pct).toFixed(1)}%
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={`sev ${severity}`}>
      <i aria-hidden />
      {severity[0].toUpperCase() + severity.slice(1)}
    </span>
  );
}

export function Grade({ grade, score }: { grade: string; score?: number }) {
  return (
    <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
      <span className={`grade ${grade}`} aria-label={`Grade ${grade}`}>{grade}</span>
      {score !== undefined && <span className="muted small">{score}/100</span>}
    </span>
  );
}

export function Pager({ page, pageSize, total, onPage }: { page: number; pageSize: number; total: number; onPage: (p: number) => void }) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  return (
    <div className="pager">
      <span>
        {total === 0 ? "No results" : `${(page - 1) * pageSize + 1}–${Math.min(page * pageSize, total)} of ${num(total)}`}
      </span>
      <span style={{ display: "flex", gap: 6 }}>
        <button className="btn sm" disabled={page <= 1} onClick={() => onPage(page - 1)}>Previous</button>
        <button className="btn sm" disabled={page >= pages} onClick={() => onPage(page + 1)}>Next</button>
      </span>
    </div>
  );
}

export function ErrorBox({ error }: { error: string | null }) {
  return error ? <div className="error">⚠ {error}</div> : null;
}

export function Loading() {
  return <div className="empty">Loading…</div>;
}

export function Drawer({ onClose, children }: { onClose: () => void; children: ReactNode }) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  return (
    <>
      <div className="drawer-bg" onClick={onClose} />
      <aside className="drawer" role="dialog" aria-modal="true">
        <div style={{ display: "flex", justifyContent: "flex-end" }}>
          <button className="btn sm" onClick={onClose}>Close ✕</button>
        </div>
        {children}
      </aside>
    </>
  );
}

export function Tabs<T extends string>({ value, options, onChange }: { value: T; options: { value: T; label: string }[]; onChange: (v: T) => void }) {
  return (
    <div className="tabs" role="tablist">
      {options.map((o) => (
        <button key={o.value} role="tab" aria-selected={o.value === value} className={o.value === value ? "on" : ""} onClick={() => onChange(o.value)}>
          {o.label}
        </button>
      ))}
    </div>
  );
}
