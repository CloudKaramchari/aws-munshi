import { useMemo, useState } from "react";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Severity, SEVERITIES } from "../api";
import { compactMoney, money } from "./ui";

// Categorical slots in fixed order (validated palette). Color follows the
// entity key, so filters never repaint surviving series.
const SLOTS = ["var(--s1)", "var(--s2)", "var(--s3)", "var(--s4)", "var(--s5)", "var(--s6)", "var(--s7)", "var(--s8)"];
export const SEVERITY_COLOR: Record<Severity, string> = {
  critical: "var(--critical)",
  high: "var(--serious)",
  medium: "var(--warning)",
  low: "var(--neutral)",
  info: "var(--other)",
};

export interface Series {
  key: string;
  label: string;
  total: number;
  values: number[];
}

/** Stacked daily spend. Max 7 named series + "Other" so we never exceed 8 hues. */
export function SpendChart({ dates, series, height = 280 }: { dates: string[]; series: Series[]; height?: number }) {
  const [hidden, setHidden] = useState<Set<string>>(new Set());
  const colorOf = useMemo(() => {
    const map: Record<string, string> = {};
    let i = 0;
    series.forEach((s) => (map[s.key] = s.key === "Other" ? "var(--other)" : SLOTS[i++ % SLOTS.length]));
    return map;
  }, [series]);

  const rows = useMemo(
    () => dates.map((d, i) => Object.fromEntries([["date", d], ...series.map((s) => [s.key, s.values[i] ?? 0])])),
    [dates, series],
  );
  const visible = series.filter((s) => !hidden.has(s.key));
  const label = (d: string) => new Date(d + "T00:00:00Z").toLocaleDateString("en-US", { month: "short", day: "numeric", timeZone: "UTC" });

  if (!dates.length) return <div className="empty">No cost data yet. Run the cost ingestion job.</div>;
  return (
    <div>
      <ResponsiveContainer width="100%" height={height}>
        <AreaChart data={rows} margin={{ top: 8, right: 8, left: 0, bottom: 0 }}>
          <CartesianGrid stroke="var(--grid)" vertical={false} />
          <XAxis dataKey="date" tickFormatter={label} tick={{ fill: "var(--text-3)", fontSize: 11 }} tickLine={false} axisLine={{ stroke: "var(--border)" }} minTickGap={28} />
          <YAxis tickFormatter={compactMoney} tick={{ fill: "var(--text-3)", fontSize: 11 }} tickLine={false} axisLine={false} width={52} />
          <Tooltip
            cursor={{ stroke: "var(--text-3)", strokeDasharray: "3 3" }}
            content={({ active, payload, label: d }) => {
              if (!active || !payload?.length) return null;
              const total = payload.reduce((a, p) => a + Number(p.value ?? 0), 0);
              return (
                <div className="chart-tip">
                  <div style={{ fontWeight: 600, marginBottom: 4 }}>{label(String(d))} · {money(total)}</div>
                  {[...payload].reverse().map((p) => (
                    <div className="row" key={String(p.dataKey)}>
                      <span><span className="sw" style={{ background: colorOf[String(p.dataKey)] }} />{series.find((s) => s.key === p.dataKey)?.label}</span>
                      <span>{money(Number(p.value))}</span>
                    </div>
                  ))}
                </div>
              );
            }}
          />
          {visible.map((s) => (
            <Area key={s.key} type="monotone" dataKey={s.key} stackId="1" stroke="var(--surface)" strokeWidth={1} fill={colorOf[s.key]} fillOpacity={0.92} isAnimationActive={false} />
          ))}
        </AreaChart>
      </ResponsiveContainer>
      <div className="legend" role="list">
        {series.map((s) => (
          <span
            key={s.key}
            role="listitem"
            style={{ cursor: "pointer", opacity: hidden.has(s.key) ? 0.4 : 1 }}
            onClick={() => setHidden((h) => { const n = new Set(h); n.has(s.key) ? n.delete(s.key) : n.add(s.key); return n; })}
            title="Click to toggle"
          >
            <i style={{ background: colorOf[s.key] }} />
            {s.label} <span className="muted">{compactMoney(s.total)}</span>
          </span>
        ))}
      </div>
    </div>
  );
}

/** Horizontal bars with labels and values as text (identity never by color alone). */
export function HBars({ rows, format = (v) => String(v), color = "var(--s1)", onClick, stacked = false }: {
  rows: { key: string; label: React.ReactNode; value: number; color?: string; title?: string }[];
  format?: (v: number) => string;
  color?: string;
  onClick?: (key: string) => void;
  stacked?: boolean;
}) {
  const max = Math.max(1, ...rows.map((r) => r.value));
  if (!rows.length) return <div className="empty">Nothing to show</div>;
  if (stacked)
    return (
      <div>
        {rows.map((r) => (
          <div key={r.key} title={r.title} style={{ padding: "5px 0", cursor: onClick ? "pointer" : undefined }} onClick={() => onClick?.(r.key)}>
            <div style={{ display: "flex", justifyContent: "space-between", gap: 12, fontSize: 13, marginBottom: 4 }}>
              <span>{r.label}</span>
              <span style={{ fontVariantNumeric: "tabular-nums" }}>{format(r.value)}</span>
            </div>
            <div className="bar-track"><div className="bar-fill" style={{ width: `${(r.value / max) * 100}%`, background: r.color ?? color }} /></div>
          </div>
        ))}
      </div>
    );
  return (
    <div>
      {rows.map((r) => (
        <div className="bar-row" key={r.key} title={r.title} style={{ cursor: onClick ? "pointer" : undefined }} onClick={() => onClick?.(r.key)}>
          <div className="truncate" style={{ maxWidth: "none" }}>{r.label}</div>
          <div className="bar-track"><div className="bar-fill" style={{ width: `${(r.value / max) * 100}%`, background: r.color ?? color }} /></div>
          <div className="num" style={{ textAlign: "right", fontVariantNumeric: "tabular-nums" }}>{format(r.value)}</div>
        </div>
      ))}
    </div>
  );
}

/** Severity distribution as a single segmented bar + labelled legend. */
export function SeverityStrip({ counts }: { counts: Partial<Record<Severity, number>> }) {
  const sevs = SEVERITIES.filter((s) => s !== "info");
  const total = sevs.reduce((a, s) => a + (counts[s] ?? 0), 0);
  return (
    <div>
      <div style={{ display: "flex", height: 14, borderRadius: 4, overflow: "hidden", gap: 2, background: "var(--surface-2)" }}>
        {total > 0 && sevs.map((s) => (counts[s] ?? 0) > 0 && (
          <div key={s} title={`${s}: ${counts[s]}`} style={{ flex: counts[s], background: SEVERITY_COLOR[s] }} />
        ))}
      </div>
      <div className="legend">
        {sevs.map((s) => (
          <span key={s}><i style={{ background: SEVERITY_COLOR[s] }} />{s[0].toUpperCase() + s.slice(1)} <b style={{ color: "var(--text)" }}>{counts[s] ?? 0}</b></span>
        ))}
      </div>
    </div>
  );
}
