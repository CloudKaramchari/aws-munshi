import { useCallback, useEffect, useState } from "react";
import { getToken, logout } from "./auth";

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

type Query = Record<string, string | number | boolean | undefined | null>;

export function buildUrl(path: string, query?: Query): string {
  const params = new URLSearchParams();
  Object.entries(query ?? {}).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== "") params.set(k, String(v));
  });
  const qs = params.toString();
  return `/api${path}${qs ? `?${qs}` : ""}`;
}

function headers(extra?: HeadersInit): HeadersInit {
  const token = getToken();
  return { ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(extra ?? {}) };
}

/** `reason`: why the user is doing this; stored with the action in the activity log. */
export async function api<T>(path: string, init?: RequestInit & { query?: Query; reason?: string | null }): Promise<T> {
  const { reason, ...rest } = init ?? {};
  const res = await fetch(buildUrl(path, init?.query), {
    ...rest,
    headers: headers({ "Content-Type": "application/json", ...(reason ? { "X-Munshi-Reason": encodeURIComponent(reason) } : {}), ...(init?.headers ?? {}) }),
  });
  if (res.status === 401 && getToken()) logout(); // the session ended: back to the sign-in page
  if (!res.ok) {
    let detail = res.statusText;
    try {
      detail = (await res.json()).detail ?? detail;
    } catch {
      /* not json */
    }
    throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
  }
  return res.json() as Promise<T>;
}

export async function download(path: string, query: Query, filename: string): Promise<void> {
  const res = await fetch(buildUrl(path, query), { headers: headers() });
  if (!res.ok) throw new Error(`Export failed (${res.status})`);
  const blob = await res.blob();
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}

/** Ask every mounted page to fetch its data again (the Refresh button at the top of every page). */
export const REFRESH_EVENT = "munshi:refresh";
export function refreshAll() {
  window.dispatchEvent(new Event(REFRESH_EVENT));
}

export function useApi<T>(path: string | null, query?: Query) {
  const key = path ? buildUrl(path, query) : null;
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [tick, setTick] = useState(0);

  useEffect(() => {
    if (!path) return;
    let alive = true;
    setLoading(true);
    api<T>(path, { query })
      .then((d) => alive && (setData(d), setError(null)))
      .catch((e) => alive && setError(String(e.message ?? e)))
      .finally(() => alive && setLoading(false));
    return () => {
      alive = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, tick]);

  const reload = useCallback(() => setTick((t) => t + 1), []);
  useEffect(() => {
    window.addEventListener(REFRESH_EVENT, reload);
    return () => window.removeEventListener(REFRESH_EVENT, reload);
  }, [reload]);
  return { data, error, loading, reload };
}

// ------------------------------------------------------------------ types
export interface Summary {
  accounts: number;
  resources: number;
  regions: number;
  resources_by_type: Record<string, number>;
  cost: {
    mtd: number;
    last_month_same_period: number;
    last_month: number;
    forecast: number | null;
    metric: string | null;
    ingested_at: string | null;
    commitments: Record<string, number>;
  };
  savings_monthly: number;
  findings: Record<string, Partial<Record<Severity, number>>>;
  risk: { score: number; grade: string; accounts_at_risk: number };
  anomalies_7d: number;
  connections: number;
  demo_data: boolean;
  last_scan: ScanRun | null;
}

export interface ScanRun {
  id: string;
  status: string;
  trigger: string;
  started_at: string;
  finished_at?: string;
  jobs_total: number;
  jobs_done: number;
  jobs_failed: number;
  errors: { account_id: string; scope: string; collector: string; error: string }[];
  requested_by?: string;
}

export interface Account {
  id: string;
  name: string;
  ou?: string;
  email?: string;
  regions?: string[];
  last_scan_at?: string;
  resources: number;
  mtd_cost: number;
  savings_monthly: number;
  security_findings: Record<Severity, number>;
  risk_score: number;
  risk_grade: string;
}

export interface Resource {
  id: string;
  account_id: string;
  region: string;
  service: string;
  resource_type: string;
  resource_id: string;
  arn?: string;
  name: string;
  tags: Record<string, string>;
  state?: string;
  created_at?: string;
  first_seen?: string;
  last_seen?: string;
  status: string;
  monthly_cost?: number | null;
  config: Record<string, unknown>;
}

export interface Finding {
  id: string;
  rule_id: string;
  title: string;
  category: "security" | "cost" | "governance";
  severity: Severity;
  details: string;
  remediation: string;
  frameworks: string[];
  est_monthly_savings: number;
  account_id: string;
  account_name: string;
  region: string;
  resource_key: string;
  resource_id: string;
  resource_name: string;
  resource_type: string;
  status: "open" | "resolved" | "suppressed";
  first_seen: string;
  last_seen: string;
  suppression?: { by: string; reason: string; at: string; expires_at?: string };
}

export interface Page<T> {
  total: number;
  page: number;
  page_size: number;
  items: T[];
}

export type Role = "owner" | "admin" | "viewer";

export interface Me {
  id: string;
  email: string;
  role: Role;
  is_admin: boolean;
  organization: string;
  must_change_password: boolean;
  version: string;
}
