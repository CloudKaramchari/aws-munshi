import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { download, Finding, Page, useApi } from "../api";
import { HBars } from "../components/charts";
import { Card, Drawer, ErrorBox, Kpi, Loading, num, Pager, SeverityBadge, Tabs, timeAgo, scrollToId } from "../components/ui";
import { RolesTab, SsoTab } from "./IdentityAccess";

interface AccessKey { id: string; status: string; created?: string; last_used?: string | null; last_used_service?: string | null; last_used_region?: string | null }
interface IamUser {
  id: string;
  account_id: string;
  account_name: string;
  user_name: string;
  arn: string;
  created_at?: string;
  owner?: string;
  tags: Record<string, string>;
  console_access: boolean | null;
  mfa_active: boolean;
  mfa_types: string[];
  mfa_devices: { serial: string; type: string; enabled_at?: string }[];
  password_last_used?: string | null;
  password_last_changed?: string | null;
  access_keys: AccessKey[];
  active_key_count: number;
  oldest_active_key_days: number | null;
  groups: string[];
  attached_policies: string[];
  inline_policies: string[];
  admin_via: string[];
  is_admin: boolean;
  privileged_policies: string[];
  permissions_boundary?: string | null;
  last_activity?: string | null;
  days_since_activity: number | null;
  flags: string[];
}
interface RootRow { account_id: string; account_name: string; root_mfa_enabled: boolean | null; root_access_keys_present: boolean | null; root_password_last_used?: string | null; password_policy?: { MinimumPasswordLength?: number } | null }
interface IdSummary {
  users: number;
  console_users: number;
  mfa_coverage_pct: number;
  active_keys: number;
  flags: Record<string, number>;
  flag_labels: Record<string, string>;
  root_accounts: RootRow[];
  by_account: ({ account_id: string; account_name: string; users: number } & Record<string, number | string>)[];
}

const BAD_FLAGS = new Set(["admin", "no_mfa", "stale_key", "inactive"]);
const FLAG_COLOR: Record<string, string> = {
  admin: "var(--critical)", no_mfa: "var(--critical)", stale_key: "var(--serious)", unused_key: "var(--serious)",
  inactive: "var(--serious)", privileged: "var(--warning)", multiple_keys: "var(--warning)", direct_policies: "var(--neutral)", no_owner: "var(--neutral)",
};

export const Yes = ({ ok, yes = "Yes", no = "No" }: { ok: boolean | null | undefined; yes?: string; no?: string }) =>
  ok === null || ok === undefined ? <span className="muted">—</span> :
    <span style={{ color: ok ? "var(--good-ink)" : "var(--bad-ink)", fontWeight: 600 }}>{ok ? `✓ ${yes}` : `✕ ${no}`}</span>;

export function FlagChip({ flag, label, color }: { flag: string; label: string; color?: string }) {
  return (
    <span className="pill" style={{ display: "inline-flex", alignItems: "center", gap: 5, color: "var(--text)", margin: "0 4px 4px 0" }}>
      <i style={{ width: 7, height: 7, borderRadius: 2, background: color ?? FLAG_COLOR[flag] ?? "var(--neutral)", display: "inline-block" }} />{label}
    </span>
  );
}

export const ago = (d: number | null | undefined) => (d === null || d === undefined ? "never" : d === 0 ? "today" : `${d}d ago`);

type Tab = "users" | "roles" | "sso";
const TAB_INTRO: Record<Tab, string> = {
  users: "Every IAM user across every account: how they sign in, their keys, their privileges, and when they were last active.",
  roles: "Every IAM role and who can assume it: AWS services, your accounts, outside accounts, SSO, or CI/CD via OIDC.",
  sso: "IAM Identity Center: who can sign in to which account, with which permission set, directly or through a group.",
};

export function useParamState() {
  const [params, setParams] = useSearchParams();
  const get = (k: string) => params.get(k) ?? "";
  const set = (k: string, v: string) => {
    const p = new URLSearchParams(params);
    v ? p.set(k, v) : p.delete(k);
    if (k !== "page") p.delete("page");
    setParams(p, { replace: true });
  };
  return { params, setParams, get, set };
}

export default function Identity() {
  const { get, setParams } = useParamState();
  const tab = (get("tab") || "users") as Tab;
  return (
    <>
      <div className="page-head">
        <div>
          <h1>Identity</h1>
          <p>{TAB_INTRO[tab]}</p>
        </div>
        <Tabs<Tab>
          value={tab}
          options={[{ value: "users", label: "IAM users" }, { value: "roles", label: "IAM roles" }, { value: "sso", label: "SSO (Identity Center)" }]}
          onChange={(t) => setParams(t === "users" ? {} : { tab: t }, { replace: true })}
        />
      </div>
      {tab === "users" ? <IamUsersTab /> : tab === "roles" ? <RolesTab /> : <SsoTab />}
    </>
  );
}

function IamUsersTab() {
  const [params, setParams] = useSearchParams();
  const get = (k: string) => params.get(k) ?? "";
  const set = (k: string, v: string) => {
    const p = new URLSearchParams(params);
    v ? p.set(k, v) : p.delete(k);
    if (k !== "page") p.delete("page");
    setParams(p, { replace: true });
  };
  const page = Number(get("page") || 1);
  const query = { account_id: get("account_id"), flag: get("flag"), q: get("q"), sort: get("sort") || "risk", console: get("console"), has_keys: get("has_keys") };
  // KPI cards: one click shows the matching users in the list (click again to clear).
  const only = (k: string, v: string) => {
    const p = new URLSearchParams();
    if (get(k) !== v) p.set(k, v);
    setParams(p, { replace: true });
    setSearch("");
    scrollToId("iam-users-list");
  };
  const { data: s, error } = useApi<IdSummary>("/identity/summary");
  const { data: users, loading } = useApi<Page<IamUser>>("/identity/users", { ...query, page, page_size: 50 });
  const [search, setSearch] = useState(get("q"));
  const [selected, setSelected] = useState<IamUser | null>(null);

  if (error) return <ErrorBox error={error} />;
  if (!s) return <Loading />;
  const labels = s.flag_labels;
  const rootIssues = s.root_accounts.filter((r) => r.root_mfa_enabled === false || r.root_access_keys_present).length;

  return (
    <>

      <div className="grid kpis">
        <Kpi label="IAM users" value={num(s.users)} hint={`${num(s.console_users)} with console access`}
          onClick={() => { setParams(new URLSearchParams(), { replace: true }); setSearch(""); scrollToId("iam-users-list"); }} title="Show all users" />
        <Kpi label="Console MFA coverage" value={`${s.mfa_coverage_pct}%`} hint={`${s.flags.no_mfa} without MFA`} onClick={() => only("flag", "no_mfa")} active={get("flag") === "no_mfa"} />
        <Kpi label="Administrators" value={num(s.flags.admin)} hint="Direct, group or inline admin" onClick={() => only("flag", "admin")} active={get("flag") === "admin"} />
        <Kpi label="Active access keys" value={num(s.active_keys)} hint={`${s.flags.stale_key} users with keys older than policy`} onClick={() => only("has_keys", "true")} active={get("has_keys") === "true"} />
        <Kpi label="Inactive users" value={num(s.flags.inactive)} hint="Credentials unused for 90+ days" onClick={() => only("flag", "inactive")} active={get("flag") === "inactive"} />
        <Kpi label="Root user issues" value={num(rootIssues)} hint={`of ${s.root_accounts.length} accounts`} onClick={() => scrollToId("iam-root")} title="Show the root user table" />
      </div>

      <div className="grid cols-2" style={{ marginBottom: 16 }}>
        <Card id="iam-root" title="Root user by account" sub="The root user should have MFA, no access keys, and should almost never sign in">
          <div className="table-wrap">
            <table className="data">
              <thead><tr><th>Account</th><th>Root MFA</th><th>Root access keys</th><th>Last root sign-in</th><th>Min password</th></tr></thead>
              <tbody>
                {s.root_accounts.map((r) => (
                  <tr key={r.account_id}>
                    <td><b>{r.account_name}</b><div className="muted mono small">{r.account_id}</div></td>
                    <td><Yes ok={r.root_mfa_enabled} yes="Enabled" no="Missing" /></td>
                    <td><Yes ok={r.root_access_keys_present === null ? null : !r.root_access_keys_present} yes="None" no="Present" /></td>
                    <td>{r.root_password_last_used ? timeAgo(r.root_password_last_used) : <span className="muted">never / unknown</span>}</td>
                    <td>{r.password_policy?.MinimumPasswordLength ?? <span style={{ color: "var(--bad-ink)" }}>no policy</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
        <Card title="Risk flags" sub="Users per flag · click to filter the list below">
          <HBars
            stacked
            rows={Object.keys(labels).map((f) => ({ key: f, label: <>{labels[f]}{get("flag") === f && <b> · filtered</b>}</>, value: s.flags[f] ?? 0, color: FLAG_COLOR[f] }))}
            format={num}
            onClick={(k) => set("flag", get("flag") === k ? "" : k)}
          />
        </Card>
      </div>

      <Card
        id="iam-users-list"
        title="IAM users"
        sub={get("sort") === "risk" || !get("sort") ? "Riskiest first: admins without MFA, stale keys, inactive users" : undefined}
        actions={<>
          <span className="muted small">{users ? `${num(users.total)} users` : ""}</span>
          <button className="btn" onClick={() => download("/identity/users.csv", query, `munshi-iam-users-${new Date().toISOString().slice(0, 10)}.csv`)}>Export CSV</button>
        </>}
      >
        <div className="filters">
          <form onSubmit={(e) => { e.preventDefault(); set("q", search); }} style={{ display: "contents" }}>
            <input type="search" placeholder="Search user, ARN, access key ID, group, owner" value={search} onChange={(e) => setSearch(e.target.value)} onBlur={() => set("q", search)} />
          </form>
          <select value={get("account_id")} onChange={(e) => set("account_id", e.target.value)} aria-label="Account">
            <option value="">All accounts</option>
            {s.by_account.map((a) => <option key={a.account_id} value={a.account_id}>{a.account_name} ({a.users})</option>)}
          </select>
          <select value={get("flag")} onChange={(e) => set("flag", e.target.value)} aria-label="Flag">
            <option value="">Any flag</option>
            <option value="admin,no_mfa">Admin AND no MFA</option>
            {Object.entries(labels).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </select>
          <select value={get("has_keys")} onChange={(e) => set("has_keys", e.target.value)} aria-label="Access keys">
            <option value="">With or without keys</option>
            <option value="true">Has active access keys</option>
            <option value="false">No active access keys</option>
          </select>
          <select value={get("console")} onChange={(e) => set("console", e.target.value)} aria-label="Access type">
            <option value="">Console + programmatic</option>
            <option value="true">Console users</option>
            <option value="false">Programmatic only</option>
          </select>
          <select value={query.sort} onChange={(e) => set("sort", e.target.value)} aria-label="Sort">
            <option value="risk">Sort: risk</option>
            <option value="activity">Sort: longest inactive</option>
            <option value="key_age">Sort: oldest key</option>
            <option value="name">Sort: name</option>
            <option value="created">Sort: newest</option>
          </select>
        </div>
        {!users && loading ? <Loading /> : (
          <div className="table-wrap">
            <table className="data">
              <thead><tr><th>User</th><th>Account</th><th>Console</th><th>Access keys</th><th>Last activity</th><th>Privilege</th><th>Flags</th></tr></thead>
              <tbody>
                {users?.items.map((u) => (
                  <tr key={u.id} className="click" onClick={() => setSelected(u)}>
                    <td><b>{u.user_name}</b><div className="muted small">{u.groups.length ? u.groups.join(", ") : "no groups"}{u.owner && ` · owner ${u.owner}`}</div></td>
                    <td>{u.account_name}</td>
                    <td>{u.console_access ? (u.mfa_active ? <span style={{ color: "var(--good-ink)" }}>✓ MFA{u.mfa_types.includes("security-key") ? " (key)" : ""}</span> : <span style={{ color: "var(--bad-ink)", fontWeight: 600 }}>✕ No MFA</span>) : <span className="muted">—</span>}</td>
                    <td>{u.active_key_count ? <>{u.active_key_count} active<div className="muted small">oldest {u.oldest_active_key_days}d</div></> : <span className="muted">none</span>}</td>
                    <td>{ago(u.days_since_activity)}</td>
                    <td>{u.is_admin ? <span className="sev critical"><i />Admin</span> : u.privileged_policies.length ? <span className="sev medium"><i />Privileged</span> : <span className="muted">Standard</span>}</td>
                    <td style={{ maxWidth: 320 }}>{u.flags.filter((f) => BAD_FLAGS.has(f) || f === "unused_key" || f === "multiple_keys").map((f) => <FlagChip key={f} flag={f} label={labels[f] ?? f} />)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {users && users.items.length === 0 && <div className="empty">No users match these filters.</div>}
          </div>
        )}
        {users && <Pager page={page} pageSize={users.page_size} total={users.total} onPage={(p) => set("page", String(p))} />}
      </Card>

      {selected && <UserDrawer u={selected} labels={labels} onClose={() => setSelected(null)} />}
    </>
  );
}

function UserDrawer({ u, labels, onClose }: { u: IamUser; labels: Record<string, string>; onClose: () => void }) {
  const { data } = useApi<{ findings: Finding[] }>(`/inventory/${encodeURIComponent(u.id)}`);
  const open = (data?.findings ?? []).filter((f) => f.status === "open");
  return (
    <Drawer onClose={onClose}>
      <span className="pill">IAM user</span>
      <h3 style={{ marginTop: 8 }}>{u.user_name}</h3>
      <div className="mono small muted" style={{ wordBreak: "break-all" }}>{u.arn}</div>
      <div style={{ marginTop: 10 }}>{u.flags.map((f) => <FlagChip key={f} flag={f} label={labels[f] ?? f} />)}</div>

      <dl className="kv">
        <dt>Account</dt><dd>{u.account_name} <span className="mono muted">{u.account_id}</span></dd>
        <dt>Created</dt><dd>{u.created_at ? new Date(u.created_at).toLocaleDateString() : "—"}</dd>
        <dt>Owner</dt><dd>{u.owner ?? <span style={{ color: "var(--bad-ink)" }}>no owner tag</span>}</dd>
        <dt>Last activity</dt><dd>{u.last_activity ? `${new Date(u.last_activity).toLocaleString()} (${ago(u.days_since_activity)})` : "never"}</dd>
        <dt>Console access</dt><dd><Yes ok={u.console_access} yes="Enabled" no="Disabled" /></dd>
        <dt>Password last used</dt><dd>{u.password_last_used ? timeAgo(u.password_last_used) : "—"}</dd>
        <dt>Password changed</dt><dd>{u.password_last_changed ? timeAgo(u.password_last_changed) : "—"}</dd>
        <dt>MFA</dt><dd>{u.mfa_devices.length ? u.mfa_devices.map((d) => `${d.type} (since ${d.enabled_at ? new Date(d.enabled_at).toLocaleDateString() : "?"})`).join(", ") : <span style={{ color: u.console_access ? "var(--bad-ink)" : undefined }}>none</span>}</dd>
        <dt>Admin access via</dt><dd>{u.admin_via.length ? <span style={{ color: "var(--bad-ink)", fontWeight: 600 }}>{u.admin_via.join(", ")}</span> : "—"}</dd>
        <dt>Groups</dt><dd>{u.groups.join(", ") || "—"}</dd>
        <dt>Attached policies</dt><dd>{u.attached_policies.join(", ") || "—"}</dd>
        <dt>Inline policies</dt><dd>{u.inline_policies.join(", ") || "—"}</dd>
        <dt>Permissions boundary</dt><dd className="mono small">{u.permissions_boundary ?? "none"}</dd>
      </dl>

      <h4>Access keys ({u.access_keys.length})</h4>
      {u.access_keys.length === 0 ? <p className="muted">No access keys.</p> : (
        <table className="data">
          <thead><tr><th>Key ID</th><th>Status</th><th>Created</th><th>Last used</th><th>Service / region</th></tr></thead>
          <tbody>
            {u.access_keys.map((k) => (
              <tr key={k.id}>
                <td className="mono small">{k.id}</td>
                <td>{k.status === "Active" ? <b>Active</b> : <span className="muted">Inactive</span>}</td>
                <td>{k.created ? timeAgo(k.created) : "—"}</td>
                <td>{k.last_used ? timeAgo(k.last_used) : <span style={{ color: "var(--bad-ink)" }}>never</span>}</td>
                <td className="small">{k.last_used_service ? `${k.last_used_service} · ${k.last_used_region ?? "global"}` : "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <h4>Open findings ({open.length})</h4>
      {!data ? <Loading /> : open.length === 0 ? <p className="muted">No open findings.</p> : (
        <table className="data"><tbody>
          {open.map((f) => (
            <tr key={f.id}>
              <td><SeverityBadge severity={f.severity} /></td>
              <td><b>{f.title}</b><div className="muted small">{f.details}</div><div className="small">{f.remediation}</div></td>
            </tr>
          ))}
        </tbody></table>
      )}
      {Object.keys(u.tags).length > 0 && (<><h4>Tags</h4><pre className="json">{JSON.stringify(u.tags, null, 2)}</pre></>)}
    </Drawer>
  );
}
