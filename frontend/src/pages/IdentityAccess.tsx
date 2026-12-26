import { useState } from "react";
import { Finding, Page, useApi } from "../api";
import { HBars } from "../components/charts";
import { Card, Drawer, ErrorBox, Kpi, Loading, num, Pager, scrollToId, SeverityBadge, timeAgo } from "../components/ui";
import { ago, FlagChip, useParamState } from "./Identity";

// ------------------------------------------------------------------ types
interface TrustEntry {
  kind: "service" | "same_account" | "cross_account" | "wildcard" | "oidc" | "saml";
  principal: string;
  account_id?: string | null;
  provider?: string;
  subject_restricted?: boolean;
  restricted?: boolean;
  external_id: boolean;
  conditions: string[];
  actions: string[];
}
interface IamRole {
  id: string; account_id: string; account_name: string; name: string; arn: string; created_at?: string; tags: Record<string, string>;
  path: string; description?: string | null; role_kind: string; trust: TrustEntry[]; trusted_services: string[]; trusted_accounts: string[];
  external_accounts: string[]; federated_providers: string[]; oidc_unrestricted: string[]; last_used?: string | null; last_used_region?: string | null;
  days_since_used: number | null; attached_policies: string[]; inline_policies: string[]; admin_via: string[]; is_admin: boolean;
  privileged_policies: string[]; permissions_boundary?: string | null; max_session_s?: number; flags: string[];
}
interface Assignment { account_id: string; account_name?: string; permission_set: string; permission_set_arn: string; is_admin: boolean; via?: string }
interface SsoUser {
  id: string; account_id: string; name: string; user_name: string; display_name?: string; email?: string | null; source: string;
  groups: string[]; assignments: Assignment[]; accounts: string[]; permission_sets: string[]; admin_accounts: string[]; is_admin: boolean;
  direct_assignments: number; flags: string[];
}
interface PermissionSet {
  id: string; name: string; arn: string; description?: string | null; session_duration?: string; session_hours?: number | null;
  managed_policies: string[]; customer_policies: string[]; has_inline: boolean; is_admin: boolean; accounts: string[]; users: number;
  assignments: { account_id: string; account_name?: string; principal: string; type: "USER" | "GROUP" }[]; flags: string[];
}
interface SsoGroup { id: string; name: string; members: number; accounts: string[]; permission_sets: string[]; is_admin: boolean }
interface Overview {
  roles: { total: number; flags: Record<string, number>; labels: Record<string, string>; kinds: Record<string, number> };
  sso: {
    enabled: boolean; users: number; groups: number; permission_sets: number; flags: Record<string, number>; labels: Record<string, string>;
    ps_flags: Record<string, number>; ps_labels: Record<string, string>; home_account?: string; home_region?: string;
  };
}
interface AccountOpt { id: string; name?: string }

// ------------------------------------------------------------------ shared
const ROLE_FLAG_COLOR: Record<string, string> = {
  wildcard_trust: "var(--critical)", oidc_unrestricted: "var(--critical)", admin: "var(--critical)", external_trust: "var(--serious)",
  no_external_id: "var(--serious)", no_boundary_admin: "var(--warning)", privileged: "var(--warning)", unused: "var(--neutral)",
};
const SSO_FLAG_COLOR: Record<string, string> = {
  admin: "var(--critical)", privileged: "var(--warning)", direct_assignment: "var(--warning)", no_access: "var(--neutral)",
  local_user: "var(--neutral)", long_session: "var(--warning)", unassigned: "var(--neutral)",
};
// Role kinds are identities (not states) -> categorical slots in fixed order.
const KINDS: { key: string; label: string; color: string }[] = [
  { key: "service", label: "AWS service", color: "var(--s1)" },
  { key: "internal", label: "Same account", color: "var(--s2)" },
  { key: "sso", label: "SSO permission set", color: "var(--s3)" },
  { key: "cross_account", label: "Other AWS accounts", color: "var(--s4)" },
  { key: "federated", label: "Federated (OIDC / SAML)", color: "var(--s5)" },
];
const KIND_LABEL = Object.fromEntries(KINDS.map((k) => [k.key, k.label]));
const TRUST_LABEL: Record<TrustEntry["kind"], string> = {
  service: "AWS service", same_account: "This account", cross_account: "Other account", wildcard: "Anyone (*)", oidc: "OIDC", saml: "SAML",
};

function useAccounts() {
  return useApi<AccountOpt[]>("/accounts").data ?? [];
}

function trustSummary(r: IamRole) {
  const parts: string[] = [];
  if (r.flags.includes("wildcard_trust")) parts.push("Anyone (*)");
  if (r.trusted_services.length) parts.push(r.trusted_services.map((s) => s.replace(".amazonaws.com", "")).join(", "));
  if (r.role_kind === "sso") parts.push("SSO users");
  else if (r.federated_providers.length) parts.push(r.federated_providers.map((p) => p.replace("token.actions.githubusercontent.com", "GitHub Actions")).join(", "));
  if (r.trusted_accounts.length) parts.push(`${r.trusted_accounts.length} other account${r.trusted_accounts.length > 1 ? "s" : ""}`);
  if (!parts.length && r.trust.some((t) => t.kind === "same_account")) parts.push("This account");
  return parts.join(" · ") || "—";
}

function Privilege({ admin, privileged }: { admin: boolean; privileged: boolean }) {
  return admin ? <span className="sev critical"><i />Admin</span> : privileged ? <span className="sev medium"><i />Privileged</span> : <span className="muted">Standard</span>;
}

function OpenFindings({ id }: { id: string }) {
  const { data } = useApi<{ findings: Finding[] }>(`/inventory/${encodeURIComponent(id)}`);
  const open = (data?.findings ?? []).filter((f) => f.status === "open");
  return (
    <>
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
    </>
  );
}

function SearchBox({ value, onSubmit, placeholder }: { value: string; onSubmit: (v: string) => void; placeholder: string }) {
  const [v, setV] = useState(value);
  return (
    <form onSubmit={(e) => { e.preventDefault(); onSubmit(v); }} style={{ display: "contents" }}>
      <input type="search" placeholder={placeholder} value={v} onChange={(e) => setV(e.target.value)} onBlur={() => onSubmit(v)} />
    </form>
  );
}

// ------------------------------------------------------------------ roles
export function RolesTab() {
  const { get, set } = useParamState();
  const page = Number(get("page") || 1);
  const query = { account_id: get("account_id"), flag: get("flag"), q: get("q"), kind: get("kind"), sort: get("sort") || "risk" };
  const { data: ov, error } = useApi<Overview>("/identity/overview");
  const { data: roles, loading } = useApi<Page<IamRole>>("/identity/roles", { ...query, page, page_size: 50 });
  const accounts = useAccounts();
  const [selected, setSelected] = useState<IamRole | null>(null);

  if (error) return <ErrorBox error={error} />;
  if (!ov) return <Loading />;
  const r = ov.roles;
  const labels = r.labels;
  const toggle = (k: string, v: string) => set(k, get(k) === v ? "" : v);
  const kpi = (flag: string) => ({ onClick: () => { toggle("flag", flag); scrollToId("roles-list"); }, active: get("flag") === flag });

  return (
    <>
      <div className="grid kpis">
        <Kpi label="IAM roles" value={num(r.total)} hint="Excluding AWS service-linked roles" title="Show all roles"
          onClick={() => { set("flag", ""); scrollToId("roles-list"); }} />
        <Kpi label="Admin roles" value={num(r.flags.admin)} hint="AdministratorAccess or *:*" {...kpi("admin")} />
        <Kpi label="Anyone can assume" value={num(r.flags.wildcard_trust)} hint="Principal * without conditions" {...kpi("wildcard_trust")} />
        <Kpi label="OIDC without subject" value={num(r.flags.oidc_unrestricted)} hint="e.g. any GitHub repo can assume" {...kpi("oidc_unrestricted")} />
        <Kpi label="Trust unknown accounts" value={num(r.flags.external_trust)} hint="Accounts outside your organization" {...kpi("external_trust")} />
        <Kpi label="Unused roles" value={num(r.flags.unused)} hint="Not assumed in 90+ days" {...kpi("unused")} />
      </div>

      <div className="grid cols-2" style={{ marginBottom: 16 }}>
        <Card title="Who can assume your roles" sub="Roles by trusted principal type · click to filter">
          <HBars
            stacked
            rows={KINDS.map((k) => ({ key: k.key, label: <>{k.label}{get("kind") === k.key && <b> · filtered</b>}</>, value: r.kinds[k.key] ?? 0, color: k.color }))}
            format={num}
            onClick={(k) => toggle("kind", k)}
          />
        </Card>
        <Card title="Risk flags" sub="Roles per flag · click to filter the list below">
          <HBars
            stacked
            rows={Object.keys(labels).map((f) => ({ key: f, label: <>{labels[f]}{get("flag") === f && <b> · filtered</b>}</>, value: r.flags[f] ?? 0, color: ROLE_FLAG_COLOR[f] }))}
            format={num}
            onClick={(k) => toggle("flag", k)}
          />
        </Card>
      </div>

      <Card id="roles-list" title="IAM roles" sub={query.sort === "risk" ? "Riskiest first: public or unpinned trust, outside accounts, admin" : undefined}
        actions={<span className="muted small">{roles ? `${num(roles.total)} roles` : ""}</span>}>
        <div className="filters">
          <SearchBox value={get("q")} onSubmit={(v) => set("q", v)} placeholder="Search role, ARN, trusted principal, policy" />
          <select value={get("account_id")} onChange={(e) => set("account_id", e.target.value)} aria-label="Account">
            <option value="">All accounts</option>
            {accounts.map((a) => <option key={a.id} value={a.id}>{a.name ?? a.id}</option>)}
          </select>
          <select value={get("kind")} onChange={(e) => set("kind", e.target.value)} aria-label="Trusted by">
            <option value="">Any trust type</option>
            {KINDS.map((k) => <option key={k.key} value={k.key}>{k.label}</option>)}
          </select>
          <select value={get("flag")} onChange={(e) => set("flag", e.target.value)} aria-label="Flag">
            <option value="">Any flag</option>
            {Object.entries(labels).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </select>
          <select value={query.sort} onChange={(e) => set("sort", e.target.value)} aria-label="Sort">
            <option value="risk">Sort: risk</option>
            <option value="last_used">Sort: longest unused</option>
            <option value="name">Sort: name</option>
            <option value="created">Sort: newest</option>
          </select>
        </div>
        {!roles && loading ? <Loading /> : (
          <div className="table-wrap">
            <table className="data">
              <thead><tr><th>Role</th><th>Account</th><th>Trusted by</th><th>Last used</th><th>Privilege</th><th>Flags</th></tr></thead>
              <tbody>
                {roles?.items.map((x) => (
                  <tr key={x.id} className="click" onClick={() => setSelected(x)}>
                    <td><b>{x.name}</b><div className="muted small">{KIND_LABEL[x.role_kind] ?? x.role_kind}</div></td>
                    <td>{x.account_name}</td>
                    <td className="small" style={{ maxWidth: 260 }}>{trustSummary(x)}</td>
                    <td>{x.last_used ? ago(x.days_since_used) : <span className="muted">never</span>}</td>
                    <td><Privilege admin={x.is_admin} privileged={x.privileged_policies.length > 0} /></td>
                    <td style={{ maxWidth: 320 }}>{x.flags.map((f) => <FlagChip key={f} flag={f} label={labels[f] ?? f} color={ROLE_FLAG_COLOR[f]} />)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {roles && roles.items.length === 0 && <div className="empty">No roles match these filters.</div>}
          </div>
        )}
        {roles && <Pager page={page} pageSize={roles.page_size} total={roles.total} onPage={(p) => set("page", String(p))} />}
      </Card>
      {selected && <RoleDrawer r={selected} labels={labels} onClose={() => setSelected(null)} />}
    </>
  );
}

function RoleDrawer({ r, labels, onClose }: { r: IamRole; labels: Record<string, string>; onClose: () => void }) {
  return (
    <Drawer onClose={onClose}>
      <span className="pill">IAM role · {KIND_LABEL[r.role_kind] ?? r.role_kind}</span>
      <h3 style={{ marginTop: 8 }}>{r.name}</h3>
      <div className="mono small muted" style={{ wordBreak: "break-all" }}>{r.arn}</div>
      <div style={{ marginTop: 10 }}>{r.flags.map((f) => <FlagChip key={f} flag={f} label={labels[f] ?? f} color={ROLE_FLAG_COLOR[f]} />)}</div>

      <dl className="kv">
        <dt>Account</dt><dd>{r.account_name} <span className="mono muted">{r.account_id}</span></dd>
        <dt>Created</dt><dd>{r.created_at ? new Date(r.created_at).toLocaleDateString() : "—"}</dd>
        <dt>Last used</dt><dd>{r.last_used ? `${timeAgo(r.last_used)}${r.last_used_region ? ` in ${r.last_used_region}` : ""}` : "never (or before tracking began)"}</dd>
        <dt>Admin access via</dt><dd>{r.admin_via.length ? <span style={{ color: "var(--bad-ink)", fontWeight: 600 }}>{r.admin_via.join(", ")}</span> : "—"}</dd>
        <dt>Attached policies</dt><dd>{r.attached_policies.join(", ") || "—"}</dd>
        <dt>Inline policies</dt><dd>{r.inline_policies.join(", ") || "—"}</dd>
        <dt>Permissions boundary</dt><dd className="mono small">{r.permissions_boundary ?? "none"}</dd>
        <dt>Max session</dt><dd>{r.max_session_s ? `${r.max_session_s / 3600} h` : "—"}</dd>
        {r.description && (<><dt>Description</dt><dd>{r.description}</dd></>)}
      </dl>

      <h4>Trust policy · who can assume this role</h4>
      <table className="data">
        <thead><tr><th>Type</th><th>Principal</th><th>Conditions</th></tr></thead>
        <tbody>
          {r.trust.map((t, i) => {
            const bad = (t.kind === "wildcard" && !t.restricted) || (t.kind === "oidc" && !t.subject_restricted)
              || (t.kind === "cross_account" && !!t.account_id && r.external_accounts.includes(t.account_id));
            return (
              <tr key={i}>
                <td><b style={{ color: bad ? "var(--bad-ink)" : undefined }}>{TRUST_LABEL[t.kind]}</b>
                  {t.kind === "cross_account" && t.account_id && <div className="muted small">{r.external_accounts.includes(t.account_id) ? "outside your org" : "in your org"}</div>}</td>
                <td className="mono small" style={{ wordBreak: "break-all" }}>{t.principal}</td>
                <td className="small">
                  {t.conditions.length ? t.conditions.join(", ") : <span style={{ color: t.kind === "service" || t.kind === "same_account" ? undefined : "var(--bad-ink)" }}>none</span>}
                  {t.kind === "oidc" && !t.subject_restricted && <div style={{ color: "var(--bad-ink)" }}>No <code>:sub</code> condition: any subject on this provider can assume</div>}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      <OpenFindings id={r.id} />
      {Object.keys(r.tags).length > 0 && (<><h4>Tags</h4><pre className="json">{JSON.stringify(r.tags, null, 2)}</pre></>)}
    </Drawer>
  );
}

// ------------------------------------------------------------------ SSO
export function SsoTab() {
  const { get, set } = useParamState();
  const page = Number(get("page") || 1);
  const query = { target_account: get("target_account"), permission_set: get("permission_set"), flag: get("flag"), q: get("q"), sort: "risk" };
  const { data: ov, error } = useApi<Overview>("/identity/overview");
  const { data: ps } = useApi<{ permission_sets: PermissionSet[]; groups: SsoGroup[] }>("/identity/sso/permission-sets");
  const { data: users, loading } = useApi<Page<SsoUser>>("/identity/sso/users", { ...query, page, page_size: 50 });
  const accounts = useAccounts();
  const [selected, setSelected] = useState<SsoUser | null>(null);
  const [selectedPs, setSelectedPs] = useState<PermissionSet | null>(null);
  const kpi = (flag: string) => ({ onClick: () => { set("flag", get("flag") === flag ? "" : flag); scrollToId("sso-users-list"); }, active: get("flag") === flag });

  if (error) return <ErrorBox error={error} />;
  if (!ov) return <Loading />;
  const s = ov.sso;
  if (!s.enabled)
    return (
      <Card title="IAM Identity Center not found">
        <p>Munshi reads Identity Center from the account that owns it: your <b>organization management account</b> or the
          <b> delegated administrator</b> account. Connect that account on the Connections page and run a scan.</p>
        <p className="muted small">The MunshiReadOnly role needs <code>sso:List*</code>, <code>sso:Describe*</code>, <code>sso:GetInlinePolicyForPermissionSet</code> and
          <code> identitystore:List*</code> / <code>Describe*</code>. The SecurityAudit managed policy already includes them. If Identity Center lives
          outside us-east-1, set <code>SSO_REGION</code> to save the region search.</p>
      </Card>
    );
  const name = (id: string) => accounts.find((a) => a.id === id)?.name ?? id;

  return (
    <>
      <div className="grid kpis">
        <Kpi label="SSO users" value={num(s.users)} hint={`Home: ${name(s.home_account ?? "")} · ${s.home_region}`} title="Show all SSO users"
          onClick={() => { set("flag", ""); scrollToId("sso-users-list"); }} />
        <Kpi label="Groups" value={num(s.groups)} onClick={() => scrollToId("sso-permission-sets")} title="Groups are listed with each permission set" />
        <Kpi label="Permission sets" value={num(s.permission_sets)} hint={`${s.ps_flags.admin ?? 0} grant admin`} onClick={() => scrollToId("sso-permission-sets")} title="Show the permission sets" />
        <Kpi label="Users with admin" value={num(s.flags.admin)} hint="Admin permission set somewhere" {...kpi("admin")} />
        <Kpi label="Direct assignments" value={num(s.flags.direct_assignment)} hint="Assigned to a user, not a group" {...kpi("direct_assignment")} />
        <Kpi label="Not from your IdP" value={num(s.flags.local_user)} hint="Local Identity Center users" {...kpi("local_user")} />
      </div>

      <Card id="sso-permission-sets" title="Permission sets" sub="Admin sets first · click a row for who has it where" style={{ marginBottom: 16 }}>
        {!ps ? <Loading /> : (
          <div className="table-wrap">
            <table className="data">
              <thead><tr><th>Permission set</th><th>Policies</th><th>Session</th><th className="num">Accounts</th><th className="num">Users</th><th>Flags</th></tr></thead>
              <tbody>
                {ps.permission_sets.map((p) => (
                  <tr key={p.id} className="click" onClick={() => setSelectedPs(p)}>
                    <td><b>{p.name}</b>{p.is_admin && <> <span className="sev critical"><i />Admin</span></>}</td>
                    <td className="small">{[...p.managed_policies, ...p.customer_policies, ...(p.has_inline ? ["inline policy"] : [])].join(", ") || "—"}</td>
                    <td>{p.session_hours ? `${p.session_hours} h` : "—"}</td>
                    <td className="num">{p.accounts.length}</td>
                    <td className="num">{p.users}</td>
                    <td>{p.flags.map((f) => <FlagChip key={f} flag={f} label={s.ps_labels[f] ?? f} color={SSO_FLAG_COLOR[f]} />)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Card id="sso-users-list" title="SSO users" sub="Effective access, including access inherited from groups"
        actions={<span className="muted small">{users ? `${num(users.total)} users` : ""}</span>}>
        <div className="filters">
          <SearchBox value={get("q")} onSubmit={(v) => set("q", v)} placeholder="Search user, email, group, permission set" />
          <select value={get("target_account")} onChange={(e) => set("target_account", e.target.value)} aria-label="Has access to account">
            <option value="">Access to any account</option>
            {accounts.map((a) => <option key={a.id} value={a.id}>Can access {a.name ?? a.id}</option>)}
          </select>
          <select value={get("permission_set")} onChange={(e) => set("permission_set", e.target.value)} aria-label="Permission set">
            <option value="">Any permission set</option>
            {ps?.permission_sets.map((p) => <option key={p.id} value={p.name}>{p.name}</option>)}
          </select>
          <select value={get("flag")} onChange={(e) => set("flag", e.target.value)} aria-label="Flag">
            <option value="">Any flag</option>
            {Object.entries(s.labels).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </select>
        </div>
        {!users && loading ? <Loading /> : (
          <div className="table-wrap">
            <table className="data">
              <thead><tr><th>User</th><th>Groups</th><th className="num">Accounts</th><th>Permission sets</th><th>Privilege</th><th>Flags</th></tr></thead>
              <tbody>
                {users?.items.map((u) => (
                  <tr key={u.id} className="click" onClick={() => setSelected(u)}>
                    <td><b>{u.display_name || u.user_name}</b><div className="muted small">{u.email ?? u.user_name}</div></td>
                    <td className="small">{u.groups.join(", ") || <span className="muted">none</span>}</td>
                    <td className="num">{u.accounts.length}{u.admin_accounts.length > 0 && <div className="small" style={{ color: "var(--bad-ink)" }}>admin in {u.admin_accounts.length}</div>}</td>
                    <td className="small" style={{ maxWidth: 240 }}>{u.permission_sets.join(", ") || <span className="muted">no access</span>}</td>
                    <td><Privilege admin={u.is_admin} privileged={u.flags.includes("privileged")} /></td>
                    <td style={{ maxWidth: 280 }}>{u.flags.filter((f) => f !== "admin" && f !== "privileged").map((f) => <FlagChip key={f} flag={f} label={s.labels[f] ?? f} color={SSO_FLAG_COLOR[f]} />)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {users && users.items.length === 0 && <div className="empty">No users match these filters.</div>}
          </div>
        )}
        {users && <Pager page={page} pageSize={users.page_size} total={users.total} onPage={(p) => set("page", String(p))} />}
      </Card>

      {selected && <SsoUserDrawer u={selected} labels={s.labels} onClose={() => setSelected(null)} />}
      {selectedPs && <PermissionSetDrawer p={selectedPs} labels={s.ps_labels} onClose={() => setSelectedPs(null)} />}
    </>
  );
}

function SsoUserDrawer({ u, labels, onClose }: { u: SsoUser; labels: Record<string, string>; onClose: () => void }) {
  const byAccount = new Map<string, Assignment[]>();
  u.assignments.forEach((a) => byAccount.set(a.account_id, [...(byAccount.get(a.account_id) ?? []), a]));
  return (
    <Drawer onClose={onClose}>
      <span className="pill">SSO user · {u.source === "external_idp" ? "synced from IdP" : "local Identity Center user"}</span>
      <h3 style={{ marginTop: 8 }}>{u.display_name || u.user_name}</h3>
      <div className="small muted">{u.user_name}{u.email && ` · ${u.email}`}</div>
      <div style={{ marginTop: 10 }}>{u.flags.map((f) => <FlagChip key={f} flag={f} label={labels[f] ?? f} color={SSO_FLAG_COLOR[f]} />)}</div>
      <dl className="kv">
        <dt>Groups</dt><dd>{u.groups.join(", ") || "—"}</dd>
        <dt>Accounts</dt><dd>{u.accounts.length}</dd>
        <dt>Admin in</dt><dd>{u.admin_accounts.length ? <span style={{ color: "var(--bad-ink)", fontWeight: 600 }}>{u.admin_accounts.length} account(s)</span> : "—"}</dd>
      </dl>
      <h4>Access by account</h4>
      {byAccount.size === 0 ? <p className="muted">No account assignments.</p> : (
        <table className="data">
          <thead><tr><th>Account</th><th>Permission set</th><th>Granted via</th></tr></thead>
          <tbody>
            {[...byAccount.entries()].flatMap(([acct, list]) => list.map((a, i) => (
              <tr key={`${acct}-${a.permission_set}-${a.via}`}>
                <td>{i === 0 ? <><b>{a.account_name ?? acct}</b><div className="mono small muted">{acct}</div></> : null}</td>
                <td>{a.is_admin ? <b style={{ color: "var(--bad-ink)" }}>{a.permission_set}</b> : a.permission_set}</td>
                <td className="small">{a.via === "direct" ? <span style={{ color: "var(--bad-ink)" }}>direct to user</span> : a.via?.replace("group:", "group ")}</td>
              </tr>
            )))}
          </tbody>
        </table>
      )}
      <OpenFindings id={u.id} />
    </Drawer>
  );
}

function PermissionSetDrawer({ p, labels, onClose }: { p: PermissionSet; labels: Record<string, string>; onClose: () => void }) {
  return (
    <Drawer onClose={onClose}>
      <span className="pill">Permission set</span>
      <h3 style={{ marginTop: 8 }}>{p.name}</h3>
      <div className="mono small muted" style={{ wordBreak: "break-all" }}>{p.arn}</div>
      <div style={{ marginTop: 10 }}>{p.flags.map((f) => <FlagChip key={f} flag={f} label={labels[f] ?? f} color={SSO_FLAG_COLOR[f]} />)}</div>
      <dl className="kv">
        <dt>Session duration</dt><dd>{p.session_hours ? `${p.session_hours} h` : "—"}</dd>
        <dt>AWS managed policies</dt><dd>{p.managed_policies.join(", ") || "—"}</dd>
        <dt>Customer policies</dt><dd>{p.customer_policies.join(", ") || "—"}</dd>
        <dt>Inline policy</dt><dd>{p.has_inline ? "yes" : "no"}</dd>
        <dt>Users with access</dt><dd>{p.users}</dd>
      </dl>
      <h4>Assignments ({p.assignments.length})</h4>
      {p.assignments.length === 0 ? <p className="muted">Not assigned to anyone.</p> : (
        <table className="data">
          <thead><tr><th>Account</th><th>Assigned to</th></tr></thead>
          <tbody>
            {p.assignments.map((a, i) => (
              <tr key={i}>
                <td>{a.account_name ?? a.account_id}</td>
                <td>{a.type === "GROUP" ? <>group <b>{a.principal}</b></> : <span style={{ color: "var(--bad-ink)" }}>user <b>{a.principal}</b></span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <OpenFindings id={p.id} />
    </Drawer>
  );
}
