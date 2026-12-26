import { FormEvent, useState } from "react";
import { api, Role, useApi } from "../api";
import { useMe } from "../App";
import { askReason } from "../components/ReasonDialog";
import { Card, ErrorBox, Loading, timeAgo } from "../components/ui";

interface Person { id: string; email: string; role: Role; created_at?: string; last_login_at?: string; must_change_password: boolean }

const ROLE_HELP: Record<Role, string> = {
  owner: "Everything, including the database settings and other owners",
  admin: "Connect accounts, run scans and audits, change settings, add users",
  viewer: "Read-only access to every page",
};

/** Everyone who can sign in. Admins add people here; there is no sign-up. */
export default function Users() {
  const me = useMe();
  const { data: people, error, reload } = useApi<Person[]>("/users");
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<Role>("viewer");
  const [err, setErr] = useState<string | null>(null);
  const [secret, setSecret] = useState<{ email: string; password: string } | null>(null);

  if (error) return <ErrorBox error={error} />;
  if (!people || !me) return <Loading />;
  const isOwner = me.role === "owner";
  const roles: Role[] = isOwner ? ["owner", "admin", "viewer"] : ["admin", "viewer"];

  const run = async (fn: () => Promise<unknown>) => {
    setErr(null);
    setSecret(null);
    try { await fn(); } catch (e) { setErr((e as Error).message); }
    reload();
  };
  const add = (e: FormEvent) => {
    e.preventDefault();
    run(async () => {
      const r = await api<{ user: Person; temporary_password: string }>("/users", { method: "POST", body: JSON.stringify({ email, role }) });
      setSecret({ email: r.user.email, password: r.temporary_password });
      setEmail("");
    });
  };
  const reset = async (p: Person) => {
    const reason = await askReason({ title: `Reset the password of ${p.email}?`, confirmLabel: "Reset password", message: "They are signed out and get a new temporary password." });
    if (reason === null) return;
    run(async () => {
      const r = await api<{ temporary_password: string }>(`/users/${p.id}/reset-password`, { method: "POST", reason });
      setSecret({ email: p.email, password: r.temporary_password });
    });
  };
  const change = async (p: Person, to: Role) => {
    const reason = await askReason({ title: `Make ${p.email} ${to}?`, confirmLabel: "Change role", message: ROLE_HELP[to] });
    if (reason !== null) run(() => api(`/users/${p.id}`, { method: "PATCH", body: JSON.stringify({ role: to }), reason }));
  };
  const remove = async (p: Person) => {
    const reason = await askReason({ title: `Remove ${p.email}?`, danger: true, confirmLabel: "Remove", message: "They can no longer sign in." });
    if (reason !== null) run(() => api(`/users/${p.id}`, { method: "DELETE", reason }));
  };

  return (
    <>
      <div className="page-head"><div><h1>Users</h1><p>Who can sign in to Munshi for <b>{me.organization}</b>, and what they can do.</p></div></div>
      <ErrorBox error={err} />
      {secret && (
        <div className="notice good">
          Temporary password for <b>{secret.email}</b>: <b className="mono">{secret.password}</b>
          <div className="small">Copy it now and pass it on yourself: it is shown only once, and Munshi does not email it. They choose their own password when they sign in.</div>
        </div>
      )}
      {me.is_admin && (
        <Card title="Add a user" style={{ marginBottom: 16 }}>
          <form className="inline-form" onSubmit={add}>
            <input type="email" required placeholder="name@company.com" aria-label="Email" value={email} onChange={(e) => setEmail(e.target.value)} style={{ minWidth: 260 }} />
            <select value={role} onChange={(e) => setRole(e.target.value as Role)} aria-label="Role">
              {[...roles].reverse().map((r) => <option key={r} value={r}>{r[0].toUpperCase() + r.slice(1)}</option>)}
            </select>
            <button className="btn primary">Add user</button>
          </form>
          <p className="small muted" style={{ marginBottom: 0 }}>{ROLE_HELP[role]}.</p>
        </Card>
      )}
      <Card title="Users" sub={`${people.length} ${people.length === 1 ? "person" : "people"}`}>
        <div className="table-wrap">
          <table className="data">
            <thead><tr><th>User</th><th>Role</th><th>Last sign-in</th><th /></tr></thead>
            <tbody>
              {people.map((p) => {
                const self = p.id === me.id;
                const editable = me.is_admin && !self && (isOwner || p.role !== "owner");
                return (
                  <tr key={p.id}>
                    <td><b>{p.email}</b>{self && <span className="muted"> (you)</span>}</td>
                    <td>
                      {editable ? (
                        <select value={p.role} aria-label={`Role of ${p.email}`} onChange={(e) => change(p, e.target.value as Role)}>
                          {roles.map((r) => <option key={r} value={r}>{r}</option>)}
                        </select>
                      ) : <span style={{ textTransform: "capitalize" }}>{p.role}</span>}
                      <div className="muted small">{ROLE_HELP[p.role]}</div>
                    </td>
                    <td>{p.last_login_at ? timeAgo(p.last_login_at) : "Never"}{p.must_change_password && <div className="muted small">Has a temporary password</div>}</td>
                    <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                      {editable && <><button className="btn sm" onClick={() => reset(p)}>Reset password</button>{" "}<button className="btn sm" onClick={() => remove(p)}>Remove</button></>}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Card>
    </>
  );
}
