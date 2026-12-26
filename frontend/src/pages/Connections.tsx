import { Fragment, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, useApi } from "../api";
import { useMe } from "../App";
import RegionPicker, { describeRegions, RegionValue } from "../components/RegionPicker";
import { Card, ErrorBox, Loading, Tabs, timeAgo } from "../components/ui";
import { askReason } from "../components/ReasonDialog";

interface Check { check: string; ok: boolean; required: boolean; detail: string }
interface TestResult { ok: boolean; account_id: string | null; arn: string | null; checks: Check[] }
interface Connection {
  id: string;
  name: string;
  type: "role" | "access_key";
  account_id: string;
  role_arn?: string;
  access_key_id?: string;
  identity_arn?: string;
  organization: boolean;
  member_role_name?: string;
  regions: string[];
  excluded_regions?: string[];
  status: "connected" | "error";
  last_tested_at?: string;
  last_test?: Check[];
  created_by?: string;
}
interface Setup {
  hub: { account_id: string; arn: string } | null;
  external_id: string;
  trust_policy: object;
  template: string;
  cli: string;
  credential_store: string;
  external_id_enforced?: boolean;
}


function copy(text: string) {
  navigator.clipboard?.writeText(text).catch(() => {});
}

function downloadText(text: string, name: string) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type: "text/yaml" }));
  a.download = name;
  a.click();
  URL.revokeObjectURL(a.href);
}

export default function Connections() {
  const me = useMe();
  const { data, error, reload } = useApi<Connection[]>("/connections");
  const { data: summary, reload: reloadSummary } = useApi<{ demo_data: boolean }>("/summary");
  const [adding, setAdding] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [editing, setEditing] = useState<string | null>(null);

  useEffect(() => {
    if (data && data.length === 0) setAdding(true);
  }, [data]);

  if (!me) return <Loading />;
  if (!me.is_admin) return <ErrorBox error="Only owners and admins can manage AWS connections." />;

  const clearDemo = async () => {
    const reason = await askReason({ title: "Remove the demo data?", message: "Removes all demo accounts, resources, findings and costs.", danger: true, confirmLabel: "Remove demo data" });
    if (reason === null) return;
    const r = await api<{ removed_accounts: number }>("/demo/clear", { method: "POST", reason });
    setMsg(`Removed ${r.removed_accounts} demo accounts.`);
    reloadSummary();
  };

  return (
    <>
      <div className="page-head">
        <div>
          <h1>AWS connections</h1>
          <p>Connect AWS accounts with a read-only IAM role (recommended) or an access key. Munshi never writes to your accounts.</p>
        </div>
        {!adding && <button className="btn primary" onClick={() => setAdding(true)}>+ Add connection</button>}
      </div>

      {summary?.demo_data && (
        <div className="card" style={{ marginBottom: 16, display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
          <div><b>You are looking at demo data.</b> <span className="muted">Connect an account below, then remove the demo organisation so only your data is shown.</span></div>
          <button className="btn" onClick={clearDemo}>Clear demo data</button>
        </div>
      )}
      {msg && <div className="card" style={{ marginBottom: 16 }}>{msg} <Link to="/scans">View scan progress →</Link></div>}

      {adding && <AddConnection onCancel={() => setAdding(false)} onSaved={(m) => { setAdding(false); setMsg(m); reload(); }} />}

      <ErrorBox error={error} />
      <Card title="Connected accounts" sub="Scans run daily; you can also scan a connection on demand.">
        {!data ? <Loading /> : data.length === 0 ? <div className="empty">No connections yet.</div> : (
          <div className="table-wrap">
            <table className="data">
              <thead><tr><th>Name</th><th>Method</th><th>Account</th><th>Regions</th><th>Status</th><th>Last tested</th><th /></tr></thead>
              <tbody>
                {data.map((c) => (
                  <Fragment key={c.id}>
                    <tr className="click" onClick={() => setOpen(open === c.id ? null : c.id)}>
                      <td><b>{c.name}</b>{c.organization && <> <span className="pill">Organization</span></>}<div className="muted small mono truncate">{c.identity_arn}</div></td>
                      <td>{c.type === "role" ? "IAM role" : <>Access key <span className="mono small">{c.access_key_id}</span></>}</td>
                      <td className="mono">{c.account_id}</td>
                      <td className="small">{describeRegions({ regions: c.regions, excluded_regions: c.excluded_regions ?? [] })}</td>
                      <td>{c.status === "connected" ? <span className="sev" style={{ color: "var(--good-ink)" }}>● Connected</span> : <span className="sev" style={{ color: "var(--bad-ink)" }}>● Error</span>}</td>
                      <td className="muted">{timeAgo(c.last_tested_at)}</td>
                      <td onClick={(e) => e.stopPropagation()}><RowActions c={c} onChanged={reload} onMsg={setMsg} onRegions={() => setEditing(editing === c.id ? null : c.id)} /></td>
                    </tr>
                    {editing === c.id && (
                      <tr><td colSpan={7} style={{ background: "var(--surface-2)" }}>
                        <RegionsEditor c={c} onClose={() => setEditing(null)} onSaved={(m) => { setEditing(null); setMsg(m); reload(); }} />
                      </td></tr>
                    )}
                    {open === c.id && (
                      <tr><td colSpan={7} style={{ background: "var(--surface-2)" }}>
                        {c.role_arn && <div className="small">Role: <span className="mono">{c.role_arn}</span></div>}
                        {c.organization && <div className="small">Member role assumed in every account: <span className="mono">{c.member_role_name}</span></div>}
                        <div className="small muted">Added by {c.created_by ?? "—"}</div>
                        {c.last_test && <CheckList checks={c.last_test} />}
                      </td></tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </>
  );
}

function RegionsEditor({ c, onClose, onSaved }: { c: Connection; onClose: () => void; onSaved: (msg: string) => void }) {
  const [value, setValue] = useState<RegionValue>({ regions: c.regions, excluded_regions: c.excluded_regions ?? [] });
  const [purge, setPurge] = useState(true);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const save = async () => {
    setBusy(true); setErr(null);
    try {
      const r = await api<{ purged: { resources: number; findings: number } | null }>(`/connections/${c.id}/regions`, {
        method: "PUT", body: JSON.stringify({ ...value, purge }),
      });
      const p = r.purged;
      onSaved(`${c.name}: regions updated (${describeRegions(value)}). Applies from the next scan.` +
        (p && (p.resources || p.findings) ? ` Removed ${p.resources} resources and ${p.findings} findings from regions no longer scanned.` : ""));
    } catch (e) { setErr((e as Error).message); } finally { setBusy(false); }
  };
  return (
    <div style={{ display: "grid", gap: 10, padding: "4px 0" }}>
      <b>Regions scanned by {c.name}{c.organization ? " (applies to every member account)" : ""}</b>
      <RegionPicker value={value} onChange={setValue} />
      <label className="small" style={{ display: "flex", gap: 8, alignItems: "center" }}>
        <input type="checkbox" checked={purge} onChange={(e) => setPurge(e.target.checked)} />
        Remove inventory and findings already collected in regions that will no longer be scanned
      </label>
      <ErrorBox error={err} />
      <div style={{ display: "flex", gap: 8 }}>
        <button className="btn primary sm" onClick={save} disabled={busy}>{busy ? "Saving…" : "Save regions"}</button>
        <button className="btn sm" onClick={onClose} disabled={busy}>Cancel</button>
      </div>
    </div>
  );
}

function RowActions({ c, onChanged, onMsg, onRegions }: { c: Connection; onChanged: () => void; onMsg: (m: string) => void; onRegions: () => void }) {
  const [busy, setBusy] = useState<string | null>(null);
  const run = async (what: string, fn: () => Promise<unknown>) => {
    setBusy(what);
    try {
      await fn();
    } catch (e) {
      onMsg((e as Error).message);
    } finally {
      setBusy(null);
      onChanged();
    }
  };
  return (
    <span style={{ display: "inline-flex", gap: 6 }}>
      <button className="btn sm" disabled={!!busy} onClick={() => run("test", async () => {
        const r = await api<TestResult>(`/connections/${c.id}/test`, { method: "POST" });
        onMsg(r.ok ? `${c.name}: all required permissions OK.` : `${c.name}: connection test failed. Expand the row for details.`);
      })}>{busy === "test" ? "Testing…" : "Test"}</button>
      <button className="btn sm" disabled={!!busy} onClick={onRegions}>Regions</button>
      <button className="btn sm" disabled={!!busy} onClick={() => run("scan", async () => {
        await api(`/connections/${c.id}/scan`, { method: "POST" });
        onMsg(`Scan started for ${c.name}.`);
      })}>{busy === "scan" ? "Starting…" : "Scan now"}</button>
      <button className="btn sm" disabled={!!busy} onClick={async () => {
        const reason = await askReason({ title: `Remove connection "${c.name}"?`, danger: true, confirmLabel: "Remove",
          message: "Munshi stops scanning these accounts. Next you choose whether to keep the data already collected." });
        if (reason === null) return;
        const purge = confirm("Also delete the inventory, findings and costs collected through it?\nOK = delete data, Cancel = keep data");
        run("del", () => api(`/connections/${c.id}?purge=${purge}`, { method: "DELETE", reason }));
      }}>Remove</button>
    </span>
  );
}

function CheckList({ checks }: { checks: Check[] }) {
  return (
    <div style={{ display: "grid", gap: 4, marginTop: 8 }}>
      {checks.map((c) => (
        <div key={c.check} className="small" style={{ display: "flex", gap: 8 }}>
          <span style={{ color: c.ok ? "var(--good-ink)" : c.required ? "var(--bad-ink)" : "var(--text-3)", fontWeight: 600, minWidth: 54 }}>
            {c.ok ? "✓ OK" : c.required ? "✕ FAIL" : "– WARN"}
          </span>
          <span><b>{c.check}</b> <span className="muted">{c.detail}</span></span>
        </div>
      ))}
    </div>
  );
}

function AddConnection({ onCancel, onSaved }: { onCancel: () => void; onSaved: (msg: string) => void }) {
  const { data: setup } = useApi<Setup>("/connections/setup");
  const [method, setMethod] = useState<"role" | "access_key">("role");
  const [form, setForm] = useState({
    name: "", role_arn: "", external_id: "", access_key_id: "", secret_access_key: "", session_token: "",
    organization: false, member_role_name: "MunshiReadOnly", regions: [] as string[], excluded_regions: [] as string[],
  });
  const [result, setResult] = useState<TestResult | null>(null);
  const [busy, setBusy] = useState<"test" | "save" | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [showPolicy, setShowPolicy] = useState(false);

  useEffect(() => {
    if (setup && !form.external_id) setForm((f) => ({ ...f, external_id: setup.external_id }));
  }, [setup]); // eslint-disable-line react-hooks/exhaustive-deps

  const set = (k: keyof typeof form, v: unknown) => { setForm((f) => ({ ...f, [k]: v })); setResult(null); };
  const payload = () => ({
    name: form.name, type: method, organization: form.organization, member_role_name: form.member_role_name, regions: form.regions, excluded_regions: form.excluded_regions,
    ...(method === "role"
      ? { role_arn: form.role_arn, external_id: form.external_id }
      : { access_key_id: form.access_key_id, secret_access_key: form.secret_access_key, session_token: form.session_token || null }),
  });

  const test = async () => {
    setBusy("test"); setErr(null);
    try {
      setResult(await api<TestResult>("/connections/test", { method: "POST", body: JSON.stringify(payload()) }));
    } catch (e) { setErr((e as Error).message); } finally { setBusy(null); }
  };
  const save = async () => {
    setBusy("save"); setErr(null);
    try {
      const r = await api<{ connection: Connection; scan_started: boolean }>("/connections", { method: "POST", body: JSON.stringify({ ...payload(), scan_now: true }) });
      onSaved(`Connected ${r.connection.name} (${r.connection.account_id}).${r.scan_started ? " First scan and cost import started; results appear in a few minutes." : ""}`);
    } catch (e) { setErr((e as Error).message); } finally { setBusy(null); }
  };
  const field = { width: "100%", background: "var(--bg)", border: "1px solid var(--border)", borderRadius: 8, padding: "8px 10px" } as const;

  return (
    <Card title="Add an AWS connection" style={{ marginBottom: 16 }} actions={<button className="btn sm" onClick={onCancel}>Cancel</button>}>
      <div style={{ margin: "8px 0 16px" }}>
        <Tabs value={method} onChange={(v) => { setMethod(v); setResult(null); setErr(null); }}
          options={[{ value: "role", label: "IAM role (recommended)" }, { value: "access_key", label: "Access key" }]} />
      </div>

      <div className="grid cols-2" style={{ alignItems: "start" }}>
        <div className="grid" style={{ gap: 12 }}>
          <label className="small">Connection name
            <input style={field} placeholder="e.g. prod-core or my-sandbox" value={form.name} onChange={(e) => set("name", e.target.value)} />
          </label>

          {method === "role" ? (
            <>
              <label className="small">Role ARN
                <input style={field} className="mono" placeholder="arn:aws:iam::123456789012:role/MunshiReadOnly" value={form.role_arn} onChange={(e) => set("role_arn", e.target.value)} />
              </label>
              <label className="small">External ID (must match the role's trust policy)
                <input style={field} className="mono" value={form.external_id} onChange={(e) => set("external_id", e.target.value)} />
              </label>
            </>
          ) : (
            <>
              <label className="small">Access key ID
                <input style={field} className="mono" placeholder="AKIA…" autoComplete="off" value={form.access_key_id} onChange={(e) => set("access_key_id", e.target.value)} />
              </label>
              <label className="small">Secret access key
                <input style={field} className="mono" type="password" autoComplete="new-password" value={form.secret_access_key} onChange={(e) => set("secret_access_key", e.target.value)} />
              </label>
              <label className="small">Session token <span className="muted">(only for temporary ASIA… keys)</span>
                <input style={field} className="mono" type="password" autoComplete="off" value={form.session_token} onChange={(e) => set("session_token", e.target.value)} />
              </label>
            </>
          )}

          <div className="small">
            <div style={{ marginBottom: 6 }}>Regions to scan</div>
            <RegionPicker value={{ regions: form.regions, excluded_regions: form.excluded_regions }}
              onChange={(v) => { setForm((f) => ({ ...f, ...v })); setResult(null); }} />
          </div>

          <label className="small" style={{ display: "flex", gap: 8, alignItems: "flex-start" }}>
            <input type="checkbox" checked={form.organization} onChange={(e) => set("organization", e.target.checked)} style={{ marginTop: 3 }} />
            <span>This is the <b>AWS Organizations management account</b>. Scan every member account by assuming the role below in each (deploy it with a StackSet).</span>
          </label>
          {form.organization && (
            <label className="small">Member account role name
              <input style={field} className="mono" value={form.member_role_name} onChange={(e) => set("member_role_name", e.target.value)} />
            </label>
          )}

          <ErrorBox error={err} />
          {result && (
            <div className="card" style={{ background: "var(--surface-2)" }}>
              <b>{result.ok ? `✓ Connected to account ${result.account_id}` : "✕ Connection test failed"}</b>
              {result.arn && <div className="small mono muted">{result.arn}</div>}
              <CheckList checks={result.checks} />
            </div>
          )}
          <div style={{ display: "flex", gap: 8 }}>
            <button className="btn" onClick={test} disabled={!!busy}>{busy === "test" ? "Testing…" : "Test connection"}</button>
            <button className="btn primary" onClick={save} disabled={!!busy || !form.name}>{busy === "save" ? "Connecting…" : "Save & start scan"}</button>
          </div>
        </div>

        <div className="card" style={{ background: "var(--surface-2)" }}>
          {method === "role" ? (
            <>
              <h2>How to create the role (2 minutes)</h2>
              <ol className="small" style={{ paddingLeft: 18, display: "grid", gap: 8 }}>
                <li>
                  Download the CloudFormation template. It is pre-filled with your External ID and trusts
                  {setup?.hub ? <> account <span className="mono">{setup.hub.account_id}</span> (where Munshi runs)</> : <> the account where Munshi runs</>}.
                  <div style={{ marginTop: 6 }}>
                    <button className="btn sm" disabled={!setup} onClick={() => setup && downloadText(setup.template.replace(setup.external_id, form.external_id || setup.external_id), "munshi-role.yaml")}>Download template</button>
                  </div>
                </li>
                <li>In the account you want to scan, open <b>CloudFormation → Create stack → Upload a template</b> (or use CloudShell):
                  <pre className="json" style={{ whiteSpace: "pre-wrap" }}>{setup?.cli}</pre>
                </li>
                <li>Copy the <b>RoleArn</b> output into the form and click <b>Test connection</b>.</li>
              </ol>
              <p className="small muted">
                The role is read-only: AWS-managed <span className="mono">SecurityAudit</span> + <span className="mono">ViewOnlyAccess</span>,
                Cost Explorer read access, and an explicit deny on reading S3 objects, secrets and table data.
              </p>
              {!setup?.hub && <p className="small" style={{ color: "var(--bad-ink)" }}>Munshi has no AWS credentials of its own here, so it cannot assume roles. Use an access key, or give the server AWS credentials (see the README).</p>}
              <button className="btn sm" onClick={() => setShowPolicy(!showPolicy)}>{showPolicy ? "Hide" : "Show"} trust policy JSON</button>
              {showPolicy && setup && (
                <>
                  <pre className="json">{JSON.stringify(setup.trust_policy, null, 2).replace(setup.external_id, form.external_id || setup.external_id)}</pre>
                  <button className="btn sm" onClick={() => copy(JSON.stringify(setup.trust_policy, null, 2).replace(setup.external_id, form.external_id))}>Copy</button>
                </>
              )}
            </>
          ) : (
            <>
              <h2>Using an access key</h2>
              <ul className="small" style={{ paddingLeft: 18, display: "grid", gap: 8 }}>
                <li>Create a <b>dedicated IAM user</b> with only the <span className="mono">SecurityAudit</span> and <span className="mono">ViewOnlyAccess</span> managed policies (plus <span className="mono">ce:Get*</span> for costs). Root keys are rejected.</li>
                <li>The secret is stored <b>encrypted</b> in Munshi's database, and is never shown again or sent to the browser.</li>
                <li>Long-lived keys are a security risk. For production, switch to an <b>IAM role</b> connection and delete the key.</li>
              </ul>
            </>
          )}
        </div>
      </div>
    </Card>
  );
}
