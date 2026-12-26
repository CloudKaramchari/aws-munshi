import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, useApi } from "../api";
import { useMe } from "../App";
import { Card, ErrorBox, Kpi, Loading, scrollToId, Tabs, timeAgo } from "../components/ui";

type CheckStatus = "ok" | "missing" | "error" | "skipped";
interface Check {
  key: string; label: string; actions: string[]; feature: string; needed: "required" | "recommended"; why?: string;
  status: CheckStatus; detail?: string | null; hint?: string | null;
}
interface Fix { actions: string[]; policy: string; cli: string | null; principal_kind: "user" | "role" | null; principal_name: string | null; policy_name: string }
interface Target {
  name: string; account_id: string; principal_arn: string | null; reachable: boolean; checks: Check[];
  fix?: Fix | null; access_error?: string; access_fix?: string[];
}
interface AccountResult extends Target { ou?: string | null; connection?: string; management?: boolean }
interface ConnectionResult extends Target { connection_id: string; type: string; organization: boolean; accounts_error?: string }
interface Summary { checks: number; ok: number; missing_required: number; missing_recommended: number; errors: number; unreachable: number; accounts: number; accounts_ok: number; all_ok: boolean; required_ok: boolean }
interface Result {
  status: "never" | "running" | "done" | "failed"; has_connections?: boolean; started_at?: string; finished_at?: string;
  requested_by?: string; error?: string; demo?: boolean; connections?: ConnectionResult[]; accounts?: AccountResult[]; summary?: Summary;
}

const copy = (text: string) => navigator.clipboard?.writeText(text).catch(() => {});

const STATUS = {
  ok: { icon: "✓", label: "Allowed", cls: "perm-ok" },
  missing: { icon: "✕", label: "Missing", cls: "perm-missing" },
  error: { icon: "!", label: "Couldn't check", cls: "perm-error" },
  skipped: { icon: "–", label: "Not checked", cls: "perm-skipped" },
} as const;

function problems(t: Target) {
  const missing = t.checks.filter((c) => c.status === "missing");
  return {
    required: missing.filter((c) => c.needed === "required").length,
    recommended: missing.filter((c) => c.needed === "recommended").length,
    errors: t.checks.filter((c) => c.status === "error").length,
    unreachable: !t.reachable,
  };
}

function health(t: Target): "ok" | "warn" | "bad" {
  const p = problems(t);
  if (p.unreachable || p.required) return "bad";
  if (p.recommended || p.errors) return "warn";
  return "ok";
}

export default function Permissions() {
  const me = useMe();
  const { data, error, reload } = useApi<Result>("/permissions");
  const [starting, setStarting] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [filter, setFilter] = useState<"problems" | "all">("problems");
  const running = data?.status === "running";

  useEffect(() => {
    if (!running) return;
    const t = setInterval(reload, 2000);
    return () => clearInterval(t);
  }, [running, reload]);

  const run = async () => {
    setStarting(true);
    setMsg(null);
    try {
      await api("/permissions/check", { method: "POST" });
      reload();
    } catch (e) {
      setMsg((e as Error).message);
    } finally {
      setStarting(false);
    }
  };

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const s = data.summary;
  const accounts = data.accounts ?? [];
  const shown = filter === "all" ? accounts : accounts.filter((a) => health(a) !== "ok");

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Permission check</h1>
          <p>Checks that the AWS credentials on your connections, and the <span className="mono">MunshiReadOnly</span> role in every member account,
            allow everything Munshi reads. Only harmless read-only calls are made.
            {data.finished_at && !running && <> Last checked {timeAgo(data.finished_at)}{data.requested_by ? ` by ${data.requested_by}` : ""}.</>}</p>
        </div>
        {me?.is_admin && (
          <button className="btn primary" onClick={run} disabled={starting || running}>
            {running ? "Checking…" : starting ? "Starting…" : data.status === "never" ? "Run permission check" : "Check again"}
          </button>
        )}
      </div>
      <ErrorBox error={msg} />
      {data.demo && <div className="notice" style={{ marginBottom: 16 }}>Sample result for the demo. Add a connection on the <Link to="/connections">Connections</Link> page to check your own AWS accounts.</div>}

      {data.status === "never" ? (
        <Card>
          <div className="empty">
            <b>No permission check yet.</b>
            <p>{data.has_connections
              ? "Run the check to see whether Munshi can read everything it needs in each account. It takes a few seconds per account."
              : <>Add an AWS connection on the <Link to="/connections">Connections</Link> page first.</>}</p>
          </div>
        </Card>
      ) : running ? (
        <Card><div className="empty"><b>Checking permissions…</b><p>Testing each connection and every member account with read-only calls. This page updates by itself.</p></div></Card>
      ) : data.status === "failed" ? (
        <ErrorBox error={`The permission check failed: ${data.error ?? "unknown error"}`} />
      ) : s && (
        <>
          <Verdict s={s} />
          <div className="grid kpis">
            <Kpi onClick={() => { setFilter("all"); scrollToId("perm-accounts"); }} label="Accounts fully OK" value={`${s.accounts_ok} / ${s.accounts}`} />
            <Kpi onClick={() => { setFilter("problems"); scrollToId("perm-accounts"); }} label="Missing · required" value={<span className={s.missing_required ? "perm-missing" : ""}>{s.missing_required}</span>} hint="Scans are incomplete without these" />
            <Kpi onClick={() => { setFilter("problems"); scrollToId("perm-accounts"); }} label="Missing · recommended" value={<span className={s.missing_recommended ? "perm-warn" : ""}>{s.missing_recommended}</span>} hint="Some features are limited" />
            <Kpi onClick={() => { setFilter("problems"); scrollToId("perm-accounts"); }} label="Accounts not reachable" value={<span className={s.unreachable ? "perm-missing" : ""}>{s.unreachable}</span>} hint="Role missing or not trusted" />
          </div>

          {(data.connections ?? []).map((c) => (
            <TargetCard key={c.connection_id} t={c} defaultOpen={health(c) !== "ok"}
              title={<>Connection <b>{c.name}</b> · {c.organization ? "management account" : "account"} <span className="mono muted">{c.account_id}</span></>}
              sub={c.type === "access_key" ? "Access key (IAM user) on the connection: Organizations, Cost Explorer, Identity Center" : "Role on the connection: Organizations, Cost Explorer, Identity Center"}
              extra={c.accounts_error && <div className="check-error">Could not list the accounts: {c.accounts_error}</div>} />
          ))}

          <Card id="perm-accounts" title="Accounts" sub="Each account is read through its MunshiReadOnly role (the management account through the connection's own credentials)"
            actions={<Tabs value={filter} onChange={setFilter} options={[
              { value: "problems", label: `Needs attention (${accounts.filter((a) => health(a) !== "ok").length})` },
              { value: "all", label: `All (${accounts.length})` },
            ]} />} style={{ marginBottom: 16 }}>
            {shown.length === 0 && <div className="empty"><b>✓ Every account has all permissions.</b></div>}
            <div className="perm-list">
              {shown.map((a) => (
                <TargetCard key={a.account_id} t={a} defaultOpen={health(a) !== "ok" && shown.length <= 6} nested
                  title={<><b>{a.name}</b> <span className="mono muted">{a.account_id}</span>{a.management && <span className="pill" style={{ marginLeft: 6 }}>management</span>}{a.ou && <span className="muted small"> · {a.ou}</span>}</>} />
              ))}
            </div>
          </Card>
        </>
      )}
    </>
  );
}

function Verdict({ s }: { s: Summary }) {
  if (s.all_ok) {
    return (
      <div className="perm-verdict ok">
        <div className="perm-verdict-icon">🎉</div>
        <div>
          <b>Congratulations, everything is set up correctly!</b>
          <div>Munshi has every permission it needs in all {s.accounts} account{s.accounts === 1 ? "" : "s"} ({s.checks} checks passed).
            Inventory, risk, FinOps and billing will be complete.</div>
        </div>
      </div>
    );
  }
  if (s.required_ok) {
    return (
      <div className="perm-verdict warn">
        <div className="perm-verdict-icon">⚠</div>
        <div>
          <b>Munshi works, but some features are limited.</b>
          <div>All required permissions are in place. {s.missing_recommended > 0 && <>{s.missing_recommended} recommended permission{s.missing_recommended === 1 ? " is" : "s are"} missing. </>}
            {s.errors > 0 && <>{s.errors} check{s.errors === 1 ? "" : "s"} could not be completed. </>}See the highlighted identities below for the fix.</div>
        </div>
      </div>
    );
  }
  return (
    <div className="perm-verdict bad">
      <div className="perm-verdict-icon">✕</div>
      <div>
        <b>Some permissions Munshi needs are missing.</b>
        <div>{s.missing_required > 0 && <>{s.missing_required} required permission{s.missing_required === 1 ? " is" : "s are"} missing. </>}
          {s.unreachable > 0 && <>{s.unreachable} account{s.unreachable === 1 ? " can't" : "s can't"} be reached. </>}
          Scans of the highlighted accounts are incomplete until this is fixed. Each one below shows exactly what to add.</div>
      </div>
    </div>
  );
}

function TargetCard({ t, title, sub, extra, defaultOpen, nested }: { t: Target; title: React.ReactNode; sub?: string; extra?: React.ReactNode; defaultOpen: boolean; nested?: boolean }) {
  const [open, setOpen] = useState(defaultOpen);
  const h = health(t);
  const p = problems(t);
  const okCount = t.checks.filter((c) => c.status === "ok").length;
  const summary = p.unreachable ? "Not reachable"
    : h === "ok" ? `All ${t.checks.length} permissions OK`
    : [p.required && `${p.required} required missing`, p.recommended && `${p.recommended} recommended missing`, p.errors && `${p.errors} couldn't be checked`].filter(Boolean).join(" · ");
  return (
    <div className={`perm-target ${h} ${nested ? "nested" : "card"}`}>
      <div className="perm-head click" onClick={() => setOpen(!open)}>
        <span className="caret">{open ? "▾" : "▸"}</span>
        <div style={{ flex: 1, minWidth: 0 }}>
          <div>{title}</div>
          {sub && <div className="small muted">{sub}</div>}
          <div className={`perm-principal ${h}`} title="The AWS identity Munshi uses here">
            <span className="small">{t.reachable ? "Identity" : "Expected identity"}:</span> <span className="mono">{t.principal_arn ?? "unknown"}</span>
          </div>
        </div>
        <span className={`perm-status ${h}`}>{h === "ok" ? "✓ " : h === "warn" ? "⚠ " : "✕ "}{summary}</span>
        {t.reachable && <span className="small muted" style={{ whiteSpace: "nowrap" }}>{okCount}/{t.checks.length}</span>}
      </div>
      {open && (
        <div className="perm-body">
          {extra}
          {!t.reachable && (
            <div className="perm-fix">
              <b>Munshi can't sign in to this account</b>
              {t.access_error && <div className="check-error">{t.access_error}</div>}
              <ol>{(t.access_fix ?? []).map((step, i) => <li key={i}>{step}</li>)}</ol>
            </div>
          )}
          {t.reachable && <ChecksTable checks={t.checks} />}
          {t.fix && <FixSteps fix={t.fix} accountId={t.account_id} />}
        </div>
      )}
    </div>
  );
}

function ChecksTable({ checks }: { checks: Check[] }) {
  const order: CheckStatus[] = ["missing", "error", "skipped", "ok"];
  const okCount = checks.filter((c) => c.status === "ok").length;
  const [showOk, setShowOk] = useState(okCount === checks.length);
  const sorted = [...checks].sort((a, b) => order.indexOf(a.status) - order.indexOf(b.status) || (a.needed === "required" ? -1 : 1))
    .filter((c) => showOk || c.status !== "ok");
  return (
    <div className="table-wrap">
      <table className="data">
        <thead><tr><th>What Munshi reads</th><th>Permission</th><th>Used for</th><th>Status</th></tr></thead>
        <tbody>
          {sorted.map((c) => {
            const st = STATUS[c.status];
            return (
              <tr key={c.key} className={c.status === "missing" ? "perm-row-missing" : ""}>
                <td>{c.label}{c.why && c.status !== "ok" && <div className="small muted">{c.why}</div>}</td>
                <td className="mono small">{c.actions.join(", ")}</td>
                <td className="small">{c.feature}{c.needed === "required" ? <span className="pill" style={{ marginLeft: 6 }}>required</span> : <span className="muted"> · recommended</span>}</td>
                <td className={st.cls} style={{ minWidth: 220 }}>
                  <b>{st.icon} {st.label}</b>
                  {c.status !== "ok" && c.hint && <div className="small perm-hint">{c.hint}</div>}
                  {c.status !== "ok" && c.detail && c.status !== "skipped" && <div className="small muted" style={{ wordBreak: "break-word" }}>{c.detail}</div>}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {okCount > 0 && okCount < checks.length && (
        <button className="linklike small" style={{ marginTop: 6 }} onClick={() => setShowOk(!showOk)}>
          {showOk ? "Hide allowed permissions" : `✓ ${okCount} other permissions are allowed: show them`}
        </button>
      )}
    </div>
  );
}

function FixSteps({ fix, accountId }: { fix: Fix; accountId: string }) {
  const [copied, setCopied] = useState<string | null>(null);
  const doCopy = (what: string, text: string) => { copy(text); setCopied(what); setTimeout(() => setCopied(null), 1500); };
  const kind = fix.principal_kind === "user" ? "user" : "role";
  const where = fix.principal_kind === "user" ? "Users" : "Roles";
  return (
    <div className="perm-fix">
      <b>How to fix: add {fix.actions.length} permission{fix.actions.length === 1 ? "" : "s"} to the {kind} <span className="mono">{fix.principal_name ?? "used by Munshi"}</span> in account <span className="mono">{accountId}</span></b>
      <ol>
        <li>Sign in to the AWS console of account <span className="mono">{accountId}</span> and open <b>IAM → {where}</b>.</li>
        <li>Open <span className="mono">{fix.principal_name ?? `the ${kind}`}</span> → <b>Add permissions → Create inline policy</b> → <b>JSON</b>, and paste this policy:
          <div className="perm-code">
            <button className="btn sm" onClick={() => doCopy("policy", fix.policy)}>{copied === "policy" ? "Copied ✓" : "Copy policy"}</button>
            <pre className="json">{fix.policy}</pre>
          </div>
        </li>
        <li>Name it <span className="mono">{fix.policy_name}</span> and save. Then press <b>Check again</b> at the top of this page.</li>
      </ol>
      {fix.cli && (
        <details>
          <summary className="small">Or with the AWS CLI</summary>
          <p className="small muted">Save the policy above as <span className="mono">munshi-fix.json</span>, then run with credentials for account {accountId}:</p>
          <div className="perm-code">
            <button className="btn sm" onClick={() => doCopy("cli", fix.cli!)}>{copied === "cli" ? "Copied ✓" : "Copy command"}</button>
            <pre className="json">{fix.cli}</pre>
          </div>
        </details>
      )}
      {fix.principal_kind === "role" && fix.principal_name === "MunshiReadOnly" && (
        <p className="small muted" style={{ marginBottom: 0 }}>Deployed the role with the StackSet? Updating the StackSet with the latest <span className="mono">infra/cfn/member-role-org.yaml</span> fixes this in every member account at once.</p>
      )}
    </div>
  );
}
