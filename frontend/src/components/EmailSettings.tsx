import { FormEvent, useState } from "react";
import { api, useApi } from "../api";
import { Card, ErrorBox, timeAgo } from "./ui";

type Security = "starttls" | "ssl" | "none";
interface Email {
  host: string | null; port: number | null; security: Security | null; username: string | null; from_email: string | null; from_name: string | null;
  extra_to: string[] | null; enabled: boolean | null; has_password: boolean | null;
  last_sent_at: string | null; last_error: string | null; last_error_at: string | null;
}

/** Your mail server, used to email IAM audit notifications. Owners and admins only. */
export default function EmailSettings() {
  const { data, error, reload } = useApi<Email>("/settings/email");
  if (error) return <ErrorBox error={error} />;
  return data ? <Form cfg={data} onSaved={reload} /> : null;
}

function Form({ cfg, onSaved }: { cfg: Email; onSaved: () => void }) {
  const [f, setF] = useState({
    host: cfg.host ?? "", port: cfg.port ?? 587, security: cfg.security ?? "starttls" as Security, username: cfg.username ?? "", password: "",
    from_email: cfg.from_email ?? "", from_name: cfg.from_name ?? "Munshi", extra: (cfg.extra_to ?? []).join(", "), enabled: cfg.enabled ?? true,
  });
  const [to, setTo] = useState(cfg.extra_to?.[0] ?? "");
  const [busy, setBusy] = useState<"test" | "save" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [ok, setOk] = useState<string | null>(null);
  const set = (patch: Partial<typeof f>) => { setF((old) => ({ ...old, ...patch })); setOk(null); };
  const { extra, ...rest } = f;
  const body = { ...rest, extra_to: extra.split(/[,;\s]+/).filter(Boolean), app_url: window.location.origin };

  const run = async (kind: "test" | "save", fn: () => Promise<string>) => {
    setBusy(kind); setError(null); setOk(null);
    try { setOk(await fn()); } catch (e) { setError((e as Error).message); } finally { setBusy(null); }
  };
  const save = (e: FormEvent) => {
    e.preventDefault();
    run("save", async () => {
      await api("/settings/email", { method: "PUT", body: JSON.stringify(body) });
      setF((old) => ({ ...old, password: "" }));
      onSaved();
      return "Saved.";
    });
  };
  const test = () => run("test", async () => {
    const r = await api<{ sent_to: string }>("/settings/email/test", { method: "POST", body: JSON.stringify({ ...body, to }) });
    return `Test email sent to ${r.sent_to}. Check the inbox, and the spam folder.`;
  });

  return (
    <Card title="Email (SMTP)" sub="Send IAM audit notifications by email as well as to the bell: started, ready, reminders, overdue, failed and closed" style={{ marginBottom: 16 }}>
      {cfg.host && <div className={`notice${cfg.last_error ? " bad" : cfg.enabled ? " good" : ""}`}>
        {cfg.last_error ? <>The last email failed {timeAgo(cfg.last_error_at)}: {cfg.last_error}</>
          : cfg.enabled ? <>On, through {cfg.host}.{cfg.last_sent_at && <> Last notification sent {timeAgo(cfg.last_sent_at)}.</>}</> : "Off: notifications appear only in the bell."}
      </div>}
      <form onSubmit={save} style={{ maxWidth: 760 }}>
        <div className="audit-form">
          <label className="form-label">Mail server<input className="form-field" required value={f.host} onChange={(e) => set({ host: e.target.value })} placeholder="smtp.gmail.com" /></label>
          <label className="form-label">Encryption
            <select className="form-field" value={f.security} onChange={(e) => {
              const security = e.target.value as Security;
              set({ security, port: { starttls: 587, ssl: 465, none: 25 }[security] });
            }}><option value="starttls">STARTTLS (port 587)</option><option value="ssl">SSL/TLS (port 465)</option><option value="none">None, no sign-in</option></select></label>
          <label className="form-label">Port<input className="form-field" type="number" required min={1} max={65535} value={f.port || ""} onChange={(e) => set({ port: Number(e.target.value) })} /></label>
          {f.security !== "none" && <>
            <label className="form-label">Username<input className="form-field" autoComplete="off" value={f.username} onChange={(e) => set({ username: e.target.value })} /></label>
            <label className="form-label">Password<input className="form-field" type="password" autoComplete="new-password" value={f.password} onChange={(e) => set({ password: e.target.value })}
              placeholder={cfg.has_password ? "Leave empty to keep it" : ""} />
              <span className="small">Gmail and Microsoft 365 may need an app password.</span></label>
          </>}
          <label className="form-label">Sender address<input className="form-field" type="email" required value={f.from_email} onChange={(e) => set({ from_email: e.target.value })} placeholder="munshi@yourcompany.com" /></label>
          <label className="form-label">Sender name<input className="form-field" maxLength={100} value={f.from_name} onChange={(e) => set({ from_name: e.target.value })} /></label>
          <label className="form-label">Also send to<input className="form-field" value={f.extra} onChange={(e) => set({ extra: e.target.value })} placeholder="you@yourcompany.com, team@…" />
            <span className="small">Besides the audit's owner. Separate addresses with commas. The demo login has no mailbox and is skipped.</span></label>
        </div>
        <label style={{ display: "flex", gap: 8, marginBottom: 12 }}><input type="checkbox" checked={f.enabled} onChange={(e) => set({ enabled: e.target.checked })} /> Send notifications by email</label>
        <ErrorBox error={error} />
        {ok && <div className="notice good">{ok}</div>}
        <div className="inline-form">
          <button className="btn primary" disabled={!!busy}>{busy === "save" ? "Saving…" : "Save"}</button>
          <input type="email" aria-label="Send a test to" placeholder="Send a test to…" value={to} onChange={(e) => setTo(e.target.value)} />
          <button type="button" className="btn" disabled={!!busy || !to || !f.host || !f.from_email} onClick={test}>{busy === "test" ? "Sending…" : "Send test email"}</button>
        </div>
      </form>
    </Card>
  );
}
