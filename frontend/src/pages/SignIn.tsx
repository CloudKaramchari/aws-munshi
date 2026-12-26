import { FormEvent, ReactNode, useEffect, useState } from "react";
import { api } from "../api";
import { logout, setToken } from "../auth";
import { Brand } from "../components/Brand";
import { ErrorBox, Loading } from "../components/ui";

interface State { setup_required: boolean; demo: boolean }

const RULES = "At least 14 characters, including a symbol.";
const label = { display: "grid", gap: 6, fontSize: 13 } as const;

function AuthPage({ title, sub, children, foot }: { title: string; sub: string; children: ReactNode; foot?: ReactNode }) {
  return (
    <div className="auth-page">
      <div className="auth-box">
        <div style={{ display: "flex", justifyContent: "center" }}><Brand /></div>
        <div className="card">
          <h2 style={{ margin: "0 0 4px" }}>{title}</h2>
          <p className="muted small" style={{ marginTop: 0 }}>{sub}</p>
          {children}
        </div>
        {foot && <p className="muted small" style={{ textAlign: "center", margin: 0 }}>{foot}</p>}
      </div>
    </div>
  );
}

/** Submit a form that answers with a session token. */
function useTokenForm(path: string, body: () => object, check?: () => string | null) {
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const problem = check?.() ?? null;
    setError(problem);
    if (problem) return;
    setBusy(true);
    try {
      setToken((await api<{ token: string }>(path, { method: "POST", body: JSON.stringify(body()) })).token);
      location.assign("/");
    } catch (err) {
      setError((err as Error).message);
      setBusy(false);
    }
  };
  return { error, busy, submit };
}

/** Signed out: sign in, or on the very first start create the owner's login. There is no sign-up. */
export default function SignIn() {
  const [state, setState] = useState<State | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => { api<State>("/auth/state").then(setState).catch((e) => setError((e as Error).message)); }, []);
  if (error) return <div style={{ padding: 32 }}><ErrorBox error={error} /></div>;
  if (!state) return <Loading />;
  return state.setup_required ? <Setup /> : <Login demo={state.demo} />;
}

function Login({ demo }: { demo: boolean }) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const f = useTokenForm("/auth/login", () => ({ email, password }));
  return (
    <AuthPage title="Sign in" sub="Welcome back." foot="No login, or forgot your password? Ask a Munshi admin in your organisation.">
      <form onSubmit={f.submit} style={{ display: "grid", gap: 12 }}>
        <label style={label}>Email<input type="email" autoComplete="username" required autoFocus value={email} onChange={(e) => setEmail(e.target.value)} /></label>
        <label style={label}>Password<input type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} /></label>
        <ErrorBox error={f.error} />
        <button className="btn primary lg" disabled={f.busy} style={{ justifyContent: "center" }}>{f.busy ? "Please wait…" : "Sign in"}</button>
      </form>
      {demo && <p className="small muted" style={{ marginBottom: 0 }}>Demo with sample data. Sign in with <b className="mono">demo@munshi.dev</b> and <b className="mono">Munshi-demo-2026!</b></p>}
    </AuthPage>
  );
}

function Setup() {
  const [f, setF] = useState({ code: "", organization: "", email: "", password: "", confirm: "" });
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF((old) => ({ ...old, [k]: e.target.value }));
  const { confirm, ...body } = f;
  const form = useTokenForm("/auth/setup", () => body, () => (f.password === confirm ? null : "The passwords don't match"));
  return (
    <AuthPage title="Set up AWS Munshi" sub="Create the first login. You are the owner, and add everyone else afterwards.">
      <form onSubmit={form.submit} style={{ display: "grid", gap: 12 }}>
        <label style={label}>Setup code<input className="mono" autoComplete="off" required autoFocus value={f.code} onChange={set("code")} />
          <span className="muted">Printed where Munshi started. With Docker: <span className="mono">docker compose logs munshi</span></span></label>
        <label style={label}>Organisation<input required minLength={2} maxLength={80} placeholder="e.g. Acme Corp" value={f.organization} onChange={set("organization")} /></label>
        <label style={label}>Your email<input type="email" autoComplete="username" required value={f.email} onChange={set("email")} /></label>
        <label style={label}>Password<input type="password" autoComplete="new-password" required value={f.password} onChange={set("password")} />
          <span className="muted">{RULES}</span></label>
        <label style={label}>Repeat the password<input type="password" autoComplete="new-password" required value={confirm} onChange={set("confirm")} /></label>
        <ErrorBox error={form.error} />
        <button className="btn primary lg" disabled={form.busy} style={{ justifyContent: "center" }}>{form.busy ? "Please wait…" : "Create owner"}</button>
      </form>
    </AuthPage>
  );
}

export function PasswordForm() {
  const [current, setCurrent] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const f = useTokenForm("/auth/password", () => ({ current, new: password }), () => (password === confirm ? null : "The passwords don't match"));
  return (
    <form onSubmit={f.submit} style={{ display: "grid", gap: 12, maxWidth: 360 }}>
      <label className="form-label">Current password<input className="form-field" type="password" autoComplete="current-password" required value={current} onChange={(e) => setCurrent(e.target.value)} /></label>
      <label className="form-label">New password<input className="form-field" type="password" autoComplete="new-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
        <span className="small muted">{RULES}</span></label>
      <label className="form-label">Repeat the new password<input className="form-field" type="password" autoComplete="new-password" required value={confirm} onChange={(e) => setConfirm(e.target.value)} /></label>
      <ErrorBox error={f.error} />
      <button className="btn primary" disabled={f.busy} style={{ justifySelf: "start" }}>{f.busy ? "Saving…" : "Change password"}</button>
    </form>
  );
}

/** First sign-in with a temporary password. */
export function ChoosePassword({ email }: { email: string }) {
  return (
    <AuthPage title="Choose your password" sub={`You signed in as ${email} with a temporary password. Choose your own to continue.`}
      foot={<button className="linklike" onClick={logout}>Sign out</button>}>
      <PasswordForm />
    </AuthPage>
  );
}
