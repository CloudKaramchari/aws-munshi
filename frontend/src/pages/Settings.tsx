import { FormEvent, useEffect, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { api, refreshAll, useApi } from "../api";
import { useMe } from "../App";
import DatabaseSettings from "../components/DatabaseSettings";
import EmailSettings from "../components/EmailSettings";
import { Card, ErrorBox, Loading, timeAgo } from "../components/ui";
import { ModelCfg, ModelManager } from "./Assistant";
import { PasswordForm } from "./SignIn";

interface AssistantSettings { enabled: boolean; updated_by?: string; updated_at?: string; models: number }

export default function Settings() {
  const me = useMe();
  const isAdmin = !!me?.is_admin;
  const { hash } = useLocation();
  const { data: cfg, error, reload } = useApi<AssistantSettings>("/assistant/settings");
  const { data: models, reload: reloadModels } = useApi<ModelCfg[]>("/assistant/models");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    if (hash && cfg) setTimeout(() => document.getElementById(hash.slice(1))?.scrollIntoView({ behavior: "smooth" }), 50);
  }, [hash, cfg]);

  const toggle = async () => {
    if (!cfg) return;
    setBusy(true);
    setErr(null);
    try {
      await api("/assistant/settings", { method: "PUT", body: JSON.stringify({ enabled: !cfg.enabled }) });
      reload();
      refreshAll(); // the sidebar shows or hides the Assistant item
    } catch (e) { setErr((e as Error).message); } finally { setBusy(false); }
  };

  if (error) return <ErrorBox error={error} />;
  if (!cfg) return <Loading />;
  const ready = (models ?? []).length > 0;
  const tested = (models ?? []).some((m) => m.last_test?.ok);

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Settings</h1>
          <p>{isAdmin ? "Changes apply to everyone." : "Only owners and admins can change these."}</p>
        </div>
      </div>

      <Card title="Your password" sub="Changing it ends your other sessions" style={{ marginBottom: 16 }}><PasswordForm /></Card>
      {me?.role === "owner" && <Organization name={me.organization} />}
      <DatabaseSettings />
      {isAdmin && <EmailSettings />}

      <Card title="AI assistant" sub="Chat with your AWS data in plain language" style={{ marginBottom: 16 }}>
        <div id="ai" className="setting-row">
          <div style={{ flex: 1 }}>
            <b>Turn on the AI assistant</b>
            <div className="small muted">
              {cfg.enabled ? "On: everyone can use the chat button and the Assistant page." : "Off: the chat does not answer, and nothing is sent to any AI provider."}
              {cfg.updated_at && <> · changed {timeAgo(cfg.updated_at)}{cfg.updated_by ? ` by ${cfg.updated_by}` : ""}</>}
            </div>
          </div>
          <button className={`switch ${cfg.enabled ? "on" : ""}`} role="switch" aria-checked={cfg.enabled} aria-label="AI assistant"
            onClick={toggle} disabled={!isAdmin || busy} title={isAdmin ? undefined : "Only owners and admins can change this"}>
            <span />
          </button>
        </div>
        <ErrorBox error={err} />
        {!cfg.enabled && ready && isAdmin && (
          <div className="notice" style={{ marginTop: 12 }}>Your model is set up, but the assistant is still off. <button className="linklike" onClick={toggle} disabled={busy}>Turn it on</button></div>
        )}
        {cfg.enabled && !ready && (
          <div className="notice" style={{ marginTop: 12 }}>The assistant is on, but no model is set up yet. {isAdmin ? "Add one below." : "Ask an admin to add one."}</div>
        )}
        {cfg.enabled && ready && (
          <div className="notice good" style={{ marginTop: 12 }}>
            Ready{tested ? "" : " (press Test on a model to check its key)"}. <Link to="/assistant">Open the Assistant →</Link>
          </div>
        )}

        <h3 style={{ marginTop: 20 }}>How it works</h3>
        <ol className="how-steps">
          <li><b>Choose a model below.</b> Munshi doesn't include an AI model. Use a cloud model with your own API key (Claude, ChatGPT, Gemini) or a model you run yourself (Ollama, LM Studio, vLLM or any OpenAI-compatible server).</li>
          <li><b>Ask a question</b> on the Assistant page, for example "Which accounts cost the most this month?" or "Which IAM users have no MFA?".</li>
          <li><b>The model looks up your data</b> through read-only Munshi tools: overview, accounts, inventory, findings, costs, monthly bills, IAM users, scans and the permission check. Each answer shows which lookups it used.</li>
          <li><b>You get an answer</b> with tables and next steps. The assistant can only read. It never changes anything in AWS.</li>
        </ol>
        <div className="small muted">
          <b>Privacy:</b> your question and the data the assistant looks up are sent to the provider you choose. With a local model, nothing leaves your network.
          API keys are kept in the same place as your AWS access keys, and are never shown again. Conversations are private to each user.
        </div>
      </Card>

      <Card title="Models & API keys" sub="Add a cloud model with an API key, or connect a local model. The default model is used unless a user picks another."
        style={{ marginBottom: 16, opacity: cfg.enabled ? 1 : 0.85 }}>
        {!isAdmin ? (
          <>
            {(models ?? []).length === 0 ? <p className="muted">No models yet.</p> : (models ?? []).map((m) => (
              <div key={m.id} className="model-row"><div><b>{m.label}</b> {m.default && <span className="pill">default</span>}
                <div className="small muted">{m.provider_label} · <span className="mono">{m.model}</span></div></div></div>
            ))}
            <p className="small muted">Only owners and admins can add models or keys.</p>
          </>
        ) : models ? (
          <>
            {!cfg.enabled && <p className="small muted" style={{ marginTop: 0 }}>You can set up a model now and turn the assistant on when you're ready.</p>}
            <ModelManager models={models} onChanged={() => { reloadModels(); reload(); }} />
          </>
        ) : <Loading />}
      </Card>
    </>
  );
}

function Organization({ name }: { name: string }) {
  const [value, setValue] = useState(name);
  const [err, setErr] = useState<string | null>(null);
  const save = async (e: FormEvent) => {
    e.preventDefault();
    try { await api("/organization", { method: "PATCH", body: JSON.stringify({ name: value }) }); location.reload(); } catch (x) { setErr((x as Error).message); }
  };
  return (
    <Card title="Organisation" sub="Shown in the sidebar and in exported reports" style={{ marginBottom: 16 }}>
      <form className="inline-form" onSubmit={save}>
        <input aria-label="Organisation name" required minLength={2} maxLength={80} value={value} onChange={(e) => setValue(e.target.value)} />
        <button className="btn" disabled={value.trim() === name}>Rename</button>
      </form>
      <ErrorBox error={err} />
    </Card>
  );
}
