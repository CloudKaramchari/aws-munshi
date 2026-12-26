import { useEffect, useRef, useState } from "react";
import { api, useApi } from "../api";
import { useMe } from "../App";
import Markdown from "../components/Markdown";
import { useNavigate } from "react-router-dom";
import { ErrorBox, Loading, timeAgo } from "../components/ui";
import { askReason } from "../components/ReasonDialog";

export interface ModelCfg {
  id: string; label: string; provider: string; provider_label: string; model: string; base_url?: string | null;
  has_key: boolean; key_hint?: string | null; default: boolean; last_test?: { ok: boolean; error?: string; reply?: string; ms?: number; at: string } | null;
}
interface Provider { id: string; label: string; needs_key: boolean; base_url: string | null; default_model: string | null }
interface ToolCall { name: string; label: string; args: Record<string, unknown> }
export interface Msg { role: "user" | "assistant"; text: string; at?: string; model?: string; tools?: ToolCall[]; error?: string; note?: string; pending?: boolean }
interface ChatSummary { id: string; title: string; updated_at: string; model_id?: string }

const SUGGESTIONS = [
  "Which accounts cost the most this month, and what changed vs last month?",
  "Show the critical and high security findings, with how to fix them",
  "What was the bill for each account in the last 3 months?",
  "Which IAM users have console access without MFA?",
  "Where can we save money? List the biggest savings first",
  "Is Munshi missing any AWS permissions?",
];

export default function Assistant() {
  const me = useMe();
  const { data: models, error: modelsError } = useApi<ModelCfg[]>("/assistant/models");
  const { data: chats, reload: reloadChats } = useApi<ChatSummary[]>("/assistant/chats");
  const [chatId, setChatId] = useState<string | null>(null);
  const [messages, setMessages] = useState<Msg[]>([]);
  const [modelId, setModelId] = useState<string>("");
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const navigate = useNavigate();
  const { data: cfg } = useApi<{ enabled: boolean }>("/assistant/settings");
  const openSettings = () => navigate("/settings#ai");
  const endRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (models && !models.some((m) => m.id === modelId)) setModelId(models.find((m) => m.default)?.id ?? models[0]?.id ?? "");
  }, [models, modelId]);
  useEffect(() => { endRef.current?.scrollIntoView({ behavior: "smooth", block: "end" }); }, [messages]);

  const openChat = async (id: string) => {
    setErr(null);
    try {
      const c = await api<{ id: string; messages: Msg[]; model_id?: string }>(`/assistant/chats/${id}`);
      setChatId(c.id);
      setMessages(c.messages);
      if (c.model_id && models?.some((m) => m.id === c.model_id)) setModelId(c.model_id);
    } catch (e) { setErr((e as Error).message); }
  };
  const newChat = () => { setChatId(null); setMessages([]); setErr(null); };
  const removeChat = async (id: string) => {
    if (!confirm("Delete this conversation?")) return;
    await api(`/assistant/chats/${id}`, { method: "DELETE" });
    if (id === chatId) newChat();
    reloadChats();
  };

  const send = async (text: string) => {
    const message = text.trim();
    if (!message || busy) return;
    setErr(null);
    setInput("");
    setBusy(true);
    setMessages((m) => [...m, { role: "user", text: message }, { role: "assistant", text: "", pending: true }]);
    try {
      const r = await api<{ conversation_id: string; messages: Msg[] }>("/assistant/chat", {
        method: "POST", body: JSON.stringify({ message, conversation_id: chatId, model_id: modelId || undefined }),
      });
      setChatId(r.conversation_id);
      setMessages((m) => [...m.slice(0, -2), ...r.messages]);
      reloadChats();
    } catch (e) {
      setMessages((m) => m.slice(0, -2));
      setInput(message);
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  if (modelsError) return <ErrorBox error={modelsError} />;
  if (!models || !cfg) return <Loading />;
  if (!cfg.enabled)
    return (
      <>
        <div className="page-head"><div><h1>Assistant</h1><p>Ask about your AWS accounts, resources, risks, costs and bills in plain language.</p></div></div>
        <section className="card"><div className="empty">
          <b>The AI assistant is turned off.</b>
          <p>{me?.is_admin ? "Turn it on in Settings and choose a model: Claude, ChatGPT, Gemini with your API key, or your own local model." : "Ask an admin to turn it on in Settings."}</p>
          {me?.is_admin && <button className="btn primary" onClick={openSettings}>Open Settings</button>}
        </div></section>
      </>
    );
  const current = models.find((m) => m.id === modelId);

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Assistant</h1>
          <p>Ask about your AWS accounts, resources, risks, costs and bills in plain language. Answers come from your Munshi data, using the model you set up.</p>
        </div>
        <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
          {models.length > 0 && (
            <select className="model-select" value={modelId} onChange={(e) => setModelId(e.target.value)} title="Model used for the next message">
              {models.map((m) => <option key={m.id} value={m.id}>{m.label}{m.default ? " (default)" : ""}</option>)}
            </select>
          )}
          {me?.is_admin && <button className="btn" onClick={() => openSettings()}>⚙ Assistant settings</button>}
        </div>
      </div>

      {models.length === 0 ? (
        <section className="card">
          <div className="empty">
            <b>No AI model is set up yet.</b>
            <p>Munshi does not include a model: you bring your own. Use Claude, ChatGPT or Gemini with your API key, or your own model
              (Ollama, LM Studio, vLLM or any OpenAI-compatible server).</p>
            {me?.is_admin ? <button className="btn primary" onClick={() => openSettings()}>Add a model</button>
              : <p>Ask an admin to add one.</p>}
          </div>
        </section>
      ) : (
        <div className="chat-layout">
          <aside className="chat-list card">
            <button className="btn primary" style={{ width: "100%", marginBottom: 10 }} onClick={newChat}>+ New chat</button>
            {(chats ?? []).length === 0 && <div className="muted small">Your conversations appear here. They are private to you.</div>}
            {(chats ?? []).map((c) => (
              <div key={c.id} className={`chat-item ${c.id === chatId ? "on" : ""}`} onClick={() => openChat(c.id)}>
                <div className="truncate">{c.title}</div>
                <div className="small muted">{timeAgo(c.updated_at)}
                  <button className="linklike small chat-del" onClick={(e) => { e.stopPropagation(); removeChat(c.id); }} title="Delete conversation">Delete</button>
                </div>
              </div>
            ))}
          </aside>

          <section className="chat-main card">
            <div className="chat-scroll">
              {messages.length === 0 && (
                <div className="chat-welcome">
                  <h2>What would you like to know?</h2>
                  <p className="muted">The assistant looks things up in your inventory, findings, costs, bills, IAM data, scans and permission check. It can only read: it never changes AWS.</p>
                  <div className="chat-suggestions">
                    {SUGGESTIONS.map((s) => <button key={s} className="chip" onClick={() => send(s)}>{s}</button>)}
                  </div>
                </div>
              )}
              {messages.map((m, i) => <Bubble key={i} m={m} isAdmin={!!me?.is_admin} onSettings={() => openSettings()} />)}
              <div ref={endRef} />
            </div>
            <ErrorBox error={err} />
            <form className="chat-input" onSubmit={(e) => { e.preventDefault(); send(input); }}>
              <textarea value={input} onChange={(e) => setInput(e.target.value)} rows={2} maxLength={4000} disabled={busy}
                placeholder={busy ? "Working on it…" : "Ask a question… (Enter to send, Shift+Enter for a new line)"}
                onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(input); } }} />
              <button className="btn primary" type="submit" disabled={busy || !input.trim()}>{busy ? "…" : "Send"}</button>
            </form>
            <div className="small muted" style={{ marginTop: 6 }}>
              Using <b>{current?.label ?? "—"}</b>. Questions and the data the assistant looks up are sent to {current?.provider === "openai_compatible" ? "your model server" : current?.provider_label ?? "the provider"}. AI answers can be wrong: check important numbers.
            </div>
          </section>
        </div>
      )}
    </>
  );
}

export function Bubble({ m, isAdmin, onSettings }: { m: Msg; isAdmin: boolean; onSettings: () => void }) {
  if (m.role === "user") return <div className="bubble user"><div className="bubble-body">{m.text}</div></div>;
  return (
    <div className="bubble bot">
      <div className="bubble-avatar" aria-hidden>✦</div>
      <div className="bubble-body">
        {m.pending ? <div className="typing"><span /><span /><span /> <span className="muted small">Looking through your data…</span></div> : (
          <>
            {!!m.tools?.length && (
              <div className="tool-chips">
                {m.tools.map((t, i) => (
                  <span key={i} className="tool-chip" title={Object.keys(t.args ?? {}).length ? JSON.stringify(t.args) : undefined}>🔎 {t.label}</span>
                ))}
              </div>
            )}
            {m.error ? (
              <div className="error" style={{ marginBottom: 0 }}>
                <b>The model could not answer.</b> {m.error}
                {isAdmin && <> <button className="linklike" onClick={onSettings}>Check the model settings</button></>}
              </div>
            ) : <Markdown text={m.text} />}
            {m.note && <div className="small muted">⚠ {m.note}</div>}
            {m.model && <div className="small muted bubble-meta">{m.model}</div>}
          </>
        )}
      </div>
    </div>
  );
}

const KEY_HELP: Record<string, React.ReactNode> = {
  anthropic: <>Create a key in the Claude Console (platform.claude.com → API keys). Default model: <span className="mono">claude-opus-5-5</span>.</>,
  openai: <>Create a key at platform.openai.com → API keys, then use <b>List models</b> to pick a model.</>,
  gemini: <>Create a key in Google AI Studio (aistudio.google.com → Get API key), then use <b>List models</b>.</>,
  openai_compatible: <>Any server with an OpenAI-compatible <span className="mono">/chat/completions</span> API. Ollama: base URL <span className="mono">http://host.docker.internal:11434/v1</span> (Munshi in Docker) or <span className="mono">http://localhost:11434/v1</span>, no key.
    LM Studio: <span className="mono">:1234/v1</span>. OpenRouter, Groq and others work too, with their key. Pick a model that supports tool (function) calling.</>,
};

/** Models & API keys manager, shown on the Settings page (admins only). */
export function ModelManager({ models, onChanged }: { models: ModelCfg[]; onChanged: () => void }) {
  const { data: providers } = useApi<Provider[]>("/assistant/providers");
  const [editing, setEditing] = useState<ModelCfg | "new" | null>(models.length ? null : "new");
  const [busy, setBusy] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  const act = async (id: string, what: "test" | "default" | "delete") => {
    let reason: string | null = null;
    if (what === "delete") {
      reason = await askReason({ title: "Delete this model and its stored API key?", danger: true, confirmLabel: "Delete" });
      if (reason === null) return;
    }
    setBusy(id + what);
    setMsg(null);
    try {
      if (what === "test") {
        const r = await api<{ ok: boolean; error?: string; reply?: string; ms?: number }>(`/assistant/models/${id}/test`, { method: "POST" });
        setMsg(r.ok ? `✓ Works: the model replied "${r.reply}" in ${((r.ms ?? 0) / 1000).toFixed(1)} s.` : `✕ ${r.error}`);
      } else if (what === "default") await api(`/assistant/models/${id}/default`, { method: "POST" });
      else await api(`/assistant/models/${id}`, { method: "DELETE", reason });
      onChanged();
    } catch (e) { setMsg((e as Error).message); } finally { setBusy(null); }
  };

  return (
    <>
      {msg && <div className={`notice ${msg.startsWith("✓") ? "good" : ""}`} style={{ marginBottom: 12 }}>{msg}</div>}
      {models.map((m) => (
        <div key={m.id} className="model-row">
          <div style={{ flex: 1, minWidth: 0 }}>
            <b>{m.label}</b> {m.default && <span className="pill">default</span>}
            <div className="small muted">{m.provider_label} · <span className="mono">{m.model}</span>{m.base_url ? <> · <span className="mono">{m.base_url}</span></> : null}
              {" · "}{m.has_key ? <>key {m.key_hint}</> : "no key"}</div>
            {m.last_test && <div className={`small ${m.last_test.ok ? "perm-ok" : "perm-missing"}`}>{m.last_test.ok ? "✓ Tested" : "✕ Test failed"} {timeAgo(m.last_test.at)}{!m.last_test.ok && m.last_test.error ? `: ${m.last_test.error}` : ""}</div>}
          </div>
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap", justifyContent: "flex-end" }}>
            <button className="btn sm" onClick={() => act(m.id, "test")} disabled={!!busy}>{busy === m.id + "test" ? "Testing…" : "Test"}</button>
            {!m.default && <button className="btn sm" onClick={() => act(m.id, "default")} disabled={!!busy}>Make default</button>}
            <button className="btn sm" onClick={() => setEditing(m)}>Edit</button>
            <button className="btn sm danger" onClick={() => act(m.id, "delete")} disabled={!!busy}>Delete</button>
          </div>
        </div>
      ))}
      {editing ? (
        providers ? <ModelForm key={editing === "new" ? "new" : editing.id} existing={editing === "new" ? null : editing} providers={providers}
          onCancel={() => setEditing(null)} onSaved={(m) => { setEditing(null); setMsg(`Saved ${m.label}. Press Test to check it.`); onChanged(); }} /> : <Loading />
      ) : <button className="btn primary" style={{ marginTop: 12 }} onClick={() => setEditing("new")}>+ Add a model</button>}
    </>
  );
}

function ModelForm({ existing, providers, onCancel, onSaved }: { existing: ModelCfg | null; providers: Provider[]; onCancel: () => void; onSaved: (m: ModelCfg) => void }) {
  const [provider, setProvider] = useState(existing?.provider ?? "anthropic");
  const p = providers.find((x) => x.id === provider)!;
  const [apiKey, setApiKey] = useState("");
  const [model, setModel] = useState(existing?.model ?? p.default_model ?? "");
  const [baseUrl, setBaseUrl] = useState(existing?.base_url ?? "");
  const [label, setLabel] = useState(existing?.label ?? "");
  const [isDefault, setIsDefault] = useState(false);
  const [list, setList] = useState<string[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const changeProvider = (v: string) => {
    setProvider(v);
    setList(null);
    if (!existing) setModel(providers.find((x) => x.id === v)?.default_model ?? "");
  };
  const fetchModels = async () => {
    setErr(null);
    setBusy(true);
    try {
      const r = await api<{ models: string[] }>("/assistant/available-models", {
        method: "POST", body: JSON.stringify({ provider, api_key: apiKey || undefined, base_url: baseUrl || undefined, model_id: existing?.id }),
      });
      setList(r.models);
      if (!model && r.models.length) setModel(r.models[0]);
    } catch (e) { setErr((e as Error).message); } finally { setBusy(false); }
  };
  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    setBusy(true);
    try {
      const body = { provider, model, label: label || undefined, base_url: baseUrl || null, api_key: apiKey || undefined, default: isDefault };
      const r = existing
        ? await api<ModelCfg>(`/assistant/models/${existing.id}`, { method: "PUT", body: JSON.stringify(body) })
        : await api<ModelCfg>("/assistant/models", { method: "POST", body: JSON.stringify(body) });
      onSaved(r);
    } catch (e2) { setErr((e2 as Error).message); } finally { setBusy(false); }
  };

  return (
    <form className="model-form" onSubmit={save}>
      <h4 style={{ margin: "0 0 8px" }}>{existing ? `Edit ${existing.label}` : "Add a model"}</h4>
      <label>Provider
        <select value={provider} onChange={(e) => changeProvider(e.target.value)} disabled={!!existing}>
          {providers.map((x) => <option key={x.id} value={x.id}>{x.label}</option>)}
        </select>
      </label>
      <p className="small muted" style={{ margin: "0 0 8px" }}>{KEY_HELP[provider]}</p>
      {(provider === "openai_compatible" || baseUrl) && (
        <label>Base URL
          <input value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} placeholder="http://host.docker.internal:11434/v1" required={provider === "openai_compatible"} />
        </label>
      )}
      <label><span>API key {!p.needs_key && <span className="muted small">(optional)</span>}</span>
        <input type="password" autoComplete="off" value={apiKey} onChange={(e) => setApiKey(e.target.value)}
          placeholder={existing?.has_key ? `Saved (${existing.key_hint}). Leave empty to keep it` : provider === "anthropic" ? "sk-ant-…" : provider === "openai" ? "sk-…" : provider === "gemini" ? "AIza…" : "Only if your server needs one"}
          required={p.needs_key && !existing?.has_key} />
      </label>
      <label>Model
        <div style={{ display: "flex", gap: 6 }}>
          <input list="llm-models" value={model} onChange={(e) => setModel(e.target.value)} required placeholder="Model id, or use List models" style={{ flex: 1 }} />
          <button type="button" className="btn sm" onClick={fetchModels} disabled={busy}>List models</button>
        </div>
        <datalist id="llm-models">{(list ?? []).map((m) => <option key={m} value={m} />)}</datalist>
        {list && <span className="small muted">{list.length} models available with this key{list.length ? ": type to filter" : ""}</span>}
      </label>
      <label><span>Name shown in the chat <span className="muted small">(optional)</span></span>
        <input value={label} onChange={(e) => setLabel(e.target.value)} placeholder={`e.g. ${p.label.split(" (")[0]} · ${model || "model"}`} maxLength={80} />
      </label>
      {!existing?.default && <label className="check-row"><input type="checkbox" checked={isDefault} onChange={(e) => setIsDefault(e.target.checked)} /> Use as the default model</label>}
      <ErrorBox error={err} />
      <div style={{ display: "flex", gap: 8 }}>
        <button className="btn primary" type="submit" disabled={busy}>{busy ? "Saving…" : "Save"}</button>
        <button className="btn" type="button" onClick={onCancel}>Cancel</button>
      </div>
    </form>
  );
}
