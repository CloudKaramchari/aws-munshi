import { useEffect, useRef, useState } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { api, refreshAll, useApi } from "../api";
import { Bubble, type ModelCfg, type Msg } from "../pages/Assistant";
import { ErrorBox, Loading } from "./ui";

const SUGGESTIONS = [
  "Which accounts cost the most this month?",
  "What are our most serious security risks?",
  "What is still open in the latest IAM audit?",
  "Where can we save money?",
];

/** Chat button in the bottom right corner of every page. Lives outside the routes, so a chat survives moving between pages. */
export default function ChatWidget({ isAdmin }: { isAdmin: boolean }) {
  const [open, setOpen] = useState(false);
  const [chatId, setChatId] = useState<string | null>(null);
  const [messages, setMessages] = useState<Msg[]>([]);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [unread, setUnread] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  // Read again each time the chat opens: an admin may just have changed the settings.
  const { data: cfg, error: cfgError } = useApi<{ enabled: boolean }>(open ? "/assistant/settings" : null);
  const { data: models, error: modelsError } = useApi<ModelCfg[]>(open ? "/assistant/models" : null);
  const navigate = useNavigate();
  const onChatPage = useLocation().pathname === "/assistant";
  const scroll = useRef<HTMLDivElement>(null);
  const field = useRef<HTMLTextAreaElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const isOpen = useRef(open);
  isOpen.current = open && !onChatPage;
  const ready = !!cfg?.enabled && !!models?.length;

  useEffect(() => { scroll.current?.scrollTo({ top: scroll.current.scrollHeight }); }, [messages, open, ready, onChatPage]);
  useEffect(() => { if (open && ready && !busy) field.current?.focus(); }, [open, ready, busy]);

  const close = () => { setOpen(false); button.current?.focus(); };
  const go = (path: string) => { setOpen(false); navigate(path); };
  const send = async (text: string) => {
    const message = text.trim();
    if (!message || busy) return;
    setErr(null); setInput(""); setBusy(true);
    setMessages((m) => [...m, { role: "user", text: message }, { role: "assistant", text: "", pending: true }]);
    try {
      const r = await api<{ conversation_id: string; messages: Msg[] }>("/assistant/chat", {
        method: "POST", body: JSON.stringify({ message, conversation_id: chatId }),
      });
      setChatId(r.conversation_id);
      setMessages((m) => [...m.slice(0, -2), ...r.messages]);
      if (!isOpen.current) setUnread(true);
    } catch (e) {
      setMessages((m) => m.slice(0, -2));
      setInput(message);
      setErr((e as Error).message);
    } finally { setBusy(false); }
  };

  const model = models?.find((m) => m.default) ?? models?.[0];
  const turnOn = async () => {
    setErr(null); setBusy(true);
    try {
      await api("/assistant/settings", { method: "PUT", body: JSON.stringify({ enabled: true }) });
      refreshAll(); // this window, the menu and the Settings page
    } catch (e) { setErr((e as Error).message); } finally { setBusy(false); }
  };

  if (onChatPage) return null; // the whole page is the chat
  return (
    <div className="chat-widget">
      {open && (
        <section className="chat-pop" role="dialog" aria-label="Ask Munshi" onKeyDown={(e) => e.key === "Escape" && close()}>
          <header className="chat-pop-head">
            <b>Ask Munshi</b>
            {messages.length > 0 && <button className="linklike small" disabled={busy} onClick={() => { setChatId(null); setMessages([]); setErr(null); }}>New chat</button>}
            {ready && <button className="linklike small" onClick={() => go("/assistant")}>Past chats</button>}
            <button className="btn sm" aria-label="Close chat" onClick={close}>✕</button>
          </header>
          {!ready ? (
            <div className="chat-pop-body">
              {cfgError || modelsError ? <ErrorBox error={cfgError || modelsError} /> : !cfg || !models ? <Loading /> : (
                !cfg.enabled && models.length > 0 && isAdmin ? (
                  <div className="empty">
                    <b>Your model is ready. The chat is still turned off.</b>
                    <p>Turning it on lets everyone in Munshi use it. Questions and the data looked up are sent to {model?.provider === "openai_compatible" ? "your model server" : model?.provider_label}.</p>
                    <ErrorBox error={err} />
                    <button className="btn primary" disabled={busy} onClick={turnOn}>{busy ? "Turning on…" : "Turn on the chat"}</button>
                  </div>
                ) : <div className="empty">
                  <b>{cfg.enabled ? "The chat needs an AI model." : "The chat is turned off."}</b>
                  <p>{isAdmin ? "Turn on the AI assistant in Settings and add a model: Claude, ChatGPT, Gemini, or your own local model." : "Ask an admin to set it up in Settings."}</p>
                  {isAdmin && <button className="btn primary" onClick={() => go("/settings#ai")}>Set up the chat</button>}
                </div>
              )}
            </div>
          ) : (
            <>
              <div className="chat-pop-body" ref={scroll} aria-live="polite">
                {messages.length === 0 && <>
                  <p className="muted" style={{ margin: 0 }}>Ask about your costs, bills, risks, security, IAM audits, AWS activity or resources. Answers come only from your organisation's data.</p>
                  <div className="chat-pop-chips">{SUGGESTIONS.map((s) => <button key={s} className="chip" onClick={() => send(s)}>{s}</button>)}</div>
                </>}
                {messages.map((m, i) => <Bubble key={i} m={m} isAdmin={isAdmin} onSettings={() => go("/settings#ai")} />)}
              </div>
              {err && <div style={{ padding: "0 12px" }}><ErrorBox error={err} /></div>}
              <form className="chat-input" onSubmit={(e) => { e.preventDefault(); send(input); }}>
                <textarea ref={field} aria-label="Your question" value={input} rows={1} maxLength={4000} disabled={busy} onChange={(e) => setInput(e.target.value)}
                  placeholder={busy ? "Working on it…" : "Ask a question…"}
                  onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) { e.preventDefault(); send(input); } }} />
                <button className="btn primary" disabled={busy || !input.trim()}>Send</button>
              </form>
              <div className="small muted chat-pop-foot">Sent to {model?.provider === "openai_compatible" ? "your model server" : model?.provider_label}. AI can be wrong: check important numbers.</div>
            </>
          )}
        </section>
      )}
      <button ref={button} className="chat-fab" aria-expanded={open} aria-label={open ? "Close chat" : unread ? "Open chat, new answer" : "Open chat"}
        onClick={() => { setOpen(!open); setUnread(false); }}>
        <svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
          <path d={open ? "M6 9l6 6 6-6" : "M21 15a2 2 0 01-2 2H7l-4 4V5a2 2 0 012-2h14a2 2 0 012 2zM8 9h8M8 13h5"} />
        </svg>
        {unread && <span className="chat-fab-dot" />}
      </button>
    </div>
  );
}
