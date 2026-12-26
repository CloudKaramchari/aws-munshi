import { useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";

interface Options {
  title: string;
  message?: string;
  confirmLabel?: string;
  danger?: boolean;
  /** Ask for a reason before the action can go ahead (default: optional). */
  required?: boolean;
}

/**
 * Confirm an important action and ask the user why. The reason is saved in the activity log with the action.
 * Resolves to the reason ("" when left empty), or null when cancelled.
 */
export function askReason(opts: Options): Promise<string | null> {
  return new Promise((resolve) => {
    const host = document.createElement("div");
    document.body.appendChild(host);
    const root = createRoot(host);
    const done = (v: string | null) => {
      resolve(v);
      setTimeout(() => { root.unmount(); host.remove(); }, 0);
    };
    root.render(<ReasonDialog {...opts} onDone={done} />);
  });
}

function ReasonDialog({ title, message, confirmLabel = "Continue", danger, required, onDone }: Options & { onDone: (v: string | null) => void }) {
  const [reason, setReason] = useState("");
  const ref = useRef<HTMLTextAreaElement>(null);
  useEffect(() => {
    ref.current?.focus();
    const esc = (e: KeyboardEvent) => e.key === "Escape" && onDone(null);
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, [onDone]);
  const ok = !required || reason.trim().length >= 3;
  return (
    <div className="modal" onClick={() => onDone(null)}>
      <form className="box" role="dialog" aria-modal="true" aria-label={title} onClick={(e) => e.stopPropagation()}
        onSubmit={(e) => { e.preventDefault(); if (ok) onDone(reason.trim()); }}>
        <h3 style={{ marginTop: 0 }}>{title}</h3>
        {message && <p className="muted" style={{ whiteSpace: "pre-line" }}>{message}</p>}
        <label style={{ display: "grid", gap: 6, fontWeight: 500 }}>
          <span>Why? {required ? <span className="small">(required)</span> : <span className="muted small">(optional)</span>}</span>
          <textarea ref={ref} rows={3} maxLength={1000} value={reason} onChange={(e) => setReason(e.target.value)}
            placeholder="e.g. Ticket OPS-123, account closed, key rotation…"
            onKeyDown={(e) => { if (e.key === "Enter" && (e.metaKey || e.ctrlKey) && ok) onDone(reason.trim()); }} />
        </label>
        <div className="small muted" style={{ marginBottom: 12 }}>Saved in the activity log with your name and the time.</div>
        <div style={{ display: "flex", gap: 8, justifyContent: "flex-end" }}>
          <button type="button" className="btn" onClick={() => onDone(null)}>Cancel</button>
          <button type="submit" className={`btn ${danger ? "danger" : "primary"}`} disabled={!ok}>{confirmLabel}</button>
        </div>
      </form>
    </div>
  );
}
