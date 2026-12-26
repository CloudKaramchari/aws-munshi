import { useState } from "react";
import { api } from "../api";
import { useMe } from "../App";

/** Start a new scan of every connected account. Shown to everyone; only admins can press it. */
export default function ScanButton({ onDone, running, size }: { onDone?: (msg: string) => void; running?: boolean; size?: "sm" }) {
  const me = useMe();
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const admin = !!me?.is_admin;

  const run = async () => {
    setBusy(true);
    setMsg(null);
    try {
      await api("/scans", { method: "POST", body: JSON.stringify({}) });
      const m = "Scan started. Results appear as accounts complete.";
      if (onDone) onDone(m); else setMsg(m);
    } catch (e) {
      const m = (e as Error).message;
      if (onDone) onDone(m); else setMsg(m);
    } finally {
      setBusy(false);
    }
  };
  const title = !admin ? "Only admins and owners can start a scan"
    : running ? "A scan is already running: stop it first, or wait for it to finish" : "Scan every connected account now";
  return (
    <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
      {msg && <span className="muted small">{msg}</span>}
      <button className={`btn primary ${size ?? ""}`} onClick={run} disabled={busy || running || !admin} title={title}>
        {busy ? "Starting…" : running ? "Scan running…" : "▶ Start scan"}
      </button>
    </div>
  );
}
