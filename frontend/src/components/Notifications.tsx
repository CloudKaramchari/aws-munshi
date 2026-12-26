import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, useApi } from "../api";
import { timeAgo } from "./ui";

interface Note { id: string; at: string; level: "info" | "good" | "warn" | "bad"; title: string; text: string; link?: string; read: boolean }

const LEVEL_CLASS = { info: "", good: "perm-ok", warn: "perm-warn", bad: "perm-missing" };

/** Bell next to the Refresh button: IAM audits that started, are ready, are waiting or were closed. */
export default function Notifications() {
  const { data, reload } = useApi<{ unread: number; items: Note[] }>("/notifications");
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  const navigate = useNavigate();

  useEffect(() => {
    const t = setInterval(reload, 30000);
    return () => clearInterval(t);
  }, [reload]);
  useEffect(() => {
    if (!open) return;
    const away = (e: MouseEvent) => !ref.current?.contains(e.target as Node) && setOpen(false);
    const esc = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    document.addEventListener("mousedown", away);
    window.addEventListener("keydown", esc);
    return () => { document.removeEventListener("mousedown", away); window.removeEventListener("keydown", esc); };
  }, [open]);

  const read = (ids?: string[]) => api("/notifications/read", { method: "POST", body: JSON.stringify({ ids }) }).then(reload).catch(() => undefined);
  const unread = data?.unread ?? 0;
  return (
    <div className="bell" ref={ref}>
      <button className="btn sm" aria-expanded={open} aria-label={unread ? `Notifications, ${unread} unread` : "Notifications"} onClick={() => { setOpen(!open); reload(); }}>
        <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
          <path d="M18 8a6 6 0 00-12 0c0 7-3 9-3 9h18s-3-2-3-9M13.7 21a2 2 0 01-3.4 0" />
        </svg>
        {unread > 0 && <span className="bell-count">{unread > 99 ? "99+" : unread}</span>}
      </button>
      {open && (
        <div className="bell-panel">
          <div className="bell-head"><b>Notifications</b>{unread > 0 && <button className="linklike small" onClick={() => read()}>Mark all as read</button>}</div>
          {!data?.items.length && <div className="empty">Nothing yet. IAM audits report here.</div>}
          {data?.items.map((n) => (
            <button key={n.id} className={`bell-item${n.read ? "" : " unread"}`} onClick={() => { read([n.id]); setOpen(false); if (n.link) navigate(n.link); }}>
              <b className={LEVEL_CLASS[n.level]}>{n.title}</b>
              <div className="small">{n.text}</div>
              <div className="small muted">{timeAgo(n.at)}</div>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
