import { FormEvent, useState } from "react";
import { api, useApi } from "../api";
import { logout } from "../auth";
import { Card, ErrorBox } from "./ui";

type Storage = "memory" | "mongodb";
interface Status {
  editable: boolean; active?: Storage; active_name?: string | null; active_host?: string | null;
  saved?: { storage: Storage; name: string; has_connection: boolean; host: string | null; username: string | null };
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Wait for the server to go away and come back. */
async function waitForRestart(): Promise<boolean> {
  await sleep(2500);
  for (let i = 0; i < 40; i++) {
    try {
      const res = await fetch("/api/health", { cache: "no-store" });
      if (res.ok) return true;
    } catch { /* still down */ }
    await sleep(1000);
  }
  return false;
}

/** Only shown to owners, and not when MONGODB_URI is set: then the server's configuration sets the database. */
export default function DatabaseSettings() {
  const { data } = useApi<Status>("/settings/database");
  return data?.editable && data.saved ? <Form status={data} saved={data.saved} /> : null;
}

function Form({ status, saved }: { status: Status; saved: NonNullable<Status["saved"]> }) {
  const [storage, setStorage] = useState<Storage>(status.active ?? "memory");
  const [uri, setUri] = useState("");
  const [name, setName] = useState(saved.name);
  const [busy, setBusy] = useState<"test" | "save" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [ok, setOk] = useState<string | null>(null);
  const memory = status.active === "memory";
  const body = JSON.stringify({ storage, connection_string: uri || null, name });

  const test = async () => {
    setBusy("test"); setError(null); setOk(null);
    try {
      const r = await api<{ host: string; has_data: boolean }>("/settings/database/test", { method: "POST", body });
      setOk(`Connected to ${r.host}. ${r.has_data ? "It already has Munshi data: you will sign in with a login from there." : "It has no Munshi data yet; your login is copied to it."}`);
    } catch (e) { setError((e as Error).message); } finally { setBusy(null); }
  };
  const save = async (e: FormEvent) => {
    e.preventDefault();
    const loses = memory ? "\n\nEverything in memory now (AWS connections, scans, audits) will be lost. It is not copied." : "";
    if (!window.confirm(`Save and restart Munshi? Everyone is signed out.${loses}`)) return;
    setBusy("save"); setError(null); setOk(null);
    try {
      await api("/settings/database", { method: "PUT", body });
      setOk("Saved. Munshi is restarting…");
      if (await waitForRestart()) logout();
      else setError("Munshi did not come back. Look at its output for the reason. To start without this database, delete munshi.env in the data folder and use --memory");
    } catch (err) { setError((err as Error).message); }
    setBusy(null);
  };

  return (
    <Card title="Database" sub="Where this Munshi installation keeps its data." style={{ marginBottom: 16 }}>
      <div className={`notice${memory ? "" : " good"}`}>
        {memory ? <><b>In use: memory.</b> Everything is lost when Munshi stops.</> : <><b>In use: MongoDB</b> · {status.active_host} · {status.active_name}</>}
      </div>
      <form onSubmit={save} style={{ display: "grid", gap: 12, maxWidth: 640 }}>
        <label className="form-label">Keep data in
          <select className="form-field" value={storage} onChange={(e) => { setStorage(e.target.value as Storage); setOk(null); setError(null); }}>
            <option value="mongodb">MongoDB or MongoDB Atlas (kept)</option><option value="memory">Memory (demo, lost on restart)</option>
          </select>
        </label>
        {storage === "mongodb" && <>
          <label className="form-label">Connection string
            <input className="form-field mono" type="password" autoComplete="off" spellCheck={false} value={uri} required={!saved.has_connection}
              onChange={(e) => { setUri(e.target.value); setOk(null); }} placeholder={saved.has_connection ? "Leave empty to keep the saved one" : "mongodb+srv://user:password@cluster.mongodb.net"} />
            <span className="small">{saved.has_connection && <>Saved: {saved.username ? `${saved.username} at ` : ""}{saved.host}. </>}In Atlas: Connect &gt; Drivers. Put in the database user's password, and allow this computer's IP under Network Access.</span>
          </label>
          <label className="form-label">Database name
            <input className="form-field" required maxLength={38} pattern="[A-Za-z0-9_\-]+" value={name} onChange={(e) => { setName(e.target.value); setOk(null); }} />
          </label>
        </>}
        <ErrorBox error={error} />
        {ok && <div className="notice good" style={{ marginBottom: 0 }}>{ok}</div>}
        <div style={{ display: "flex", gap: 8 }}>
          {storage === "mongodb" && <button type="button" className="btn" disabled={!!busy || (!uri && !saved.has_connection)} onClick={test}>{busy === "test" ? "Testing…" : "Test connection"}</button>}
          <button className="btn primary" disabled={!!busy || (storage === "memory" && memory)}>{busy === "save" ? "Saving…" : "Save and restart"}</button>
        </div>
      </form>
    </Card>
  );
}
