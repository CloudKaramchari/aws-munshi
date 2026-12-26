import { createContext, useContext, useEffect, useState } from "react";
import { NavLink, Navigate, Route, Routes } from "react-router-dom";
import { Me, refreshAll, REFRESH_EVENT, useApi } from "./api";
import { getToken, logout } from "./auth";
import { Brand } from "./components/Brand";
import ChatWidget from "./components/ChatWidget";
import Notifications from "./components/Notifications";
import { ErrorBox, Loading } from "./components/ui";
import SignIn, { ChoosePassword } from "./pages/SignIn";
import Users from "./pages/Users";
import Accounts from "./pages/Accounts";
import Assistant from "./pages/Assistant";
import Settings from "./pages/Settings";
import Activity from "./pages/Activity";
import AwsActivity from "./pages/AwsActivity";
import Billing from "./pages/Billing";
import Connections from "./pages/Connections";
import FinOps from "./pages/FinOps";
import Identity from "./pages/Identity";
import IamAudit from "./pages/IamAudit";
import Inventory from "./pages/Inventory";
import Overview from "./pages/Overview";
import Permissions from "./pages/Permissions";
import Risk from "./pages/Risk";
import Scans from "./pages/Scans";

export const MeContext = createContext<Me | null>(null);
export const useMe = () => useContext(MeContext);

const icon = (d: string) => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden><path d={d} /></svg>
);

const NAV = [
  { to: "/", label: "Overview", icon: icon("M3 13h8V3H3zM13 21h8V11h-8zM3 21h8v-6H3zM13 3v6h8V3z") },
  { to: "/assistant", label: "Assistant", icon: icon("M21 15a2 2 0 01-2 2H7l-4 4V5a2 2 0 012-2h14a2 2 0 012 2zM8 9h8M8 13h5") },
  { to: "/inventory", label: "Inventory", icon: icon("M21 8l-9-5-9 5 9 5 9-5zM3 8v8l9 5 9-5V8M12 13v8") },
  { to: "/finops", label: "FinOps", icon: icon("M12 2v20M17 6H9.5a3.5 3.5 0 000 7h5a3.5 3.5 0 010 7H6") },
  { to: "/billing", label: "Billing", icon: icon("M4 2v20l3-2 3 2 3-2 3 2 3-2 1 .7V2l-1 .7-3-2-3 2-3-2-3 2-3-2zM8 7h8M8 11h8M8 15h5") },
  { to: "/risk", label: "Risk", icon: icon("M12 2l8 4v6c0 5-3.5 9-8 10-4.5-1-8-5-8-10V6z") },
  { to: "/identity", label: "Identity (IAM)", icon: icon("M16 21v-2a4 4 0 00-4-4H6a4 4 0 00-4 4v2M9 11a4 4 0 100-8 4 4 0 000 8zM19 8v6M22 11h-6") },
  { to: "/aws-activity", label: "AWS activity", icon: icon("M22 12h-4l-3 9L9 3l-3 9H2") },
  { to: "/audits", label: "IAM audits", icon: icon("M9 4H6a2 2 0 00-2 2v14a2 2 0 002 2h12a2 2 0 002-2V6a2 2 0 00-2-2h-3M9 2h6v4H9zM8.5 14l2.5 2.5 4.5-5") },
  { to: "/accounts", label: "Accounts", icon: icon("M3 21h18M5 21V7l7-4 7 4v14M9 21v-6h6v6") },
  { to: "/scans", label: "Scans", icon: icon("M21 12a9 9 0 11-3-6.7M21 4v5h-5") },
  { to: "/connections", label: "Connections", icon: icon("M9 7V3M15 7V3M6 7h12v4a6 6 0 01-12 0zM12 17v4") },
  { to: "/permissions", label: "Permission check", icon: icon("M12 2l8 4v6c0 5-3.5 9-8 10-4.5-1-8-5-8-10V6zM8.5 12l2.5 2.5 4.5-5") },
];
const ACTIVITY_NAV = { to: "/activity", label: "Munshi audit log", icon: icon("M12 8v4l3 3M3.05 11a9 9 0 11.5 4M3 20v-5h5") };
const SETTINGS_NAV = { to: "/settings", label: "Settings", icon: icon("M12 15a3 3 0 100-6 3 3 0 000 6zM19.4 15a1.65 1.65 0 00.33 1.82l.06.06a2 2 0 11-2.83 2.83l-.06-.06a1.65 1.65 0 00-1.82-.33 1.65 1.65 0 00-1 1.51V21a2 2 0 11-4 0v-.09A1.65 1.65 0 009 19.4a1.65 1.65 0 00-1.82.33l-.06.06a2 2 0 11-2.83-2.83l.06-.06A1.65 1.65 0 004.68 15a1.65 1.65 0 00-1.51-1H3a2 2 0 110-4h.09A1.65 1.65 0 004.6 9a1.65 1.65 0 00-.33-1.82l-.06-.06a2 2 0 112.83-2.83l.06.06A1.65 1.65 0 009 4.68a1.65 1.65 0 001-1.51V3a2 2 0 114 0v.09a1.65 1.65 0 001 1.51 1.65 1.65 0 001.82-.33l.06-.06a2 2 0 112.83 2.83l-.06.06A1.65 1.65 0 0019.4 9a1.65 1.65 0 001.51 1H21a2 2 0 110 4h-.09a1.65 1.65 0 00-1.51 1z") };
const USERS_NAV = { to: "/users", label: "Users", icon: icon("M17 21v-2a4 4 0 00-4-4H5a4 4 0 00-4 4v2M9 11a4 4 0 100-8 4 4 0 000 8zM23 21v-2a4 4 0 00-3-3.87M16 3.13a4 4 0 010 7.75") };

export default function App() {
  return getToken() ? <SignedIn /> : <SignIn />;
}

function SignedIn() {
  const { data: me, error } = useApi<Me>("/me");
  if (error) return <div style={{ padding: 32 }}><ErrorBox error={error} /></div>;
  if (!me) return <Loading />;
  return me.must_change_password ? <ChoosePassword email={me.email} /> : <Shell me={me} />;
}

/** Shown above every page: re-fetches the page's data in place (no full browser reload). */
function RefreshBar() {
  const [at, setAt] = useState(() => Date.now());
  const [now, setNow] = useState(() => Date.now());
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 15000);
    const mark = () => setAt(Date.now());
    window.addEventListener(REFRESH_EVENT, mark);
    return () => { clearInterval(t); window.removeEventListener(REFRESH_EVENT, mark); };
  }, []);
  const secs = Math.max(0, Math.round((now - at) / 1000));
  const ago = secs < 30 ? "just now" : secs < 3600 ? `${Math.round(secs / 60) || 1} min ago` : `${Math.round(secs / 3600)} h ago`;
  const click = () => {
    setBusy(true);
    refreshAll();
    setNow(Date.now());
    setTimeout(() => setBusy(false), 700);
  };
  return (
    <div className="refresh-bar">
      <span className="muted small">Updated {ago}</span>
      <button className="btn sm" onClick={click} disabled={busy} title="Load the latest data for this page">
        <span className={busy ? "spin" : ""} aria-hidden>↻</span> {busy ? "Refreshing…" : "Refresh"}
      </button>
      <Notifications />
    </div>
  );
}

const ROLE_LABEL = { owner: "Owner", admin: "Admin", viewer: "Viewer" };

function Shell({ me }: { me: Me }) {
  // The Assistant menu item appears only once an admin turns the assistant on in Settings.
  const { data: ai } = useApi<{ enabled: boolean }>("/assistant/settings");
  const nav = [...NAV.filter((n) => n.to !== "/assistant" || ai?.enabled), USERS_NAV, ACTIVITY_NAV, SETTINGS_NAV];
  return (
    <MeContext.Provider value={me}>
      <div className="shell">
        <aside className="sidebar">
          <Brand />
          <div className="org-name truncate" title={me.organization}>{me.organization}</div>
          <nav className="nav">
            {nav.map((n) => (
              <NavLink key={n.to} to={n.to} end={n.to === "/"}>{n.icon}{n.label}</NavLink>
            ))}
          </nav>
          <div className="spacer" />
          <div className="userbox">
            <div className="truncate" title={me.email}>{me.email}</div>
            <div>{ROLE_LABEL[me.role]} · v{me.version}</div>
            <button className="btn sm" onClick={logout}>Sign out</button>
          </div>
        </aside>
        <main className="main">
          <RefreshBar />
          <Routes>
            <Route path="/" element={<Overview />} />
            <Route path="/assistant" element={<Assistant />} />
            <Route path="/settings" element={<Settings />} />
            <Route path="/activity" element={<Activity />} />
            <Route path="/aws-activity" element={<AwsActivity />} />
            <Route path="/inventory" element={<Inventory />} />
            <Route path="/finops" element={<FinOps />} />
            <Route path="/billing" element={<Billing />} />
            <Route path="/risk" element={<Risk />} />
            <Route path="/identity" element={<Identity />} />
            <Route path="/audits" element={<IamAudit />} />
            <Route path="/audits/:id" element={<IamAudit />} />
            <Route path="/accounts" element={<Accounts />} />
            <Route path="/scans" element={<Scans />} />
            <Route path="/connections" element={<Connections />} />
            <Route path="/permissions" element={<Permissions />} />
            <Route path="/users" element={<Users />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </main>
        <ChatWidget isAdmin={me.is_admin} />
      </div>
    </MeContext.Provider>
  );
}
