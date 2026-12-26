import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api, download, useApi } from "../api";
import { useMe } from "../App";
import { Drawer, ErrorBox, Kpi, Loading, num, timeAgo } from "../components/ui";
import { askReason } from "../components/ReasonDialog";

interface Port { port: string; protocol: string; service: string; source: string }
interface Tls { domain?: string | null; issuer?: string | null; managed_by: string; expires_at?: string | null; days_left?: number | null; state: string; auto_renew?: boolean; arn?: string }
interface Flag { id: string; level: "critical" | "high" | "medium" | "low"; label: string }
export interface Asset {
  key: string; source: "aws" | "manual"; name: string; asset_type: string; kind: string;
  resource_type?: string | null; resource_id?: string | null; account_id?: string | null; account_name?: string | null; region?: string | null;
  public_ips: string[]; fqdns: string[]; endpoints: string[]; ports: Port[]; technology?: string | null;
  patch: { status: string; text: string }; tls: Tls[]; hosting?: string | null; status?: string | null;
  purpose?: string | null; owner?: string | null; support_team?: string | null; criticality?: string | null; lifecycle?: string | null; notes?: string | null;
  field_sources: Record<string, string | null>; flags: Flag[]; last_seen?: string | null; updated_by?: string | null; updated_at?: string | null;
  allowed_cidrs?: string[];
}
interface ExposureResponse {
  summary: { total: number; public_ips: number; fqdns: number; risky_ports: number; certs_expiring: number; patches_missing: number;
    missing_owner: number; missing_criticality: number; outside_aws: number; by_type: Record<string, number>; by_criticality: Record<string, number> };
  total: number; items: Asset[];
  options: { asset_types: string[]; criticality: string[]; lifecycle: string[] };
}

const FLAG_FILTERS = [
  { value: "any", label: "Any critical/high issue" },
  { value: "admin_port", label: "Admin port open (SSH/RDP/…)" },
  { value: "data_port", label: "Database port open" },
  { value: "all_ports", label: "All ports open" },
  { value: "cert_expiring", label: "Certificate expiring ≤30 days" },
  { value: "cert_expired", label: "Certificate expired" },
  { value: "patches", label: "Patches missing" },
  { value: "no_owner", label: "No owner" },
  { value: "no_criticality", label: "No criticality" },
];

function CritBadge({ value }: { value?: string | null }) {
  if (!value) return <span className="muted">Not set</span>;
  const sev = { Critical: "critical", High: "high", Medium: "medium", Low: "low" }[value] ?? "info";
  return <span className={`sev ${sev}`}><i />{value}</span>;
}

function portText(p: Port) {
  return `${p.port}/${p.protocol}${p.service ? ` ${p.service}` : ""}`;
}

function TlsCell({ tls }: { tls: Tls[] }) {
  if (!tls.length) return <span className="muted">—</span>;
  const worst = [...tls].sort((a, b) => (a.days_left ?? 99999) - (b.days_left ?? 99999))[0];
  if (worst.state === "aws-managed") return <span className="muted">AWS-managed</span>;
  if (!worst.expires_at) return <span className="muted">Unknown</span>;
  const cls = worst.state === "expired" ? "flag-critical" : worst.state === "expiring" ? "flag-high" : "";
  return <span className={cls}>{worst.expires_at.slice(0, 10)}<div className="muted small">{worst.days_left! < 0 ? `expired ${-worst.days_left!}d ago` : `${worst.days_left} days`}</div></span>;
}

function PatchCell({ patch }: { patch: Asset["patch"] }) {
  const cls = patch.status === "missing" ? "flag-high" : patch.status === "ok" ? "flag-ok" : "muted";
  return <span className={cls}>{patch.text}</span>;
}

export default function ExternalAssets() {
  const me = useMe();
  const [params, setParams] = useSearchParams();
  const get = (k: string) => params.get(k) ?? "";
  const set = (k: string, v: string) => {
    const p = new URLSearchParams(params);
    v ? p.set(k, v) : p.delete(k);
    setParams(p, { replace: true });
  };
  const query = { q: get("q"), asset_type: get("asset_type"), criticality: get("criticality"), flag: get("flag"), account_id: get("account_id") };
  const { data, error, loading, reload } = useApi<ExposureResponse>("/exposure", query);
  const [search, setSearch] = useState(get("q"));
  const [selected, setSelected] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const [exporting, setExporting] = useState(false);
  const canEdit = !!me?.is_admin;
  const s = data?.summary;
  const accounts = Array.from(new Map((data?.items ?? []).filter((a) => a.account_id).map((a) => [a.account_id!, a.account_name ?? a.account_id!])).entries());

  const exportCsv = async () => {
    setExporting(true);
    try {
      await download("/exposure/export.csv", query, `munshi-internet-facing-assets-${new Date().toISOString().slice(0, 10)}.csv`);
    } finally {
      setExporting(false);
    }
  };
  const selectedAsset = data?.items.find((a) => a.key === selected) ?? null;

  return (
    <>
      <div className="page-head">
        <div>
          <p style={{ marginTop: 0 }}>Everything reachable from the internet: public IPs, DNS names, load balancers, APIs, CDNs, public databases and buckets, plus systems added by hand.</p>
        </div>
        <div style={{ display: "flex", gap: 8 }}>
          {canEdit && <button className="btn" onClick={() => setAdding(true)}>Add asset manually</button>}
          <button className="btn primary" onClick={exportCsv} disabled={exporting}>{exporting ? "Exporting…" : "Export CSV"}</button>
        </div>
      </div>

      {s && (
        <div className="grid kpis">
          <Kpi onClick={() => set("flag", "")} title="Show all internet-facing assets" label="Internet-facing assets" value={num(s.total)} hint={`${num(s.public_ips)} public IPs · ${num(s.fqdns)} DNS names`} />
          <Kpi onClick={() => set("flag", get("flag") === "any" ? "" : "any")} active={get("flag") === "any"} label="Risky open ports" value={num(s.risky_ports)} hint="SSH, RDP, databases or all ports" />
          <Kpi onClick={() => set("flag", get("flag") === "cert_expiring" ? "" : "cert_expiring")} active={get("flag") === "cert_expiring"} label="Certificates ≤30 days" value={num(s.certs_expiring)} hint="Expiring or expired" />
          <Kpi onClick={() => set("flag", get("flag") === "patches" ? "" : "patches")} active={get("flag") === "patches"} label="Patches missing" value={num(s.patches_missing)} hint="From SSM Patch Manager" />
          <Kpi onClick={() => set("flag", get("flag") === "no_owner" ? "" : "no_owner")} active={get("flag") === "no_owner"} label="Missing owner / criticality" value={`${num(s.missing_owner)} / ${num(s.missing_criticality)}`} hint="Set as tags or edit here" />
          <Kpi label="Outside connected AWS" value={num(s.outside_aws)} hint="DNS targets and manual assets" />
        </div>
      )}

      <div className="filters">
        <form onSubmit={(e) => { e.preventDefault(); set("q", search); }} style={{ display: "contents" }}>
          <input type="search" placeholder="Search name, IP, domain, owner" value={search} onChange={(e) => setSearch(e.target.value)} onBlur={() => set("q", search)} />
        </form>
        <select value={query.asset_type} onChange={(e) => set("asset_type", e.target.value)} aria-label="Asset type">
          <option value="">All asset types</option>
          {data?.options.asset_types.map((t) => <option key={t} value={t}>{t}{s?.by_type[t] ? ` (${s.by_type[t]})` : ""}</option>)}
        </select>
        <select value={query.criticality} onChange={(e) => set("criticality", e.target.value)} aria-label="Criticality">
          <option value="">All criticality</option>
          {[...(data?.options.criticality ?? []), "Not set"].map((c) => <option key={c} value={c}>{c}{s?.by_criticality[c] ? ` (${s.by_criticality[c]})` : ""}</option>)}
        </select>
        <select value={query.account_id} onChange={(e) => set("account_id", e.target.value)} aria-label="Account">
          <option value="">All accounts</option>
          {accounts.map(([id, name]) => <option key={id} value={id}>{name}</option>)}
        </select>
        <select value={query.flag} onChange={(e) => set("flag", e.target.value)} aria-label="Issues">
          <option value="">All assets</option>
          {FLAG_FILTERS.map((f) => <option key={f.value} value={f.value}>{f.label}</option>)}
        </select>
      </div>

      <ErrorBox error={error} />
      <section className="card">
        {!data && loading ? <Loading /> : (
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr><th>Asset</th><th>Public IP / domain</th><th>Type</th><th>Exposed ports</th><th>Criticality</th><th>Owner</th><th>Patch status</th><th>TLS expiry</th><th>Status</th></tr>
              </thead>
              <tbody>
                {data?.items.map((a) => (
                  <tr key={a.key} className="click" onClick={() => setSelected(a.key)}>
                    <td>
                      <div className="truncate" style={{ maxWidth: 240 }}><b>{a.name}</b></div>
                      <div className="muted small truncate" style={{ maxWidth: 240 }}>{a.account_name ?? (a.source === "manual" ? "Added manually" : "")}{a.region && a.region !== "global" ? ` · ${a.region}` : ""}</div>
                      {a.flags.some((f) => f.level === "critical" || f.level === "high") && (
                        <div className="small flag-high truncate" style={{ maxWidth: 240 }}>⚠ {a.flags.find((f) => f.level === "critical" || f.level === "high")!.label}</div>
                      )}
                    </td>
                    <td className="mono small">
                      {a.public_ips.slice(0, 2).map((ip) => <div key={ip}>{ip}</div>)}
                      {(a.fqdns.length ? a.fqdns : a.endpoints).slice(0, 2).map((h) => <div key={h} className="truncate" style={{ maxWidth: 260 }}>{h}</div>)}
                      {a.public_ips.length + (a.fqdns.length || a.endpoints.length) > 4 && <div className="muted">+ more</div>}
                    </td>
                    <td><div>{a.asset_type}</div><div className="muted small">{a.kind}</div></td>
                    <td className="small">
                      {a.ports.length === 0 ? <span className="muted">none open</span> : a.ports.slice(0, 3).map((p) => <div key={p.port + p.protocol} className="mono">{portText(p)}</div>)}
                      {a.ports.length > 3 && <div className="muted">+{a.ports.length - 3} more</div>}
                    </td>
                    <td><CritBadge value={a.criticality} /></td>
                    <td className="small">{a.owner ?? <span className="muted">—</span>}{a.support_team && <div className="muted">{a.support_team}</div>}</td>
                    <td className="small" style={{ maxWidth: 200 }}><PatchCell patch={a.patch} /></td>
                    <td className="small"><TlsCell tls={a.tls} /></td>
                    <td className="small">{a.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {data && data.items.length === 0 && <div className="empty">No internet-facing assets match these filters.</div>}
          </div>
        )}
      </section>
      <p className="muted small">
        Business fields come from tags (Owner, SupportTeam/Team, Purpose/Application, Criticality/Tier, Lifecycle) unless edited here.
        Systems outside the connected AWS accounts (on-premises firewalls, VPNs, colo servers) are not discoverable: add them manually.
        Patch status needs the SSM agent on EC2 instances.
      </p>

      {selectedAsset && <AssetDrawer asset={selectedAsset} options={data!.options} canEdit={canEdit} onClose={() => setSelected(null)} onSaved={reload} />}
      {adding && data && <AddAssetDrawer options={data.options} onClose={() => setAdding(false)} onSaved={(key) => { setAdding(false); reload(); setSelected(key); }} />}
    </>
  );
}

function source(a: Asset, field: string) {
  const src = a.field_sources[field];
  if (!src) return null;
  return <span className="muted small"> · {src === "manual" ? "edited in Munshi" : `from ${src.replace("tag:", "tag ")}`}</span>;
}

function AssetDrawer({ asset: a, options, canEdit, onClose, onSaved }: {
  asset: Asset; options: ExposureResponse["options"]; canEdit: boolean; onClose: () => void; onSaved: () => void;
}) {
  const [editing, setEditing] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const remove = async () => {
    const reason = await askReason({ title: `Remove ${a.name} from the inventory?`, danger: true, confirmLabel: "Remove" });
    if (reason === null) return;
    try {
      await api(`/exposure/assets/${encodeURIComponent(a.key.replace(/^manual:/, ""))}`, { method: "DELETE", reason });
      onClose();
      onSaved();
    } catch (e) {
      setErr((e as Error).message);
    }
  };
  return (
    <Drawer onClose={onClose}>
      <span className="pill">{a.asset_type} · {a.kind}</span>
      <h3 style={{ marginTop: 8 }}>{a.name}</h3>
      <ErrorBox error={err} />
      {a.flags.length > 0 && (
        <ul className="flag-list">
          {a.flags.map((f, i) => <li key={i} className={`flag-${f.level}`}>{f.label}</li>)}
        </ul>
      )}
      {editing ? (
        <AssetForm asset={a} options={options} onCancel={() => setEditing(false)} onSaved={() => { setEditing(false); onSaved(); }} />
      ) : (
        <>
          <h4>Business context {canEdit && <button className="btn sm" style={{ marginLeft: 8 }} onClick={() => setEditing(true)}>Edit</button>}</h4>
          <dl className="kv">
            <dt>Business purpose</dt><dd>{a.purpose ?? <span className="muted">Not recorded</span>}{source(a, "purpose")}</dd>
            <dt>Business / system owner</dt><dd>{a.owner ?? <span className="muted">Not recorded</span>}{source(a, "owner")}</dd>
            <dt>Support team / vendor</dt><dd>{a.support_team ?? <span className="muted">Not recorded</span>}{source(a, "support_team")}</dd>
            <dt>Criticality</dt><dd><CritBadge value={a.criticality} />{source(a, "criticality")}</dd>
            <dt>Current status</dt><dd>{a.status}{source(a, "lifecycle")}</dd>
            {a.notes && (<><dt>Notes</dt><dd style={{ whiteSpace: "pre-wrap" }}>{a.notes}</dd></>)}
            {a.updated_by && (<><dt>Last edited</dt><dd>{a.updated_by} · {timeAgo(a.updated_at)}</dd></>)}
          </dl>
        </>
      )}
      <h4>Exposure</h4>
      <dl className="kv">
        <dt>Public IP address</dt><dd className="mono">{a.public_ips.join(", ") || "—"}</dd>
        <dt>Domain / FQDN</dt><dd className="mono">{a.fqdns.join(", ") || "—"}</dd>
        {a.endpoints.length > 0 && (<><dt>AWS endpoint</dt><dd className="mono">{a.endpoints.join(", ")}</dd></>)}
        <dt>Ports / services</dt><dd>{a.ports.length ? a.ports.map((p) => <div key={p.port + p.protocol} className="mono">{portText(p)} <span className="muted">({p.source})</span></div>) : "None open to 0.0.0.0/0"}</dd>
        {a.allowed_cidrs && (<><dt>Allowed sources</dt><dd className="mono">{a.allowed_cidrs.join(", ")}</dd></>)}
        <dt>OS / platform</dt><dd>{a.technology ?? "—"}</dd>
        <dt>Patch / update status</dt><dd><PatchCell patch={a.patch} /></dd>
        <dt>Hosting</dt><dd>{a.hosting ?? "—"}</dd>
      </dl>
      <h4>SSL/TLS certificates</h4>
      {a.tls.length === 0 ? <p className="muted">None recorded.</p> : (
        <table className="data">
          <thead><tr><th>Domain</th><th>Issuer</th><th>Expires</th><th>Renewal</th></tr></thead>
          <tbody>
            {a.tls.map((t, i) => (
              <tr key={i}>
                <td className="mono small">{t.domain ?? "—"}</td>
                <td className="small">{t.issuer ?? t.managed_by}</td>
                <td className="small"><TlsCell tls={[t]} /></td>
                <td className="small">{t.state === "aws-managed" ? "AWS" : t.auto_renew ? "ACM auto-renew" : t.managed_by === "ACM" ? "Manual (imported)" : "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {a.source === "aws" && (
        <dl className="kv">
          <dt>Account</dt><dd>{a.account_name} <span className="mono muted">{a.account_id}</span></dd>
          <dt>Resource</dt><dd className="mono">{a.resource_type} · {a.resource_id}</dd>
          <dt>Last seen</dt><dd>{timeAgo(a.last_seen)}</dd>
        </dl>
      )}
      {a.source === "manual" && canEdit && <button className="btn" style={{ marginTop: 16 }} onClick={remove}>Remove this asset</button>}
    </Drawer>
  );
}

type FormState = Record<string, string>;

function AssetForm({ asset, options, onCancel, onSaved }: {
  asset: Asset | null; options: ExposureResponse["options"]; onCancel: () => void; onSaved: (key: string) => void;
}) {
  const manual = !asset || asset.source === "manual";
  const fromEdit = (f: string, v?: string | null) => (asset?.field_sources[f] === "manual" || manual ? v ?? "" : "");
  const [form, setForm] = useState<FormState>({
    purpose: fromEdit("purpose", asset?.purpose), owner: fromEdit("owner", asset?.owner), support_team: fromEdit("support_team", asset?.support_team),
    criticality: fromEdit("criticality", asset?.criticality), lifecycle: fromEdit("lifecycle", asset?.lifecycle ?? (manual ? asset?.status : "")),
    notes: asset?.notes ?? "",
    ...(manual ? {
      name: asset?.name ?? "", asset_type: asset?.asset_type ?? "Network/security device", kind: asset?.kind === "Added manually" ? "" : asset?.kind ?? "",
      public_ips: asset?.public_ips.join(", ") ?? "", fqdns: asset?.fqdns.join(", ") ?? "",
      ports: asset?.ports.map((p) => `${p.port}/${p.protocol}`).join(", ") ?? "", technology: asset?.technology ?? "", hosting: asset?.hosting ?? "",
      patch_status: asset && asset.patch.status === "manual" ? asset.patch.text : "", tls_expiry: asset?.tls[0]?.expires_at?.slice(0, 10) ?? "",
    } : {}),
  });
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const set = (k: string, v: string) => setForm((f) => ({ ...f, [k]: v }));
  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      if (asset) {
        await api("/exposure/assets", { method: "PUT", body: JSON.stringify({ key: asset.key, ...form }) });
        onSaved(asset.key);
      } else {
        const res = await api<{ key: string }>("/exposure/assets", { method: "POST", body: JSON.stringify(form) });
        onSaved(res.key);
      }
    } catch (e2) {
      setErr((e2 as Error).message);
    } finally {
      setBusy(false);
    }
  };
  const text = (k: string, label: string, placeholder = "", hint?: string) => (
    <label className="small form-label">{label}
      <input className="form-field" value={form[k] ?? ""} placeholder={placeholder} onChange={(e) => set(k, e.target.value)} />
      {hint && <span className="muted">{hint}</span>}
    </label>
  );
  const inherited = (f: string, v?: string | null) => (!manual && !form[f] && v ? `From tags: ${v}` : "");
  return (
    <form onSubmit={save} className="grid" style={{ gap: 10, margin: "12px 0" }}>
      <ErrorBox error={err} />
      {manual && (
        <>
          {text("name", "Hostname / asset name *", "e.g. HQ edge firewall")}
          <div className="grid cols-2" style={{ gap: 10 }}>
            <label className="small form-label">Asset type
              <select className="form-field" value={form.asset_type} onChange={(e) => set("asset_type", e.target.value)}>
                {options.asset_types.map((t) => <option key={t}>{t}</option>)}
              </select>
            </label>
            {text("kind", "Kind", "e.g. Firewall / VPN gateway")}
          </div>
          {text("public_ips", "Public IP address(es)", "203.0.113.10, 203.0.113.11")}
          {text("fqdns", "Domain / FQDN", "vpn.example.com")}
          {text("ports", "Internet-exposed ports", "443/tcp, 500/udp")}
          {text("technology", "OS / platform / technology", "FortiOS 7.2.8")}
          {text("hosting", "Hosting location / environment", "On-premises · Mumbai DC")}
          <div className="grid cols-2" style={{ gap: 10 }}>
            {text("patch_status", "Patch / update status", "Up to date as of 2026-12-01")}
            <label className="small form-label">TLS certificate expiry
              <input className="form-field" type="date" value={form.tls_expiry} onChange={(e) => set("tls_expiry", e.target.value)} />
            </label>
          </div>
        </>
      )}
      {text("purpose", "Business purpose / service", "", inherited("purpose", asset?.purpose))}
      <div className="grid cols-2" style={{ gap: 10 }}>
        {text("owner", "Business / system owner", "", inherited("owner", asset?.owner))}
        {text("support_team", "Support team / vendor", "", inherited("support_team", asset?.support_team))}
      </div>
      <div className="grid cols-2" style={{ gap: 10 }}>
        <label className="small form-label">Criticality
          <select className="form-field" value={form.criticality} onChange={(e) => set("criticality", e.target.value)}>
            <option value="">{inherited("criticality", asset?.criticality) || "Not set"}</option>
            {options.criticality.map((c) => <option key={c}>{c}</option>)}
          </select>
        </label>
        <label className="small form-label">Current status
          <select className="form-field" value={form.lifecycle} onChange={(e) => set("lifecycle", e.target.value)}>
            <option value="">{manual ? "Active" : `Automatic (${asset?.status})`}</option>
            {options.lifecycle.map((c) => <option key={c}>{c}</option>)}
          </select>
        </label>
      </div>
      <label className="small form-label">Notes
        <textarea className="form-field" rows={3} value={form.notes} onChange={(e) => set("notes", e.target.value)} />
      </label>
      {!manual && <p className="muted small" style={{ margin: 0 }}>Leave a field empty to use the resource's tags. Edits here take priority over tags and survive rescans.</p>}
      <div style={{ display: "flex", gap: 8 }}>
        <button className="btn primary" disabled={busy}>{busy ? "Saving…" : "Save"}</button>
        <button type="button" className="btn" onClick={onCancel}>Cancel</button>
      </div>
    </form>
  );
}

function AddAssetDrawer({ options, onClose, onSaved }: { options: ExposureResponse["options"]; onClose: () => void; onSaved: (key: string) => void }) {
  return (
    <Drawer onClose={onClose}>
      <h3>Add an internet-facing asset</h3>
      <p className="muted small">For systems Munshi cannot scan: on-premises firewalls and VPNs, data-center servers, third-party hosted apps. Public IPs and domains you enter are matched to your Route 53 records.</p>
      <AssetForm asset={null} options={options} onCancel={onClose} onSaved={onSaved} />
    </Drawer>
  );
}
