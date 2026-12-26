import { Fragment, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { download, Finding, Page, Resource, useApi } from "../api";
import { Drawer, ErrorBox, Loading, money, Pager, SeverityBadge, shortType, Tabs, timeAgo } from "../components/ui";
import ExternalAssets from "./ExternalAssets";

interface Facets {
  resource_type: { value: string; count: number }[];
  region: { value: string; count: number }[];
  account_id: { value: string; count: number; label: string }[];
}

type View = "all" | "external";

export default function Inventory() {
  const [params, setParams] = useSearchParams();
  const view: View = params.get("view") === "external" ? "external" : "all";
  // Each view has its own filters: switching starts clean.
  const switchView = (v: View) => setParams(v === "external" ? { view: v } : {}, { replace: true });
  return (
    <>
      <div className="page-head" style={{ marginBottom: 12 }}>
        <div>
          <h1>Inventory</h1>
        </div>
        <Tabs<View> value={view} onChange={switchView}
          options={[{ value: "all", label: "All resources" }, { value: "external", label: "Internet-facing" }]} />
      </div>
      {view === "external" ? <ExternalAssets /> : <AllResources />}
    </>
  );
}

function AllResources() {
  const [params, setParams] = useSearchParams();
  const get = (k: string) => params.get(k) ?? "";
  const set = (k: string, v: string) => {
    const p = new URLSearchParams(params);
    v ? p.set(k, v) : p.delete(k);
    if (k !== "page") p.delete("page");
    setParams(p, { replace: true });
  };
  const page = Number(get("page") || 1);
  const query = {
    account_id: get("account_id"), region: get("region"), resource_type: get("resource_type"),
    status: get("status") || "active", q: get("q"), tag: get("tag"), sort: get("sort") || "-monthly_cost",
  };
  const { data: facets } = useApi<Facets>("/inventory/facets");
  const { data, error, loading } = useApi<Page<Resource>>("/inventory", { ...query, page, page_size: 50 });
  const [selected, setSelected] = useState<string | null>(null);
  const [search, setSearch] = useState(get("q"));
  const [exporting, setExporting] = useState(false);

  const exportCsv = async () => {
    setExporting(true);
    try {
      await download("/inventory/export.csv", query, `munshi-inventory-${new Date().toISOString().slice(0, 10)}.csv`);
    } finally {
      setExporting(false);
    }
  };
  const accountName = (id: string) => facets?.account_id.find((a) => a.value === id)?.label ?? id;

  return (
    <>
      <div className="page-head">
        <div>
          <p style={{ marginTop: 0 }}>Every resource across every account and region, refreshed on each scan.</p>
        </div>
        <button className="btn" onClick={exportCsv} disabled={exporting}>{exporting ? "Exporting…" : "Export CSV"}</button>
      </div>

      <div className="filters">
        <form onSubmit={(e) => { e.preventDefault(); set("q", search); }} style={{ display: "contents" }}>
          <input type="search" placeholder="Search name, ID or ARN" value={search} onChange={(e) => setSearch(e.target.value)} onBlur={() => set("q", search)} />
        </form>
        <select value={get("account_id")} onChange={(e) => set("account_id", e.target.value)} aria-label="Account">
          <option value="">All accounts</option>
          {facets?.account_id.map((a) => <option key={a.value} value={a.value}>{a.label} ({a.count})</option>)}
        </select>
        <select value={get("resource_type")} onChange={(e) => set("resource_type", e.target.value)} aria-label="Type">
          <option value="">All types</option>
          {facets?.resource_type.map((t) => <option key={t.value} value={t.value}>{shortType(t.value)} ({t.count})</option>)}
        </select>
        <select value={get("region")} onChange={(e) => set("region", e.target.value)} aria-label="Region">
          <option value="">All regions</option>
          {facets?.region.map((r) => <option key={r.value} value={r.value}>{r.value} ({r.count})</option>)}
        </select>
        <input placeholder="Tag (Key or Key=Value)" defaultValue={get("tag")} onBlur={(e) => set("tag", e.target.value)} onKeyDown={(e) => e.key === "Enter" && set("tag", (e.target as HTMLInputElement).value)} />
        <select value={query.status} onChange={(e) => set("status", e.target.value)} aria-label="Status">
          <option value="active">Active</option>
          <option value="deleted">Deleted</option>
          <option value="all">All</option>
        </select>
        <select value={query.sort} onChange={(e) => set("sort", e.target.value)} aria-label="Sort">
          <option value="-monthly_cost">Sort: est. cost</option>
          <option value="resource_type">Sort: type</option>
          <option value="name">Sort: name</option>
          <option value="-created_at">Sort: newest</option>
        </select>
      </div>

      <ErrorBox error={error} />
      <section className="card">
        {!data && loading ? <Loading /> : (
          <>
            <div className="table-wrap">
              <table className="data">
                <thead>
                  <tr><th>Name</th><th>Type</th><th>Account</th><th>Region</th><th>State</th><th className="num">Est. $/mo</th><th>Owner</th><th>Last seen</th></tr>
                </thead>
                <tbody>
                  {data?.items.map((r) => (
                    <tr key={r.id} className="click" onClick={() => setSelected(r.id)}>
                      <td><div className="truncate"><b>{r.name}</b></div>{r.resource_id !== r.name && <div className="muted mono truncate">{r.resource_id}</div>}</td>
                      <td><span className="pill">{shortType(r.resource_type)}</span></td>
                      <td>{accountName(r.account_id)}</td>
                      <td>{r.region}</td>
                      <td>{r.status === "deleted" ? <span className="muted">deleted</span> : r.state ?? "—"}</td>
                      <td className="num">{r.monthly_cost === null || r.monthly_cost === undefined ? "—" : money(r.monthly_cost, 2)}</td>
                      <td>{r.tags?.Owner ?? <span className="muted">untagged</span>}</td>
                      <td className="muted">{timeAgo(r.last_seen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {data && data.items.length === 0 && <div className="empty">No resources match these filters.</div>}
            </div>
            {data && <Pager page={page} pageSize={data.page_size} total={data.total} onPage={(p) => set("page", String(p))} />}
          </>
        )}
      </section>
      {selected && <ResourceDrawer id={selected} onClose={() => setSelected(null)} accountName={accountName} />}
    </>
  );
}

function ResourceDrawer({ id, onClose, accountName }: { id: string; onClose: () => void; accountName: (id: string) => string }) {
  const { data, error } = useApi<{ resource: Resource; findings: Finding[] }>(`/inventory/${encodeURIComponent(id)}`);
  const r = data?.resource;
  return (
    <Drawer onClose={onClose}>
      <ErrorBox error={error} />
      {!r ? <Loading /> : (
        <>
          <span className="pill">{shortType(r.resource_type)}</span>
          <h3 style={{ marginTop: 8 }}>{r.name}</h3>
          <dl className="kv">
            <dt>Resource ID</dt><dd className="mono">{r.resource_id}</dd>
            {r.arn && (<><dt>ARN</dt><dd className="mono">{r.arn}</dd></>)}
            <dt>Account</dt><dd>{accountName(r.account_id)} <span className="mono muted">{r.account_id}</span></dd>
            <dt>Region</dt><dd>{r.region}</dd>
            <dt>State</dt><dd>{r.state ?? "—"} {r.status === "deleted" && <span className="pill">deleted</span>}</dd>
            <dt>Est. monthly cost</dt><dd>{r.monthly_cost === null || r.monthly_cost === undefined ? "—" : `${money(r.monthly_cost, 2)} (list-price estimate)`}</dd>
            <dt>Created</dt><dd>{r.created_at ? new Date(r.created_at).toLocaleString() : "—"}</dd>
            <dt>First / last seen</dt><dd>{timeAgo(r.first_seen)} / {timeAgo(r.last_seen)}</dd>
          </dl>
          <h4>Findings ({data!.findings.length})</h4>
          {data!.findings.length === 0 ? <p className="muted">No findings.</p> : (
            <table className="data">
              <tbody>
                {data!.findings.map((f) => (
                  <tr key={f.id}>
                    <td><SeverityBadge severity={f.severity} /></td>
                    <td><b>{f.title}</b><div className="muted small">{f.details}</div><div className="small">{f.remediation}</div></td>
                    <td><span className="pill">{f.status}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <h4>Tags</h4>
          {Object.keys(r.tags ?? {}).length === 0 ? <p className="muted">No tags.</p> : (
            <dl className="kv">{Object.entries(r.tags).map(([k, v]) => (<Fragment key={k}><dt>{k}</dt><dd>{v}</dd></Fragment>))}</dl>
          )}
          <h4>Configuration</h4>
          <pre className="json">{JSON.stringify(r.config, null, 2)}</pre>
        </>
      )}
    </Drawer>
  );
}
