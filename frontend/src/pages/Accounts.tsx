import { useNavigate } from "react-router-dom";
import { Account, useApi } from "../api";
import { ErrorBox, Grade, Loading, money, num, timeAgo } from "../components/ui";

export default function Accounts() {
  const { data, error } = useApi<Account[]>("/accounts");
  const nav = useNavigate();
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const total = data.reduce((a, r) => a + r.mtd_cost, 0);
  return (
    <>
      <div className="page-head">
        <div>
          <h1>Accounts</h1>
          <p>{data.length} accounts discovered from AWS Organizations · {money(total)} month-to-date</p>
        </div>
      </div>
      <section className="card">
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr><th>Account</th><th>OU</th><th>Regions</th><th className="num">Resources</th><th className="num">Spend MTD</th><th className="num">Share</th><th className="num">Savings / mo</th><th>Risk</th><th>Last scan</th></tr>
            </thead>
            <tbody>
              {data.map((a) => (
                <tr key={a.id}>
                  <td><b>{a.name}</b><div className="muted mono small">{a.id}{a.email && ` · ${a.email}`}</div></td>
                  <td>{a.ou ?? "—"}</td>
                  <td>{a.regions?.length ?? "—"}</td>
                  <td className="num"><a href={`/inventory?account_id=${a.id}`} onClick={(e) => { e.preventDefault(); nav(`/inventory?account_id=${a.id}`); }}>{num(a.resources)}</a></td>
                  <td className="num">{money(a.mtd_cost)}</td>
                  <td className="num">{total ? `${((a.mtd_cost / total) * 100).toFixed(1)}%` : "—"}</td>
                  <td className="num">{money(a.savings_monthly)}</td>
                  <td><a href={`/risk?account_id=${a.id}`} onClick={(e) => { e.preventDefault(); nav(`/risk?account_id=${a.id}`); }}><Grade grade={a.risk_grade} score={a.risk_score} /></a></td>
                  <td className="muted">{timeAgo(a.last_scan_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}
