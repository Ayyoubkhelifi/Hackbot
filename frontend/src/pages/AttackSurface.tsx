import { useState } from "react";
import { api } from "../api/client";

export function AttackSurface({ pid, setPid }: { pid: number; setPid: (n: number) => void }) {
  const [q, setQ] = useState("");
  const [rows, setRows] = useState<any[] | null>(null);
  const [url, setUrl] = useState("http://localhost:3000/api/orders/1");
  const [verdict, setVerdict] = useState<{ decision: string; rule: string } | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [note, setNote] = useState("");

  const search = async () => {
    try { setError(""); setLoading(true); setRows(await api.endpoints(pid, q)); }
    catch (e) { setError(String(e)); } finally { setLoading(false); }
  };
  const check = async () => {
    try { setError(""); setVerdict(await api.scopeCheck(pid, url)); }
    catch (e) { setError(String(e)); }
  };
  const loadDemo = async () => {
    try {
      setError(""); setNote(""); setLoading(true);
      const rules = await api.scopeRules(pid);
      const allow = rules.find((r: any) => r.rule_type === "allow");
      if (!allow) { setError("Add an allow rule first (Projects tab) — nothing is testable without one."); return; }
      const base = allow.pattern.replace(/\*$|\+$/, "").replace(/\/$/, "");
      const items = ["alice", "bob"].map((role) => ({
        url: `${base}/api/orders/1`, method: "GET", status: 200, source: "demo", role,
        request: "GET /api/orders/1 HTTP/1.1",
        response: "{\"id\":1,\"owner\":\"alice\"}",
      }));
      const r = await api.importTraffic(pid, items);
      setNote(`Loaded ${r.imported} observations (${r.blocked} blocked). Both roles saw alice's order — file it as IDOR.`);
      setRows(await api.endpoints(pid, q));
    } catch (e) { setError(String(e)); } finally { setLoading(false); }
  };

  return (
    <section>
      <p className="section-sub">Endpoints learned from imported traffic. IDs fold into <code className="mono">{`{id}`}</code> templates for dedup.</p>
      {error && <div className="alert error" role="alert">Error: {error}</div>}
      {note && <div className="alert ok" role="status">{note}</div>}
      <div className="card">
        <h3>Scope check</h3>
        <div className="row">
          <input className="mono" aria-label="url to check" value={url} onChange={(e) => setUrl(e.target.value)} size={44} />
          <button className="ghost" onClick={check}>Check</button>
          {verdict && <span className={`badge ${verdict.decision}`}>{verdict.decision} · {verdict.rule}</span>}
        </div>
      </div>
      <div className="card">
        <h3>Inventory</h3>
        <form className="row" onSubmit={(e) => { e.preventDefault(); search(); }}>
          <input aria-label="project id" type="number" value={pid} onChange={(e) => setPid(Number(e.target.value))} style={{ width: 80 }} />
          <input aria-label="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="/api/orders" />
          <button type="submit">Search</button>
          <button type="button" className="ghost" onClick={loadDemo}>Load demo traffic</button>
        </form>
        {loading && <div aria-busy="true"><div className="skeleton" /><div className="skeleton" /><div className="skeleton" /></div>}
        {!loading && rows !== null && (rows.length === 0 ? (
          <div className="empty">No endpoints match — import traffic first (CLI <code className="mono">import</code> or <code className="mono">POST /import</code>).</div>
        ) : (
          <table>
            <thead><tr><th>ID</th><th>Method</th><th>Path template</th></tr></thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id}>
                  <td className="mono muted">#{r.id}</td>
                  <td><span className={`badge method ${r.method.toLowerCase()}`}>{r.method}</span></td>
                  <td className="mono">{r.path_template}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ))}
      </div>
    </section>
  );
}
