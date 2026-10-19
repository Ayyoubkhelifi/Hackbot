import { useState } from "react";
import { api } from "../api/client";

export function Workspace({ pid, setPid }: { pid: number; setPid: (n: number) => void }) {
  const [ctx, setCtx] = useState<any>(null);
  const [audit, setAudit] = useState<any[] | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const load = async () => {
    try {
      setError(""); setLoading(true);
      setCtx(await api.context(pid));
      setAudit(await api.audit(pid));
    } catch (e) { setError(String(e)); } finally { setLoading(false); }
  };

  return (
    <section>
      <p className="section-sub">Resume any investigation without its chat history — structured memory, not transcript archaeology.</p>
      {error && <div className="alert error" role="alert">Error: {error}</div>}
      <div className="card">
        <form className="row" onSubmit={(e) => { e.preventDefault(); load(); }}>
          <input aria-label="project id" type="number" value={pid} onChange={(e) => setPid(Number(e.target.value))} style={{ width: 80 }} />
          <button type="submit">Resume context</button>
        </form>
        {loading && <div aria-busy="true"><div className="skeleton" style={{ height: 120 }} /></div>}
        {!loading && ctx === null && <div className="empty">Enter a project id to resume.</div>}
        {!loading && ctx !== null && (
          <div className="grid" style={{ marginBottom: 12 }}>
            <div className="proj-card">
              <div className="pid">project #{ctx.project.id}</div>
              <div className="pname">{ctx.project.name}</div>
              <span className={`badge st-${ctx.project.status}`}>{ctx.project.status}</span>
            </div>
            <div className="proj-card">
              <div className="pid">scope rules</div>
              <div className="pname">{ctx.scope_rules.length}</div>
              <span className="muted small">{ctx.scope_rules.map((r: any) => r.pattern).join(", ") || "none"}</span>
            </div>
            <div className="proj-card">
              <div className="pid">open hypotheses</div>
              <div className="pname">{ctx.open_hypotheses.length}</div>
              <span className="muted small">{ctx.uncertainty}</span>
            </div>
          </div>
        )}
      </div>
      {audit !== null && (
        <div className="card">
          <h3>Audit trail {audit.length > 0 && <span className="muted">({audit.length})</span>}</h3>
          {audit.length === 0 ? <div className="empty">No events yet — actions will appear here.</div> : (
            <ul className="timeline">
              {audit.map((a: any) => (
                <li key={a.id}>
                  <span className="t">{new Date(a.created_at).toLocaleString()}</span>
                  <strong>{a.actor}</strong> {a.action} → <span className="mono">{a.target}</span>{" "}
                  <span className={`badge st-${a.result}`}>{a.result}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </section>
  );
}
