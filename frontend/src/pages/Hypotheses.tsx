import { useState } from "react";
import { api } from "../api/client";

const NEXT: Record<string, string[]> = {
  observed: ["hypothesis", "rejected"],
  hypothesis: ["needs-evidence", "rejected"],
  "needs-evidence": ["testing", "inconclusive", "rejected"],
  testing: ["confirmed", "rejected", "inconclusive"],
  confirmed: ["report-drafted", "rejected"],
  rejected: ["hypothesis"],
  inconclusive: ["testing", "hypothesis"],
  "report-drafted": ["reviewed"],
  reviewed: ["closed"],
  closed: [],
};

const HUMAN_GATED = new Set(["confirmed", "reviewed", "closed"]);

export function Hypotheses({ pid, setPid }: { pid: number; setPid: (n: number) => void }) {
  const [status, setStatus] = useState("");
  const [rows, setRows] = useState<any[] | null>(null);
  const [title, setTitle] = useState("Possible IDOR on /api/orders/{id}");
  const [kind, setKind] = useState("request-a");
  const [ref, setRef] = useState("");
  const [report, setReport] = useState("");
  const [reportId, setReportId] = useState<number | null>(null);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [loading, setLoading] = useState(false);

  const load = async () => {
    try { setError(""); setLoading(true); setRows(await api.hypotheses(pid, status)); }
    catch (e) { setError(String(e)); } finally { setLoading(false); }
  };
  const create = async () => {
    try { await api.createHypothesis(pid, { title, category: "manual" }); setNote("Filed as hypothesis — it can never auto-confirm."); load(); }
    catch (e) { setError(String(e)); }
  };
  const move = async (hid: number, to: string) => {
    try {
      setError(""); setNote("");
      if (HUMAN_GATED.has(to) && !confirm(`Move to "${to}"? This records YOU as the human reviewer.`)) return;
      const h = await api.transition(hid, to, HUMAN_GATED.has(to), "dashboard review");
      setNote(`Hypothesis #${hid} → ${h.status}.`);
      load();
    } catch (e) { setError(`Transition blocked: ${e}`); }
  };
  const attach = async (hid: number) => {
    try { await api.attachEvidence(hid, kind, ref); setNote("Evidence attached (redacted server-side)."); setRef(""); }
    catch (e) { setError(String(e)); }
  };
  const showReport = async (hid: number) => {
    try { setReport((await api.report(hid)).markdown); setReportId(hid); }
    catch (e) { setError(String(e)); }
  };

  return (
    <section>
      <p className="section-sub">Suspicion first, proof second. Only legal transitions are offered; blocked moves explain why.</p>
      {error && <div className="alert error" role="alert">{error}</div>}
      {note && <div className="alert ok" role="status">{note}</div>}
      <div className="card">
        <h3>File a hypothesis</h3>
        <div className="row">
          <input aria-label="hypothesis title" value={title} onChange={(e) => setTitle(e.target.value)} size={46} />
          <button onClick={create}>File</button>
        </div>
      </div>
      <div className="card">
        <h3>Track</h3>
        <form className="row" onSubmit={(e) => { e.preventDefault(); load(); }}>
          <input aria-label="project id" type="number" value={pid} onChange={(e) => setPid(Number(e.target.value))} style={{ width: 80 }} />
          <select aria-label="status filter" value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">all statuses</option>
            {Object.keys(NEXT).map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
          <button type="submit">Load</button>
        </form>
        {loading && <div aria-busy="true"><div className="skeleton" style={{ height: 90 }} /><div className="skeleton" style={{ height: 90 }} /></div>}
        {!loading && rows !== null && (rows.length === 0 ? (
          <div className="empty">Nothing here. File a hypothesis above, or clear the status filter.</div>
        ) : (
          <ul className="hyp-list">
            {rows.map((h) => (
              <li className="hyp" key={h.id}>
                <div className="hyp-head">
                  <span className="muted mono small">#{h.id}</span>
                  <span className="hyp-title">{h.title}</span>
                  <span className={`badge st-${h.status}`}>{h.status}</span>
                </div>
                <div className="hyp-actions">
                  {(NEXT[h.status] ?? []).map((to) => (
                    <button className="ghost small" key={to} onClick={() => move(h.id, to)}>→ {to}</button>
                  ))}
                  <button className="ghost small" onClick={() => showReport(h.id)}>Report</button>
                </div>
                <div className="ev-form">
                  <input aria-label="evidence kind" value={kind} onChange={(e) => setKind(e.target.value)} size={12} />
                  <input aria-label="evidence excerpt" value={ref} onChange={(e) => setRef(e.target.value)} size={38} placeholder="sanitized excerpt — secrets auto-redacted" />
                  <button className="ghost small" onClick={() => attach(h.id)}>Attach</button>
                </div>
              </li>
            ))}
          </ul>
        ))}
      </div>
      {report && (
        <div className="card">
          <h3>Report draft — hypothesis #{reportId}</h3>
          <pre className="dump report">{report}</pre>
        </div>
      )}
    </section>
  );
}
