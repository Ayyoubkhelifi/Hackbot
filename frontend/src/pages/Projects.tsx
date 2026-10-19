import { useEffect, useState } from "react";
import { api } from "../api/client";
import type { Project } from "../types";

export function Projects({ pid, setPid }: { pid: number; setPid: (n: number) => void }) {
  const [projects, setProjects] = useState<Project[]>([]);
  const [name, setName] = useState("juice-local");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState<number | null>(null);  const [rules, setRules] = useState<any[]>([]);
  const [pattern, setPattern] = useState("http://localhost:3000/*");
  const [ruleType, setRuleType] = useState("allow");

  const load = () => {
    setLoading(true);
    api.projects()
      .then(setProjects)
      .catch((e) => setError(String(e)))
      .finally(() => setLoading(false));
  };
  useEffect(() => { load(); }, []);

  const open = async (id: number) => {
    try { setError(""); setSelected(id); setPid(id); setRules(await api.scopeRules(id)); }
    catch (e) { setError(String(e)); }
  };
  const addRule = async () => {
    if (selected === null) return;
    try { setError(""); await api.addScopeRule(selected, pattern, ruleType); setRules(await api.scopeRules(selected)); }
    catch (e) { setError(String(e)); }
  };

  return (
    <section>
      <p className="section-sub">One project per authorized assessment. Step 1: create it. Step 2: click it and declare what you're allowed to test.</p>
      {error && <div className="alert error" role="alert">Error: {error}</div>}
      <div className="card">
        <h3>New project</h3>
        <form className="row" onSubmit={(e) => { e.preventDefault(); setError(""); api.createProject(name).then((p) => { setPid(p.id); load(); }).catch((er) => setError(String(er))); }}>
          <input aria-label="project name" value={name} onChange={(e) => setName(e.target.value)} placeholder="juice-local" />
          <button type="submit">Create</button>
        </form>
      </div>
      {loading ? (
        <div aria-busy="true"><div className="skeleton" style={{ height: 64 }} /><div className="skeleton" style={{ height: 64 }} /></div>
      ) : projects.length === 0 ? (
        <div className="empty">No projects yet. Create one above to start an investigation.</div>
      ) : (
        <div className="grid">
          {projects.map((p) => (
            <div className="proj-card" key={p.id} onClick={() => open(p.id)}
              style={{ cursor: "pointer", borderColor: selected === p.id ? "var(--accent)" : undefined }}>
              <div className="pid">#{p.id} — click to manage scope</div>
              <div className="pname">{p.name}</div>
              <span className={`badge st-${p.status}`}>{p.status}</span>
            </div>
          ))}
        </div>
      )}
      {selected !== null && (
        <div className="card">
          <h3>Scope rules — project #{selected}</h3>
          <p className="muted small">Only matching targets can be tested. Anything else is blocked, never warned. Excludes beat allows.</p>
          {rules.length === 0 ? <div className="empty">No rules yet — nothing can be tested until you add an allow rule.</div> : (
            <table>
              <thead><tr><th>Type</th><th>Pattern</th></tr></thead>
              <tbody>
                {rules.map((r: any) => (
                  <tr key={r.id}>
                    <td><span className={`badge ${r.rule_type === "allow" ? "allowed" : "st-blocked"}`}>{r.rule_type}</span></td>
                    <td className="mono">{r.pattern}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <div className="row" style={{ marginTop: 12, marginBottom: 0 }}>
            <select aria-label="rule type" value={ruleType} onChange={(e) => setRuleType(e.target.value)}>
              <option value="allow">allow</option>
              <option value="exclude">exclude</option>
            </select>
            <input className="mono" aria-label="rule pattern" value={pattern} onChange={(e) => setPattern(e.target.value)} size={36} />
            <button className="ghost" onClick={addRule}>Add rule</button>
          </div>
        </div>
      )}
    </section>
  );
}
