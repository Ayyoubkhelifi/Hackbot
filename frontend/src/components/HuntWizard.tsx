import { useEffect, useState } from "react";
import { api } from "../api/client";

function allowPatternFor(target: string): string {
  try {
    const u = new URL(target.trim());
    return `${u.protocol}//${u.host}/*`;
  } catch {
    const t = target.trim().replace(/\/?$/, "");
    return t.endsWith("/*") ? t : `${t}/*`;
  }
}

function autoName(target: string): string {
  try {
    const u = new URL(target.trim());
    return `hunt-${u.hostname.replace(/\./g, "-")}${u.port ? `-${u.port}` : ""}`;
  } catch {
    return `hunt-${Date.now().toString(36)}`;
  }
}

export function HuntWizard({ onDone }: { onDone: (pid: number) => void }) {
  const [projects, setProjects] = useState<any[]>([]);
  const [target, setTarget] = useState("http://localhost:3000");
  const [oos, setOos] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api.projects().then(setProjects).catch((e) => setError(String(e))).finally(() => setLoading(false));
  }, []);

  const setupScope = async (pid: number) => {
    const allow = allowPatternFor(target);
    await api.addScopeRule(pid, allow, "allow");
    const lines = oos.split("\n").map((l) => l.trim()).filter(Boolean);
    for (const line of lines) await api.addScopeRule(pid, line, "exclude");
    const verdict = await api.scopeCheck(pid, target);
    if (verdict.decision !== "allowed") throw new Error(`target came back ${verdict.decision} (${verdict.rule})`);
  };

  const huntExisting = async (pid: number) => {
    try { setError(""); setBusy(true); await setupScope(pid); onDone(pid); }
    catch (e) { setError(String(e)); } finally { setBusy(false); }
  };

  const huntFresh = async () => {
    try {
      setError(""); setBusy(true);
      const p = await api.createProject(autoName(target));
      setProjects([...projects, p]);
      await setupScope(p.id);
      onDone(p.id);
    } catch (e) { setError(String(e)); } finally { setBusy(false); }
  };

  return (
    <section>
      <p className="section-sub">Pick a project and hunt — or paste a fresh target and go. No typing marathons.</p>
      {error && <div className="alert error" role="alert">{error}</div>}
      <div className="card">
        <h3>Target &amp; off-limits <span className="muted">— applies to whichever project you pick below</span></h3>
        <div className="row"><label style={{ width: 130 }} htmlFor="hunt-target">Target URL</label>
          <input id="hunt-target" className="mono" value={target} onChange={(e) => setTarget(e.target.value)} size={36} /></div>
        <div className="row"><label style={{ width: 130 }} htmlFor="hunt-oos">Out of scope <span className="muted">(optional)</span></label>
          <input id="hunt-oos" className="mono" value={oos} onChange={(e) => setOos(e.target.value)} size={36} placeholder="*/admin/*" /></div>
      </div>
      <div className="card">
        <h3>Your projects — click one to hunt</h3>
        {loading ? <div aria-busy="true"><div className="skeleton" style={{ height: 56 }} /></div>
          : projects.length === 0 ? <div className="empty">No projects yet — use the fresh-target button below.</div>
          : (
            <div className="grid">
              {projects.map((p) => (
                <div className="proj-card" key={p.id}>
                  <div className="pid">#{p.id}</div>
                  <div className="pname">{p.name}</div>
                  <div className="row" style={{ marginBottom: 0 }}>
                    <span className={`badge st-${p.status}`}>{p.status}</span>
                    <button className="small" onClick={() => huntExisting(p.id)} disabled={busy}>Hunt →</button>
                  </div>
                </div>
              ))}
            </div>
          )}
      </div>
      <div className="card">
        <h3>…or hunt a fresh target</h3>
        <p className="muted small">Creates a project named after the target automatically.</p>
        <button onClick={huntFresh} disabled={busy}>{busy ? "Setting up…" : "Create & hunt →"}</button>
      </div>
    </section>
  );
}
