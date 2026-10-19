import { useEffect, useState } from "react";
import { api } from "../api/client";

const ALL_STAGES = ["subdomains", "live", "crawl", "bruteforce", "scan"];
const STAGE_LABELS: Record<string, string> = {
  subdomains: "1. Subdomains (subfinder → crt.sh fallback)",
  live: "2. Live hosts (httpx → built-in fallback)",
  crawl: "3. Crawl URLs (katana → built-in fallback)",
  bruteforce: "4. Dir bruteforce (ffuf, binary only)",
  scan: "5. Vuln scan (nuclei, binary only)",
};

export function ReconPanel({ pid }: { pid: number }) {
  const [tools, setTools] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [domain, setDomain] = useState("");
  const [stages, setStages] = useState<string[]>(ALL_STAGES);
  const [threads, setThreads] = useState(50);
  const [authorized, setAuthorized] = useState(false);
  const [busy, setBusy] = useState(false);
  const [runs, setRuns] = useState<any[]>([]);
  const [activeRun, setActiveRun] = useState<any>(null);

  const load = async () => {
    try {
      setLoading(true);
      setError("");
      const [t, r] = await Promise.all([api.reconTools(pid), api.reconRuns(pid)]);
      setTools(t);
      setRuns(r);
    } catch (e) {
      setError(String(e));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    setActiveRun(null);
    load();
  }, [pid]);

  useEffect(() => {
    if (!activeRun || activeRun.status !== "running") return;
    const id = setInterval(async () => {
      try {
        const s = await api.reconRunStatus(pid, activeRun.run_id);
        setActiveRun(s);
        if (s.status !== "running") {
          const r = await api.reconRuns(pid);
          setRuns(r);
        }
      } catch { /* keep polling */ }
    }, 3000);
    return () => clearInterval(id);
  }, [activeRun?.run_id, activeRun?.status]);

  const toggleStage = (s: string) =>
    setStages((prev) => (prev.includes(s) ? prev.filter((x) => x !== s) : [...prev, s]));

  const handleRun = async () => {
    if (!domain.trim() || !authorized || stages.length === 0) return;
    try {
      setBusy(true);
      setError("");
      const run = await api.reconRun(pid, {
        domain: domain.trim(), stages, threads, authorization_confirmed: authorized,
      });
      setActiveRun(run);
      const r = await api.reconRuns(pid);
      setRuns(r);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  if (loading) {
    return (
      <div aria-busy="true"><div className="skeleton" style={{ height: 140 }} /></div>
    );
  }

  const toolEntries: [string, any][] = tools ? Object.entries(tools.tools) : [];

  return (
    <div>
      {error && <div className="alert error" role="alert" style={{ marginBottom: 12 }}>{error}</div>}

      {/* Toolchain matrix */}
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="row" style={{ justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
          <div>
            <strong style={{ fontSize: 15 }}>Recon toolchain on this host ({tools?.os}, py {tools?.python})</strong>
            <p className="muted small" style={{ margin: "4px 0 0" }}>
              Same 5-stage stack as recon.sh. Missing binaries degrade to built-in fallbacks (stages 1–3) or skip with a note (ffuf/nuclei).
              Install: <code className="mono">python -m backend.app.recon.install</code> (Windows/macOS/Kali).
            </p>
          </div>
          <button type="button" className="small ghost" onClick={load}>↻ Refresh</button>
        </div>
        <table>
          <thead><tr><th>Tool</th><th>Stage</th><th>Status</th><th>Fallback / hint</th></tr></thead>
          <tbody>
            {toolEntries.map(([name, t]) => (
              <tr key={name}>
                <td><code className="mono">{name}</code></td>
                <td className="muted small">{t.stage} · {t.kind}</td>
                <td>{t.available
                  ? <span className="badge allowed" title={t.path}>✓ {t.version || "found"}</span>
                  : <span className="badge t1">missing</span>}</td>
                <td className="mono small muted">{t.available ? (t.path || "") : (t.fallback || t.install_hint || "")}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <div className="muted small" style={{ marginTop: 8 }}>
          Wordlist: <code className="mono">{tools?.wordlist || "none"}</code>
          {tools && !tools.nuclei_templates && <span> · nuclei templates not detected</span>}
        </div>
      </div>

      {/* Launcher */}
      <div className="card" style={{ marginBottom: 16 }}>
        <strong style={{ fontSize: 15 }}>Launch recon run</strong>
        <p className="muted small" style={{ margin: "4px 0 12px" }}>
          Scope-gated per target (default-deny) and audited. Active stages probe only in-scope hosts.
        </p>
        <div className="row" style={{ gap: 8, marginBottom: 12, flexWrap: "wrap" }}>
          <input
            aria-label="target domain"
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            placeholder="target.com (bare domain)"
            style={{ minWidth: 220 }}
          />
          <label className="muted small" style={{ display: "flex", alignItems: "center", gap: 6 }}>
            Threads
            <input type="number" value={threads} min={1} max={100}
              onChange={(e) => setThreads(Number(e.target.value))} style={{ width: 70 }} />
          </label>
        </div>
        <div className="row" style={{ gap: 8, marginBottom: 12, flexWrap: "wrap" }}>
          {ALL_STAGES.map((s) => (
            <label key={s} className="row" style={{ gap: 6, alignItems: "center", cursor: "pointer", margin: 0 }}>
              <input type="checkbox" checked={stages.includes(s)} onChange={() => toggleStage(s)} />
              <span className="small">{STAGE_LABELS[s]}</span>
            </label>
          ))}
        </div>
        <label className="row" style={{ gap: 8, alignItems: "center", cursor: "pointer", marginBottom: 12 }}>
          <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} />
          <span className="small"><strong>I confirm I am authorized to test this target.</strong></span>
        </label>
        <button type="button" onClick={handleRun}
          disabled={busy || !domain.trim() || !authorized || stages.length === 0}
          style={{ fontWeight: 700 }}>
          {busy ? "Launching…" : "🚀 Run recon (scope-gated)"}
        </button>
      </div>

      {/* Active run */}
      {activeRun && (
        <div className="card" style={{ marginBottom: 16 }}>
          <div className="row" style={{ justifyContent: "space-between", alignItems: "center", margin: 0 }}>
            <strong>Run {activeRun.run_id} — {activeRun.domain}</strong>
            <span className={`badge ${activeRun.status === "completed" ? "allowed" : activeRun.status === "error" ? "denied" : "t1"}`}>
              {activeRun.status}
            </span>
          </div>
          {activeRun.summary && activeRun.status === "completed" && (
            <pre className="dump" style={{ marginTop: 10 }}>{JSON.stringify(activeRun.summary, null, 2)}</pre>
          )}
          {activeRun.error && <div className="alert error" style={{ marginTop: 10 }}>{activeRun.error}</div>}
        </div>
      )}

      {/* History */}
      <div className="card">
        <strong style={{ fontSize: 14 }}>Recon runs ({runs.length})</strong>
        {runs.length === 0 ? (
          <div className="empty">No recon runs yet for project #{pid}.</div>
        ) : (
          <table>
            <thead><tr><th>Run</th><th>Domain</th><th>Status</th><th>Started</th><th></th></tr></thead>
            <tbody>
              {runs.map((r: any) => (
                <tr key={r.run_id}>
                  <td className="mono small">{r.run_id}</td>
                  <td>{r.domain}</td>
                  <td><span className={`badge ${r.status === "completed" ? "allowed" : "t1"}`}>{r.status}</span></td>
                  <td className="mono small muted">{(r.started_at || "").slice(0, 19).replace("T", " ")}</td>
                  <td><button type="button" className="small ghost" onClick={() => setActiveRun(r)}>View</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
