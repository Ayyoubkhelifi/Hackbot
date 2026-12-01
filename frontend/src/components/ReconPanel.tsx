import { useEffect, useState } from "react";
import {
  Radar,
  Download,
  RefreshCw,
  Play,
  CheckCircle2,
  AlertTriangle,
  Terminal,
  Globe,
  Server,
  Link2,
  Trash2,
  Power,
  Square,
  Copy,
  ShieldAlert,
  KeyRound,
  FileCode,
  FolderSearch,
} from "lucide-react";
import { api } from "../api/client";

const ALL_STAGES = ["subdomains", "live", "crawl", "bruteforce", "scan"];
const STAGE_LABELS: Record<string, string> = {
  subdomains: "1. Subdomains",
  live: "2. Live Hosts",
  crawl: "3. Crawl URLs",
  bruteforce: "4. Dir Bruteforce",
  scan: "5. Vuln Scan",
};

export function ReconPanel({ pid }: { pid: number }) {
  const [tools, setTools] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [installMsg, setInstallMsg] = useState("");
  const [installing, setInstalling] = useState(false);

  const [domain, setDomain] = useState("");
  const [stages, setStages] = useState<string[]>(ALL_STAGES);
  const [threads, setThreads] = useState(50);
  const [authorized, setAuthorized] = useState(false);
  const [busy, setBusy] = useState(false);
  const [runs, setRuns] = useState<any[]>([]);
  const [activeRun, setActiveRun] = useState<any>(null);
  const [resultTab, setResultTab] = useState<
    "live" | "subdomains" | "api" | "admin" | "params" | "sensitive" | "ffuf" | "nuclei" | "urls" | "logs"
  >("live");
  const [resultFilter, setResultFilter] = useState("");
  const [copiedCat, setCopiedCat] = useState(false);

  const load = async () => {
    try {
      setLoading(true);
      setError("");
      const [t, r, rules] = await Promise.all([
        api.reconTools(pid),
        api.reconRuns(pid),
        api.scopeRules(pid).catch(() => []),
      ]);
      setTools(t);
      setRuns(r);
      if (r.length > 0 && !activeRun) {
        setActiveRun(r[r.length - 1]);
      }
      if (!domain && Array.isArray(rules)) {
        const allow = rules.find((x: any) => x.rule_type === "allow");
        if (allow?.pattern) {
          try {
            const cleaned = allow.pattern.replace(/\*$/, "").replace(/\/$/, "");
            const u = new URL(cleaned.startsWith("http") ? cleaned : `https://${cleaned}`);
            setDomain(u.hostname);
          } catch {
            // ignore
          }
        }
      }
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
      } catch {
        // keep polling
      }
    }, 2500);
    return () => clearInterval(id);
  }, [activeRun?.run_id, activeRun?.status]);

  const toggleStage = (s: string) =>
    setStages((prev) => (prev.includes(s) ? prev.filter((x) => x !== s) : [...prev, s]));

  const handleInstallTools = async (targetTools: string[] = []) => {
    try {
      setInstalling(true);
      setError("");
      setInstallMsg("Downloading & installing missing recon binaries for your OS...");
      const res = await api.reconInstall(pid, targetTools);
      if (res.availability) setTools(res.availability);
      const summary = Object.entries(res.results || {})
        .map(([k, v]: [string, any]) => `${k}: ${v.status}${v.error ? ` (${v.error})` : ""}`)
        .join(" · ");
      setInstallMsg(summary || "Toolchain check complete.");
    } catch (e: any) {
      setError(`Auto-install failed: ${e?.message || e}`);
      setInstallMsg("");
    } finally {
      setInstalling(false);
    }
  };

  const handleUninstallTools = async (targetTools: string[] = []) => {
    const label = targetTools.length ? targetTools.join(", ") : "ALL user-managed recon tools";
    if (!confirm(`Uninstall ${label}?`)) return;
    try {
      setInstalling(true);
      setError("");
      setInstallMsg(`Uninstalling ${label}...`);
      const res = await api.reconUninstall(pid, targetTools);
      if (res.availability) setTools(res.availability);
      const summary = Object.entries(res.results || {})
        .map(([k, v]: [string, any]) => `${k}: ${v.status}${v.error ? ` (${v.error})` : ""}`)
        .join(" · ");
      setInstallMsg(summary || "Uninstall complete.");
    } catch (e: any) {
      setError(`Uninstall failed: ${e?.message || e}`);
      setInstallMsg("");
    } finally {
      setInstalling(false);
    }
  };

  const handleToggleTools = async (targetTools: string[], active: boolean) => {
    try {
      setInstalling(true);
      setError("");
      const updated = await api.reconSetToolState(pid, targetTools, active);
      setTools(updated);
      setInstallMsg(
        `${targetTools.length ? targetTools.join(", ") : "All recon tools"} ${active ? "activated" : "deactivated"}.`
      );
    } catch (e: any) {
      setError(`Toggle failed: ${e?.message || e}`);
    } finally {
      setInstalling(false);
    }
  };

  const handleRun = async () => {
    if (!domain.trim() || !authorized || stages.length === 0) return;
    try {
      setBusy(true);
      setError("");
      const run = await api.reconRun(pid, {
        domain: domain.trim(),
        stages,
        threads,
        authorization_confirmed: authorized,
      });
      setActiveRun(run);
      const r = await api.reconRuns(pid);
      setRuns(r);
    } catch (e: any) {
      const msg = String(e?.message || e);
      if (msg.includes("scope-unconfirmed")) {
        try {
          await api.confirmScope(pid);
          const run = await api.reconRun(pid, {
            domain: domain.trim(),
            stages,
            threads,
            authorization_confirmed: authorized,
          });
          setActiveRun(run);
          setRuns(await api.reconRuns(pid));
          return;
        } catch (err2) {
          setError(String(err2));
        }
      } else {
        setError(msg);
      }
    } finally {
      setBusy(false);
    }
  };

  const handleStopRun = async (runId: string) => {
    try {
      setBusy(true);
      const stopped = await api.reconStopRun(pid, runId);
      setActiveRun(stopped);
      setRuns(await api.reconRuns(pid));
    } catch (e: any) {
      setError(`Failed to stop recon: ${e?.message || e}`);
    } finally {
      setBusy(false);
    }
  };

  if (loading) {
    return (
      <div style={{ padding: 28, textAlign: "center" }}>
        <span className="mono muted">Probing host recon toolchain…</span>
      </div>
    );
  }

  const toolEntries: [string, any][] = tools ? Object.entries(tools.tools) : [];
  const missingTools = toolEntries.filter(([, t]) => !t.available).map(([name]) => name);
  const installedTools = toolEntries.filter(([, t]) => t.available).map(([name]) => name);
  const allActive = toolEntries.length > 0 && toolEntries.every(([, t]) => t.active !== false);
  const summary = activeRun?.summary || {};

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
      {error && <div className="alert err">{error}</div>}
      {installMsg && <div className="alert ok mono xs">{installMsg}</div>}

      {/* Cross-Platform Toolchain Matrix */}
      <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        <div className="row" style={{ justifyContent: "space-between", alignItems: "center", flexWrap: "wrap" }}>
          <div>
            <div className="row" style={{ gap: 8 }}>
              <span className="tac-label">Cross-Platform Recon Toolchain</span>
              <span className="badge cyan mono">{tools?.os?.toUpperCase()}</span>
              <span className="badge mono">PY {tools?.python}</span>
            </div>
            <div className="xs muted" style={{ marginTop: 3 }}>
              Stages 1–3 include built-in Python fallbacks; binaries unlock full speed + ffuf/nuclei.
            </div>
          </div>

          <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
            {missingTools.length > 0 && (
              <button
                type="button"
                className="small emerald"
                onClick={() => handleInstallTools(missingTools)}
                disabled={installing}
              >
                <Download size={12} />
                {installing ? "Working..." : `Install All (${missingTools.length})`}
              </button>
            )}
            {installedTools.length > 0 && (
              <button
                type="button"
                className="small danger"
                onClick={() => handleUninstallTools(installedTools)}
                disabled={installing}
              >
                <Trash2 size={12} /> Uninstall All
              </button>
            )}
            <button
              type="button"
              className="small ghost"
              onClick={() => handleToggleTools([], !allActive)}
              disabled={installing}
            >
              <Power size={12} /> {allActive ? "Deactivate All" : "Activate All"}
            </button>
            <button type="button" className="small ghost" onClick={load} disabled={installing}>
              <RefreshCw size={12} /> Refresh
            </button>
          </div>
        </div>

        <div style={{ border: "1px solid var(--border)", borderRadius: "var(--radius-md)", overflow: "hidden" }}>
          <table>
            <thead>
              <tr>
                <th>Binary</th>
                <th>Stage</th>
                <th>State</th>
                <th>Status</th>
                <th>Path / Fallback</th>
                <th style={{ textAlign: "right" }}>Manage</th>
              </tr>
            </thead>
            <tbody>
              {toolEntries.map(([name, t]) => {
                const isActive = t.active !== false;
                return (
                  <tr key={name} style={{ opacity: isActive ? 1 : 0.6 }}>
                    <td className="mono small" style={{ fontWeight: 700 }}>{name}</td>
                    <td className="xs dim">{t.stage} · {t.kind}</td>
                    <td>
                      <button
                        type="button"
                        className={`badge ${isActive ? "allowed" : "risk-high"}`}
                        style={{ cursor: "pointer" }}
                        onClick={() => handleToggleTools([name], !isActive)}
                        disabled={installing}
                        title={isActive ? "Click to deactivate tool" : "Click to activate tool"}
                      >
                        <Power size={9} /> {isActive ? "ACTIVE" : "DISABLED"}
                      </button>
                    </td>
                    <td>
                      {t.available ? (
                        <span className="badge allowed">
                          <CheckCircle2 size={10} /> {t.version || "INSTALLED"}
                        </span>
                      ) : t.fallback ? (
                        <span className="badge cyan">FALLBACK READY</span>
                      ) : (
                        <span className="badge amber">
                          <AlertTriangle size={10} /> MISSING
                        </span>
                      )}
                    </td>
                    <td className="mono xs muted" style={{ maxWidth: 280, overflow: "hidden", textOverflow: "ellipsis" }}>
                      {t.available ? t.path : t.fallback || t.install_hint}
                    </td>
                    <td style={{ textAlign: "right" }}>
                      {t.available ? (
                        <button
                          type="button"
                          className="small danger"
                          onClick={() => handleUninstallTools([name])}
                          disabled={installing}
                        >
                          <Trash2 size={11} /> Uninstall
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="small emerald"
                          onClick={() => handleInstallTools([name])}
                          disabled={installing}
                        >
                          <Download size={11} /> Install
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Scope-Gated Recon Launcher */}
      <div
        style={{
          padding: 14,
          background: "var(--bg-void)",
          border: "1px solid var(--border)",
          borderRadius: "var(--radius-md)",
          display: "flex",
          flexDirection: "column",
          gap: 10,
        }}
      >
        <div className="row" style={{ justifyContent: "space-between" }}>
          <div className="row" style={{ gap: 6 }}>
            <Radar size={14} style={{ color: "var(--crimson)" }} />
            <span className="tac-label" style={{ color: "var(--text)" }}>5-Stage Scope-Gated Recon Launcher</span>
          </div>
          <span className="mono xs muted">Wordlist: {tools?.wordlist || "bundled-mini"}</span>
        </div>

        <div className="row" style={{ gap: 8 }}>
          <input
            aria-label="target domain"
            className="mono"
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            placeholder="target.com (bare hostname)"
            style={{ flex: 1, minWidth: 220 }}
          />
          <label className="xs muted" style={{ display: "flex", alignItems: "center", gap: 6 }}>
            Threads
            <input
              type="number"
              className="mono"
              value={threads}
              min={1}
              max={100}
              onChange={(e) => setThreads(Number(e.target.value))}
              style={{ width: 68 }}
            />
          </label>
          <button
            type="button"
            onClick={handleRun}
            disabled={busy || !domain.trim() || !authorized || stages.length === 0}
          >
            <Play size={12} /> {busy ? "Launching..." : "Run Recon"}
          </button>
        </div>

        <div className="row" style={{ gap: 6 }}>
          {ALL_STAGES.map((s) => (
            <button
              key={s}
              type="button"
              className={`chip${stages.includes(s) ? " active" : ""}`}
              onClick={() => toggleStage(s)}
            >
              {STAGE_LABELS[s]}
            </button>
          ))}
        </div>

        <label className="row" style={{ gap: 8, cursor: "pointer" }}>
          <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} />
          <span className="xs dim">
            I confirm explicit authorization to run active recon probes against this in-scope domain.
          </span>
        </label>
      </div>

      {/* Active / Selected Run Visualization */}
      {activeRun && (
        <div
          style={{
            padding: 14,
            background: "var(--bg-void)",
            border: `1px solid ${activeRun.status === "running" ? "var(--border-cyan)" : "var(--border)"}`,
            borderRadius: "var(--radius-md)",
            display: "flex",
            flexDirection: "column",
            gap: 12,
          }}
        >
          <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
            <div className="row" style={{ gap: 8 }}>
              <span className="mono small" style={{ fontWeight: 700 }}>{activeRun.domain}</span>
              <span className="mono xs muted">({activeRun.run_id})</span>
              {activeRun.status === "running" && activeRun.current_stage && (
                <span className="badge cyan">
                  <span className="pulse-dot" style={{ width: 6, height: 6, borderRadius: "50%", background: "currentColor" }} />
                  STAGE: {String(activeRun.current_stage).toUpperCase()}
                </span>
              )}
            </div>
            <div className="row" style={{ gap: 8 }}>
              {activeRun.status === "running" && (
                <button
                  type="button"
                  className="small danger"
                  onClick={() => handleStopRun(activeRun.run_id)}
                  disabled={busy}
                >
                  <Square size={11} /> Stop Recon
                </button>
              )}
              <span
                className={`badge ${
                  activeRun.status === "completed"
                    ? "allowed"
                    : activeRun.status === "error" || activeRun.status === "stopped"
                    ? "risk-high"
                    : "cyan"
                }`}
              >
                {activeRun.status}
              </span>
            </div>
          </div>

          {/* Live 5-Stage Progress Stepper */}
          {activeRun.status === "running" && (
            <div style={{ display: "grid", gridTemplateColumns: "repeat(5, 1fr)", gap: 6 }}>
              {(activeRun.stages || ALL_STAGES).map((st: string) => {
                const isCur = activeRun.current_stage === st;
                return (
                  <div
                    key={st}
                    style={{
                      padding: "6px 8px",
                      borderRadius: "var(--radius-sm)",
                      border: `1px solid ${isCur ? "var(--border-cyan)" : "var(--border)"}`,
                      background: isCur ? "var(--cyan-glow)" : "var(--bg-panel)",
                      textAlign: "center",
                    }}
                  >
                    <div className="mono xs" style={{ color: isCur ? "var(--cyan)" : "var(--muted)", fontWeight: isCur ? 700 : 500 }}>
                      {STAGE_LABELS[st] || st}
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          {activeRun.error && <div className="alert err">{activeRun.error}</div>}

          {/* KPI Strip (shown live & after completion) */}
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(110px, 1fr))", gap: 8 }}>
            <div className="kpi-card" style={{ padding: "8px 10px" }}>
              <span className="tac-label" style={{ fontSize: 9 }}>Subdomains</span>
              <span className="mono" style={{ fontSize: 18, fontWeight: 700, color: "var(--cyan)" }}>
                {summary.subdomains ?? 0}
              </span>
            </div>
            <div className="kpi-card" style={{ padding: "8px 10px" }}>
              <span className="tac-label" style={{ fontSize: 9 }}>Live Hosts</span>
              <span className="mono" style={{ fontSize: 18, fontWeight: 700, color: "var(--emerald)" }}>
                {summary.live_hosts ?? 0}
              </span>
            </div>
            <div className="kpi-card" style={{ padding: "8px 10px" }}>
              <span className="tac-label" style={{ fontSize: 9 }}>Crawled URLs</span>
              <span className="mono" style={{ fontSize: 18, fontWeight: 700, color: "var(--amber)" }}>
                {summary.urls ?? 0}
              </span>
            </div>
            <div className="kpi-card" style={{ padding: "8px 10px" }}>
              <span className="tac-label" style={{ fontSize: 9 }}>API / Admin</span>
              <span className="mono" style={{ fontSize: 18, fontWeight: 700, color: "var(--violet)" }}>
                {(summary.api_endpoints?.length ?? 0) + (summary.admin_panels?.length ?? 0)}
              </span>
            </div>
            <div className="kpi-card" style={{ padding: "8px 10px" }}>
              <span className="tac-label" style={{ fontSize: 9 }}>Duration</span>
              <span className="mono" style={{ fontSize: 18, fontWeight: 700 }}>
                {summary.duration_s ?? 0}s
              </span>
            </div>
          </div>

          {/* Categorized Recon Findings Explorer */}
          {(() => {
            const liveLines = (summary.live_preview || []).map(
              (r: any) => `[${r.status || "?"}] ${r.url}${r.title ? ` — ${r.title}` : ""}${r.tech?.length ? ` (${r.tech.join(", ")})` : ""}`
            );
            const ffufLines = (summary.ffuf?.items || []).map(
              (r: any) => `[${r.status}] ${r.url} (len=${r.length})`
            );
            const nucleiLines = (summary.nuclei?.items || []).map(
              (f: any) => `[${f.info?.severity || "?"}] ${f["template-id"] || "?"} — ${f["matched-at"] || f.host || ""}`
            );
            const logLines = activeRun.log_tail || summary.log_tail || [];

            const categories: Record<string, string[]> = {
              live: liveLines,
              subdomains: summary.subdomains_preview || [],
              api: summary.api_endpoints || [],
              admin: summary.admin_panels || [],
              params: summary.param_urls || [],
              sensitive: summary.interesting_extensions || [],
              ffuf: ffufLines,
              nuclei: nucleiLines,
              urls: summary.urls_preview || [],
              logs: logLines,
            };

            const activeLines = (categories[resultTab] || []).filter((ln) =>
              !resultFilter.trim() ? true : ln.toLowerCase().includes(resultFilter.toLowerCase())
            );

            return (
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                <div className="row" style={{ gap: 5, flexWrap: "wrap" }}>
                  <button type="button" className={`chip${resultTab === "live" ? " active" : ""}`} onClick={() => setResultTab("live")}>
                    <Server size={10} /> Live ({categories.live.length})
                  </button>
                  <button type="button" className={`chip${resultTab === "subdomains" ? " active" : ""}`} onClick={() => setResultTab("subdomains")}>
                    <Globe size={10} /> Subdomains ({categories.subdomains.length})
                  </button>
                  <button type="button" className={`chip${resultTab === "api" ? " active" : ""}`} onClick={() => setResultTab("api")}>
                    <FileCode size={10} /> APIs ({categories.api.length})
                  </button>
                  <button type="button" className={`chip${resultTab === "admin" ? " active" : ""}`} onClick={() => setResultTab("admin")}>
                    <KeyRound size={10} /> Admin ({categories.admin.length})
                  </button>
                  <button type="button" className={`chip${resultTab === "params" ? " active" : ""}`} onClick={() => setResultTab("params")}>
                    Params ({categories.params.length})
                  </button>
                  <button type="button" className={`chip${resultTab === "sensitive" ? " active" : ""}`} onClick={() => setResultTab("sensitive")}>
                    Sensitive ({categories.sensitive.length})
                  </button>
                  <button type="button" className={`chip${resultTab === "ffuf" ? " active" : ""}`} onClick={() => setResultTab("ffuf")}>
                    <FolderSearch size={10} /> FFUF ({categories.ffuf.length})
                  </button>
                  <button type="button" className={`chip${resultTab === "nuclei" ? " active" : ""}`} onClick={() => setResultTab("nuclei")}>
                    <ShieldAlert size={10} /> Nuclei ({categories.nuclei.length})
                  </button>
                  <button type="button" className={`chip${resultTab === "urls" ? " active" : ""}`} onClick={() => setResultTab("urls")}>
                    <Link2 size={10} /> All URLs ({categories.urls.length})
                  </button>
                  <button type="button" className={`chip${resultTab === "logs" ? " active" : ""}`} onClick={() => setResultTab("logs")}>
                    <Terminal size={10} /> Logs ({categories.logs.length})
                  </button>
                </div>

                <div className="row" style={{ gap: 8 }}>
                  <input
                    className="mono"
                    style={{ flex: 1, fontSize: 11 }}
                    placeholder={`Filter ${resultTab} findings...`}
                    value={resultFilter}
                    onChange={(e) => setResultFilter(e.target.value)}
                  />
                  <button
                    type="button"
                    className="ghost small"
                    disabled={activeLines.length === 0}
                    onClick={() => {
                      navigator.clipboard.writeText(activeLines.join("\n"));
                      setCopiedCat(true);
                      setTimeout(() => setCopiedCat(false), 1800);
                    }}
                  >
                    <Copy size={11} /> {copiedCat ? "Copied!" : "Copy"}
                  </button>
                </div>

                <pre className="dump" style={{ maxHeight: 260, margin: 0 }}>
                  {activeLines.length > 0
                    ? activeLines.join("\n")
                    : activeRun.status === "running"
                    ? "Collecting telemetry for this stage..."
                    : `No ${resultTab} items recorded for this run.`}
                </pre>
              </div>
            );
          })()}
        </div>
      )}

      {/* Run History */}
      <div>
        <span className="tac-label" style={{ display: "block", marginBottom: 6 }}>
          Recon Run History ({runs.length})
        </span>
        {runs.length === 0 ? (
          <div className="empty">No recon runs yet for Target #{pid}.</div>
        ) : (
          <div style={{ border: "1px solid var(--border)", borderRadius: "var(--radius-md)", overflow: "hidden" }}>
            <table>
              <thead>
                <tr>
                  <th>Run ID</th>
                  <th>Domain</th>
                  <th>Status</th>
                  <th>Started</th>
                  <th style={{ textAlign: "right" }}>Inspect</th>
                </tr>
              </thead>
              <tbody>
                {runs.map((r: any) => (
                  <tr key={r.run_id}>
                    <td className="mono xs">{r.run_id}</td>
                    <td className="mono small">{r.domain}</td>
                    <td>
                      <span className={`badge ${r.status === "completed" ? "allowed" : r.status === "error" ? "risk-high" : "cyan"}`}>
                        {r.status}
                      </span>
                    </td>
                    <td className="mono xs muted">{(r.started_at || "").slice(0, 19).replace("T", " ")}</td>
                    <td style={{ textAlign: "right" }}>
                      <button type="button" className="small ghost" onClick={() => setActiveRun(r)}>
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
