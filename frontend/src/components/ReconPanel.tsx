import { useEffect, useRef, useState, type ReactNode } from "react";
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
  Radio,
  ExternalLink,
} from "lucide-react";
import { api } from "../api/client";
import { PageHeader } from "./PageHeader";

const ALL_STAGES = ["subdomains", "live", "crawl", "bruteforce", "scan"];
const STAGE_LABELS: Record<string, string> = {
  subdomains: "1. Subdomains",
  live: "2. Live hosts",
  crawl: "3. Crawl URLs",
  bruteforce: "4. Dir bruteforce",
  scan: "5. Vuln scan",
};

type ResultTab =
  | "live"
  | "subdomains"
  | "api"
  | "admin"
  | "params"
  | "sensitive"
  | "ffuf"
  | "nuclei"
  | "urls"
  | "logs";

export function ReconPanel({ pid, onOpenSurface }: { pid: number; onOpenSurface?: (runId: string) => void }) {
  const [tools, setTools] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [installMsg, setInstallMsg] = useState("");
  const [installing, setInstalling] = useState(false);

  const [domain, setDomain] = useState("");
  const [stages, setStages] = useState<string[]>(ALL_STAGES);
  const [selectedTools, setSelectedTools] = useState<string[]>(["subfinder", "httpx", "katana", "ffuf", "nuclei"]);
  const [threads, setThreads] = useState(50);
  const [authorized, setAuthorized] = useState(false);
  const [busy, setBusy] = useState(false);
  const [runs, setRuns] = useState<any[]>([]);
  const [activeRun, setActiveRun] = useState<any>(null);
  const [resultTab, setResultTab] = useState<ResultTab>("live");
  const [resultFilter, setResultFilter] = useState("");
  const [copiedCat, setCopiedCat] = useState(false);
  const [streamLogs, setStreamLogs] = useState<string[]>([]);
  const [streamConnected, setStreamConnected] = useState(false);
  const [streamNote, setStreamNote] = useState("");
  const logRef = useRef<HTMLPreElement | null>(null);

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
      if (t?.tools) {
        const activeNames = Object.entries(t.tools)
          .filter(([, meta]: [string, any]) => meta.active !== false && (meta.available || meta.fallback))
          .map(([name]) => name);
        setSelectedTools(activeNames.length > 0 ? activeNames : Object.keys(t.tools));
      }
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
            setDomain(u.host);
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
    setStreamLogs([]);
    setStreamNote("");
    load();
  }, [pid]);

  useEffect(() => {
    if (!activeRun || activeRun.status !== "running") return;
    const id = setInterval(async () => {
      try {
        const s = await api.reconRunStatus(pid, activeRun.run_id);
        setActiveRun(s);
        if (s.status !== "running") {
          setRuns(await api.reconRuns(pid));
        }
      } catch {
        // SSE is primary; polling is just a fallback
      }
    }, 5000);
    return () => clearInterval(id);
  }, [activeRun?.run_id, activeRun?.status]);

  // Server-Sent Events: live status + log lines, one snapshot per second.
  useEffect(() => {
    if (!activeRun || activeRun.status !== "running") {
      setStreamConnected(false);
      return;
    }
    let closed = false;
    const url = api.reconRunStreamUrl(pid, activeRun.run_id);
    const es = new EventSource(url);
    setStreamConnected(true);
    setStreamNote("");

    const onSnapshot = (ev: MessageEvent) => {
      try {
        const payload = JSON.parse(ev.data);
        if (payload.run) {
          setActiveRun(payload.run);
          if (payload.run.status !== "running") {
            setStreamNote(`run ${payload.run.status}`);
            setStreamConnected(false);
            es.close();
            api.reconRuns(pid).then(setRuns).catch(() => {});
          }
        }
        if (Array.isArray(payload.logs)) {
          setStreamLogs(payload.logs);
          if (typeof payload.log_total === "number" && payload.log_total > payload.logs.length) {
            setStreamNote(`${payload.log_total - payload.logs.length} earlier lines in artifacts`);
          }
        }
      } catch {
        // ignore malformed frame
      }
    };

    es.addEventListener("snapshot", onSnapshot as EventListener);
    es.addEventListener("error", () => {
      if (!closed) setStreamConnected(false);
    });

    return () => {
      closed = true;
      es.removeEventListener("snapshot", onSnapshot as EventListener);
      es.close();
      setStreamConnected(false);
    };
  }, [pid, activeRun?.run_id, activeRun?.status]);

  useEffect(() => {
    const el = logRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [streamLogs, activeRun?.log_tail, activeRun?.status]);

  const toggleStage = (s: string) =>
    setStages((prev) => (prev.includes(s) ? prev.filter((x) => x !== s) : [...prev, s]));

  const toggleSelectedTool = (name: string) =>
    setSelectedTools((prev) => (prev.includes(name) ? prev.filter((x) => x !== name) : [...prev, name]));

  const handleInstallTools = async (targetTools: string[] = []) => {
    try {
      setInstalling(true);
      setError("");
      setInstallMsg("Installing missing recon binaries…");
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
    const label = targetTools.length ? targetTools.join(", ") : "all user-managed recon tools";
    if (!confirm(`Uninstall ${label}?`)) return;
    try {
      setInstalling(true);
      setError("");
      setInstallMsg(`Uninstalling ${label}…`);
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
    if (!domain.trim() || !authorized || stages.length === 0 || selectedTools.length === 0) return;
    try {
      setBusy(true);
      setError("");
      const run = await api.reconRun(pid, {
        domain: domain.trim(),
        stages,
        tools: selectedTools,
        threads,
        authorization_confirmed: authorized,
      });
      setActiveRun(run);
      setStreamLogs(run.log_tail || []);
      setStreamNote("");
      setRuns(await api.reconRuns(pid));
    } catch (e: any) {
      const msg = String(e?.message || e);
      if (msg.includes("scope-unconfirmed")) {
        try {
          await api.confirmScope(pid);
          const run = await api.reconRun(pid, {
            domain: domain.trim(),
            stages,
            tools: selectedTools,
            threads,
            authorization_confirmed: authorized,
          });
          setActiveRun(run);
          setStreamLogs(run.log_tail || []);
          setStreamNote("");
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
      <div className="page">
        <PageHeader eyebrow="Recon" title="Recon results" />
        <div className="tac-panel" style={{ padding: 32, textAlign: "center" }}>
          <span className="muted mono small">Loading recon toolchain…</span>
        </div>
      </div>
    );
  }

  const toolEntries: [string, any][] = tools?.tools ? Object.entries(tools.tools) : [];
  const missingTools = toolEntries.filter(([, t]) => !t.available).map(([name]) => name);
  const installedTools = toolEntries.filter(([, t]) => t.available).map(([name]) => name);
  const allActive = toolEntries.length > 0 && toolEntries.every(([, t]) => t.active !== false);
  const summary = activeRun?.summary || {};

  const categories: Record<ResultTab, string[]> = (() => {
    const liveLines = (summary.live_preview || []).map(
      (r: any) =>
        `[${r.status || "?"}] ${r.url}${r.title ? ` — ${r.title}` : ""}${r.tech?.length ? ` (${r.tech.join(", ")})` : ""}`
    );
    const ffufLines = (summary.ffuf?.items || []).map((r: any) => `[${r.status}] ${r.url} (len=${r.length})`);
    const nucleiLines = (summary.nuclei?.items || []).map(
      (f: any) => `[${f.info?.severity || "?"}] ${f["template-id"] || "?"} — ${f["matched-at"] || f.host || ""}`
    );
    const logLines = streamLogs.length > 0
      ? streamLogs
      : (activeRun?.log_tail || summary.log_tail || []);
    return {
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
  })();

  const activeLines = (categories[resultTab] || []).filter((ln) =>
    !resultFilter.trim() ? true : ln.toLowerCase().includes(resultFilter.toLowerCase())
  );

  const tabButton = (tab: ResultTab, icon: ReactNode, label: string) => (
    <button
      type="button"
      className={`chip${resultTab === tab ? " active" : ""}`}
      onClick={() => setResultTab(tab)}
    >
      {icon} {label} ({categories[tab].length})
    </button>
  );

  return (
    <div className="page">
      <PageHeader
        eyebrow="Recon"
        title="Recon results"
        subtitle="Run the scope-gated pipeline, then review discovered hosts, URLs, and scanner output."
        actions={
          <button type="button" className="ghost" onClick={load} disabled={installing}>
            <RefreshCw size={13} /> Refresh
          </button>
        }
      />

      {error && <div className="alert err">{error}</div>}
      {installMsg && <div className="alert ok mono xs">{installMsg}</div>}

      {/* Launcher */}
      <div className="tac-panel stack">
        <div className="section-head">
          <div className="row" style={{ gap: 6 }}>
            <Radar size={14} style={{ color: "var(--crimson)" }} />
            <h2 className="section-title">Launch recon</h2>
          </div>
          <span className="mono xs muted">Wordlist: {tools?.wordlist || "bundled-mini"}</span>
        </div>

        <div className="toolbar">
          <input
            aria-label="target domain"
            className="mono"
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            placeholder="target.com"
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
            disabled={busy || !domain.trim() || !authorized || stages.length === 0 || selectedTools.length === 0}
          >
            <Play size={12} /> {busy ? "Launching…" : "Run recon"}
          </button>
        </div>

        <div className="stack" style={{ gap: 6 }}>
          <div className="row" style={{ gap: 6, flexWrap: "wrap", alignItems: "center" }}>
            <span className="tac-label xs" style={{ minWidth: 52 }}>Stages:</span>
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

          <div className="row" style={{ gap: 6, flexWrap: "wrap", alignItems: "center" }}>
            <span className="tac-label xs" style={{ minWidth: 52 }}>Tools:</span>
            {toolEntries.map(([name, meta]) => {
              const selected = selectedTools.includes(name);
              const tag = meta.available ? "bin" : meta.fallback ? "fallback" : "missing";
              return (
                <button
                  key={name}
                  type="button"
                  className={`chip${selected ? " active" : ""}`}
                  onClick={() => toggleSelectedTool(name)}
                  title={
                    meta.available
                      ? `${name} binary installed (${meta.stage})`
                      : meta.fallback
                      ? `${name} missing — ${meta.fallback}`
                      : `${name} binary not installed (${meta.stage})`
                  }
                >
                  {name} <span className="mono xs muted">({tag})</span>
                </button>
              );
            })}
            <button
              type="button"
              className="small ghost"
              onClick={() =>
                setSelectedTools(
                  selectedTools.length === toolEntries.length ? [] : toolEntries.map(([n]) => n)
                )
              }
            >
              {selectedTools.length === toolEntries.length ? "Clear" : "All"}
            </button>
          </div>
        </div>

        <label className="row" style={{ gap: 8, cursor: "pointer" }}>
          <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} />
          <span className="xs dim">
            I confirm explicit authorization to run active recon probes against this in-scope domain.
          </span>
        </label>
      </div>

      {/* Active run results */}
      {activeRun && (
        <div className="tac-panel stack" style={{ borderColor: activeRun.status === "running" ? "var(--border-cyan)" : "var(--border)" }}>
          <div className="section-head">
            <div className="row" style={{ gap: 8 }}>
              <span className="mono small" style={{ fontWeight: 700 }}>{activeRun.domain}</span>
              <span className="mono xs muted">{activeRun.run_id}</span>
              {activeRun.status === "running" && activeRun.current_stage && (
                <span className="badge cyan">
                  <span
                    className="pulse-dot"
                    style={{ width: 6, height: 6, borderRadius: "50%", background: "currentColor" }}
                  />
                  {String(activeRun.current_stage).toUpperCase()}
                </span>
              )}
            </div>
            <div className="row" style={{ gap: 8 }}>
              {activeRun.status === "running" && (
                <button type="button" className="small danger" onClick={() => handleStopRun(activeRun.run_id)} disabled={busy}>
                  <Square size={11} /> Stop
                </button>
              )}
              {onOpenSurface && (
                <button
                  type="button"
                  className="small ghost"
                  onClick={() => onOpenSurface(activeRun.run_id)}
                  title="Open this run in the Surface map"
                >
                  <Globe size={11} /> Findings map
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
                      background: isCur ? "var(--cyan-glow)" : "var(--bg-void)",
                      textAlign: "center",
                    }}
                  >
                    <div
                      className="mono xs"
                      style={{ color: isCur ? "var(--cyan)" : "var(--muted)", fontWeight: isCur ? 700 : 500 }}
                    >
                      {STAGE_LABELS[st] || st}
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          {activeRun.error && <div className="alert err">{activeRun.error}</div>}

          <div className="recon-live">
            <div className="recon-live-head">
              <span className="row" style={{ gap: 6 }}>
                <Radio size={12} style={{ color: streamConnected ? "var(--emerald)" : "var(--muted)" }} />
                <span className={`mono xs ${streamConnected ? "emerald" : "muted"}`}>
                  {activeRun.status === "running"
                    ? streamConnected
                      ? "LIVE STREAM"
                      : "CONNECTING…"
                    : "RUN LOG"}
                </span>
                {activeRun.status === "running" && activeRun.current_stage && (
                  <span className="badge cyan">{String(activeRun.current_stage).toUpperCase()}</span>
                )}
              </span>
              <span className="mono xs muted">
                {streamNote || `${(streamLogs.length || activeRun.log_tail?.length || 0)} lines`}
              </span>
            </div>
            <pre ref={logRef} className="dump recon-live-log">
              {(() => {
                const lines = (streamLogs.length > 0 ? streamLogs : (activeRun.log_tail || summary.log_tail || [])).slice(-200);
                return lines.length > 0
                  ? lines.join("\n")
                  : activeRun.status === "running"
                  ? "Waiting for the first log line…"
                  : "No log output was recorded for this run.";
              })()}
            </pre>
          </div>

          <div className="surface-grid">
            <div className="metric"><span className="metric-label">Subdomains</span><span className="metric-value cyan">{summary.subdomains ?? 0}</span></div>
            <div className="metric"><span className="metric-label">Live hosts</span><span className="metric-value emerald">{summary.live_hosts ?? 0}</span></div>
            <div className="metric"><span className="metric-label">Crawled URLs</span><span className="metric-value amber">{summary.urls ?? 0}</span></div>
            <div className="metric"><span className="metric-label">API / admin</span><span className="metric-value violet">{(summary.api_endpoints?.length ?? 0) + (summary.admin_panels?.length ?? 0)}</span></div>
            <div className="metric"><span className="metric-label">Findings</span><span className="metric-value crimson">{((summary.ffuf?.hits ?? 0) + (summary.nuclei?.findings ?? 0))}</span></div>
            <div className="metric"><span className="metric-label">Duration</span><span className="metric-value">{summary.duration_s ?? 0}s</span></div>
          </div>

          {(summary.outdir || summary.summary_file) && (
            <div className="mono xs muted" style={{ wordBreak: "break-all" }}>
              Saved artifacts: {summary.outdir || summary.summary_file}
              {summary.summary_file ? ` · ${summary.summary_file}` : ""}
            </div>
          )}

          <div className="stack">
            <div>
              <span className="tac-label" style={{ display: "block", marginBottom: 6 }}>Discovery</span>
              <div className="row" style={{ gap: 5 }}>
                {tabButton("live", <Server size={10} />, "Live hosts")}
                {tabButton("subdomains", <Globe size={10} />, "Subdomains")}
                {tabButton("urls", <Link2 size={10} />, "All URLs")}
                {tabButton("api", <FileCode size={10} />, "APIs")}
                {tabButton("admin", <KeyRound size={10} />, "Admin")}
                {tabButton("params", null, "Parameters")}
                {tabButton("sensitive", null, "Sensitive")}
              </div>
            </div>

            <div>
              <span className="tac-label" style={{ display: "block", marginBottom: 6 }}>Scanner output</span>
              <div className="row" style={{ gap: 5 }}>
                {tabButton("ffuf", <FolderSearch size={10} />, "FFUF")}
                {tabButton("nuclei", <ShieldAlert size={10} />, "Nuclei")}
                {tabButton("logs", <Terminal size={10} />, "Logs")}
              </div>
            </div>

            <div className="row" style={{ gap: 8 }}>
              <input
                className="mono"
                style={{ flex: 1, fontSize: 11 }}
                placeholder={`Filter ${resultTab} results…`}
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
                <Copy size={11} /> {copiedCat ? "Copied" : "Copy"}
              </button>
            </div>

            <pre className="dump" style={{ maxHeight: 300, margin: 0 }}>
              {activeLines.length > 0
                ? activeLines.join("\n")
                : activeRun.status === "running"
                ? "Collecting results for this stage…"
                : `No ${resultTab} results recorded for this run.`}
            </pre>
          </div>
        </div>
      )}

      {/* Run history */}
      <div className="tac-panel" style={{ padding: 0, overflow: "hidden" }}>
        <div className="section-head" style={{ padding: "14px 16px 10px" }}>
          <h2 className="section-title">Run history ({runs.length})</h2>
        </div>
        {runs.length === 0 ? (
          <div className="empty-state" style={{ border: "none" }}>
            No recon runs yet for project #{pid}.
          </div>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Run</th>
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
                    <span
                      className={`badge ${
                        r.status === "completed" ? "allowed" : r.status === "error" ? "risk-high" : "cyan"
                      }`}
                    >
                      {r.status}
                    </span>
                  </td>
                  <td className="mono xs muted">{(r.started_at || "").slice(0, 19).replace("T", " ")}</td>
                  <td style={{ textAlign: "right" }}>
                    <div className="table-actions">
                      {onOpenSurface && (
                        <button type="button" className="small ghost" onClick={() => onOpenSurface(r.run_id)}>
                          <Globe size={11} /> Map
                        </button>
                      )}
                      <button type="button" className="small ghost" onClick={() => setActiveRun(r)}>
                        Inspect
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {/* Toolchain (collapsed by default) */}
      <details className="toolchain">
        <summary>Recon toolchain ({installedTools.length}/{toolEntries.length} installed)</summary>
        <div className="toolchain-body stack">
          <div className="section-head">
            <div className="row" style={{ gap: 8 }}>
              <span className="badge cyan mono">{tools?.os?.toUpperCase()}</span>
              <span className="badge mono">Python {tools?.python}</span>
              <span className="xs muted">Stages 1–3 use built-in fallbacks; binaries unlock full speed.</span>
            </div>
            <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
              {missingTools.length > 0 && (
                <button type="button" className="small emerald" onClick={() => handleInstallTools(missingTools)} disabled={installing}>
                  <Download size={12} /> {installing ? "Working…" : `Install missing (${missingTools.length})`}
                </button>
              )}
              {installedTools.length > 0 && (
                <button type="button" className="small danger" onClick={() => handleUninstallTools(installedTools)} disabled={installing}>
                  <Trash2 size={12} /> Uninstall all
                </button>
              )}
              <button type="button" className="small ghost" onClick={() => handleToggleTools([], !allActive)} disabled={installing}>
                <Power size={12} /> {allActive ? "Deactivate all" : "Activate all"}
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
                      <td style={{ textAlign: "right" }}>
                        {t.available ? (
                          <button type="button" className="small danger" onClick={() => handleUninstallTools([name])} disabled={installing}>
                            <Trash2 size={11} /> Uninstall
                          </button>
                        ) : (
                          <button type="button" className="small emerald" onClick={() => handleInstallTools([name])} disabled={installing}>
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
      </details>
    </div>
  );
}
