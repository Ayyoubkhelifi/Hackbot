import { useState, useEffect } from "react";
import {
  Globe,
  Radar,
  Upload,
  Repeat,
  Search,
  AlertTriangle,
  ShieldCheck,
  Server,
  Play,
  Database,
  RefreshCw,
  Zap,
} from "lucide-react";
import { api } from "../api/client";
import { ReconPanel } from "../components/ReconPanel";

export function SurfaceAndTools({
  pid,
  onNavigateToOps,
}: {
  pid: number;
  setPid?: (n: number) => void;
  projects?: { id: number; name: string }[];
  onNavigateToOps?: () => void;
}) {
  const [activeSection, setActiveSection] = useState<"surface" | "recon" | "import" | "replayer">("surface");

  // Attack Surface state
  const [q, setQ] = useState("");
  const [rows, setRows] = useState<any[] | null>(null);
  const [assets, setAssets] = useState<any[]>([]);
  const [attention, setAttention] = useState<any[]>([]);
  const [priorityFilter, setPriorityFilter] = useState("");
  const [scopeUrl, setScopeUrl] = useState("http://localhost:3000/api/orders/1");
  const [scopeVerdict, setScopeVerdict] = useState<{ decision: string; rule: string } | null>(null);
  const [surfaceError, setSurfaceError] = useState("");
  const [surfaceLoading, setSurfaceLoading] = useState(false);
  const [surfaceNote, setSurfaceNote] = useState("");

  // Ingestion state
  const [toolFormat, setToolFormat] = useState<"burp" | "zap" | "nuclei">("burp");
  const [trafficPayload, setTrafficPayload] = useState("");
  const [importStatus, setImportStatus] = useState<string>("");
  const [importLoading, setImportLoading] = useState(false);

  // Safe Replayer state
  const [replayUrl, setReplayUrl] = useState("http://localhost:3000/rest/basket/1");
  const [replayMethod, setReplayMethod] = useState("GET");
  const [replayBody, setReplayBody] = useState("");
  const [replayResult, setReplayResult] = useState<any>(null);
  const [replayBusy, setReplayBusy] = useState(false);

  useEffect(() => {
    loadInventory();
  }, [pid]);

  const loadInventory = async () => {
    try {
      setSurfaceError("");
      setSurfaceLoading(true);
      const [eps, as_, att] = await Promise.all([
        api.endpoints(pid, q, priorityFilter),
        api.assets(pid).catch(() => []),
        api.attention(pid, 8).catch(() => ({ items: [] })),
      ]);
      setRows(eps);
      setAssets(as_);
      setAttention(att.items || []);
    } catch (e: any) {
      setSurfaceError(String(e));
    } finally {
      setSurfaceLoading(false);
    }
  };

  const handlePriority = async (eid: number, priority: string) => {
    try {
      await api.setEndpointPriority(pid, eid, priority);
      setSurfaceNote(priority ? `Priority set to ${priority}.` : "Priority reset to auto.");
      loadInventory();
    } catch (e: any) {
      setSurfaceError(String(e));
    }
  };

  const handleScopeCheck = async () => {
    try {
      setSurfaceError("");
      const res = await api.scopeCheck(pid, scopeUrl);
      setScopeVerdict(res);
    } catch (e: any) {
      setSurfaceError(String(e));
    }
  };

  const handleImportTraffic = async () => {
    try {
      setImportLoading(true);
      setImportStatus("");
      let parsed: any;
      try {
        parsed = JSON.parse(trafficPayload);
      } catch {
        throw new Error("Invalid JSON: Paste valid JSON exported from Burp, ZAP, or Nuclei.");
      }

      let res: any;
      if (toolFormat === "burp") {
        if (typeof parsed === "string" && parsed.trim().startsWith("<")) {
          res = await api.burpImport(pid, { xml_data: parsed });
        } else {
          res = await api.burpImport(pid, { json_data: parsed });
        }
      } else if (toolFormat === "zap") {
        res = await api.zapImport(pid, parsed);
      } else {
        res = await api.nucleiImport(pid, parsed);
      }

      setImportStatus(
        `Ingested ${toolFormat.toUpperCase()}: ${res.imported_records ?? res.imported ?? 0} endpoints recorded (${res.blocked ?? 0} out-of-scope blocked).`
      );
      setTrafficPayload("");
      loadInventory();
    } catch (e: any) {
      setImportStatus(`Import Error: ${e.message || e}`);
    } finally {
      setImportLoading(false);
    }
  };

  const loadDemoTraffic = async () => {
    try {
      setSurfaceError("");
      setSurfaceNote("");
      setSurfaceLoading(true);
      const rules = await api.scopeRules(pid);
      const allow = rules.find((r: any) => r.rule_type === "allow");
      if (!allow) {
        setSurfaceError("Add an allow rule first in Scope & Reports before populating traffic.");
        return;
      }
      const base = allow.pattern.replace(/\*$|\+$/, "").replace(/\/$/, "");
      const items = ["alice", "bob"].map((role) => ({
        url: `${base}/api/orders/1`,
        method: "GET",
        status: 200,
        source: "demo",
        role,
        request: "GET /api/orders/1 HTTP/1.1",
        response: '{"id":1,"owner":"alice"}',
      }));
      const r = await api.importTraffic(pid, items);
      setSurfaceNote(`Loaded ${r.imported} simulated requests (alice & bob on /api/orders/1).`);
      loadInventory();
    } catch (e: any) {
      setSurfaceError(String(e));
    } finally {
      setSurfaceLoading(false);
    }
  };

  const handleReplay = async () => {
    try {
      setReplayBusy(true);
      setReplayResult(null);
      const res = await api.replayProbe(pid, {
        method: replayMethod,
        url: replayUrl,
        body: replayBody || undefined,
      });
      setReplayResult(res);
    } catch (e: any) {
      setReplayResult({ error: String(e) });
    } finally {
      setReplayBusy(false);
    }
  };

  const sendToReplayer = (ep: any) => {
    setReplayMethod(ep.method || "GET");
    setReplayUrl(ep.url || ep.path_template || "");
    setActiveSection("replayer");
  };

  const probeWithAi = async (ep: any) => {
    try {
      const target = `${ep.method || "GET"} ${ep.path_template || ep.url}`;
      await api.instructAgent(
        pid,
        `Deeply investigate endpoint ${target} for IDOR, broken authorization, injection (SQLi/XSS/SSTI), and parameter tampering.`
      );
      setSurfaceNote(`AI directive queued for ${target}.`);
      if (onNavigateToOps) onNavigateToOps();
    } catch (e: any) {
      setSurfaceError(`Failed to queue AI probe: ${e?.message || e}`);
    }
  };

  return (
    <div style={{ padding: "16px 20px", maxWidth: 1320, margin: "0 auto", width: "100%", display: "flex", flexDirection: "column", gap: 14 }}>
      {/* KPI Strip */}
      <div className="kpi-strip">
        <div className="kpi-card">
          <span className="tac-label">Discovered Assets</span>
          <div className="row" style={{ justifyContent: "space-between", alignItems: "baseline" }}>
            <span className="kpi-value">{assets.length}</span>
            <Server size={15} style={{ color: "var(--cyan)" }} />
          </div>
        </div>
        <div className="kpi-card">
          <span className="tac-label">Mapped Endpoints</span>
          <div className="row" style={{ justifyContent: "space-between", alignItems: "baseline" }}>
            <span className="kpi-value" style={{ color: "var(--cyan)" }}>{rows ? rows.length : 0}</span>
            <Globe size={15} style={{ color: "var(--cyan)" }} />
          </div>
        </div>
        <div className="kpi-card">
          <span className="tac-label">Attention Radar</span>
          <div className="row" style={{ justifyContent: "space-between", alignItems: "baseline" }}>
            <span className="kpi-value" style={{ color: attention.length > 0 ? "var(--amber)" : "var(--emerald)" }}>
              {attention.length}
            </span>
            <AlertTriangle size={15} style={{ color: attention.length > 0 ? "var(--amber)" : "var(--muted)" }} />
          </div>
        </div>
        <div className="kpi-card">
          <span className="tac-label">Scope Guard</span>
          <div className="row" style={{ justifyContent: "space-between", alignItems: "baseline" }}>
            <span className="mono" style={{ fontSize: 15, fontWeight: 700, color: "var(--emerald)" }}>ENFORCED</span>
            <ShieldCheck size={15} style={{ color: "var(--emerald)" }} />
          </div>
        </div>
      </div>

      {/* Sub-Navigation Bar */}
      <div className="tac-panel" style={{ padding: "8px 12px", display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
        <div className="row" style={{ gap: 6 }}>
          <button
            type="button"
            className={`nav-btn small${activeSection === "surface" ? " active" : ""}`}
            onClick={() => {
              setActiveSection("surface");
              loadInventory();
            }}
          >
            <Globe size={13} /> Surface Matrix ({rows ? rows.length : 0})
          </button>
          <button
            type="button"
            className={`nav-btn small${activeSection === "recon" ? " active" : ""}`}
            onClick={() => setActiveSection("recon")}
          >
            <Radar size={13} /> Recon &amp; Categorized Findings
          </button>
          <button
            type="button"
            className={`nav-btn small${activeSection === "import" ? " active" : ""}`}
            onClick={() => setActiveSection("import")}
          >
            <Upload size={13} /> Proxy Ingest (Burp / ZAP / Nuclei)
          </button>
          <button
            type="button"
            className={`nav-btn small${activeSection === "replayer" ? " active" : ""}`}
            onClick={() => setActiveSection("replayer")}
          >
            <Repeat size={13} /> HTTP Replayer
          </button>
        </div>

        <button type="button" className="ghost small" onClick={loadInventory} disabled={surfaceLoading}>
          <RefreshCw size={12} /> Refresh
        </button>
      </div>

      {/* SECTION 1: SURFACE MATRIX */}
      {activeSection === "surface" && (
        <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          {surfaceError && <div className="alert err">{surfaceError}</div>}
          {surfaceNote && <div className="alert ok">{surfaceNote}</div>}

          {/* Assets & Attention Split */}
          {(assets.length > 0 || attention.length > 0) && (
            <div style={{ display: "grid", gridTemplateColumns: attention.length > 0 && assets.length > 0 ? "1fr 1fr" : "1fr", gap: 12 }}>
              {assets.length > 0 && (
                <div className="tac-panel">
                  <div className="tac-panel-header">
                    <span className="tac-label">Host &amp; Service Topology ({assets.length})</span>
                    <Server size={13} style={{ color: "var(--cyan)" }} />
                  </div>
                  <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(210px, 1fr))", gap: 8 }}>
                    {assets.map((a: any) => (
                      <div
                        key={a.id}
                        style={{
                          padding: "10px 12px",
                          background: "var(--bg-void)",
                          border: "1px solid var(--border)",
                          borderRadius: "var(--radius-md)",
                        }}
                      >
                        <div className="mono xs" style={{ color: "var(--cyan)", fontWeight: 700 }}>
                          {a.scheme}://{a.display}
                        </div>
                        <div className="xs muted" style={{ marginTop: 2 }}>{a.service || "http-service"}</div>
                        <div className="mono xs" style={{ marginTop: 6, color: "var(--text-dim)" }}>
                          {a.endpoints} endpoints
                          {Object.entries(a.by_priority || {}).map(([p, n]) => ` · ${n} ${p}`).join("")}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {attention.length > 0 && (
                <div className="tac-panel" style={{ borderColor: "rgba(245, 158, 11, 0.35)" }}>
                  <div className="tac-panel-header">
                    <span className="tac-label" style={{ color: "var(--amber)" }}>
                      Priority Blind-Spots ({attention.length})
                    </span>
                    <AlertTriangle size={13} style={{ color: "var(--amber)" }} />
                  </div>
                  <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                    {attention.slice(0, 5).map((a: any, i: number) => (
                      <div
                        key={i}
                        style={{
                          padding: "7px 10px",
                          background: "var(--bg-void)",
                          borderRadius: "var(--radius-sm)",
                          borderLeft: "2px solid var(--amber)",
                        }}
                      >
                        <div className="small" style={{ fontWeight: 600 }}>{a.title}</div>
                        <div className="xs muted">{a.detail}</div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Scope Pre-Flight + Search Controls */}
          <div className="tac-panel" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <div className="row" style={{ justifyContent: "space-between", gap: 10, flexWrap: "wrap" }}>
              <div className="row" style={{ flex: 1, minWidth: 260 }}>
                <div style={{ position: "relative", flex: 1, display: "flex", alignItems: "center" }}>
                  <Search size={13} style={{ position: "absolute", left: 10, color: "var(--muted)" }} />
                  <input
                    className="mono"
                    style={{ width: "100%", paddingLeft: 30 }}
                    placeholder="Filter endpoints by path, method, or host..."
                    value={q}
                    onChange={(e) => setQ(e.target.value)}
                    onKeyDown={(e) => e.key === "Enter" && loadInventory()}
                  />
                </div>
                <select value={priorityFilter} onChange={(e) => setPriorityFilter(e.target.value)} style={{ width: 120 }}>
                  <option value="">All Priority</option>
                  <option value="P1">P1 Critical</option>
                  <option value="P2">P2 Medium</option>
                  <option value="P3">P3 Low</option>
                </select>
                <button type="button" className="ghost small" onClick={loadInventory}>
                  Filter
                </button>
              </div>

              <button type="button" className="ghost small" onClick={loadDemoTraffic}>
                <Database size={12} /> Seed Demo Traffic
              </button>
            </div>

            {/* Instant Scope Check */}
            <div className="row" style={{ paddingTop: 8, borderTop: "1px solid var(--border)" }}>
              <span className="tac-label">Scope Check:</span>
              <input
                className="mono"
                style={{ flex: 1, minWidth: 220 }}
                value={scopeUrl}
                onChange={(e) => setScopeUrl(e.target.value)}
                placeholder="https://target.com/api/v1/users/1"
              />
              <button type="button" className="cyan small" onClick={handleScopeCheck}>
                Verify Scope
              </button>
              {scopeVerdict && (
                <span className={`badge ${scopeVerdict.decision === "allow" ? "allowed" : "deny"}`}>
                  {scopeVerdict.decision.toUpperCase()} ({scopeVerdict.rule})
                </span>
              )}
            </div>
          </div>

          {/* Endpoint Matrix Table */}
          <div className="tac-panel" style={{ padding: 0, overflow: "hidden" }}>
            {!rows || rows.length === 0 ? (
              <div className="empty" style={{ border: "none", padding: 36 }}>
                No endpoints discovered yet. Launch the Recon Pipeline, ingest Burp/ZAP traffic, or seed demo traffic.
              </div>
            ) : (
              <table>
                <thead>
                  <tr>
                    <th>Method</th>
                    <th>Path / Endpoint</th>
                    <th>Source</th>
                    <th>Priority</th>
                    <th style={{ textAlign: "right" }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((ep: any) => (
                    <tr key={ep.id}>
                      <td>
                        <span className={`badge method ${(ep.method || "GET").toLowerCase()}`}>
                          {ep.method || "GET"}
                        </span>
                      </td>
                      <td className="mono small" style={{ color: "var(--text)" }}>
                        {ep.path_template || ep.url}
                      </td>
                      <td>
                        <span className="badge">{ep.source || "agent"}</span>
                      </td>
                      <td>
                        <select
                          value={ep.priority || ""}
                          onChange={(e) => handlePriority(ep.id, e.target.value)}
                          style={{ padding: "3px 7px", fontSize: 11 }}
                        >
                          <option value="">Auto</option>
                          <option value="P1">P1</option>
                          <option value="P2">P2</option>
                          <option value="P3">P3</option>
                        </select>
                      </td>
                      <td style={{ textAlign: "right" }}>
                        <div className="row" style={{ gap: 6, justifyContent: "flex-end" }}>
                          <button type="button" className="cyan small" onClick={() => probeWithAi(ep)} title="Tell AI to investigate this endpoint">
                            <Zap size={11} /> Probe AI
                          </button>
                          <button type="button" className="ghost small" onClick={() => sendToReplayer(ep)}>
                            <Play size={11} /> Replay
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {/* SECTION 2: RECON PIPELINE */}
      {activeSection === "recon" && (
        <div className="tac-panel">
          <ReconPanel pid={pid} />
        </div>
      )}

      {/* SECTION 3: PROXY TRAFFIC INGEST */}
      {activeSection === "import" && (
        <div className="tac-panel" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <div className="tac-panel-header">
            <span className="tac-label">Proxy &amp; Scanner Traffic Ingest</span>
            <div className="row" style={{ gap: 6 }}>
              {(["burp", "zap", "nuclei"] as const).map((fmt) => (
                <button
                  key={fmt}
                  type="button"
                  className={`chip${toolFormat === fmt ? " active" : ""}`}
                  onClick={() => setToolFormat(fmt)}
                >
                  {fmt.toUpperCase()}
                </button>
              ))}
            </div>
          </div>

          <p className="dim small" style={{ margin: 0 }}>
            Paste exported JSON/XML from {toolFormat.toUpperCase()}. Out-of-scope URLs are automatically filtered by the
            Scope Guard before entering the attack surface.
          </p>

          <textarea
            className="mono"
            style={{ minHeight: 200, width: "100%" }}
            placeholder={`Paste ${toolFormat.toUpperCase()} export payload here...`}
            value={trafficPayload}
            onChange={(e) => setTrafficPayload(e.target.value)}
          />

          <div className="row" style={{ justifyContent: "space-between" }}>
            <button type="button" onClick={handleImportTraffic} disabled={importLoading || !trafficPayload.trim()}>
              <Upload size={13} /> {importLoading ? "Ingesting..." : `Ingest ${toolFormat.toUpperCase()} Payload`}
            </button>
            {importStatus && <span className="mono small" style={{ color: "var(--emerald)" }}>{importStatus}</span>}
          </div>
        </div>
      )}

      {/* SECTION 4: SAFE HTTP REPLAYER */}
      {activeSection === "replayer" && (
        <div className="tac-panel" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <div className="tac-panel-header">
            <span className="tac-label">Scope-Guarded HTTP Request Replayer</span>
            <span className="badge allowed">SCOPE ENFORCED</span>
          </div>

          <div className="row" style={{ gap: 8 }}>
            <select value={replayMethod} onChange={(e) => setReplayMethod(e.target.value)} style={{ width: 100 }}>
              {["GET", "POST", "PUT", "PATCH", "DELETE"].map((m) => (
                <option key={m} value={m}>{m}</option>
              ))}
            </select>
            <input
              className="mono"
              style={{ flex: 1 }}
              value={replayUrl}
              onChange={(e) => setReplayUrl(e.target.value)}
              placeholder="http://localhost:3000/rest/basket/1"
            />
            <button type="button" onClick={handleReplay} disabled={replayBusy}>
              <Play size={13} /> {replayBusy ? "Sending..." : "Send Request"}
            </button>
          </div>

          <textarea
            className="mono"
            style={{ minHeight: 80, width: "100%" }}
            value={replayBody}
            onChange={(e) => setReplayBody(e.target.value)}
            placeholder="Optional JSON / raw request body..."
          />

          {replayResult && (
            <div>
              <span className="tac-label" style={{ display: "block", marginBottom: 6 }}>Response Output</span>
              <pre className="dump" style={{ maxHeight: 340, margin: 0 }}>
                {JSON.stringify(replayResult, null, 2)}
              </pre>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
