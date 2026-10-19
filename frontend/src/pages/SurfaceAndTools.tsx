import { Fragment, useState, useEffect } from "react";
import { api } from "../api/client";
import { ReconPanel } from "../components/ReconPanel";

export function SurfaceAndTools({
  pid,
  setPid,
  projects,
}: {
  pid: number;
  setPid: (n: number) => void;
  projects?: { id: number; name: string }[];
}) {
  const [activeSection, setActiveSection] = useState<"surface" | "import" | "replayer" | "recon">("surface");

  // Attack Surface state
  const [q, setQ] = useState("");
  const [rows, setRows] = useState<any[] | null>(null);
  const [assets, setAssets] = useState<any[]>([]);
  const [attention, setAttention] = useState<any[]>([]);
  const [priorityFilter, setPriorityFilter] = useState("");
  const [expandedId, setExpandedId] = useState<number | null>(null);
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
      } catch (e) {
        throw new Error("Invalid JSON: Paste a valid JSON array or object exported from Burp, ZAP, or Nuclei.");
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
        `Successfully ingested from ${toolFormat.toUpperCase()}: ${res.imported_records ?? res.imported ?? 0} endpoints recorded (${res.blocked ?? 0} out-of-scope ignored).`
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
        setSurfaceError("Add an allow rule first in Scope & Reports tab before populating traffic.");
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
      setSurfaceNote(`Loaded ${r.imported} simulated requests. Both alice & bob observed order #1.`);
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

  return (
    <section>
      {/* Overview Card */}
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
          <div>
            <h3 style={{ margin: 0 }}>Attack Surface, Proxy Ingestion &amp; Replayer</h3>
            <p className="section-sub" style={{ margin: "4px 0 0" }}>
              Explore discovered endpoints, feed HTTP history from your favorite proxies (Burp Suite, OWASP ZAP, Nuclei), and re-test requests safely with automatic scope enforcement.
            </p>
          </div>
          <span className="badge t1">
            {rows ? `${rows.length} Endpoints Discovered` : "Loading..."}
          </span>
        </div>
      </div>

      {/* Sub-navigation tabs with clear role badges */}
      <div className="row" style={{ gap: 10, marginBottom: 16 }}>
        <button
          type="button"
          className={`nav-btn${activeSection === "surface" ? " active" : ""}`}
          style={{ width: "auto", padding: "8px 16px" }}
          onClick={() => setActiveSection("surface")}
        >
          🌐 Discovered Attack Surface ({rows ? rows.length : 0})
        </button>
        <button
          type="button"
          className={`nav-btn${activeSection === "import" ? " active" : ""}`}
          style={{ width: "auto", padding: "8px 16px" }}
          onClick={() => setActiveSection("import")}
        >
          📥 Ingest Proxy Traffic (Burp / ZAP / Nuclei)
        </button>
        <button
          type="button"
          className={`nav-btn${activeSection === "replayer" ? " active" : ""}`}
          style={{ width: "auto", padding: "8px 16px" }}
          onClick={() => setActiveSection("replayer")}
        >
          🔁 Safe Request Replayer &amp; Scope Guard
        </button>
        <button
          type="button"
          className={`nav-btn${activeSection === "recon" ? " active" : ""}`}
          style={{ width: "auto", padding: "8px 16px" }}
          onClick={() => setActiveSection("recon")}
        >
          🛰️ Recon Pipeline (subfinder→nuclei)
        </button>
      </div>

      {/* SECTION 1: ATTACK SURFACE */}
      {activeSection === "surface" && (
        <div>
          {surfaceError && <div className="alert error" role="alert">{surfaceError}</div>}
          {surfaceNote && <div className="alert ok" role="status">{surfaceNote}</div>}

          {attention.length > 0 && (
            <div className="card" style={{ marginBottom: 16, borderColor: "var(--amber)" }}>
              <strong style={{ fontSize: 14 }}>⚠️ Needs attention ({attention.length})</strong>
              <p className="muted small" style={{ margin: "4px 0 8px" }}>
                Ranked anti-forget list: uncovered critical endpoints, untested params, interesting ports, stalled hypotheses.
              </p>
              <ul className="small" style={{ margin: 0, paddingLeft: 18 }}>
                {attention.slice(0, 5).map((a: any, i: number) => (
                  <li key={i}><strong>{a.title}</strong> <span className="muted">— {a.detail}</span></li>
                ))}
              </ul>
            </div>
          )}

          {assets.length > 0 && (
            <div className="grid" style={{ gridTemplateColumns: "repeat(auto-fill, minmax(240px, 1fr))", gap: 10, marginBottom: 16 }}>
              {assets.map((a: any) => (
                <div key={a.id} className="proj-card">
                  <div className="pid">{a.scheme}://{a.display}</div>
                  <div className="pname mono" style={{ fontSize: 13 }}>{a.service || "unknown service"}</div>
                  <span className="muted small">
                    {a.endpoints} endpoints
                    {Object.entries(a.by_priority || {}).map(([p, n]) => ` · ${n} ${p}`).join("")}
                  </span>
                </div>
              ))}
            </div>
          )}

          <div className="card" style={{ marginBottom: 16 }}>
            <div className="row" style={{ justifyContent: "space-between", alignItems: "center", marginBottom: 10 }}>
              <strong style={{ fontSize: 14 }}>🎯 Instant Scope Pre-Flight Verification</strong>
              <span className="muted small">Tests an arbitrary URL against the project's strict regex and wildcard scope rules.</span>
            </div>
            <div className="row" style={{ gap: 8, margin: 0 }}>
              <input
                className="mono"
                aria-label="URL to check against scope"
                value={scopeUrl}
                onChange={(e) => setScopeUrl(e.target.value)}
                style={{ flex: 1 }}
                placeholder="http://example.com/api/test"
              />
              <button onClick={handleScopeCheck}>Verify Scope</button>
              {scopeVerdict && (
                <span className={`badge ${scopeVerdict.decision === "allowed" ? "allowed" : "denied"}`}>
                  {scopeVerdict.decision.toUpperCase()} via {scopeVerdict.rule}
                </span>
              )}
            </div>
          </div>

          <div className="card">
            <div className="row" style={{ justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
              <div>
                <strong style={{ fontSize: 15 }}>Discovered Endpoints Inventory</strong>
                <p className="muted small" style={{ margin: "2px 0 0" }}>
                  Endpoints automatically extracted from web spidering, proxy feeds, and agent discovery. Dynamic IDs are folded into <code className="mono">{"{id}"}</code> templates.
                </p>
              </div>
              <div className="row" style={{ margin: 0, gap: 8 }}>
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    loadInventory();
                  }}
                  style={{ display: "flex", gap: 6, margin: 0 }}
                >
                  <input
                    value={q}
                    onChange={(e) => setQ(e.target.value)}
                    placeholder="Filter endpoints e.g. /api/users..."
                    style={{ width: 200 }}
                  />
                  <select value={priorityFilter} onChange={(e) => setPriorityFilter(e.target.value)}
                    aria-label="filter by priority" style={{ width: 110 }}>
                    <option value="">all priorities</option>
                    <option value="critical">critical</option>
                    <option value="high">high</option>
                    <option value="normal">normal</option>
                    <option value="low">low</option>
                  </select>
                  <button type="submit" className="ghost">Filter</button>
                </form>
                <button type="button" className="ghost" onClick={loadDemoTraffic}>
                  Load Demo Data
                </button>
              </div>
            </div>

            {surfaceLoading && (
              <div aria-busy="true">
                <div className="skeleton" />
                <div className="skeleton" />
                <div className="skeleton" />
              </div>
            )}

            {!surfaceLoading && (!rows || rows.length === 0) && (
              <div className="empty">
                No endpoints registered yet for this target. Ingest proxy logs (Burp/ZAP) or launch the agent to crawl the site.
              </div>
            )}

            {!surfaceLoading && rows && rows.length > 0 && (
              <table>
                <thead>
                  <tr>
                    <th>Method</th>
                    <th>Route / Pattern</th>
                    <th>Priority</th>
                    <th>Params</th>
                    <th>Observed Count</th>
                    <th>Status Codes</th>
                    <th>Roles Observed</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((r, i) => (
                    <Fragment key={r.id || i}>
                      <tr>
                        <td>
                          <span className={`badge method ${r.method?.toLowerCase()}`}>
                            {r.method}
                          </span>
                        </td>
                        <td className="mono" style={{ fontWeight: 600 }}>
                          <span className="muted small">{r.asset ? `${r.asset} ` : ""}</span>
                          {r.pattern || r.url}
                          {r.hypothesis_count > 0 && (
                            <span className="badge t1" style={{ marginLeft: 6, fontSize: 10 }}>
                              {r.hypothesis_count} hyp
                            </span>
                          )}
                        </td>
                        <td>
                          <span className={`badge risk-${r.priority === "critical" ? "high" : r.priority === "high" ? "medium" : "low"}`}>
                            {r.priority || "normal"}{r.priority_override ? "*" : ""}
                          </span>
                        </td>
                        <td>
                          {(r.params || []).length > 0 ? (
                            <button type="button" className="small ghost"
                              onClick={() => setExpandedId(expandedId === r.id ? null : r.id)}>
                              {r.params.length} params {expandedId === r.id ? "▴" : "▾"}
                            </button>
                          ) : (
                            <span className="muted small">—</span>
                          )}
                        </td>
                        <td>
                          <span className="badge t1">{r.observed_count || 1} hits</span>
                        </td>
                        <td className="mono small">
                          {r.status_codes ? r.status_codes.join(", ") : "200"}
                        </td>
                        <td>
                          {r.roles_seen ? (
                            <span className="badge">{r.roles_seen.join(", ")}</span>
                          ) : (
                            <span className="muted small">anonymous</span>
                          )}
                        </td>
                        <td>
                          <div className="row" style={{ margin: 0, gap: 6 }}>
                            <button
                              className="small ghost"
                              onClick={() => {
                                setReplayUrl(`http://${r.asset || ""}${r.pattern || r.url}`);
                                setReplayMethod(r.method || "GET");
                                setActiveSection("replayer");
                              }}
                            >
                              Send to Replayer ↗
                            </button>
                            <select
                              aria-label="set priority"
                              value={r.priority_override ? r.priority : ""}
                              onChange={(e) => handlePriority(r.id, e.target.value)}
                              style={{ fontSize: 11, padding: "2px 4px" }}
                            >
                              <option value="">auto</option>
                              <option value="critical">critical</option>
                              <option value="high">high</option>
                              <option value="normal">normal</option>
                              <option value="low">low</option>
                            </select>
                          </div>
                        </td>
                      </tr>
                      {expandedId === r.id && (r.params || []).length > 0 && (
                        <tr>
                          <td colSpan={8} style={{ background: "var(--panel-2)" }}>
                            <span className="muted small">Query params on </span>
                            <code className="mono small">{r.pattern}</code>
                            <span className="muted small">: </span>
                            {(r.params || []).map((p: string, j: number) => (
                              <code key={j} className="mono small" style={{ marginRight: 6, background: "var(--bg-soft)", padding: "1px 6px", borderRadius: 4 }}>{p}</code>
                            ))}
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {/* SECTION 2: PROXY TRAFFIC INGESTION */}
      {activeSection === "import" && (
        <div className="card">
          <div className="row" style={{ justifyContent: "space-between", alignItems: "flex-start", marginBottom: 12 }}>
            <div>
              <strong style={{ fontSize: 15 }}>Security Tool &amp; Proxy Ingestion Engine</strong>
              <p className="muted small" style={{ margin: "4px 0 0" }}>
                Import HTTP traffic or vulnerability scan results from your external tools into Hackbot. Out-of-scope targets are automatically dropped to maintain compliance.
              </p>
            </div>
            <div className="row" style={{ margin: 0, gap: 6 }}>
              {(["burp", "zap", "nuclei"] as const).map((t) => (
                <button
                  key={t}
                  type="button"
                  className={`chip small${toolFormat === t ? " active" : ""}`}
                  onClick={() => setToolFormat(t)}
                >
                  {t.toUpperCase()} {t === "nuclei" ? "Scan Findings" : "HTTP Proxy"}
                </button>
              ))}
            </div>
          </div>

          <div style={{ background: "var(--panel-2)", padding: 12, borderRadius: 8, marginBottom: 14 }}>
            <span style={{ fontSize: 12, fontWeight: 600 }}>
              {toolFormat === "burp" && "📋 Format: Export Burp Suite HTTP History items as JSON (or Logger++ / Burp JSON extension output)."}
              {toolFormat === "zap" && "📋 Format: OWASP ZAP exported HTTP messages or alerts JSON array."}
              {toolFormat === "nuclei" && "📋 Format: Nuclei CLI JSON output (-json or -jsonl) containing template execution findings."}
            </span>
          </div>

          <textarea
            rows={10}
            className="mono"
            style={{ width: "100%", fontSize: 12, marginBottom: 12 }}
            placeholder={`Paste JSON data from ${toolFormat.toUpperCase()} here...\n[\n  {\n    "url": "http://localhost:3000/api/users/profile",\n    "method": "GET",\n    "status": 200\n  }\n]`}
            value={trafficPayload}
            onChange={(e) => setTrafficPayload(e.target.value)}
          />

          <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
            <button
              onClick={handleImportTraffic}
              disabled={importLoading || !trafficPayload.trim()}
              style={{ fontWeight: 600 }}
            >
              {importLoading ? "Ingesting..." : `Ingest from ${toolFormat.toUpperCase()} →`}
            </button>
            {importStatus && (
              <span
                className="badge"
                style={{
                  color: importStatus.startsWith("Import Error") ? "var(--red)" : "var(--green)",
                }}
              >
                {importStatus}
              </span>
            )}
          </div>
        </div>
      )}

      {/* SECTION 3: SAFE REQUEST REPLAYER */}
      {activeSection === "replayer" && (
        <div className="card">
          <div style={{ marginBottom: 14 }}>
            <strong style={{ fontSize: 15 }}>Safe Request Replayer &amp; Interceptor</strong>
            <p className="muted small" style={{ margin: "4px 0 0" }}>
              Manually replay or modify requests against the target. Requests strictly pass through the Scope Engine — out-of-scope targets or dangerous payloads are blocked before leaving Hackbot.
            </p>
          </div>

          <div className="row" style={{ gap: 8, marginBottom: 12 }}>
            <select
              value={replayMethod}
              onChange={(e) => setReplayMethod(e.target.value)}
              style={{ width: 110, fontWeight: 700 }}
            >
              <option value="GET">GET</option>
              <option value="POST">POST</option>
              <option value="PUT">PUT</option>
              <option value="DELETE">DELETE</option>
              <option value="PATCH">PATCH</option>
            </select>
            <input
              type="text"
              className="mono"
              value={replayUrl}
              onChange={(e) => setReplayUrl(e.target.value)}
              style={{ flex: 1 }}
              placeholder="http://localhost:3000/api/..."
            />
            <button onClick={handleReplay} disabled={replayBusy} style={{ fontWeight: 600 }}>
              {replayBusy ? "Sending..." : "Send Request ⚡"}
            </button>
          </div>

          <div style={{ marginBottom: 14 }}>
            <label className="muted small" style={{ display: "block", marginBottom: 4 }}>
              Request Body (optional):
            </label>
            <textarea
              rows={3}
              className="mono"
              value={replayBody}
              onChange={(e) => setReplayBody(e.target.value)}
              placeholder='{"username": "admin"}'
              style={{ width: "100%", fontSize: 12 }}
            />
          </div>

          {replayResult && (
            <div style={{ marginTop: 16 }}>
              <div className="row" style={{ justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
                <strong>Replay Response</strong>
                {replayResult.status_code && (
                  <span className={`badge ${replayResult.status_code < 400 ? "allowed" : "risk-high"}`}>
                    Status: {replayResult.status_code}
                  </span>
                )}
                {replayResult.blocked && (
                  <span className="badge denied">BLOCKED BY SCOPE POLICY</span>
                )}
              </div>
              <pre className="dump" style={{ maxHeight: 280 }}>
                {JSON.stringify(replayResult, null, 2)}
              </pre>
            </div>
          )}
        </div>
      )}

      {/* SECTION 4: RECON PIPELINE */}
      {activeSection === "recon" && (
        <ReconPanel pid={pid} />
      )}
    </section>
  );
}
