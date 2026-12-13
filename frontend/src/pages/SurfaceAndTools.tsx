import { useEffect, useState } from "react";
import {
  Upload,
  Repeat,
  Play,
  GitCompare,
  Network,
  Activity,
  ShieldCheck,
  Download,
} from "lucide-react";
import { api } from "../api/client";
import { ExplorationGraph } from "../components/ExplorationGraph";
import { ReconSurface } from "../components/ReconSurface";

type Section = "findings" | "import" | "traffic" | "coverage" | "exploration" | "tools";

export function SurfaceAndTools({
  pid,
  initialRunId,
  onNavigateToOps,
}: {
  pid: number;
  setPid?: (n: number) => void;
  projects?: { id: number; name: string }[];
  initialRunId?: string;
  onNavigateToOps?: () => void;
}) {
  const [section, setSection] = useState<Section>("findings");
  const [error, setError] = useState("");

  const [toolFormat, setToolFormat] = useState<"burp" | "zap" | "nuclei" | "har">("burp");
  const [trafficPayload, setTrafficPayload] = useState("");
  const [importStatus, setImportStatus] = useState<string>("");
  const [importLoading, setImportLoading] = useState(false);

  const [trafficQuery, setTrafficQuery] = useState("");
  const [trafficItems, setTrafficItems] = useState<any[]>([]);
  const [trafficTotal, setTrafficTotal] = useState(0);
  const [trafficBusy, setTrafficBusy] = useState(false);
  const [trafficDetail, setTrafficDetail] = useState<any>(null);

  const [coverageLedger, setCoverageLedger] = useState<any>(null);
  const [explorationData, setExplorationData] = useState<{ nodes: any[]; edges: any[] }>({ nodes: [], edges: [] });
  const [browserLock, setBrowserLock] = useState<any>({ held_by_operator: false });
  const [noiseProfile, setNoiseProfile] = useState<string>("balanced");
  const [noiseMeta, setNoiseMeta] = useState<any>(null);

  useEffect(() => {
    api.getNoiseProfile(pid).then((res) => {
      setNoiseProfile(res.active || "balanced");
      setNoiseMeta(res);
    }).catch(() => {});
    api.browserStatus(pid).then(setBrowserLock).catch(() => {});
  }, [pid]);

  const loadTraffic = async () => {
    setTrafficBusy(true);
    try {
      const res = await api.listTraffic(pid, { q: trafficQuery, limit: 100 });
      setTrafficItems(res.items || []);
      setTrafficTotal(res.total || 0);
    } catch (e: any) {
      setError(e?.message || String(e));
    } finally {
      setTrafficBusy(false);
    }
  };

  const loadCoverage = async () => {
    try {
      setCoverageLedger(await api.getCoverageLedger(pid));
    } catch (e: any) {
      setError(e?.message || String(e));
    }
  };

  const [toolTab, setToolTab] = useState<"replayer" | "diff">("replayer");
  const [replayUrl, setReplayUrl] = useState("http://localhost:3000/rest/basket/1");
  const [replayMethod, setReplayMethod] = useState("GET");
  const [replayBody, setReplayBody] = useState("");
  const [replayResult, setReplayResult] = useState<any>(null);
  const [replayBusy, setReplayBusy] = useState(false);

  const [diffUrl, setDiffUrl] = useState("http://localhost:3000/rest/basket/1");
  const [diffMethod, setDiffMethod] = useState("GET");
  const [headerA, setHeaderA] = useState("");
  const [headerB, setHeaderB] = useState("");
  const [diffResult, setDiffResult] = useState<any>(null);
  const [diffBusy, setDiffBusy] = useState(false);

  const handleImportTraffic = async () => {
    try {
      setImportLoading(true);
      setImportStatus("");
      let parsed: any;
      try {
        parsed = JSON.parse(trafficPayload);
      } catch {
        throw new Error("Invalid JSON. Paste a valid Burp, ZAP, or Nuclei export.");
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
      } else if (toolFormat === "har") {
        res = await api.importHar(pid, parsed);
      } else {
        res = await api.nucleiImport(pid, parsed);
      }

      setImportStatus(
        `Imported ${res.imported_records ?? res.imported ?? 0} endpoints (${res.blocked ?? 0} out-of-scope blocked).`
      );
      setTrafficPayload("");
    } catch (e: any) {
      setImportStatus(`Import failed: ${e.message || e}`);
    } finally {
      setImportLoading(false);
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

  const runDiffReplay = async () => {
    try {
      setDiffBusy(true);
      setDiffResult(null);
      const parseHeader = (raw: string): Record<string, string> => {
        if (!raw.trim()) return {};
        try { return JSON.parse(raw); } catch { return {}; }
      };
      const res = await api.differentialReplay(pid, {
        url: diffUrl,
        method: diffMethod,
        headers_a: parseHeader(headerA),
        headers_b: parseHeader(headerB),
      });
      setDiffResult(res);
    } catch (e: any) {
      setDiffResult({ error: String(e) });
    } finally {
      setDiffBusy(false);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100%", minHeight: 0, overflow: "hidden" }}>
      <div
        className="toolbar"
        style={{
          borderRadius: 0,
          borderTop: "none",
          borderLeft: "none",
          borderRight: "none",
          padding: "8px 16px",
          flexShrink: 0,
        }}
      >
        <div className="toolbar-group">
          <button
            type="button"
            className={`page-tab${section === "findings" ? " active" : ""}`}
            onClick={() => setSection("findings")}
          >
            <Network size={13} /> Surface Map
          </button>
          <button
            type="button"
            className={`page-tab${section === "traffic" ? " active" : ""}`}
            onClick={() => { setSection("traffic"); loadTraffic(); }}
          >
            <Activity size={13} /> Traffic
          </button>
          <button
            type="button"
            className={`page-tab${section === "coverage" ? " active" : ""}`}
            onClick={() => { setSection("coverage"); loadCoverage(); }}
          >
            <ShieldCheck size={13} /> Coverage
          </button>
          <button
            type="button"
            className={`page-tab${section === "exploration" ? " active" : ""}`}
            onClick={async () => {
              setSection("exploration");
              try { setExplorationData(await api.getExplorationGraph(pid)); } catch {}
            }}
          >
            <Network size={13} /> Graph
          </button>
          <button
            type="button"
            className={`page-tab${section === "import" ? " active" : ""}`}
            onClick={() => setSection("import")}
          >
            <Upload size={13} /> Import
          </button>
          <button
            type="button"
            className={`page-tab${section === "tools" ? " active" : ""}`}
            onClick={() => setSection("tools")}
          >
            <Repeat size={13} /> Tools
          </button>
        </div>
        {error && <span className="mono xs" style={{ color: "var(--crimson)" }}>{error}</span>}
      </div>

      <div style={{ flex: 1, minHeight: 0, overflowY: "auto", padding: section === "findings" ? "12px 16px" : "18px 24px" }}>

      {section === "findings" && (
        <ReconSurface pid={pid} initialRunId={initialRunId} onNavigateToOps={onNavigateToOps} />
      )}

      {section === "traffic" && (
        <div className="tac-panel stack">
          <div className="section-head">
            <div>
              <h2 className="section-title">Captured HTTP Traffic ({trafficTotal})</h2>
              <p className="section-subtitle">Search captured exchanges, inspect redacted payloads, export HAR 1.2, or replay directly.</p>
            </div>
            <div className="row" style={{ gap: 8 }}>
              <button
                type="button"
                className="small"
                onClick={async () => {
                  const har = await api.exportHar(pid);
                  const blob = new Blob([JSON.stringify(har, null, 2)], { type: "application/json" });
                  const a = document.createElement("a");
                  a.href = URL.createObjectURL(blob);
                  a.download = `hackbot-project-${pid}.har`;
                  a.click();
                }}
              >
                <Download size={13} /> Export HAR
              </button>
            </div>
          </div>

          <div className="row" style={{ gap: 8 }}>
            <input
              className="mono small"
              style={{ flex: 1 }}
              value={trafficQuery}
              onChange={(e) => setTrafficQuery(e.target.value)}
              placeholder="Search URL, request, or response…"
            />
            <button type="button" onClick={loadTraffic} disabled={trafficBusy}>
              {trafficBusy ? "Searching…" : "Search"}
            </button>
          </div>

          {trafficItems.length === 0 ? (
            <div className="empty">No captured HTTP exchanges match. Import a HAR/Burp log or run the replayer.</div>
          ) : (
            <div style={{ border: "1px solid var(--border)", borderRadius: "var(--radius-md)", overflow: "hidden" }}>
              <table>
                <thead>
                  <tr>
                    <th>Method</th>
                    <th>URL</th>
                    <th>Status</th>
                    <th>Source</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {trafficItems.map((it) => (
                    <tr key={it.id}>
                      <td className="mono small">{it.method}</td>
                      <td className="mono xs" style={{ maxWidth: 380, overflow: "hidden", textOverflow: "ellipsis" }}>{it.url}</td>
                      <td className="mono small">{it.status_code}</td>
                      <td className="mono xs dim">{it.source}</td>
                      <td className="row" style={{ gap: 6 }}>
                        <button type="button" className="small" onClick={async () => setTrafficDetail(await api.getTrafficDetail(pid, it.id))}>
                          Inspect
                        </button>
                        <button
                          type="button"
                          className="small cyan"
                          onClick={async () => {
                            const res = await api.replayExchange(pid, it.id);
                            setTrafficDetail({ ...it, replay_result: res });
                          }}
                        >
                          <Play size={11} /> Replay
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {trafficDetail && (
            <pre className="dump" style={{ maxHeight: 320, margin: 0 }}>
              {JSON.stringify(trafficDetail, null, 2)}
            </pre>
          )}
        </div>
      )}

      {section === "coverage" && (
        <div className="tac-panel stack">
          <div className="section-head">
            <div>
              <h2 className="section-title">Coverage Ledger</h2>
              <p className="section-subtitle">
                Tracks tested vs untested surfaces per risk class so untested endpoints never read as clean.
              </p>
            </div>
            {coverageLedger && (
              <span className="badge cyan">
                Completeness: {coverageLedger.completeness_pct}% · Gaps: {coverageLedger.gap_count}
              </span>
            )}
          </div>

          {coverageLedger ? (
            <div className="stack">
              <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
                {Object.entries(coverageLedger.counts || {}).map(([k, v]: any) => (
                  <span key={k} className="badge">{k}: {v}</span>
                ))}
              </div>
              {coverageLedger.gaps?.length > 0 && (
                <div>
                  <span className="tac-label" style={{ display: "block", marginBottom: 6 }}>Top Coverage Gaps</span>
                  <div className="stack" style={{ gap: 6 }}>
                    {coverageLedger.gaps.slice(0, 15).map((g: any, idx: number) => (
                      <div key={idx} className="mono xs" style={{ padding: "6px 10px", border: "1px solid var(--border)", borderRadius: 6 }}>
                        <strong>[{g.kind}]</strong> {g.surface} ({g.risk_area}) — {g.detail}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          ) : (
            <div className="empty">Loading coverage ledger…</div>
          )}
        </div>
      )}

      {section === "import" && (
        <div className="tac-panel stack">
          <div className="section-head">
            <div>
              <h2 className="section-title">Import proxy or scanner traffic</h2>
              <p className="section-subtitle">Out-of-scope URLs are filtered by the scope guard before import.</p>
            </div>
            <div className="row" style={{ gap: 6 }}>
              {(["burp", "zap", "nuclei", "har"] as const).map((fmt) => (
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

          <textarea
            className="mono"
            style={{ minHeight: 220, width: "100%" }}
            placeholder={`Paste ${toolFormat.toUpperCase()} export payload here…`}
            value={trafficPayload}
            onChange={(e) => setTrafficPayload(e.target.value)}
          />

          <div className="row" style={{ justifyContent: "space-between" }}>
            <button type="button" className="primary" onClick={handleImportTraffic} disabled={importLoading || !trafficPayload.trim()}>
              <Upload size={13} /> {importLoading ? "Importing…" : `Import ${toolFormat.toUpperCase()}`}
            </button>
            {importStatus && <span className="mono small" style={{ color: "var(--emerald)" }}>{importStatus}</span>}
          </div>
        </div>
      )}

      {section === "exploration" && (
        <div className="tac-panel stack">
          <div className="section-head">
            <div>
              <h2 className="section-title">Exploration Graph & Browser Take-Over</h2>
              <p className="section-subtitle">
                Dual-graph reasoning lineage (goal → intent → fact → finding) and shared browser operator lock.
              </p>
            </div>
            <div className="row" style={{ gap: 8 }}>
              {browserLock?.held_by_operator ? (
                <button
                  type="button"
                  className="small emerald"
                  onClick={async () => setBrowserLock(await api.browserHandback(pid))}
                >
                  Hand Back Browser
                </button>
              ) : (
                <button
                  type="button"
                  className="small cyan"
                  onClick={async () => setBrowserLock(await api.browserTakeover(pid, "manual_auth"))}
                >
                  Take Over Browser (2FA/Login)
                </button>
              )}
              <button
                type="button"
                className="small"
                onClick={async () => {
                  const arch = await api.exportArchive(pid);
                  const blob = new Blob([JSON.stringify(arch, null, 2)], { type: "application/json" });
                  const a = document.createElement("a");
                  a.href = URL.createObjectURL(blob);
                  a.download = `hackbot-archive-${pid}.json`;
                  a.click();
                }}
              >
                <Download size={13} /> Export Archive
              </button>
            </div>
          </div>
          <ExplorationGraph nodes={explorationData.nodes} edges={explorationData.edges} />
        </div>
      )}

      {section === "tools" && (
        <div className="stack">
          <div className="tac-panel row" style={{ justifyContent: "space-between", flexWrap: "wrap", gap: 10 }}>
            <div>
              <span className="tac-label">Target Noise Governor</span>
              <div className="small dim">Controls per-host RPS, jitter, 429/503 backoff, and scanner rate flags.</div>
            </div>
            <div className="row" style={{ gap: 6 }}>
              {(["off", "quiet", "balanced", "aggressive"] as const).map((prof) => (
                <button
                  key={prof}
                  type="button"
                  className={`chip${noiseProfile === prof ? " active" : ""}`}
                  onClick={async () => {
                    const res = await api.setNoiseProfile(pid, prof);
                    setNoiseProfile(res.active || prof);
                    setNoiseMeta(res);
                  }}
                >
                  {prof.toUpperCase()}
                </button>
              ))}
            </div>
            {noiseMeta?.scanner_flags?.nuclei && (
              <div className="mono xs dim" style={{ width: "100%" }}>
                nuclei: {noiseMeta.scanner_flags.nuclei.join(" ")} · httpx: {noiseMeta.scanner_flags.httpx?.join(" ")}
              </div>
            )}
          </div>
          <div className="page-tabs">
            <button
              type="button"
              className={`page-tab${toolTab === "replayer" ? " active" : ""}`}
              onClick={() => setToolTab("replayer")}
            >
              <Play size={13} /> HTTP replayer
            </button>
            <button
              type="button"
              className={`page-tab${toolTab === "diff" ? " active" : ""}`}
              onClick={() => setToolTab("diff")}
            >
              <GitCompare size={13} /> A/B differential
            </button>
          </div>

          {toolTab === "replayer" && (
            <div className="tac-panel stack">
              <div>
                <h2 className="section-title">HTTP replayer</h2>
                <p className="section-subtitle">Requests are checked against the project scope before they are sent.</p>
              </div>

              <div className="row" style={{ gap: 8 }}>
                <select value={replayMethod} onChange={(e) => setReplayMethod(e.target.value)} style={{ width: 100 }}>
                  {["GET", "POST", "PUT", "PATCH", "DELETE"].map((m) => (
                    <option key={m} value={m}>{m}</option>
                  ))}
                </select>
                <input
                  className="mono"
                  style={{ flex: 1, minWidth: 220 }}
                  value={replayUrl}
                  onChange={(e) => setReplayUrl(e.target.value)}
                  placeholder="http://localhost:3000/api/orders/1"
                />
                <button type="button" onClick={handleReplay} disabled={replayBusy}>
                  <Play size={13} /> {replayBusy ? "Sending…" : "Send"}
                </button>
              </div>

              <textarea
                className="mono"
                style={{ minHeight: 90, width: "100%" }}
                value={replayBody}
                onChange={(e) => setReplayBody(e.target.value)}
                placeholder="Optional request body…"
              />

              {replayResult && (
                <div>
                  <span className="tac-label" style={{ display: "block", marginBottom: 6 }}>Response</span>
                  <pre className="dump" style={{ maxHeight: 340, margin: 0 }}>
                    {JSON.stringify(replayResult, null, 2)}
                  </pre>
                </div>
              )}
            </div>
          )}

          {toolTab === "diff" && (
            <div className="tac-panel stack">
              <div>
                <h2 className="section-title">A/B differential replay</h2>
                <p className="section-subtitle">
                  Replay one request with two role tokens and compare the responses to detect broken authorization.
                </p>
              </div>

              <div className="row" style={{ gap: 8 }}>
                <select value={diffMethod} onChange={(e) => setDiffMethod(e.target.value)} style={{ width: 100 }}>
                  {["GET", "POST", "PUT", "PATCH", "DELETE"].map((m) => (
                    <option key={m} value={m}>{m}</option>
                  ))}
                </select>
                <input
                  className="mono"
                  style={{ flex: 1, minWidth: 220 }}
                  value={diffUrl}
                  onChange={(e) => setDiffUrl(e.target.value)}
                  placeholder="http://localhost:3000/api/orders/1"
                />
                <button type="button" className="primary" onClick={runDiffReplay} disabled={diffBusy}>
                  <GitCompare size={13} /> {diffBusy ? "Replaying…" : "Run A/B"}
                </button>
              </div>

              <div className="split">
                <div>
                  <span className="tac-label" style={{ display: "block", marginBottom: 4 }}>Role A headers (owner)</span>
                  <textarea
                    className="mono"
                    style={{ width: "100%", minHeight: 72 }}
                    value={headerA}
                    onChange={(e) => setHeaderA(e.target.value)}
                    placeholder='{"Authorization": "Bearer owner_token"}'
                  />
                </div>
                <div>
                  <span className="tac-label" style={{ display: "block", marginBottom: 4 }}>Role B headers (attacker)</span>
                  <textarea
                    className="mono"
                    style={{ width: "100%", minHeight: 72 }}
                    value={headerB}
                    onChange={(e) => setHeaderB(e.target.value)}
                    placeholder='{"Authorization": "Bearer attacker_token"}'
                  />
                </div>
              </div>

              {diffResult && !diffResult.error && (
                <div>
                  <div className="row" style={{ gap: 10, marginBottom: 8 }}>
                    <span className={`badge ${diffResult.diff?.identical ? "risk-high" : "allowed"}`}>
                      {diffResult.diff?.identical ? "Identical responses (IDOR suspected)" : "Responses differ"}
                    </span>
                    <span className="mono xs muted">
                      Similarity: {(diffResult.diff?.similarity * 100)?.toFixed(1)}%
                    </span>
                  </div>
                  <pre className="dump" style={{ maxHeight: 300, margin: 0 }}>
                    {diffResult.diff?.diff || "(No differences observed)"}
                  </pre>
                </div>
              )}
              {diffResult?.error && <div className="alert err">{diffResult.error}</div>}
            </div>
          )}
        </div>
      )}
      </div>
    </div>
  );
}
