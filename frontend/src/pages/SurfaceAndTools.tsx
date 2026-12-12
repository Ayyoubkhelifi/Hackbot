import { useState } from "react";
import {
  Upload,
  Repeat,
  Play,
  GitCompare,
  Network,
} from "lucide-react";
import { api } from "../api/client";
import { PageHeader } from "../components/PageHeader";
import { ReconSurface } from "../components/ReconSurface";

type Section = "findings" | "import" | "tools";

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

  const [toolFormat, setToolFormat] = useState<"burp" | "zap" | "nuclei">("burp");
  const [trafficPayload, setTrafficPayload] = useState("");
  const [importStatus, setImportStatus] = useState<string>("");
  const [importLoading, setImportLoading] = useState(false);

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
    <div className="page">
      <PageHeader
        eyebrow="Attack surface"
        title="Surface"
        subtitle="A navigable recon map: target → subdomains → URLs, endpoints, files and parameters. Import traffic or replay requests without leaving the surface."
      />

      {error && <div className="alert err">{error}</div>}

      <div className="page-tabs">
        <button
          type="button"
          className={`page-tab${section === "findings" ? " active" : ""}`}
          onClick={() => setSection("findings")}
        >
          <Network size={13} /> Recon map
        </button>
        <button
          type="button"
          className={`page-tab${section === "import" ? " active" : ""}`}
          onClick={() => setSection("import")}
        >
          <Upload size={13} /> Import traffic
        </button>
        <button
          type="button"
          className={`page-tab${section === "tools" ? " active" : ""}`}
          onClick={() => setSection("tools")}
        >
          <Repeat size={13} /> Request tools
        </button>
      </div>

      {section === "findings" && (
        <ReconSurface pid={pid} initialRunId={initialRunId} onNavigateToOps={onNavigateToOps} />
      )}

      {section === "import" && (
        <div className="tac-panel stack">
          <div className="section-head">
            <div>
              <h2 className="section-title">Import proxy or scanner traffic</h2>
              <p className="section-subtitle">Out-of-scope URLs are filtered by the scope guard before import.</p>
            </div>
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

          <textarea
            className="mono"
            style={{ minHeight: 220, width: "100%" }}
            placeholder={`Paste ${toolFormat.toUpperCase()} export payload here…`}
            value={trafficPayload}
            onChange={(e) => setTrafficPayload(e.target.value)}
          />

          <div className="row" style={{ justifyContent: "space-between" }}>
            <button type="button" onClick={handleImportTraffic} disabled={importLoading || !trafficPayload.trim()}>
              <Upload size={13} /> {importLoading ? "Importing…" : `Import ${toolFormat.toUpperCase()}`}
            </button>
            {importStatus && <span className="mono small" style={{ color: "var(--emerald)" }}>{importStatus}</span>}
          </div>
        </div>
      )}

      {section === "tools" && (
        <div className="stack">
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
                <button type="button" onClick={runDiffReplay} disabled={diffBusy}>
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
  );
}
