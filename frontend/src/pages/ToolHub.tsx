import { useEffect, useState } from "react";
import { api } from "../api/client";
import { PidPicker } from "../App";
import { OpenRouterModelPicker } from "../components/OpenRouterModelPicker";

const DEFAULT_MODELS: Record<string, string> = {
  openrouter: "openai/gpt-4o-mini",
  anthropic: "claude-3-5-sonnet-20241022",
  openai: "gpt-4o-mini",
  gemini: "gemini-1.5-flash",
};

export function ToolHub({
  pid,
  setPid,
  projects,
}: {
  pid: number;
  setPid: (n: number) => void;
  projects?: { id: number; name: string }[];
}) {
  const [toolsStatus, setToolsStatus] = useState<any[]>([]);
  const [activeTab, setActiveTab] = useState<"import" | "replayer" | "mcp" | "connections" | "models">("models");
  const [importTool, setImportTool] = useState<"burp" | "zap" | "nuclei">("burp");
  const [importPayload, setImportPayload] = useState<string>("");
  const [importResult, setImportResult] = useState<string>("");
  const [busy, setBusy] = useState(false);

  // Replayer state
  const [replayUrl, setReplayUrl] = useState("http://localhost:3000/rest/basket/1");
  const [replayMethod, setReplayMethod] = useState("GET");
  const [replayBody, setReplayBody] = useState("");
  const [replayResult, setReplayResult] = useState<any>(null);

  // MCP bridge dynamic config state
  const [selectedClient, setSelectedClient] = useState<string>("claude");
  const [clientConfig, setClientConfig] = useState<any>(null);
  const [mcpSessions, setMcpSessions] = useState<any[]>([]);
  const [copied, setCopied] = useState(false);

  // Connection management state (Slice 4 finish)
  const [connectionsList, setConnectionsList] = useState<any[]>([]);
  const [newConnKind, setNewConnKind] = useState("burp");
  const [newConnSettings, setNewConnSettings] = useState('{"proxy_port": 8080}');

  // AI Model & API Key UI configuration state
  const [llmStatus, setLlmStatus] = useState<any>(null);
  const [llmProvider, setLlmProvider] = useState<string>("anthropic");
  const [llmApiKey, setLlmApiKey] = useState<string>("");
  const [llmModel, setLlmModel] = useState<string>("claude-3-5-sonnet-20241022");
  const [showKey, setShowKey] = useState<boolean>(false);
  const [llmTestStatus, setLlmTestStatus] = useState<{ valid?: boolean; message?: string; error?: string } | null>(null);

  const refreshConnections = () => {
    api.connections(pid).then(setConnectionsList).catch(() => {});
    api.mcpConnections().then(setMcpSessions).catch(() => {});
  };

  const refreshLlm = () => {
    api.getLlmSettings().then((st) => {
      setLlmStatus(st);
      if (st.configured && st.provider !== "none") {
        setLlmProvider(st.provider);
        if (st.model) setLlmModel(st.model);
      }
    }).catch(() => {});
  };

  useEffect(() => {
    api.toolsStatus(pid).then((d) => setToolsStatus(d.adapters || [])).catch(() => {});
    refreshConnections();
    refreshLlm();
  }, [pid]);

  useEffect(() => {
    if (activeTab === "mcp") {
      api.mcpConfig(selectedClient)
        .then(setClientConfig)
        .catch((e) => setClientConfig({ error: String(e) }));
      api.mcpConnections().then(setMcpSessions).catch(() => {});
    }
  }, [selectedClient, activeTab]);

  const handleProviderSelect = (p: string) => {
    setLlmProvider(p);
    setLlmTestStatus(null);
    setLlmModel(DEFAULT_MODELS[p] || "");
  };

  const handleTestKey = async () => {
    if (!llmApiKey.trim()) {
      alert("Please enter an API key first.");
      return;
    }
    try {
      setBusy(true);
      setLlmTestStatus(null);
      const res = await api.testLlmConnection({
        provider: llmProvider,
        api_key: llmApiKey,
        model: llmModel,
      });
      setLlmTestStatus(res);
    } catch (e) {
      setLlmTestStatus({ valid: false, error: String(e) });
    } finally {
      setBusy(false);
    }
  };

  const handleSaveKey = async () => {
    if (!llmApiKey.trim()) {
      alert("Please enter an API key to save.");
      return;
    }
    try {
      setBusy(true);
      await api.updateLlmSettings({
        provider: llmProvider,
        api_key: llmApiKey,
        model: llmModel,
        persist: true,
      });
      alert(`✓ API key saved! Active model: ${llmProvider} (${llmModel})`);
      setLlmApiKey("");
      setLlmTestStatus(null);
      refreshLlm();
    } catch (e) {
      alert(`Failed to save key: ${e}`);
    } finally {
      setBusy(false);
    }
  };

  const handleClearKey = async () => {
    if (!confirm("Revert back to built-in deterministic security heuristics?")) return;
    try {
      setBusy(true);
      await api.deleteLlmSettings();
      setLlmApiKey("");
      setLlmTestStatus(null);
      refreshLlm();
    } catch (e) {
      alert(`Clear failed: ${e}`);
    } finally {
      setBusy(false);
    }
  };

  const handleImport = async () => {
    try {
      setBusy(true);
      setImportResult("");
      let res: { imported: number; blocked: number };

      if (importTool === "burp") {
        if (importPayload.trim().startsWith("<")) {
          res = await api.burpImport(pid, { xml_data: importPayload });
        } else {
          res = await api.burpImport(pid, { json_data: JSON.parse(importPayload) });
        }
      } else if (importTool === "zap") {
        res = await api.zapImport(pid, JSON.parse(importPayload));
      } else {
        res = await api.nucleiImport(pid, importPayload);
      }

      setImportResult(`Success: ${res.imported} observations imported into attack surface, ${res.blocked} out-of-scope items blocked.`);
    } catch (e) {
      setImportResult(`Import failed: ${e}`);
    } finally {
      setBusy(false);
    }
  };

  const handleReplay = async () => {
    try {
      setBusy(true);
      setReplayResult(null);
      const res = await api.replayProbe(pid, {
        url: replayUrl,
        method: replayMethod,
        body: replayBody,
      });
      setReplayResult(res);
    } catch (e) {
      setReplayResult({ error: String(e) });
    } finally {
      setBusy(false);
    }
  };

  const handleRegisterMcpTest = async () => {
    try {
      setBusy(true);
      await api.registerMcpConnection(pid, selectedClient);
      refreshConnections();
    } catch (e) {
      alert(`Registration failed: ${e}`);
    } finally {
      setBusy(false);
    }
  };

  const handleCreateConnection = async () => {
    try {
      setBusy(true);
      await api.createConnection(pid, newConnKind, "connected", newConnSettings);
      refreshConnections();
    } catch (e) {
      alert(`Failed to add connection: ${e}`);
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteConnection = async (cid: number) => {
    try {
      setBusy(true);
      await api.deleteConnection(pid, cid);
      refreshConnections();
    } catch (e) {
      alert(`Delete failed: ${e}`);
    } finally {
      setBusy(false);
    }
  };

  const copyConfigToClipboard = () => {
    if (clientConfig?.config_json) {
      navigator.clipboard.writeText(clientConfig.config_json);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } else if (clientConfig?.launch_command) {
      navigator.clipboard.writeText(clientConfig.launch_command);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  };

  return (
    <section>
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
          <div>
            <h3 style={{ margin: 0 }}>Security Tools &amp; MCP Integration Hub</h3>
            <p className="section-sub" style={{ margin: "4px 0 0" }}>
              Configure AI Model API keys, Burp Suite, OWASP ZAP, Nuclei, and external MCP bridges.
            </p>
          </div>
          <div className="row" style={{ margin: 0, gap: 10 }}>
            <span className="muted small">Active Project:</span>
            <PidPicker pid={pid} setPid={setPid} projects={projects} />
          </div>
        </div>

        {/* Adapters matrix */}
        <div className="grid" style={{ marginTop: 14 }}>
          {/* Active AI Model status card */}
          <div style={{ background: "var(--panel-2)", border: "1px solid var(--border)", borderRadius: 8, padding: "10px 14px" }}>
            <div className="row" style={{ justifyContent: "space-between", margin: 0 }}>
              <strong>AI Reasoning Engine</strong>
              <span className={`badge ${llmStatus?.configured ? "allowed" : "t1"}`} style={{ fontSize: 10 }}>
                {llmStatus?.configured ? "ACTIVE LLM" : "HEURISTIC"}
              </span>
            </div>
            <div className="muted small" style={{ marginTop: 4 }}>
              {llmStatus?.configured
                ? `${llmStatus.provider.toUpperCase()} (${llmStatus.model})`
                : "Deterministic Security Heuristics"}
            </div>
          </div>

          {toolsStatus.map((t) => (
            <div key={t.id} style={{ background: "var(--panel-2)", border: "1px solid var(--border)", borderRadius: 8, padding: "10px 14px" }}>
              <div className="row" style={{ justifyContent: "space-between", margin: 0 }}>
                <strong>{t.name}</strong>
                <span className="badge allowed" style={{ fontSize: 10 }}>{t.status}</span>
              </div>
              <div className="muted small" style={{ marginTop: 4 }}>Type: {t.type}</div>
            </div>
          ))}
        </div>
      </div>

      {/* Tabs */}
      <div className="row" style={{ gap: 8, marginBottom: 12 }}>
        <button
          type="button"
          className={`nav-btn${activeTab === "models" ? " active" : ""}`}
          style={{ width: "auto", padding: "6px 14px" }}
          onClick={() => setActiveTab("models")}
        >
          🤖 AI Models &amp; API Keys
        </button>
        <button
          type="button"
          className={`nav-btn${activeTab === "import" ? " active" : ""}`}
          style={{ width: "auto", padding: "6px 14px" }}
          onClick={() => setActiveTab("import")}
        >
          Tool Import Ingestion
        </button>
        <button
          type="button"
          className={`nav-btn${activeTab === "replayer" ? " active" : ""}`}
          style={{ width: "auto", padding: "6px 14px" }}
          onClick={() => setActiveTab("replayer")}
        >
          Safe Replay Workbench
        </button>
        <button
          type="button"
          className={`nav-btn${activeTab === "mcp" ? " active" : ""}`}
          style={{ width: "auto", padding: "6px 14px" }}
          onClick={() => setActiveTab("mcp")}
        >
          External AI Bridges (MCP)
        </button>
        <button
          type="button"
          className={`nav-btn${activeTab === "connections" ? " active" : ""}`}
          style={{ width: "auto", padding: "6px 14px" }}
          onClick={() => setActiveTab("connections")}
        >
          Configured Integrations ({connectionsList.length})
        </button>
      </div>

      {/* TAB 0: AI Model & API Key Configuration */}
      {activeTab === "models" && (
        <div className="card">
          <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
            <div>
              <h3 style={{ margin: 0 }}>AI Model &amp; API Key Configuration</h3>
              <p className="muted small" style={{ margin: "4px 0 0" }}>
                Add your OpenRouter (any model), OpenAI, Anthropic, or Google Gemini API key directly from this dashboard to power the autonomous agent.
              </p>
            </div>
            {llmStatus?.configured && (
              <button className="small danger" onClick={handleClearKey} disabled={busy}>
                ✕ Revert to Heuristic Mode
              </button>
            )}
          </div>

          {/* Current Status Box */}
          <div style={{ background: "var(--panel-2)", border: "1px solid var(--border)", borderRadius: 8, padding: 14, marginTop: 14, marginBottom: 16 }}>
            <div className="row" style={{ justifyContent: "space-between", alignItems: "center", margin: 0 }}>
              <div>
                <span className="muted small">Current Active Model: </span>
                <strong>
                  {llmStatus?.configured
                    ? `${llmStatus.provider.toUpperCase()} — ${llmStatus.model}`
                    : "Built-in Deterministic Heuristic Engine (Offline / No Key Required)"}
                </strong>
                {llmStatus?.configured && (
                  <div className="mono small muted" style={{ marginTop: 4 }}>
                    Active Key: <code>{llmStatus.masked_key}</code> (Loaded from {llmStatus.source})
                  </div>
                )}
              </div>
              <span className={`badge ${llmStatus?.configured ? "allowed" : "t1"}`}>
                {llmStatus?.configured ? "✓ LLM Connected" : "Heuristic Active"}
              </span>
            </div>
          </div>

          {/* Provider Selection */}
          <div style={{ marginTop: 14 }}>
            <label className="muted small" style={{ fontWeight: 600 }}>1. Choose Your AI Model Provider:</label>
            <div className="row" style={{ gap: 8, marginTop: 6, marginBottom: 14 }}>
              {[
                { id: "openrouter", name: "OpenRouter (all models — recommended)" },
                { id: "anthropic", name: "Anthropic Claude (Claude 3.5 / 3.7)" },
                { id: "openai", name: "OpenAI (GPT-4o / GPT-4o-mini)" },
                { id: "gemini", name: "Google Gemini (Gemini 1.5)" },
              ].map((p) => (
                <button
                  key={p.id}
                  type="button"
                  className={`chip${llmProvider === p.id ? " active" : ""}`}
                  onClick={() => handleProviderSelect(p.id)}
                >
                  {p.name}
                </button>
              ))}
            </div>
          </div>

          {/* Model Name & Presets */}
          <div style={{ marginTop: 10 }}>
            {llmProvider === "openrouter" ? (
              <OpenRouterModelPicker value={llmModel} onChange={setLlmModel} />
            ) : (
              <>
                <label className="muted small" style={{ fontWeight: 600 }}>2. Model Identifier:</label>
                <div className="row" style={{ gap: 8, marginTop: 6, marginBottom: 14 }}>
                  <input
                    className="mono"
                    style={{ flex: 1 }}
                    value={llmModel}
                    onChange={(e) => setLlmModel(e.target.value)}
                    placeholder="e.g. claude-3-5-sonnet-20241022 or gpt-4o"
                  />
                  {llmProvider === "anthropic" && (
                    <button className="small ghost" onClick={() => setLlmModel("claude-3-5-sonnet-20241022")}>
                      Use Sonnet 3.5
                    </button>
                  )}
                  {llmProvider === "openai" && (
                    <button className="small ghost" onClick={() => setLlmModel("gpt-4o-mini")}>
                      Use GPT-4o-mini
                    </button>
                  )}
                  {llmProvider === "gemini" && (
                    <button className="small ghost" onClick={() => setLlmModel("gemini-1.5-flash")}>
                      Use Gemini Flash
                    </button>
                  )}
                </div>
              </>
            )}
          </div>

          {/* API Key Input */}
          <div style={{ marginTop: 10 }}>
            <label className="muted small" style={{ fontWeight: 600 }}>3. Enter Your API Key:</label>
            <div className="row" style={{ gap: 8, marginTop: 6, marginBottom: 14 }}>
              <input
                type={showKey ? "text" : "password"}
                className="mono"
                style={{ flex: 1 }}
                value={llmApiKey}
                onChange={(e) => setLlmApiKey(e.target.value)}
                placeholder={
                  llmProvider === "openrouter"
                    ? "sk-or-v1-..."
                    : llmProvider === "anthropic"
                    ? "sk-ant-api03-..."
                    : llmProvider === "openai"
                    ? "sk-proj-..."
                    : "AIzaSy..."
                }
              />
              <button
                type="button"
                className="small ghost"
                onClick={() => setShowKey(!showKey)}
              >
                {showKey ? "🙈 Hide" : "👁 Show"}
              </button>
            </div>
          </div>

          {/* Test Status Banner */}
          {llmTestStatus && (
            <div className={`alert ${llmTestStatus.valid ? "ok" : "error"}`} style={{ marginBottom: 14 }}>
              {llmTestStatus.valid ? (
                <span>✓ {llmTestStatus.message}</span>
              ) : (
                <span>✕ {llmTestStatus.error}</span>
              )}
            </div>
          )}

          {/* Actions Bar */}
          <div className="row" style={{ gap: 10, marginTop: 12 }}>
            <button type="button" onClick={handleTestKey} disabled={busy || !llmApiKey.trim()}>
              {busy ? "Testing…" : "⚡ Test Key Connection"}
            </button>
            <button
              type="button"
              onClick={handleSaveKey}
              disabled={busy || !llmApiKey.trim()}
              style={{ background: "var(--green)", color: "#000", fontWeight: 700 }}
            >
              💾 Save &amp; Activate Model
            </button>
          </div>

          {/* Privacy & Guardrails Notice */}
          <div className="alert ok" style={{ marginTop: 18, fontSize: 12, background: "var(--panel-2)", border: "1px solid var(--border)" }}>
            🛡️ <strong>Zero-Leakage Privacy Guardrail:</strong> Before any prompt or context is dispatched to your configured AI model, AegisAI&apos;s redaction pipeline strips authorization tokens, cookies, and secrets with <code>[REDACTED]</code>.
          </div>
        </div>
      )}

      {/* TAB 1: Tool Ingestion */}
      {activeTab === "import" && (
        <div className="card">
          <h3>Ingest Tool Outputs into Project #{pid}</h3>
          <p className="muted small">
            Out-of-scope targets are dropped and logged to audit. In-scope items populate the attack surface and hypotheses.
          </p>

          <div className="row" style={{ gap: 10, marginBottom: 12 }}>
            <button
              type="button"
              className={`chip${importTool === "burp" ? " active" : ""}`}
              onClick={() => setImportTool("burp")}
            >
              Burp Suite (XML or JSON)
            </button>
            <button
              type="button"
              className={`chip${importTool === "zap" ? " active" : ""}`}
              onClick={() => setImportTool("zap")}
            >
              OWASP ZAP Alerts (JSON)
            </button>
            <button
              type="button"
              className={`chip${importTool === "nuclei" ? " active" : ""}`}
              onClick={() => setImportTool("nuclei")}
            >
              Nuclei Scan (JSON or JSONL)
            </button>
          </div>

          <textarea
            className="mono"
            style={{
              width: "100%", minHeight: 140, background: "#050811",
              color: "var(--text)", border: "1px solid var(--border)",
              borderRadius: "7px", padding: "10px", fontSize: "12px",
            }}
            placeholder={
              importTool === "burp"
                ? "Paste Burp XML (<items><item>...) or JSON array..."
                : importTool === "zap"
                ? 'Paste ZAP JSON alerts object ({"alerts": [...]})'
                : 'Paste Nuclei output JSON or JSON-Lines...'
            }
            value={importPayload}
            onChange={(e) => setImportPayload(e.target.value)}
          />

          <div className="row" style={{ marginTop: 10 }}>
            <button type="button" onClick={handleImport} disabled={busy || !importPayload.trim()}>
              {busy ? "Ingesting…" : `Import ${importTool.toUpperCase()} Output →`}
            </button>
            <button type="button" className="ghost" onClick={() => setImportPayload("")}>
              Clear
            </button>
          </div>

          {importResult && (
            <div className={`alert ${importResult.startsWith("Success") ? "ok" : "error"}`} style={{ marginTop: 12 }}>
              {importResult}
            </div>
          )}
        </div>
      )}

      {/* TAB 2: Replayer Workbench */}
      {activeTab === "replayer" && (
        <div className="card">
          <h3>Safe Rate-Limited Replayer Workbench</h3>
          <p className="muted small">
            Executes controlled HTTP requests with mandatory backend scope verification, sliding-window rate limiting, redirect checks, and secret masking.
          </p>

          <div className="row">
            <select
              value={replayMethod}
              onChange={(e) => setReplayMethod(e.target.value)}
              style={{ width: 100 }}
            >
              {["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"].map((m) => (
                <option key={m} value={m}>{m}</option>
              ))}
            </select>
            <input
              className="mono"
              style={{ flex: 1 }}
              value={replayUrl}
              onChange={(e) => setReplayUrl(e.target.value)}
              placeholder="http://localhost:3000/api/target"
            />
          </div>

          {["POST", "PUT", "PATCH"].includes(replayMethod) && (
            <div style={{ marginTop: 10 }}>
              <label className="muted small">Request Body:</label>
              <textarea
                className="mono"
                style={{
                  width: "100%", minHeight: 70, background: "var(--bg-soft)",
                  color: "var(--text)", border: "1px solid var(--border)",
                  borderRadius: 6, padding: 8, fontSize: 12, marginTop: 4,
                }}
                value={replayBody}
                onChange={(e) => setReplayBody(e.target.value)}
                placeholder='{"key": "value"}'
              />
            </div>
          )}

          <div className="row" style={{ marginTop: 12 }}>
            <button type="button" onClick={handleReplay} disabled={busy}>
              {busy ? "Sending…" : "⚡ Execute In-Scope Probe"}
            </button>
          </div>

          {replayResult && (
            <div style={{ marginTop: 14 }}>
              {replayResult.error ? (
                <div className="alert error">{replayResult.error}</div>
              ) : (
                <div style={{ background: "#050811", border: "1px solid var(--border)", borderRadius: 8, padding: 12 }}>
                  <div className="row" style={{ justifyContent: "space-between", margin: "0 0 8px" }}>
                    <span>
                      Status:{" "}
                      <strong style={{ color: replayResult.status_code < 400 ? "var(--green)" : "var(--amber)" }}>
                        {replayResult.status_code}
                      </strong>{" "}
                      ({replayResult.latency_ms} ms, rate limit throttle: {replayResult.rate_limited_ms || 0} ms)
                    </span>
                    <span className="badge allowed">Scope &amp; Rate Verified</span>
                  </div>
                  <pre className="dump" style={{ margin: 0, maxHeight: 200 }}>
                    {replayResult.response_body || "(Empty body)"}
                  </pre>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* TAB 3: Universal External MCP Bridges (Slice 6) */}
      {activeTab === "mcp" && (
        <div className="card">
          <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
            <div>
              <h3 style={{ margin: 0 }}>Universal AI Client Integrations (MCP)</h3>
              <p className="muted small" style={{ margin: "4px 0 0" }}>
                Connect any AI agent (Claude Code, OpenCode, Codex, Cursor, Windsurf) to AegisAI via Model Context Protocol.
              </p>
            </div>
            <button className="small ghost" onClick={handleRegisterMcpTest} disabled={busy}>
              + Register Active Session
            </button>
          </div>

          {/* Client Platform Selector */}
          <div className="row" style={{ gap: 8, marginTop: 14, marginBottom: 14 }}>
            {[
              { id: "claude", name: "Claude Code" },
              { id: "opencode", name: "OpenCode" },
              { id: "codex", name: "Codex (OpenAI)" },
              { id: "cursor", name: "Cursor" },
              { id: "windsurf", name: "Windsurf" },
              { id: "terminal", name: "Terminal CLI" },
            ].map((c) => (
              <button
                key={c.id}
                type="button"
                className={`chip${selectedClient === c.id ? " active" : ""}`}
                onClick={() => setSelectedClient(c.id)}
              >
                {c.name}
              </button>
            ))}
          </div>

          {/* Dynamic Config Viewer */}
          {clientConfig && !clientConfig.error && (
            <div style={{ background: "var(--panel-2)", border: "1px solid var(--border)", borderRadius: 8, padding: 14 }}>
              <div className="row" style={{ justifyContent: "space-between", alignItems: "center", margin: "0 0 8px" }}>
                <div>
                  <strong>{clientConfig.client} Configuration</strong>
                  <div className="muted small">Config file: <code>{clientConfig.config_file}</code></div>
                </div>
                <button className="small" onClick={copyConfigToClipboard}>
                  {copied ? "✓ Copied!" : "📋 Copy Config"}
                </button>
              </div>

              {clientConfig.config_json ? (
                <pre className="dump" style={{ margin: "8px 0" }}>
                  {clientConfig.config_json}
                </pre>
              ) : clientConfig.launch_command ? (
                <pre className="dump" style={{ margin: "8px 0", color: "var(--accent)" }}>
                  {clientConfig.launch_command}
                </pre>
              ) : null}

              {clientConfig.instructions && (
                <div style={{ marginTop: 10 }}>
                  <div className="muted small" style={{ fontWeight: 600, marginBottom: 4 }}>Setup Steps:</div>
                  <ol style={{ margin: 0, paddingLeft: 18, fontSize: 12, color: "var(--text)" }}>
                    {clientConfig.instructions.map((step: string, idx: number) => (
                      <li key={idx} style={{ marginTop: 2 }}>{step}</li>
                    ))}
                  </ol>
                </div>
              )}
            </div>
          )}

          {/* Active MCP Sessions */}
          <div style={{ marginTop: 18 }}>
            <h4>Active MCP Client Sessions</h4>
            {mcpSessions.length === 0 ? (
              <div className="empty">No external MCP clients connected yet. Connect an agent above!</div>
            ) : (
              <table>
                <thead>
                  <tr>
                    <th>Connection ID</th>
                    <th>Client Kind</th>
                    <th>Status</th>
                    <th>Details</th>
                  </tr>
                </thead>
                <tbody>
                  {mcpSessions.map((c) => (
                    <tr key={c.id}>
                      <td className="mono small">#{c.id}</td>
                      <td><strong>{c.kind}</strong></td>
                      <td><span className="badge allowed">{c.status}</span></td>
                      <td className="mono small muted">{c.settings_json}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {/* TAB 4: Integration Connection Manager (Slice 4 finish) */}
      {activeTab === "connections" && (
        <div className="card">
          <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
            <div>
              <h3 style={{ margin: 0 }}>Project #{pid} Configured Integrations</h3>
              <p className="muted small" style={{ margin: "4px 0 0" }}>
                Manage persistent configurations for security tool adapters and proxy bridges.
              </p>
            </div>
          </div>

          <div style={{ marginTop: 14 }}>
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Adapter Kind</th>
                  <th>Status</th>
                  <th>Settings</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {connectionsList.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="muted" style={{ textAlign: "center", padding: 18 }}>
                      No persistent connections configured. Add one below.
                    </td>
                  </tr>
                ) : (
                  connectionsList.map((c) => (
                    <tr key={c.id}>
                      <td className="mono small">#{c.id}</td>
                      <td><strong>{c.kind}</strong></td>
                      <td><span className="badge allowed">{c.status}</span></td>
                      <td className="mono small">{c.settings_json}</td>
                      <td>
                        <button
                          type="button"
                          className="small danger"
                          onClick={() => handleDeleteConnection(c.id)}
                          disabled={busy}
                        >
                          Remove
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          {/* Add Connection Form */}
          <div style={{ marginTop: 18, background: "var(--panel-2)", border: "1px solid var(--border)", borderRadius: 8, padding: 14 }}>
            <h4 style={{ margin: "0 0 10px" }}>Configure New Integration Adapter</h4>
            <div className="row" style={{ gap: 10 }}>
              <select
                value={newConnKind}
                onChange={(e) => setNewConnKind(e.target.value)}
                style={{ width: 160 }}
              >
                <option value="burp">Burp Suite Proxy</option>
                <option value="zap">OWASP ZAP API</option>
                <option value="nuclei">Nuclei Scanner</option>
                <option value="httpx">HTTPX Replayer</option>
                <option value="playwright">Playwright Capture</option>
                <option value="mcp-client">MCP External AI</option>
              </select>
              <input
                className="mono"
                style={{ flex: 1 }}
                value={newConnSettings}
                onChange={(e) => setNewConnSettings(e.target.value)}
                placeholder='{"port": 8080, "api_key": "..."}'
              />
              <button type="button" onClick={handleCreateConnection} disabled={busy}>
                + Add Connection
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
