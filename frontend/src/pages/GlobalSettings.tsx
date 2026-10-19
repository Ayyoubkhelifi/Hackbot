import { useEffect, useState } from "react";
import { api } from "../api/client";
import { OpenRouterModelPicker } from "../components/OpenRouterModelPicker";

const DEFAULT_MODELS: Record<string, string> = {
  openrouter: "openai/gpt-4o-mini",
  anthropic: "claude-3-5-sonnet-20241022",
  openai: "gpt-4o-mini",
  gemini: "gemini-1.5-flash",
};

export function GlobalSettings({ onBack }: { onBack: () => void }) {
  const [activeTab, setActiveTab] = useState<"keys" | "mcp" | "guardrails">("keys");

  // LLM State
  const [llmStatus, setLlmStatus] = useState<any>(null);
  const [provider, setProvider] = useState("anthropic");
  const [apiKey, setApiKey] = useState("");
  const [model, setModel] = useState("claude-3-5-sonnet-20241022");
  const [showKey, setShowKey] = useState(false);
  const [busy, setBusy] = useState(false);
  const [testResult, setTestResult] = useState<{ valid?: boolean; message?: string; error?: string } | null>(null);

  // MCP State
  const [mcpClient, setMcpClient] = useState("claude");
  const [mcpConfig, setMcpConfig] = useState<any>(null);
  const [copied, setCopied] = useState(false);

  const fetchStatus = () => {
    api.getLlmSettings().then((s) => {
      setLlmStatus(s);
      if (s.configured && s.provider !== "none") {
        setProvider(s.provider);
        if (s.model) setModel(s.model);
      }
    }).catch(() => {});
  };

  useEffect(() => {
    fetchStatus();
  }, []);

  useEffect(() => {
    if (activeTab === "mcp") {
      api.mcpConfig(mcpClient).then(setMcpConfig).catch(() => {});
    }
  }, [activeTab, mcpClient]);

  const handleProviderChange = (p: string) => {
    setProvider(p);
    setTestResult(null);
    setModel(DEFAULT_MODELS[p] || "");
  };

  const handleTestKey = async () => {
    if (!apiKey.trim()) return;
    try {
      setBusy(true);
      setTestResult(null);
      const res = await api.testLlmConnection({ provider, api_key: apiKey, model });
      setTestResult(res);
    } catch (e) {
      setTestResult({ valid: false, error: String(e) });
    } finally {
      setBusy(false);
    }
  };

  const handleSaveKey = async () => {
    if (!apiKey.trim()) return;
    try {
      setBusy(true);
      await api.updateLlmSettings({ provider, api_key: apiKey, model, persist: true });
      alert(`✓ API key saved! Active model: ${provider} (${model})`);
      setApiKey("");
      setTestResult(null);
      fetchStatus();
    } catch (e) {
      alert(`Failed to save: ${e}`);
    } finally {
      setBusy(false);
    }
  };

  const handleClearKey = async () => {
    if (!confirm("Remove API key and revert to built-in security heuristics?")) return;
    try {
      setBusy(true);
      await api.deleteLlmSettings();
      setApiKey("");
      setTestResult(null);
      fetchStatus();
    } catch (e) {
      alert(`Clear failed: ${e}`);
    } finally {
      setBusy(false);
    }
  };

  const copyMcp = () => {
    const text = mcpConfig?.config_json || mcpConfig?.launch_command;
    if (text) {
      navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  };

  return (
    <div style={{ maxWidth: 960, margin: "0 auto", padding: "24px 16px" }}>
      {/* Top Header */}
      <div className="row" style={{ justifyContent: "space-between", alignItems: "center", marginBottom: 16 }}>
        <div className="row" style={{ gap: 10, alignItems: "center", margin: 0 }}>
          <button type="button" className="ghost" onClick={onBack} style={{ padding: "6px 12px" }}>
            ← Back to Projects
          </button>
          <h2 style={{ margin: 0 }}>Global Platform Settings</h2>
        </div>
      </div>

      {/* Tabs */}
      <div className="row" style={{ gap: 8, marginBottom: 16 }}>
        <button
          type="button"
          className={`nav-btn${activeTab === "keys" ? " active" : ""}`}
          style={{ width: "auto", padding: "8px 16px" }}
          onClick={() => setActiveTab("keys")}
        >
          🔑 AI Model &amp; API Keys
        </button>
        <button
          type="button"
          className={`nav-btn${activeTab === "mcp" ? " active" : ""}`}
          style={{ width: "auto", padding: "8px 16px" }}
          onClick={() => setActiveTab("mcp")}
        >
          🔌 Universal MCP Bridges (Claude / Cursor)
        </button>
        <button
          type="button"
          className={`nav-btn${activeTab === "guardrails" ? " active" : ""}`}
          style={{ width: "auto", padding: "8px 16px" }}
          onClick={() => setActiveTab("guardrails")}
        >
          🛡️ Guardrails &amp; Rate Limits
        </button>
      </div>

      {/* TAB 1: AI Model API Keys */}
      {activeTab === "keys" && (
        <div className="card">
          <div className="row" style={{ justifyContent: "space-between", alignItems: "center", marginBottom: 14 }}>
            <div>
              <h3 style={{ margin: 0 }}>AI Reasoning Model &amp; API Keys</h3>
              <p className="muted small" style={{ margin: "4px 0 0" }}>
                Optionally connect your OpenRouter, Anthropic, OpenAI, or Google Gemini API key to power the autonomous agent.
              </p>
            </div>
            {llmStatus?.configured && (
              <button className="small danger" onClick={handleClearKey} disabled={busy}>
                ✕ Revert to Heuristic Mode
              </button>
            )}
          </div>

          {/* Current Status Box */}
          <div style={{ background: "var(--panel-2)", border: "1px solid var(--border)", borderRadius: 8, padding: 14, marginBottom: 18 }}>
            <div className="row" style={{ justifyContent: "space-between", alignItems: "center", margin: 0 }}>
              <div>
                <span className="muted small">Active Model: </span>
                <strong>
                  {llmStatus?.configured
                    ? `${llmStatus.provider.toUpperCase()} — ${llmStatus.model}`
                    : "Built-in Deterministic Heuristic Engine (Free / No Key Required)"}
                </strong>
                {llmStatus?.configured && (
                  <div className="mono small muted" style={{ marginTop: 4 }}>
                    Active Key: <code>{llmStatus.masked_key}</code>
                  </div>
                )}
              </div>
              <span className={`badge ${llmStatus?.configured ? "allowed" : "t1"}`}>
                {llmStatus?.configured ? "✓ LLM Connected" : "Heuristic Active"}
              </span>
            </div>
          </div>

          {/* Provider Selection */}
          <div>
            <label className="muted small" style={{ fontWeight: 600 }}>1. Choose Model Provider:</label>
            <div className="row" style={{ gap: 8, marginTop: 6, marginBottom: 14 }}>
              {[
                { id: "openrouter", label: "OpenRouter (all models — recommended)" },
                { id: "anthropic", label: "Anthropic Claude (3.5 / 3.7 Sonnet)" },
                { id: "openai", label: "OpenAI (GPT-4o / GPT-4o-mini)" },
                { id: "gemini", label: "Google Gemini (1.5 Flash / Pro)" },
              ].map((p) => (
                <button
                  key={p.id}
                  type="button"
                  className={`chip${provider === p.id ? " active" : ""}`}
                  onClick={() => handleProviderChange(p.id)}
                >
                  {p.label}
                </button>
              ))}
            </div>
          </div>

          {/* Model Name */}
          <div style={{ marginTop: 10 }}>
            {provider === "openrouter" ? (
              <OpenRouterModelPicker value={model} onChange={setModel} />
            ) : (
              <>
                <label className="muted small" style={{ fontWeight: 600 }}>2. Model Identifier:</label>
                <input
                  className="mono"
                  style={{ width: "100%", marginTop: 4, marginBottom: 14 }}
                  value={model}
                  onChange={(e) => setModel(e.target.value)}
                  placeholder="e.g. claude-3-5-sonnet-20241022 or gpt-4o-mini"
                />
              </>
            )}
          </div>

          {/* Key Input */}
          <div style={{ marginTop: 10 }}>
            <label className="muted small" style={{ fontWeight: 600 }}>3. API Key:</label>
            <div className="row" style={{ gap: 8, marginTop: 4, marginBottom: 14 }}>
              <input
                type={showKey ? "text" : "password"}
                className="mono"
                style={{ flex: 1 }}
                value={apiKey}
                onChange={(e) => setApiKey(e.target.value)}
                placeholder={
                  provider === "openrouter"
                    ? "sk-or-v1-..."
                    : provider === "anthropic"
                    ? "sk-ant-api03-..."
                    : provider === "openai"
                    ? "sk-proj-..."
                    : "AIzaSy..."
                }
              />
              <button type="button" className="small ghost" onClick={() => setShowKey(!showKey)}>
                {showKey ? "🙈 Hide" : "👁 Show"}
              </button>
            </div>
          </div>

          {testResult && (
            <div className={`alert ${testResult.valid ? "ok" : "error"}`} style={{ marginBottom: 14 }}>
              {testResult.valid ? `✓ ${testResult.message}` : `✕ ${testResult.error}`}
            </div>
          )}

          <div className="row" style={{ gap: 10 }}>
            <button type="button" onClick={handleTestKey} disabled={busy || !apiKey.trim()}>
              {busy ? "Testing…" : "⚡ Test Key Connection"}
            </button>
            <button
              type="button"
              onClick={handleSaveKey}
              disabled={busy || !apiKey.trim()}
              style={{ background: "var(--green)", color: "#000", fontWeight: 700 }}
            >
              💾 Save &amp; Activate Model
            </button>
          </div>
        </div>
      )}

      {/* TAB 2: Universal MCP Client Setup */}
      {activeTab === "mcp" && (
        <div className="card">
          <h3>Universal AI Client Integrations (MCP)</h3>
          <p className="muted small">
            Connect Claude Code, Cursor, Windsurf, or OpenCode to AegisAI via Model Context Protocol.
          </p>

          <div className="row" style={{ gap: 8, margin: "14px 0" }}>
            {[
              { id: "claude", name: "Claude Code" },
              { id: "cursor", name: "Cursor" },
              { id: "windsurf", name: "Windsurf" },
              { id: "opencode", name: "OpenCode" },
              { id: "terminal", name: "Terminal CLI" },
            ].map((c) => (
              <button
                key={c.id}
                type="button"
                className={`chip${mcpClient === c.id ? " active" : ""}`}
                onClick={() => setMcpClient(c.id)}
              >
                {c.name}
              </button>
            ))}
          </div>

          {mcpConfig && (
            <div style={{ background: "var(--panel-2)", border: "1px solid var(--border)", borderRadius: 8, padding: 14 }}>
              <div className="row" style={{ justifyContent: "space-between", alignItems: "center", margin: "0 0 8px" }}>
                <div>
                  <strong>{mcpConfig.client} Configuration</strong>
                  <div className="muted small">Config file: <code>{mcpConfig.config_file}</code></div>
                </div>
                <button className="small" onClick={copyMcp}>
                  {copied ? "✓ Copied!" : "📋 Copy Config"}
                </button>
              </div>

              {mcpConfig.config_json ? (
                <pre className="dump" style={{ margin: "8px 0" }}>{mcpConfig.config_json}</pre>
              ) : (
                <pre className="dump" style={{ margin: "8px 0", color: "var(--accent)" }}>{mcpConfig.launch_command}</pre>
              )}
            </div>
          )}
        </div>
      )}

      {/* TAB 3: Guardrails */}
      {activeTab === "guardrails" && (
        <div className="card">
          <h3>Authoritative Security Guardrails</h3>
          <div style={{ display: "flex", flexDirection: "column", gap: 10, marginTop: 12 }}>
            <div className="alert ok">
              <strong>1. Default-Deny Scope Engine:</strong> LLM prompt instructions can never override backend regex/CIDR scope boundaries. Out-of-scope probes are dropped and logged.
            </div>
            <div className="alert ok">
              <strong>2. Sliding-Window Rate Limiter:</strong> Enforces global and per-project request limits to protect targets from unintended DoS.
            </div>
            <div className="alert ok">
              <strong>3. Credential Redaction:</strong> Session tokens, API keys, and authorization headers are masked with <code>[REDACTED]</code> before saving or dispatching to external models.
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
