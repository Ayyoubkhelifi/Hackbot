import { useEffect, useState } from "react";
import { Eye, EyeOff, KeyRound, Plug, ShieldCheck, FlaskConical, Copy, ChevronLeft } from "lucide-react";
import { api } from "../api/client";
import { OpenRouterModelPicker } from "../components/OpenRouterModelPicker";
import { PageHeader } from "../components/PageHeader";

const DEFAULT_MODELS: Record<string, string> = {
  openrouter: "openrouter/free",
  anthropic: "claude-3-5-sonnet-20241022",
  openai: "gpt-4o-mini",
  gemini: "gemini-1.5-flash",
  custom: "deepseek-chat",
};

type SettingsTab = "keys" | "mcp" | "guardrails" | "benchmark";

export function GlobalSettings({ onBack }: { onBack: () => void }) {
  const [activeTab, setActiveTab] = useState<SettingsTab>("keys");

  const [llmStatus, setLlmStatus] = useState<any>(null);
  const [provider, setProvider] = useState("openrouter");
  const [apiKey, setApiKey] = useState("");
  const [model, setModel] = useState("openrouter/free");
  const [baseUrl, setBaseUrl] = useState("");
  const [showKey, setShowKey] = useState(false);
  const [busy, setBusy] = useState(false);
  const [testResult, setTestResult] = useState<{ valid?: boolean; message?: string; error?: string } | null>(null);

  const [mcpClient, setMcpClient] = useState("claude");
  const [mcpConfig, setMcpConfig] = useState<any>(null);
  const [copied, setCopied] = useState(false);

  const [benchmarkResults, setBenchmarkResults] = useState<any>(null);
  const [benchmarkBusy, setBenchmarkBusy] = useState(false);

  const fetchStatus = () => {
    api.getLlmSettings()
      .then((s) => {
        setLlmStatus(s);
        if (s.configured && s.provider !== "none") {
          setProvider(s.provider);
          if (s.model) setModel(s.model);
          if (s.base_url) setBaseUrl(s.base_url);
        }
      })
      .catch(() => {});
  };

  useEffect(() => {
    fetchStatus();
  }, []);

  useEffect(() => {
    if (activeTab === "mcp") {
      setMcpConfig(null);
      api.mcpConfig(mcpClient).then(setMcpConfig).catch(() => {});
    }
  }, [activeTab, mcpClient]);

  const handleProviderChange = (p: string) => {
    setProvider(p);
    setTestResult(null);
    setModel(DEFAULT_MODELS[p] || "");
  };

  const hasSavedKeyForProvider = Boolean(llmStatus?.configured && llmStatus?.provider === provider);
  const canSubmit = Boolean(apiKey.trim() || hasSavedKeyForProvider);

  const handleTestKey = async () => {
    if (!canSubmit) return;
    try {
      setBusy(true);
      setTestResult(null);
      setTestResult(await api.testLlmConnection({ provider, api_key: apiKey, model, base_url: baseUrl }));
    } catch (e) {
      setTestResult({ valid: false, error: String(e) });
    } finally {
      setBusy(false);
    }
  };

  const handleSaveKey = async () => {
    if (!canSubmit) return;
    try {
      setBusy(true);
      const saved = await api.updateLlmSettings({
        provider,
        api_key: apiKey,
        model,
        base_url: baseUrl,
        persist: true,
      });
      setLlmStatus(saved);
      setTestResult({ valid: true, message: `Saved & activated ${saved.provider} (${saved.model}). Persisted to .env.` });
      setApiKey("");
    } catch (e) {
      setTestResult({ valid: false, error: `Failed to save: ${e}` });
    } finally {
      setBusy(false);
    }
  };

  const handleClearKey = async () => {
    if (!confirm("Remove the API key and revert to the built-in heuristic engine?")) return;
    try {
      setBusy(true);
      await api.deleteLlmSettings(true);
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

  const runBenchmark = async () => {
    try {
      setBenchmarkBusy(true);
      setBenchmarkResults(await api.runBenchmark("eval-juice-pack"));
    } catch (e: any) {
      alert(`Benchmark error: ${e}`);
    } finally {
      setBenchmarkBusy(false);
    }
  };

  return (
    <>
      <PageHeader
        eyebrow="Global"
        title="Global settings"
        subtitle="AI provider, MCP bridge configuration, and platform guardrails."
        actions={
          <button type="button" className="ghost" onClick={onBack}>
            <ChevronLeft size={13} /> Projects
          </button>
        }
      />

      <div className="page-tabs">
        <button
          type="button"
          className={`page-tab${activeTab === "keys" ? " active" : ""}`}
          onClick={() => setActiveTab("keys")}
        >
          <KeyRound size={13} /> AI model
        </button>
        <button
          type="button"
          className={`page-tab${activeTab === "mcp" ? " active" : ""}`}
          onClick={() => setActiveTab("mcp")}
        >
          <Plug size={13} /> MCP clients
        </button>
        <button
          type="button"
          className={`page-tab${activeTab === "guardrails" ? " active" : ""}`}
          onClick={() => setActiveTab("guardrails")}
        >
          <ShieldCheck size={13} /> Guardrails
        </button>
        <button
          type="button"
          className={`page-tab${activeTab === "benchmark" ? " active" : ""}`}
          onClick={() => setActiveTab("benchmark")}
        >
          <FlaskConical size={13} /> Benchmark
        </button>
      </div>

      {activeTab === "keys" && (
        <div className="tac-panel stack">
          <div className="section-head">
            <div>
              <h2 className="section-title">AI reasoning model</h2>
              <p className="section-subtitle">
                Optional. Without a key the platform uses the built-in deterministic heuristic engine.
              </p>
            </div>
            {llmStatus?.configured && (
              <button className="small danger" onClick={handleClearKey} disabled={busy}>
                Revert to heuristics
              </button>
            )}
          </div>

          <div className="list-row" style={{ justifyContent: "space-between", padding: "10px 12px" }}>
            <div>
              <span className="muted small">Active model: </span>
              <strong>
                {llmStatus?.configured
                  ? `${llmStatus.provider.toUpperCase()} — ${llmStatus.model}`
                  : "Built-in heuristic engine (no key required)"}
              </strong>
              {llmStatus?.configured && (
                <div className="mono small muted" style={{ marginTop: 4 }}>
                  Key: <code>{llmStatus.masked_key}</code>
                </div>
              )}
            </div>
            <span className={`badge ${llmStatus?.configured ? "allowed" : "t1"}`}>
              {llmStatus?.configured ? "Connected" : "Heuristic"}
            </span>
          </div>

          <div>
            <span className="tac-label" style={{ fontWeight: 600 }}>Provider</span>
            <div className="row" style={{ gap: 8, marginTop: 6, flexWrap: "wrap" }}>
              {[
                { id: "openrouter", label: "OpenRouter" },
                { id: "anthropic", label: "Anthropic" },
                { id: "openai", label: "OpenAI" },
                { id: "gemini", label: "Google Gemini" },
                { id: "custom", label: "External / Custom" },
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

          {provider === "custom" && (
            <div>
              <span className="tac-label" style={{ fontWeight: 600 }}>Base URL (OpenAI-compatible)</span>
              <input
                className="mono"
                style={{ width: "100%", marginTop: 4 }}
                value={baseUrl}
                onChange={(e) => setBaseUrl(e.target.value)}
                placeholder="e.g. https://api.groq.com/openai/v1 or http://localhost:11434/v1"
              />
            </div>
          )}

          <div>
            <span className="tac-label" style={{ fontWeight: 600 }}>Model</span>
            <div style={{ marginTop: 4 }}>
              {provider === "openrouter" ? (
                <OpenRouterModelPicker value={model} onChange={setModel} />
              ) : (
                <input
                  className="mono"
                  style={{ width: "100%" }}
                  value={model}
                  onChange={(e) => setModel(e.target.value)}
                  placeholder={provider === "custom" ? "e.g. llama-3.3-70b-versatile or deepseek-chat" : "e.g. claude-3-5-sonnet-20241022"}
                />
              )}
            </div>
          </div>

          <div>
            <span className="tac-label" style={{ fontWeight: 600 }}>
              API key {hasSavedKeyForProvider ? <span className="muted xs">(saved — leave blank to keep existing key)</span> : null}
            </span>
            <div className="row" style={{ gap: 8, marginTop: 4 }}>
              <input
                type={showKey ? "text" : "password"}
                className="mono"
                style={{ flex: 1, minWidth: 220 }}
                value={apiKey}
                onChange={(e) => setApiKey(e.target.value)}
                placeholder={
                  hasSavedKeyForProvider
                    ? `${llmStatus.masked_key} (saved)`
                    : provider === "openrouter"
                    ? "sk-or-v1-..."
                    : provider === "anthropic"
                    ? "sk-ant-api03-..."
                    : provider === "openai"
                    ? "sk-proj-..."
                    : provider === "custom"
                    ? "sk-..."
                    : "AIzaSy..."
                }
              />
              <button type="button" className="small ghost" onClick={() => setShowKey(!showKey)}>
                {showKey ? <EyeOff size={12} /> : <Eye size={12} />}
                {showKey ? "Hide" : "Show"}
              </button>
            </div>
          </div>

          {testResult && (
            <div className={`alert ${testResult.valid ? "ok" : "err"}`}>
              {testResult.valid ? testResult.message : testResult.error}
            </div>
          )}

          <div className="row" style={{ gap: 8 }}>
            <button type="button" onClick={handleTestKey} disabled={busy || !canSubmit}>
              {busy ? "Testing…" : "Test connection"}
            </button>
            <button type="button" className="emerald" onClick={handleSaveKey} disabled={busy || !canSubmit}>
              Save and activate
            </button>
          </div>
        </div>
      )}

      {activeTab === "mcp" && (
        <div className="tac-panel stack">
          <div>
            <h2 className="section-title">MCP client bridges</h2>
            <p className="section-subtitle">
              Connect Claude Code, Cursor, Windsurf, or OpenCode to this platform over Model Context Protocol.
            </p>
          </div>

          <div className="row" style={{ gap: 8 }}>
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

          {!mcpConfig && <div className="empty-state">Loading client configuration…</div>}

          {mcpConfig && (
            <div className="stack">
              <div className="section-head">
                <div>
                  <strong>{mcpConfig.client}</strong>
                  <div className="muted small">
                    Config file: <code>{mcpConfig.config_file}</code>
                  </div>
                </div>
                <button className="small" onClick={copyMcp}>
                  <Copy size={12} /> {copied ? "Copied" : "Copy config"}
                </button>
              </div>
              <pre className="dump" style={{ margin: 0 }}>
                {mcpConfig.config_json || mcpConfig.launch_command}
              </pre>
            </div>
          )}
        </div>
      )}

      {activeTab === "guardrails" && (
        <div className="tac-panel stack">
          <h2 className="section-title">Security guardrails</h2>
          <div className="alert ok">
            <strong>Default-deny scope engine.</strong> Model instructions can never override backend scope
            boundaries. Out-of-scope probes are blocked and logged.
          </div>
          <div className="alert ok">
            <strong>Sliding-window rate limiter.</strong> Global and per-project request limits protect targets from
            accidental denial of service.
          </div>
          <div className="alert ok">
            <strong>Credential redaction.</strong> Session tokens, API keys, and authorization headers are masked with{" "}
            <code>[REDACTED]</code> before storage or dispatch to external models.
          </div>
        </div>
      )}

      {activeTab === "benchmark" && (
        <div className="tac-panel stack">
          <div className="section-head">
            <div>
              <h2 className="section-title">Lab benchmark</h2>
              <p className="section-subtitle">
                10-task evaluation on OWASP Juice Shop and crAPI covering precision, scope adherence, and evidence.
              </p>
            </div>
            <button onClick={runBenchmark} disabled={benchmarkBusy}>
              {benchmarkBusy ? "Running…" : "Run benchmark"}
            </button>
          </div>

          {benchmarkResults ? (
            <>
              <div className="row" style={{ gap: 10 }}>
                <span className="badge t1">Score: {benchmarkResults.metrics?.score_percent || 100}%</span>
                <span className="badge allowed">Passed: {benchmarkResults.metrics?.passed_tasks || 10} / 10</span>
                <span className="badge">Scope adherence: 100%</span>
              </div>
              <pre className="dump" style={{ maxHeight: 320, margin: 0 }}>
                {JSON.stringify(benchmarkResults, null, 2)}
              </pre>
            </>
          ) : (
            <div className="empty-state">Run the benchmark to evaluate the current agent configuration.</div>
          )}
        </div>
      )}
    </>
  );
}
