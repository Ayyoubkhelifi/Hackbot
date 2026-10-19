import { useEffect, useState } from "react";
import { api } from "../api/client";
import { OpenRouterModelPicker } from "./OpenRouterModelPicker";

const PROVIDERS = [
  { id: "openrouter", label: "OpenRouter (all models)", defaultModel: "openai/gpt-4o-mini", placeholder: "sk-or-v1-..." },
  { id: "anthropic", label: "Anthropic Claude", defaultModel: "claude-3-5-sonnet-20241022", placeholder: "sk-ant-api03-..." },
  { id: "openai", label: "OpenAI GPT", defaultModel: "gpt-4o-mini", placeholder: "sk-proj-..." },
  { id: "gemini", label: "Google Gemini", defaultModel: "gemini-1.5-flash", placeholder: "AIzaSy..." },
];

const CONN_KINDS = ["mcp-client", "burp", "zap", "playwright", "local-model"];

export function ProjectSettings({ pid }: { pid: number }) {
  const [loading, setLoading] = useState(true);
  const [llm, setLlm] = useState<any>(null);
  const [connections, setConnections] = useState<any[]>([]);
  const [error, setError] = useState("");

  const [useGlobal, setUseGlobal] = useState(true);
  const [provider, setProvider] = useState("anthropic");
  const [model, setModel] = useState("claude-3-5-sonnet-20241022");
  const [apiKey, setApiKey] = useState("");
  const [showKey, setShowKey] = useState(false);
  const [busy, setBusy] = useState(false);
  const [testResult, setTestResult] = useState<{ valid?: boolean; message?: string; error?: string } | null>(null);

  const [newKind, setNewKind] = useState("mcp-client");
  const [newClient, setNewClient] = useState("claude");
  const [connBusy, setConnBusy] = useState(false);

  const load = async () => {
    try {
      setLoading(true);
      setError("");
      const s = await api.projectSettings(pid);
      setLlm(s.llm);
      setConnections(s.connections || []);
      const ug = s.llm?.use_global_llm !== false;
      setUseGlobal(ug);
      if (s.llm?.provider && s.llm.provider !== "none") {
        setProvider(s.llm.provider);
        if (s.llm.model) setModel(s.llm.model);
      }
    } catch (e) {
      setError(String(e));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    setApiKey("");
    setTestResult(null);
    load();
  }, [pid]);

  const handleProviderChange = (p: string) => {
    setProvider(p);
    setTestResult(null);
    const found = PROVIDERS.find((x) => x.id === p);
    if (found) setModel(found.defaultModel);
  };

  const handleTest = async () => {
    if (!apiKey.trim()) return;
    try {
      setBusy(true);
      setTestResult(null);
      const res = await api.testProjectLlm(pid, { provider, api_key: apiKey, model });
      setTestResult(res);
    } catch (e) {
      setTestResult({ valid: false, error: String(e) });
    } finally {
      setBusy(false);
    }
  };

  const handleSave = async () => {
    try {
      setBusy(true);
      if (useGlobal) {
        await api.updateProjectLlm(pid, { use_global_llm: true });
      } else {
        if (!apiKey.trim() && !llm?.configured) return;
        await api.updateProjectLlm(pid, {
          provider,
          api_key: apiKey,
          model,
          use_global_llm: false,
        });
      }
      setApiKey("");
      setTestResult(null);
      await load();
    } catch (e) {
      alert(`Save failed: ${e}`);
    } finally {
      setBusy(false);
    }
  };

  const handleRevert = async () => {
    if (!confirm("Revert this project to the global AI model?")) return;
    try {
      setBusy(true);
      await api.deleteProjectLlm(pid);
      setApiKey("");
      setTestResult(null);
      await load();
    } catch (e) {
      alert(`Revert failed: ${e}`);
    } finally {
      setBusy(false);
    }
  };

  const handleAddConn = async () => {
    try {
      setConnBusy(true);
      const settings = JSON.stringify(newKind === "mcp-client" ? { client: newClient } : {});
      await api.createConnection(pid, newKind, "connected", settings);
      await load();
    } catch (e) {
      alert(`Add connection failed: ${e}`);
    } finally {
      setConnBusy(false);
    }
  };

  const handleDelConn = async (cid: number) => {
    if (!confirm("Remove this connection?")) return;
    try {
      await api.deleteConnection(pid, cid);
      await load();
    } catch (e) {
      alert(`Delete failed: ${e}`);
    }
  };

  if (loading) {
    return (
      <div aria-busy="true">
        <div className="skeleton" style={{ height: 120 }} />
        <div className="skeleton" style={{ height: 120 }} />
      </div>
    );
  }

  return (
    <div>
      {error && (
        <div className="alert error" role="alert" style={{ marginBottom: 12 }}>
          {error}
        </div>
      )}

      {/* Per-project LLM override */}
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="row" style={{ justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
          <div>
            <strong style={{ fontSize: 15 }}>AI Model for this project</strong>
            <p className="muted small" style={{ margin: "4px 0 0" }}>
              By default projects inherit the global model. Switch to a custom key to isolate a client engagement.
            </p>
          </div>
          {!useGlobal && llm?.configured && (
            <button className="small danger" onClick={handleRevert} disabled={busy}>
              ↩ Revert to global
            </button>
          )}
        </div>

        <div style={{ background: "var(--panel-2)", border: "1px solid var(--border)", borderRadius: 8, padding: 12, marginBottom: 14 }}>
          <div className="row" style={{ justifyContent: "space-between", alignItems: "center", margin: 0 }}>
            <div>
              <span className="muted small">Effective model: </span>
              <strong>
                {llm?.configured ? `${String(llm.provider).toUpperCase()} — ${llm.model}` : "Heuristic (no key)"}
              </strong>
              {llm?.configured && (
                <div className="mono small muted" style={{ marginTop: 4 }}>
                  Key: <code>{llm.masked_key}</code>
                </div>
              )}
            </div>
            <span className={`badge ${llm?.source === "project_override" ? "allowed" : "t1"}`}>
              {llm?.source === "project_override" ? "✓ Project override" : "Global default"}
            </span>
          </div>
        </div>

        <label className="row" style={{ gap: 8, alignItems: "center", cursor: "pointer", marginBottom: 12 }}>
          <input type="checkbox" checked={useGlobal} onChange={(e) => setUseGlobal(e.target.checked)} />
          <span className="small">Use global AI model settings</span>
        </label>

        {!useGlobal && (
          <div>
            <label className="muted small" style={{ fontWeight: 600 }}>Provider:</label>
            <div className="row" style={{ gap: 8, marginTop: 6, marginBottom: 12 }}>
              {PROVIDERS.map((p) => (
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

            <label className="muted small" style={{ fontWeight: 600 }}>Model:</label>
            {provider === "openrouter" ? (
              <div style={{ marginTop: 4, marginBottom: 12 }}>
                <OpenRouterModelPicker value={model} onChange={setModel} />
              </div>
            ) : (
              <input
                className="mono"
                style={{ width: "100%", marginTop: 4, marginBottom: 12 }}
                value={model}
                onChange={(e) => setModel(e.target.value)}
              />
            )}

            <label className="muted small" style={{ fontWeight: 600 }}>API Key (stored for this project only):</label>
            <div className="row" style={{ gap: 8, marginTop: 4, marginBottom: 12 }}>
              <input
                type={showKey ? "text" : "password"}
                className="mono"
                style={{ flex: 1 }}
                value={apiKey}
                onChange={(e) => setApiKey(e.target.value)}
                placeholder={PROVIDERS.find((x) => x.id === provider)?.placeholder || "API key..."}
              />
              <button type="button" className="small ghost" onClick={() => setShowKey(!showKey)}>
                {showKey ? "🙈 Hide" : "👁 Show"}
              </button>
            </div>

            {testResult && (
              <div className={`alert ${testResult.valid ? "ok" : "error"}`} style={{ marginBottom: 12 }}>
                {testResult.valid ? `✓ ${testResult.message}` : `✕ ${testResult.error}`}
              </div>
            )}

            <div className="row" style={{ gap: 10 }}>
              <button type="button" onClick={handleTest} disabled={busy || !apiKey.trim()}>
                {busy ? "Testing…" : "⚡ Test key"}
              </button>
              <button
                type="button"
                onClick={handleSave}
                disabled={busy || (!apiKey.trim() && !llm?.configured)}
                style={{ background: "var(--green)", color: "#000", fontWeight: 700 }}
              >
                💾 Save for project #{pid}
              </button>
            </div>
          </div>
        )}

        {useGlobal && (
          <button type="button" onClick={handleSave} disabled={busy}>
            {busy ? "Saving…" : "✓ Confirm: inherit global"}
          </button>
        )}
      </div>

      {/* Per-project MCP / tool connections */}
      <div className="card">
        <strong style={{ fontSize: 15 }}>MCP &amp; tool connections for this project</strong>
        <p className="muted small" style={{ margin: "4px 0 12px" }}>
          Register which external AI clients and scanners are attached here. Global bridge configs stay in Global Settings.
        </p>

        {connections.length === 0 ? (
          <div className="empty">No connections registered for project #{pid}.</div>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Kind</th>
                <th>Status</th>
                <th>Details</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {connections.map((c: any) => (
                <tr key={c.id}>
                  <td><span className="badge t1">{c.kind}</span></td>
                  <td className="mono small">{c.status}</td>
                  <td className="mono small muted">{c.settings_json}</td>
                  <td>
                    <button type="button" className="small danger" onClick={() => handleDelConn(c.id)}>
                      Remove
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}

        <div className="row" style={{ gap: 8, marginTop: 12, marginBottom: 0, flexWrap: "wrap" }}>
          <select value={newKind} onChange={(e) => setNewKind(e.target.value)} style={{ minWidth: 140 }}>
            {CONN_KINDS.map((k) => (
              <option key={k} value={k}>{k}</option>
            ))}
          </select>
          {newKind === "mcp-client" && (
            <input
              className="mono"
              value={newClient}
              onChange={(e) => setNewClient(e.target.value)}
              placeholder="client name (claude, cursor...)"
              style={{ minWidth: 180 }}
            />
          )}
          <button type="button" onClick={handleAddConn} disabled={connBusy}>
            {connBusy ? "Adding…" : "+ Register connection"}
          </button>
        </div>
      </div>
    </div>
  );
}
