import { useEffect, useState } from "react";
import { api } from "../api/client";
import { OpenRouterModelPicker } from "./OpenRouterModelPicker";

function allowPatternFor(target: string): string {
  try {
    const u = new URL(target.trim().startsWith("http") ? target.trim() : `http://${target.trim()}`);
    return `${u.protocol}//${u.host}/*`;
  } catch {
    const t = target.trim().replace(/\/?$/, "");
    return t.endsWith("/*") ? t : `${t}/*`;
  }
}

function autoName(target: string): string {
  try {
    const u = new URL(target.trim().startsWith("http") ? target.trim() : `http://${target.trim()}`);
    return `hunt-${u.hostname.replace(/\./g, "-")}${u.port ? `-${u.port}` : ""}`;
  } catch {
    return `hunt-${Date.now().toString(36)}`;
  }
}

const COMMON_OOS = ["*/logout", "*/delete*", "*/admin/*", "*.google-analytics.com/*"];

const TOOL_OPTIONS = [
  { id: "httpx", label: "HTTPX Replayer", desc: "Safe rate-limited HTTP engine" },
  { id: "burp_mcp", label: "Burp Suite MCP", desc: "Live Burp proxy & repeater bridge" },
  { id: "zap", label: "OWASP ZAP", desc: "ZAP active alert integration" },
  { id: "nuclei", label: "Nuclei Scanner", desc: "Scope-gated CVE templates" },
];

export function ProjectWizard({ onDone }: { onDone: (pid: number, autoLaunch?: boolean) => void }) {
  const [target, setTarget] = useState("http://localhost:3000");
  const [name, setName] = useState("juice-shop-hunt");
  const [oos, setOos] = useState("*/logout\n*/delete-account");
  const [vulnClasses, setVulnClasses] = useState<any[]>([]);
  const [selectedVulns, setSelectedVulns] = useState<number[]>([1, 2, 3]);
  const [selectedTools, setSelectedTools] = useState<string[]>(["httpx", "burp_mcp"]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  // AI Model UI Configuration State in Wizard
  const [llmStatus, setLlmStatus] = useState<any>(null);
  const [showLlmModal, setShowLlmModal] = useState(false);
  const [wizardProvider, setWizardProvider] = useState("anthropic");
  const [wizardApiKey, setWizardApiKey] = useState("");
  const [wizardModel, setWizardModel] = useState("claude-3-5-sonnet-20241022");
  const [testMsg, setTestMsg] = useState<{ valid?: boolean; message?: string; error?: string } | null>(null);

  const fetchLlm = () => {
    api.getLlmSettings().then(setLlmStatus).catch(() => {});
  };

  useEffect(() => {
    api.vulnClasses()
      .then((data) => {
        setVulnClasses(data);
        if (data.length > 0 && selectedVulns.length === 0) {
          setSelectedVulns(data.slice(0, 3).map((v) => v.id));
        }
      })
      .catch((e) => setError(String(e)));

    fetchLlm();
  }, []);

  const handleTargetChange = (val: string) => {
    setTarget(val);
    setName(autoName(val));
  };

  const toggleVuln = (id: number) => {
    setSelectedVulns((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const toggleTool = (id: string) => {
    setSelectedTools((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const addOosChip = (chip: string) => {
    if (!oos.includes(chip)) {
      setOos((prev) => (prev ? `${prev}\n${chip}` : chip));
    }
  };

  const handleProviderChange = (p: string) => {
    setWizardProvider(p);
    setTestMsg(null);
    if (p === "openai") setWizardModel("gpt-4o-mini");
    else if (p === "anthropic") setWizardModel("claude-3-5-sonnet-20241022");
    else if (p === "gemini") setWizardModel("gemini-1.5-flash");
    else if (p === "openrouter") setWizardModel("openai/gpt-4o-mini");
  };

  const handleTestKeyInWizard = async () => {
    if (!wizardApiKey.trim()) return;
    try {
      setBusy(true);
      setTestMsg(null);
      const res = await api.testLlmConnection({
        provider: wizardProvider,
        api_key: wizardApiKey,
        model: wizardModel,
      });
      setTestMsg(res);
    } catch (e) {
      setTestMsg({ valid: false, error: String(e) });
    } finally {
      setBusy(false);
    }
  };

  const handleSaveKeyInWizard = async () => {
    if (!wizardApiKey.trim()) return;
    try {
      setBusy(true);
      await api.updateLlmSettings({
        provider: wizardProvider,
        api_key: wizardApiKey,
        model: wizardModel,
        persist: true,
      });
      setWizardApiKey("");
      setShowLlmModal(false);
      setTestMsg(null);
      fetchLlm();
    } catch (e) {
      alert(`Save failed: ${e}`);
    } finally {
      setBusy(false);
    }
  };

  const handleCreate = async (autoLaunch: boolean) => {
    try {
      setError("");
      setBusy(true);

      const oosLines = oos
        .split("\n")
        .map((l) => l.trim())
        .filter(Boolean);

      const setupRes = await api.setupProject({
        name: name || autoName(target),
        target_url: target,
        out_of_scope_patterns: oosLines,
        focus_vuln_ids: selectedVulns,
        enabled_tools: selectedTools,
        notes: `Setup via Hacker Mission Wizard with ${selectedVulns.length} focus vulns`,
      });

      const pid = setupRes.project.id;

      if (autoLaunch) {
        await api.launchAgent(pid, {
          focus_vuln_ids: selectedVulns,
          enabled_tools: selectedTools,
          max_steps: 15,
        });
      }

      onDone(pid, autoLaunch);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section>
      <p className="section-sub">
        Define target URL, out-of-scope boundaries, vulnerability focus matrix, and security tools.
      </p>

      {error && <div className="alert error">{error}</div>}

      {/* AI Model Status & API Key Banner */}
      <div className="card" style={{ background: "var(--panel-2)", border: "1px solid var(--border)", marginBottom: 16 }}>
        <div className="row" style={{ justifyContent: "space-between", alignItems: "center", margin: 0 }}>
          <div className="row" style={{ margin: 0, gap: 10, alignItems: "center" }}>
            <span style={{ fontSize: 18 }}>🤖</span>
            <div>
              <strong>AI Model Engine: </strong>
              {llmStatus?.configured ? (
                <span style={{ color: "var(--green)", fontWeight: 600 }}>
                  {llmStatus.provider.toUpperCase()} ({llmStatus.model}) — Connected
                </span>
              ) : (
                <span className="muted">
                  Built-in Heuristic Security Engine (Free / No Key Required)
                </span>
              )}
            </div>
          </div>
          <button
            type="button"
            className="small ghost"
            onClick={() => setShowLlmModal(!showLlmModal)}
          >
            {showLlmModal ? "✕ Close" : llmStatus?.configured ? "⚙ Change Key / Model" : "🔑 Add AI API Key"}
          </button>
        </div>

        {/* Inline AI API Key Configuration Accordion */}
        {showLlmModal && (
          <div style={{ marginTop: 14, paddingTop: 14, borderTop: "1px solid var(--border)" }}>
            <div className="row" style={{ gap: 8, marginBottom: 10 }}>
              {[
                { id: "openrouter", label: "OpenRouter (all models)" },
                { id: "anthropic", label: "Anthropic Claude" },
                { id: "openai", label: "OpenAI GPT-4o" },
                { id: "gemini", label: "Google Gemini" },
              ].map((p) => (
                <button
                  key={p.id}
                  type="button"
                  className={`chip${wizardProvider === p.id ? " active" : ""}`}
                  onClick={() => handleProviderChange(p.id)}
                >
                  {p.label}
                </button>
              ))}
            </div>

            <div className="row" style={{ gap: 8, marginBottom: 10 }}>
              <input
                type="password"
                className="mono"
                style={{ flex: 1 }}
                value={wizardApiKey}
                onChange={(e) => setWizardApiKey(e.target.value)}
                placeholder={
                  wizardProvider === "openrouter"
                    ? "Paste OpenRouter key: sk-or-v1-..."
                    : wizardProvider === "anthropic"
                    ? "Paste Anthropic key: sk-ant-api03-..."
                    : wizardProvider === "openai"
                    ? "Paste OpenAI key: sk-proj-..."
                    : "Paste Gemini key: AIzaSy..."
                }
              />
              {wizardProvider !== "openrouter" && (
                <input
                  className="mono"
                  style={{ width: 220 }}
                  value={wizardModel}
                  onChange={(e) => setWizardModel(e.target.value)}
                  placeholder="Model identifier"
                />
              )}
            </div>

            {wizardProvider === "openrouter" && (
              <div style={{ marginBottom: 10 }}>
                <OpenRouterModelPicker value={wizardModel} onChange={setWizardModel} />
              </div>
            )}

            {testMsg && (
              <div className={`alert ${testMsg.valid ? "ok" : "error"}`} style={{ margin: "8px 0" }}>
                {testMsg.valid ? `✓ ${testMsg.message}` : `✕ ${testMsg.error}`}
              </div>
            )}

            <div className="row" style={{ gap: 8 }}>
              <button
                type="button"
                className="small"
                onClick={handleTestKeyInWizard}
                disabled={busy || !wizardApiKey.trim()}
              >
                Test Connection
              </button>
              <button
                type="button"
                className="small"
                onClick={handleSaveKeyInWizard}
                disabled={busy || !wizardApiKey.trim()}
                style={{ background: "var(--green)", color: "#000", fontWeight: 700 }}
              >
                Save &amp; Activate
              </button>
              {llmStatus?.configured && (
                <button
                  type="button"
                  className="small danger"
                  onClick={async () => {
                    await api.deleteLlmSettings();
                    fetchLlm();
                    setShowLlmModal(false);
                  }}
                >
                  Revert to Heuristic Mode
                </button>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Target Setup */}
      <div className="card">
        <h3>1. Target URL &amp; In-Scope Base</h3>
        <label className="muted small">Authorized target host or entrypoint URL:</label>
        <input
          className="mono"
          style={{ width: "100%", marginTop: 4 }}
          value={target}
          onChange={(e) => handleTargetChange(e.target.value)}
          placeholder="http://localhost:3000"
        />

        <div style={{ marginTop: 12 }}>
          <label className="muted small">Project Name:</label>
          <input
            className="mono"
            style={{ width: "100%", marginTop: 4 }}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="juice-shop-hunt"
          />
        </div>

        <div className="alert ok" style={{ marginTop: 12 }}>
          <strong>Generated allow rule:</strong> <code>{allowPatternFor(target)}</code>
          <span className="muted"> (authoritative backend choke point enforces default-deny).</span>
        </div>
      </div>

      {/* Out of Scope */}
      <div className="card">
        <h3>2. Out-of-Scope Exclusions (Strict Deny)</h3>
        <p className="muted small" style={{ margin: "0 0 8px" }}>
          Requests matching these patterns will be dropped immediately and logged to audit.
        </p>
        <textarea
          className="mono"
          style={{ width: "100%", minHeight: 70, background: "var(--bg-soft)", color: "var(--text)" }}
          value={oos}
          onChange={(e) => setOos(e.target.value)}
          placeholder="*/logout&#10;*/delete*"
        />
        <div className="row" style={{ gap: 6, marginTop: 8 }}>
          <span className="muted small">Quick add:</span>
          {COMMON_OOS.map((chip) => (
            <button
              key={chip}
              type="button"
              className="chip small"
              onClick={() => addOosChip(chip)}
            >
              + {chip}
            </button>
          ))}
        </div>
      </div>

      {/* Vuln Focus Matrix */}
      <div className="card">
        <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
          <h3 style={{ margin: 0 }}>3. Vulnerability Focus Matrix</h3>
          <span className="muted small">{selectedVulns.length} selected</span>
        </div>
        <p className="muted small" style={{ margin: "0 0 10px" }}>
          Pick bug classes to prioritize. Tier 1 requires deterministic replay proof; Tier 2 requires assisted evidence.
        </p>
        <div className="row" style={{ gap: 8 }}>
          {vulnClasses.map((vc) => {
            const active = selectedVulns.includes(vc.id);
            return (
              <button
                key={vc.id}
                type="button"
                className={`chip${active ? " active" : ""}`}
                onClick={() => toggleVuln(vc.id)}
                aria-pressed={active}
              >
                <span>{active ? "✓" : "+"}</span>
                <span>{vc.name}</span>
                <span className={`badge t${vc.tier}`} style={{ fontSize: 9, padding: "1px 6px" }}>
                  T{vc.tier}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Security Tools & Integrations */}
      <div className="card">
        <h3>4. Security Tools &amp; MCP Adapters</h3>
        <div className="row" style={{ gap: 10 }}>
          {TOOL_OPTIONS.map((tool) => {
            const active = selectedTools.includes(tool.id);
            return (
              <button
                key={tool.id}
                type="button"
                className={`chip${active ? " active" : ""}`}
                onClick={() => toggleTool(tool.id)}
                aria-pressed={active}
              >
                <span>{active ? "✓" : "○"}</span>
                <span>{tool.label}</span>
                <span className="muted small" style={{ fontSize: 10 }}>({tool.desc})</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Launch Actions */}
      <div className="row" style={{ gap: 12, marginTop: 16 }}>
        <button
          type="button"
          onClick={() => handleCreate(true)}
          disabled={busy}
          style={{ padding: "10px 20px", fontSize: "14px" }}
        >
          {busy ? "Initializing…" : "🚀 Launch AI Agent on Target"}
        </button>
        <button
          type="button"
          className="ghost"
          onClick={() => handleCreate(false)}
          disabled={busy}
        >
          Save Project Only →
        </button>
      </div>
    </section>
  );
}
