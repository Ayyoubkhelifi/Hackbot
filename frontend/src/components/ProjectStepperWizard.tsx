import { useEffect, useRef, useState } from "react";
import { api } from "../api/client";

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
  { id: "httpx", label: "HTTPX Safe Replayer", desc: "Sliding-window rate-limited HTTP probe engine" },
  { id: "burp_mcp", label: "Burp Suite Adapter", desc: "Live Burp proxy history and repeater ingestion" },
  { id: "zap", label: "OWASP ZAP Scanner", desc: "Alert normalizer (tool risk kept as metadata)" },
  { id: "nuclei", label: "Nuclei Scanner", desc: "Scope-gated CVE and misconfiguration template runner" },
];

export function ProjectStepperWizard({
  onCancel,
  onDone,
}: {
  onCancel: () => void;
  onDone: (pid: number, autoLaunch: boolean) => void;
}) {
  const [currentStep, setCurrentStep] = useState<number>(1);

  // Step 1: Target & Scope (Most Critical)
  const [target, setTarget] = useState("http://localhost:3000");
  const [name, setName] = useState("juice-shop-hunt");
  const [oos, setOos] = useState("*/logout\n*/delete-account");

  // Step 2: Vulnerability Focus
  const [vulnClasses, setVulnClasses] = useState<any[]>([]);
  const [selectedVulns, setSelectedVulns] = useState<number[]>([1, 2, 3]);

  // Step 3: Security Tools
  const [selectedTools, setSelectedTools] = useState<string[]>(["httpx", "burp_mcp"]);

  // Step 4: AI Model
  const [llmStatus, setLlmStatus] = useState<any>(null);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const submittingRef = useRef(false);
  const createdPidRef = useRef<number | null>(null);

  useEffect(() => {
    api.vulnClasses().then((data) => {
      setVulnClasses(data);
      if (data.length > 0 && selectedVulns.length === 0) {
        setSelectedVulns(data.slice(0, 3).map((v) => v.id));
      }
    }).catch(() => {});

    api.getLlmSettings().then(setLlmStatus).catch(() => {});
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

  const handleFinish = async (autoLaunch: boolean) => {
    if (submittingRef.current) return;
    submittingRef.current = true;
    try {
      setError("");
      setBusy(true);

      let pid = createdPidRef.current;
      if (pid === null) {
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
          notes: `Configured via Stepper Wizard with ${selectedVulns.length} focus bug classes`,
        });

        pid = setupRes.project.id as number;
        createdPidRef.current = pid;
      }

      // Confirm auto-generated scope rules so agent launch is authorized
      await api.confirmScope(pid);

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
      submittingRef.current = false;
    }
  };

  return (
    <div style={{ maxWidth: 880, margin: "0 auto", padding: "20px 16px" }}>
      {/* Top Header */}
      <div className="row" style={{ justifyContent: "space-between", alignItems: "center", marginBottom: 16 }}>
        <div className="row" style={{ gap: 10, alignItems: "center", margin: 0 }}>
          <button type="button" className="ghost" onClick={onCancel} style={{ padding: "6px 12px" }}>
            ✕ Cancel
          </button>
          <h2 style={{ margin: 0 }}>Configure New Hunt Project</h2>
        </div>
        <span className="muted small">Ordered from most critical to optional</span>
      </div>

      {error && <div className="alert error" style={{ marginBottom: 14 }}>{error}</div>}

      {/* Stepper Navigation Indicator */}
      <div className="card" style={{ padding: "10px 14px", marginBottom: 18, background: "var(--panel-2)" }}>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 8, textAlign: "center" }}>
          {[
            { step: 1, title: "1. Target & Scope", sub: "Most Critical" },
            { step: 2, title: "2. Bug Focus", sub: "Priority Classes" },
            { step: 3, title: "3. Tools & Rate", sub: "Execution Adapters" },
            { step: 4, title: "4. AI Model", sub: "Reasoning Engine" },
          ].map((s) => (
            <button
              key={s.step}
              type="button"
              className={`chip${currentStep === s.step ? " active" : ""}`}
              onClick={() => setCurrentStep(s.step)}
              style={{ padding: "8px 4px", width: "100%", borderRadius: 6 }}
            >
              <div style={{ fontWeight: 600, fontSize: 12 }}>{s.title}</div>
              <div className="muted" style={{ fontSize: 10 }}>{s.sub}</div>
            </button>
          ))}
        </div>
      </div>

      {/* STEP 1: Target & Scope (Most Critical) */}
      {currentStep === 1 && (
        <div className="card">
          <div className="row" style={{ gap: 8, alignItems: "center", margin: "0 0 4px" }}>
            <span style={{ fontSize: 18 }}>🎯</span>
            <h3 style={{ margin: 0 }}>Step 1: Target URL &amp; Scope Boundary Contract</h3>
          </div>
          <p className="section-sub" style={{ margin: "0 0 16px" }}>
            <strong>Why this is #1:</strong> The scope boundary is authoritative. Any request outside this contract will be blocked in the backend.
          </p>

          <div>
            <label className="muted small" style={{ fontWeight: 600 }}>Target Entrypoint URL:</label>
            <input
              className="mono"
              style={{ width: "100%", marginTop: 4, marginBottom: 12 }}
              value={target}
              onChange={(e) => handleTargetChange(e.target.value)}
              placeholder="http://localhost:3000"
            />
          </div>

          <div>
            <label className="muted small" style={{ fontWeight: 600 }}>Project Name:</label>
            <input
              className="mono"
              style={{ width: "100%", marginTop: 4, marginBottom: 12 }}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="juice-shop-hunt"
            />
          </div>

          <div className="alert ok" style={{ marginBottom: 16 }}>
            <strong>Auto-Allowed Scope Pattern:</strong> <code>{allowPatternFor(target)}</code>
            <div className="small muted" style={{ marginTop: 2 }}>Only URLs matching this origin will be allowed by the replayer.</div>
          </div>

          <div>
            <label className="muted small" style={{ fontWeight: 600 }}>Strict Out-of-Scope Exclusions (One per line):</label>
            <p className="muted small" style={{ margin: "2px 0 6px" }}>
              Paths like logout, password reset, or destructive account deletion that the agent must NEVER touch:
            </p>
            <textarea
              className="mono"
              style={{ width: "100%", minHeight: 70, background: "var(--bg-soft)", color: "var(--text)" }}
              value={oos}
              onChange={(e) => setOos(e.target.value)}
            />
            <div className="row" style={{ gap: 6, marginTop: 8 }}>
              <span className="muted small">Quick add:</span>
              {COMMON_OOS.map((chip) => (
                <button key={chip} type="button" className="chip small" onClick={() => addOosChip(chip)}>
                  + {chip}
                </button>
              ))}
            </div>
          </div>

          <div className="row" style={{ justifyContent: "flex-end", marginTop: 20 }}>
            <button type="button" onClick={() => setCurrentStep(2)} style={{ padding: "8px 20px" }}>
              Next: Vulnerability Focus →
            </button>
          </div>
        </div>
      )}

      {/* STEP 2: Vulnerability Focus Matrix */}
      {currentStep === 2 && (
        <div className="card">
          <div className="row" style={{ gap: 8, alignItems: "center", margin: "0 0 4px" }}>
            <span style={{ fontSize: 18 }}>🔍</span>
            <h3 style={{ margin: 0 }}>Step 2: Vulnerability Focus Matrix</h3>
          </div>
          <p className="section-sub" style={{ margin: "0 0 16px" }}>
            <strong>Why this matters:</strong> Tells the agent which vulnerability classes to hunt for first. Tier 1 requires deterministic A/B differential proof.
          </p>

          <div className="row" style={{ gap: 8, flexWrap: "wrap", marginBottom: 16 }}>
            {vulnClasses.map((vc) => {
              const active = selectedVulns.includes(vc.id);
              return (
                <button
                  key={vc.id}
                  type="button"
                  className={`chip${active ? " active" : ""}`}
                  onClick={() => toggleVuln(vc.id)}
                  style={{ padding: "8px 12px" }}
                >
                  <span>{active ? "✓" : "+"}</span>
                  <span style={{ fontWeight: 600 }}>{vc.name}</span>
                  <span className={`badge t${vc.tier}`} style={{ fontSize: 10, padding: "1px 6px" }}>
                    Tier {vc.tier}
                  </span>
                </button>
              );
            })}
          </div>

          <div className="row" style={{ justifyContent: "space-between", marginTop: 20 }}>
            <button type="button" className="ghost" onClick={() => setCurrentStep(1)}>
              ← Back to Scope
            </button>
            <button type="button" onClick={() => setCurrentStep(3)} style={{ padding: "8px 20px" }}>
              Next: Security Tools →
            </button>
          </div>
        </div>
      )}

      {/* STEP 3: Tools & Rate Limits */}
      {currentStep === 3 && (
        <div className="card">
          <div className="row" style={{ gap: 8, alignItems: "center", margin: "0 0 4px" }}>
            <span style={{ fontSize: 18 }}>⚡</span>
            <h3 style={{ margin: 0 }}>Step 3: Security Tools &amp; Replayer Settings</h3>
          </div>
          <p className="section-sub" style={{ margin: "0 0 16px" }}>
            Select which active security engines and tool bridges should be enabled for this mission.
          </p>

          <div style={{ display: "flex", flexDirection: "column", gap: 10, marginBottom: 16 }}>
            {TOOL_OPTIONS.map((tool) => {
              const active = selectedTools.includes(tool.id);
              return (
                <div
                  key={tool.id}
                  onClick={() => toggleTool(tool.id)}
                  style={{
                    background: active ? "var(--panel-2)" : "var(--bg-soft)",
                    border: `1px solid ${active ? "var(--accent)" : "var(--border)"}`,
                    borderRadius: 8,
                    padding: "10px 14px",
                    cursor: "pointer",
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                  }}
                >
                  <div>
                    <strong>{tool.label}</strong>
                    <div className="muted small" style={{ marginTop: 2 }}>{tool.desc}</div>
                  </div>
                  <span className={`badge ${active ? "allowed" : "muted"}`}>
                    {active ? "ENABLED" : "DISABLED"}
                  </span>
                </div>
              );
            })}
          </div>

          <div className="row" style={{ justifyContent: "space-between", marginTop: 20 }}>
            <button type="button" className="ghost" onClick={() => setCurrentStep(2)}>
              ← Back to Bug Focus
            </button>
            <button type="button" onClick={() => setCurrentStep(4)} style={{ padding: "8px 20px" }}>
              Next: AI Reasoning Engine →
            </button>
          </div>
        </div>
      )}

      {/* STEP 4: AI Model & Launch */}
      {currentStep === 4 && (
        <div className="card">
          <div className="row" style={{ gap: 8, alignItems: "center", margin: "0 0 4px" }}>
            <span style={{ fontSize: 18 }}>🤖</span>
            <h3 style={{ margin: 0 }}>Step 4: AI Reasoning Engine</h3>
          </div>
          <p className="section-sub" style={{ margin: "0 0 16px" }}>
            Confirm which model will generate hypotheses and analyze HTTP responses for this project.
          </p>

          <div style={{ background: "var(--panel-2)", border: "1px solid var(--border)", borderRadius: 8, padding: 14, marginBottom: 20 }}>
            <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
              <div>
                <span className="muted small">Configured Engine: </span>
                <strong>
                  {llmStatus?.configured
                    ? `${llmStatus.provider.toUpperCase()} (${llmStatus.model})`
                    : "Built-in Deterministic Heuristic Engine (Free / Offline)"}
                </strong>
                <div className="muted small" style={{ marginTop: 4 }}>
                  {llmStatus?.configured
                    ? "✓ External model will formulate hypotheses with automatic credential masking."
                    : "Runs deterministic security heuristics without requiring any external API key."}
                </div>
              </div>
              <span className={`badge ${llmStatus?.configured ? "allowed" : "t1"}`}>
                {llmStatus?.configured ? "LLM READY" : "HEURISTIC"}
              </span>
            </div>
          </div>

          {/* Launch Buttons */}
          <div className="row" style={{ justifyContent: "space-between", marginTop: 24 }}>
            <button type="button" className="ghost" onClick={() => setCurrentStep(3)}>
              ← Back to Tools
            </button>
            <div className="row" style={{ gap: 10 }}>
              <button
                type="button"
                className="ghost"
                onClick={() => handleFinish(false)}
                disabled={busy}
              >
                Save Scope Only →
              </button>
              <button
                type="button"
                onClick={() => handleFinish(true)}
                disabled={busy}
                style={{
                  background: "var(--accent)",
                  color: "#000",
                  fontWeight: 700,
                  padding: "10px 24px",
                  fontSize: 14,
                }}
              >
                {busy ? "Launching…" : "🚀 Launch Agent Mission"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
