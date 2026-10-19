import { useEffect, useState } from "react";
import { api } from "../api/client";
import { PidPicker } from "../App";

interface ChecklistItem {
  kind: string;
  required: boolean;
  present: boolean;
  status: string;
}

export function EvidenceViewer({
  pid,
  setPid,
  projects,
}: {
  pid: number;
  setPid: (n: number) => void;
  projects?: { id: number; name: string }[];
}) {
  const [hypotheses, setHypotheses] = useState<any[]>([]);
  const [selectedHyp, setSelectedHyp] = useState<number | null>(null);
  const [checklist, setChecklist] = useState<any>(null);
  const [validation, setValidation] = useState<any>(null);
  const [diffResult, setDiffResult] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [verifyNotes, setVerifyNotes] = useState("");

  // Diff replay inputs
  const [diffUrl, setDiffUrl] = useState("http://localhost:3000/rest/basket/1");
  const [diffMethod, setDiffMethod] = useState("GET");
  const [headerA, setHeaderA] = useState("");
  const [headerB, setHeaderB] = useState("");

  useEffect(() => {
    api.hypotheses(pid).then(setHypotheses).catch(() => {});
  }, [pid]);

  const loadChecklist = async (hid: number) => {
    setSelectedHyp(hid);
    setChecklist(null);
    setValidation(null);
    setDiffResult(null);
    try {
      const c = await api.evidenceChecklist(hid);
      setChecklist(c);
    } catch (e) {
      setChecklist({ error: String(e) });
    }
  };

  const runValidation = async () => {
    if (!selectedHyp) return;
    try {
      setBusy(true);
      const v = await api.validateHypothesis(selectedHyp);
      setValidation(v);
    } catch (e) {
      setValidation({ error: String(e) });
    } finally {
      setBusy(false);
    }
  };

  const runDiffReplay = async () => {
    try {
      setBusy(true);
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
    } catch (e) {
      setDiffResult({ error: String(e) });
    } finally {
      setBusy(false);
    }
  };

  const handleVerify = async (verified: boolean) => {
    if (!selectedHyp) return;
    try {
      setBusy(true);
      const res = await api.humanVerify(selectedHyp, verified, verifyNotes);
      alert(verified ? `Hypothesis verified! Status: ${res.hypothesis_status}` : `Hypothesis rejected.`);
      setVerifyNotes("");
      loadChecklist(selectedHyp);
      api.hypotheses(pid).then(setHypotheses).catch(() => {});
    } catch (e) {
      alert(`Verification failed: ${e}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <section>
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
          <div>
            <h3 style={{ margin: 0 }}>Three-Tier Evidence &amp; Validation Engine</h3>
            <p className="section-sub" style={{ margin: "4px 0 0" }}>
              Deterministic validation with A/B differential replay, evidence checklists, and human verification gates.
            </p>
          </div>
          <div className="row" style={{ margin: 0, gap: 10 }}>
            <span className="muted small">Project:</span>
            <PidPicker pid={pid} setPid={setPid} projects={projects} />
          </div>
        </div>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "340px 1fr", gap: 16, alignItems: "start" }}>
        {/* Left: Hypothesis Selector */}
        <div className="card" style={{ maxHeight: 600, overflow: "auto" }}>
          <h4 style={{ margin: "0 0 10px" }}>Hypotheses</h4>
          {hypotheses.length === 0 ? (
            <div className="empty">No hypotheses for this project.</div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              {hypotheses.map((h) => (
                <button
                  key={h.id}
                  type="button"
                  className={`chip${selectedHyp === h.id ? " active" : ""}`}
                  style={{ textAlign: "left", padding: "8px 12px", whiteSpace: "normal" }}
                  onClick={() => loadChecklist(h.id)}
                >
                  <div style={{ fontWeight: 600, fontSize: 13 }}>#{h.id} {h.title}</div>
                  <div className="muted small" style={{ marginTop: 2 }}>
                    {h.category || "—"} • {h.status}
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>

        {/* Right: Evidence & Validation Panel */}
        <div>
          {!selectedHyp && (
            <div className="card">
              <div className="empty">Select a hypothesis to view its evidence checklist and validation status.</div>
            </div>
          )}

          {/* Evidence Checklist */}
          {checklist && !checklist.error && (
            <div className="card" style={{ marginBottom: 16 }}>
              <div className="row" style={{ justifyContent: "space-between", margin: "0 0 12px" }}>
                <h4 style={{ margin: 0 }}>Evidence Checklist — {checklist.vuln_class}</h4>
                <span className={`badge ${checklist.complete ? "allowed" : "risk-high"}`}>
                  {checklist.complete ? "✓ Complete" : `${checklist.missing?.length || 0} Missing`}
                </span>
              </div>

              <table>
                <thead>
                  <tr>
                    <th>Evidence Kind</th>
                    <th>Required</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {(checklist.checklist || []).map((item: ChecklistItem, idx: number) => (
                    <tr key={idx}>
                      <td className="mono small">{item.kind}</td>
                      <td>{item.required ? "✓" : "—"}</td>
                      <td>
                        <span className={`badge ${item.present ? "allowed" : "risk-high"}`} style={{ fontSize: 11 }}>
                          {item.status}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>

              {checklist.human_review_required && (
                <div className="alert" style={{ marginTop: 12, background: "var(--panel-2)", border: "1px solid var(--border)" }}>
                  ⚠️ Human review is always required before confirmation, regardless of evidence completeness.
                </div>
              )}
            </div>
          )}

          {/* Automated Validation */}
          {selectedHyp && (
            <div className="card" style={{ marginBottom: 16 }}>
              <h4 style={{ margin: "0 0 8px" }}>Automated Tier Validation</h4>
              <div className="row" style={{ gap: 8 }}>
                <button type="button" onClick={runValidation} disabled={busy}>
                  {busy ? "Validating…" : "⚡ Run Tier Validation"}
                </button>
              </div>

              {validation && !validation.error && (
                <div style={{ marginTop: 14 }}>
                  <div className="row" style={{ gap: 12, margin: "0 0 10px" }}>
                    <span className="badge t1" style={{ fontSize: 11 }}>Tier {validation.tier}</span>
                    <span className="muted small">{validation.vuln_class}</span>
                  </div>
                  <p style={{ fontSize: 13, color: "var(--text)", margin: "0 0 12px" }}>
                    {validation.validation_guidance}
                  </p>

                  {validation.benign_explanations && validation.benign_explanations.length > 0 && (
                    <div style={{ marginTop: 10 }}>
                      <strong style={{ fontSize: 12 }}>Benign Explanations to Rule Out:</strong>
                      {validation.benign_explanations.map((b: any, i: number) => (
                        <div key={i} style={{
                          background: "var(--panel-2)", border: "1px solid var(--border)",
                          borderRadius: 6, padding: "8px 12px", marginTop: 6, fontSize: 12,
                        }}>
                          <div style={{ fontWeight: 600, color: "var(--amber)" }}>{b.explanation}</div>
                          <div className="muted">{b.detail}</div>
                          <div style={{ color: "var(--green)", marginTop: 2 }}>→ {b.rule_out}</div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
              {validation?.error && (
                <div className="alert error" style={{ marginTop: 10 }}>{validation.error}</div>
              )}
            </div>
          )}

          {/* A/B Differential Replay */}
          {selectedHyp && (
            <div className="card" style={{ marginBottom: 16 }}>
              <h4 style={{ margin: "0 0 8px" }}>A/B Differential Replay (Tier 1)</h4>
              <p className="muted small" style={{ margin: "0 0 12px" }}>
                Replay the same request with two different role tokens. Compares responses to detect missing authorization.
              </p>

              <div className="row" style={{ gap: 8 }}>
                <select value={diffMethod} onChange={(e) => setDiffMethod(e.target.value)} style={{ width: 100 }}>
                  {["GET", "POST", "PUT", "DELETE", "PATCH"].map((m) => (
                    <option key={m} value={m}>{m}</option>
                  ))}
                </select>
                <input
                  className="mono"
                  style={{ flex: 1 }}
                  value={diffUrl}
                  onChange={(e) => setDiffUrl(e.target.value)}
                  placeholder="http://localhost:3000/api/target"
                />
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8, marginTop: 10 }}>
                <div>
                  <label className="muted small">Role A Headers (JSON):</label>
                  <textarea
                    className="mono"
                    style={{
                      width: "100%", minHeight: 60, background: "var(--bg-soft)",
                      color: "var(--text)", border: "1px solid var(--border)",
                      borderRadius: 6, padding: 8, fontSize: 11, marginTop: 4,
                    }}
                    value={headerA}
                    onChange={(e) => setHeaderA(e.target.value)}
                    placeholder='{"Authorization": "Bearer owner_token"}'
                  />
                </div>
                <div>
                  <label className="muted small">Role B Headers (JSON):</label>
                  <textarea
                    className="mono"
                    style={{
                      width: "100%", minHeight: 60, background: "var(--bg-soft)",
                      color: "var(--text)", border: "1px solid var(--border)",
                      borderRadius: 6, padding: 8, fontSize: 11, marginTop: 4,
                    }}
                    value={headerB}
                    onChange={(e) => setHeaderB(e.target.value)}
                    placeholder='{"Authorization": "Bearer attacker_token"}'
                  />
                </div>
              </div>
              <button type="button" onClick={runDiffReplay} disabled={busy} style={{ marginTop: 10 }}>
                {busy ? "Replaying…" : "⚡ Execute Differential Replay"}
              </button>

              {diffResult && !diffResult.error && (
                <div style={{ marginTop: 16 }}>
                  <div className="row" style={{ gap: 12, margin: "0 0 10px" }}>
                    <span className={`badge ${diffResult.diff?.identical ? "risk-high" : "allowed"}`}>
                      {diffResult.diff?.identical ? "⚠️ IDENTICAL" : "Responses Differ"}
                    </span>
                    <span className="muted small">
                      Similarity: {(diffResult.diff?.similarity * 100)?.toFixed(1)}%
                    </span>
                    <span className="muted small">
                      A: HTTP {diffResult.diff?.status_a} ({diffResult.diff?.latency_a_ms}ms)
                      {" • "}
                      B: HTTP {diffResult.diff?.status_b} ({diffResult.diff?.latency_b_ms}ms)
                    </span>
                  </div>

                  {/* Vulnerability Indicators */}
                  {diffResult.vulnerability_indicators?.length > 0 && (
                    <div style={{ marginBottom: 12 }}>
                      {diffResult.vulnerability_indicators.map((ind: any, i: number) => (
                        <div key={i} className={`alert ${ind.type.includes("suspected") ? "error" : "ok"}`} style={{ marginBottom: 6 }}>
                          <strong>{ind.type.replace(/_/g, " ").toUpperCase()}</strong>
                          {" — "}{ind.detail}
                          {ind.requires_human_review && <span className="muted"> (requires human review)</span>}
                        </div>
                      ))}
                    </div>
                  )}

                  {/* Unified Diff Display */}
                  {diffResult.diff?.diff && (
                    <div>
                      <strong style={{ fontSize: 12 }}>Unified Diff:</strong>
                      <pre className="dump" style={{ margin: "6px 0 0", maxHeight: 250 }}>
                        {diffResult.diff.diff || "(no differences)"}
                      </pre>
                    </div>
                  )}
                </div>
              )}
              {diffResult?.error && (
                <div className="alert error" style={{ marginTop: 10 }}>{diffResult.error}</div>
              )}
            </div>
          )}

          {/* Human Verification Gate */}
          {selectedHyp && (
            <div className="card">
              <h4 style={{ margin: "0 0 8px" }}>Human Verification Gate</h4>
              <p className="muted small" style={{ margin: "0 0 12px" }}>
                Required for all tiers. No hypothesis can reach &quot;confirmed&quot; without explicit human sign-off.
              </p>
              <textarea
                style={{
                  width: "100%", minHeight: 60, background: "var(--bg-soft)",
                  color: "var(--text)", border: "1px solid var(--border)",
                  borderRadius: 6, padding: 8, fontSize: 12,
                }}
                value={verifyNotes}
                onChange={(e) => setVerifyNotes(e.target.value)}
                placeholder="Reviewer notes (required for audit trail)..."
              />
              <div className="row" style={{ marginTop: 10, gap: 8 }}>
                <button
                  type="button"
                  onClick={() => handleVerify(true)}
                  disabled={busy}
                  style={{ background: "var(--green)", color: "#000" }}
                >
                  ✓ Verify &amp; Confirm
                </button>
                <button
                  type="button"
                  className="danger"
                  onClick={() => handleVerify(false)}
                  disabled={busy}
                >
                  ✕ Reject Hypothesis
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
