import { useEffect, useState } from "react";
import {
  ShieldAlert,
  Lightbulb,
  GitCompare,
  FileText,
  Check,
  X,
  Copy,
  Zap,
  CheckCircle2,
} from "lucide-react";
import { api } from "../api/client";

export function FindingsWorkspace({
  pid,
  onFindingsCountUpdate,
  onNavigateToOps,
}: {
  pid: number;
  onFindingsCountUpdate?: (count: number) => void;
  onNavigateToOps?: () => void;
}) {
  const [subTab, setSubTab] = useState<"confirmed" | "potential" | "diff" | "report">("potential");
  const [hypotheses, setHypotheses] = useState<any[]>([]);
  const [selectedHyp, setSelectedHyp] = useState<number | null>(null);
  const [checklist, setChecklist] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [verifyNotes, setVerifyNotes] = useState("");
  const [aiNote, setAiNote] = useState("");

  // Differential Replay state
  const [diffUrl, setDiffUrl] = useState("http://localhost:3000/rest/basket/1");
  const [diffMethod, setDiffMethod] = useState("GET");
  const [headerA, setHeaderA] = useState("");
  const [headerB, setHeaderB] = useState("");
  const [diffResult, setDiffResult] = useState<any>(null);

  // Report export state
  const [reportData, setReportData] = useState<any>(null);
  const [reportTemplate, setReportTemplate] = useState<"default" | "hackerone" | "bugcrowd" | "academic">("hackerone");
  const [copied, setCopied] = useState(false);

  const loadData = async () => {
    try {
      const list = await api.hypotheses(pid);
      setHypotheses(list);
      const confirmed = list.filter((h: any) => h.status === "confirmed");
      if (onFindingsCountUpdate) onFindingsCountUpdate(confirmed.length);
      if (!selectedHyp && list.length > 0) setSelectedHyp(list[0].id);
    } catch (e) {
      console.error(e);
    }
  };

  useEffect(() => {
    setSelectedHyp(null);
    loadData();
  }, [pid]);

  const confirmedList = hypotheses.filter((h) => h.status === "confirmed");
  const potentialList = hypotheses.filter((h) => h.status !== "confirmed" && h.status !== "rejected");

  const selectHypothesis = async (hid: number) => {
    setSelectedHyp(hid);
    setChecklist(null);
    setDiffResult(null);
    try {
      const [c, r] = await Promise.all([
        api.evidenceChecklist(hid),
        api.report(hid, reportTemplate, "markdown"),
      ]);
      setChecklist(c);
      setReportData(r);
    } catch {}
  };

  useEffect(() => {
    if (selectedHyp) {
      api.evidenceChecklist(selectedHyp).then(setChecklist).catch(() => {});
      api.report(selectedHyp, reportTemplate, "markdown").then(setReportData).catch(() => {});
    }
  }, [selectedHyp, reportTemplate]);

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
      await api.humanVerify(selectedHyp, verified, verifyNotes);
      setVerifyNotes("");
      loadData();
    } catch (e) {
      alert(`Verification failed: ${e}`);
    } finally {
      setBusy(false);
    }
  };

  const copyReport = () => {
    if (reportData?.markdown) {
      navigator.clipboard.writeText(reportData.markdown);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  };

  const selectedHypObj = hypotheses.find((h) => h.id === selectedHyp);

  const handleInvestigateMore = async () => {
    if (!selectedHypObj) return;
    try {
      setBusy(true);
      await api.instructAgent(
        pid,
        `Investigate Hypothesis #${selectedHypObj.id} ("${selectedHypObj.title}", category: ${selectedHypObj.category || "general"}) more deeply. Gather additional deterministic proof, test edge-case payloads, and verify impact.`
      );
      setAiNote(`Directive sent to AI for Hypothesis #${selectedHypObj.id}.`);
      setTimeout(() => setAiNote(""), 4000);
    } catch (e: any) {
      alert(`Failed to instruct AI: ${e?.message || e}`);
    } finally {
      setBusy(false);
    }
  };

  const listToDisplay = subTab === "confirmed" ? confirmedList : hypotheses;

  return (
    <div style={{ padding: "16px 20px", maxWidth: 1320, margin: "0 auto", width: "100%", display: "flex", flexDirection: "column", gap: 12 }}>
      {/* Top Sub-Tab Bar */}
      <div className="tac-panel" style={{ padding: "8px 12px", display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
        <div className="row" style={{ gap: 6 }}>
          <button
            type="button"
            className={`nav-btn small${subTab === "confirmed" ? " active" : ""}`}
            onClick={() => setSubTab("confirmed")}
          >
            <ShieldAlert size={13} /> Confirmed ({confirmedList.length})
          </button>
          <button
            type="button"
            className={`nav-btn small${subTab === "potential" ? " active" : ""}`}
            onClick={() => setSubTab("potential")}
          >
            <Lightbulb size={13} /> Hypotheses ({potentialList.length})
          </button>
          <button
            type="button"
            className={`nav-btn small${subTab === "diff" ? " active" : ""}`}
            onClick={() => setSubTab("diff")}
          >
            <GitCompare size={13} /> A/B Diff Replayer
          </button>
          <button
            type="button"
            className={`nav-btn small${subTab === "report" ? " active" : ""}`}
            onClick={() => setSubTab("report")}
          >
            <FileText size={13} /> Bounty Report
          </button>
        </div>

        <span className="mono xs muted">
          TOTAL: {hypotheses.length} · CONFIRMED: {confirmedList.length}
        </span>
      </div>

      {/* 2-Column Triage Workbench */}
      <div style={{ display: "grid", gridTemplateColumns: "320px minmax(0, 1fr)", gap: 12, alignItems: "start" }}>
        {/* Left: Hypotheses List */}
        <div className="tac-panel" style={{ padding: 10, maxHeight: "calc(100vh - 160px)", overflowY: "auto" }}>
          <div className="tac-panel-header" style={{ padding: "2px 4px 8px", marginBottom: 8 }}>
            <span className="tac-label">
              {subTab === "confirmed" ? `Confirmed (${confirmedList.length})` : `Triage Queue (${hypotheses.length})`}
            </span>
          </div>

          {listToDisplay.length === 0 ? (
            <div className="empty" style={{ padding: 20 }}>
              {subTab === "confirmed"
                ? "No confirmed findings yet. Verify a hypothesis with deterministic proof."
                : "No hypotheses recorded yet. Launch the agent to discover vulnerabilities."}
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              {listToDisplay.map((h) => {
                const isSelected = selectedHyp === h.id;
                return (
                  <div
                    key={h.id}
                    onClick={() => selectHypothesis(h.id)}
                    style={{
                      padding: "10px 11px",
                      borderRadius: "var(--radius-md)",
                      background: isSelected ? "var(--bg-hover)" : "var(--bg-void)",
                      border: `1px solid ${isSelected ? "var(--border-crimson)" : "var(--border)"}`,
                      borderLeft: `3px solid ${h.status === "confirmed" ? "var(--emerald)" : isSelected ? "var(--crimson)" : "var(--border)"}`,
                      cursor: "pointer",
                      transition: "all 0.12s ease",
                    }}
                  >
                    <div className="row" style={{ justifyContent: "space-between", marginBottom: 4 }}>
                      <span className="mono xs muted">#{h.id}</span>
                      <span className={`badge ${h.status === "confirmed" ? "allowed" : "cyan"}`}>
                        {h.status}
                      </span>
                    </div>
                    <div style={{ fontWeight: 600, fontSize: 12.5, color: "var(--text)", lineHeight: 1.35 }}>
                      {h.title}
                    </div>
                    <div className="xs muted" style={{ marginTop: 4 }}>
                      {h.category || "General"}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Right: Dossier & Actions */}
        <div>
          {!selectedHyp && subTab !== "diff" ? (
            <div className="tac-panel">
              <div className="empty" style={{ padding: 48 }}>
                Select a hypothesis or finding on the left to inspect evidence, run verification, or export a report.
              </div>
            </div>
          ) : (
            <>
              {(subTab === "confirmed" || subTab === "potential") && selectedHyp && (
                <div className="tac-panel" style={{ display: "flex", flexDirection: "column", gap: 16 }}>
                  <div className="row" style={{ justifyContent: "space-between", alignItems: "flex-start" }}>
                    <div>
                      <div className="mono xs muted">FINDING DOSSIER // #{selectedHyp}</div>
                      <h2 style={{ margin: "4px 0 0", fontSize: 17, fontWeight: 700 }}>
                        {checklist?.hypothesis_title || `Hypothesis #${selectedHyp}`}
                      </h2>
                    </div>
                    <span className={`badge ${checklist?.hypothesis_status === "confirmed" ? "allowed" : "cyan"}`}>
                      {checklist?.hypothesis_status?.toUpperCase() || "LOADING"}
                    </span>
                  </div>

                  <div className="row" style={{ gap: 10, justifyContent: "space-between", flexWrap: "wrap" }}>
                    <div className="row" style={{ gap: 10 }}>
                      <span className="badge violet">{checklist?.vuln_class || selectedHypObj?.category || "Vulnerability Class"}</span>
                      <span className="mono xs dim">
                        Evidence: {checklist?.total_present || 0} / {checklist?.total_required || 0} required
                      </span>
                      {selectedHypObj?.confidence != null && (
                        <span className="badge cyan">
                          CONFIDENCE {(Number(selectedHypObj.confidence) * 100).toFixed(0)}%
                        </span>
                      )}
                    </div>
                    <div className="row" style={{ gap: 6 }}>
                      <button type="button" className="small cyan" onClick={handleInvestigateMore} disabled={busy}>
                        <Zap size={12} /> Investigate More with AI
                      </button>
                      {onNavigateToOps && (
                        <button type="button" className="small ghost" onClick={onNavigateToOps}>
                          Open Live Ops →
                        </button>
                      )}
                    </div>
                  </div>

                  {aiNote && <div className="alert ok mono xs">{aiNote}</div>}

                  {/* Why AI Chose This Finding */}
                  {(selectedHypObj?.rationale || selectedHypObj?.description || selectedHypObj?.evidence_summary) && (
                    <div
                      style={{
                        padding: "10px 12px",
                        background: "rgba(139, 92, 246, 0.06)",
                        border: "1px solid rgba(139, 92, 246, 0.25)",
                        borderLeft: "3px solid var(--violet)",
                        borderRadius: "var(--radius-md)",
                      }}
                    >
                      <span className="tac-label" style={{ color: "var(--violet)", display: "block", marginBottom: 4 }}>
                        Why AI Flagged This Finding
                      </span>
                      <div className="small" style={{ color: "var(--text)", lineHeight: 1.5 }}>
                        {selectedHypObj.rationale || selectedHypObj.description || selectedHypObj.evidence_summary}
                      </div>
                    </div>
                  )}

                  {/* Evidence Checklist */}
                  <div>
                    <span className="tac-label" style={{ display: "block", marginBottom: 8 }}>
                      Deterministic Evidence Checklist
                    </span>
                    <div style={{ border: "1px solid var(--border)", borderRadius: "var(--radius-md)", overflow: "hidden" }}>
                      <table>
                        <thead>
                          <tr>
                            <th>Evidence Artifact</th>
                            <th>Required</th>
                            <th>Status</th>
                          </tr>
                        </thead>
                        <tbody>
                          {(checklist?.checklist || []).map((item: any, idx: number) => (
                            <tr key={idx}>
                              <td className="mono small">{item.kind}</td>
                              <td className="mono xs">{item.required ? "REQUIRED" : "OPTIONAL"}</td>
                              <td>
                                <span className={`badge ${item.present ? "allowed" : "risk-high"}`}>
                                  {item.status}
                                </span>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>

                  {/* Human Verification Gate */}
                  <div style={{ paddingTop: 14, borderTop: "1px solid var(--border)" }}>
                    <div className="row" style={{ gap: 6, marginBottom: 6 }}>
                      <CheckCircle2 size={14} style={{ color: "var(--emerald)" }} />
                      <span className="tac-label" style={{ color: "var(--text)" }}>Researcher Sign-Off Gate</span>
                    </div>
                    <p className="muted xs" style={{ margin: "0 0 10px" }}>
                      Human verification is required before promoting a hypothesis to Confirmed Finding status.
                    </p>
                    <input
                      type="text"
                      value={verifyNotes}
                      onChange={(e) => setVerifyNotes(e.target.value)}
                      placeholder="Reviewer notes (e.g. 'Confirmed cross-tenant read with Role B token')..."
                      style={{ width: "100%", marginBottom: 10 }}
                    />
                    <div className="row" style={{ gap: 8 }}>
                      <button type="button" className="emerald" onClick={() => handleVerify(true)} disabled={busy}>
                        <Check size={13} /> Confirm &amp; Sign Off
                      </button>
                      <button type="button" className="danger" onClick={() => handleVerify(false)} disabled={busy}>
                        <X size={13} /> Reject Hypothesis
                      </button>
                    </div>
                  </div>
                </div>
              )}

              {subTab === "diff" && (
                <div className="tac-panel" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                  <div className="tac-panel-header">
                    <span className="tac-label">Tier 1 A/B Differential Replayer (IDOR / AuthZ)</span>
                    <span className="badge cyan">DETERMINISTIC DIFF</span>
                  </div>

                  <div className="row" style={{ gap: 8 }}>
                    <select value={diffMethod} onChange={(e) => setDiffMethod(e.target.value)} style={{ width: 100 }}>
                      {["GET", "POST", "PUT", "DELETE"].map((m) => (
                        <option key={m} value={m}>{m}</option>
                      ))}
                    </select>
                    <input
                      className="mono"
                      style={{ flex: 1 }}
                      value={diffUrl}
                      onChange={(e) => setDiffUrl(e.target.value)}
                      placeholder="http://localhost:3000/rest/basket/1"
                    />
                    <button type="button" onClick={runDiffReplay} disabled={busy}>
                      <Zap size={13} /> {busy ? "Replaying..." : "Run A/B Diff"}
                    </button>
                  </div>

                  <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
                    <div>
                      <span className="tac-label" style={{ display: "block", marginBottom: 4 }}>Role A Headers (Owner)</span>
                      <textarea
                        className="mono"
                        style={{ width: "100%", minHeight: 72 }}
                        value={headerA}
                        onChange={(e) => setHeaderA(e.target.value)}
                        placeholder='{"Authorization": "Bearer owner_token"}'
                      />
                    </div>
                    <div>
                      <span className="tac-label" style={{ display: "block", marginBottom: 4 }}>Role B Headers (Attacker)</span>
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
                          {diffResult.diff?.identical ? "IDENTICAL RESPONSES (IDOR SUSPECTED)" : "RESPONSES DIFFER"}
                        </span>
                        <span className="mono xs muted">
                          Similarity: {(diffResult.diff?.similarity * 100)?.toFixed(1)}%
                        </span>
                      </div>
                      <pre className="dump" style={{ maxHeight: 260, margin: 0 }}>
                        {diffResult.diff?.diff || "(No differences observed)"}
                      </pre>
                    </div>
                  )}
                  {diffResult?.error && <div className="alert err">{diffResult.error}</div>}
                </div>
              )}

              {subTab === "report" && selectedHyp && (
                <div className="tac-panel" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                  <div className="row" style={{ justifyContent: "space-between" }}>
                    <select
                      value={reportTemplate}
                      onChange={(e) => setReportTemplate(e.target.value as any)}
                      style={{ width: 200 }}
                    >
                      <option value="hackerone">HackerOne Template</option>
                      <option value="bugcrowd">Bugcrowd Template</option>
                      <option value="academic">Academic Disclosure</option>
                      <option value="default">Default Markdown</option>
                    </select>
                    <button type="button" className="small" onClick={copyReport}>
                      <Copy size={12} /> {copied ? "Copied!" : "Copy Markdown"}
                    </button>
                  </div>

                  <div className="alert ok" style={{ fontSize: 11 }}>
                    Zero-hallucination export: unverified reproduction fields are tagged <code>[MISSING]</code>.
                  </div>

                  <pre className="dump" style={{ maxHeight: 460, whiteSpace: "pre-wrap", margin: 0 }}>
                    {reportData?.markdown || "Generating report draft..."}
                  </pre>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
