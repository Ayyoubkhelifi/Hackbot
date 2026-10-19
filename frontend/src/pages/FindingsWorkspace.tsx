import { useEffect, useState } from "react";
import { api } from "../api/client";

export function FindingsWorkspace({
  pid,
  onFindingsCountUpdate,
}: {
  pid: number;
  onFindingsCountUpdate?: (count: number) => void;
}) {
  const [subTab, setSubTab] = useState<"confirmed" | "potential" | "diff" | "report">("potential");
  const [hypotheses, setHypotheses] = useState<any[]>([]);
  const [selectedHyp, setSelectedHyp] = useState<number | null>(null);
  const [checklist, setChecklist] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [verifyNotes, setVerifyNotes] = useState("");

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
      if (onFindingsCountUpdate) {
        onFindingsCountUpdate(confirmed.length);
      }
      if (!selectedHyp && list.length > 0) {
        setSelectedHyp(list[0].id);
      }
    } catch (e) {
      console.error(e);
    }
  };

  useEffect(() => {
    loadData();
  }, [pid]);

  const confirmedList = hypotheses.filter((h) => h.status === "confirmed");
  const potentialList = hypotheses.filter((h) => h.status !== "confirmed" && h.status !== "rejected");

  const selectHypothesis = async (hid: number) => {
    setSelectedHyp(hid);
    setChecklist(null);
    setDiffResult(null);
    try {
      const c = await api.evidenceChecklist(hid);
      setChecklist(c);
      const r = await api.report(hid, reportTemplate, "markdown");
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
      const res = await api.humanVerify(selectedHyp, verified, verifyNotes);
      alert(verified ? `✓ Verified! Status: ${res.hypothesis_status}` : `✕ Hypothesis rejected.`);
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

  return (
    <div style={{ maxWidth: 1100, margin: "0 auto" }}>
      {/* Top Tabs Bar */}
      <div className="row" style={{ gap: 8, marginBottom: 16 }}>
        <button
          type="button"
          className={`nav-btn${subTab === "confirmed" ? " active" : ""}`}
          style={{ width: "auto", padding: "8px 16px" }}
          onClick={() => setSubTab("confirmed")}
        >
          🚨 Confirmed Findings ({confirmedList.length})
        </button>
        <button
          type="button"
          className={`nav-btn${subTab === "potential" ? " active" : ""}`}
          style={{ width: "auto", padding: "8px 16px" }}
          onClick={() => setSubTab("potential")}
        >
          💡 Potential Hypotheses ({potentialList.length})
        </button>
        <button
          type="button"
          className={`nav-btn${subTab === "diff" ? " active" : ""}`}
          style={{ width: "auto", padding: "8px 16px" }}
          onClick={() => setSubTab("diff")}
        >
          🔬 A/B Differential Replayer (Tier 1)
        </button>
        <button
          type="button"
          className={`nav-btn${subTab === "report" ? " active" : ""}`}
          style={{ width: "auto", padding: "8px 16px" }}
          onClick={() => setSubTab("report")}
        >
          📄 Export Bounty Report
        </button>
      </div>

      {/* Main 2-Column Layout */}
      <div style={{ display: "grid", gridTemplateColumns: "320px 1fr", gap: 16, alignItems: "start" }}>
        {/* Left: Hypotheses List */}
        <div className="card" style={{ maxHeight: 600, overflow: "auto" }}>
          <h4 style={{ margin: "0 0 10px" }}>
            {subTab === "confirmed" ? `Confirmed (${confirmedList.length})` : `All Hypotheses (${hypotheses.length})`}
          </h4>

          {(subTab === "confirmed" ? confirmedList : hypotheses).length === 0 ? (
            <div className="empty">
              {subTab === "confirmed"
                ? "No confirmed findings yet. Verify a hypothesis with evidence on the right to confirm it."
                : "No hypotheses recorded for this project yet. Launch the agent to discover vulnerabilities."}
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              {(subTab === "confirmed" ? confirmedList : hypotheses).map((h) => (
                <button
                  key={h.id}
                  type="button"
                  className={`chip${selectedHyp === h.id ? " active" : ""}`}
                  style={{ textAlign: "left", padding: "8px 12px", whiteSpace: "normal" }}
                  onClick={() => selectHypothesis(h.id)}
                >
                  <div style={{ fontWeight: 600, fontSize: 13 }}>#{h.id} {h.title}</div>
                  <div className="row" style={{ justifyContent: "space-between", margin: "4px 0 0" }}>
                    <span className="muted small">{h.category || "General"}</span>
                    <span className={`badge ${h.status === "confirmed" ? "allowed" : "t1"}`} style={{ fontSize: 9 }}>
                      {h.status.toUpperCase()}
                    </span>
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>

        {/* Right: Details & Actions */}
        <div>
          {!selectedHyp ? (
            <div className="card">
              <div className="empty">Select a finding or hypothesis on the left to inspect evidence and verify proof.</div>
            </div>
          ) : (
            <div>
              {/* SUBTAB 1 & 2: Finding Details + Evidence Checklist */}
              {(subTab === "confirmed" || subTab === "potential") && (
                <div>
                  {/* Selected Hypothesis Card */}
                  <div className="card" style={{ marginBottom: 16 }}>
                    <div className="row" style={{ justifyContent: "space-between", alignItems: "flex-start", margin: "0 0 10px" }}>
                      <div>
                        <div className="mono small muted">Hypothesis #{selectedHyp}</div>
                        <h3 style={{ margin: "2px 0 0" }}>{checklist?.hypothesis_title}</h3>
                      </div>
                      <span className={`badge ${checklist?.hypothesis_status === "confirmed" ? "allowed" : "t1"}`}>
                        {checklist?.hypothesis_status?.toUpperCase()}
                      </span>
                    </div>

                    <div className="row" style={{ gap: 12, marginBottom: 12 }}>
                      <span className="badge t1" style={{ fontSize: 11 }}>{checklist?.vuln_class}</span>
                      <span className="muted small">
                        Evidence: {checklist?.total_present || 0} / {checklist?.total_required || 0} required items present
                      </span>
                    </div>

                    {/* Evidence Checklist Table */}
                    <div style={{ marginTop: 12 }}>
                      <strong style={{ fontSize: 12 }}>Required Evidence Checklist:</strong>
                      <table style={{ marginTop: 6 }}>
                        <thead>
                          <tr>
                            <th>Evidence Kind</th>
                            <th>Required</th>
                            <th>Status</th>
                          </tr>
                        </thead>
                        <tbody>
                          {(checklist?.checklist || []).map((item: any, idx: number) => (
                            <tr key={idx}>
                              <td className="mono small">{item.kind}</td>
                              <td>{item.required ? "✓" : "—"}</td>
                              <td>
                                <span className={`badge ${item.present ? "allowed" : "risk-high"}`} style={{ fontSize: 10 }}>
                                  {item.status}
                                </span>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>

                    {/* Human Verification Gate */}
                    <div style={{ marginTop: 16, paddingTop: 14, borderTop: "1px solid var(--border)" }}>
                      <h4 style={{ margin: "0 0 8px" }}>Researcher Verification Gate</h4>
                      <p className="muted small" style={{ margin: "0 0 10px" }}>
                        Mandatory human sign-off required to confirm this finding. AI models cannot self-confirm without human approval.
                      </p>
                      <input
                        type="text"
                        value={verifyNotes}
                        onChange={(e) => setVerifyNotes(e.target.value)}
                        placeholder="Reviewer notes (e.g. 'Verified in lab with account A & B tokens')..."
                        style={{ width: "100%", marginBottom: 10, fontSize: 12 }}
                      />
                      <div className="row" style={{ gap: 8 }}>
                        <button
                          type="button"
                          onClick={() => handleVerify(true)}
                          disabled={busy}
                          style={{ background: "var(--green)", color: "#000", fontWeight: 700 }}
                        >
                          ✓ Confirm &amp; Sign Off
                        </button>
                        <button
                          type="button"
                          className="danger"
                          onClick={() => handleVerify(false)}
                          disabled={busy}
                        >
                          ✕ Reject Finding
                        </button>
                      </div>
                    </div>
                  </div>
                </div>
              )}

              {/* SUBTAB 3: A/B Differential Replay */}
              {subTab === "diff" && (
                <div className="card">
                  <h3 style={{ margin: "0 0 6px" }}>Tier 1 A/B Differential Replayer</h3>
                  <p className="muted small" style={{ margin: "0 0 14px" }}>
                    Deterministic IDOR and authorization check. Sends request with Role A and Role B tokens and compares diff.
                  </p>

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
                  </div>

                  <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8, marginTop: 10 }}>
                    <div>
                      <label className="muted small">Role A Headers (Owner Token):</label>
                      <textarea
                        className="mono"
                        style={{ width: "100%", minHeight: 60, marginTop: 4, fontSize: 11 }}
                        value={headerA}
                        onChange={(e) => setHeaderA(e.target.value)}
                        placeholder='{"Authorization": "Bearer owner_token"}'
                      />
                    </div>
                    <div>
                      <label className="muted small">Role B Headers (Attacker Token):</label>
                      <textarea
                        className="mono"
                        style={{ width: "100%", minHeight: 60, marginTop: 4, fontSize: 11 }}
                        value={headerB}
                        onChange={(e) => setHeaderB(e.target.value)}
                        placeholder='{"Authorization": "Bearer attacker_token"}'
                      />
                    </div>
                  </div>

                  <button type="button" onClick={runDiffReplay} disabled={busy} style={{ marginTop: 12 }}>
                    {busy ? "Replaying…" : "⚡ Execute Differential Replay"}
                  </button>

                  {diffResult && !diffResult.error && (
                    <div style={{ marginTop: 14 }}>
                      <div className="row" style={{ gap: 10, margin: "0 0 8px" }}>
                        <span className={`badge ${diffResult.diff?.identical ? "risk-high" : "allowed"}`}>
                          {diffResult.diff?.identical ? "IDENTICAL RESPONSES (IDOR SUSPECTED)" : "Responses Differ"}
                        </span>
                        <span className="muted small">Similarity: {(diffResult.diff?.similarity * 100)?.toFixed(1)}%</span>
                      </div>
                      <pre className="dump" style={{ maxHeight: 200 }}>
                        {diffResult.diff?.diff || "(No differences observed)"}
                      </pre>
                    </div>
                  )}
                </div>
              )}

              {/* SUBTAB 4: Export Bounty Report */}
              {subTab === "report" && (
                <div className="card">
                  <div className="row" style={{ justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
                    <div className="row" style={{ gap: 8, alignItems: "center", margin: 0 }}>
                      <select value={reportTemplate} onChange={(e) => setReportTemplate(e.target.value as any)} style={{ width: 180 }}>
                        <option value="hackerone">HackerOne Template</option>
                        <option value="bugcrowd">Bugcrowd Template</option>
                        <option value="academic">Academic Disclosure</option>
                        <option value="default">Default Report</option>
                      </select>
                    </div>
                    <button className="small" onClick={copyReport}>
                      {copied ? "✓ Copied!" : "📋 Copy Report"}
                    </button>
                  </div>

                  <div className="alert ok" style={{ fontSize: 11, marginBottom: 12 }}>
                    Zero-hallucination report: missing reproduction fields are tagged with <code>[MISSING]</code> rather than invented.
                  </div>

                  <pre className="dump" style={{ maxHeight: 450, whiteSpace: "pre-wrap" }}>
                    {reportData?.markdown || "Generating report draft..."}
                  </pre>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
