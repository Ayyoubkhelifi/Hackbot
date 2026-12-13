import { useEffect, useState } from "react";
import { ShieldAlert, Lightbulb, Check, X, Zap, CheckCircle2, Paperclip, Link2, HelpCircle, Ban, Layers, RotateCw, Fingerprint } from "lucide-react";
import { api } from "../api/client";
import { PageHeader } from "../components/PageHeader";

type FindingTab = "triage" | "confirmed" | "chains" | "inconclusive" | "rejected" | "all";

function extractSeverity(h: any): string {
  const rat = String(h?.rationale || "").toLowerCase();
  for (const s of ["critical", "high", "medium", "low"]) {
    if (rat.includes(`impact: ${s}`) || rat.includes(`elevated impact: ${s}`)) return s;
  }
  return (h?.category || "").toLowerCase() === "attack chain" ? "high" : "medium";
}

export function FindingsWorkspace({
  pid,
  onFindingsCountUpdate,
  onNavigateToOps,
}: {
  pid: number;
  onFindingsCountUpdate?: (count: number) => void;
  onNavigateToOps?: (search?: string) => void;
}) {
  const [subTab, setSubTab] = useState<FindingTab>("triage");
  const [hypotheses, setHypotheses] = useState<any[]>([]);
  const [selectedHyp, setSelectedHyp] = useState<number | null>(null);
  const [checklist, setChecklist] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [verifyNotes, setVerifyNotes] = useState("");
  const [aiNote, setAiNote] = useState("");
  const [evidenceKind, setEvidenceKind] = useState("request-a");
  const [evidenceRef, setEvidenceRef] = useState("");
  const [evidenceBusy, setEvidenceBusy] = useState(false);
  const [evidenceNote, setEvidenceNote] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [poeQuote, setPoeQuote] = useState("");

  const loadData = async () => {
    try {
      const list = await api.hypotheses(pid);
      setHypotheses(list);
      const confirmed = list.filter((h: any) => h.status === "confirmed");
      if (onFindingsCountUpdate) onFindingsCountUpdate(confirmed.length);
    } catch (e) {
      console.error(e);
    }
  };

  useEffect(() => {
    setSelectedHyp(null);
    setChecklist(null);
    loadData();
  }, [pid]);

  const confirmedList = hypotheses.filter((h) => h.status === "confirmed");
  const chainList = hypotheses.filter((h) => (h.category || "").toLowerCase() === "attack chain");
  const inconclusiveList = hypotheses.filter((h) => h.status === "inconclusive");
  const rejectedList = hypotheses.filter((h) => h.status === "rejected");
  const potentialList = hypotheses.filter(
    (h) => !["confirmed", "rejected", "inconclusive"].includes(h.status)
  );
  const categories = Array.from(new Set(hypotheses.map((h) => h.category || "General"))).sort();

  const tabBase =
    subTab === "confirmed"
      ? confirmedList
      : subTab === "chains"
      ? chainList
      : subTab === "inconclusive"
      ? inconclusiveList
      : subTab === "rejected"
      ? rejectedList
      : subTab === "all"
      ? hypotheses
      : potentialList;

  const listToDisplay = tabBase.filter((h) => {
    const catOk = categoryFilter === "all" || (h.category || "General") === categoryFilter;
    const q = searchQuery.trim().toLowerCase();
    const qOk =
      !q ||
      (h.title || "").toLowerCase().includes(q) ||
      (h.category || "").toLowerCase().includes(q) ||
      (h.rationale || "").toLowerCase().includes(q);
    return catOk && qOk;
  });

  useEffect(() => {
    if (selectedHyp != null && !listToDisplay.some((h) => h.id === selectedHyp)) {
      setSelectedHyp(listToDisplay[0]?.id ?? null);
    }
    if (selectedHyp == null && listToDisplay.length > 0) {
      setSelectedHyp(listToDisplay[0].id);
    }
  }, [subTab, hypotheses]);

  useEffect(() => {
    setEvidenceNote("");
    setEvidenceRef("");
    if (selectedHyp) {
      setChecklist(null);
      api.evidenceChecklist(selectedHyp).then(setChecklist).catch(() => {});
    } else {
      setChecklist(null);
    }
  }, [selectedHyp]);

  const handleAttachEvidence = async () => {
    if (!selectedHyp || !evidenceRef.trim()) return;
    try {
      setEvidenceBusy(true);
      await api.attachEvidence(selectedHyp, evidenceKind.trim() || "artifact", evidenceRef.trim());
      setEvidenceRef("");
      setEvidenceNote("Evidence attached. Secrets are redacted server-side.");
      setChecklist(await api.evidenceChecklist(selectedHyp));
      loadData();
    } catch (e: any) {
      setEvidenceNote(`Attach failed: ${e?.message || e}`);
    } finally {
      setEvidenceBusy(false);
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

  const selectedHypObj = hypotheses.find((h) => h.id === selectedHyp);

  const handleAutoVerify = async () => {
    if (!selectedHypObj) return;
    try {
      setBusy(true);
      const res = await api.autoVerifyHypothesis(selectedHypObj.id, true);
      setAiNote(
        `Auto-verification: ${String(res.verdict || "").toUpperCase()} -> status '${res.status}' (${res.reason || ""})`
      );
      await loadData();
      setChecklist(await api.evidenceChecklist(selectedHypObj.id));
    } catch (e: any) {
      alert(`Auto-verify failed: ${e?.message || e}`);
    } finally {
      setBusy(false);
    }
  };

  const handleInvestigateMore = async () => {
    if (!selectedHypObj) return;
    try {
      setBusy(true);
      await api.instructAgent(
        pid,
        `Investigate Hypothesis #${selectedHypObj.id} ("${selectedHypObj.title}", category: ${selectedHypObj.category || "general"}) more deeply. Gather additional deterministic proof, test edge-case payloads, and verify impact.`
      );
      setAiNote(`Directive sent to the agent for hypothesis #${selectedHypObj.id}.`);
      setTimeout(() => setAiNote(""), 4000);
    } catch (e: any) {
      alert(`Failed to instruct the agent: ${e?.message || e}`);
    } finally {
      setBusy(false);
    }
  };

  const criticalCount = hypotheses.filter((h) => extractSeverity(h) === "critical").length;
  const highCount = hypotheses.filter((h) => extractSeverity(h) === "high").length;
  const medCount = hypotheses.filter((h) => !["critical", "high"].includes(extractSeverity(h))).length;
  const totalCount = Math.max(1, hypotheses.length);

  return (
    <div className="page">
      <PageHeader
        eyebrow="Findings"
        title="Vulnerability Findings"
        subtitle="Triage hypotheses, verify verbatim Proof-of-Exploit quotes, retest fixes, and promote confirmed findings."
      />

      {hypotheses.length > 0 && (
        <div className="severity-bar-wrap">
          <div className="row" style={{ justifyContent: "space-between" }}>
            <span className="mono small" style={{ fontWeight: 600 }}>
              {hypotheses.length} finding{hypotheses.length === 1 ? "" : "s"} · {confirmedList.length} confirmed
            </span>
            <div className="row" style={{ gap: 14 }}>
              <span className="mono xs" style={{ color: "var(--crimson)" }}>{criticalCount} critical</span>
              <span className="mono xs" style={{ color: "var(--amber)" }}>{highCount} high</span>
              <span className="mono xs muted">{medCount} medium/low</span>
            </div>
          </div>
          <div className="severity-bar-track">
            {criticalCount > 0 && (
              <div style={{ width: `${(criticalCount / totalCount) * 100}%`, background: "var(--crimson)" }} />
            )}
            {highCount > 0 && (
              <div style={{ width: `${(highCount / totalCount) * 100}%`, background: "var(--amber)" }} />
            )}
            {medCount > 0 && (
              <div style={{ width: `${(medCount / totalCount) * 100}%`, background: "var(--muted)" }} />
            )}
          </div>
        </div>
      )}

      <div className="page-tabs">
        <button
          type="button"
          className={`page-tab${subTab === "triage" ? " active" : ""}`}
          onClick={() => setSubTab("triage")}
        >
          <Lightbulb size={13} /> Triage ({potentialList.length})
        </button>
        <button
          type="button"
          className={`page-tab${subTab === "confirmed" ? " active" : ""}`}
          onClick={() => setSubTab("confirmed")}
        >
          <ShieldAlert size={13} /> Confirmed ({confirmedList.length})
        </button>
        <button
          type="button"
          className={`page-tab${subTab === "chains" ? " active" : ""}`}
          onClick={() => setSubTab("chains")}
        >
          <Link2 size={13} /> Attack Chains ({chainList.length})
        </button>
        <button
          type="button"
          className={`page-tab${subTab === "inconclusive" ? " active" : ""}`}
          onClick={() => setSubTab("inconclusive")}
        >
          <HelpCircle size={13} /> Inconclusive ({inconclusiveList.length})
        </button>
        <button
          type="button"
          className={`page-tab${subTab === "rejected" ? " active" : ""}`}
          onClick={() => setSubTab("rejected")}
        >
          <Ban size={13} /> Rejected ({rejectedList.length})
        </button>
        <button
          type="button"
          className={`page-tab${subTab === "all" ? " active" : ""}`}
          onClick={() => setSubTab("all")}
        >
          <Layers size={13} /> All ({hypotheses.length})
        </button>
      </div>

      <div className="row" style={{ gap: 8, marginBottom: 4, flexWrap: "wrap" }}>
        <input
          type="text"
          className="mono small"
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
          placeholder="Search findings by title, category, or rationale…"
          style={{ flex: 1, minWidth: 220 }}
        />
        <select
          aria-label="Category filter"
          className="mono small"
          value={categoryFilter}
          onChange={(e) => setCategoryFilter(e.target.value)}
          style={{ minWidth: 180 }}
        >
          <option value="all">All categories ({categories.length})</option>
          {categories.map((c) => (
            <option key={c} value={c}>
              {c}
            </option>
          ))}
        </select>
      </div>

      <div className="findings-layout">
        {/* Finding list (P4ndora-style stacked rows) */}
        <div className="list-stack findings-list">
          <div style={{ padding: "10px 14px", borderBottom: "1px solid var(--border)", background: "var(--bg-base)" }}>
            <span className="tac-label">
              {subTab === "confirmed" ? "Confirmed" : "Queue"} ({listToDisplay.length})
            </span>
          </div>

          {listToDisplay.length === 0 ? (
            <div className="empty" style={{ border: "none", padding: 24 }}>
              {subTab === "confirmed"
                ? "No confirmed findings yet. Verify a hypothesis to promote it."
                : "No open hypotheses. Launch the agent to start testing."}
            </div>
          ) : (
            <div>
              {listToDisplay.map((h) => {
                const isSelected = selectedHyp === h.id;
                const sev = extractSeverity(h);
                const statusBadge =
                  h.status === "confirmed"
                    ? "allowed"
                    : h.status === "rejected"
                    ? "risk-high"
                    : h.status === "inconclusive"
                    ? "amber"
                    : "cyan";
                return (
                  <div
                    key={h.id}
                    onClick={() => setSelectedHyp(h.id)}
                    className={`list-row${isSelected ? " selected" : ""}`}
                    style={{
                      display: "block",
                      padding: "11px 14px",
                      boxShadow: isSelected
                        ? "inset 2px 0 0 var(--crimson)"
                        : h.status === "confirmed"
                        ? "inset 2px 0 0 var(--emerald)"
                        : "none",
                    }}
                  >
                    <div className="row" style={{ justifyContent: "space-between", marginBottom: 4, gap: 6 }}>
                      <span className="mono xs muted">
                        #{h.id} · <span style={{ color: sev === "critical" ? "var(--crimson)" : "var(--text-dim)" }}>{sev.toUpperCase()}</span>
                      </span>
                      <span className={`badge ${statusBadge}`}>{h.status}</span>
                    </div>
                    <div style={{ fontWeight: 600, fontSize: 12.5, color: "var(--text)", lineHeight: 1.35 }}>
                      {h.title}
                    </div>
                    <div className="row" style={{ justifyContent: "space-between", marginTop: 4 }}>
                      <span className="xs muted">{h.category || "General"}</span>
                      {h.poe_level && h.poe_level !== "none" && (
                        <span className="mono" style={{ fontSize: 9.5, color: h.poe_level === "verified" ? "var(--emerald)" : "var(--cyan)" }}>
                          POE:{h.poe_level.toUpperCase()}
                        </span>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Dossier */}
        <div>
          {!selectedHyp ? (
            <div className="tac-panel">
              <div className="empty-state" style={{ border: "none", padding: 48 }}>
                Select a finding on the left to inspect its evidence and sign-off.
              </div>
            </div>
          ) : (
            <div className="tac-panel" style={{ display: "flex", flexDirection: "column", gap: 16 }}>
              <div className="row" style={{ justifyContent: "space-between", alignItems: "flex-start", gap: 12 }}>
                <div>
                  <span className="tac-label">Finding #{selectedHyp}</span>
                  <h2 style={{ margin: "4px 0 0", fontSize: 17, fontWeight: 700, lineHeight: 1.3 }}>
                    {checklist?.hypothesis_title || selectedHypObj?.title || `Hypothesis #${selectedHyp}`}
                  </h2>
                </div>
                <span className={`badge ${(checklist?.hypothesis_status || selectedHypObj?.status) === "confirmed" ? "allowed" : "cyan"}`}>
                  {checklist?.hypothesis_status?.toUpperCase() || selectedHypObj?.status?.toUpperCase() || "LOADING"}
                </span>
              </div>

              <div className="toolbar">
                <div className="toolbar-group">
                  <span className="badge violet">
                    {checklist?.vuln_class || selectedHypObj?.category || "Vulnerability class"}
                  </span>
                  {selectedHypObj?.poe_level && selectedHypObj.poe_level !== "none" && (
                    <span className={`badge ${selectedHypObj.poe_level === "verified" ? "allowed" : "cyan"}`}>
                      POE: {selectedHypObj.poe_level.toUpperCase()}
                    </span>
                  )}
                  {selectedHypObj?.retest_status && (
                    <span className={`badge ${selectedHypObj.retest_status === "fixed" ? "allowed" : "risk-high"}`}>
                      Retest: {selectedHypObj.retest_status}
                    </span>
                  )}
                  {selectedHypObj?.fingerprint && (
                    <span className="mono xs dim" title={selectedHypObj.fingerprint}>
                      {selectedHypObj.fingerprint.slice(0, 14)}…
                    </span>
                  )}
                  <span className="mono xs dim">
                    {!checklist
                      ? "Loading evidence…"
                      : checklist.total_required
                      ? `Evidence ${checklist.total_present || 0}/${checklist.total_required} required`
                      : "No required artifacts defined"}
                  </span>
                  {selectedHypObj?.confidence != null && (
                    <span className="badge cyan">
                      Confidence {(Number(selectedHypObj.confidence) * 100).toFixed(0)}%
                    </span>
                  )}
                </div>
                <div className="toolbar-group">
                  <button
                    type="button"
                    className="small"
                    disabled={busy}
                    onClick={async () => {
                      try {
                        setBusy(true);
                        const res = await api.retestHypothesis(selectedHyp, poeQuote.trim() ? [poeQuote.trim()] : []);
                        setAiNote(`Retest result: ${res.retest_status} (${res.reason})`);
                        await loadData();
                      } catch (e: any) {
                        setAiNote(`Retest failed: ${e?.message || e}`);
                      } finally {
                        setBusy(false);
                      }
                    }}
                  >
                    <RotateCw size={12} /> Retest
                  </button>
                  <button
                    type="button"
                    className="small"
                    disabled={busy}
                    onClick={async () => {
                      try {
                        setBusy(true);
                        const res = await api.fingerprintHypothesis(selectedHyp);
                        setAiNote(res.fingerprint ? `Fingerprint: ${res.fingerprint} (${res.duplicates?.length || 0} duplicates)` : "Could not extract enough axes for fingerprint.");
                        await loadData();
                      } catch (e: any) {
                        setAiNote(`Fingerprint failed: ${e?.message || e}`);
                      } finally {
                        setBusy(false);
                      }
                    }}
                  >
                    <Fingerprint size={12} /> Fingerprint
                  </button>
                  <button type="button" className="small primary" onClick={handleAutoVerify} disabled={busy}>
                    <CheckCircle2 size={12} /> Auto-verify
                  </button>
                  <button
                    type="button"
                    className="small"
                    disabled={busy}
                    onClick={() => {
                      if (onNavigateToOps) {
                        onNavigateToOps(`hypothesis=${selectedHyp}`);
                      } else {
                        handleInvestigateMore();
                      }
                    }}
                  >
                    <Zap size={12} /> Investigate in Chat
                  </button>
                </div>
              </div>

              <div className="toolbar" style={{ padding: "6px 10px" }}>
                <input
                  type="text"
                  className="mono small"
                  style={{ flex: 1, minWidth: 220 }}
                  value={poeQuote}
                  onChange={(e) => setPoeQuote(e.target.value)}
                  placeholder="Verbatim evidence quote to verify against bound HTTP exchange…"
                />
                <button
                  type="button"
                  className="small"
                  disabled={busy || !poeQuote.trim()}
                  onClick={async () => {
                    try {
                      setBusy(true);
                      const res = await api.verifyHypothesisPoe(selectedHyp, null, [poeQuote.trim()]);
                      setAiNote(`POE level: ${res.poe_level} (matched: ${res.matched?.length || 0}, missing: ${res.missing?.length || 0})`);
                      await loadData();
                    } catch (e: any) {
                      setAiNote(`POE check failed: ${e?.message || e}`);
                    } finally {
                      setBusy(false);
                    }
                  }}
                >
                  Verify POE Quote
                </button>
              </div>

              {aiNote && <div className="alert ok mono xs">{aiNote}</div>}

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
                    Why the agent flagged this
                  </span>
                  <div className="small" style={{ color: "var(--text)", lineHeight: 1.5 }}>
                    {selectedHypObj.rationale || selectedHypObj.description || selectedHypObj.evidence_summary}
                  </div>
                </div>
              )}

              <div>
                <span className="tac-label" style={{ display: "block", marginBottom: 8 }}>
                  Evidence checklist
                </span>
                {!checklist ? (
                  <div className="empty" style={{ padding: "12px 14px" }}>Loading evidence requirements…</div>
                ) : (checklist.checklist?.length || 0) === 0 ? (
                  <div className="empty" style={{ padding: "12px 14px" }}>
                    No required artifacts for this vulnerability class. Attach supporting evidence below.
                  </div>
                ) : (
                  <div style={{ border: "1px solid var(--border)", borderRadius: "var(--radius-md)", overflow: "hidden" }}>
                    <table>
                      <thead>
                        <tr>
                          <th>Artifact</th>
                          <th>Requirement</th>
                          <th>Status</th>
                        </tr>
                      </thead>
                      <tbody>
                        {(checklist?.checklist || []).map((item: any, idx: number) => (
                          <tr key={idx}>
                            <td className="mono small">{item.kind}</td>
                            <td className="mono xs">{item.required ? "Required" : "Optional"}</td>
                            <td>
                              <span className={`badge ${item.present ? "allowed" : "risk-high"}`}>{item.status}</span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}

                <div style={{ marginTop: 10 }}>
                  <div className="row" style={{ gap: 8 }}>
                    <input
                      aria-label="evidence kind"
                      className="mono"
                      value={evidenceKind}
                      onChange={(e) => setEvidenceKind(e.target.value)}
                      placeholder="Evidence kind"
                      style={{ width: 140 }}
                    />
                    <input
                      aria-label="evidence reference"
                      value={evidenceRef}
                      onChange={(e) => setEvidenceRef(e.target.value)}
                      placeholder="Evidence excerpt or artifact reference — secrets are redacted automatically"
                      style={{ flex: 1, minWidth: 200 }}
                    />
                    <button
                      type="button"
                      className="ghost small"
                      onClick={handleAttachEvidence}
                      disabled={evidenceBusy || !evidenceRef.trim()}
                    >
                      <Paperclip size={12} /> {evidenceBusy ? "Attaching…" : "Attach evidence"}
                    </button>
                  </div>
                  {evidenceNote && (
                    <div
                      className={`alert ${evidenceNote.startsWith("Attach failed") ? "err" : "ok"} mono xs`}
                      style={{ marginTop: 8 }}
                    >
                      {evidenceNote}
                    </div>
                  )}

                  {Array.isArray(checklist?.evidence) && checklist.evidence.length > 0 && (
                    <div style={{ marginTop: 12 }}>
                      <span className="tac-label" style={{ display: "block", marginBottom: 6 }}>
                        Captured evidence & verification logs ({checklist.evidence.length})
                      </span>
                      <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                        {checklist.evidence.map((ev: any) => (
                          <div
                            key={ev.id}
                            style={{
                              padding: "8px 10px",
                              borderRadius: "var(--radius-sm)",
                              background: "var(--bg-void)",
                              border: `1px solid ${ev.supports ? "var(--emerald)" : "var(--border)"}`,
                            }}
                          >
                            <div className="row" style={{ justifyContent: "space-between", marginBottom: 4 }}>
                              <span className="mono xs" style={{ fontWeight: 700 }}>{ev.kind}</span>
                              <span className={`badge ${ev.supports ? "allowed" : "amber"}`}>
                                {ev.supports ? "supports" : "inconclusive / refuted"}
                              </span>
                            </div>
                            <pre className="dump" style={{ margin: 0, maxHeight: 160, fontSize: 11 }}>
                              {ev.artifact_ref}
                            </pre>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              </div>

              <div style={{ paddingTop: 14, borderTop: "1px solid var(--border)" }}>
                <div className="row" style={{ gap: 6, marginBottom: 6 }}>
                  <CheckCircle2 size={14} style={{ color: "var(--emerald)" }} />
                  <span className="section-title" style={{ fontSize: 13 }}>Researcher sign-off</span>
                </div>
                <p className="muted xs" style={{ margin: "0 0 10px" }}>
                  Human verification is required before a hypothesis can become a confirmed finding.
                </p>
                <input
                  type="text"
                  value={verifyNotes}
                  onChange={(e) => setVerifyNotes(e.target.value)}
                  placeholder="Reviewer notes, e.g. 'Confirmed cross-tenant read with Role B token'…"
                  style={{ width: "100%", marginBottom: 10 }}
                />
                <div className="row" style={{ gap: 8 }}>
                  <button type="button" className="emerald" onClick={() => handleVerify(true)} disabled={busy}>
                    <Check size={13} /> Confirm finding
                  </button>
                  <button type="button" className="danger" onClick={() => handleVerify(false)} disabled={busy}>
                    <X size={13} /> Reject hypothesis
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
