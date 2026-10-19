import { useEffect, useState } from "react";
import { api } from "../api/client";
import { PidPicker } from "../App";

export function Reports({
  pid,
  setPid,
  projects,
}: {
  pid: number;
  setPid: (n: number) => void;
  projects?: { id: number; name: string }[];
}) {
  const [hypotheses, setHypotheses] = useState<any[]>([]);
  const [selectedHyp, setSelectedHyp] = useState<number | "all">("all");
  const [template, setTemplate] = useState<"default" | "hackerone" | "bugcrowd" | "academic">("default");
  const [format, setFormat] = useState<"markdown" | "html" | "json">("markdown");
  const [reportData, setReportData] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);

  // CVSS Calculator Workbench state
  const [cvssAv, setCvssAv] = useState("N");
  const [cvssAc, setCvssAc] = useState("L");
  const [cvssPr, setCvssPr] = useState("N");
  const [cvssUi, setCvssUi] = useState("N");
  const [cvssS, setCvssS] = useState("U");
  const [cvssC, setCvssC] = useState("H");
  const [cvssI, setCvssI] = useState("N");
  const [cvssA, setCvssA] = useState("N");
  const [cvssResult, setCvssResult] = useState<any>(null);

  useEffect(() => {
    api.hypotheses(pid).then(setHypotheses).catch(() => {});
  }, [pid]);

  const loadReport = async () => {
    try {
      setBusy(true);
      setReportData(null);
      if (selectedHyp === "all") {
        const res = await api.projectReport(pid, template, format);
        setReportData(res);
      } else {
        const res = await api.report(selectedHyp, template, format);
        setReportData(res);
      }
    } catch (e) {
      setReportData({ error: String(e) });
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    loadReport();
  }, [pid, selectedHyp, template, format]);

  const calculateCvss = async () => {
    try {
      const res = await api.calculateCvss({
        attack_vector: cvssAv,
        attack_complexity: cvssAc,
        privileges_required: cvssPr,
        user_interaction: cvssUi,
        scope: cvssS,
        confidentiality: cvssC,
        integrity: cvssI,
        availability: cvssA,
      });
      setCvssResult(res);
    } catch (e) {
      console.error("CVSS calculation failed", e);
    }
  };

  useEffect(() => {
    calculateCvss();
  }, [cvssAv, cvssAc, cvssPr, cvssUi, cvssS, cvssC, cvssI, cvssA]);

  const copyContent = () => {
    const text = format === "html" ? reportData?.html : format === "json" ? JSON.stringify(reportData?.json, null, 2) : reportData?.markdown;
    if (text) {
      navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  };

  const downloadReport = () => {
    const content = format === "html" ? reportData?.html : format === "json" ? JSON.stringify(reportData?.json, null, 2) : reportData?.markdown;
    if (!content) return;
    const ext = format === "html" ? "html" : format === "json" ? "json" : "md";
    const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `aegisai-report-p${pid}-${template}.${ext}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <section>
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
          <div>
            <h3 style={{ margin: 0 }}>Professional Report &amp; Finding Exporter (Slice 7)</h3>
            <p className="section-sub" style={{ margin: "4px 0 0" }}>
              Export audit-grade vulnerability reports formatted for HackerOne, Bugcrowd, and Academic Thesis disclosure.
            </p>
          </div>
          <div className="row" style={{ margin: 0, gap: 10 }}>
            <span className="muted small">Project:</span>
            <PidPicker pid={pid} setPid={setPid} projects={projects} />
          </div>
        </div>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "1fr 340px", gap: 16, alignItems: "start" }}>
        {/* Main: Report Generator & Viewer */}
        <div className="card">
          {/* Controls Bar */}
          <div className="row" style={{ justifyContent: "space-between", flexWrap: "wrap", gap: 10, marginBottom: 14 }}>
            <div className="row" style={{ margin: 0, gap: 8, flexWrap: "wrap" }}>
              <select
                value={selectedHyp}
                onChange={(e) => setSelectedHyp(e.target.value === "all" ? "all" : Number(e.target.value))}
                style={{ width: 220 }}
              >
                <option value="all">📦 Full Project Assessment</option>
                {hypotheses.map((h) => (
                  <option key={h.id} value={h.id}>
                    #{h.id} {h.title.slice(0, 32)}...
                  </option>
                ))}
              </select>

              <select
                value={template}
                onChange={(e) => setTemplate(e.target.value as any)}
                style={{ width: 140 }}
              >
                <option value="default">Default Report</option>
                <option value="hackerone">HackerOne Format</option>
                <option value="bugcrowd">Bugcrowd Format</option>
                <option value="academic">Academic Thesis</option>
              </select>

              <div className="row" style={{ margin: 0, gap: 4 }}>
                {(["markdown", "html", "json"] as const).map((fmt) => (
                  <button
                    key={fmt}
                    type="button"
                    className={`chip small${format === fmt ? " active" : ""}`}
                    onClick={() => setFormat(fmt)}
                  >
                    {fmt.toUpperCase()}
                  </button>
                ))}
              </div>
            </div>

            <div className="row" style={{ margin: 0, gap: 8 }}>
              <button className="small" onClick={copyContent} disabled={busy || !reportData}>
                {copied ? "✓ Copied" : "📋 Copy"}
              </button>
              <button className="small ghost" onClick={downloadReport} disabled={busy || !reportData}>
                💾 Download
              </button>
            </div>
          </div>

          {/* Gap Honesty Warning Badge */}
          <div className="alert ok" style={{ marginBottom: 14, fontSize: 12, background: "var(--panel-2)", border: "1px solid var(--border)" }}>
            🛡️ <strong>Zero-Hallucination Invariant Enforced:</strong> Missing reproduction steps or impact claims are explicitly tagged with <code>[MISSING]</code> rather than invented by AI models.
          </div>

          {/* Report Content Body */}
          {busy ? (
            <div className="muted" style={{ padding: 40, textAlign: "center" }}>Rendering report...</div>
          ) : reportData?.error ? (
            <div className="alert error">{reportData.error}</div>
          ) : format === "html" ? (
            <div style={{ background: "#fff", color: "#111", borderRadius: 8, padding: 18, maxHeight: 600, overflow: "auto" }}>
              <div dangerouslySetInnerHTML={{ __html: reportData?.html || "" }} />
            </div>
          ) : format === "json" ? (
            <pre className="dump" style={{ maxHeight: 550 }}>
              {JSON.stringify(reportData?.json, null, 2)}
            </pre>
          ) : (
            <pre className="dump" style={{ maxHeight: 550, whiteSpace: "pre-wrap" }}>
              {reportData?.markdown || "(Empty report)"}
            </pre>
          )}
        </div>

        {/* Right Sidebar: Live CVSS v3.1 Calculator */}
        <div className="card">
          <h4 style={{ margin: "0 0 10px" }}>CVSS v3.1 Calculator</h4>
          <p className="muted small" style={{ margin: "0 0 12px" }}>
            Common Vulnerability Scoring System baseline standard.
          </p>

          {cvssResult && (
            <div style={{ background: "var(--panel-2)", border: "1px solid var(--border)", borderRadius: 8, padding: 12, marginBottom: 14 }}>
              <div className="row" style={{ justifyContent: "space-between", alignItems: "center", margin: "0 0 6px" }}>
                <span className="badge" style={{
                  fontSize: 14,
                  fontWeight: 700,
                  background: cvssResult.base_score >= 9.0 ? "var(--red)" : cvssResult.base_score >= 7.0 ? "var(--orange)" : cvssResult.base_score >= 4.0 ? "var(--amber)" : "var(--blue)",
                  color: "#fff"
                }}>
                  {cvssResult.severity.toUpperCase()} {cvssResult.base_score}
                </span>
                <span className="muted small">CVSS v3.1 Base</span>
              </div>
              <div className="mono small muted" style={{ fontSize: 11, wordBreak: "break-all" }}>
                {cvssResult.vector_string}
              </div>
            </div>
          )}

          {/* Metric Selectors */}
          <div style={{ display: "flex", flexDirection: "column", gap: 8, fontSize: 12 }}>
            <div>
              <label className="muted small">Attack Vector (AV):</label>
              <select value={cvssAv} onChange={(e) => setCvssAv(e.target.value)} style={{ width: "100%", marginTop: 2 }}>
                <option value="N">Network (N) — 0.85</option>
                <option value="A">Adjacent (A) — 0.62</option>
                <option value="L">Local (L) — 0.55</option>
                <option value="P">Physical (P) — 0.20</option>
              </select>
            </div>

            <div>
              <label className="muted small">Attack Complexity (AC):</label>
              <select value={cvssAc} onChange={(e) => setCvssAc(e.target.value)} style={{ width: "100%", marginTop: 2 }}>
                <option value="L">Low (L) — 0.77</option>
                <option value="H">High (H) — 0.44</option>
              </select>
            </div>

            <div>
              <label className="muted small">Privileges Required (PR):</label>
              <select value={cvssPr} onChange={(e) => setCvssPr(e.target.value)} style={{ width: "100%", marginTop: 2 }}>
                <option value="N">None (N) — 0.85</option>
                <option value="L">Low (L) — 0.62</option>
                <option value="H">High (H) — 0.27</option>
              </select>
            </div>

            <div>
              <label className="muted small">User Interaction (UI):</label>
              <select value={cvssUi} onChange={(e) => setCvssUi(e.target.value)} style={{ width: "100%", marginTop: 2 }}>
                <option value="N">None (N) — 0.85</option>
                <option value="R">Required (R) — 0.62</option>
              </select>
            </div>

            <div>
              <label className="muted small">Scope (S):</label>
              <select value={cvssS} onChange={(e) => setCvssS(e.target.value)} style={{ width: "100%", marginTop: 2 }}>
                <option value="U">Unchanged (U)</option>
                <option value="C">Changed (C)</option>
              </select>
            </div>

            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 6 }}>
              <div>
                <label className="muted small">Conf (C):</label>
                <select value={cvssC} onChange={(e) => setCvssC(e.target.value)} style={{ width: "100%", marginTop: 2 }}>
                  <option value="H">High</option>
                  <option value="L">Low</option>
                  <option value="N">None</option>
                </select>
              </div>
              <div>
                <label className="muted small">Integ (I):</label>
                <select value={cvssI} onChange={(e) => setCvssI(e.target.value)} style={{ width: "100%", marginTop: 2 }}>
                  <option value="H">High</option>
                  <option value="L">Low</option>
                  <option value="N">None</option>
                </select>
              </div>
              <div>
                <label className="muted small">Avail (A):</label>
                <select value={cvssA} onChange={(e) => setCvssA(e.target.value)} style={{ width: "100%", marginTop: 2 }}>
                  <option value="H">High</option>
                  <option value="L">Low</option>
                  <option value="N">None</option>
                </select>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
