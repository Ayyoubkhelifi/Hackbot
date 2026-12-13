import { useEffect, useState } from "react";
import { Copy, FileText, Calculator } from "lucide-react";
import { api } from "../api/client";
import { PageHeader } from "../components/PageHeader";

type Template = "default" | "hackerone" | "bugcrowd" | "academic";
type Format = "markdown" | "html" | "json";

export function ReportsPage({ pid }: { pid: number }) {
  const [hypotheses, setHypotheses] = useState<any[]>([]);
  const [selectedHyp, setSelectedHyp] = useState<number | "all">("all");
  const [template, setTemplate] = useState<Template>("default");
  const [format, setFormat] = useState<Format>("markdown");
  const [reportData, setReportData] = useState<any>(null);
  const [reportBusy, setReportBusy] = useState(false);
  const [copied, setCopied] = useState(false);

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

  const generateReport = async () => {
    try {
      setReportBusy(true);
      setReportData(null);
      if (selectedHyp === "all") {
        setReportData(await api.projectReport(pid, template, format));
      } else {
        setReportData(await api.report(selectedHyp, template, format));
      }
    } catch (e: any) {
      setReportData({ error: String(e) });
    } finally {
      setReportBusy(false);
    }
  };

  const reportText = (() => {
    if (!reportData) return "";
    if (reportData.error) return "";
    return reportData.report || reportData.content || reportData.markdown || JSON.stringify(reportData, null, 2);
  })();

  const copyReport = () => {
    if (!reportText) return;
    navigator.clipboard.writeText(reportText);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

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
    } catch (e: any) {
      alert(`CVSS calculation failed: ${e}`);
    }
  };

  return (
    <div className="page">
      <PageHeader
        eyebrow="Output"
        title="Reports"
        subtitle="Generate submission-ready write-ups and calculate CVSS v3.1 severity."
      />

      <div className="tac-panel stack">
        <div>
          <h2 className="section-title">Report generator</h2>
          <p className="section-subtitle">Unverified reproduction fields are tagged [MISSING].</p>
        </div>

        <div className="toolbar">
          <select
            aria-label="report scope"
            value={selectedHyp}
            onChange={(e) => setSelectedHyp(e.target.value === "all" ? "all" : Number(e.target.value))}
            style={{ minWidth: 220 }}
          >
            <option value="all">Complete project report</option>
            {hypotheses.map((h) => (
              <option key={h.id} value={h.id}>
                #{h.id} {h.title.slice(0, 48)}
              </option>
            ))}
          </select>

          <select
            aria-label="report template"
            value={template}
            onChange={(e) => setTemplate(e.target.value as Template)}
            style={{ minWidth: 200 }}
          >
            <option value="default">Standard security advisory</option>
            <option value="hackerone">HackerOne markdown</option>
            <option value="bugcrowd">Bugcrowd VRT</option>
            <option value="academic">Academic disclosure</option>
          </select>

          <select
            aria-label="report format"
            value={format}
            onChange={(e) => setFormat(e.target.value as Format)}
            style={{ minWidth: 140 }}
          >
            <option value="markdown">Markdown</option>
            <option value="html">HTML</option>
            <option value="json">JSON</option>
          </select>

          <button type="button" className="primary" onClick={generateReport} disabled={reportBusy}>
            <FileText size={13} /> {reportBusy ? "Generating…" : "Generate report"}
          </button>
          <button type="button" className="ghost" onClick={copyReport} disabled={!reportText}>
            <Copy size={13} /> {copied ? "Copied" : "Copy"}
          </button>
        </div>

        {reportBusy ? (
          <div aria-busy="true">
            <div className="skeleton" style={{ height: 180 }} />
          </div>
        ) : reportData?.error ? (
          <div className="alert err">{reportData.error}</div>
        ) : reportText ? (
          <pre className="dump" style={{ maxHeight: 520, whiteSpace: "pre-wrap", wordBreak: "break-word", margin: 0 }}>
            {reportText}
          </pre>
        ) : (
          <div className="empty-state">No report yet. Generate one to preview it here.</div>
        )}
      </div>

      <details className="toolchain">
        <summary>
          CVSS v3.1 severity calculator
        </summary>
        <div className="toolchain-body stack">
          <div className="surface-grid">
            <label className="stack" style={{ gap: 4 }}>
              <span className="muted small">Attack vector (AV)</span>
              <select value={cvssAv} onChange={(e) => setCvssAv(e.target.value)}>
                <option value="N">Network (N)</option>
                <option value="A">Adjacent (A)</option>
                <option value="L">Local (L)</option>
                <option value="P">Physical (P)</option>
              </select>
            </label>
            <label className="stack" style={{ gap: 4 }}>
              <span className="muted small">Complexity (AC)</span>
              <select value={cvssAc} onChange={(e) => setCvssAc(e.target.value)}>
                <option value="L">Low (L)</option>
                <option value="H">High (H)</option>
              </select>
            </label>
            <label className="stack" style={{ gap: 4 }}>
              <span className="muted small">Privileges (PR)</span>
              <select value={cvssPr} onChange={(e) => setCvssPr(e.target.value)}>
                <option value="N">None (N)</option>
                <option value="L">Low (L)</option>
                <option value="H">High (H)</option>
              </select>
            </label>
            <label className="stack" style={{ gap: 4 }}>
              <span className="muted small">Interaction (UI)</span>
              <select value={cvssUi} onChange={(e) => setCvssUi(e.target.value)}>
                <option value="N">None (N)</option>
                <option value="R">Required (R)</option>
              </select>
            </label>
            <label className="stack" style={{ gap: 4 }}>
              <span className="muted small">Scope (S)</span>
              <select value={cvssS} onChange={(e) => setCvssS(e.target.value)}>
                <option value="U">Unchanged (U)</option>
                <option value="C">Changed (C)</option>
              </select>
            </label>
            <label className="stack" style={{ gap: 4 }}>
              <span className="muted small">Confidentiality (C)</span>
              <select value={cvssC} onChange={(e) => setCvssC(e.target.value)}>
                <option value="H">High (H)</option>
                <option value="L">Low (L)</option>
                <option value="N">None (N)</option>
              </select>
            </label>
            <label className="stack" style={{ gap: 4 }}>
              <span className="muted small">Integrity (I)</span>
              <select value={cvssI} onChange={(e) => setCvssI(e.target.value)}>
                <option value="N">None (N)</option>
                <option value="L">Low (L)</option>
                <option value="H">High (H)</option>
              </select>
            </label>
            <label className="stack" style={{ gap: 4 }}>
              <span className="muted small">Availability (A)</span>
              <select value={cvssA} onChange={(e) => setCvssA(e.target.value)}>
                <option value="N">None (N)</option>
                <option value="L">Low (L)</option>
                <option value="H">High (H)</option>
              </select>
            </label>
          </div>

          <div className="row" style={{ gap: 12 }}>
            <button type="button" className="primary" onClick={calculateCvss}>
              <Calculator size={13} /> Calculate score
            </button>
            {cvssResult && (
              <>
                <span
                  className="badge"
                  style={{
                    fontSize: 13,
                    padding: "4px 10px",
                    background:
                      cvssResult.base_score >= 9
                        ? "var(--crimson)"
                        : cvssResult.base_score >= 7
                        ? "var(--amber)"
                        : "var(--cyan)",
                    color: "#000",
                    fontWeight: 800,
                  }}
                >
                  {cvssResult.base_score} — {cvssResult.severity}
                </span>
                <span className="mono small muted">{cvssResult.vector_string}</span>
              </>
            )}
          </div>
        </div>
      </details>
    </div>
  );
}
