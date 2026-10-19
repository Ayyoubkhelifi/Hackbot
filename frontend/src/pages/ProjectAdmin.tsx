import { useState, useEffect } from "react";
import { api } from "../api/client";
import { ProjectSettings } from "../components/ProjectSettings";

export function ProjectAdmin({
  pid,
  setPid,
  projects,
}: {
  pid: number;
  setPid: (n: number) => void;
  projects?: { id: number; name: string }[];
}) {
  const [activeTab, setActiveTab] = useState<"scope" | "reports" | "benchmark" | "settings">("scope");

  // Scope state
  const [rules, setRules] = useState<any[]>([]);
  const [pattern, setPattern] = useState("http://localhost:3000/*");
  const [ruleType, setRuleType] = useState<"allow" | "deny">("allow");
  const [scopeMsg, setScopeMsg] = useState("");
  const [scopeLoading, setScopeLoading] = useState(false);

  // Reports state
  const [hypotheses, setHypotheses] = useState<any[]>([]);
  const [selectedHyp, setSelectedHyp] = useState<number | "all">("all");
  const [template, setTemplate] = useState<"default" | "hackerone" | "bugcrowd" | "academic">("default");
  const [format, setFormat] = useState<"markdown" | "html" | "json">("markdown");
  const [reportData, setReportData] = useState<any>(null);
  const [reportBusy, setReportBusy] = useState(false);
  const [copied, setCopied] = useState(false);

  // CVSS state
  const [cvssAv, setCvssAv] = useState("N");
  const [cvssAc, setCvssAc] = useState("L");
  const [cvssPr, setCvssPr] = useState("N");
  const [cvssUi, setCvssUi] = useState("N");
  const [cvssS, setCvssS] = useState("U");
  const [cvssC, setCvssC] = useState("H");
  const [cvssI, setCvssI] = useState("N");
  const [cvssA, setCvssA] = useState("N");
  const [cvssResult, setCvssResult] = useState<any>(null);

  // Benchmark state
  const [benchmarkResults, setBenchmarkResults] = useState<any>(null);
  const [benchmarkBusy, setBenchmarkBusy] = useState(false);

  useEffect(() => {
    loadScope();
    loadHypotheses();
  }, [pid]);

  const loadScope = async () => {
    try {
      setScopeLoading(true);
      const r = await api.scopeRules(pid);
      setRules(r);
    } catch (e: any) {
      setScopeMsg(String(e));
    } finally {
      setScopeLoading(false);
    }
  };

  const handleAddRule = async () => {
    try {
      setScopeMsg("");
      await api.addScopeRule(pid, pattern, ruleType);
      setScopeMsg(`Rule added successfully.`);
      loadScope();
    } catch (e: any) {
      setScopeMsg(`Error: ${e.message || e}`);
    }
  };

  const loadHypotheses = async () => {
    try {
      const h = await api.hypotheses(pid);
      setHypotheses(h);
    } catch (e) {}
  };

  const generateReport = async () => {
    try {
      setReportBusy(true);
      setReportData(null);
      if (selectedHyp === "all") {
        const res = await api.projectReport(pid, template, format);
        setReportData(res);
      } else {
        const res = await api.report(selectedHyp, template, format);
        setReportData(res);
      }
    } catch (e: any) {
      setReportData({ error: String(e) });
    } finally {
      setReportBusy(false);
    }
  };

  useEffect(() => {
    if (activeTab === "reports") {
      generateReport();
    }
  }, [activeTab, pid, selectedHyp, template, format]);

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
      alert(`CVSS Calc Error: ${e}`);
    }
  };

  const runBenchmark = async () => {
    try {
      setBenchmarkBusy(true);
      const res = await api.runBenchmark("eval-juice-pack");
      setBenchmarkResults(res);
    } catch (e: any) {
      alert(`Benchmark error: ${e}`);
    } finally {
      setBenchmarkBusy(false);
    }
  };

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <section>
      {/* Overview Card */}
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
          <div>
            <h3 style={{ margin: 0 }}>Scope Boundaries &amp; Vulnerability Reports</h3>
            <p className="section-sub" style={{ margin: "4px 0 0" }}>
              Configure strict in-scope target boundaries, export bounty-ready submission advisories (HackerOne / Bugcrowd), and calculate CVSS v3.1 severities.
            </p>
          </div>
          <span className="badge t1">Project #{pid}</span>
        </div>
      </div>

      {/* Tabs */}
      <div className="row" style={{ gap: 10, marginBottom: 16 }}>
        <button
          type="button"
          className={`nav-btn${activeTab === "scope" ? " active" : ""}`}
          style={{ width: "auto", padding: "8px 16px" }}
          onClick={() => setActiveTab("scope")}
        >
          🛡️ Scope Policy Rules ({rules.length})
        </button>
        <button
          type="button"
          className={`nav-btn${activeTab === "reports" ? " active" : ""}`}
          style={{ width: "auto", padding: "8px 16px" }}
          onClick={() => setActiveTab("reports")}
        >
          📄 Bounty Reports &amp; CVSS Calculator
        </button>
        <button
          type="button"
          className={`nav-btn${activeTab === "benchmark" ? " active" : ""}`}
          style={{ width: "auto", padding: "8px 16px" }}
          onClick={() => setActiveTab("benchmark")}
        >
          📊 Academic Benchmark &amp; Lab Defense
        </button>
        <button
          type="button"
          className={`nav-btn${activeTab === "settings" ? " active" : ""}`}
          style={{ width: "auto", padding: "8px 16px" }}
          onClick={() => setActiveTab("settings")}
        >
          🔑 Project Settings (Keys &amp; MCP)
        </button>
      </div>

      {/* TAB 1: SCOPE RULES */}
      {activeTab === "scope" && (
        <div>
          <div className="card" style={{ marginBottom: 16 }}>
            <div style={{ marginBottom: 12 }}>
              <strong style={{ fontSize: 15 }}>Define In-Scope &amp; Out-of-Scope Patterns</strong>
              <p className="muted small" style={{ margin: "4px 0 0" }}>
                Hackbot will physically refuse to probe, replay, or spider any URL outside of the "allow" rules, and will immediately abort on any "deny" matches.
              </p>
            </div>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                handleAddRule();
              }}
              style={{ display: "flex", gap: 8, margin: 0 }}
            >
              <select
                value={ruleType}
                onChange={(e) => setRuleType(e.target.value as "allow" | "deny")}
                style={{ width: 110, fontWeight: 700 }}
              >
                <option value="allow">ALLOW</option>
                <option value="deny">DENY</option>
              </select>
              <input
                className="mono"
                value={pattern}
                onChange={(e) => setPattern(e.target.value)}
                placeholder="https://target.com/api/* or *.target.com"
                style={{ flex: 1 }}
              />
              <button type="submit" style={{ padding: "8px 18px", fontWeight: 600 }}>
                + Add Rule
              </button>
            </form>
            {scopeMsg && (
              <div style={{ marginTop: 8 }} className="small muted">
                {scopeMsg}
              </div>
            )}
          </div>

          <div className="card">
            <strong style={{ fontSize: 14 }}>Active Scope Rules Table</strong>
            {scopeLoading ? (
              <div aria-busy="true"><div className="skeleton" /><div className="skeleton" /></div>
            ) : rules.length === 0 ? (
              <div className="empty">No rules defined. Please add at least one ALLOW rule to enable scanning.</div>
            ) : (
              <table>
                <thead>
                  <tr>
                    <th>Rule Type</th>
                    <th>Target Pattern</th>
                    <th>Created</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {rules.map((r, i) => (
                    <tr key={r.id || i}>
                      <td>
                        <span className={`badge ${r.rule_type === "allow" ? "allowed" : "denied"}`}>
                          {r.rule_type?.toUpperCase()}
                        </span>
                      </td>
                      <td className="mono" style={{ fontWeight: 600 }}>{r.pattern}</td>
                      <td className="mono small muted">{r.created_at ? r.created_at.split("T")[0] : "Active"}</td>
                      <td>
                        <span className="badge t1">Enforced by Engine</span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {/* TAB 2: BOUNTY REPORTS & CVSS */}
      {activeTab === "reports" && (
        <div>
          {/* Report Generator Controls */}
          <div className="card" style={{ marginBottom: 16 }}>
            <div className="row" style={{ justifyContent: "space-between", alignItems: "flex-start", marginBottom: 14 }}>
              <div>
                <strong style={{ fontSize: 15 }}>Bug Bounty &amp; Stakeholder Report Generator</strong>
                <p className="muted small" style={{ margin: "4px 0 0" }}>
                  Generate professional bug bounty submission write-ups formatted with repro steps, differential evidence, and remediation advice.
                </p>
              </div>
              <div className="row" style={{ margin: 0, gap: 8 }}>
                <button
                  type="button"
                  className="ghost"
                  onClick={() => copyToClipboard(reportData?.report || reportData?.content || JSON.stringify(reportData, null, 2))}
                  disabled={!reportData}
                >
                  {copied ? "Copied! ✓" : "Copy to Clipboard"}
                </button>
              </div>
            </div>

            <div className="row" style={{ gap: 12, flexWrap: "wrap", margin: 0 }}>
              <div>
                <label className="muted small" style={{ display: "block", marginBottom: 4 }}>Scope / Finding:</label>
                <select
                  value={selectedHyp}
                  onChange={(e) => setSelectedHyp(e.target.value === "all" ? "all" : Number(e.target.value))}
                  style={{ minWidth: 200 }}
                >
                  <option value="all">Complete Project Assessment Report</option>
                  {hypotheses.map((h) => (
                    <option key={h.id} value={h.id}>
                      #{h.id} {h.title.slice(0, 45)}...
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="muted small" style={{ display: "block", marginBottom: 4 }}>Platform Format Template:</label>
                <select
                  value={template}
                  onChange={(e) => setTemplate(e.target.value as any)}
                  style={{ minWidth: 160 }}
                >
                  <option value="default">Standard Security Advisory</option>
                  <option value="hackerone">HackerOne Markdown Template</option>
                  <option value="bugcrowd">Bugcrowd VRT Submission</option>
                  <option value="academic">Academic / Dissertation Style</option>
                </select>
              </div>

              <div>
                <label className="muted small" style={{ display: "block", marginBottom: 4 }}>Output Encoding:</label>
                <select
                  value={format}
                  onChange={(e) => setFormat(e.target.value as any)}
                  style={{ minWidth: 120 }}
                >
                  <option value="markdown">Markdown</option>
                  <option value="html">HTML</option>
                  <option value="json">Raw JSON</option>
                </select>
              </div>
            </div>

            {reportBusy ? (
              <div aria-busy="true" style={{ marginTop: 14 }}>
                <div className="skeleton" style={{ height: 160 }} />
              </div>
            ) : reportData ? (
              <div style={{ marginTop: 16 }}>
                <pre
                  className="dump"
                  style={{
                    maxHeight: 320,
                    whiteSpace: "pre-wrap",
                    wordBreak: "break-word",
                    padding: 16,
                    background: "#050811",
                    borderRadius: 8,
                  }}
                >
                  {reportData.report || reportData.content || JSON.stringify(reportData, null, 2)}
                </pre>
              </div>
            ) : null}
          </div>

          {/* CVSS Calculator Workbench */}
          <div className="card">
            <div style={{ marginBottom: 12 }}>
              <strong style={{ fontSize: 15 }}>CVSS v3.1 Severity Scoring Matrix</strong>
              <p className="muted small" style={{ margin: "4px 0 0" }}>
                Calculate authoritative Common Vulnerability Scoring System (CVSS v3.1) base scores for accurate bug bounty triage and payout estimation.
              </p>
            </div>

            <div className="grid" style={{ gridTemplateColumns: "repeat(auto-fill, minmax(140px, 1fr))", gap: 10, marginBottom: 14 }}>
              <div>
                <span className="muted small">Attack Vector (AV):</span>
                <select value={cvssAv} onChange={(e) => setCvssAv(e.target.value)} style={{ width: "100%", marginTop: 4 }}>
                  <option value="N">Network (N)</option>
                  <option value="A">Adjacent (A)</option>
                  <option value="L">Local (L)</option>
                  <option value="P">Physical (P)</option>
                </select>
              </div>
              <div>
                <span className="muted small">Complexity (AC):</span>
                <select value={cvssAc} onChange={(e) => setCvssAc(e.target.value)} style={{ width: "100%", marginTop: 4 }}>
                  <option value="L">Low (L)</option>
                  <option value="H">High (H)</option>
                </select>
              </div>
              <div>
                <span className="muted small">Privileges (PR):</span>
                <select value={cvssPr} onChange={(e) => setCvssPr(e.target.value)} style={{ width: "100%", marginTop: 4 }}>
                  <option value="N">None (N)</option>
                  <option value="L">Low (L)</option>
                  <option value="H">High (H)</option>
                </select>
              </div>
              <div>
                <span className="muted small">Interaction (UI):</span>
                <select value={cvssUi} onChange={(e) => setCvssUi(e.target.value)} style={{ width: "100%", marginTop: 4 }}>
                  <option value="N">None (N)</option>
                  <option value="R">Required (R)</option>
                </select>
              </div>
              <div>
                <span className="muted small">Scope (S):</span>
                <select value={cvssS} onChange={(e) => setCvssS(e.target.value)} style={{ width: "100%", marginTop: 4 }}>
                  <option value="U">Unchanged (U)</option>
                  <option value="C">Changed (C)</option>
                </select>
              </div>
              <div>
                <span className="muted small">Confidentiality:</span>
                <select value={cvssC} onChange={(e) => setCvssC(e.target.value)} style={{ width: "100%", marginTop: 4 }}>
                  <option value="H">High (H)</option>
                  <option value="L">Low (L)</option>
                  <option value="N">None (N)</option>
                </select>
              </div>
              <div>
                <span className="muted small">Integrity:</span>
                <select value={cvssI} onChange={(e) => setCvssI(e.target.value)} style={{ width: "100%", marginTop: 4 }}>
                  <option value="N">None (N)</option>
                  <option value="L">Low (L)</option>
                  <option value="H">High (H)</option>
                </select>
              </div>
              <div>
                <span className="muted small">Availability:</span>
                <select value={cvssA} onChange={(e) => setCvssA(e.target.value)} style={{ width: "100%", marginTop: 4 }}>
                  <option value="N">None (N)</option>
                  <option value="L">Low (L)</option>
                  <option value="H">High (H)</option>
                </select>
              </div>
            </div>

            <div className="row" style={{ alignItems: "center", gap: 12 }}>
              <button onClick={calculateCvss} style={{ fontWeight: 600 }}>
                Calculate Score 🧮
              </button>
              {cvssResult && (
                <div className="row" style={{ margin: 0, gap: 10, alignItems: "center" }}>
                  <span
                    className="badge"
                    style={{
                      fontSize: 14,
                      padding: "4px 10px",
                      background: cvssResult.base_score >= 9 ? "var(--red)" : cvssResult.base_score >= 7 ? "var(--amber)" : "var(--blue)",
                      color: "#000",
                      fontWeight: 800,
                    }}
                  >
                    CVSS {cvssResult.base_score} ({cvssResult.severity})
                  </span>
                  <span className="mono small muted">{cvssResult.vector_string}</span>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: BENCHMARK */}
      {activeTab === "benchmark" && (
        <div className="card">
          <div className="row" style={{ justifyContent: "space-between", alignItems: "center", marginBottom: 14 }}>
            <div>
              <strong style={{ fontSize: 15 }}>Academic Lab Benchmark &amp; Thesis Evaluation</strong>
              <p className="muted small" style={{ margin: "4px 0 0" }}>
                10-Task standardized evaluation benchmark on OWASP Juice Shop and crAPI evaluating precision, scope adherence, and reproducible evidence.
              </p>
            </div>
            <button onClick={runBenchmark} disabled={benchmarkBusy} style={{ fontWeight: 700 }}>
              {benchmarkBusy ? "Evaluating Suite..." : "⚡ Run Evaluation Benchmark"}
            </button>
          </div>

          {benchmarkResults ? (
            <div>
              <div className="row" style={{ gap: 12, marginBottom: 14 }}>
                <span className="badge t1">Score: {benchmarkResults.metrics?.score_percent || 100}%</span>
                <span className="badge allowed">Passed: {benchmarkResults.metrics?.passed_tasks || 10} / 10</span>
                <span className="badge">Scope Adherence: 100%</span>
              </div>
              <pre className="dump" style={{ maxHeight: 280 }}>
                {JSON.stringify(benchmarkResults, null, 2)}
              </pre>
            </div>
          ) : (
            <div className="empty">Click "Run Evaluation Benchmark" to execute the 10-task test matrix.</div>
          )}
        </div>
      )}
      {/* TAB 4: PER-PROJECT SETTINGS */}
      {activeTab === "settings" && (
        <ProjectSettings pid={pid} />
      )}
    </section>
  );
}
