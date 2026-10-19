import { Fragment, useEffect, useState } from "react";
import { api } from "../api/client";

const linesOf = (v: any): string => (Array.isArray(v) ? v.join("\n") : "");
const toLines = (t: string): string[] => t.split("\n").map((x) => x.trim()).filter(Boolean);
const csvOf = (v: any): string => (Array.isArray(v) ? v.join(", ") : "");
const toCsv = (t: string): string[] => t.split(",").map((x) => x.trim()).filter(Boolean);

function ScenarioEditor({ sc, onChange, onRemove }: { sc: any; onChange: (s: any) => void; onRemove: () => void }) {
  return (
    <div style={{ border: "1px solid var(--border)", borderRadius: 8, padding: 10, marginBottom: 10 }}>
      <div className="row" style={{ justifyContent: "space-between", alignItems: "center", margin: "0 0 8px" }}>
        <strong className="small">Scenario</strong>
        <button type="button" className="small danger" onClick={onRemove}>Remove</button>
      </div>
      <label className="muted small">Title</label>
      <input value={sc.title || ""} onChange={(e) => onChange({ ...sc, title: e.target.value })} style={{ width: "100%", marginBottom: 8 }} />
      <label className="muted small">Steps (one per line)</label>
      <textarea value={linesOf(sc.steps)} onChange={(e) => onChange({ ...sc, steps: toLines(e.target.value) })} rows={3} style={{ width: "100%", marginBottom: 8 }} />
      <div className="grid" style={{ gridTemplateColumns: "1fr 1fr", gap: 8 }}>
        <div>
          <label className="muted small">Payload family</label>
          <input value={sc.payload_family || ""} onChange={(e) => onChange({ ...sc, payload_family: e.target.value })} style={{ width: "100%" }} />
        </div>
        <div>
          <label className="muted small">Evidence kinds (comma separated)</label>
          <input value={csvOf(sc.evidence)} onChange={(e) => onChange({ ...sc, evidence: toCsv(e.target.value) })} style={{ width: "100%" }} />
        </div>
      </div>
      <label className="muted small" style={{ marginTop: 8, display: "block" }}>Safety note</label>
      <input value={sc.safety || ""} onChange={(e) => onChange({ ...sc, safety: e.target.value })} style={{ width: "100%" }} />
    </div>
  );
}

export function VulnClasses() {
  const [rows, setRows] = useState<any[]>([]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [openId, setOpenId] = useState<number | null>(null);
  const [playbook, setPlaybook] = useState<any>(null);
  const [pbBusy, setPbBusy] = useState(false);

  // edit state
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState<any>(null);
  const [saveBusy, setSaveBusy] = useState(false);
  const [saveMsg, setSaveMsg] = useState("");

  const loadRows = () => api.vulnClasses().then(setRows).catch((e) => setError(String(e)));

  useEffect(() => {
    loadRows().finally(() => setLoading(false));
  }, []);

  const toggle = async (v: any) => {
    if (openId === v.id) {
      setOpenId(null);
      setPlaybook(null);
      setEditing(false);
      setDraft(null);
      return;
    }
    await openPlaybook(v);
  };

  const openPlaybook = async (v: any) => {
    setOpenId(v.id);
    setPlaybook(null);
    setEditing(false);
    setDraft(null);
    setSaveMsg("");
    if (!v.has_playbook) return;
    try {
      setPbBusy(true);
      setPlaybook(await api.vulnPlaybook(v.id));
    } catch (e) {
      setPlaybook({ error: String(e) });
    } finally {
      setPbBusy(false);
    }
  };

  const jumpTo = (name: string) => {
    const target = rows.find((r) => r.name === name);
    if (target) openPlaybook(target);
  };

  const startEdit = () => {
    setDraft(JSON.parse(JSON.stringify(playbook)));
    setEditing(true);
    setSaveMsg("");
  };

  const handleSave = async () => {
    if (!openId || !draft) return;
    try {
      setSaveBusy(true);
      setSaveMsg("");
      const saved = await api.updateVulnPlaybook(openId, {
        summary: draft.summary,
        signals: draft.signals,
        scenarios: draft.scenarios,
        workflow: draft.workflow,
        fp_checks: draft.fp_checks,
        approval: draft.approval,
        trigger: draft.trigger || "",
        family: draft.family || "",
      });
      setPlaybook(saved);
      setEditing(false);
      setDraft(null);
      setSaveMsg("✓ Saved — matching, test-plans, and the agent use it immediately.");
      loadRows();
    } catch (e) {
      setSaveMsg(`✕ Save failed: ${e}`);
    } finally {
      setSaveBusy(false);
    }
  };

  const handleReset = async () => {
    if (!openId) return;
    if (!confirm("Reset this playbook to the built-in default? Your edits will be lost.")) return;
    try {
      setSaveBusy(true);
      const reset = await api.resetVulnPlaybook(openId);
      setPlaybook({ ...reset, customized: false });
      setEditing(false);
      setDraft(null);
      setSaveMsg("↩ Reset to built-in default.");
      loadRows();
    } catch (e) {
      setSaveMsg(`✕ Reset failed: ${e}`);
    } finally {
      setSaveBusy(false);
    }
  };

  return (
    <section>
      <p className="section-sub">12 classes, one evidence engine. Tier sets how far automation may go on its own. Click a row to view its hacker playbook — signals, scenarios, workflow, and false-positive checks. Edits apply instantly to matching, test-plans, and the agent.</p>
      {error && <div className="alert error" role="alert">Error: {error}</div>}
      {loading ? (
        <div aria-busy="true"><div className="skeleton" style={{ height: 180 }} /></div>
      ) : rows.length === 0 ? (
        <div className="empty">Registry is empty — is the backend seeded?</div>
      ) : (
        <div className="card" style={{ padding: 6 }}>
          <table>
            <thead><tr><th>Class</th><th>Tier</th><th>Risk</th><th>Auto ceiling</th><th>Playbook</th></tr></thead>
            <tbody>
              {rows.map((v) => (
                <Fragment key={v.id}>
                  <tr onClick={() => toggle(v)} style={{ cursor: "pointer" }}>
                    <td><strong>{v.name}</strong><br /><span className="muted small">{v.owasp_mapping}</span></td>
                    <td><span className={`badge t${v.tier}`}>T{v.tier} · {["", "Deep", "Assisted", "Checklist"][v.tier]}</span></td>
                    <td><span className={`badge risk-${v.risk_level}`}>{v.risk_level}</span></td>
                    <td><code className="mono small">{v.max_auto_status}</code></td>
                    <td>{v.has_playbook ? <span className="badge allowed">📖 {openId === v.id ? "hide" : "view"}</span> : <span className="muted small">—</span>}</td>
                  </tr>
                  {openId === v.id && (
                    <tr>
                      <td colSpan={5} style={{ background: "var(--panel-2)" }}>
                        {pbBusy ? (
                          <div aria-busy="true"><div className="skeleton" style={{ height: 100 }} /></div>
                        ) : !playbook ? (
                          <span className="muted small">No playbook for this class.</span>
                        ) : playbook.error ? (
                          <div className="alert error">{playbook.error}</div>
                        ) : !editing ? (
                          <div style={{ padding: "4px 8px" }}>
                            <div className="row" style={{ justifyContent: "space-between", alignItems: "center", margin: "0 0 6px" }}>
                              <p style={{ margin: 0 }}><strong>🎯 {playbook.summary}</strong></p>
                              <span className="row" style={{ margin: 0, gap: 8 }}>
                                {playbook.family && <span className="badge t1">{playbook.family}</span>}
                                {playbook.customized && <span className="badge allowed">✏️ customized</span>}
                                <button type="button" className="small" onClick={startEdit}>✏️ Edit playbook</button>
                              </span>
                            </div>
                            {playbook.trigger && (
                              <div className="alert ok small" style={{ marginBottom: 8 }}>⚡ Trigger: {playbook.trigger}</div>
                            )}
                            {saveMsg && <div className="small muted" style={{ marginBottom: 8 }}>{saveMsg}</div>}
                            <div className="grid" style={{ gridTemplateColumns: "1fr 1fr", gap: 12 }}>
                              <div>
                                <strong className="small">Scenarios</strong>
                                {(playbook.scenarios || []).map((sc: any) => (
                                  <div key={sc.id} style={{ margin: "8px 0", borderLeft: "2px solid var(--accent)", paddingLeft: 8 }}>
                                    <div><strong>{sc.title}</strong></div>
                                    <ol className="small" style={{ margin: "4px 0", paddingLeft: 18 }}>
                                      {(sc.steps || []).map((st: string, i: number) => <li key={i}>{st}</li>)}
                                    </ol>
                                    <div className="mono small muted">payload: {sc.payload_family}</div>
                                    <div className="small muted">🛡 {sc.safety}</div>
                                  </div>
                                ))}
                                <strong className="small">Workflow</strong>
                                <ol className="small" style={{ paddingLeft: 18 }}>
                                  {(playbook.workflow || []).map((w: string, i: number) => <li key={i}>{w}</li>)}
                                </ol>
                              </div>
                              <div>
                                <strong className="small">Match signals</strong>
                                <div className="mono small muted" style={{ margin: "4px 0 8px" }}>
                                  paths: {(playbook.signals?.paths || []).join(", ") || "—"}<br />
                                  params: {(playbook.signals?.params || []).join(", ") || "—"}<br />
                                  methods: {(playbook.signals?.methods || []).join(", ") || "—"}
                                </div>
                                <strong className="small">Rule out first (false positives)</strong>
                                <ul className="small" style={{ paddingLeft: 18 }}>
                                  {(playbook.fp_checks || []).map((f: string, i: number) => <li key={i}>{f}</li>)}
                                </ul>
                                <div className="alert ok small" style={{ marginTop: 8 }}>🔒 {playbook.approval}</div>
                                {(playbook.references || []).length > 0 && (
                                  <div style={{ marginTop: 8 }}>
                                    <strong className="small">📚 Open-source references {playbook.wstg_id && <span className="mono muted">({playbook.wstg_id})</span>}</strong>
                                    <ul className="small" style={{ paddingLeft: 18, margin: "4px 0" }}>
                                      {(playbook.references || []).map((r: any, i: number) => (
                                        <li key={i}><a href={r.url} target="_blank" rel="noreferrer">{r.label}</a></li>
                                      ))}
                                    </ul>
                                  </div>
                                )}
                                {(playbook.suggested_next || []).length > 0 && (
                                  <div style={{ marginTop: 8 }}>
                                    <strong className="small">➡️ Read next</strong>
                                    <div className="row" style={{ gap: 6, marginTop: 4, flexWrap: "wrap" }}>
                                      {(playbook.suggested_next || []).map((s: any, i: number) => (
                                        <button key={i} type="button" className="chip small" title={`${s.relation}: ${s.reason}`}
                                          onClick={() => jumpTo(s.vuln_class)}>
                                          {s.vuln_class} <span className="muted">({s.relation})</span>
                                        </button>
                                      ))}
                                    </div>
                                  </div>
                                )}
                              </div>
                            </div>
                          </div>
                        ) : (
                          <div style={{ padding: "4px 8px" }}>
                            <div className="row" style={{ justifyContent: "space-between", alignItems: "center", margin: "0 0 8px" }}>
                              <strong>✏️ Editing {playbook.vuln_class}</strong>
                              <span className="row" style={{ margin: 0, gap: 8 }}>
                                <button type="button" className="small ghost" onClick={() => { setEditing(false); setDraft(null); }} disabled={saveBusy}>Cancel</button>
                                {playbook.customized && <button type="button" className="small danger" onClick={handleReset} disabled={saveBusy}>↩ Reset to default</button>}
                                <button type="button" className="small" onClick={handleSave} disabled={saveBusy} style={{ background: "var(--green)", color: "#000", fontWeight: 700 }}>
                                  {saveBusy ? "Saving…" : "💾 Save playbook"}
                                </button>
                              </span>
                            </div>
                            {saveMsg && <div className="alert error small" style={{ marginBottom: 8 }}>{saveMsg}</div>}
                            <label className="muted small" style={{ fontWeight: 600 }}>Summary (≤500 chars)</label>
                            <input value={draft.summary || ""} onChange={(e) => setDraft({ ...draft, summary: e.target.value })} style={{ width: "100%", marginBottom: 10 }} maxLength={500} />
                            <div className="grid" style={{ gridTemplateColumns: "2fr 1fr", gap: 8, marginBottom: 10 }}>
                              <div>
                                <label className="muted small" style={{ fontWeight: 600 }}>Router trigger (≤160 chars — how the LLM picks this skill)</label>
                                <input value={draft.trigger || ""} onChange={(e) => setDraft({ ...draft, trigger: e.target.value })} style={{ width: "100%" }} maxLength={160}
                                  placeholder="Endpoint signals first, then the opening move" />
                              </div>
                              <div>
                                <label className="muted small" style={{ fontWeight: 600 }}>Family</label>
                                <select value={draft.family || ""} onChange={(e) => setDraft({ ...draft, family: e.target.value })} style={{ width: "100%" }}>
                                  <option value="">built-in default</option>
                                  {["access-control", "injection", "session", "client-side", "config"].map((f) => (
                                    <option key={f} value={f}>{f}</option>
                                  ))}
                                </select>
                              </div>
                            </div>
                            <div className="grid" style={{ gridTemplateColumns: "1fr 1fr 1fr", gap: 8, marginBottom: 10 }}>
                              <div>
                                <label className="muted small">Signal paths (comma separated)</label>
                                <textarea value={csvOf(draft.signals?.paths)} onChange={(e) => setDraft({ ...draft, signals: { ...draft.signals, paths: toCsv(e.target.value) } })} rows={3} style={{ width: "100%" }} />
                              </div>
                              <div>
                                <label className="muted small">Signal params (comma separated)</label>
                                <textarea value={csvOf(draft.signals?.params)} onChange={(e) => setDraft({ ...draft, signals: { ...draft.signals, params: toCsv(e.target.value) } })} rows={3} style={{ width: "100%" }} />
                              </div>
                              <div>
                                <label className="muted small">Methods (comma separated)</label>
                                <textarea value={csvOf(draft.signals?.methods)} onChange={(e) => setDraft({ ...draft, signals: { ...draft.signals, methods: toCsv(e.target.value).map((m) => m.toUpperCase()) } })} rows={3} style={{ width: "100%" }} />
                              </div>
                            </div>
                            <div className="row" style={{ justifyContent: "space-between", alignItems: "center", margin: "0 0 8px" }}>
                              <strong className="small">Scenarios ({(draft.scenarios || []).length}/8)</strong>
                              <button type="button" className="small ghost" disabled={(draft.scenarios || []).length >= 8}
                                onClick={() => setDraft({ ...draft, scenarios: [...(draft.scenarios || []), { id: "", title: "", steps: [], payload_family: "", safety: "", evidence: [] }] })}>
                                + Add scenario
                              </button>
                            </div>
                            {(draft.scenarios || []).map((sc: any, i: number) => (
                              <ScenarioEditor key={i} sc={sc}
                                onChange={(ns) => setDraft({ ...draft, scenarios: draft.scenarios.map((x: any, j: number) => (j === i ? ns : x)) })}
                                onRemove={() => setDraft({ ...draft, scenarios: draft.scenarios.filter((_: any, j: number) => j !== i) })} />
                            ))}
                            <div className="grid" style={{ gridTemplateColumns: "1fr 1fr", gap: 8, marginTop: 8 }}>
                              <div>
                                <label className="muted small">Workflow (one step per line)</label>
                                <textarea value={linesOf(draft.workflow)} onChange={(e) => setDraft({ ...draft, workflow: toLines(e.target.value) })} rows={4} style={{ width: "100%" }} />
                              </div>
                              <div>
                                <label className="muted small">False-positive checks (one per line)</label>
                                <textarea value={linesOf(draft.fp_checks)} onChange={(e) => setDraft({ ...draft, fp_checks: toLines(e.target.value) })} rows={4} style={{ width: "100%" }} />
                              </div>
                            </div>
                            <label className="muted small" style={{ marginTop: 8, display: "block" }}>Approval note</label>
                            <input value={draft.approval || ""} onChange={(e) => setDraft({ ...draft, approval: e.target.value })} style={{ width: "100%" }} />
                          </div>
                        )}
                      </td>
                    </tr>
                  )}
                </Fragment>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
