import { useEffect, useRef, useState } from "react";
import { api } from "../api/client";
import { PidPicker } from "../App";

interface LogEvent {
  id: string;
  type: string;
  timestamp: string;
  data: any;
}

export function LiveAgentRoom({
  pid,
  setPid,
  projects,
}: {
  pid: number;
  setPid: (n: number) => void;
  projects?: { id: number; name: string }[];
}) {
  const [subTab, setSubTab] = useState<"terminal" | "thoughts" | "network" | "approvals">("terminal");
  const [events, setEvents] = useState<LogEvent[]>([]);
  const [status, setStatus] = useState<string>("idle");
  const [filterType, setFilterType] = useState<string>("all");
  const [autoScroll, setAutoScroll] = useState<boolean>(true);
  const [pendingApproval, setPendingApproval] = useState<any>(null);
  const [rationale, setRationale] = useState<string>("");
  const [busyAction, setBusyAction] = useState<boolean>(false);
  const [selectedExchange, setSelectedExchange] = useState<any>(null);

  const [operatorInput, setOperatorInput] = useState<string>("");
  const [sendingInstruction, setSendingInstruction] = useState<boolean>(false);
  const [instructionFeedback, setInstructionFeedback] = useState<string | null>(null);

  const terminalRef = useRef<HTMLDivElement>(null);
  const eventSourceRef = useRef<EventSource | null>(null);

  const handleSendInstruction = async (textToSend?: string) => {
    const text = textToSend || operatorInput.trim();
    if (!text) return;
    try {
      setSendingInstruction(true);
      const res = await api.instructAgent(pid, text);
      setInstructionFeedback(`Directive acknowledged: ${res.instruction?.slice(0, 45) || text.slice(0, 45)}...`);
      setOperatorInput("");
      setTimeout(() => setInstructionFeedback(null), 4000);
    } catch (e: any) {
      alert(`Failed to send instruction: ${e?.message || e}`);
    } finally {
      setSendingInstruction(false);
    }
  };

  // Poll status & establish SSE live stream
  useEffect(() => {
    let active = true;

    api.agentStatus(pid)
      .then((st) => {
        if (active && st) {
          setStatus(st.status || "idle");
          if (st.pending_approval) {
            setPendingApproval(st.pending_approval);
          }
        }
      })
      .catch(() => {});

    const url = api.agentStreamUrl(pid);
    const es = new EventSource(url);
    eventSourceRef.current = es;

    const handleEvent = (evt: MessageEvent) => {
      try {
        const parsed = JSON.parse(evt.data);
        setEvents((prev) => [...prev.slice(-400), parsed]);

        if (parsed.type === "status_change") {
          setStatus(parsed.data?.status || "running");
        } else if (parsed.type === "approval_required") {
          setPendingApproval(parsed.data);
          setStatus("waiting_approval");
        } else if (parsed.type === "approval_resolved") {
          setPendingApproval(null);
        }
      } catch (err) {
        console.error("Failed to parse SSE event", err);
      }
    };

    es.onmessage = handleEvent;
    es.addEventListener("thought", handleEvent as EventListener);
    es.addEventListener("http_exchange", handleEvent as EventListener);
    es.addEventListener("approval_required", handleEvent as EventListener);
    es.addEventListener("approval_resolved", handleEvent as EventListener);
    es.addEventListener("status_change", handleEvent as EventListener);
    es.addEventListener("hypothesis", handleEvent as EventListener);
    es.addEventListener("log", handleEvent as EventListener);
    es.addEventListener("mcp_tool_call", handleEvent as EventListener);
    es.addEventListener("external_api", handleEvent as EventListener);
    es.addEventListener("validation_replay", handleEvent as EventListener);
    es.addEventListener("recon_stage", handleEvent as EventListener);
    es.addEventListener("recon_done", handleEvent as EventListener);
    es.addEventListener("operator_instruction", handleEvent as EventListener);

    return () => {
      active = false;
      es.close();
    };
  }, [pid]);

  // Handle auto-scroll in terminal
  useEffect(() => {
    if (autoScroll && terminalRef.current) {
      terminalRef.current.scrollTop = terminalRef.current.scrollHeight;
    }
  }, [events, autoScroll, subTab]);

  const handleControl = async (action: "pause" | "resume" | "stop") => {
    try {
      setBusyAction(true);
      const res = await api.controlAgent(pid, action);
      setStatus(res.status || action);
    } catch (e) {
      alert(`Control action failed: ${e}`);
    } finally {
      setBusyAction(false);
    }
  };

  const handleLaunch = async () => {
    try {
      setBusyAction(true);
      const res = await api.launchAgent(pid, { max_steps: 15 });
      setStatus(res.status || "starting");
    } catch (e) {
      alert(`Launch failed: ${e}`);
    } finally {
      setBusyAction(false);
    }
  };

  const handleApproval = async (approved: boolean) => {
    if (!pendingApproval) return;
    try {
      setBusyAction(true);
      await api.approveAgent(
        pid,
        pendingApproval.id,
        approved,
        rationale || (approved ? "Authorized by researcher" : "Denied by researcher")
      );
      setPendingApproval(null);
      setRationale("");
    } catch (e) {
      alert(`Approval error: ${e}`);
    } finally {
      setBusyAction(false);
    }
  };

  // Filtered event streams
  const thoughts = events.filter((e) => e.type === "thought");
  const httpExchanges = events.filter((e) => e.type === "http_exchange");
  const hypotheses = events.filter((e) => e.type === "hypothesis");
  const externalEvents = events.filter((e) => e.type === "mcp_tool_call" || e.type === "external_api");

  const displayedEvents = events.filter((e) => {
    if (filterType === "all") return true;
    return e.type === filterType;
  });

  return (
    <section>
      {/* Top Mission Control Bar */}
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
          <div className="row" style={{ margin: 0, gap: 12 }}>
            <span className="muted small">Project:</span>
            <PidPicker pid={pid} setPid={setPid} projects={projects} />
            <span className={`badge st-${status}`}>
              ● {status.toUpperCase().replace("_", " ")}
            </span>
          </div>

          <div className="row" style={{ margin: 0, gap: 8 }}>
            {status === "paused" ? (
              <button className="small" onClick={() => handleControl("resume")} disabled={busyAction}>
                ▶ Resume Agent
              </button>
            ) : (
              <button
                className="small ghost"
                onClick={() => handleControl("pause")}
                disabled={busyAction || status === "idle" || status === "completed"}
              >
                ⏸ Pause
              </button>
            )}
            <button
              className="small danger"
              onClick={() => handleControl("stop")}
              disabled={busyAction || status === "idle" || status === "completed"}
            >
              ⏹ Stop
            </button>
            <button className="small" onClick={handleLaunch} disabled={busyAction}>
              🚀 Re-Launch
            </button>
          </div>
        </div>

        {/* Live Metrics Row */}
        <div className="row" style={{ marginTop: 12, marginBottom: 0, gap: 14 }}>
          <span className="badge" style={{ color: "var(--accent)" }}>
            Thoughts: <strong>{thoughts.length}</strong>
          </span>
          <span className="badge" style={{ color: "var(--blue)" }}>
            HTTP Requests: <strong>{httpExchanges.length}</strong>
          </span>
          <span className="badge" style={{ color: "var(--green)" }}>
            Hypotheses: <strong>{hypotheses.length}</strong>
          </span>
          <span className="badge" style={{ color: externalEvents.length > 0 ? "var(--teal)" : "var(--muted)" }}>
            🤖 External agent: <strong>{externalEvents.length}</strong>
          </span>
          <span className="badge" style={{ color: pendingApproval ? "var(--amber)" : "var(--muted)" }}>
            Approvals: <strong>{pendingApproval ? "1 Pending" : "0"}</strong>
          </span>
        </div>
      </div>

      {/* Human Approval Required Banner */}
      {pendingApproval && (
        <div className="approval-banner" role="alert">
          <div className="approval-title">
            ⚠️ Authorization Required — {pendingApproval.tier} Action ({pendingApproval.risk?.toUpperCase()} RISK)
          </div>
          <div style={{ fontSize: "13px", color: "var(--text)" }}>
            <strong>Action:</strong> {pendingApproval.action}
          </div>
          <div style={{ fontSize: "12px", color: "var(--muted)" }} className="mono">
            Target URL: {pendingApproval.target_url}
          </div>
          <div className="row" style={{ margin: "8px 0 0" }}>
            <input
              placeholder="Researcher authorization rationale..."
              value={rationale}
              onChange={(e) => setRationale(e.target.value)}
              style={{ flex: 1, minWidth: 220 }}
            />
            <div className="approval-actions" style={{ margin: 0 }}>
              <button
                type="button"
                className="small"
                onClick={() => handleApproval(true)}
                disabled={busyAction}
                style={{ background: "var(--green)", color: "#000" }}
              >
                ✓ Approve Test
              </button>
              <button
                type="button"
                className="small danger"
                onClick={() => handleApproval(false)}
                disabled={busyAction}
              >
                ✕ Deny Test
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Sub-Tabs for Activity Views */}
      <div className="row" style={{ gap: 8, marginBottom: 12 }}>
        <button
          type="button"
          className={`nav-btn${subTab === "terminal" ? " active" : ""}`}
          style={{ width: "auto", padding: "6px 14px" }}
          onClick={() => setSubTab("terminal")}
        >
          Terminal Stream ({events.length})
        </button>
        <button
          type="button"
          className={`nav-btn${subTab === "thoughts" ? " active" : ""}`}
          style={{ width: "auto", padding: "6px 14px" }}
          onClick={() => setSubTab("thoughts")}
        >
          Reasoning Inspector ({thoughts.length})
        </button>
        <button
          type="button"
          className={`nav-btn${subTab === "network" ? " active" : ""}`}
          style={{ width: "auto", padding: "6px 14px" }}
          onClick={() => setSubTab("network")}
        >
          Network Waterfall ({httpExchanges.length})
        </button>
      </div>

      {/* VIEW 1: Live Terminal */}
      {subTab === "terminal" && (
        <div>
          {/* Filter Bar */}
          <div className="row" style={{ justifyContent: "space-between", marginBottom: 10 }}>
            <div className="row" style={{ margin: 0, gap: 6 }}>
              {["all", "thought", "http_exchange", "approval_required", "hypothesis", "log", "mcp_tool_call", "external_api"].map((ft) => (
                <button
                  key={ft}
                  type="button"
                  className={`chip small${filterType === ft ? " active" : ""}`}
                  onClick={() => setFilterType(ft)}
                >
                  {ft.replace("_", " ").toUpperCase()}
                </button>
              ))}
            </div>
            <div className="row" style={{ margin: 0, gap: 8 }}>
              <label className="muted small" style={{ display: "flex", alignItems: "center", gap: 5, cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={autoScroll}
                  onChange={(e) => setAutoScroll(e.target.checked)}
                />
                Auto-scroll
              </label>
              <button type="button" className="small ghost" onClick={() => setEvents([])}>
                Clear
              </button>
            </div>
          </div>

          <div className="terminal">
            <div className="terminal-header">
              <span>● Live Activity Telemetry Console</span>
              <div className="spacer" />
              <span className="muted" style={{ fontSize: 11 }}>SSE :8000/api/projects/{pid}/agent/live-stream</span>
            </div>
            <div className="terminal-body" ref={terminalRef}>
              {displayedEvents.length === 0 ? (
                <div className="muted" style={{ fontStyle: "italic", padding: "30px 0", textAlign: "center" }}>
                  Awaiting telemetry. Launch the agent or run security tools to observe activity in real time.
                </div>
              ) : (
                displayedEvents.map((evt, idx) => {
                  const time = evt.timestamp ? evt.timestamp.split("T")[1]?.slice(0, 8) : "";
                  const type = evt.type || "log";

                  return (
                    <div key={evt.id || idx} className="term-line">
                      <span className="term-time">{time}</span>
                      <span className={`term-tag ${type}`}>[{type}]</span>
                      {type === "thought" ? (
                        <span className="term-thought">
                          {evt.data?.agent ? <strong>🤖 {evt.data.agent}: </strong> : ""}
                          "{evt.data?.thought}"
                        </span>
                      ) : type === "mcp_tool_call" ? (
                        <span className="term-msg" style={{ color: "var(--teal)" }}>
                          <strong>🤖 {evt.data?.client || evt.data?.source || "external-agent"}</strong>
                          {" → "}{evt.data?.tool}
                          {evt.data?.args ? ` ${JSON.stringify(evt.data.args).slice(0, 160)}` : ""}
                          {evt.data?.result ? (
                            <span className="muted"> ⇐ {JSON.stringify(evt.data.result).slice(0, 160)}</span>
                          ) : null}
                          {evt.data?.ms != null ? <span className="muted"> ({evt.data.ms}ms)</span> : null}
                        </span>
                      ) : type === "external_api" ? (
                        <span className="term-msg" style={{ color: "var(--orange)" }}>
                          <strong>🤖 {evt.data?.agent}</strong> via REST: {evt.data?.action}
                          {evt.data?.target ? ` — ${evt.data.target}` : ""}
                        </span>
                      ) : type === "recon_stage" || type === "recon_done" ? (
                        <span className="term-msg" style={{ color: "var(--blue)" }}>
                          🛰️ RECON [{evt.data?.run_id || ""}] {evt.data?.stage || "done"}
                          {evt.data?.count != null ? ` (${evt.data.count})` : ""}
                          {evt.data?.summary ? `: ${JSON.stringify(evt.data.summary).slice(0, 200)}` : ""}
                        </span>
                      ) : type === "validation_replay" ? (
                        <span className="term-msg" style={{ color: "var(--green)" }}>
                          🧪 differential replay {evt.data?.method} {evt.data?.url} —{" "}
                          {evt.data?.identical ? "identical" : `similarity ${evt.data?.similarity}`}
                        </span>
                      ) : type === "http_exchange" ? (
                        <span className="term-msg" style={{ color: "var(--blue)" }}>
                          {evt.data?.method} {evt.data?.url} →{" "}
                          <strong style={{ color: evt.data?.status_code < 400 ? "var(--green)" : "var(--amber)" }}>
                            {evt.data?.status_code}
                          </strong>{" "}
                          ({evt.data?.latency_ms}ms)
                        </span>
                      ) : type === "approval_required" ? (
                        <span className="term-msg" style={{ color: "var(--amber)", fontWeight: 700 }}>
                          AUTHORIZATION REQUIRED: {evt.data?.action} ({evt.data?.risk} risk)
                        </span>
                      ) : type === "hypothesis" ? (
                        <span className="term-msg" style={{ color: "var(--green)" }}>
                          FORMULATED HYPOTHESIS #{evt.data?.id}: {evt.data?.title}
                        </span>
                      ) : type === "status_change" ? (
                        <span className="term-msg" style={{ color: "var(--orange)" }}>
                          STATE: {evt.data?.status?.toUpperCase()}
                        </span>
                      ) : (
                        <span className="term-msg">
                          {typeof evt.data === "string" ? evt.data : evt.data?.msg || JSON.stringify(evt.data)}
                        </span>
                      )}
                    </div>
                  );
                })
              )}
            </div>
          </div>

          {/* Live Operator Steering Bar */}
          <div className="card" style={{ marginTop: 12, background: "var(--panel-2)", border: "1px solid var(--border)" }}>
            <div className="row" style={{ justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <span style={{ fontSize: 13, fontWeight: 600 }}>💬 Operator Live Steering / Directives</span>
                <span className="muted small">Send direct guidance to focus the AI or prioritize endpoints</span>
              </div>
              {instructionFeedback && (
                <span className="badge t1" style={{ color: "var(--green)" }}>{instructionFeedback}</span>
              )}
            </div>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                handleSendInstruction();
              }}
              style={{ display: "flex", gap: 8, margin: 0 }}
            >
              <input
                type="text"
                value={operatorInput}
                onChange={(e) => setOperatorInput(e.target.value)}
                placeholder="Give instruction e.g.: 'Prioritize analyzing the /api/auth endpoint for IDOR' or 'Focus on SQLi in login form'..."
                style={{ flex: 1, fontSize: 13 }}
                disabled={sendingInstruction}
              />
              <button
                type="submit"
                disabled={sendingInstruction || !operatorInput.trim()}
                style={{ padding: "8px 18px", fontSize: 13 }}
              >
                {sendingInstruction ? "Sending..." : "Send Directive ↵"}
              </button>
            </form>

            {/* Quick Steering Chips */}
            <div className="row" style={{ marginTop: 8, marginBottom: 0, gap: 6, flexWrap: "wrap" }}>
              <span className="muted small" style={{ alignSelf: "center" }}>Quick presets:</span>
              <button
                type="button"
                className="chip small"
                onClick={() => handleSendInstruction("Focus strictly on authorization bypass / IDOR vulnerabilities on user profile and order routes.")}
                disabled={sendingInstruction}
              >
                🎯 Focus IDOR / Auth
              </button>
              <button
                type="button"
                className="chip small"
                onClick={() => handleSendInstruction("Check all search, query and filter parameters for SQL injection and SSTI syntax.")}
                disabled={sendingInstruction}
              >
                💉 Probe SQLi / SSTI
              </button>
              <button
                type="button"
                className="chip small"
                onClick={() => handleSendInstruction("Slow down requests to avoid rate limits and simulate human browsing latency.")}
                disabled={sendingInstruction}
              >
                ⏱ Reduce Request Rate
              </button>
              <button
                type="button"
                className="chip small"
                onClick={() => handleSendInstruction("Summarize current findings and halt further aggressive testing.")}
                disabled={sendingInstruction}
              >
                🛑 Summarize & Standby
              </button>
            </div>
          </div>
        </div>
      )}

      {/* VIEW 2: Reasoning & Thought Inspector */}
      {subTab === "thoughts" && (
        <div className="card">
          <h3>Agent Strategic Reasoning Chronology</h3>
          <p className="muted small">Transparent chain of thought and planning steps recorded during execution.</p>
          {thoughts.length === 0 ? (
            <div className="empty">No thoughts recorded for this session yet.</div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              {thoughts.map((t, idx) => (
                <div
                  key={t.id || idx}
                  style={{
                    background: "var(--panel-2)",
                    borderLeft: "3px solid var(--accent)",
                    padding: "10px 14px",
                    borderRadius: "4px",
                  }}
                >
                  <div className="row" style={{ justifyContent: "space-between", margin: "0 0 4px" }}>
                    <span className="badge t1" style={{ fontSize: 10 }}>Step #{t.data?.step || idx + 1}</span>
                    <span className="muted small">{t.timestamp ? t.timestamp.split("T")[1]?.slice(0, 8) : ""}</span>
                  </div>
                  <div style={{ color: "var(--text)", fontSize: "13px", lineHeight: 1.5 }}>
                    {t.data?.thought}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* VIEW 3: Network Waterfall */}
      {subTab === "network" && (
        <div className="card">
          <h3>Live HTTP Exchange Waterfall</h3>
          <p className="muted small">All in-scope network requests executed by the agent or tool adapters.</p>
          {httpExchanges.length === 0 ? (
            <div className="empty">No HTTP exchanges captured yet.</div>
          ) : (
            <div>
              <table>
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Method</th>
                    <th>URL</th>
                    <th>Status</th>
                    <th>Latency</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {httpExchanges.map((ex, idx) => (
                    <tr key={ex.id || idx}>
                      <td className="mono small muted">{ex.timestamp ? ex.timestamp.split("T")[1]?.slice(0, 8) : ""}</td>
                      <td>
                        <span className={`badge method ${ex.data?.method?.toLowerCase()}`}>
                          {ex.data?.method}
                        </span>
                      </td>
                      <td className="mono small">{ex.data?.url}</td>
                      <td>
                        <span className={`badge ${ex.data?.status_code < 400 ? "allowed" : "risk-high"}`}>
                          {ex.data?.status_code}
                        </span>
                      </td>
                      <td className="mono small muted">{ex.data?.latency_ms} ms</td>
                      <td>
                        <button className="small ghost" onClick={() => setSelectedExchange(ex.data)}>
                          Inspect
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>

              {selectedExchange && (
                <div style={{ marginTop: 16, padding: 14, background: "#050811", borderRadius: 8, border: "1px solid var(--border)" }}>
                  <div className="row" style={{ justifyContent: "space-between", margin: "0 0 8px" }}>
                    <strong>Exchange Details: {selectedExchange.method} {selectedExchange.url}</strong>
                    <button className="small ghost" onClick={() => setSelectedExchange(null)}>Close</button>
                  </div>
                  <pre className="dump" style={{ margin: 0, maxHeight: 180 }}>
                    {JSON.stringify(selectedExchange, null, 2)}
                  </pre>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </section>
  );
}
