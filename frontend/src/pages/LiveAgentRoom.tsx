import { useEffect, useRef, useState } from "react";
import {
  Play,
  Pause,
  Square,
  Send,
  ShieldAlert,
  Terminal,
  Brain,
  Network,
  Trash2,
  Check,
  X,
  Crosshair,
  Zap,
} from "lucide-react";
import { api } from "../api/client";
import { PageHeader } from "../components/PageHeader";

interface LogEvent {
  id: string;
  type: string;
  timestamp: string;
  data: any;
}

export function LiveAgentRoom({ pid }: { pid: number }) {
  const [rightTab, setRightTab] = useState<"network" | "reasoning">("network");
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

  const [scopeConfirmed, setScopeConfirmed] = useState<boolean>(true);
  const [agentMode, setAgentMode] = useState<"supervised" | "autonomous">("supervised");

  const terminalRef = useRef<HTMLDivElement>(null);
  const eventSourceRef = useRef<EventSource | null>(null);

  const handleSendInstruction = async (textToSend?: string) => {
    const text = (textToSend || operatorInput).trim();
    if (!text) return;
    try {
      setSendingInstruction(true);
      const res = await api.instructAgent(pid, text);
      setInstructionFeedback(`Directive queued: ${(res.instruction || text).slice(0, 48)}`);
      setOperatorInput("");
      setTimeout(() => setInstructionFeedback(null), 3500);
    } catch (e: any) {
      alert(`Failed to send directive: ${e?.message || e}`);
    } finally {
      setSendingInstruction(false);
    }
  };

  // Poll status, load scope status, and establish the live stream.
  useEffect(() => {
    let active = true;
    setEvents([]);
    setSelectedExchange(null);

    api.agentStatus(pid)
      .then((st) => {
        if (active && st) {
          setStatus(st.status || "idle");
          if (st.pending_approval) setPendingApproval(st.pending_approval);
        }
      })
      .catch(() => {});

    api.scopeStatus(pid)
      .then((s) => {
        if (active) setScopeConfirmed(s?.scope_confirmed ?? true);
      })
      .catch(() => {});

    const url = api.agentStreamUrl(pid);
    const es = new EventSource(url);
    eventSourceRef.current = es;

    const handleEvent = (evt: MessageEvent) => {
      try {
        const parsed = JSON.parse(evt.data);
        setEvents((prev) => [...prev.slice(-450), parsed]);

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
    [
      "thought",
      "http_exchange",
      "approval_required",
      "approval_resolved",
      "status_change",
      "hypothesis",
      "log",
      "mcp_tool_call",
      "external_api",
      "validation_replay",
      "recon_stage",
      "recon_done",
      "operator_instruction",
      "attack_chain",
    ].forEach((ev) => es.addEventListener(ev, handleEvent as EventListener));

    return () => {
      active = false;
      es.close();
    };
  }, [pid]);

  useEffect(() => {
    if (autoScroll && terminalRef.current) {
      terminalRef.current.scrollTop = terminalRef.current.scrollHeight;
    }
  }, [events, autoScroll]);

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

  const handleConfirmScope = async () => {
    try {
      setBusyAction(true);
      await api.confirmScope(pid);
      setScopeConfirmed(true);
    } catch (e) {
      alert(`Scope confirmation failed: ${e}`);
    } finally {
      setBusyAction(false);
    }
  };

  const handleLaunch = async () => {
    try {
      setBusyAction(true);
      if (!scopeConfirmed) {
        await api.confirmScope(pid);
        setScopeConfirmed(true);
      }
      const res = await api.launchAgent(pid, { max_steps: 30, mode: agentMode });
      setStatus(res.status || "starting");
    } catch (e: any) {
      const msg = String(e?.message || e);
      if (msg.includes("scope-unconfirmed")) setScopeConfirmed(false);
      alert(`Launch failed: ${msg}`);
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
        rationale || (approved ? "Authorized by operator" : "Denied by operator")
      );
      setPendingApproval(null);
      setRationale("");
    } catch (e) {
      alert(`Approval error: ${e}`);
    } finally {
      setBusyAction(false);
    }
  };

  const thoughts = events.filter((e) => e.type === "thought");
  const httpExchanges = events.filter((e) => e.type === "http_exchange");

  const displayedEvents = events.filter((e) => (filterType === "all" ? true : e.type === filterType));
  const isRunning = status === "running" || status === "starting";

  const statusClass =
    status === "running" || status === "starting"
      ? "st-running"
      : status === "paused"
      ? "st-paused"
      : status === "waiting_approval"
      ? "st-waiting_approval"
      : status === "completed"
      ? "st-completed"
      : status === "error"
      ? "st-error"
      : "";

  return (
    <div className="page" style={{ maxWidth: "none", height: "100%", gap: 12 }}>
      <PageHeader
        title="Operations"
        subtitle="Launch the agent, approve risky actions, and follow live activity."
        actions={
          <>
            <span className={`badge ${statusClass}`} style={{ padding: "5px 9px" }}>
              <span
                className={isRunning ? "pulse-dot" : ""}
                style={{
                  width: 6,
                  height: 6,
                  borderRadius: "50%",
                  background: "currentColor",
                  display: "inline-block",
                }}
              />
              {status.toUpperCase().replace("_", " ")}
            </span>
            <div className="row" style={{ gap: 4 }}>
              <button
                type="button"
                className={`chip small${agentMode === "supervised" ? " active" : ""}`}
                onClick={() => setAgentMode("supervised")}
                title="Supervised: asks approval before Tier 1/2 active probes"
              >
                Supervised
              </button>
              <button
                type="button"
                className={`chip small${agentMode === "autonomous" ? " active" : ""}`}
                onClick={() => setAgentMode("autonomous")}
                title="Autonomous: runs in-scope probes & auto-verifies findings without permission prompts"
              >
                Autonomous
              </button>
            </div>
            {status === "paused" ? (
              <button
                type="button"
                className="small emerald"
                onClick={() => handleControl("resume")}
                disabled={busyAction}
              >
                <Play size={12} /> Resume
              </button>
            ) : (
              <button
                type="button"
                className="small ghost"
                onClick={() => handleControl("pause")}
                disabled={busyAction || status === "idle" || status === "completed"}
              >
                <Pause size={12} /> Pause
              </button>
            )}
            <button
              type="button"
              className="small danger"
              onClick={() => handleControl("stop")}
              disabled={busyAction || status === "idle" || status === "completed"}
            >
              <Square size={12} /> Stop
            </button>
            <button type="button" className="small primary" onClick={handleLaunch} disabled={busyAction}>
              <Zap size={12} /> {isRunning ? "Re-launch" : "Launch agent"}
            </button>
          </>
        }
      />

      {!scopeConfirmed && (
        <div className="approval-banner" role="alert">
          <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
            <div>
              <div className="approval-title">
                <ShieldAlert size={14} /> Scope not confirmed
              </div>
              <div className="xs dim" style={{ marginTop: 2 }}>
                Review the scope rules, then confirm before the agent can run.
              </div>
            </div>
            <button type="button" className="small emerald" onClick={handleConfirmScope} disabled={busyAction}>
              <Check size={12} /> Confirm scope
            </button>
          </div>
        </div>
      )}

      {pendingApproval && (
        <div className="approval-banner" role="alert">
          <div className="row" style={{ justifyContent: "space-between" }}>
            <div className="approval-title">
              <ShieldAlert size={14} />
              Authorization required — {pendingApproval.tier} ({pendingApproval.risk?.toUpperCase()} risk)
            </div>
            <span className="mono xs muted">{pendingApproval.target_url}</span>
          </div>
          <div className="small" style={{ color: "var(--text)" }}>
            <strong>Action:</strong> {pendingApproval.action}
          </div>
          <div className="row" style={{ gap: 8 }}>
            <input
              placeholder="Authorization rationale…"
              value={rationale}
              onChange={(e) => setRationale(e.target.value)}
              style={{ flex: 1, minWidth: 200 }}
            />
            <button type="button" className="small emerald" onClick={() => handleApproval(true)} disabled={busyAction}>
              <Check size={12} /> Approve
            </button>
            <button type="button" className="small danger" onClick={() => handleApproval(false)} disabled={busyAction}>
              <X size={12} /> Deny
            </button>
          </div>
        </div>
      )}

      <div
        style={{
          flex: 1,
          minHeight: 0,
          display: "grid",
          gridTemplateColumns: "minmax(0, 1.5fr) minmax(300px, 0.9fr)",
          gap: 12,
        }}
      >
        {/* Live console */}
        <div className="tac-panel" style={{ padding: 0, display: "flex", flexDirection: "column", minHeight: 0, overflow: "hidden" }}>
          <div
            style={{
              padding: "8px 12px",
              borderBottom: "1px solid var(--border)",
              background: "var(--bg-base)",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 8,
              flexWrap: "wrap",
            }}
          >
            <div className="row" style={{ gap: 6 }}>
              <Terminal size={13} style={{ color: "var(--crimson)" }} />
              <span className="section-title" style={{ fontSize: 12.5 }}>Activity</span>
              <span className="muted xs mono">({displayedEvents.length})</span>
            </div>

            <div className="row" style={{ gap: 4 }}>
              {["all", "thought", "http_exchange", "hypothesis", "operator_instruction"].map((ft) => (
                <button
                  key={ft}
                  type="button"
                  className={`chip${filterType === ft ? " active" : ""}`}
                  style={{ padding: "2px 8px", fontSize: 10 }}
                  onClick={() => setFilterType(ft)}
                >
                  {ft === "http_exchange"
                    ? "HTTP"
                    : ft === "operator_instruction"
                    ? "DIRECTIVES"
                    : ft === "thought"
                    ? "REASONING"
                    : ft.toUpperCase()}
                </button>
              ))}
            </div>

            <div className="row" style={{ gap: 8 }}>
              <label className="muted xs" style={{ display: "flex", alignItems: "center", gap: 4, cursor: "pointer" }}>
                <input type="checkbox" checked={autoScroll} onChange={(e) => setAutoScroll(e.target.checked)} />
                Auto-scroll
              </label>
              <button
                type="button"
                className="ghost small"
                style={{ padding: "3px 7px" }}
                title="Clear activity"
                onClick={() => setEvents([])}
              >
                <Trash2 size={11} />
              </button>
            </div>
          </div>

          <div
            ref={terminalRef}
            className="terminal-body"
            style={{ background: "#04060a", flex: 1, minHeight: 0, padding: "12px 14px" }}
          >
            {displayedEvents.length === 0 ? (
              <div
                style={{
                  height: "100%",
                  display: "flex",
                  flexDirection: "column",
                  alignItems: "center",
                  justifyContent: "center",
                  gap: 8,
                  color: "var(--muted)",
                  textAlign: "center",
                }}
              >
                <Crosshair size={24} style={{ color: "var(--crimson)", opacity: 0.65 }} />
                <div className="mono small" style={{ color: "var(--text-dim)" }}>
                  STANDBY // PROJECT #{pid}
                </div>
                <div className="xs" style={{ maxWidth: 340 }}>
                  Launch the agent or send a directive below to start.
                </div>
              </div>
            ) : (
              displayedEvents.map((evt, idx) => {
                const time = evt.timestamp ? evt.timestamp.split("T")[1]?.slice(0, 8) : "";
                const type = evt.type || "log";

                if (type === "operator_instruction") {
                  return (
                    <div
                      key={evt.id || idx}
                      style={{
                        margin: "6px 0",
                        padding: "8px 12px",
                        borderRadius: "var(--radius-md)",
                        background: "rgba(244, 63, 94, 0.08)",
                        border: "1px solid var(--border-crimson)",
                        borderLeft: "3px solid var(--crimson)",
                      }}
                    >
                      <div className="row" style={{ justifyContent: "space-between", marginBottom: 2 }}>
                        <span className="mono xs" style={{ color: "var(--crimson)", fontWeight: 700 }}>
                          DIRECTIVE
                        </span>
                        <span className="term-time">{time}</span>
                      </div>
                      <div style={{ color: "var(--text)", fontFamily: "var(--font-sans)", fontSize: 12.5 }}>
                        {evt.data?.instruction || evt.data?.msg || JSON.stringify(evt.data)}
                      </div>
                    </div>
                  );
                }

                if (type === "thought") {
                  return (
                    <div
                      key={evt.id || idx}
                      style={{
                        margin: "4px 0",
                        padding: "6px 10px",
                        background: "var(--bg-panel)",
                        border: "1px solid var(--border)",
                        borderLeft: "2px solid var(--muted)",
                        borderRadius: "var(--radius-sm)",
                      }}
                    >
                      <div className="row" style={{ justifyContent: "space-between", marginBottom: 2 }}>
                        <span className="mono xs dim" style={{ fontWeight: 600 }}>
                          {evt.data?.agent ? `${evt.data.agent.toUpperCase()} REASONING` : "REASONING"}
                        </span>
                        <span className="term-time">{time}</span>
                      </div>
                      <div style={{ color: "var(--text)", fontFamily: "var(--font-sans)", fontSize: 12.5, lineHeight: 1.5 }}>
                        {evt.data?.thought}
                      </div>
                    </div>
                  );
                }

                if (type === "attack_chain") {
                  return (
                    <div
                      key={evt.id || idx}
                      style={{
                        margin: "5px 0",
                        padding: "8px 11px",
                        borderRadius: "var(--radius-sm)",
                        background: "var(--bg-panel)",
                        border: "1px solid var(--border-crimson)",
                        borderLeft: "2px solid var(--crimson)",
                      }}
                    >
                      <div className="row" style={{ justifyContent: "space-between", marginBottom: 3 }}>
                        <span className="mono xs" style={{ color: "var(--crimson)", fontWeight: 700 }}>
                          ATTACK CHAIN #{evt.data?.id}
                        </span>
                        <span className="term-time">{time}</span>
                      </div>
                      <div style={{ color: "var(--text)", fontWeight: 700, fontSize: 12.5, marginBottom: 3 }}>
                        {evt.data?.title}
                      </div>
                      {evt.data?.rationale && (
                        <div className="xs dim" style={{ lineHeight: 1.45 }}>
                          {evt.data.rationale}
                        </div>
                      )}
                    </div>
                  );
                }

                if (type === "hypothesis") {
                  return (
                    <div
                      key={evt.id || idx}
                      style={{
                        margin: "6px 0",
                        padding: "8px 12px",
                        borderRadius: "var(--radius-md)",
                        background: "var(--emerald-glow)",
                        border: "1px solid var(--border-emerald)",
                      }}
                    >
                      <div className="row" style={{ justifyContent: "space-between" }}>
                        <span className="mono xs" style={{ color: "var(--emerald)", fontWeight: 700 }}>
                          HYPOTHESIS #{evt.data?.id}
                        </span>
                        <span className="term-time">{time}</span>
                      </div>
                      <div style={{ color: "var(--text)", fontWeight: 600, fontSize: 12.5 }}>{evt.data?.title}</div>
                    </div>
                  );
                }

                return (
                  <div
                    key={evt.id || idx}
                    className="term-line"
                    style={{ cursor: type === "http_exchange" ? "pointer" : "default" }}
                    onClick={() => {
                      if (type === "http_exchange") {
                        setSelectedExchange(evt.data);
                        setRightTab("network");
                      }
                    }}
                  >
                    <span className="term-time">{time}</span>
                    <span className={`term-tag ${type}`}>[{type}]</span>
                    {type === "http_exchange" ? (
                      <span style={{ color: "var(--cyan)" }}>
                        <strong>{evt.data?.method}</strong> {evt.data?.url} →{" "}
                        <strong style={{ color: evt.data?.status_code < 400 ? "var(--emerald)" : "var(--amber)" }}>
                          {evt.data?.status_code}
                        </strong>{" "}
                        <span className="muted">({evt.data?.latency_ms}ms)</span>
                      </span>
                    ) : type === "mcp_tool_call" ? (
                      <span style={{ color: "var(--emerald)" }}>
                        <strong>{evt.data?.client || "mcp"}</strong> → {evt.data?.tool}
                        {evt.data?.ms != null ? <span className="muted"> ({evt.data.ms}ms)</span> : null}
                      </span>
                    ) : type === "recon_stage" || type === "recon_done" ? (
                      <span style={{ color: "var(--cyan)" }}>
                        RECON [{evt.data?.run_id || ""}] {evt.data?.stage || "done"}
                        {evt.data?.count != null ? ` (${evt.data.count})` : ""}
                      </span>
                    ) : type === "approval_required" ? (
                      <span style={{ color: "var(--amber)", fontWeight: 700 }}>
                        APPROVAL REQUIRED: {evt.data?.action} ({evt.data?.risk})
                      </span>
                    ) : type === "status_change" ? (
                      <span style={{ color: "var(--crimson)" }}>STATE → {evt.data?.status?.toUpperCase()}</span>
                    ) : (
                      <span style={{ color: "var(--text-dim)" }}>
                        {typeof evt.data === "string" ? evt.data : evt.data?.msg || JSON.stringify(evt.data)}
                      </span>
                    )}
                  </div>
                );
              })
            )}
          </div>

          <div
            style={{
              padding: "10px 12px",
              borderTop: "1px solid var(--border)",
              background: "var(--bg-base)",
              display: "flex",
              flexDirection: "column",
              gap: 6,
            }}
          >
            {instructionFeedback && (
              <div className="mono xs" style={{ color: "var(--emerald)" }}>
                ✓ {instructionFeedback}
              </div>
            )}

            <form
              onSubmit={(e) => {
                e.preventDefault();
                handleSendInstruction();
              }}
              style={{ display: "flex", gap: 8 }}
            >
              <input
                type="text"
                className="mono"
                value={operatorInput}
                onChange={(e) => setOperatorInput(e.target.value)}
                placeholder="Send a directive to the agent…"
                style={{ flex: 1, fontSize: 12 }}
                disabled={sendingInstruction}
              />
              <button type="submit" className="primary" disabled={sendingInstruction || !operatorInput.trim()}>
                <Send size={13} /> {sendingInstruction ? "Sending" : "Send"}
              </button>
            </form>
          </div>
        </div>

        {/* Context dock */}
        <div className="tac-panel" style={{ padding: 0, display: "flex", flexDirection: "column", minHeight: 0, overflow: "hidden" }}>
          <div
            style={{
              padding: "6px 8px",
              borderBottom: "1px solid var(--border)",
              background: "var(--bg-base)",
              display: "flex",
              alignItems: "center",
              gap: 4,
            }}
          >
            <button
              type="button"
              className={`page-tab${rightTab === "network" ? " active" : ""}`}
              onClick={() => setRightTab("network")}
            >
              <Network size={12} /> Requests ({httpExchanges.length})
            </button>
            <button
              type="button"
              className={`page-tab${rightTab === "reasoning" ? " active" : ""}`}
              onClick={() => setRightTab("reasoning")}
            >
              <Brain size={12} /> Reasoning ({thoughts.length})
            </button>
          </div>

          <div style={{ flex: 1, minHeight: 0, overflowY: "auto", padding: 12 }}>
            {rightTab === "network" && (
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {httpExchanges.length === 0 ? (
                  <div className="empty">No HTTP requests captured in this session.</div>
                ) : (
                  <>
                    <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                      {httpExchanges.map((ex, idx) => (
                        <div
                          key={ex.id || idx}
                          onClick={() => setSelectedExchange(ex.data)}
                          style={{
                            padding: "6px 8px",
                            borderRadius: "var(--radius-sm)",
                            background: selectedExchange === ex.data ? "var(--bg-hover)" : "var(--bg-void)",
                            border: `1px solid ${selectedExchange === ex.data ? "var(--border-cyan)" : "var(--border)"}`,
                            cursor: "pointer",
                            display: "flex",
                            alignItems: "center",
                            justifyContent: "space-between",
                            gap: 8,
                          }}
                        >
                          <div className="row" style={{ gap: 6, minWidth: 0, flex: 1 }}>
                            <span className={`badge method ${(ex.data?.method || "GET").toLowerCase()}`}>
                              {ex.data?.method}
                            </span>
                            <span
                              className="mono xs"
                              style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                            >
                              {ex.data?.url}
                            </span>
                          </div>
                          <div className="row" style={{ gap: 6, flexShrink: 0 }}>
                            <span className={`badge ${ex.data?.status_code < 400 ? "allowed" : "risk-high"}`}>
                              {ex.data?.status_code}
                            </span>
                            <span className="mono xs muted">{ex.data?.latency_ms}ms</span>
                          </div>
                        </div>
                      ))}
                    </div>

                    {selectedExchange && (
                      <div style={{ marginTop: 8 }}>
                        <div className="row" style={{ justifyContent: "space-between", marginBottom: 4 }}>
                          <span className="tac-label" style={{ color: "var(--cyan)" }}>Request detail</span>
                          <button type="button" className="ghost small" onClick={() => setSelectedExchange(null)}>
                            Close
                          </button>
                        </div>
                        <pre className="dump" style={{ maxHeight: 240, margin: 0 }}>
                          {JSON.stringify(selectedExchange, null, 2)}
                        </pre>
                      </div>
                    )}
                  </>
                )}
              </div>
            )}

            {rightTab === "reasoning" && (
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {thoughts.length === 0 ? (
                  <div className="empty">No reasoning steps recorded yet.</div>
                ) : (
                  thoughts.map((t, idx) => (
                    <div
                      key={t.id || idx}
                      style={{
                        padding: "9px 11px",
                        background: "var(--bg-void)",
                        border: "1px solid var(--border)",
                        borderLeft: "2px solid var(--violet)",
                        borderRadius: "var(--radius-sm)",
                      }}
                    >
                      <div className="row" style={{ justifyContent: "space-between", marginBottom: 4 }}>
                        <span className="badge violet">STEP #{t.data?.step || idx + 1}</span>
                        <span className="mono xs muted">
                          {t.timestamp ? t.timestamp.split("T")[1]?.slice(0, 8) : ""}
                        </span>
                      </div>
                      <div className="small" style={{ color: "var(--text)", lineHeight: 1.5 }}>
                        {t.data?.thought}
                      </div>
                    </div>
                  ))
                )}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
