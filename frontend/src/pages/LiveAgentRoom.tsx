import { useEffect, useRef, useState } from "react";
import {
  Play,
  Pause,
  Square,
  Send,
  ShieldCheck,
  ShieldAlert,
  Terminal,
  Brain,
  Network,
  Radar,
  Trash2,
  Check,
  X,
  Crosshair,
  Zap,
  Clock,
  Sparkles,
} from "lucide-react";
import { api } from "../api/client";

interface LogEvent {
  id: string;
  type: string;
  timestamp: string;
  data: any;
}

export function LiveAgentRoom({
  pid,
}: {
  pid: number;
  setPid?: (n: number) => void;
  projects?: { id: number; name: string }[];
}) {
  const [rightTab, setRightTab] = useState<"radar" | "waterfall" | "thoughts">("radar");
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

  // Live Context Dock state
  const [scopeRules, setScopeRules] = useState<any[]>([]);
  const [scopeConfirmed, setScopeConfirmed] = useState<boolean>(true);
  const [endpoints, setEndpoints] = useState<any[]>([]);
  const [hypothesesList, setHypothesesList] = useState<any[]>([]);
  const [scopeTestUrl, setScopeTestUrl] = useState("");
  const [scopeTestRes, setScopeTestRes] = useState<{ decision: string; rule: string } | null>(null);

  const terminalRef = useRef<HTMLDivElement>(null);
  const eventSourceRef = useRef<EventSource | null>(null);

  const loadContext = async () => {
    try {
      const [rules, scStatus, eps, hyps] = await Promise.all([
        api.scopeRules(pid).catch(() => []),
        api.scopeStatus(pid).catch(() => ({ scope_confirmed: true })),
        api.endpoints(pid).catch(() => []),
        api.hypotheses(pid).catch(() => []),
      ]);
      setScopeRules(rules);
      setScopeConfirmed(scStatus?.scope_confirmed ?? true);
      setEndpoints(eps);
      setHypothesesList(hyps);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    loadContext();
  }, [pid]);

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

  // Poll status & establish SSE live stream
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
        } else if (parsed.type === "hypothesis" || parsed.type === "recon_done") {
          loadContext();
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
      const res = await api.launchAgent(pid, { max_steps: 15 });
      setStatus(res.status || "starting");
    } catch (e: any) {
      const msg = String(e?.message || e);
      if (msg.includes("scope-unconfirmed")) {
        setScopeConfirmed(false);
      }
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

  const handleQuickScopeCheck = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!scopeTestUrl.trim()) return;
    try {
      const res = await api.scopeCheck(pid, scopeTestUrl.trim());
      setScopeTestRes(res);
    } catch {
      setScopeTestRes({ decision: "error", rule: "Check failed" });
    }
  };

  const thoughts = events.filter((e) => e.type === "thought");
  const httpExchanges = events.filter((e) => e.type === "http_exchange");
  const hypotheses = events.filter((e) => e.type === "hypothesis");
  const externalEvents = events.filter((e) => e.type === "mcp_tool_call" || e.type === "external_api");

  const displayedEvents = events.filter((e) => (filterType === "all" ? true : e.type === filterType));
  const isRunning = status === "running" || status === "starting";

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100%", padding: "12px 16px", gap: 12, overflow: "hidden" }}>
      {/* Top Mission Control Strip */}
      <div
        className="tac-panel"
        style={{
          padding: "10px 14px",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 12,
          flexWrap: "wrap",
          flexShrink: 0,
        }}
      >
        <div className="row" style={{ gap: 10 }}>
          <span className={`badge st-${status}`} style={{ padding: "4px 9px" }}>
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

          <div className="row" style={{ gap: 6 }}>
            <span className="badge violet tabular">THOUGHTS {thoughts.length}</span>
            <span className="badge cyan tabular">HTTP {httpExchanges.length}</span>
            <span className="badge allowed tabular">HYPOTHESES {hypotheses.length}</span>
            {externalEvents.length > 0 && (
              <span className="badge amber tabular">MCP/EXT {externalEvents.length}</span>
            )}
          </div>
        </div>

        <div className="row" style={{ gap: 8 }}>
          {status === "paused" ? (
            <button type="button" className="small emerald" onClick={() => handleControl("resume")} disabled={busyAction}>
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
          <button type="button" className="small" onClick={handleLaunch} disabled={busyAction}>
            <Zap size={12} /> {isRunning ? "Re-Launch" : "Launch Agent"}
          </button>
        </div>
      </div>

      {/* Scope Confirmation Banner */}
      {!scopeConfirmed && (
        <div className="approval-banner" role="alert" style={{ flexShrink: 0, marginBottom: 0 }}>
          <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
            <div>
              <div className="approval-title">
                <ShieldAlert size={14} /> SCOPE CONFIRMATION REQUIRED
              </div>
              <div className="xs dim" style={{ marginTop: 2 }}>
                Verify the target scope rules in the right dock, then confirm to authorize autonomous agent execution.
              </div>
            </div>
            <button type="button" className="small emerald" onClick={handleConfirmScope} disabled={busyAction}>
              <Check size={12} /> Confirm Scope
            </button>
          </div>
        </div>
      )}

      {/* Inline Human Authorization Gate */}
      {pendingApproval && (
        <div className="approval-banner" role="alert" style={{ flexShrink: 0, marginBottom: 0 }}>
          <div className="row" style={{ justifyContent: "space-between" }}>
            <div className="approval-title">
              <ShieldAlert size={14} />
              AUTHORIZATION GATE — {pendingApproval.tier} ({pendingApproval.risk?.toUpperCase()} RISK)
            </div>
            <span className="mono xs muted">{pendingApproval.target_url}</span>
          </div>
          <div className="small" style={{ color: "var(--text)" }}>
            <strong>Action:</strong> {pendingApproval.action}
          </div>
          <div className="row" style={{ gap: 8 }}>
            <input
              placeholder="Operator authorization rationale..."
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

      {/* Main Split Cockpit */}
      <div
        style={{
          flex: 1,
          minHeight: 0,
          display: "grid",
          gridTemplateColumns: "minmax(0, 1.4fr) minmax(320px, 0.95fr)",
          gap: 12,
        }}
      >
        {/* LEFT PANE: Chat & Live Telemetry Console */}
        <div
          className="tac-panel"
          style={{
            padding: 0,
            display: "flex",
            flexDirection: "column",
            minHeight: 0,
            overflow: "hidden",
          }}
        >
          {/* Console Filter Header */}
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
            <div className="row" style={{ gap: 5 }}>
              <Terminal size={13} style={{ color: "var(--crimson)" }} />
              <span className="tac-label" style={{ color: "var(--text)" }}>Live Ops Console</span>
              <span className="muted xs mono">({displayedEvents.length})</span>
            </div>

            <div className="row" style={{ gap: 4 }}>
              {["all", "thought", "http_exchange", "hypothesis", "operator_instruction", "mcp_tool_call"].map((ft) => (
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
                    ? "CHAT"
                    : ft === "mcp_tool_call"
                    ? "MCP"
                    : ft.toUpperCase()}
                </button>
              ))}
            </div>

            <div className="row" style={{ gap: 8 }}>
              <label className="muted xs" style={{ display: "flex", alignItems: "center", gap: 4, cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={autoScroll}
                  onChange={(e) => setAutoScroll(e.target.checked)}
                />
                Scroll
              </label>
              <button type="button" className="ghost small" style={{ padding: "3px 7px" }} onClick={() => setEvents([])}>
                <Trash2 size={11} />
              </button>
            </div>
          </div>

          {/* Stream Body */}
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
                <Crosshair size={26} style={{ color: "var(--crimson)", opacity: 0.65 }} />
                <div className="mono small" style={{ color: "var(--text-dim)" }}>
                  COCKPIT STANDBY // TARGET #{pid}
                </div>
                <div className="xs" style={{ maxWidth: 360 }}>
                  Click <strong>Launch Agent</strong> above or send a tactical directive below to start autonomous recon
                  and vulnerability probing.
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
                          OPERATOR DIRECTIVE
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
                        margin: "5px 0",
                        padding: "7px 11px",
                        borderRadius: "var(--radius-md)",
                        background: "rgba(139, 92, 246, 0.06)",
                        borderLeft: "2px solid var(--violet)",
                      }}
                    >
                      <div className="row" style={{ justifyContent: "space-between", marginBottom: 2 }}>
                        <span className="mono xs" style={{ color: "var(--violet)", fontWeight: 700 }}>
                          {evt.data?.agent ? `${evt.data.agent.toUpperCase()} REASONING` : "AGENT REASONING"}
                        </span>
                        <span className="term-time">{time}</span>
                      </div>
                      <div style={{ color: "#d8dee9", fontFamily: "var(--font-sans)", fontSize: 12.5, lineHeight: 1.5 }}>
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
                        margin: "6px 0",
                        padding: "9px 12px",
                        borderRadius: "var(--radius-md)",
                        background: "linear-gradient(90deg, rgba(244, 63, 94, 0.1), rgba(139, 92, 246, 0.08))",
                        border: "1px solid var(--border-crimson)",
                        borderLeft: "3px solid var(--crimson)",
                      }}
                    >
                      <div className="row" style={{ justifyContent: "space-between", marginBottom: 3 }}>
                        <span className="mono xs" style={{ color: "var(--crimson)", fontWeight: 700 }}>
                          MULTI-VECTOR ATTACK CHAIN #{evt.data?.id}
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
                        setRightTab("waterfall");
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

          {/* Bottom Operator Chat / Steering Deck */}
          <div
            style={{
              padding: "10px 12px",
              borderTop: "1px solid var(--border)",
              background: "var(--bg-base)",
              display: "flex",
              flexDirection: "column",
              gap: 8,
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
                placeholder="> Send tactical directive (e.g. 'Test /api/orders/1 for IDOR with Role B')..."
                style={{ flex: 1, fontSize: 12 }}
                disabled={sendingInstruction}
              />
              <button type="submit" disabled={sendingInstruction || !operatorInput.trim()}>
                <Send size={13} /> {sendingInstruction ? "Sending" : "Steer"}
              </button>
            </form>

            <div className="row" style={{ gap: 5 }}>
              <span className="tac-label" style={{ fontSize: 9 }}>Presets:</span>
              <button
                type="button"
                className="chip"
                onClick={() => handleSendInstruction("Focus strictly on authorization bypass / IDOR on user and order routes.")}
                disabled={sendingInstruction}
              >
                <Crosshair size={10} /> IDOR / AuthZ
              </button>
              <button
                type="button"
                className="chip"
                onClick={() => handleSendInstruction("Probe search, query, and filter parameters for SQLi and SSTI.")}
                disabled={sendingInstruction}
              >
                <Sparkles size={10} /> SQLi / SSTI
              </button>
              <button
                type="button"
                className="chip"
                onClick={() => handleSendInstruction("Reduce request rate to avoid WAF / rate limits.")}
                disabled={sendingInstruction}
              >
                <Clock size={10} /> Stealth Rate
              </button>
              <button
                type="button"
                className="chip"
                onClick={() => handleSendInstruction("Summarize current findings and standby.")}
                disabled={sendingInstruction}
              >
                <Square size={10} /> Summarize
              </button>
            </div>
          </div>
        </div>

        {/* RIGHT DOCK: Context, Scope Radar, HTTP Waterfall, Thoughts */}
        <div
          className="tac-panel"
          style={{
            padding: 0,
            display: "flex",
            flexDirection: "column",
            minHeight: 0,
            overflow: "hidden",
          }}
        >
          {/* Dock Tabs */}
          <div
            style={{
              padding: "6px 10px",
              borderBottom: "1px solid var(--border)",
              background: "var(--bg-base)",
              display: "flex",
              alignItems: "center",
              gap: 6,
            }}
          >
            <button
              type="button"
              className={`nav-btn small${rightTab === "radar" ? " active" : ""}`}
              onClick={() => setRightTab("radar")}
            >
              <Radar size={12} /> Scope &amp; Surface
            </button>
            <button
              type="button"
              className={`nav-btn small${rightTab === "waterfall" ? " active" : ""}`}
              onClick={() => setRightTab("waterfall")}
            >
              <Network size={12} /> Waterfall ({httpExchanges.length})
            </button>
            <button
              type="button"
              className={`nav-btn small${rightTab === "thoughts" ? " active" : ""}`}
              onClick={() => setRightTab("thoughts")}
            >
              <Brain size={12} /> Thoughts ({thoughts.length})
            </button>
          </div>

          {/* Dock Body */}
          <div style={{ flex: 1, minHeight: 0, overflowY: "auto", padding: 12 }}>
            {rightTab === "radar" && (
              <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
                {/* Mini Surface Stats */}
                <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 8 }}>
                  <div className="kpi-card" style={{ padding: "8px 10px", background: "var(--bg-void)" }}>
                    <span className="tac-label" style={{ fontSize: 9 }}>Endpoints</span>
                    <span className="mono" style={{ fontSize: 18, fontWeight: 700, color: "var(--cyan)" }}>
                      {endpoints.length}
                    </span>
                  </div>
                  <div className="kpi-card" style={{ padding: "8px 10px", background: "var(--bg-void)" }}>
                    <span className="tac-label" style={{ fontSize: 9 }}>Hypotheses</span>
                    <span className="mono" style={{ fontSize: 18, fontWeight: 700, color: "var(--amber)" }}>
                      {hypothesesList.length}
                    </span>
                  </div>
                  <div className="kpi-card" style={{ padding: "8px 10px", background: "var(--bg-void)" }}>
                    <span className="tac-label" style={{ fontSize: 9 }}>Confirmed</span>
                    <span className="mono" style={{ fontSize: 18, fontWeight: 700, color: "var(--emerald)" }}>
                      {hypothesesList.filter((h) => h.status === "confirmed").length}
                    </span>
                  </div>
                </div>

                {/* Scope Rules */}
                <div>
                  <div className="row" style={{ justifyContent: "space-between", marginBottom: 6 }}>
                    <span className="tac-label">Active Scope Rules ({scopeRules.length})</span>
                    <ShieldCheck size={13} style={{ color: "var(--emerald)" }} />
                  </div>
                  {scopeRules.length === 0 ? (
                    <div className="empty" style={{ padding: 14 }}>No scope rules defined.</div>
                  ) : (
                    <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                      {scopeRules.map((r: any, i: number) => (
                        <div
                          key={r.id || i}
                          className="row"
                          style={{
                            justifyContent: "space-between",
                            padding: "6px 8px",
                            background: "var(--bg-void)",
                            borderRadius: "var(--radius-sm)",
                            border: "1px solid var(--border)",
                          }}
                        >
                          <span className="mono xs" style={{ overflow: "hidden", textOverflow: "ellipsis" }}>
                            {r.pattern}
                          </span>
                          <span className={`badge ${r.rule_type === "allow" ? "allowed" : "deny"}`}>
                            {r.rule_type}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* Instant Scope Check */}
                <form onSubmit={handleQuickScopeCheck} style={{ display: "flex", gap: 6 }}>
                  <input
                    className="mono"
                    style={{ flex: 1, fontSize: 11 }}
                    placeholder="Test URL against scope..."
                    value={scopeTestUrl}
                    onChange={(e) => setScopeTestUrl(e.target.value)}
                  />
                  <button type="submit" className="small ghost">Check</button>
                </form>
                {scopeTestRes && (
                  <div className={`alert ${scopeTestRes.decision === "allow" ? "ok" : "err"}`} style={{ padding: "6px 10px" }}>
                    <span className="mono xs">
                      <strong>{scopeTestRes.decision.toUpperCase()}</strong> — {scopeTestRes.rule}
                    </span>
                  </div>
                )}

                {/* Top Endpoints Preview */}
                <div>
                  <span className="tac-label" style={{ display: "block", marginBottom: 6 }}>
                    Mapped Attack Surface ({endpoints.length})
                  </span>
                  {endpoints.length === 0 ? (
                    <div className="empty" style={{ padding: 14 }}>
                      No endpoints mapped yet. Run Recon or import Burp/ZAP traffic.
                    </div>
                  ) : (
                    <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                      {endpoints.slice(0, 12).map((ep: any) => (
                        <div
                          key={ep.id}
                          className="row"
                          style={{
                            padding: "5px 8px",
                            background: "var(--bg-void)",
                            borderRadius: "var(--radius-sm)",
                            border: "1px solid var(--border)",
                            justifyContent: "space-between",
                          }}
                        >
                          <div className="row" style={{ gap: 6, minWidth: 0, flex: 1 }}>
                            <span className={`badge method ${(ep.method || "GET").toLowerCase()}`}>
                              {ep.method || "GET"}
                            </span>
                            <span
                              className="mono xs"
                              style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                            >
                              {ep.path_template || ep.url}
                            </span>
                          </div>
                          {ep.priority && <span className="badge amber">{ep.priority}</span>}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            )}

            {rightTab === "waterfall" && (
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {httpExchanges.length === 0 ? (
                  <div className="empty">No HTTP exchanges captured in this session yet.</div>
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
                          <span className="tac-label" style={{ color: "var(--cyan)" }}>Raw Exchange Inspector</span>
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

            {rightTab === "thoughts" && (
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {thoughts.length === 0 ? (
                  <div className="empty">No agent reasoning steps recorded yet.</div>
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
