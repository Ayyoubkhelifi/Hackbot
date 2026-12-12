import { useEffect, useRef, useState } from "react";
import { api } from "../api/client";

interface LogEvent {
  id: string;
  type: string;
  timestamp: string;
  data: any;
}

export function LiveTerminal({ pid }: { pid: number }) {
  const [events, setEvents] = useState<LogEvent[]>([]);
  const [status, setStatus] = useState<string>("idle");
  const [pendingApproval, setPendingApproval] = useState<any>(null);
  const [rationale, setRationale] = useState("");
  const [busyAction, setBusyAction] = useState(false);
  const terminalRef = useRef<HTMLDivElement>(null);
  const eventSourceRef = useRef<EventSource | null>(null);

  // Poll initial status & connect SSE stream
  useEffect(() => {
    let active = true;

    // Fetch initial status
    api.agentStatus(pid).then((st) => {
      if (active && st) {
        setStatus(st.status || "idle");
        if (st.pending_approval) {
          setPendingApproval(st.pending_approval);
        }
      }
    }).catch(() => {});

    // Open SSE stream
    const url = api.agentStreamUrl(pid);
    const es = new EventSource(url);
    eventSourceRef.current = es;

    const handleEvent = (evt: MessageEvent) => {
      try {
        const parsed = JSON.parse(evt.data);
        setEvents((prev) => [...prev.slice(-300), parsed]);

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

    return () => {
      active = false;
      es.close();
    };
  }, [pid]);

  // Auto-scroll terminal on new events
  useEffect(() => {
    if (terminalRef.current) {
      terminalRef.current.scrollTop = terminalRef.current.scrollHeight;
    }
  }, [events]);

  const handleControl = async (action: "pause" | "resume" | "stop") => {
    try {
      setBusyAction(true);
      const res = await api.controlAgent(pid, action);
      setStatus(res.status || action);
    } catch (e) {
      alert(`Control failed: ${e}`);
    } finally {
      setBusyAction(false);
    }
  };

  const [agentMode, setAgentMode] = useState<"supervised" | "autonomous">("supervised");

  const handleLaunch = async () => {
    try {
      setBusyAction(true);
      const res = await api.launchAgent(pid, { max_steps: 30, mode: agentMode });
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
      await api.approveAgent(pid, pendingApproval.id, approved, rationale || (approved ? "Authorized by researcher" : "Denied"));
      setPendingApproval(null);
      setRationale("");
    } catch (e) {
      alert(`Approval error: ${e}`);
    } finally {
      setBusyAction(false);
    }
  };

  return (
    <div>
      {/* Top action bar */}
      <div className="row" style={{ justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
        <div className="row" style={{ margin: 0, gap: 10 }}>
          <span className={`badge st-${status}`}>
            ● {status.toUpperCase().replace("_", " ")}
          </span>
          <span className="muted small">{events.length} events received</span>
        </div>
        <div className="row" style={{ margin: 0, gap: 8 }}>
          {status === "paused" ? (
            <button className="small" onClick={() => handleControl("resume")} disabled={busyAction}>
              ▶ Resume
            </button>
          ) : (
            <button className="small ghost" onClick={() => handleControl("pause")} disabled={busyAction || status === "idle" || status === "completed"}>
              ⏸ Pause
            </button>
          )}
          <button className="small danger" onClick={() => handleControl("stop")} disabled={busyAction || status === "idle" || status === "completed"}>
            ⏹ Stop
          </button>
          <button
            type="button"
            className={`chip small${agentMode === "autonomous" ? " active" : ""}`}
            onClick={() => setAgentMode((m) => (m === "supervised" ? "autonomous" : "supervised"))}
            title="Toggle Supervised (asks approval) vs Autonomous (no permission prompts)"
          >
            {agentMode === "autonomous" ? "⚡ Autonomous" : "🛡 Supervised"}
          </button>
          <button className="small" onClick={handleLaunch} disabled={busyAction}>
            🚀 Re-Launch
          </button>
          <button className="small ghost" onClick={() => setEvents([])}>
            Clear Logs
          </button>
        </div>
      </div>

      {/* Human Approval Gate Banner */}
      {pendingApproval && (
        <div className="approval-banner" role="alert">
          <div className="approval-title">
            ⚠️ Authorization Required — {pendingApproval.tier} Action ({pendingApproval.risk?.toUpperCase()} RISK)
          </div>
          <div style={{ fontSize: "13px", color: "var(--text)" }}>
            <strong>Action:</strong> {pendingApproval.action}
          </div>
          <div style={{ fontSize: "12px", color: "var(--muted)" }} className="mono">
            Target: {pendingApproval.target_url}
          </div>
          <div className="row" style={{ margin: "6px 0 0" }}>
            <input
              placeholder="Approval rationale (optional)"
              value={rationale}
              onChange={(e) => setRationale(e.target.value)}
              style={{ flex: 1, minWidth: 200 }}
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

      {/* Live Terminal Screen */}
      <div className="terminal">
        <div className="terminal-header">
          <span>● AegisAI Live Telemetry Stream [Project #{pid}]</span>
          <div className="spacer" />
          <span className="muted" style={{ fontSize: 11 }}>SSE :8000/api/projects/{pid}/agent/live-stream</span>
        </div>
        <div className="terminal-body" ref={terminalRef}>
          {events.length === 0 ? (
            <div className="muted" style={{ fontStyle: "italic", padding: "20px 0", textAlign: "center" }}>
              Waiting for agent activity. Click "Re-Launch" or start a new hunt to stream telemetry...
            </div>
          ) : (
            events.map((evt, idx) => {
              const time = evt.timestamp ? evt.timestamp.split("T")[1]?.slice(0, 8) : "";
              const type = evt.type || "log";

              return (
                <div key={evt.id || idx} className="term-line">
                  <span className="term-time">{time}</span>
                  <span className={`term-tag ${type}`}>[{type}]</span>
                  {type === "thought" ? (
                    <span className="term-thought">"{evt.data?.thought}"</span>
                  ) : type === "http_exchange" ? (
                    <span className="term-msg" style={{ color: "var(--blue)" }}>
                      {evt.data?.method} {evt.data?.url} → <strong style={{ color: evt.data?.status_code < 400 ? "var(--green)" : "var(--amber)" }}>{evt.data?.status_code}</strong> ({evt.data?.latency_ms}ms)
                    </span>
                  ) : type === "approval_required" ? (
                    <span className="term-msg" style={{ color: "var(--amber)", fontWeight: 700 }}>
                      APPROVAL REQUESTED: {evt.data?.action} ({evt.data?.risk} risk)
                    </span>
                  ) : type === "hypothesis" ? (
                    <span className="term-msg" style={{ color: "var(--green)" }}>
                      FORMULATED: #{evt.data?.id} {evt.data?.title} [{evt.data?.category}]
                    </span>
                  ) : type === "status_change" ? (
                    <span className="term-msg" style={{ color: "var(--orange)" }}>
                      STATE TRANSITION: {evt.data?.status?.toUpperCase()}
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
    </div>
  );
}
