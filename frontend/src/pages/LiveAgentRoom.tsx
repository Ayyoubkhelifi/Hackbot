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
  Zap,
  Paperclip,
  RotateCw,
  CheckCircle2,
  AlertTriangle,
  Bot,
  Plus,
  PanelLeft,
  PanelRight,
  MessageSquare,
} from "lucide-react";
import { api } from "../api/client";
import { ChatMessageBody } from "../components/ChatMessageBody";

interface LogEvent {
  id: string;
  type: string;
  timestamp: string;
  data: any;
}

interface ToolCallItem {
  id: string;
  tool: string;
  target: string;
  status: "running" | "ok" | "error";
  summary?: string;
  detail?: any;
}

interface ChatItem {
  id: string;
  role: "user" | "assistant";
  content: string;
  thinking?: string;
  isThinking?: boolean;
  streaming?: boolean;
  error?: string;
  retryStatus?: string;
  tools?: ToolCallItem[];
  attachedLabel?: string;
  requestPayload?: any;
  meta?: { provider?: string; model?: string; latency_ms?: number };
}

function parsePersistedMessage(raw: string): { thinking: string; tools: ToolCallItem[]; content: string } {
  let text = raw || "";
  let thinking = "";
  let tools: ToolCallItem[] = [];

  const tm = text.match(/^<!--THINKING-->([\s\S]*?)<!--\/THINKING-->\s*/);
  if (tm) {
    thinking = tm[1].trim();
    text = text.slice(tm[0].length);
  } else if (text.startsWith("<!--THINKING-->")) {
    // Handle legacy truncated rows that lacked closing tag
    thinking = text.slice("<!--THINKING-->".length).trim();
    text = "";
  }

  const toolsM = text.match(/^<!--TOOLS-->([\s\S]*?)<!--\/TOOLS-->\s*/);
  if (toolsM) {
    try {
      const parsed = JSON.parse(toolsM[1]);
      if (Array.isArray(parsed)) {
        tools = parsed.map((tc: any, idx: number) => ({
          id: String(tc.id || `tc-${idx}`),
          tool: String(tc.tool || "tool"),
          target: String(tc.target || ""),
          status: tc.status === "ok" ? "ok" : "error",
          summary: tc.summary ? String(tc.summary) : undefined,
        }));
      }
    } catch {
      // ignore malformed tools JSON
    }
    text = text.slice(toolsM[0].length);
  }

  return { thinking, tools, content: text };
}

export function LiveAgentRoom({ pid }: { pid: number }) {
  // Toggleable side drawers — closed by default so Chat is 100% main component
  const [showHistory, setShowHistory] = useState<boolean>(false);
  const [showInspector, setShowInspector] = useState<boolean>(false);
  const [showAgentControls, setShowAgentControls] = useState<boolean>(false);
  const [rightTab, setRightTab] = useState<"activity" | "network" | "reasoning">("activity");

  // Autonomous agent state
  const [events, setEvents] = useState<LogEvent[]>([]);
  const [status, setStatus] = useState<string>("idle");
  const [pendingApproval, setPendingApproval] = useState<any>(null);
  const [rationale, setRationale] = useState<string>("");
  const [busyAction, setBusyAction] = useState<boolean>(false);
  const [selectedExchange, setSelectedExchange] = useState<any>(null);
  const [scopeConfirmed, setScopeConfirmed] = useState<boolean>(true);
  const [agentMode, setAgentMode] = useState<"supervised" | "autonomous">(() => {
    try {
      const saved = localStorage.getItem(`hackbot_agent_mode_${pid}`);
      return saved === "autonomous" ? "autonomous" : "supervised";
    } catch {
      return "supervised";
    }
  });

  const updateAgentMode = async (nextMode: "supervised" | "autonomous") => {
    setAgentMode(nextMode);
    try {
      localStorage.setItem(`hackbot_agent_mode_${pid}`, nextMode);
    } catch {
      // ignore
    }
    if (nextMode === "autonomous") {
      setScopeConfirmed(true);
      setPendingApproval(null);
    }
    try {
      await api.setAgentMode(pid, nextMode);
    } catch {
      // ignore
    }
  };

  // Multi-chat sessions & messages
  const [sessions, setSessions] = useState<any[]>([]);
  const [activeSessionId, setActiveSessionId] = useState<number | null>(null);
  const [messages, setMessages] = useState<ChatItem[]>([]);
  const [input, setInput] = useState<string>("");
  const [streaming, setStreaming] = useState<boolean>(false);

  // Context attachments
  const [hypotheses, setHypotheses] = useState<any[]>([]);
  const [endpoints, setEndpoints] = useState<any[]>([]);
  const [attachOpen, setAttachOpen] = useState<boolean>(false);
  const [attachedHyp, setAttachedHyp] = useState<any>(null);
  const [attachedEp, setAttachedEp] = useState<any>(null);

  const chatScrollRef = useRef<HTMLDivElement>(null);
  const abortRef = useRef<AbortController | null>(null);

  const loadSessionMessages = async (sessionId: number) => {
    try {
      const rows = await api.getChat(pid, sessionId, 150);
      setMessages(
        (rows || []).map((r: any) => {
          const parsed = parsePersistedMessage(r.content || "");
          return {
            id: `db-${r.id}`,
            role: r.role === "user" ? "user" : "assistant",
            content: parsed.content,
            thinking: parsed.thinking,
            tools: parsed.tools.length > 0 ? parsed.tools : undefined,
          };
        })
      );
    } catch {
      setMessages([]);
    }
  };

  const refreshSessions = async (selectId?: number) => {
    try {
      const res = await api.listChatSessions(pid);
      const list = res.items || [];
      setSessions(list);
      const targetId = selectId ?? activeSessionId;
      if (targetId && list.some((s: any) => s.id === targetId)) {
        setActiveSessionId(targetId);
        await loadSessionMessages(targetId);
      } else if (list.length > 0) {
        setActiveSessionId(list[0].id);
        await loadSessionMessages(list[0].id);
      } else {
        setActiveSessionId(null);
        setMessages([]);
      }
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    let active = true;
    setEvents([]);
    setSelectedExchange(null);
    setActiveSessionId(null);
    setMessages([]);

    refreshSessions();

    Promise.all([
      api.hypotheses(pid).catch(() => []),
      api.endpoints(pid).catch(() => []),
    ]).then(([hyps, eps]) => {
      if (!active) return;
      setHypotheses(hyps || []);
      setEndpoints(eps || []);
      const sp = new URLSearchParams(window.location.search);
      const hid = Number(sp.get("hypothesis") || 0);
      const eid = Number(sp.get("endpoint") || 0);
      if (hid) {
        const found = (hyps || []).find((h: any) => h.id === hid);
        if (found) setAttachedHyp(found);
      }
      if (eid) {
        const foundEp = (eps || []).find((e: any) => e.id === eid);
        if (foundEp) setAttachedEp(foundEp);
      }
    });

    api.getAgentMode(pid)
      .then((res) => {
        if (active && (res.mode === "autonomous" || res.mode === "supervised")) {
          setAgentMode(res.mode);
          try { localStorage.setItem(`hackbot_agent_mode_${pid}`, res.mode); } catch {}
        }
      })
      .catch(() => {});

    api.agentStatus(pid)
      .then((st) => {
        if (active && st) {
          setStatus(st.status || "idle");
          if (st.mode === "autonomous" || st.mode === "supervised") {
            setAgentMode(st.mode);
            try { localStorage.setItem(`hackbot_agent_mode_${pid}`, st.mode); } catch {}
          }
          if (st.pending_approval && st.mode !== "autonomous") setPendingApproval(st.pending_approval);
        }
      })
      .catch(() => {});

    api.scopeStatus(pid)
      .then((s) => {
        if (active) setScopeConfirmed(s?.scope_confirmed ?? true);
      })
      .catch(() => {});

    const es = new EventSource(api.agentStreamUrl(pid));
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
      } catch {
        // ignore
      }
    };
    es.onmessage = handleEvent;
    [
      "thought", "http_exchange", "approval_required", "approval_resolved",
      "status_change", "hypothesis", "log", "mcp_tool_call", "recon_stage",
      "recon_done", "operator_instruction", "attack_chain",
    ].forEach((ev) => es.addEventListener(ev, handleEvent as EventListener));

    return () => {
      active = false;
      es.close();
    };
  }, [pid]);

  useEffect(() => {
    if (chatScrollRef.current) {
      chatScrollRef.current.scrollTop = chatScrollRef.current.scrollHeight;
    }
  }, [messages, streaming]);

  const handleNewChat = async () => {
    if (streaming) return;
    const tempId = -Date.now();
    const optimistic = { id: tempId, title: "New chat", message_count: 0, preview: "" };
    setSessions((prev) => [optimistic, ...prev]);
    setActiveSessionId(tempId);
    setMessages([]);
    setInput("");
    try {
      const created = await api.createChatSession(pid, "New chat");
      setSessions((prev) => prev.map((s) => (s.id === tempId ? created : s)));
      setActiveSessionId((curr) => (curr === tempId ? created.id : curr));
    } catch {
      setSessions((prev) => prev.filter((s) => s.id !== tempId));
      setActiveSessionId((curr) => (curr === tempId ? null : curr));
    }
  };

  const handleSelectSession = async (sid: number) => {
    if (streaming || sid === activeSessionId) return;
    setActiveSessionId(sid);
    if (sid < 0) {
      setMessages([]);
      return;
    }
    await loadSessionMessages(sid);
  };

  const handleDeleteSession = async (e: any, sid: number) => {
    e.preventDefault();
    e.stopPropagation();
    const prevSessions = sessions;
    const remaining = prevSessions.filter((s) => s.id !== sid);
    setSessions(remaining);
    if (activeSessionId === sid) {
      if (remaining.length > 0) {
        const nextId = remaining[0].id;
        setActiveSessionId(nextId);
        if (nextId > 0) {
          loadSessionMessages(nextId);
        } else {
          setMessages([]);
        }
      } else {
        setActiveSessionId(null);
        setMessages([]);
      }
    }
    if (sid < 0) return;
    try {
      await api.deleteChatSession(pid, sid);
    } catch {
      // Revert if backend delete failed
      await refreshSessions();
    }
  };

  const isRetryableErrorMsg = (msg: string): boolean => {
    const low = (msg || "").toLowerCase();
    return !["http 401", "http 403", "http 400", "not configured", "missing api key"].some((t) => low.includes(t));
  };

  const sendChatMessage = async (overrideText?: string, isRetryPayload?: any, autoReplayAttempt = 0) => {
    const text = (isRetryPayload?.message ?? overrideText ?? input).trim();
    if (!text || (streaming && autoReplayAttempt === 0 && !isRetryPayload)) return;

    const payload = isRetryPayload || {
      message: text,
      session_id: activeSessionId && activeSessionId > 0 ? activeSessionId : null,
      hypothesis_id: attachedHyp?.id ?? null,
      endpoint_id: attachedEp?.id ?? null,
      action: attachedHyp && /verify|retest|prove/i.test(text) ? "verify" : "chat",
      retry: false,
    };

    const attachedTags = [
      attachedHyp ? `Hypothesis #${attachedHyp.id}: ${attachedHyp.title}` : "",
      attachedEp ? `Endpoint #${attachedEp.id}: ${attachedEp.method} ${attachedEp.path_template}` : "",
    ].filter(Boolean).join(" · ");

    const assistantId = `ast-${Date.now()}`;
    if (!isRetryPayload) {
      setMessages((prev) => [
        ...prev,
        { id: `usr-${Date.now()}`, role: "user", content: text, attachedLabel: attachedTags || undefined },
        { id: assistantId, role: "assistant", content: "", streaming: true, tools: [], requestPayload: { ...payload, retry: true } },
      ]);
      setInput("");
      setAttachedHyp(null);
      setAttachedEp(null);
    } else {
      setMessages((prev) => [
        ...prev.slice(0, -1),
        { id: assistantId, role: "assistant", content: "", streaming: true, tools: [], requestPayload: payload },
      ]);
    }

    setStreaming(true);
    const controller = new AbortController();
    abortRef.current = controller;
    let resolvedSessionId = payload.session_id ?? activeSessionId;
    let streamErr: { message: string; retryable: boolean } | null = null;
    let scheduledAutoReplay = false;

    try {
      const resp = await fetch(api.chatStreamUrl(pid), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
        signal: controller.signal,
      });
      if (!resp.ok || !resp.body) {
        throw new Error(`HTTP ${resp.status}: ${await resp.text()}`);
      }

      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buf = "";

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true }).replace(/\r\n/g, "\n");
        const frames = buf.split("\n\n");
        buf = frames.pop() || "";

        for (const frame of frames) {
          let evName = "message";
          let dataLine = "";
          for (const line of frame.split("\n")) {
            if (line.startsWith("event:")) evName = line.slice(6).trim();
            else if (line.startsWith("data:")) dataLine += line.slice(5).trim();
          }
          if (!dataLine) continue;
          let obj: any;
          try { obj = JSON.parse(dataLine); } catch { continue; }

          if (evName === "session") {
            if (obj.session_id) {
              resolvedSessionId = obj.session_id;
              setActiveSessionId(obj.session_id);
              api.listChatSessions(pid).then((r) => setSessions(r.items || [])).catch(() => {});
            }
          } else if (evName === "thinking") {
            setMessages((prev) =>
              prev.map((m) =>
                m.id === assistantId
                  ? { ...m, thinking: (m.thinking || "") + (obj.text || ""), isThinking: true, retryStatus: undefined }
                  : m
              )
            );
          } else if (evName === "delta") {
            setMessages((prev) =>
              prev.map((m) =>
                m.id === assistantId
                  ? { ...m, content: m.content + (obj.text || ""), isThinking: false, retryStatus: undefined }
                  : m
              )
            );
          } else if (evName === "tool_call") {
            setMessages((prev) =>
              prev.map((m) =>
                m.id === assistantId
                  ? { ...m, tools: [...(m.tools || []), { id: obj.id, tool: obj.tool, target: obj.target, status: "running" }] }
                  : m
              )
            );
          } else if (evName === "tool_result") {
            setMessages((prev) =>
              prev.map((m) =>
                m.id === assistantId
                  ? {
                      ...m,
                      tools: (m.tools || []).map((tc) =>
                        tc.id === obj.id ? { ...tc, status: obj.status === "ok" ? "ok" : "error", summary: obj.summary, detail: obj.detail } : tc
                      ),
                    }
                  : m
              )
            );
          } else if (evName === "retry") {
            setMessages((prev) =>
              prev.map((m) =>
                m.id === assistantId
                  ? { ...m, retryStatus: `Retrying (${obj.attempt}/${obj.max_attempts}): ${obj.reason}` }
                  : m
              )
            );
          } else if (evName === "error") {
            if (obj.session_id) resolvedSessionId = obj.session_id;
            const errMsg = obj.error || "Stream failed";
            const canRetry = obj.retryable !== false && isRetryableErrorMsg(errMsg);
            streamErr = { message: errMsg, retryable: canRetry };
            setMessages((prev) =>
              prev.map((m) =>
                m.id === assistantId ? { ...m, streaming: false, isThinking: false, error: errMsg } : m
              )
            );
          } else if (evName === "done") {
            if (obj.session_id) resolvedSessionId = obj.session_id;
            setMessages((prev) =>
              prev.map((m) =>
                m.id === assistantId
                  ? {
                      ...m,
                      streaming: false,
                      isThinking: false,
                      meta: { provider: obj.provider, model: obj.model, latency_ms: obj.latency_ms },
                    }
                  : m
              )
            );
          }
        }
      }
      setMessages((prev) => prev.map((m) => (m.id === assistantId ? { ...m, streaming: false, isThinking: false } : m)));
      // Refresh session list so title & message count stay synced
      api.listChatSessions(pid).then((r) => {
        setSessions(r.items || []);
        if (resolvedSessionId) setActiveSessionId(resolvedSessionId);
      }).catch(() => {});

      const maxAutoReplays = agentMode === "autonomous" ? 3 : 1;
      if (streamErr && streamErr.retryable && autoReplayAttempt < maxAutoReplays && !controller.signal.aborted) {
        const nextAttempt = autoReplayAttempt + 1;
        const delayMs = Math.min(8000, 2000 * nextAttempt);
        scheduledAutoReplay = true;
        setMessages((prev) =>
          prev.map((m) =>
            m.id === assistantId
              ? { ...m, streaming: true, error: undefined, retryStatus: `Auto-replaying after error (${nextAttempt}/${maxAutoReplays})…` }
              : m
          )
        );
        await new Promise((res) => setTimeout(res, delayMs));
        if (!controller.signal.aborted) {
          await sendChatMessage(undefined, { ...payload, retry: true, session_id: resolvedSessionId ?? payload.session_id }, nextAttempt);
          return;
        }
      }
    } catch (ex: any) {
      if (ex?.name === "AbortError") {
        setMessages((prev) =>
          prev.map((m) => (m.id === assistantId ? { ...m, streaming: false, isThinking: false, content: m.content + "\n\n*[Stopped by operator]*" } : m))
        );
      } else {
        const errMsg = ex?.message || String(ex);
        const maxAutoReplays = agentMode === "autonomous" ? 3 : 1;
        if (isRetryableErrorMsg(errMsg) && autoReplayAttempt < maxAutoReplays && !controller.signal.aborted) {
          const nextAttempt = autoReplayAttempt + 1;
          const delayMs = Math.min(8000, 2000 * nextAttempt);
          scheduledAutoReplay = true;
          setMessages((prev) =>
            prev.map((m) =>
              m.id === assistantId
                ? { ...m, streaming: true, error: undefined, retryStatus: `Connection lost — auto-replaying (${nextAttempt}/${maxAutoReplays})…` }
                : m
            )
          );
          await new Promise((res) => setTimeout(res, delayMs));
          if (!controller.signal.aborted) {
            await sendChatMessage(undefined, { ...payload, retry: true, session_id: resolvedSessionId ?? payload.session_id }, nextAttempt);
            return;
          }
        }
        setMessages((prev) =>
          prev.map((m) =>
            m.id === assistantId ? { ...m, streaming: false, isThinking: false, error: errMsg } : m
          )
        );
      }
    } finally {
      if (!scheduledAutoReplay) {
        setStreaming(false);
        abortRef.current = null;
      }
    }
  };

  const handleControl = async (action: "pause" | "resume" | "stop") => {
    try {
      setBusyAction(true);
      const res = await api.controlAgent(pid, action);
      setStatus(res.status || action);
    } finally {
      setBusyAction(false);
    }
  };

  const handleLaunch = async () => {
    try {
      setBusyAction(true);
      const res = await api.launchAgent(pid, { max_steps: 20, mode: agentMode });
      setStatus(res.status || "starting");
      setShowInspector(true);
    } catch (e: any) {
      alert(`Failed to launch agent: ${e?.message || e}`);
    } finally {
      setBusyAction(false);
    }
  };

  const handleApproval = async (approved: boolean) => {
    if (!pendingApproval) return;
    try {
      setBusyAction(true);
      await api.approveAgent(pid, pendingApproval.id, approved, rationale || (approved ? "Approved" : "Denied"));
      setPendingApproval(null);
      setRationale("");
    } finally {
      setBusyAction(false);
    }
  };

  const handleConfirmScope = async () => {
    try {
      setBusyAction(true);
      await api.confirmScope(pid);
      setScopeConfirmed(true);
    } finally {
      setBusyAction(false);
    }
  };

  const isRunning = ["starting", "recon", "analyzing", "testing", "running", "waiting_approval"].includes(status);
  const httpExchanges = events.filter((e) => e.type === "http_exchange").slice(-40).reverse();
  const thoughts = events.filter((e) => e.type === "thought").slice(-30).reverse();
  const activeSessionObj = sessions.find((s) => s.id === activeSessionId);

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100%", minHeight: 0, overflow: "hidden" }}>
      {/* Compact Antigravity-style Top Bar */}
      <div
        className="toolbar"
        style={{
          borderRadius: 0,
          borderTop: "none",
          borderLeft: "none",
          borderRight: "none",
          padding: "8px 16px",
          flexShrink: 0,
        }}
      >
        <div className="toolbar-group">
          <button
            type="button"
            className={`small ${showHistory ? "cyan" : "ghost"}`}
            onClick={() => setShowHistory((v) => !v)}
            title="Toggle chat history"
          >
            <PanelLeft size={14} /> Chats ({sessions.length})
          </button>
          <button type="button" className="small" onClick={handleNewChat} disabled={streaming}>
            <Plus size={13} /> New chat
          </button>
          <div style={{ width: 1, height: 18, background: "var(--border)" }} />
          <span className="mono small" style={{ fontWeight: 600, color: "var(--text)" }}>
            {activeSessionObj?.title || "New chat"}
          </span>
        </div>

        <div className="toolbar-group">
          <span className={`badge st-${status}`}>
            {isRunning && <span className="pulse-dot" style={{ background: "currentColor" }} />}
            {status.toUpperCase()}
          </span>
          <button
            type="button"
            className={`small ${showAgentControls ? "cyan" : "ghost"}`}
            onClick={() => setShowAgentControls((v) => !v)}
            title="Toggle autonomous agent controls"
          >
            <Zap size={13} /> Agent Run
          </button>
          <button
            type="button"
            className={`small ${showInspector ? "cyan" : "ghost"}`}
            onClick={() => setShowInspector((v) => !v)}
            title="Toggle live activity & HTTP inspector"
          >
            <PanelRight size={14} /> Inspector {events.length > 0 ? `(${events.length})` : ""}
          </button>
        </div>
      </div>

      {/* Collapsible Autonomous Agent Controls Bar */}
      {showAgentControls && (
        <div
          className="toolbar"
          style={{
            borderRadius: 0,
            borderTop: "none",
            borderLeft: "none",
            borderRight: "none",
            padding: "8px 16px",
            background: "var(--bg-panel)",
            flexShrink: 0,
          }}
        >
          <div className="toolbar-group">
            <span className="tac-label">Autonomous Mode</span>
            <button type="button" className={`chip${agentMode === "supervised" ? " active" : ""}`} onClick={() => updateAgentMode("supervised")}>
              Supervised
            </button>
            <button type="button" className={`chip${agentMode === "autonomous" ? " active" : ""}`} onClick={() => updateAgentMode("autonomous")}>
              Autonomous
            </button>
          </div>
          <div className="toolbar-group">
            {!scopeConfirmed && agentMode !== "autonomous" && (
              <button type="button" className="small emerald" onClick={handleConfirmScope} disabled={busyAction}>
                <Check size={12} /> Confirm scope
              </button>
            )}
            {status === "paused" ? (
              <button type="button" className="small emerald" onClick={() => handleControl("resume")} disabled={busyAction}>
                <Play size={12} /> Resume
              </button>
            ) : (
              <button type="button" className="small ghost" onClick={() => handleControl("pause")} disabled={busyAction || !isRunning}>
                <Pause size={12} /> Pause
              </button>
            )}
            <button type="button" className="small danger" onClick={() => handleControl("stop")} disabled={busyAction || !isRunning}>
              <Square size={12} /> Stop
            </button>
            <button type="button" className="small primary" onClick={handleLaunch} disabled={busyAction}>
              <Zap size={12} /> {isRunning ? "Re-launch" : "Launch agent"}
            </button>
          </div>
        </div>
      )}

      {pendingApproval && (
        <div className="approval-banner" role="alert" style={{ margin: "10px 16px 0", flexShrink: 0 }}>
          <div className="row" style={{ justifyContent: "space-between" }}>
            <div className="approval-title"><ShieldAlert size={14} /> Authorization required — {pendingApproval.tier}</div>
            <span className="mono xs muted">{pendingApproval.target_url}</span>
          </div>
          <div className="small"><strong>Action:</strong> {pendingApproval.action}</div>
          <div className="row" style={{ gap: 8 }}>
            <input placeholder="Authorization rationale…" value={rationale} onChange={(e) => setRationale(e.target.value)} style={{ flex: 1 }} />
            <button type="button" className="small emerald" onClick={() => handleApproval(true)} disabled={busyAction}><Check size={12} /> Approve</button>
            <button type="button" className="small danger" onClick={() => handleApproval(false)} disabled={busyAction}><X size={12} /> Deny</button>
          </div>
        </div>
      )}

      {/* Main Flex Body: [Optional History Drawer] + [Full-Width Main Chat] + [Optional Inspector Drawer] */}
      <div style={{ flex: 1, minHeight: 0, display: "flex", overflow: "hidden" }}>
        {/* Left Toggleable Chat History Drawer */}
        {showHistory && (
          <aside
            style={{
              width: 260,
              minWidth: 260,
              borderRight: "1px solid var(--border)",
              background: "var(--bg-base)",
              display: "flex",
              flexDirection: "column",
              minHeight: 0,
            }}
          >
            <div style={{ padding: "10px 12px", borderBottom: "1px solid var(--border)", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <span className="tac-label">Conversations</span>
              <button type="button" className="ghost small" onClick={handleNewChat} disabled={streaming}>
                <Plus size={12} />
              </button>
            </div>
            <div style={{ flex: 1, overflowY: "auto", padding: 6, display: "flex", flexDirection: "column", gap: 2 }}>
              {sessions.length === 0 ? (
                <div className="empty" style={{ border: "none", padding: 16 }}>No saved chats yet.</div>
              ) : (
                sessions.map((cs) => {
                  const isActive = cs.id === activeSessionId;
                  return (
                    <div
                      key={cs.id}
                      onClick={() => handleSelectSession(cs.id)}
                      className={`list-row${isActive ? " selected" : ""}`}
                      style={{
                        padding: "8px 10px",
                        borderRadius: "var(--radius-md)",
                        borderBottom: "none",
                        gap: 8,
                      }}
                    >
                      <MessageSquare size={13} style={{ color: isActive ? "var(--crimson)" : "var(--muted)", flexShrink: 0 }} />
                      <div style={{ minWidth: 0, flex: 1 }}>
                        <div style={{ fontSize: 12, fontWeight: isActive ? 600 : 500, color: "var(--text)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                          {cs.title}
                        </div>
                        <div className="mono xs muted">{cs.message_count || 0} msgs</div>
                      </div>
                      <button
                        type="button"
                        className="ghost small"
                        style={{ padding: 3, minHeight: 20 }}
                        title="Delete chat"
                        onClick={(e) => handleDeleteSession(e, cs.id)}
                      >
                        <Trash2 size={11} />
                      </button>
                    </div>
                  );
                })
              )}
            </div>
          </aside>
        )}

        {/* Main Antigravity-Style Full-Screen Chat Canvas */}
        <div style={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column", minHeight: 0, background: "var(--bg-void)" }}>
          <div ref={chatScrollRef} style={{ flex: 1, minHeight: 0, overflowY: "auto", padding: "22px 24px" }}>
            <div style={{ maxWidth: 860, margin: "0 auto", display: "flex", flexDirection: "column", gap: 18, minHeight: "100%" }}>
              {messages.length === 0 ? (
                <div style={{ margin: "auto", textAlign: "center", maxWidth: 520, display: "flex", flexDirection: "column", gap: 14, alignItems: "center" }}>
                  <div
                    style={{
                      width: 44,
                      height: 44,
                      borderRadius: 10,
                      background: "var(--crimson-glow)",
                      border: "1px solid var(--border-crimson)",
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "center",
                      color: "var(--crimson)",
                    }}
                  >
                    <Bot size={22} />
                  </div>
                  <div style={{ fontWeight: 700, fontSize: 18 }}>HackBot Security Assistant</div>
                  <div className="small dim" style={{ lineHeight: 1.55 }}>
                    Ask about your target's attack surface, attach a hypothesis or endpoint to verify Proof-of-Exploit, or start an autonomous hunt.
                  </div>
                  <div className="row" style={{ justifyContent: "center", gap: 8, marginTop: 4 }}>
                    {[
                      "Summarize the attack surface & top risks",
                      "Which endpoints are highest priority for IDOR?",
                      "Check coverage gaps and suggest next tests",
                    ].map((q) => (
                      <button key={q} type="button" className="chip" onClick={() => sendChatMessage(q)}>
                        {q}
                      </button>
                    ))}
                  </div>
                </div>
              ) : (
                messages.map((m) => (
                  <div key={m.id} className={`chat-msg ${m.role}`}>
                    {m.role === "user" ? (
                      <>
                        {m.attachedLabel && (
                          <div className="attach-chip" style={{ alignSelf: "flex-start", marginBottom: 4 }}>
                            <Paperclip size={11} /> {m.attachedLabel}
                          </div>
                        )}
                        <div style={{ fontSize: 13.5, lineHeight: 1.55, whiteSpace: "pre-wrap" }}>{m.content}</div>
                      </>
                    ) : (
                      <>
                        {m.tools && m.tools.length > 0 && (
                          <div className="stack" style={{ gap: 6, marginBottom: 6 }}>
                            {m.tools.map((tc) => (
                              <div key={tc.id} className="chat-tool-card">
                                <div className="row" style={{ justifyContent: "space-between" }}>
                                  <span className="mono xs" style={{ fontWeight: 600 }}>
                                    {tc.status === "ok" ? (
                                      <CheckCircle2 size={12} style={{ color: "var(--emerald)", verticalAlign: "middle", marginRight: 5 }} />
                                    ) : tc.status === "error" ? (
                                      <AlertTriangle size={12} style={{ color: "var(--crimson)", verticalAlign: "middle", marginRight: 5 }} />
                                    ) : (
                                      <RotateCw size={12} style={{ color: "var(--cyan)", verticalAlign: "middle", marginRight: 5 }} />
                                    )}
                                    {tc.tool} — {tc.target}
                                  </span>
                                  <span className="badge">{tc.status}</span>
                                </div>
                                {tc.summary && <div className="mono xs dim" style={{ marginTop: 4 }}>{tc.summary}</div>}
                              </div>
                            ))}
                          </div>
                        )}

                        {m.retryStatus && (
                          <div className="mono xs" style={{ color: "var(--amber)" }}>
                            <RotateCw size={11} style={{ verticalAlign: "middle", marginRight: 4 }} />
                            {m.retryStatus}
                          </div>
                        )}

                        <ChatMessageBody
                          content={m.content}
                          thinking={m.thinking}
                          isThinking={m.isThinking}
                          streaming={m.streaming && !m.error}
                          meta={m.meta}
                        />

                        {m.error && (
                          <div className="alert err row" style={{ justifyContent: "space-between" }}>
                            <span className="mono xs">{m.error}</span>
                            {m.requestPayload && (
                              <button
                                type="button"
                                className="small primary"
                                onClick={() => sendChatMessage(undefined, m.requestPayload)}
                              >
                                <RotateCw size={11} /> Retry
                              </button>
                            )}
                          </div>
                        )}
                      </>
                    )}
                  </div>
                ))
              )}
            </div>
          </div>

          {/* Centered Composer */}
          <div style={{ borderTop: "1px solid var(--border)", background: "var(--bg-base)", padding: "12px 24px" }}>
            <div style={{ maxWidth: 860, margin: "0 auto", display: "flex", flexDirection: "column", gap: 8 }}>
              {(attachedHyp || attachedEp) && (
                <div className="row" style={{ gap: 6 }}>
                  {attachedHyp && (
                    <span className="attach-chip">
                      Hypothesis #{attachedHyp.id}: {attachedHyp.title.slice(0, 48)}
                      <button type="button" className="ghost small" style={{ padding: 0, minHeight: 0, border: "none" }} onClick={() => setAttachedHyp(null)}>
                        <X size={11} />
                      </button>
                    </span>
                  )}
                  {attachedEp && (
                    <span className="attach-chip">
                      {attachedEp.method} {attachedEp.path_template}
                      <button type="button" className="ghost small" style={{ padding: 0, minHeight: 0, border: "none" }} onClick={() => setAttachedEp(null)}>
                        <X size={11} />
                      </button>
                    </span>
                  )}
                </div>
              )}

              {attachOpen && (
                <div className="tac-panel" style={{ padding: 10, maxHeight: 170, overflowY: "auto" }}>
                  <div className="row" style={{ justifyContent: "space-between", marginBottom: 6 }}>
                    <span className="tac-label">Attach Finding / Hypothesis or Endpoint</span>
                    <button type="button" className="ghost small" onClick={() => setAttachOpen(false)}><X size={11} /></button>
                  </div>
                  <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                    {hypotheses.slice(0, 12).map((h) => (
                      <button
                        key={`h-${h.id}`}
                        type="button"
                        className="chip"
                        onClick={() => { setAttachedHyp(h); setAttachOpen(false); }}
                      >
                        #{h.id} {h.title.slice(0, 36)}
                      </button>
                    ))}
                    {endpoints.slice(0, 10).map((ep) => (
                      <button
                        key={`e-${ep.id}`}
                        type="button"
                        className="chip"
                        onClick={() => { setAttachedEp(ep); setAttachOpen(false); }}
                      >
                        {ep.method} {ep.path_template}
                      </button>
                    ))}
                  </div>
                </div>
              )}

              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  sendChatMessage();
                }}
                className="row"
                style={{ gap: 8 }}
              >
                <button
                  type="button"
                  className="small ghost"
                  title="Attach hypothesis or endpoint"
                  onClick={() => setAttachOpen((v) => !v)}
                >
                  <Paperclip size={13} /> Attach
                </button>
                <input
                  type="text"
                  value={input}
                  onChange={(e) => setInput(e.target.value)}
                  placeholder={attachedHyp ? `Ask to verify or investigate Hypothesis #${attachedHyp.id}…` : "Ask HackBot anything, or attach a finding to verify…"}
                  style={{ flex: 1, minHeight: 36, fontSize: 13 }}
                  disabled={streaming}
                />
                {streaming ? (
                  <button type="button" className="danger" onClick={() => abortRef.current?.abort()}>
                    <Square size={12} /> Stop
                  </button>
                ) : (
                  <button type="submit" className="primary" disabled={!input.trim()}>
                    <Send size={13} /> Send
                  </button>
                )}
              </form>
            </div>
          </div>
        </div>

        {/* Right Toggleable Inspector Drawer */}
        {showInspector && (
          <aside
            style={{
              width: 360,
              minWidth: 320,
              borderLeft: "1px solid var(--border)",
              background: "var(--bg-panel)",
              display: "flex",
              flexDirection: "column",
              minHeight: 0,
            }}
          >
            <div style={{ padding: "6px 8px", borderBottom: "1px solid var(--border)", background: "var(--bg-base)", display: "flex", alignItems: "center", justifyContent: "space-between", gap: 4 }}>
              <div className="row" style={{ gap: 4 }}>
                <button type="button" className={`page-tab${rightTab === "activity" ? " active" : ""}`} onClick={() => setRightTab("activity")}>
                  <Terminal size={12} /> Activity
                </button>
                <button type="button" className={`page-tab${rightTab === "network" ? " active" : ""}`} onClick={() => setRightTab("network")}>
                  <Network size={12} /> HTTP ({httpExchanges.length})
                </button>
                <button type="button" className={`page-tab${rightTab === "reasoning" ? " active" : ""}`} onClick={() => setRightTab("reasoning")}>
                  <Brain size={12} /> Steps
                </button>
              </div>
              <button type="button" className="ghost small" onClick={() => setShowInspector(false)} title="Close inspector">
                <X size={13} />
              </button>
            </div>

            <div style={{ flex: 1, minHeight: 0, overflowY: "auto", padding: 12 }}>
              {rightTab === "activity" && (
                events.length === 0 ? (
                  <div className="empty">No autonomous run activity yet. Toggle Agent Run to launch a sweep.</div>
                ) : (
                  <div className="stack" style={{ gap: 4 }}>
                    {events.slice(-60).reverse().map((evt, idx) => (
                      <div key={evt.id || idx} className="term-line">
                        <span className="term-time">{evt.timestamp?.split("T")[1]?.slice(0, 8) || ""}</span>
                        <span className={`term-tag ${evt.type}`}>[{evt.type}]</span>
                        <span className="mono xs dim" style={{ overflow: "hidden", textOverflow: "ellipsis" }}>
                          {evt.data?.url || evt.data?.title || evt.data?.thought || evt.data?.msg || evt.data?.status || JSON.stringify(evt.data)}
                        </span>
                      </div>
                    ))}
                  </div>
                )
              )}

              {rightTab === "network" && (
                httpExchanges.length === 0 ? (
                  <div className="empty">No HTTP requests captured in this session.</div>
                ) : (
                  <div className="stack" style={{ gap: 6 }}>
                    {httpExchanges.map((ex, idx) => (
                      <div
                        key={ex.id || idx}
                        onClick={() => setSelectedExchange(ex.data)}
                        className="list-row"
                        style={{ padding: "6px 8px", border: "1px solid var(--border)", borderRadius: 4 }}
                      >
                        <div className="row" style={{ gap: 6, minWidth: 0, flex: 1 }}>
                          <span className={`badge method ${(ex.data?.method || "GET").toLowerCase()}`}>{ex.data?.method}</span>
                          <span className="mono xs" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{ex.data?.url}</span>
                        </div>
                        <span className={`badge ${ex.data?.status_code < 400 ? "allowed" : "risk-high"}`}>{ex.data?.status_code}</span>
                      </div>
                    ))}
                    {selectedExchange && (
                      <pre className="dump" style={{ maxHeight: 220, margin: 0 }}>{JSON.stringify(selectedExchange, null, 2)}</pre>
                    )}
                  </div>
                )
              )}

              {rightTab === "reasoning" && (
                thoughts.length === 0 ? (
                  <div className="empty">No autonomous reasoning steps recorded yet.</div>
                ) : (
                  <div className="stack" style={{ gap: 6 }}>
                    {thoughts.map((t, idx) => (
                      <div key={t.id || idx} style={{ padding: "8px 10px", background: "var(--bg-void)", border: "1px solid var(--border)", borderLeft: "2px solid var(--crimson)", borderRadius: 4 }}>
                        <div className="small">{t.data?.thought}</div>
                      </div>
                    ))}
                  </div>
                )
              )}
            </div>
          </aside>
        )}
      </div>
    </div>
  );
}
