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
} from "lucide-react";
import { api } from "../api/client";
import { ChatMessageBody } from "../components/ChatMessageBody";
import { PageHeader } from "../components/PageHeader";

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

function splitPersistedThinking(raw: string): { thinking: string; content: string } {
  const m = (raw || "").match(/^<!--THINKING-->([\s\S]*?)<!--\/THINKING-->\s*/);
  if (!m) return { thinking: "", content: raw || "" };
  return { thinking: m[1].trim(), content: raw.slice(m[0].length) };
}

export function LiveAgentRoom({ pid }: { pid: number }) {
  const [rightTab, setRightTab] = useState<"activity" | "network" | "reasoning">("activity");
  const [events, setEvents] = useState<LogEvent[]>([]);
  const [status, setStatus] = useState<string>("idle");
  const [pendingApproval, setPendingApproval] = useState<any>(null);
  const [rationale, setRationale] = useState<string>("");
  const [busyAction, setBusyAction] = useState<boolean>(false);
  const [selectedExchange, setSelectedExchange] = useState<any>(null);
  const [scopeConfirmed, setScopeConfirmed] = useState<boolean>(true);
  const [agentMode, setAgentMode] = useState<"supervised" | "autonomous">("supervised");

  // Interactive Chat State
  const [messages, setMessages] = useState<ChatItem[]>([]);
  const [input, setInput] = useState<string>("");
  const [streaming, setStreaming] = useState<boolean>(false);
  const [hypotheses, setHypotheses] = useState<any[]>([]);
  const [endpoints, setEndpoints] = useState<any[]>([]);
  const [attachOpen, setAttachOpen] = useState<boolean>(false);
  const [attachedHyp, setAttachedHyp] = useState<any>(null);
  const [attachedEp, setAttachedEp] = useState<any>(null);

  const chatScrollRef = useRef<HTMLDivElement>(null);
  const abortRef = useRef<AbortController | null>(null);

  // Load chat history, hypotheses, endpoints, and URL attachment params
  useEffect(() => {
    let active = true;
    setEvents([]);
    setSelectedExchange(null);

    api.getChat(pid, 60)
      .then((rows) => {
        if (!active || !Array.isArray(rows)) return;
        setMessages(
          rows.map((r: any) => {
            const parsed = splitPersistedThinking(r.content || "");
            return {
              id: `db-${r.id}`,
              role: r.role === "user" ? "user" : "assistant",
              content: parsed.content,
              thinking: parsed.thinking,
            };
          })
        );
      })
      .catch(() => {});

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

  const sendChatMessage = async (overrideText?: string, isRetryPayload?: any) => {
    const text = (isRetryPayload?.message ?? overrideText ?? input).trim();
    if (!text || streaming) return;

    const payload = isRetryPayload || {
      message: text,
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
        buf += decoder.decode(value, { stream: true });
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

          if (evName === "thinking") {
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
            setMessages((prev) =>
              prev.map((m) =>
                m.id === assistantId ? { ...m, streaming: false, error: obj.error || "Stream failed" } : m
              )
            );
          } else if (evName === "done") {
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
      setMessages((prev) => prev.map((m) => (m.id === assistantId ? { ...m, streaming: false } : m)));
    } catch (ex: any) {
      if (ex?.name === "AbortError") {
        setMessages((prev) =>
          prev.map((m) => (m.id === assistantId ? { ...m, streaming: false, content: m.content + "\n\n*[Stopped by operator]*" } : m))
        );
      } else {
        setMessages((prev) =>
          prev.map((m) =>
            m.id === assistantId ? { ...m, streaming: false, error: ex?.message || String(ex) } : m
          )
        );
      }
    } finally {
      setStreaming(false);
      abortRef.current = null;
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

  return (
    <div className="page" style={{ height: "100%", paddingBottom: 16 }}>
      <PageHeader
        eyebrow="Operations"
        title="Agent Chat & Mission Control"
        subtitle="Interactive security assistant with live streaming, finding/endpoint context attachment, and autonomous run controls."
        actions={
          <>
            <span className={`badge st-${status}`}>
              {isRunning && <span className="pulse-dot" style={{ background: "currentColor" }} />}
              {status.toUpperCase()}
            </span>
            <div className="row" style={{ gap: 2, padding: 2, background: "var(--bg-base)", border: "1px solid var(--border)", borderRadius: "var(--radius-md)" }}>
              <button type="button" className={`chip${agentMode === "supervised" ? " active" : ""}`} style={{ border: "none" }} onClick={() => setAgentMode("supervised")}>
                Supervised
              </button>
              <button type="button" className={`chip${agentMode === "autonomous" ? " active" : ""}`} style={{ border: "none" }} onClick={() => setAgentMode("autonomous")}>
                Autonomous
              </button>
            </div>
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
          </>
        }
      />

      {!scopeConfirmed && (
        <div className="approval-banner" role="alert">
          <div className="row" style={{ justifyContent: "space-between", alignItems: "center" }}>
            <div>
              <div className="approval-title"><ShieldAlert size={14} /> Scope not confirmed</div>
              <div className="xs dim">Review the scope rules, then confirm before launching autonomous scans.</div>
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

      <div style={{ flex: 1, minHeight: 0, display: "grid", gridTemplateColumns: "minmax(0, 1.55fr) minmax(300px, 0.95fr)", gap: 12 }}>
        {/* Left: Cursor / Claude Code Style Chat */}
        <div className="chat-shell">
          <div className="toolbar" style={{ borderRadius: 0, borderLeft: "none", borderRight: "none", borderTop: "none" }}>
            <div className="row" style={{ gap: 8 }}>
              <Bot size={14} style={{ color: "var(--crimson)" }} />
              <span className="section-title" style={{ fontSize: 12.5 }}>HackBot Assistant</span>
              <span className="mono xs muted">Project #{pid}</span>
            </div>
            <button
              type="button"
              className="ghost small"
              title="Clear chat history"
              onClick={async () => {
                await api.clearChat(pid);
                setMessages([]);
              }}
            >
              <Trash2 size={12} /> Clear
            </button>
          </div>

          <div ref={chatScrollRef} className="chat-thread">
            {messages.length === 0 ? (
              <div style={{ margin: "auto", textAlign: "center", maxWidth: 460, display: "flex", flexDirection: "column", gap: 12, alignItems: "center" }}>
                <Bot size={26} style={{ color: "var(--crimson)", opacity: 0.85 }} />
                <div style={{ fontWeight: 600, fontSize: 14 }}>Ask HackBot to analyze, verify, or test</div>
                <div className="xs muted">
                  Attach a hypothesis or endpoint below to verify Proof-of-Exploit, inspect recon findings, or plan your next test.
                </div>
                <div className="row" style={{ justifyContent: "center", gap: 6, marginTop: 4 }}>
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
                      <div style={{ fontSize: 13, lineHeight: 1.5, whiteSpace: "pre-wrap" }}>{m.content}</div>
                    </>
                  ) : (
                    <>
                      {m.tools && m.tools.length > 0 && (
                        <div className="stack" style={{ gap: 6, marginBottom: 4 }}>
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

          <div className="chat-composer">
            {(attachedHyp || attachedEp) && (
              <div className="row" style={{ gap: 6 }}>
                {attachedHyp && (
                  <span className="attach-chip">
                    Hypothesis #{attachedHyp.id}: {attachedHyp.title.slice(0, 42)}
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
                  {hypotheses.slice(0, 10).map((h) => (
                    <button
                      key={`h-${h.id}`}
                      type="button"
                      className="chip"
                      onClick={() => { setAttachedHyp(h); setAttachOpen(false); }}
                    >
                      #{h.id} {h.title.slice(0, 32)}
                    </button>
                  ))}
                  {endpoints.slice(0, 8).map((ep) => (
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
                style={{ flex: 1 }}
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

        {/* Right: Autonomous Activity, HTTP Traffic & Reasoning Dock */}
        <div className="tac-panel" style={{ padding: 0, display: "flex", flexDirection: "column", minHeight: 0, overflow: "hidden" }}>
          <div style={{ padding: "6px 8px", borderBottom: "1px solid var(--border)", background: "var(--bg-base)", display: "flex", alignItems: "center", gap: 4 }}>
            <button type="button" className={`page-tab${rightTab === "activity" ? " active" : ""}`} onClick={() => setRightTab("activity")}>
              <Terminal size={12} /> Activity ({events.length})
            </button>
            <button type="button" className={`page-tab${rightTab === "network" ? " active" : ""}`} onClick={() => setRightTab("network")}>
              <Network size={12} /> HTTP ({httpExchanges.length})
            </button>
            <button type="button" className={`page-tab${rightTab === "reasoning" ? " active" : ""}`} onClick={() => setRightTab("reasoning")}>
              <Brain size={12} /> Thoughts ({thoughts.length})
            </button>
          </div>

          <div style={{ flex: 1, minHeight: 0, overflowY: "auto", padding: 12 }}>
            {rightTab === "activity" && (
              events.length === 0 ? (
                <div className="empty">No autonomous run activity yet. Click Launch agent above to run an autonomous sweep.</div>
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
        </div>
      </div>
    </div>
  );
}
