export const API = (import.meta.env.VITE_API_URL as string) || "http://localhost:8000";

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await fetch(`${API}${path}`, {
    headers: { "Content-Type": "application/json" },
    ...init,
  });
  if (!r.ok) throw new Error(`${r.status} ${await r.text()}`);
  return r.json() as Promise<T>;
}

export const api = {
  health: () => req<{ ok: boolean }>("/health"),
  projects: () => req<any[]>("/projects"),
  createProject: (name: string, description = "") =>
    req<any>("/projects", { method: "POST", body: JSON.stringify({ name, description }) }),
  deleteProject: (pid: number) =>
    req<{ ok: boolean; deleted: number }>(`/projects/${pid}`, { method: "DELETE" }),
  scopeCheck: (pid: number, url: string) =>
    req<{ decision: string; rule: string }>(`/projects/${pid}/scope-check?url=${encodeURIComponent(url)}`),
  scopeRules: (pid: number) => req<any[]>(`/projects/${pid}/scope-rules`),
  scopeStatus: (pid: number) => req<{ project_id: number; scope_confirmed: boolean; rules: number }>(`/projects/${pid}/scope/status`),
  confirmScope: (pid: number) =>
    req<{ project_id: number; scope_confirmed: boolean; rules: number }>(`/projects/${pid}/scope/confirm`, {
      method: "POST",
      body: JSON.stringify({ confirmed: true }),
    }),
  addScopeRule: (pid: number, pattern: string, rule_type: string) =>
    req<any>(`/projects/${pid}/scope-rules`, { method: "POST", body: JSON.stringify({ pattern, rule_type }) }),
  endpoints: (pid: number, q = "", priority = "") =>
    req<any[]>(`/projects/${pid}/endpoints?q=${encodeURIComponent(q)}${priority ? `&priority=${encodeURIComponent(priority)}` : ""}`),
  assets: (pid: number) => req<any[]>(`/projects/${pid}/assets`),
  parameters: (pid: number) => req<any[]>(`/projects/${pid}/parameters`),
  attention: (pid: number, limit = 15) => req<any>(`/projects/${pid}/attention?limit=${limit}`),
  setEndpointPriority: (pid: number, eid: number, priority: string) =>
    req<any>(`/projects/${pid}/endpoints/${eid}/priority`, { method: "PUT", body: JSON.stringify({ priority }) }),
  context: (pid: number) => req<any>(`/projects/${pid}/context`),
  audit: (pid: number) => req<any[]>(`/projects/${pid}/audit`),
  vulnClasses: () => req<any[]>("/vuln-classes"),
  vulnPlaybook: (vid: number) => req<any>(`/vuln-classes/${vid}/playbook`),
  updateVulnPlaybook: (vid: number, body: object) =>
    req<any>(`/vuln-classes/${vid}/playbook`, { method: "PUT", body: JSON.stringify(body) }),
  resetVulnPlaybook: (vid: number) =>
    req<any>(`/vuln-classes/${vid}/playbook`, { method: "DELETE" }),
  hypotheses: (pid: number, status = "") =>
    req<any[]>(`/projects/${pid}/hypotheses${status ? `?status=${encodeURIComponent(status)}` : ""}`),
  createHypothesis: (pid: number, body: object) =>
    req<any>(`/projects/${pid}/hypotheses`, { method: "POST", body: JSON.stringify(body) }),
  transition: (hid: number, to: string, human_review = false, rationale = "") =>
    req<any>(`/hypotheses/${hid}/transition`, {
      method: "POST", body: JSON.stringify({ to, human_review, rationale }),
    }),
  attachEvidence: (hid: number, kind: string, artifact_ref: string, supports = true) =>
    req<any>(`/hypotheses/${hid}/evidence?kind=${encodeURIComponent(kind)}&artifact_ref=${encodeURIComponent(artifact_ref)}&supports=${supports}`, { method: "POST" }),
  report: (hid: number, template = "default", format = "markdown") =>
    req<{ markdown: string; html?: string; json: any; template: string; format: string }>(
      `/hypotheses/${hid}/report?template=${encodeURIComponent(template)}&format=${encodeURIComponent(format)}`
    ),
  projectReport: (pid: number, template = "default", format = "markdown") =>
    req<{ project_id: number; project_name: string; markdown: string; html?: string; total_hypotheses: number; confirmed_count: number }>(
      `/projects/${pid}/report?template=${encodeURIComponent(template)}&format=${encodeURIComponent(format)}`
    ),
  calculateCvss: (body: object) =>
    req<any>("/cvss/calculate", { method: "POST", body: JSON.stringify(body) }),
  importTraffic: (pid: number, items: object[]) =>
    req<{ imported: number; blocked: number }>(`/projects/${pid}/import`, { method: "POST", body: JSON.stringify(items) }),
  setupProject: (data: {
    name: string;
    target_url: string;
    out_of_scope_patterns?: string[];
    focus_vuln_ids?: number[];
    enabled_tools?: string[];
    notes?: string;
  }) => req<any>("/projects/setup", { method: "POST", body: JSON.stringify(data) }),
  launchAgent: (pid: number, options?: { focus_vuln_ids?: number[]; enabled_tools?: string[]; max_steps?: number; mode?: "supervised" | "autonomous" }) =>
    req<any>(`/projects/${pid}/agent/launch`, { method: "POST", body: JSON.stringify(options || {}) }),
  agentStatus: (pid: number) => req<any>(`/projects/${pid}/agent/status`),
  controlAgent: (pid: number, action: "pause" | "resume" | "stop") =>
    req<any>(`/projects/${pid}/agent/control`, { method: "POST", body: JSON.stringify({ action }) }),
  approveAgent: (pid: number, approval_id: string, approved: boolean, rationale = "") =>
    req<any>(`/projects/${pid}/agent/approve`, { method: "POST", body: JSON.stringify({ approval_id, approved, rationale }) }),
  instructAgent: (pid: number, instruction: string) =>
    req<any>(`/projects/${pid}/agent/instruct`, { method: "POST", body: JSON.stringify({ instruction }) }),
  agentStreamUrl: (pid: number) => `${API}/projects/${pid}/agent/live-stream`,
  burpImport: (pid: number, body: { xml_data?: string; json_data?: any }) =>
    req<{ imported: number; blocked: number }>(`/projects/${pid}/tools/burp-import`, { method: "POST", body: JSON.stringify(body) }),
  zapImport: (pid: number, alerts: any) =>
    req<{ imported: number; blocked: number }>(`/projects/${pid}/tools/zap-import`, { method: "POST", body: JSON.stringify({ alerts }) }),
  nucleiImport: (pid: number, raw_output: string) =>
    req<{ imported: number; blocked: number }>(`/projects/${pid}/tools/nuclei-import`, { method: "POST", body: JSON.stringify({ raw_output }) }),
  replayProbe: (pid: number, body: { url: string; method?: string; headers?: Record<string, string>; body?: string }) =>
    req<any>(`/projects/${pid}/tools/replay`, { method: "POST", body: JSON.stringify(body) }),
  toolsStatus: (pid: number) => req<any>(`/projects/${pid}/tools/status`),

  // Recon pipeline (cross-platform port of recon.sh)
  reconTools: (pid: number) => req<any>(`/projects/${pid}/recon/tools`),
  reconInstall: (pid: number, tools: string[] = []) =>
    req<any>(`/projects/${pid}/recon/install`, { method: "POST", body: JSON.stringify({ tools, update_templates: true }) }),
  reconUninstall: (pid: number, tools: string[] = []) =>
    req<any>(`/projects/${pid}/recon/uninstall`, { method: "POST", body: JSON.stringify({ tools }) }),
  reconSetToolState: (pid: number, tools: string[], active: boolean) =>
    req<any>(`/projects/${pid}/recon/tools/state`, { method: "POST", body: JSON.stringify({ tools, active }) }),
  reconRun: (pid: number, body: { domain: string; stages?: string[]; tools?: string[]; threads?: number; wordlist?: string; authorization_confirmed: boolean }) =>
    req<any>(`/projects/${pid}/recon/run`, { method: "POST", body: JSON.stringify(body) }),
  reconRuns: (pid: number) => req<any[]>(`/projects/${pid}/recon/runs`),
  reconRunStatus: (pid: number, runId: string) =>
    req<any>(`/projects/${pid}/recon/runs/${encodeURIComponent(runId)}`),
  reconStopRun: (pid: number, runId: string) =>
    req<any>(`/projects/${pid}/recon/runs/${encodeURIComponent(runId)}/stop`, { method: "POST" }),
  reconSurface: (pid: number, runId = "") =>
    req<any>(`/projects/${pid}/recon/surface${runId ? `?run_id=${encodeURIComponent(runId)}` : ""}`),
  reconRunSurface: (pid: number, runId: string) =>
    req<any>(`/projects/${pid}/recon/runs/${encodeURIComponent(runId)}/surface`),
  reconRunStreamUrl: (pid: number, runId: string) =>
    `${API}/projects/${pid}/recon/runs/${encodeURIComponent(runId)}/stream`,

  // Slice 4: Integration connections
  connections: (pid: number) => req<any[]>(`/projects/${pid}/connections`),
  createConnection: (pid: number, kind: string, status = "connected", settings = "{}") =>
    req<any>(`/projects/${pid}/connections`, {
      method: "POST", body: JSON.stringify({ kind, status, settings_json: settings }),
    }),
  updateConnection: (pid: number, cid: number, body: { status?: string; settings_json?: string }) =>
    req<any>(`/projects/${pid}/connections/${cid}`, { method: "PUT", body: JSON.stringify(body) }),
  deleteConnection: (pid: number, cid: number) =>
    req<any>(`/projects/${pid}/connections/${cid}`, { method: "DELETE" }),

  // Slice 5: Validation engine
  evidenceChecklist: (hid: number) =>
    req<any>(`/hypotheses/${hid}/evidence-checklist`),
  differentialReplay: (pid: number, body: {
    url: string; method?: string;
    headers_a?: Record<string, string>; headers_b?: Record<string, string>;
    body?: string; role_a_name?: string; role_b_name?: string;
  }) =>
    req<any>(`/projects/${pid}/validate/differential`, { method: "POST", body: JSON.stringify(body) }),
  validateHypothesis: (hid: number) =>
    req<any>(`/hypotheses/${hid}/validate`, { method: "POST" }),
  humanVerify: (hid: number, verified: boolean, reviewer_notes = "") =>
    req<any>(`/hypotheses/${hid}/human-verify`, {
      method: "POST", body: JSON.stringify({ verified, reviewer_notes }),
    }),
  autoVerifyHypothesis: (hid: number, auto_confirm = true) =>
    req<any>(`/hypotheses/${hid}/auto-verify`, {
      method: "POST", body: JSON.stringify({ auto_confirm }),
    }),

  // Slice 6: MCP bridge
  mcpConfig: (client: string) => req<any>(`/mcp/config/${encodeURIComponent(client)}`),
  mcpClients: () => req<{ clients: string[] }>("/mcp/clients"),
  mcpConnections: () => req<any[]>("/mcp/connections"),
  registerMcpConnection: (pid: number, client_name: string) =>
    req<any>(`/mcp/connections?pid=${pid}&client_name=${encodeURIComponent(client_name)}`, { method: "POST" }),

  // Slice 8: Lab Benchmark & Evaluation Suite
  benchmarkTasks: () => req<{ tasks: any[] }>("/eval/benchmark/tasks"),
  runBenchmark: (projectName = "eval-juice-pack") =>
    req<any>("/eval/benchmark/run", { method: "POST", body: JSON.stringify({ project_name: projectName }) }),
  benchmarkResults: () => req<any>("/eval/benchmark/results"),

  // AI Model Settings & API Key Configuration (global default)
  getLlmSettings: () => req<any>("/settings/llm"),
  getLlmProviders: () => req<{ providers: { id: string; label: string; default_model: string } }>("/settings/llm/providers"),
  openRouterModels: (q = "", refresh = false) =>
    req<{ models: string[]; count: number; source: string }>(
      `/settings/llm/openrouter/models?q=${encodeURIComponent(q)}${refresh ? "&refresh=true" : ""}&limit=500`
    ),
  updateLlmSettings: (body: { provider: string; api_key?: string; model?: string; base_url?: string; persist?: boolean }) =>
    req<any>("/settings/llm", { method: "POST", body: JSON.stringify(body) }),
  testLlmConnection: (body: { provider: string; api_key?: string; model?: string; base_url?: string }) =>
    req<{ valid: boolean; message?: string; error?: string }>("/settings/llm/test", { method: "POST", body: JSON.stringify(body) }),
  deleteLlmSettings: (persist = true) => req<any>(`/settings/llm?persist=${persist ? "true" : "false"}`, { method: "DELETE" }),

  // Per-project settings (LLM override inherits global when use_global_llm=true)
  projectSettings: (pid: number) => req<any>(`/projects/${pid}/settings`),
  updateProjectLlm: (pid: number, body: { provider?: string; api_key?: string; model?: string; use_global_llm: boolean }) =>
    req<any>(`/projects/${pid}/settings/llm`, { method: "PUT", body: JSON.stringify(body) }),
  testProjectLlm: (pid: number, body: { provider: string; api_key?: string; model?: string; base_url?: string }) =>
    req<{ valid: boolean; message?: string; error?: string }>(`/projects/${pid}/settings/llm/test`, { method: "POST", body: JSON.stringify(body) }),
  deleteProjectLlm: (pid: number) =>
    req<any>(`/projects/${pid}/settings/llm`, { method: "DELETE" }),

  // ARTEX-parity: Noise Governor, Traffic Store / HAR / Replay, POE / Retest, Coverage Ledger, Intercept Rules
  getNoiseProfile: (pid: number) => req<any>(`/projects/${pid}/noise-profile`),
  setNoiseProfile: (pid: number, profile: string) =>
    req<any>(`/projects/${pid}/noise-profile`, { method: "PUT", body: JSON.stringify({ profile }) }),

  listTraffic: (pid: number, params: { q?: string; method?: string; status_code?: number; limit?: number } = {}) => {
    const sp = new URLSearchParams();
    if (params.q) sp.set("q", params.q);
    if (params.method) sp.set("method", params.method);
    if (params.status_code) sp.set("status_code", String(params.status_code));
    if (params.limit) sp.set("limit", String(params.limit));
    const qs = sp.toString();
    return req<{ total: number; items: any[] }>(`/projects/${pid}/traffic${qs ? `?${qs}` : ""}`);
  },
  getTrafficDetail: (pid: number, eid: number) => req<any>(`/projects/${pid}/traffic/${eid}`),
  importHar: (pid: number, har: any) =>
    req<any>(`/projects/${pid}/traffic/import-har`, { method: "POST", body: JSON.stringify({ har }) }),
  exportHar: (pid: number) => req<any>(`/projects/${pid}/traffic/export-har`),
  replayExchange: (pid: number, eid: number) =>
    req<any>(`/projects/${pid}/traffic/${eid}/replay`, { method: "POST" }),

  verifyHypothesisPoe: (hid: number, exchange_id: number | null, quotes: string[]) =>
    req<any>(`/hypotheses/${hid}/poe-verify`, { method: "POST", body: JSON.stringify({ exchange_id, quotes }) }),
  fingerprintHypothesis: (hid: number) =>
    req<any>(`/hypotheses/${hid}/fingerprint`, { method: "POST" }),
  retestHypothesis: (hid: number, quotes: string[] = []) =>
    req<any>(`/hypotheses/${hid}/retest`, { method: "POST", body: JSON.stringify({ quotes }) }),

  getCoverageLedger: (pid: number) => req<any>(`/projects/${pid}/coverage/ledger`),
  recordCoverageLedger: (pid: number, body: { surface: string; risk_area: string; outcome: string; evidence?: string; reason?: string }) =>
    req<any>(`/projects/${pid}/coverage/ledger`, { method: "POST", body: JSON.stringify(body) }),

  listInterceptRules: (pid: number) => req<{ items: any[] }>(`/projects/${pid}/intercept-rules`),
  createInterceptRule: (pid: number, body: { name: string; match_type: string; pattern: string; action: string }) =>
    req<any>(`/projects/${pid}/intercept-rules`, { method: "POST", body: JSON.stringify(body) }),
  deleteInterceptRule: (pid: number, rid: number) =>
    req<any>(`/projects/${pid}/intercept-rules/${rid}`, { method: "DELETE" }),

  // Phase 1-4 ARTEX-parity+: Snapshots, Browser Takeover, Exploration Graph, Chain Todos, LLM Records, Side-Question, Rewrite Rules, Archives
  createSnapshot: (hid: number, exchange_id: number | null = null, role = "supporting") =>
    req<any>(`/hypotheses/${hid}/snapshot`, { method: "POST", body: JSON.stringify({ exchange_id, role }) }),
  listSnapshots: (hid: number) => req<{ items: any[] }>(`/hypotheses/${hid}/snapshots`),

  browserStatus: (pid: number) => req<any>(`/projects/${pid}/browser/status`),
  browserTakeover: (pid: number, reason = "manual_auth") =>
    req<any>(`/projects/${pid}/browser/takeover`, { method: "POST", body: JSON.stringify({ reason }) }),
  browserHandback: (pid: number) =>
    req<any>(`/projects/${pid}/browser/handback`, { method: "POST" }),

  getExplorationGraph: (pid: number) => req<{ nodes: any[]; edges: any[] }>(`/projects/${pid}/exploration/graph`),
  getFindingLineage: (pid: number, nodeId: number) =>
    req<{ nodes: any[]; edges: any[] }>(`/projects/${pid}/exploration/lineage/${nodeId}`),
  listChainTodos: (pid: number) => req<{ items: any[] }>(`/projects/${pid}/chain-todos`),

  getLlmRecords: (pid: number) => req<any>(`/projects/${pid}/llm-records`),
  askSideQuestion: (pid: number, question: string) =>
    req<any>(`/projects/${pid}/side-question`, { method: "POST", body: JSON.stringify({ question }) }),

  listRewriteRules: (pid: number) => req<{ items: any[] }>(`/projects/${pid}/rewrite-rules`),
  createRewriteRule: (pid: number, body: { name?: string; host_pattern?: string; path_pattern?: string; method?: string; target: string; key: string; value: string }) =>
    req<any>(`/projects/${pid}/rewrite-rules`, { method: "POST", body: JSON.stringify(body) }),
  deleteRewriteRule: (pid: number, rid: number) =>
    req<any>(`/projects/${pid}/rewrite-rules/${rid}`, { method: "DELETE" }),

  exportArchive: (pid: number) => req<any>(`/projects/${pid}/archive`),

  // Interactive Streaming Chat & Multi-Chat Sessions
  listChatSessions: (pid: number) => req<{ items: any[] }>(`/projects/${pid}/chats`),
  createChatSession: (pid: number, title = "New chat") =>
    req<any>(`/projects/${pid}/chats`, { method: "POST", body: JSON.stringify({ title }) }),
  renameChatSession: (pid: number, sid: number, title: string) =>
    req<any>(`/projects/${pid}/chats/${sid}`, { method: "PATCH", body: JSON.stringify({ title }) }),
  deleteChatSession: (pid: number, sid: number) =>
    req<any>(`/projects/${pid}/chats/${sid}`, { method: "DELETE" }),
  getChat: (pid: number, sessionId = 0, limit = 100) =>
    req<any[]>(`/projects/${pid}/chat?session_id=${sessionId}&limit=${limit}`),
  clearChat: (pid: number, sessionId = 0) =>
    req<any>(`/projects/${pid}/chat?session_id=${sessionId}`, { method: "DELETE" }),
  chatStreamUrl: (pid: number) => `${API}/projects/${pid}/chat/stream`,

  getAgentMode: (pid: number) => req<{ project_id: number; mode: "supervised" | "autonomous" }>(`/projects/${pid}/settings/agent-mode`),
  setAgentMode: (pid: number, mode: "supervised" | "autonomous") =>
    req<{ project_id: number; mode: "supervised" | "autonomous" }>(`/projects/${pid}/settings/agent-mode`, {
      method: "PUT",
      body: JSON.stringify({ mode }),
    }),
};

