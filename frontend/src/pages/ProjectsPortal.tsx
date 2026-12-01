import { useEffect, useState } from "react";
import {
  Crosshair,
  Plus,
  Settings,
  BookOpen,
  Trash2,
  ArrowUpRight,
  Radar,
  ShieldAlert,
  Terminal,
  Activity,
  FolderGit2,
} from "lucide-react";
import { api } from "../api/client";

interface ProjectItem {
  id: number;
  name: string;
  status: string;
  target_url?: string;
  created_at?: string;
}

export function ProjectsPortal({
  onSelectProject,
  onNewProject,
  onOpenSettings,
  onOpenPlaybooks,
}: {
  onSelectProject: (pid: number) => void;
  onNewProject: () => void;
  onOpenSettings: () => void;
  onOpenPlaybooks?: () => void;
}) {
  const [projects, setProjects] = useState<ProjectItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [stats, setStats] = useState<Record<number, { endpoints: number; hypotheses: number; confirmed: number }>>({});

  const loadProjects = async () => {
    try {
      setLoading(true);
      const list = await api.projects();
      setProjects(list);

      const statsMap: Record<number, { endpoints: number; hypotheses: number; confirmed: number }> = {};
      await Promise.all(
        list.map(async (p) => {
          try {
            const [eps, hyps] = await Promise.all([api.endpoints(p.id), api.hypotheses(p.id)]);
            statsMap[p.id] = {
              endpoints: eps.length,
              hypotheses: hyps.length,
              confirmed: hyps.filter((h: any) => h.status === "confirmed").length,
            };
          } catch {
            statsMap[p.id] = { endpoints: 0, hypotheses: 0, confirmed: 0 };
          }
        })
      );
      setStats(statsMap);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadProjects();
  }, []);

  const handleDelete = async (e: React.MouseEvent, pid: number) => {
    e.stopPropagation();
    if (!confirm(`Terminate engagement #${pid}? All attack surface telemetry and findings will be purged.`)) return;
    try {
      await api.deleteProject(pid);
      loadProjects();
    } catch (err) {
      alert(`Delete failed: ${err}`);
    }
  };

  const totalEndpoints = Object.values(stats).reduce((acc, s) => acc + s.endpoints, 0);
  const totalHypotheses = Object.values(stats).reduce((acc, s) => acc + s.hypotheses, 0);
  const totalConfirmed = Object.values(stats).reduce((acc, s) => acc + s.confirmed, 0);

  return (
    <div style={{ maxWidth: 1220, margin: "0 auto", padding: "24px 20px", width: "100%" }}>
      {/* Command Center Hero */}
      <div
        className="tac-panel"
        style={{
          marginBottom: 20,
          background:
            "linear-gradient(135deg, rgba(244, 63, 94, 0.08) 0%, rgba(12, 16, 25, 0.96) 45%, rgba(6, 182, 212, 0.05) 100%)",
          borderColor: "var(--border-strong)",
          padding: "20px 24px",
        }}
      >
        <div className="row" style={{ justifyContent: "space-between", alignItems: "center", gap: 16 }}>
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            <div className="row" style={{ gap: 8 }}>
              <span className="badge risk-high">
                <Crosshair size={11} /> OFFENSIVE OPS CENTER
              </span>
              <span className="badge cyan mono">AUTONOMOUS + HUMAN-IN-THE-LOOP</span>
            </div>
            <h1 style={{ margin: "2px 0 0", fontSize: 22, fontWeight: 800, letterSpacing: "-0.02em" }}>
              Active Bug Bounty Engagements
            </h1>
            <p className="dim small" style={{ margin: 0, maxWidth: 640 }}>
              Select a target workspace to launch autonomous recon, steer live exploit hypotheses, inspect HTTP
              waterfalls, and verify deterministic proof.
            </p>
          </div>

          <div className="row" style={{ gap: 8 }}>
            {onOpenPlaybooks && (
              <button type="button" className="ghost" onClick={onOpenPlaybooks}>
                <BookOpen size={14} /> Bug Playbooks
              </button>
            )}
            <button type="button" className="ghost" onClick={onOpenSettings}>
              <Settings size={14} /> LLM &amp; MCP Config
            </button>
            <button type="button" onClick={onNewProject}>
              <Plus size={14} /> New Target
            </button>
          </div>
        </div>

        {/* Global Telemetry KPI Strip */}
        <div className="kpi-strip" style={{ marginTop: 18 }}>
          <div className="kpi-card" style={{ background: "rgba(5, 7, 11, 0.55)" }}>
            <span className="tac-label">Active Targets</span>
            <div className="row" style={{ justifyContent: "space-between", alignItems: "baseline" }}>
              <span className="kpi-value">{projects.length}</span>
              <FolderGit2 size={15} className="muted" />
            </div>
          </div>
          <div className="kpi-card" style={{ background: "rgba(5, 7, 11, 0.55)" }}>
            <span className="tac-label">Mapped Endpoints</span>
            <div className="row" style={{ justifyContent: "space-between", alignItems: "baseline" }}>
              <span className="kpi-value" style={{ color: "var(--cyan)" }}>{totalEndpoints}</span>
              <Radar size={15} style={{ color: "var(--cyan)" }} />
            </div>
          </div>
          <div className="kpi-card" style={{ background: "rgba(5, 7, 11, 0.55)" }}>
            <span className="tac-label">Active Hypotheses</span>
            <div className="row" style={{ justifyContent: "space-between", alignItems: "baseline" }}>
              <span className="kpi-value" style={{ color: "var(--amber)" }}>{totalHypotheses}</span>
              <Activity size={15} style={{ color: "var(--amber)" }} />
            </div>
          </div>
          <div className="kpi-card" style={{ background: "rgba(5, 7, 11, 0.55)" }}>
            <span className="tac-label">Confirmed Findings</span>
            <div className="row" style={{ justifyContent: "space-between", alignItems: "baseline" }}>
              <span className="kpi-value" style={{ color: "var(--emerald)" }}>{totalConfirmed}</span>
              <ShieldAlert size={15} style={{ color: "var(--emerald)" }} />
            </div>
          </div>
        </div>
      </div>

      {/* Targets Grid */}
      <div className="row" style={{ justifyContent: "space-between", marginBottom: 12 }}>
        <span className="tac-label">Target Workspaces ({projects.length})</span>
        <span className="muted xs mono">Click any target to enter the live cockpit</span>
      </div>

      {loading ? (
        <div className="tac-panel" style={{ padding: 40, textAlign: "center" }}>
          <span className="muted mono">Syncing target workspaces…</span>
        </div>
      ) : projects.length === 0 ? (
        <div className="tac-panel" style={{ padding: 48, textAlign: "center" }}>
          <Terminal size={28} style={{ color: "var(--crimson)", marginBottom: 10 }} />
          <h3 style={{ margin: "0 0 6px" }}>No Targets Configured</h3>
          <p className="muted small" style={{ margin: "0 0 16px" }}>
            Initialize your first target scope to start mapping attack surfaces and running autonomous checks.
          </p>
          <button type="button" onClick={onNewProject}>
            <Plus size={14} /> Initialize First Target
          </button>
        </div>
      ) : (
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fill, minmax(340px, 1fr))",
            gap: 12,
          }}
        >
          {projects.map((p) => {
            const st = stats[p.id] || { endpoints: 0, hypotheses: 0, confirmed: 0 };
            return (
              <div
                key={p.id}
                onClick={() => onSelectProject(p.id)}
                className="tac-panel"
                style={{
                  cursor: "pointer",
                  transition: "border-color 0.15s ease, transform 0.15s ease, background 0.15s ease",
                  display: "flex",
                  flexDirection: "column",
                  gap: 12,
                }}
                onMouseEnter={(e) => {
                  e.currentTarget.style.borderColor = "var(--border-crimson)";
                  e.currentTarget.style.background = "var(--bg-elevated)";
                }}
                onMouseLeave={(e) => {
                  e.currentTarget.style.borderColor = "var(--border)";
                  e.currentTarget.style.background = "var(--bg-panel)";
                }}
              >
                <div className="row" style={{ justifyContent: "space-between", alignItems: "flex-start" }}>
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <div className="row" style={{ gap: 6, marginBottom: 4 }}>
                      <span className="badge mono">ID #{p.id}</span>
                      <span className={`badge ${st.confirmed > 0 ? "allowed" : "cyan"}`}>
                        {st.confirmed > 0 ? `${st.confirmed} CONFIRMED` : p.status || "ACTIVE"}
                      </span>
                    </div>
                    <h3
                      style={{
                        margin: 0,
                        fontSize: 15,
                        fontWeight: 700,
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {p.name}
                    </h3>
                    {p.target_url && (
                      <div className="mono xs muted" style={{ marginTop: 2, overflow: "hidden", textOverflow: "ellipsis" }}>
                        {p.target_url}
                      </div>
                    )}
                  </div>

                  <button
                    type="button"
                    className="ghost small"
                    title="Delete target"
                    onClick={(e) => handleDelete(e, p.id)}
                    style={{ padding: "5px 7px", color: "var(--muted)" }}
                  >
                    <Trash2 size={13} />
                  </button>
                </div>

                {/* Mini Metrics */}
                <div
                  style={{
                    display: "grid",
                    gridTemplateColumns: "repeat(3, 1fr)",
                    gap: 8,
                    padding: "8px 10px",
                    background: "var(--bg-void)",
                    borderRadius: "var(--radius-md)",
                    border: "1px solid var(--border)",
                  }}
                >
                  <div>
                    <div className="tac-label" style={{ fontSize: 9 }}>Surface</div>
                    <div className="mono" style={{ fontSize: 15, fontWeight: 700, color: "var(--cyan)" }}>
                      {st.endpoints}
                    </div>
                  </div>
                  <div>
                    <div className="tac-label" style={{ fontSize: 9 }}>Hypotheses</div>
                    <div className="mono" style={{ fontSize: 15, fontWeight: 700, color: "var(--amber)" }}>
                      {st.hypotheses}
                    </div>
                  </div>
                  <div>
                    <div className="tac-label" style={{ fontSize: 9 }}>Confirmed</div>
                    <div className="mono" style={{ fontSize: 15, fontWeight: 700, color: "var(--emerald)" }}>
                      {st.confirmed}
                    </div>
                  </div>
                </div>

                <div className="row" style={{ justifyContent: "space-between", paddingTop: 4 }}>
                  <span className="muted xs mono">Open Live Cockpit</span>
                  <ArrowUpRight size={14} style={{ color: "var(--crimson)" }} />
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
