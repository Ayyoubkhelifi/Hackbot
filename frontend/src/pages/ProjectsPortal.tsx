import { useEffect, useState } from "react";
import { Plus, Trash2, ArrowUpRight } from "lucide-react";
import { api } from "../api/client";
import { Metric, PageHeader } from "../components/PageHeader";

interface ProjectItem {
  id: number;
  name: string;
  status: string;
  target_url?: string;
  created_at?: string;
}

interface ProjectStats {
  endpoints: number;
  hypotheses: number;
  confirmed: number;
}

export function ProjectsPortal({
  onSelectProject,
  onNewProject,
}: {
  onSelectProject: (pid: number) => void;
  onNewProject: () => void;
}) {
  const [projects, setProjects] = useState<ProjectItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [stats, setStats] = useState<Record<number, ProjectStats>>({});

  const loadProjects = async () => {
    try {
      setLoading(true);
      const list = await api.projects();
      setProjects(list);

      const statsMap: Record<number, ProjectStats> = {};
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
    if (!confirm(`Delete project #${pid}? All surface data and findings for this project will be removed.`)) return;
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
    <div className="page">
      <PageHeader
        title="Projects"
        subtitle="Open a target workspace to run recon, review the attack surface, and manage findings."
        actions={
          <button type="button" onClick={onNewProject}>
            <Plus size={14} /> New project
          </button>
        }
      />

      <div className="surface-grid">
        <Metric label="Projects" value={projects.length} />
        <Metric label="Endpoints" value={totalEndpoints} tone="cyan" />
        <Metric label="Hypotheses" value={totalHypotheses} tone="amber" />
        <Metric label="Confirmed findings" value={totalConfirmed} tone="emerald" />
      </div>

      <div className="section-head">
        <div>
          <h2 className="section-title">Targets</h2>
          <p className="section-subtitle">Select a project to enter its workspace.</p>
        </div>
      </div>

      {loading ? (
        <div className="tac-panel" style={{ padding: 36, textAlign: "center" }}>
          <span className="muted mono small">Loading projects…</span>
        </div>
      ) : projects.length === 0 ? (
        <div className="empty-state">
          <p style={{ margin: "0 0 12px" }}>No projects yet. Create one to start a hunt.</p>
          <button type="button" onClick={onNewProject}>
            <Plus size={14} /> Create first project
          </button>
        </div>
      ) : (
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fill, minmax(300px, 1fr))",
            gap: 12,
          }}
        >
          {projects.map((p) => {
            const st = stats[p.id] || { endpoints: 0, hypotheses: 0, confirmed: 0 };
            return (
              <div
                key={p.id}
                onClick={() => onSelectProject(p.id)}
                className="tac-panel chevron-card"
                style={{ display: "flex", flexDirection: "column", gap: 12 }}
              >
                <div className="row" style={{ justifyContent: "space-between", alignItems: "flex-start" }}>
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <div className="row" style={{ gap: 6, marginBottom: 4 }}>
                      <span className="badge mono">#{p.id}</span>
                      <span className={`badge ${st.confirmed > 0 ? "allowed" : ""}`}>
                        {st.confirmed > 0 ? `${st.confirmed} confirmed` : p.status || "active"}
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
                      <div
                        className="mono xs muted"
                        style={{ marginTop: 3, overflow: "hidden", textOverflow: "ellipsis" }}
                      >
                        {p.target_url}
                      </div>
                    )}
                  </div>

                  <button
                    type="button"
                    className="ghost small"
                    title="Delete project"
                    onClick={(e) => handleDelete(e, p.id)}
                    style={{ padding: "5px 7px", color: "var(--muted)" }}
                  >
                    <Trash2 size={13} />
                  </button>
                </div>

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
                    <div className="metric-label" style={{ fontSize: 9 }}>Endpoints</div>
                    <div className="metric-value cyan" style={{ fontSize: 15 }}>{st.endpoints}</div>
                  </div>
                  <div>
                    <div className="metric-label" style={{ fontSize: 9 }}>Hypotheses</div>
                    <div className="metric-value amber" style={{ fontSize: 15 }}>{st.hypotheses}</div>
                  </div>
                  <div>
                    <div className="metric-label" style={{ fontSize: 9 }}>Confirmed</div>
                    <div className="metric-value emerald" style={{ fontSize: 15 }}>{st.confirmed}</div>
                  </div>
                </div>

                <div className="row" style={{ justifyContent: "space-between" }}>
                  <span className="muted xs">Open workspace</span>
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
