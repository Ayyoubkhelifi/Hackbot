import { useEffect, useState } from "react";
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

      // Fetch summary stats for each project
      const statsMap: Record<number, { endpoints: number; hypotheses: number; confirmed: number }> = {};
      for (const p of list) {
        try {
          const [eps, hyps] = await Promise.all([
            api.endpoints(p.id),
            api.hypotheses(p.id),
          ]);
          statsMap[p.id] = {
            endpoints: eps.length,
            hypotheses: hyps.length,
            confirmed: hyps.filter((h: any) => h.status === "confirmed").length,
          };
        } catch {
          statsMap[p.id] = { endpoints: 0, hypotheses: 0, confirmed: 0 };
        }
      }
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
    if (!confirm(`Delete project #${pid}? All attack surface and findings will be deleted.`)) return;
    try {
      await api.deleteProject(pid);
      loadProjects();
    } catch (err) {
      alert(`Delete failed: ${err}`);
    }
  };

  return (
    <div style={{ maxWidth: 1080, margin: "0 auto", padding: "24px 16px" }}>
      {/* Top Welcome & Actions Header */}
      <div className="card" style={{ marginBottom: 24, background: "linear-gradient(180deg, #111827 0%, #0d131f 100%)" }}>
        <div className="row" style={{ justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 16 }}>
          <div>
            <div className="row" style={{ gap: 8, alignItems: "center", margin: "0 0 6px" }}>
              <span style={{ fontSize: 22 }}>🛡️</span>
              <h2 style={{ margin: 0, color: "var(--accent)" }}>Bug Hunter Workspace</h2>
            </div>
            <p className="muted" style={{ margin: 0, fontSize: 13 }}>
              Persistent, evidence-gated security research platform with strict backend scope boundaries.
            </p>
          </div>

          <div className="row" style={{ gap: 10 }}>
            <button
              type="button"
              onClick={onOpenSettings}
              className="ghost"
              style={{ display: "flex", alignItems: "center", gap: 6 }}
            >
              <span>⚙️</span>
              <span>Settings &amp; API Keys</span>
            </button>
            {onOpenPlaybooks && (
              <button
                type="button"
                onClick={onOpenPlaybooks}
                className="ghost"
                style={{ display: "flex", alignItems: "center", gap: 6 }}
              >
                <span>📚</span>
                <span>Bug Playbooks</span>
              </button>
            )}
            <button
              type="button"
              onClick={onNewProject}
              style={{
                background: "var(--accent)",
                color: "#000",
                fontWeight: 700,
                display: "flex",
                alignItems: "center",
                gap: 6,
                padding: "8px 18px",
              }}
            >
              <span>+</span>
              <span>New Target Project</span>
            </button>
          </div>
        </div>
      </div>

      {/* Projects Section */}
      <div>
        <div className="row" style={{ justifyContent: "space-between", alignItems: "center", marginBottom: 16 }}>
          <h3 style={{ margin: 0 }}>My Target Projects ({projects.length})</h3>
          <span className="muted small">Click any project to enter its Live Mission Room</span>
        </div>

        {loading ? (
          <div className="card" style={{ padding: 40, textAlign: "center" }}>
            <div className="muted">Loading projects...</div>
          </div>
        ) : projects.length === 0 ? (
          <div className="card" style={{ padding: 48, textAlign: "center" }}>
            <div style={{ fontSize: 42, marginBottom: 12 }}>🎯</div>
            <h3 style={{ margin: "0 0 8px" }}>No Hunt Projects Yet</h3>
            <p className="muted" style={{ maxWidth: 460, margin: "0 auto 20px", fontSize: 13 }}>
              Start by adding your first authorized target URL and scope boundaries. The autonomous agent will map the attack surface and formulate verified hypotheses.
            </p>
            <button
              type="button"
              onClick={onNewProject}
              style={{ background: "var(--accent)", color: "#000", fontWeight: 700, padding: "10px 24px" }}
            >
              + Create Your First Project
            </button>
          </div>
        ) : (
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(320px, 1fr))", gap: 16 }}>
            {projects.map((p) => {
              const pstat = stats[p.id] || { endpoints: 0, hypotheses: 0, confirmed: 0 };
              return (
                <div
                  key={p.id}
                  className="card"
                  onClick={() => onSelectProject(p.id)}
                  style={{
                    cursor: "pointer",
                    transition: "transform 0.15s, border-color 0.15s",
                    position: "relative",
                  }}
                  onMouseEnter={(e) => (e.currentTarget.style.borderColor = "var(--accent)")}
                  onMouseLeave={(e) => (e.currentTarget.style.borderColor = "var(--border)")}
                >
                  <div className="row" style={{ justifyContent: "space-between", alignItems: "flex-start", margin: "0 0 8px" }}>
                    <div>
                      <div className="mono small muted">Project #{p.id}</div>
                      <h4 style={{ margin: "2px 0 0", color: "#fff", fontSize: 16 }}>{p.name}</h4>
                    </div>
                    <span className={`badge ${p.status === "active" ? "allowed" : "t1"}`} style={{ fontSize: 10 }}>
                      {p.status.toUpperCase()}
                    </span>
                  </div>

                  {/* Summary Metric Counters */}
                  <div className="grid" style={{ gridTemplateColumns: "1fr 1fr 1fr", gap: 8, margin: "14px 0", textAlign: "center" }}>
                    <div style={{ background: "var(--bg-soft)", padding: "6px 8px", borderRadius: 6 }}>
                      <div className="mono" style={{ fontSize: 15, fontWeight: 700, color: "var(--text)" }}>
                        {pstat.endpoints}
                      </div>
                      <div className="muted" style={{ fontSize: 10 }}>Endpoints</div>
                    </div>

                    <div style={{ background: "var(--bg-soft)", padding: "6px 8px", borderRadius: 6 }}>
                      <div className="mono" style={{ fontSize: 15, fontWeight: 700, color: "var(--amber)" }}>
                        {pstat.hypotheses}
                      </div>
                      <div className="muted" style={{ fontSize: 10 }}>Hypotheses</div>
                    </div>

                    <div style={{ background: "var(--bg-soft)", padding: "6px 8px", borderRadius: 6 }}>
                      <div className="mono" style={{ fontSize: 15, fontWeight: 700, color: pstat.confirmed > 0 ? "var(--green)" : "var(--muted)" }}>
                        {pstat.confirmed}
                      </div>
                      <div className="muted" style={{ fontSize: 10 }}>Confirmed</div>
                    </div>
                  </div>

                  {/* Footer Bar */}
                  <div className="row" style={{ justifyContent: "space-between", alignItems: "center", margin: "12px 0 0", paddingTop: 10, borderTop: "1px solid var(--border)" }}>
                    <span style={{ fontSize: 12, color: "var(--accent)", fontWeight: 600 }}>
                      Open Mission Room →
                    </span>
                    <button
                      type="button"
                      className="small ghost danger"
                      onClick={(e) => handleDelete(e, p.id)}
                      style={{ padding: "2px 8px", fontSize: 11 }}
                    >
                      Delete
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
