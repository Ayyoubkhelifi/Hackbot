import { useEffect, useState } from "react";
import { Plus, Trash2, ArrowUpRight, Crosshair } from "lucide-react";
import { api } from "../api/client";
import { PageHeader } from "../components/PageHeader";

export function ProjectsPortal({
  onSelectProject,
  onNewProject,
}: {
  onSelectProject: (id: number) => void;
  onNewProject: () => void;
}) {
  const [projects, setProjects] = useState<any[]>([]);
  const [stats, setStats] = useState<Record<number, { endpoints: number; hypotheses: number; confirmed: number }>>({});
  const [loading, setLoading] = useState(true);

  const loadAll = async () => {
    setLoading(true);
    try {
      const list = await api.projects();
      setProjects(list);

      const statMap: Record<number, { endpoints: number; hypotheses: number; confirmed: number }> = {};
      await Promise.all(
        list.map(async (p: any) => {
          try {
            const [eps, hyps] = await Promise.all([
              api.endpoints(p.id).catch(() => []),
              api.hypotheses(p.id).catch(() => []),
            ]);
            statMap[p.id] = {
              endpoints: eps.length,
              hypotheses: hyps.length,
              confirmed: hyps.filter((h: any) => h.status === "confirmed").length,
            };
          } catch {
            statMap[p.id] = { endpoints: 0, hypotheses: 0, confirmed: 0 };
          }
        })
      );
      setStats(statMap);
    } catch {
      // ignore
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAll();
  }, []);

  const handleDelete = async (e: any, id: number) => {
    e.stopPropagation();
    if (!confirm(`Delete project #${id}?`)) return;
    try {
      await api.deleteProject(id);
      loadAll();
    } catch {
      // ignore
    }
  };

  const totalEndpoints = Object.values(stats).reduce((a, s) => a + s.endpoints, 0);
  const totalHypotheses = Object.values(stats).reduce((a, s) => a + s.hypotheses, 0);
  const totalConfirmed = Object.values(stats).reduce((a, s) => a + s.confirmed, 0);

  return (
    <div className="page">
      <PageHeader
        eyebrow="Operations"
        title="Target Workspaces"
        subtitle="Select an authorized target to run reconnaissance, inspect live traffic, and triage verified findings."
        actions={
          <button type="button" className="primary" onClick={onNewProject}>
            <Plus size={14} /> New target
          </button>
        }
      />

      {/* P4ndora-style inline KPI summary strip */}
      <div className="tac-panel" style={{ padding: "12px 18px" }}>
        <div className="kpi-inline">
          <div className="kpi-inline-item">
            <span className="kpi-inline-num">{projects.length}</span>
            <span className="xs muted mono">TARGETS</span>
          </div>
          <div style={{ width: 1, height: 18, background: "var(--border)" }} />
          <div className="kpi-inline-item">
            <span className="kpi-inline-num">{totalEndpoints}</span>
            <span className="xs muted mono">ENDPOINTS</span>
          </div>
          <div style={{ width: 1, height: 18, background: "var(--border)" }} />
          <div className="kpi-inline-item">
            <span className="kpi-inline-num">{totalHypotheses}</span>
            <span className="xs muted mono">HYPOTHESES</span>
          </div>
          <div style={{ width: 1, height: 18, background: "var(--border)" }} />
          <div className="kpi-inline-item">
            <span className="kpi-inline-num" style={{ color: totalConfirmed > 0 ? "var(--crimson)" : "var(--text)" }}>
              {totalConfirmed}
            </span>
            <span className="xs muted mono">CONFIRMED</span>
          </div>
        </div>
      </div>

      {loading ? (
        <div className="tac-panel" style={{ padding: 36, textAlign: "center" }}>
          <span className="muted mono small">Loading target workspaces…</span>
        </div>
      ) : projects.length === 0 ? (
        <div className="empty" style={{ padding: 48 }}>
          <Crosshair size={24} style={{ color: "var(--crimson)", marginBottom: 8, opacity: 0.7 }} />
          <p style={{ margin: "0 0 14px", color: "var(--text-dim)" }}>
            No target workspaces configured yet. Create one to define scope and launch an assessment.
          </p>
          <button type="button" className="primary" onClick={onNewProject}>
            <Plus size={14} /> Create first target
          </button>
        </div>
      ) : (
        <div className="list-stack">
          {projects.map((p) => {
            const st = stats[p.id] || { endpoints: 0, hypotheses: 0, confirmed: 0 };
            const hasConfirmed = st.confirmed > 0;
            return (
              <div
                key={p.id}
                onClick={() => onSelectProject(p.id)}
                className={`list-row${hasConfirmed ? " selected" : ""}`}
                style={hasConfirmed ? undefined : { boxShadow: "none" }}
              >
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div className="row" style={{ gap: 8, marginBottom: 3 }}>
                    <span className="mono xs muted">#{p.id}</span>
                    <span style={{ fontWeight: 600, fontSize: 14, color: "var(--text)" }}>{p.name}</span>
                    <span className={`badge ${hasConfirmed ? "risk-high" : ""}`}>
                      {hasConfirmed ? `${st.confirmed} confirmed` : p.status || "active"}
                    </span>
                  </div>
                  {p.target_url && (
                    <div className="mono xs muted" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {p.target_url}
                    </div>
                  )}
                </div>

                <div className="row" style={{ gap: 18, flexShrink: 0 }}>
                  <div style={{ textAlign: "right" }}>
                    <div className="mono small" style={{ fontWeight: 600 }}>{st.endpoints}</div>
                    <div className="mono" style={{ fontSize: 9, color: "var(--muted)" }}>ENDPOINTS</div>
                  </div>
                  <div style={{ textAlign: "right" }}>
                    <div className="mono small" style={{ fontWeight: 600 }}>{st.hypotheses}</div>
                    <div className="mono" style={{ fontSize: 9, color: "var(--muted)" }}>LEADS</div>
                  </div>
                  <div style={{ textAlign: "right" }}>
                    <div className="mono small" style={{ fontWeight: 600, color: hasConfirmed ? "var(--crimson)" : "var(--text)" }}>
                      {st.confirmed}
                    </div>
                    <div className="mono" style={{ fontSize: 9, color: "var(--muted)" }}>CONFIRMED</div>
                  </div>

                  <div style={{ width: 1, height: 22, background: "var(--border)" }} />

                  <button
                    type="button"
                    className="ghost small"
                    title="Delete project"
                    onClick={(e) => handleDelete(e, p.id)}
                  >
                    <Trash2 size={13} />
                  </button>
                  <ArrowUpRight size={15} style={{ color: "var(--crimson)" }} />
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
