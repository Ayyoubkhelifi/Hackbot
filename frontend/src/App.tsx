import { useEffect, useState } from "react";
import {
  Crosshair,
  Terminal,
  Radar,
  ShieldAlert,
  FileSpreadsheet,
  BookOpen,
  Settings,
  LayoutGrid,
  ChevronLeft,
  Search,
  Command,
} from "lucide-react";
import "./styles.css";
import { api } from "./api/client";
import { ProjectsPortal } from "./pages/ProjectsPortal";
import { ProjectStepperWizard } from "./components/ProjectStepperWizard";
import { GlobalSettings } from "./pages/GlobalSettings";
import { VulnClasses } from "./pages/VulnClasses";
import { LiveAgentRoom } from "./pages/LiveAgentRoom";
import { FindingsWorkspace } from "./pages/FindingsWorkspace";
import { SurfaceAndTools } from "./pages/SurfaceAndTools";
import { ProjectAdmin } from "./pages/ProjectAdmin";

export function PidPicker({
  pid,
  setPid,
  projects,
}: {
  pid: number;
  setPid: (n: number) => void;
  projects?: { id: number; name: string }[];
}) {
  if (projects && projects.length > 0) {
    return (
      <select
        aria-label="active project"
        className="mono"
        value={pid}
        onChange={(e) => setPid(Number(e.target.value))}
        style={{ padding: "4px 10px", fontSize: 12, background: "var(--bg-elevated)" }}
      >
        {projects.map((p) => (
          <option key={p.id} value={p.id}>
            #{p.id} {p.name}
          </option>
        ))}
      </select>
    );
  }
  return (
    <input
      aria-label="project id"
      type="number"
      className="mono"
      value={pid}
      onChange={(e) => setPid(Number(e.target.value))}
      style={{ width: 72, padding: "4px 8px" }}
    />
  );
}

export default function App() {
  const [view, setView] = useState<"portal" | "wizard" | "settings" | "playbooks" | "project">("portal");
  const [projectTab, setProjectTab] = useState<"live" | "surface" | "findings" | "admin">("live");

  const [pid, setPid] = useState<number>(1);
  const [projectsList, setProjectsList] = useState<{ id: number; name: string }[]>([]);
  const [currentProjectName, setCurrentProjectName] = useState<string>("");
  const [confirmedFindingsCount, setConfirmedFindingsCount] = useState<number>(0);
  const [health, setHealth] = useState<"checking" | "ok" | "down">("checking");
  const [cmdOpen, setCmdOpen] = useState(false);
  const [cmdQuery, setCmdQuery] = useState("");

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCmdOpen((o) => !o);
        setCmdQuery("");
      } else if (e.key === "Escape") {
        setCmdOpen(false);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const refreshProjects = async () => {
    try {
      const list = await api.projects();
      setProjectsList(list);
      const cur = list.find((p) => p.id === pid);
      if (cur) setCurrentProjectName(cur.name);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    api.health()
      .then(() => setHealth("ok"))
      .catch(() => setHealth("down"));
    refreshProjects();
  }, [pid]);

  useEffect(() => {
    if (view === "project") {
      api.hypotheses(pid)
        .then((list) => {
          setConfirmedFindingsCount(list.filter((h: any) => h.status === "confirmed").length);
        })
        .catch(() => {});
    }
  }, [pid, view]);

  const handleOpenProject = (id: number) => {
    setPid(id);
    const proj = projectsList.find((p) => p.id === id);
    if (proj) setCurrentProjectName(proj.name);
    setProjectTab("live");
    setView("project");
  };

  return (
    <div className="cockpit-shell">
      {/* TOP COMMAND BAR */}
      <header className="cmd-topbar">
        <div className="row" style={{ gap: 14 }}>
          <div
            className="brand-lockup"
            onClick={() => {
              setView("portal");
              refreshProjects();
            }}
          >
            <div className="brand-emblem">
              <Crosshair size={16} strokeWidth={2.2} />
            </div>
            <div style={{ display: "flex", flexDirection: "column", lineHeight: 1.15 }}>
              <span className="brand-title">HACKBOT</span>
              <span className="brand-sub">Offensive Security Cockpit</span>
            </div>
          </div>

          {view === "project" && (
            <>
              <div style={{ width: 1, height: 22, background: "var(--border)" }} />
              <div className="row" style={{ gap: 8 }}>
                <span className="tac-label">Target:</span>
                <PidPicker
                  pid={pid}
                  setPid={(newPid) => {
                    setPid(newPid);
                    const p = projectsList.find((x) => x.id === newPid);
                    if (p) setCurrentProjectName(p.name);
                  }}
                  projects={projectsList}
                />
                {currentProjectName && (
                  <span className="badge cyan" style={{ display: "none" }}>
                    {currentProjectName}
                  </span>
                )}
              </div>
            </>
          )}
        </div>

        <div className="row" style={{ gap: 8 }}>
          <button
            type="button"
            className="ghost small mono"
            onClick={() => {
              setCmdOpen(true);
              setCmdQuery("");
            }}
            title="Open Command Palette (Ctrl+K)"
            style={{ gap: 6, color: "var(--muted)" }}
          >
            <Command size={12} /> Ctrl+K
          </button>

          {view !== "portal" && (
            <button
              type="button"
              className="ghost small"
              onClick={() => {
                setView("portal");
                refreshProjects();
              }}
            >
              <ChevronLeft size={13} /> All Targets
            </button>
          )}

          {view === "portal" && (
            <>
              <button type="button" className="ghost small" onClick={() => setView("playbooks")}>
                <BookOpen size={13} /> Playbooks
              </button>
              <button type="button" className="ghost small" onClick={() => setView("settings")}>
                <Settings size={13} /> Config
              </button>
            </>
          )}

          <span className={`health ${health === "checking" ? "" : health}`} role="status">
            <span className="dot" />
            {health === "checking" ? "SYNC…" : health === "ok" ? "ONLINE" : "OFFLINE"}
          </span>
        </div>
      </header>

      {/* BODY */}
      <div className="cockpit-body">
        {/* LEFT ACTIVITY RAIL (Active Target Mode) */}
        {view === "project" && (
          <aside className="activity-rail" aria-label="Workspace navigation">
            <button
              type="button"
              className={`rail-btn${projectTab === "live" ? " active" : ""}`}
              onClick={() => setProjectTab("live")}
              title="Command & Chat Cockpit"
            >
              <Terminal size={17} strokeWidth={1.75} />
              <span>Ops</span>
            </button>

            <button
              type="button"
              className={`rail-btn${projectTab === "surface" ? " active" : ""}`}
              onClick={() => setProjectTab("surface")}
              title="Attack Surface & Recon"
            >
              <Radar size={17} strokeWidth={1.75} />
              <span>Surface</span>
            </button>

            <button
              type="button"
              className={`rail-btn${projectTab === "findings" ? " active" : ""}`}
              onClick={() => setProjectTab("findings")}
              title="Findings & Proof"
            >
              <ShieldAlert size={17} strokeWidth={1.75} />
              <span>Findings</span>
              {confirmedFindingsCount > 0 && (
                <span className="rail-badge">{confirmedFindingsCount}</span>
              )}
            </button>

            <button
              type="button"
              className={`rail-btn${projectTab === "admin" ? " active" : ""}`}
              onClick={() => setProjectTab("admin")}
              title="Scope, Reports & CVSS"
            >
              <FileSpreadsheet size={17} strokeWidth={1.75} />
              <span>Scope</span>
            </button>

            <div className="rail-divider" />

            <button
              type="button"
              className="rail-btn"
              onClick={() => setView("playbooks")}
              title="Bug Playbooks"
            >
              <BookOpen size={17} strokeWidth={1.75} />
              <span>Play</span>
            </button>

            <button
              type="button"
              className="rail-btn"
              onClick={() => setView("settings")}
              title="Global LLM & MCP Settings"
            >
              <Settings size={17} strokeWidth={1.75} />
              <span>Config</span>
            </button>

            <div className="spacer" />

            <button
              type="button"
              className="rail-btn"
              onClick={() => {
                setView("portal");
                refreshProjects();
              }}
              title="Back to All Targets"
            >
              <LayoutGrid size={17} strokeWidth={1.75} />
              <span>Targets</span>
            </button>
          </aside>
        )}

        {/* MAIN WORKSPACE CANVAS */}
        <main className="cockpit-main">
          {view === "portal" && (
            <ProjectsPortal
              onSelectProject={(id) => handleOpenProject(id)}
              onNewProject={() => setView("wizard")}
              onOpenSettings={() => setView("settings")}
              onOpenPlaybooks={() => setView("playbooks")}
            />
          )}

          {view === "wizard" && (
            <div style={{ maxWidth: 960, margin: "0 auto", padding: "24px 20px", width: "100%" }}>
              <ProjectStepperWizard
                onCancel={() => setView("portal")}
                onDone={(id) => {
                  refreshProjects();
                  handleOpenProject(id);
                }}
              />
            </div>
          )}

          {view === "settings" && (
            <div style={{ maxWidth: 1080, margin: "0 auto", padding: "24px 20px", width: "100%" }}>
              <GlobalSettings
                onBack={() => {
                  setView("portal");
                  refreshProjects();
                }}
              />
            </div>
          )}

          {view === "playbooks" && (
            <div style={{ maxWidth: 1120, margin: "0 auto", padding: "24px 20px", width: "100%" }}>
              <div className="row" style={{ justifyContent: "space-between", marginBottom: 14 }}>
                <div>
                  <span className="tac-label">Offensive Methodology</span>
                  <h2 style={{ margin: "2px 0 0", fontSize: 18 }}>Hacker Playbooks per Bug Class</h2>
                </div>
                <button type="button" className="ghost small" onClick={() => setView("portal")}>
                  <ChevronLeft size={13} /> Back to Targets
                </button>
              </div>
              <VulnClasses />
            </div>
          )}

          {view === "project" && (
            <>
              {projectTab === "live" && (
                <LiveAgentRoom pid={pid} setPid={setPid} projects={projectsList} />
              )}
              {projectTab === "surface" && (
                <SurfaceAndTools
                  pid={pid}
                  setPid={setPid}
                  projects={projectsList}
                  onNavigateToOps={() => setProjectTab("live")}
                />
              )}
              {projectTab === "findings" && (
                <FindingsWorkspace
                  pid={pid}
                  onFindingsCountUpdate={setConfirmedFindingsCount}
                  onNavigateToOps={() => setProjectTab("live")}
                />
              )}
              {projectTab === "admin" && (
                <ProjectAdmin pid={pid} setPid={setPid} projects={projectsList} />
              )}
            </>
          )}
        </main>
      </div>

      {/* CTRL+K COMMAND PALETTE */}
      {cmdOpen && (
        <div
          onClick={() => setCmdOpen(false)}
          style={{
            position: "fixed",
            inset: 0,
            background: "rgba(3, 5, 9, 0.72)",
            backdropFilter: "blur(4px)",
            display: "flex",
            alignItems: "flex-start",
            justifyContent: "center",
            paddingTop: "12vh",
            zIndex: 100,
          }}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="tac-panel"
            style={{
              width: "100%",
              maxWidth: 520,
              padding: 0,
              overflow: "hidden",
              borderColor: "var(--border-crimson)",
              boxShadow: "0 20px 60px rgba(0, 0, 0, 0.7)",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 8, padding: "10px 14px", borderBottom: "1px solid var(--border)" }}>
              <Search size={14} style={{ color: "var(--crimson)" }} />
              <input
                autoFocus
                className="mono"
                style={{ flex: 1, border: "none", background: "transparent", padding: 0, boxShadow: "none" }}
                placeholder="Jump to workspace, target, or tool..."
                value={cmdQuery}
                onChange={(e) => setCmdQuery(e.target.value)}
              />
              <span className="badge mono">ESC</span>
            </div>
            <div style={{ maxHeight: 320, overflowY: "auto", padding: 8, display: "flex", flexDirection: "column", gap: 4 }}>
              {[
                { label: "Ops & Live Chat Console", action: () => { setView("project"); setProjectTab("live"); } },
                { label: "Attack Surface & Recon Pipeline", action: () => { setView("project"); setProjectTab("surface"); } },
                { label: "Findings, Chains & Diff Replayer", action: () => { setView("project"); setProjectTab("findings"); } },
                { label: "Scope Rules, Reports & CVSS", action: () => { setView("project"); setProjectTab("admin"); } },
                { label: "Bug Playbooks", action: () => setView("playbooks") },
                { label: "Global LLM & MCP Config", action: () => setView("settings") },
                { label: "All Targets (Operations Center)", action: () => setView("portal") },
                { label: "+ Initialize New Target", action: () => setView("wizard") },
                ...projectsList.map((p) => ({
                  label: `Switch Target → #${p.id} ${p.name}`,
                  action: () => handleOpenProject(p.id),
                })),
              ]
                .filter((item) => item.label.toLowerCase().includes(cmdQuery.toLowerCase()))
                .map((item, idx) => (
                  <button
                    key={idx}
                    type="button"
                    className="nav-btn"
                    style={{ justifyContent: "flex-start", textAlign: "left", padding: "8px 10px" }}
                    onClick={() => {
                      item.action();
                      setCmdOpen(false);
                    }}
                  >
                    {item.label}
                  </button>
                ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
