import { useEffect, useState } from "react";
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

function Shield() {
  return (
    <svg width="24" height="24" viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path d="M12 2l8 3v6c0 5-3.5 9.3-8 11-4.5-1.7-8-6-8-11V5l8-3z" stroke="#2dd4bf" strokeWidth="1.8" fill="#0f766e33" />
      <path d="M9 12l2 2 4-4" stroke="#2dd4bf" strokeWidth="1.8" fill="none" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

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
      <select aria-label="active project" value={pid} onChange={(e) => setPid(Number(e.target.value))}>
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
      value={pid}
      onChange={(e) => setPid(Number(e.target.value))}
      style={{ width: 80 }}
    />
  );
}

export default function App() {
  // Navigation hierarchy:
  // "portal": Entry dashboard listing projects, "+ New Project", and "Settings"
  // "wizard": Stepper wizard to add a new project from most to least important
  // "settings": Global settings (API keys, MCP config, guardrails)
  // "playbooks": Global hacker playbooks per bug class (view + edit)
  // "project": Inside an active project workspace with 4 focused tabs
  const [view, setView] = useState<"portal" | "wizard" | "settings" | "playbooks" | "project">("portal");
  const [projectTab, setProjectTab] = useState<"live" | "findings" | "surface" | "admin">("live");

  const [pid, setPid] = useState<number>(1);
  const [projectsList, setProjectsList] = useState<{ id: number; name: string }[]>([]);
  const [currentProjectName, setCurrentProjectName] = useState<string>("");
  const [confirmedFindingsCount, setConfirmedFindingsCount] = useState<number>(0);
  const [health, setHealth] = useState<"checking" | "ok" | "down">("checking");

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

  const handleOpenProject = (id: number, autoLaunch = false) => {
    setPid(id);
    const proj = projectsList.find((p) => p.id === id);
    if (proj) setCurrentProjectName(proj.name);
    setProjectTab(autoLaunch ? "live" : "live");
    setView("project");
  };

  return (
    <div className="shell">
      {/* ================= MODE A: ENTRY DASHBOARD / SETTINGS / WIZARD ================= */}
      {view !== "project" ? (
        <div style={{ flex: 1, display: "flex", flexDirection: "column", height: "100vh", overflow: "hidden" }}>
          {/* Minimal Top Brand Bar */}
          <header className="topbar" style={{ padding: "14px 28px", borderBottom: "1px solid var(--border)" }}>
            <div className="row" style={{ margin: 0, gap: 12, alignItems: "center" }}>
              <Shield />
              <div style={{ display: "flex", flexDirection: "column" }}>
                <span style={{ fontWeight: 800, fontSize: 16, letterSpacing: "-0.02em", color: "var(--text)" }}>
                  AegisAI Hackbot
                </span>
                <span className="muted" style={{ fontSize: 11 }}>Autonomous Security Research Platform</span>
              </div>
            </div>

            <div className="spacer" />

            <div className="row" style={{ margin: 0, gap: 14, alignItems: "center" }}>
              <span className={`health ${health === "checking" ? "" : health}`} role="status">
                <span className="dot" />
                {health === "checking" ? "connecting…" : health === "ok" ? "backend ready" : "backend offline"}
              </span>

              {view === "portal" && (
                <button
                  className="ghost small"
                  onClick={() => setView("playbooks")}
                  style={{ display: "flex", alignItems: "center", gap: 6 }}
                >
                  📚 Bug Playbooks
                </button>
              )}
              {view === "portal" && (
                <button
                  className="ghost small"
                  onClick={() => setView("settings")}
                  style={{ display: "flex", alignItems: "center", gap: 6 }}
                >
                  ⚙️ Global Settings
                </button>
              )}

              {view !== "portal" && (
                <button
                  className="ghost small"
                  onClick={() => {
                    setView("portal");
                    refreshProjects();
                  }}
                >
                  ← Back to Projects
                </button>
              )}
            </div>
          </header>

          {/* Sub-view Area */}
          <main style={{ flex: 1, overflowY: "auto", padding: "28px", maxWidth: 1280, margin: "0 auto", width: "100%" }}>
            {view === "portal" && (
              <ProjectsPortal
                onSelectProject={(id) => handleOpenProject(id)}
                onNewProject={() => setView("wizard")}
                onOpenSettings={() => setView("settings")}
                onOpenPlaybooks={() => setView("playbooks")}
              />
            )}

            {view === "wizard" && (
              <ProjectStepperWizard
                onCancel={() => setView("portal")}
                onDone={(id, autoLaunch) => {
                  refreshProjects();
                  handleOpenProject(id, autoLaunch);
                }}
              />
            )}

            {view === "settings" && (
              <GlobalSettings
                onBack={() => {
                  setView("portal");
                  refreshProjects();
                }}
              />
            )}

            {view === "playbooks" && (
              <div style={{ maxWidth: 1080, margin: "0 auto", padding: "24px 16px", width: "100%" }}>
                <div className="row" style={{ justifyContent: "space-between", alignItems: "center", marginBottom: 16 }}>
                  <h2 style={{ margin: 0 }}>📚 Hacker Playbooks per Bug Class</h2>
                  <button type="button" className="ghost small" onClick={() => setView("portal")}>
                    ← Back to Projects
                  </button>
                </div>
                <VulnClasses />
              </div>
            )}
          </main>
        </div>
      ) : (
        /* ================= MODE B: ACTIVE PROJECT WORKSPACE ================= */
        <div style={{ flex: 1, display: "flex", flexDirection: "column", height: "100vh", overflow: "hidden" }}>
          {/* Mission Navigation Header */}
          <header
            className="topbar"
            style={{
              padding: "10px 24px",
              borderBottom: "1px solid var(--border)",
              background: "#070b14",
              display: "flex",
              alignItems: "center",
              gap: 16,
            }}
          >
            {/* Exit to Home */}
            <button
              className="ghost small"
              onClick={() => {
                setView("portal");
                refreshProjects();
              }}
              style={{ padding: "6px 12px", fontSize: 12 }}
            >
              ← All Projects
            </button>

            <div style={{ height: 20, width: 1, background: "var(--border)" }} />

            {/* Active Target Info */}
            <div className="row" style={{ margin: 0, gap: 10, alignItems: "center" }}>
              <Shield />
              <div>
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  <strong style={{ fontSize: 14 }}>{currentProjectName || `Project #${pid}`}</strong>
                  <span className="badge t1" style={{ fontSize: 10 }}>ID #{pid}</span>
                </div>
              </div>
            </div>

            {/* In-Mission 4-Tab Navigation */}
            <div className="row" style={{ margin: "0 0 0 24px", gap: 6, flex: 1 }}>
              <button
                type="button"
                className={`nav-btn${projectTab === "live" ? " active" : ""}`}
                style={{
                  width: "auto",
                  padding: "6px 14px",
                  borderRadius: 6,
                  fontSize: 13,
                  fontWeight: 600,
                }}
                onClick={() => setProjectTab("live")}
              >
                💬 Live Mission &amp; Steering
              </button>

              <button
                type="button"
                className={`nav-btn${projectTab === "findings" ? " active" : ""}`}
                style={{
                  width: "auto",
                  padding: "6px 14px",
                  borderRadius: 6,
                  fontSize: 13,
                  fontWeight: 600,
                  display: "flex",
                  alignItems: "center",
                  gap: 6,
                }}
                onClick={() => setProjectTab("findings")}
              >
                <span>🎯 Findings &amp; Proof</span>
                {confirmedFindingsCount > 0 && (
                  <span
                    className="badge allowed"
                    style={{ fontSize: 10, padding: "1px 6px", borderRadius: 10 }}
                  >
                    {confirmedFindingsCount}
                  </span>
                )}
              </button>

              <button
                type="button"
                className={`nav-btn${projectTab === "surface" ? " active" : ""}`}
                style={{
                  width: "auto",
                  padding: "6px 14px",
                  borderRadius: 6,
                  fontSize: 13,
                  fontWeight: 600,
                }}
                onClick={() => setProjectTab("surface")}
              >
                🌐 Attack Surface &amp; Tools
              </button>

              <button
                type="button"
                className={`nav-btn${projectTab === "admin" ? " active" : ""}`}
                style={{
                  width: "auto",
                  padding: "6px 14px",
                  borderRadius: 6,
                  fontSize: 13,
                  fontWeight: 600,
                }}
                onClick={() => setProjectTab("admin")}
              >
                ⚙️ Scope &amp; Reports
              </button>
            </div>

            <div className="spacer" />

            {/* Quick Project Switcher & Status */}
            <div className="row" style={{ margin: 0, gap: 10, alignItems: "center" }}>
              <PidPicker
                pid={pid}
                setPid={(newPid) => {
                  setPid(newPid);
                  const p = projectsList.find((x) => x.id === newPid);
                  if (p) setCurrentProjectName(p.name);
                }}
                projects={projectsList}
              />
              <span className={`health ${health === "checking" ? "" : health}`} role="status">
                <span className="dot" />
                {health === "ok" ? "connected" : "offline"}
              </span>
            </div>
          </header>

          {/* Active Tab Screen Area */}
          <main style={{ flex: 1, overflowY: "auto", padding: "20px 28px" }}>
            {projectTab === "live" && (
              <LiveAgentRoom
                pid={pid}
                setPid={setPid}
                projects={projectsList}
              />
            )}

            {projectTab === "findings" && (
              <FindingsWorkspace
                pid={pid}
                onFindingsCountUpdate={setConfirmedFindingsCount}
              />
            )}

            {projectTab === "surface" && (
              <SurfaceAndTools
                pid={pid}
                setPid={setPid}
                projects={projectsList}
              />
            )}

            {projectTab === "admin" && (
              <ProjectAdmin
                pid={pid}
                setPid={setPid}
                projects={projectsList}
              />
            )}
          </main>
        </div>
      )}
    </div>
  );
}
