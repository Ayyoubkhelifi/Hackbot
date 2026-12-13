import { useEffect, useState, type ReactNode } from "react";
import {
  Crosshair,
  Terminal,
  Radar,
  ShieldAlert,
  Globe2,
  FileText,
  ShieldCheck,
  Settings2,
  BookOpen,
  LayoutGrid,
  SlidersHorizontal,
} from "lucide-react";
import "./styles.css";
import { api } from "./api/client";
import { ProjectsPortal } from "./pages/ProjectsPortal";
import { ProjectStepperWizard } from "./components/ProjectStepperWizard";
import { PageHeader } from "./components/PageHeader";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { CommandPalette } from "./components/CommandPalette";
import { GlobalSettings } from "./pages/GlobalSettings";
import { VulnClasses } from "./pages/VulnClasses";
import { LiveAgentRoom } from "./pages/LiveAgentRoom";
import { FindingsWorkspace } from "./pages/FindingsWorkspace";
import { SurfaceAndTools } from "./pages/SurfaceAndTools";
import { ReportsPage } from "./pages/ReportsPage";
import { ScopePage } from "./pages/ScopePage";
import { ProjectSettings } from "./components/ProjectSettings";
import { ReconPanel } from "./components/ReconPanel";
import { buildPath, navigateTo, parseRoute, type ProjectTab, type View } from "./router";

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
        value={pid}
        onChange={(e) => setPid(Number(e.target.value))}
        style={{ minWidth: 160 }}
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
      style={{ width: 88 }}
    />
  );
}

function SidebarLink({
  icon,
  label,
  active,
  count,
  onClick,
}: {
  icon: ReactNode;
  label: string;
  active?: boolean;
  count?: number;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      className={`sidebar-link${active ? " active" : ""}`}
      onClick={onClick}
      title={label}
    >
      {icon}
      <span>{label}</span>
      {count != null && count > 0 && <span className="sidebar-count">{count}</span>}
    </button>
  );
}

export default function App() {
  const initial = parseRoute(window.location.pathname, window.location.search);
  const [view, setView] = useState<View>(initial.view);
  const [projectTab, setProjectTab] = useState<ProjectTab>(initial.projectTab);

  const [pid, setPid] = useState<number>(initial.pid);
  const [projectsList, setProjectsList] = useState<{ id: number; name: string }[]>([]);
  const [currentProjectName, setCurrentProjectName] = useState<string>("");
  const [confirmedFindingsCount, setConfirmedFindingsCount] = useState<number>(0);
  const [surfaceRunId, setSurfaceRunId] = useState<string | undefined>(undefined);
  const [health, setHealth] = useState<"checking" | "ok" | "down">("checking");
  const [cmdOpen, setCmdOpen] = useState(false);

  useEffect(() => {
    const onPopState = () => {
      const next = parseRoute(window.location.pathname, window.location.search);
      setView(next.view);
      setProjectTab(next.projectTab);
      if (next.view === "project") setPid(next.pid);
    };
    window.addEventListener("popstate", onPopState);
    // Normalize bare "/" to "/projects" without adding extra history entry
    if (window.location.pathname === "/") {
      window.history.replaceState({}, "", buildPath("portal"));
    }
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCmdOpen((v) => !v);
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

  const openPortal = () => {
    navigateTo("portal");
    refreshProjects();
  };

  const openProject = (id: number, tab: ProjectTab = "ops", search: string = "") => {
    setPid(id);
    setSurfaceRunId(undefined);
    const proj = projectsList.find((p) => p.id === id);
    if (proj) setCurrentProjectName(proj.name);
    navigateTo("project", id, tab, search);
  };

  const openTab = (tab: ProjectTab, search: string = "") => {
    navigateTo("project", pid, tab, search);
  };

  const isGlobalView = view !== "project";

  return (
    <div className="cockpit-shell">
      <header className="app-topbar">
        <div className="brand-lockup" onClick={openPortal}>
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
            <div className="row" style={{ gap: 8, flexWrap: "nowrap" }}>
              <span className="tac-label">Project</span>
              {projectsList.length > 0 ? (
                <select
                  aria-label="active project"
                  value={pid}
                  onChange={(e) => {
                    const id = Number(e.target.value);
                    setPid(id);
                    setSurfaceRunId(undefined);
                    const p = projectsList.find((x) => x.id === id);
                    if (p) setCurrentProjectName(p.name);
                    navigateTo("project", id, projectTab);
                  }}
                  style={{ minWidth: 180 }}
                >
                  {projectsList.map((p) => (
                    <option key={p.id} value={p.id}>
                      #{p.id} {p.name}
                    </option>
                  ))}
                </select>
              ) : (
                <span className="mono small">#{pid}</span>
              )}
            </div>
          </>
        )}

        <div className="spacer" />

        <button type="button" className="cmdk-trigger" onClick={() => setCmdOpen(true)}>
          <span>Quick jump…</span>
          <span className="cmdk-kbd">Ctrl K</span>
        </button>

        <span className={`health ${health === "checking" ? "" : health}`} role="status">
          <span className="dot" />
          {health === "checking" ? "SYNC…" : health === "ok" ? "ONLINE" : "OFFLINE"}
        </span>
      </header>

      <CommandPalette
        open={cmdOpen}
        onClose={() => setCmdOpen(false)}
        projects={projectsList}
        onSelectProject={(id) => openProject(id)}
        onSelectTab={(tab) => openTab(tab)}
        onSelectGlobal={(v) => navigateTo(v)}
      />

      <div className="app-body">
        <aside className="sidebar" aria-label="Main navigation">
          {isGlobalView ? (
            <div className="sidebar-section">
              <div className="sidebar-heading">Global</div>
              <SidebarLink
                icon={<LayoutGrid size={16} />}
                label="Projects"
                active={view === "portal" || view === "wizard"}
                onClick={openPortal}
              />
              <SidebarLink
                icon={<BookOpen size={16} />}
                label="Playbooks"
                active={view === "playbooks"}
                onClick={() => navigateTo("playbooks")}
              />
              <SidebarLink
                icon={<SlidersHorizontal size={16} />}
                label="Global settings"
                active={view === "settings"}
                onClick={() => navigateTo("settings")}
              />
            </div>
          ) : (
            <>
              <div className="sidebar-section">
                <div className="sidebar-heading">Workspace</div>
                <SidebarLink
                  icon={<Terminal size={16} />}
                  label="Operations"
                  active={projectTab === "ops"}
                  onClick={() => openTab("ops")}
                />
                <SidebarLink
                  icon={<Radar size={16} />}
                  label="Recon"
                  active={projectTab === "recon"}
                  onClick={() => openTab("recon")}
                />
                <SidebarLink
                  icon={<Globe2 size={16} />}
                  label="Surface"
                  active={projectTab === "surface"}
                  onClick={() => openTab("surface")}
                />
                <SidebarLink
                  icon={<ShieldAlert size={16} />}
                  label="Findings"
                  active={projectTab === "findings"}
                  count={confirmedFindingsCount}
                  onClick={() => openTab("findings")}
                />
              </div>

              <div className="sidebar-section">
                <div className="sidebar-heading">Output</div>
                <SidebarLink
                  icon={<FileText size={16} />}
                  label="Reports"
                  active={projectTab === "reports"}
                  onClick={() => openTab("reports")}
                />
              </div>

              <div className="sidebar-section">
                <div className="sidebar-heading">Setup</div>
                <SidebarLink
                  icon={<ShieldCheck size={16} />}
                  label="Scope"
                  active={projectTab === "scope"}
                  onClick={() => openTab("scope")}
                />
                <SidebarLink
                  icon={<Settings2 size={16} />}
                  label="Project settings"
                  active={projectTab === "settings"}
                  onClick={() => openTab("settings")}
                />
              </div>

              <div className="sidebar-section grow">
                <div className="sidebar-heading">Global</div>
                <SidebarLink
                  icon={<LayoutGrid size={16} />}
                  label="All projects"
                  onClick={openPortal}
                />
                <SidebarLink
                  icon={<BookOpen size={16} />}
                  label="Playbooks"
                  onClick={() => navigateTo("playbooks")}
                />
                <SidebarLink
                  icon={<SlidersHorizontal size={16} />}
                  label="Global settings"
                  onClick={() => navigateTo("settings")}
                />
              </div>
            </>
          )}
        </aside>

        <main className="main-scroll">
          <ErrorBoundary key={`${view}-${view === "project" ? projectTab : ""}-${pid}`}>
          {view === "portal" && (
            <ProjectsPortal
              onSelectProject={(id) => openProject(id)}
              onNewProject={() => navigateTo("wizard")}
            />
          )}

          {view === "wizard" && (
            <div className="page narrow">
              <ProjectStepperWizard
                onCancel={openPortal}
                onDone={(id) => {
                  refreshProjects();
                  openProject(id);
                }}
              />
            </div>
          )}

          {view === "settings" && (
            <div className="page narrow">
              <GlobalSettings onBack={openPortal} />
            </div>
          )}

          {view === "playbooks" && (
            <div className="page">
              <PageHeader
                eyebrow="Knowledge base"
                title="Playbooks"
                subtitle="Hacker methodology for each vulnerability class. Edits apply immediately to matching, test plans, and the agent."
              />
              <VulnClasses />
            </div>
          )}

          {view === "project" && (
            <>
              {projectTab === "ops" && <LiveAgentRoom pid={pid} />}
              {projectTab === "recon" && (
                <ReconPanel
                  pid={pid}
                  onOpenSurface={(runId) => {
                    setSurfaceRunId(runId);
                    openTab("surface");
                  }}
                />
              )}
              {projectTab === "surface" && (
                <SurfaceAndTools
                  pid={pid}
                  initialRunId={surfaceRunId}
                  onNavigateToOps={() => openTab("ops")}
                />
              )}
              {projectTab === "findings" && (
                <FindingsWorkspace
                  pid={pid}
                  onFindingsCountUpdate={setConfirmedFindingsCount}
                  onNavigateToOps={(search?: string) => openTab("ops", search || "")}
                />
              )}
              {projectTab === "reports" && <ReportsPage pid={pid} />}
              {projectTab === "scope" && <ScopePage pid={pid} />}
              {projectTab === "settings" && (
                <div className="page narrow">
                  <PageHeader
                    eyebrow="Project"
                    title="Project settings"
                    subtitle={`AI model overrides and tool connections for ${currentProjectName || `project #${pid}`}.`}
                  />
                  <ProjectSettings pid={pid} />
                </div>
              )}
            </>
          )}
          </ErrorBoundary>
        </main>
      </div>
    </div>
  );
}
