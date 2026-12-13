export type View = "portal" | "wizard" | "settings" | "playbooks" | "project";
export type ProjectTab = "ops" | "recon" | "surface" | "findings" | "reports" | "scope" | "settings";

export type RouteState = {
  view: View;
  pid: number;
  projectTab: ProjectTab;
  query: URLSearchParams;
};

const TAB_SEGMENTS: Record<ProjectTab, string> = {
  ops: "operations",
  recon: "recon",
  surface: "surface",
  findings: "findings",
  reports: "reports",
  scope: "scope",
  settings: "settings",
};

const SEGMENT_TO_TAB: Record<string, ProjectTab> = {
  operations: "ops",
  ops: "ops",
  recon: "recon",
  surface: "surface",
  findings: "findings",
  reports: "reports",
  scope: "scope",
  settings: "settings",
};

export function parseRoute(pathname: string, search: string = ""): RouteState {
  const clean = (pathname || "/").replace(/\/+$/, "") || "/";
  const parts = clean.split("/").filter(Boolean);
  const query = new URLSearchParams(search);

  if (parts.length === 0 || (parts.length === 1 && parts[0] === "projects")) {
    return { view: "portal", pid: 1, projectTab: "ops", query };
  }
  if (parts[0] === "projects" && parts[1] === "new") {
    return { view: "wizard", pid: 1, projectTab: "ops", query };
  }
  if (parts[0] === "playbooks") {
    return { view: "playbooks", pid: 1, projectTab: "ops", query };
  }
  if (parts[0] === "settings") {
    return { view: "settings", pid: 1, projectTab: "ops", query };
  }
  if (parts[0] === "projects" && parts[1]) {
    const pid = Number(parts[1]);
    if (Number.isFinite(pid) && pid > 0) {
      const tab = SEGMENT_TO_TAB[(parts[2] || "operations").toLowerCase()] || "ops";
      return { view: "project", pid, projectTab: tab, query };
    }
  }
  return { view: "portal", pid: 1, projectTab: "ops", query };
}

export function buildPath(view: View, pid: number = 1, projectTab: ProjectTab = "ops", search: string = ""): string {
  let base = "/";
  if (view === "portal") base = "/projects";
  else if (view === "wizard") base = "/projects/new";
  else if (view === "playbooks") base = "/playbooks";
  else if (view === "settings") base = "/settings";
  else if (view === "project") base = `/projects/${pid}/${TAB_SEGMENTS[projectTab] || "operations"}`;
  return search ? `${base}?${search.replace(/^\?/, "")}` : base;
}

export function navigateTo(view: View, pid: number = 1, projectTab: ProjectTab = "ops", search: string = ""): void {
  const next = buildPath(view, pid, projectTab, search);
  const cur = `${window.location.pathname}${window.location.search}`;
  if (next !== cur) {
    window.history.pushState({}, "", next);
    window.dispatchEvent(new PopStateEvent("popstate"));
  }
}
