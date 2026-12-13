import { useEffect, useState } from "react";
import { Search, Terminal, Radar, Globe2, ShieldAlert, FileText, ShieldCheck, Settings2, LayoutGrid, BookOpen } from "lucide-react";

type CmdItem = {
  id: string;
  label: string;
  group: string;
  icon?: any;
  action: () => void;
};

export function CommandPalette({
  open,
  onClose,
  projects,
  onSelectProject,
  onSelectTab,
  onSelectGlobal,
}: {
  open: boolean;
  onClose: () => void;
  projects: { id: number; name: string }[];
  onSelectProject: (id: number) => void;
  onSelectTab: (tab: any) => void;
  onSelectGlobal: (view: any) => void;
}) {
  const [query, setQuery] = useState("");

  useEffect(() => {
    if (!open) setQuery("");
  }, [open]);

  if (!open) return null;

  const items: CmdItem[] = [
    { id: "t-ops", label: "Operations & Live Agent", group: "Workspace", icon: Terminal, action: () => onSelectTab("ops") },
    { id: "t-recon", label: "Reconnaissance", group: "Workspace", icon: Radar, action: () => onSelectTab("recon") },
    { id: "t-surface", label: "Surface, Traffic & Graph", group: "Workspace", icon: Globe2, action: () => onSelectTab("surface") },
    { id: "t-findings", label: "Findings & POE Triage", group: "Workspace", icon: ShieldAlert, action: () => onSelectTab("findings") },
    { id: "t-reports", label: "Reports & CVSS Export", group: "Workspace", icon: FileText, action: () => onSelectTab("reports") },
    { id: "t-scope", label: "Scope & Policy Rules", group: "Workspace", icon: ShieldCheck, action: () => onSelectTab("scope") },
    { id: "t-psettings", label: "Project Settings", group: "Workspace", icon: Settings2, action: () => onSelectTab("settings") },
    { id: "g-portal", label: "All Projects Portal", group: "Global", icon: LayoutGrid, action: () => onSelectGlobal("portal") },
    { id: "g-playbooks", label: "Vulnerability Playbooks", group: "Global", icon: BookOpen, action: () => onSelectGlobal("playbooks") },
    { id: "g-settings", label: "Global LLM & Guard Settings", group: "Global", icon: Settings2, action: () => onSelectGlobal("settings") },
    ...projects.map((p) => ({
      id: `p-${p.id}`,
      label: `Switch to #${p.id} ${p.name}`,
      group: "Projects",
      icon: LayoutGrid,
      action: () => onSelectProject(p.id),
    })),
  ];

  const q = query.trim().toLowerCase();
  const filtered = q
    ? items.filter((it) => it.label.toLowerCase().includes(q) || it.group.toLowerCase().includes(q))
    : items;

  return (
    <div className="cmdk-overlay" onClick={onClose}>
      <div className="cmdk-dialog" onClick={(e) => e.stopPropagation()}>
        <div className="row" style={{ padding: "10px 12px", borderBottom: "1px solid var(--border)" }}>
          <Search size={14} className="muted" />
          <input
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Escape") onClose();
              if (e.key === "Enter" && filtered[0]) {
                filtered[0].action();
                onClose();
              }
            }}
            placeholder="Jump to workspace tab, project, or settings…"
            style={{ flex: 1, border: "none", background: "transparent", padding: 0, boxShadow: "none" }}
          />
          <span className="cmdk-kbd">ESC</span>
        </div>
        <div className="cmdk-list">
          {filtered.length === 0 ? (
            <div className="empty" style={{ border: "none" }}>No matching commands.</div>
          ) : (
            filtered.slice(0, 14).map((it) => {
              const Icon = it.icon;
              return (
                <button
                  key={it.id}
                  type="button"
                  className="cmdk-item"
                  onClick={() => {
                    it.action();
                    onClose();
                  }}
                >
                  <span className="row" style={{ gap: 8 }}>
                    {Icon && <Icon size={14} />}
                    <span>{it.label}</span>
                  </span>
                  <span className="mono xs muted">{it.group}</span>
                </button>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
