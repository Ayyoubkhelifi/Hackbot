import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  AlertTriangle,
  ChevronRight,
  Copy,
  Crosshair,
  ExternalLink,
  FileCode,
  Files,
  FolderSearch,
  Globe2,
  KeyRound,
  Layers,
  Link2,
  ListTree,
  Maximize2,
  Minimize2,
  Network,
  PanelLeft,
  Play,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  Zap,
} from "lucide-react";
import { api } from "../api/client";
import { PageHeader } from "../components/PageHeader";

type Tab = "map" | "subdomains" | "urls" | "endpoints" | "files" | "params" | "other";

type AnyRec = Record<string, any>;

const TAB_META: { id: Tab; label: string; icon: ReactNode; key: string }[] = [
  { id: "map", label: "Map", icon: <Network size={13} />, key: "" },
  { id: "subdomains", label: "Subdomains", icon: <Globe2 size={13} />, key: "subdomains" },
  { id: "urls", label: "URLs", icon: <Link2 size={13} />, key: "urls" },
  { id: "endpoints", label: "Endpoints", icon: <FileCode size={13} />, key: "endpoints" },
  { id: "files", label: "Files", icon: <Files size={13} />, key: "files" },
  { id: "params", label: "Parameters", icon: <ListTree size={13} />, key: "params" },
  { id: "other", label: "Other findings", icon: <FolderSearch size={13} />, key: "other" },
];

const PRIORITY_ORDER: Record<string, number> = { critical: 0, high: 1, normal: 2, low: 3 };

function copyText(text: string) {
  if (navigator.clipboard) navigator.clipboard.writeText(text).catch(() => {});
}

function hostRows(surface: AnyRec | null, host: string | null) {
  if (!surface) return [] as AnyRec[];
  const key = (rec: AnyRec) => String(rec.host || "");
  const rows = (surface.urls || []) as AnyRec[];
  return host ? rows.filter((r) => key(r) === host) : rows;
}

function limitRows(rows: AnyRec[], limit = 500) {
  return rows.slice(0, limit);
}

function tabCount(surface: AnyRec | null, tab: Tab, host: string | null): number {
  if (!surface) return 0;
  switch (tab) {
    case "subdomains":
      return (surface.subdomains || []).length;
    case "urls":
      return hostRows(surface, host).length;
    case "endpoints":
      return ((surface.endpoints || []) as AnyRec[]).filter((e) => !host || e.host === host).length;
    case "files":
      return ((surface.files || []) as AnyRec[]).filter((f) => !host || f.host === host).length;
    case "params":
      return ((surface.params || []) as AnyRec[]).filter((p) => !host || p.host === host).length;
    case "other":
      return Object.values(surface.others || {}).reduce(
        (n: number, arr: any) => n + (Array.isArray(arr) ? arr.length : 0),
        0
      );
    default:
      return 0;
  }
}

function statusClass(status: number): string {
  if (status >= 200 && status < 300) return "ok";
  if (status >= 300 && status < 400) return "amber";
  if (status >= 400) return "risk-high";
  return "";
}

function kindBadge(kind: string): string {
  switch (kind) {
    case "api":
      return "violet";
    case "admin":
      return "risk-high";
    case "file":
      return "amber";
    case "asset":
      return "cyan";
    case "param":
      return "emerald";
    default:
      return "";
  }
}

/* ------------------------------------------------------------------ */
/* Map                                                                 */
/* ------------------------------------------------------------------ */

type MapNode = {
  id: string;
  label: string;
  sub?: string;
  type: "root" | "host" | "endpoint" | "file" | "param";
  live?: boolean;
  status?: number;
  priority?: string;
  onClick?: () => void;
};

function SurfaceMap({
  surface,
  selectedHost,
  onSelectHost,
  onSelectEndpoint,
  isFullscreen,
  onToggleFullscreen,
}: {
  surface: AnyRec;
  selectedHost: string | null;
  onSelectHost: (host: string | null) => void;
  onSelectEndpoint: (endpoint: AnyRec) => void;
  isFullscreen: boolean;
  onToggleFullscreen: () => void;
}) {
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const [mapW, setMapW] = useState(620);
  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    const measure = () => setMapW(el.clientWidth || 620);
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    window.addEventListener("resize", measure);
    return () => {
      ro.disconnect();
      window.removeEventListener("resize", measure);
    };
  }, []);

  const cols: MapNode[][] = [];
  const root: MapNode = {
    id: "root",
    label: surface.domain || "target",
    sub: `${surface.counts?.live_hosts ?? 0} live · ${surface.counts?.subdomains ?? 0} hosts`,
    type: "root",
    onClick: () => onSelectHost(null),
  };

  const hosts = (surface.subdomains || []) as AnyRec[];
  const selected = hosts.find((h) => h.host === selectedHost);

  if (!selectedHost) {
    cols.push([root]);
    cols.push(
      hosts.slice(0, 18).map((h) => ({
        id: `host-${h.host}`,
        label: h.host,
        sub: `${h.live ? `LIVE ${h.status || ""}` : "not live"} · ${h.endpoints || 0} ep · ${h.urls || 0} url`,
        type: "host" as const,
        live: !!h.live,
        status: h.status || 0,
        onClick: () => onSelectHost(h.host),
      }))
    );
  } else {
    // When a host is selected the breadcrumb already carries the root
    // context, so start the map at the host. This puts its endpoints in the
    // first screenful instead of hiding them off the right edge.
    cols.push([
      {
        id: `host-${selectedHost}`,
        label: selectedHost,
        sub: `${selected?.live ? `LIVE ${selected?.status || ""}` : "not live"} · ${selected?.title || "no title"}`,
        type: "host",
        live: !!selected?.live,
        status: selected?.status || 0,
      },
    ]);
    const eps = ((surface.endpoints || []) as AnyRec[])
      .filter((e) => e.host === selectedHost)
      .sort((a, b) => (PRIORITY_ORDER[a.priority] ?? 9) - (PRIORITY_ORDER[b.priority] ?? 9));
    cols.push(
      eps.slice(0, 14).map((e) => ({
        id: `ep-${e.id}`,
        label: `${e.method} ${e.path}`,
        sub: `${e.priority}${e.params?.length ? ` · ${e.params.length} param` : ""}`,
        type: "endpoint" as const,
        priority: e.priority,
        onClick: () => onSelectEndpoint(e),
      }))
    );
    const leaves: MapNode[] = [];
    const files = ((surface.files || []) as AnyRec[]).filter((f) => f.host === selectedHost).slice(0, 8);
    for (const f of files) {
      leaves.push({
        id: `file-${f.url}`,
        label: f.path,
        sub: `${f.sensitive ? "SENSITIVE" : "asset"} · .${f.ext || "?"}`,
        type: "file",
        onClick: () => copyText(f.url),
      });
    }
    const params = ((surface.params || []) as AnyRec[]).filter((p) => p.host === selectedHost).slice(0, 8);
    for (const p of params) {
      leaves.push({
        id: `param-${p.endpoint_id}-${p.name}`,
        label: `${p.name}`,
        sub: p.endpoint,
        type: "param",
        onClick: () => copyText(p.url || ""),
      });
    }
    if (leaves.length > 0) cols.push(leaves);
  }

  const nodeH = 54;
  const gapY = 14;
  const pad = 24;
  const headerH = 20;
  const gapX = cols.length <= 2 ? 34 : 56;
  // Fit the two-column root view into the available panel width on narrow
  // screens instead of forcing a mostly-hidden horizontal scrollbar. Focal
  // (4-column) views may still scroll horizontally by design.
  const nodeW = Math.max(
    154,
    Math.min(
      238,
      Math.floor((Math.max(mapW, 360) - pad * 2 - gapX * (cols.length - 1)) / Math.max(cols.length, 1))
    )
  );
  const rows = Math.max(...cols.map((c) => c.length), 1);
  const totalH = Math.max(240, headerH + rows * (nodeH + gapY) + pad * 2);
  const totalW = pad * 2 + cols.length * nodeW + (cols.length - 1) * gapX;

  const pos = (col: number, row: number) => {
    // Top-align every lane: on narrow screens the graph scrolls, and the
    // root must be the first thing visible instead of being vertically
    // centred far below the fold.
    return {
      x: pad + col * (nodeW + gapX),
      y: headerH + pad + row * (nodeH + gapY),
    };
  };

  const links: { x1: number; y1: number; x2: number; y2: number; key: string }[] = [];
  for (let c = 0; c < cols.length - 1; c++) {
    for (let i = 0; i < cols[c].length; i++) {
      for (let j = 0; j < cols[c + 1].length; j++) {
        const a = pos(c, i);
        const b = pos(c + 1, j);
        links.push({
          x1: a.x + nodeW,
          y1: a.y + nodeH / 2,
          x2: b.x,
          y2: b.y + nodeH / 2,
          key: `${cols[c][i].id}->${cols[c + 1][j].id}`,
        });
      }
    }
  }

  return (
    <div
      ref={wrapRef}
      className={`recon-map${isFullscreen ? " recon-map-fullscreen" : ""}`}
      style={
        isFullscreen
          ? {
              position: "fixed",
              top: 0,
              left: 0,
              right: 0,
              bottom: 0,
              width: "100vw",
              height: "100vh",
              zIndex: 9999,
              background: "var(--bg-void)",
              padding: "16px 20px",
              display: "flex",
              flexDirection: "column",
              gap: 10,
            }
          : undefined
      }
    >
      <div className="recon-map-legend">
        <span><i className="dot root" /> target</span>
        <span><i className="dot host" /> subdomain</span>
        <span><i className="dot endpoint" /> endpoint</span>
        <span><i className="dot file" /> file / param</span>
        {selectedHost && (
          <button type="button" className="ghost small" onClick={() => onSelectHost(null)}>
            Back to all subdomains
          </button>
        )}
        <button
          type="button"
          className={`small ${isFullscreen ? "primary" : ""}`}
          style={{ marginLeft: "auto" }}
          onClick={() => {
            const next = !isFullscreen;
            onToggleFullscreen();
            try {
              if (next && wrapRef.current?.requestFullscreen && !document.fullscreenElement) {
                wrapRef.current.requestFullscreen().catch(() => {});
              } else if (!next && document.fullscreenElement) {
                document.exitFullscreen().catch(() => {});
              }
            } catch {
              // CSS fixed 100vw x 100vh fallback handles it
            }
          }}
          title="Toggle full screen (Ctrl+F)"
        >
          {isFullscreen ? <Minimize2 size={12} /> : <Maximize2 size={12} />}
          {isFullscreen ? "Exit Full Screen (Esc)" : "Full Screen (Ctrl+F)"}
        </button>
      </div>
      <div
        className="recon-map-scroll"
        ref={scrollRef}
        style={isFullscreen ? { flex: 1, minHeight: 0, maxHeight: "none", height: "100%" } : undefined}
      >
        <div style={{ width: totalW, height: totalH, position: "relative" }}>
          <svg width={totalW} height={totalH} className="recon-map-lines" aria-hidden="true">
            {links.map((l) => (
              <path
                key={l.key}
                d={`M ${l.x1} ${l.y1} C ${l.x1 + 50} ${l.y1}, ${l.x2 - 50} ${l.y2}, ${l.x2} ${l.y2}`}
                fill="none"
                stroke="rgba(148,163,184,0.22)"
                strokeWidth="1.2"
              />
            ))}
          </svg>
          {cols.map((col, c) =>
            col.map((n, r) => {
              const p = pos(c, r);
              return (
                <button
                  key={n.id}
                  type="button"
                  className={`recon-node ${n.type}${n.live ? " live" : ""}${n.status ? ` s-${statusClass(n.status)}` : ""}`}
                  style={{ left: p.x, top: p.y, width: nodeW, height: nodeH }}
                  onClick={n.onClick}
                  title={n.sub || n.label}
                >
                  <span className="recon-node-dot" />
                  <span className="recon-node-text">
                    <span className="recon-node-label mono">{n.label}</span>
                    <span className="recon-node-sub">{n.sub}</span>
                  </span>
                </button>
              );
            })
          )}
        </div>
      </div>
      {!selectedHost && hosts.length > 18 && (
        <p className="xs muted" style={{ margin: "8px 2px 0" }}>
          Showing the 18 highest-signal subdomains of {hosts.length}. Pick one in the rail or search to focus the map.
        </p>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Small shared table pieces                                           */
/* ------------------------------------------------------------------ */

function MiniStat({ label, value, tone }: { label: string; value: React.ReactNode; tone?: string }) {
  return (
    <div className="recon-mini-stat">
      <span className="mono xs muted">{label}</span>
      <span className={`mono ${tone || ""}`}>{value}</span>
    </div>
  );
}

function TableNote({ shown, total }: { shown: number; total: number }) {
  if (total <= shown) return null;
  return <div className="xs muted" style={{ padding: "6px 2px" }}>Showing {shown} of {total}. Use the filter to narrow the list.</div>;
}

/* ------------------------------------------------------------------ */
/* Main explorer                                                       */
/* ------------------------------------------------------------------ */

export function ReconSurface({
  pid,
  initialRunId,
  onNavigateToOps,
}: {
  pid: number;
  initialRunId?: string;
  onNavigateToOps?: () => void;
}) {
  const [runs, setRuns] = useState<AnyRec[]>([]);
  const [runId, setRunId] = useState<string>(initialRunId || "");
  const [surface, setSurface] = useState<AnyRec | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [tab, setTab] = useState<Tab>("map");
  const [query, setQuery] = useState("");
  const [selectedHost, setSelectedHost] = useState<string | null>(null);
  const [selectedEndpoint, setSelectedEndpoint] = useState<AnyRec | null>(null);
  const [copied, setCopied] = useState("");
  const [showRail, setShowRail] = useState(false);
  const [isFullscreen, setIsFullscreen] = useState(false);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "f" && tab === "map") {
        e.preventDefault();
        e.stopPropagation();
        setIsFullscreen((v) => !v);
      } else if (e.key === "Escape" && isFullscreen) {
        setIsFullscreen(false);
      }
    };
    const onFsChange = () => {
      if (!document.fullscreenElement) {
        // Keep in sync if user pressed browser Esc
        setIsFullscreen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown, true);
    document.addEventListener("fullscreenchange", onFsChange);
    return () => {
      window.removeEventListener("keydown", onKeyDown, true);
      document.removeEventListener("fullscreenchange", onFsChange);
    };
  }, [tab, isFullscreen]);

  const load = async () => {
    try {
      setLoading(true);
      setError("");
      const list = await api.reconRuns(pid);
      const ordered = [...list].sort((a, b) => String(a.started_at || "").localeCompare(String(b.started_at || "")));
      setRuns(ordered);
      const wanted = initialRunId || runId || ordered[ordered.length - 1]?.run_id || "";
      const chosen = ordered.find((r) => r.run_id === wanted) || ordered[ordered.length - 1];
      if (chosen && chosen.run_id !== runId) setRunId(String(chosen.run_id));
      if (!chosen) {
        setSurface(null);
        return;
      }
      const data = await api.reconRunSurface(pid, String(chosen.run_id));
      setSurface(data);
    } catch (e: any) {
      setSurface(null);
      setError(String(e?.message || e));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    setSelectedHost(null);
    setSelectedEndpoint(null);
    setRunId(initialRunId || "");
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pid, initialRunId]);

  useEffect(() => {
    if (!runId) return;
    let alive = true;
    (async () => {
      try {
        setLoading(true);
        setError("");
        const data = await api.reconRunSurface(pid, runId);
        if (alive) {
          setSurface(data);
          setSelectedHost((prev) => (prev && (data.subdomains || []).some((h: AnyRec) => h.host === prev) ? prev : null));
        }
      } catch (e: any) {
        if (alive) setError(String(e?.message || e));
      } finally {
        if (alive) setLoading(false);
      }
    })();
    return () => {
      alive = false;
    };
  }, [pid, runId]);

  const subdomains = (surface?.subdomains || []) as AnyRec[];
  const selected = subdomains.find((h) => h.host === selectedHost) || null;
  const q = query.trim().toLowerCase();

  const filteredHosts = useMemo(
    () =>
      subdomains.filter(
        (h) =>
          !q ||
          String(h.host).toLowerCase().includes(q) ||
          String(h.title || "").toLowerCase().includes(q) ||
          String(h.tech || "").toLowerCase().includes(q)
      ),
    [subdomains, q]
  );

  const urls = useMemo(() => {
    const rows = hostRows(surface, selectedHost);
    return q ? rows.filter((r) => String(r.url).toLowerCase().includes(q) || String(r.path).toLowerCase().includes(q)) : rows;
  }, [surface, selectedHost, q]);

  const endpoints = useMemo(() => {
    let rows = ((surface?.endpoints || []) as AnyRec[]).filter((e) => !selectedHost || e.host === selectedHost);
    if (q) {
      rows = rows.filter(
        (e) =>
          String(e.path).toLowerCase().includes(q) ||
          String(e.host).toLowerCase().includes(q) ||
          String(e.method).toLowerCase().includes(q)
      );
    }
    return [...rows].sort(
      (a, b) => (PRIORITY_ORDER[a.priority] ?? 9) - (PRIORITY_ORDER[b.priority] ?? 9) || String(a.path).localeCompare(String(b.path))
    );
  }, [surface, selectedHost, q]);

  const files = useMemo(() => {
    let rows = ((surface?.files || []) as AnyRec[]).filter((f) => !selectedHost || f.host === selectedHost);
    if (q) rows = rows.filter((f) => String(f.url).toLowerCase().includes(q) || String(f.ext).toLowerCase().includes(q));
    return [...rows].sort((a, b) => Number(!!b.sensitive) - Number(!!a.sensitive) || String(a.path).localeCompare(String(b.path)));
  }, [surface, selectedHost, q]);

  const params = useMemo(() => {
    let rows = ((surface?.params || []) as AnyRec[]).filter((p) => !selectedHost || p.host === selectedHost);
    if (q) rows = rows.filter((p) => String(p.name).toLowerCase().includes(q) || String(p.url).toLowerCase().includes(q));
    return rows;
  }, [surface, selectedHost, q]);

  const others = (surface?.others || {}) as AnyRec;

  const flashCopied = (value: string) => {
    copyText(value);
    setCopied(value);
    window.setTimeout(() => setCopied(""), 1200);
  };

  const probe = async (endpoint: AnyRec) => {
    try {
      await api.instructAgent(
        pid,
        `Deeply investigate endpoint ${endpoint.method} ${endpoint.url || endpoint.path} for IDOR, broken authorization, injection and parameter tampering.`
      );
      if (onNavigateToOps) onNavigateToOps();
    } catch (e: any) {
      setError(`Failed to queue AI probe: ${e?.message || e}`);
    }
  };

  const headerActions = (
    <>
      <select
        aria-label="recon run"
        value={runId}
        onChange={(e) => {
          setRunId(e.target.value);
          setTab("map");
          setSelectedHost(null);
        }}
        style={{ minWidth: 250 }}
      >
        {runs.length === 0 && <option value="">No recon runs</option>}
        {[...runs].reverse().map((r) => (
          <option key={r.run_id} value={r.run_id}>
            {r.domain} · {String(r.started_at || "").slice(0, 16).replace("T", " ")} · {r.status}
          </option>
        ))}
      </select>
      <button type="button" className="ghost" onClick={load} disabled={loading}>
        <RefreshCw size={13} /> Refresh
      </button>
    </>
  );

  if (loading && !surface) {
    return (
      <div className="page">
        <PageHeader eyebrow="Attack surface" title="Recon map" actions={headerActions} />
        <div className="tac-panel" style={{ padding: 30, textAlign: "center" }}>
          <span className="muted mono small">Loading recon findings…</span>
        </div>
      </div>
    );
  }

  if (!surface) {
    return (
      <div className="page">
        <PageHeader eyebrow="Attack surface" title="Recon map" actions={headerActions} />
        {error && <div className="alert err">{error}</div>}
        <div className="tac-panel empty-state" style={{ padding: 34 }}>
          <Layers size={28} style={{ opacity: 0.5 }} />
          <p>No recon findings recorded for this project yet.</p>
          <p className="xs muted">Run recon first, then every subdomain, URL, endpoint and file will appear here as a linked map.</p>
        </div>
      </div>
    );
  }

  const counts = surface.counts || {};

  return (
    <div className="stack" style={{ gap: 10 }}>
      <div className="toolbar" style={{ padding: "8px 12px" }}>
        <div className="toolbar-group">
          <button
            type="button"
            className={`small ${showRail ? "cyan" : "ghost"}`}
            onClick={() => setShowRail((v) => !v)}
            title="Toggle subdomains rail"
          >
            <PanelLeft size={13} /> Subdomains ({filteredHosts.length})
          </button>
          <span className="mono xs muted">
            {counts.live_hosts ?? 0} live · {counts.endpoints ?? 0} endpoints · {counts.urls ?? 0} urls
          </span>
        </div>
        <div className="toolbar-group">{headerActions}</div>
      </div>

      {error && <div className="alert err">{error}</div>}

      <div
        className="recon-explorer"
        style={{ gridTemplateColumns: showRail ? "280px minmax(0, 1fr)" : "minmax(0, 1fr)" }}
      >
        {showRail && (
        <aside className="recon-rail">
          <div className="recon-rail-head">
            <span className="tac-label">Subdomains ({filteredHosts.length})</span>
            <span className="mono xs muted">{surface.status}</span>
          </div>
          <div className="search recon-rail-search">
            <Search size={13} />
            <input
              className="mono"
              placeholder="Filter subdomains…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
          <button
            type="button"
            className={`recon-rail-row root${!selectedHost ? " active" : ""}`}
            onClick={() => {
              setSelectedHost(null);
              setSelectedEndpoint(null);
            }}
          >
            <Crosshair size={14} />
            <span className="recon-rail-main">
              <span className="mono small">{surface.domain}</span>
              <span className="xs muted">{counts.subdomains ?? 0} hosts · {counts.endpoints ?? 0} endpoints</span>
            </span>
          </button>
          <div className="recon-rail-list">
            {filteredHosts.slice(0, 400).map((h) => (
              <button
                key={h.host}
                type="button"
                className={`recon-rail-row${selectedHost === h.host ? " active" : ""}`}
                onClick={() => {
                  setSelectedHost(h.host);
                  setSelectedEndpoint(null);
                }}
              >
                <span className={`recon-live-dot ${h.live ? "on" : "off"}`} />
                <span className="recon-rail-main">
                  <span className="mono small recon-host-name">{h.host}</span>
                  <span className="xs muted">
                    {h.live ? `live ${h.status}` : "not live"}
                    {h.endpoints ? ` · ${h.endpoints} ep` : ""}
                    {h.urls ? ` · ${h.urls} url` : ""}
                    {h.files ? ` · ${h.files} file` : ""}
                  </span>
                </span>
                {h.priority === "critical" && <AlertTriangle size={12} className="recon-pri-icon" />}
              </button>
            ))}
            {filteredHosts.length > 400 && (
              <div className="xs muted" style={{ padding: 8 }}>+{filteredHosts.length - 400} more — filter to narrow.</div>
            )}
          </div>
        </aside>
        )}

        <section className="recon-detail">
          <div className="recon-detail-head">
            <div>
              <div className="recon-breadcrumb mono xs">
                <button type="button" className="link-btn" onClick={() => setSelectedHost(null)}>{surface.domain}</button>
                {selectedHost && (
                  <>
                    <ChevronRight size={11} />
                    <span>{selectedHost}</span>
                  </>
                )}
                {selectedEndpoint && (
                  <>
                    <ChevronRight size={11} />
                    <span>{selectedEndpoint.method} {selectedEndpoint.path}</span>
                  </>
                )}
              </div>
              <h2 className="section-title" style={{ marginTop: 4 }}>
                {selected ? selected.host : "All subdomains"}
              </h2>
              {selected && (
                <div className="row" style={{ gap: 8, flexWrap: "wrap", marginTop: 5 }}>
                  <span className={`badge ${selected.live ? "allowed" : ""}`}>
                    {selected.live ? `LIVE ${selected.status}` : "NOT LIVE"}
                  </span>
                  {selected.title && <span className="xs dim">{selected.title}</span>}
                  {(selected.tech || []).map((t: string) => <span key={t} className="badge cyan">{t}</span>)}
                </div>
              )}
            </div>
            <div className="recon-detail-stats">
              <MiniStat label="endpoints" value={selected?.endpoints ?? counts.endpoints ?? 0} tone="violet" />
              <MiniStat label="urls" value={selected?.urls ?? counts.urls ?? 0} tone="amber" />
              <MiniStat label="files" value={selected?.files ?? counts.files ?? 0} tone="cyan" />
              <MiniStat label="params" value={selected?.params ?? counts.params ?? 0} tone="emerald" />
              <MiniStat label="ffuf" value={selected?.ffuf_hits ?? counts.ffuf_hits ?? 0} tone="crimson" />
            </div>
          </div>

          {selectedEndpoint && (
            <div className="recon-endpoint-card">
              <div className="row" style={{ gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                <span className={`badge method ${String(selectedEndpoint.method || "GET").toLowerCase()}`}>{selectedEndpoint.method}</span>
                <span className="mono small" style={{ wordBreak: "break-all" }}>{selectedEndpoint.url}</span>
                <span className={`badge ${selectedEndpoint.priority === "critical" ? "risk-high" : selectedEndpoint.priority === "high" ? "amber" : "cyan"}`}>{selectedEndpoint.priority}</span>
                <button type="button" className="ghost small" onClick={() => flashCopied(selectedEndpoint.url)}>
                  <Copy size={11} /> {copied === selectedEndpoint.url ? "Copied" : "Copy"}
                </button>
                <button type="button" className="cyan small" onClick={() => probe(selectedEndpoint)}>
                  <Zap size={11} /> Probe AI
                </button>
                <button type="button" className="ghost small" onClick={() => setSelectedEndpoint(null)}>Close</button>
              </div>
              {selectedEndpoint.params?.length > 0 && (
                <div className="row" style={{ gap: 5, marginTop: 6 }}>
                  <span className="xs muted">params:</span>
                  {selectedEndpoint.params.map((p: string) => <span key={p} className="badge emerald mono xs">{p}</span>)}
                </div>
              )}
            </div>
          )}

          <div className="page-tabs recon-tabs">
            {TAB_META.map((t) => (
              <button
                key={t.id}
                type="button"
                className={`page-tab${tab === t.id ? " active" : ""}`}
                onClick={() => setTab(t.id)}
              >
                {t.icon} {t.label}
                {t.id !== "map" && <span className="mono xs muted"> ({tabCount(surface, t.id, selectedHost)})</span>}
              </button>
            ))}
          </div>

          {tab === "map" && (
            <SurfaceMap
              surface={surface}
              selectedHost={selectedHost}
              onSelectHost={(h) => {
                setSelectedHost(h);
                setSelectedEndpoint(null);
              }}
              onSelectEndpoint={setSelectedEndpoint}
              isFullscreen={isFullscreen}
              onToggleFullscreen={() => setIsFullscreen((v) => !v)}
            />
          )}

          {tab === "subdomains" && (
            <div className="tac-panel table-scroll" style={{ padding: 0 }}>
              <table>
                <thead>
                  <tr>
                    <th>Host</th>
                    <th>State</th>
                    <th>Title / tech</th>
                    <th style={{ textAlign: "right" }}>Endpoints</th>
                    <th style={{ textAlign: "right" }}>URLs</th>
                    <th style={{ textAlign: "right" }}>Files</th>
                    <th style={{ textAlign: "right" }}>Open</th>
                  </tr>
                </thead>
                <tbody>
                  {limitRows(filteredHosts, 500).map((h) => (
                    <tr key={h.host} className={selectedHost === h.host ? "row-selected" : ""}>
                      <td className="mono small">{h.host}</td>
                      <td>
                        <span className={`badge ${h.live ? "allowed" : ""}`}>{h.live ? `LIVE ${h.status}` : "dead"}</span>
                      </td>
                      <td className="xs dim">
                        {h.title || "—"}
                        {(h.tech || []).length > 0 && <div className="mono xs muted">{h.tech.join(" · ")}</div>}
                      </td>
                      <td className="mono small" style={{ textAlign: "right" }}>{h.endpoints}</td>
                      <td className="mono small" style={{ textAlign: "right" }}>{h.urls}</td>
                      <td className="mono small" style={{ textAlign: "right" }}>{h.files}</td>
                      <td style={{ textAlign: "right" }}>
                        <button
                          type="button"
                          className="small ghost"
                          onClick={() => {
                            setSelectedHost(h.host);
                            setTab("map");
                          }}
                        >
                          Assets <ChevronRight size={11} />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <TableNote shown={Math.min(filteredHosts.length, 500)} total={filteredHosts.length} />
            </div>
          )}

          {tab === "urls" && (
            <div className="tac-panel table-scroll" style={{ padding: 0 }}>
              <table>
                <thead>
                  <tr>
                    <th>Kind</th>
                    <th>URL / path</th>
                    <th>Host</th>
                    <th style={{ textAlign: "right" }}>Copy</th>
                  </tr>
                </thead>
                <tbody>
                  {limitRows(urls, 500).map((u) => (
                    <tr key={u.url}>
                      <td><span className={`badge ${kindBadge(u.kind)}`}>{u.kind}</span></td>
                      <td className="mono xs" style={{ wordBreak: "break-all" }}>{u.url}</td>
                      <td className="mono xs muted">{u.host}</td>
                      <td style={{ textAlign: "right" }}>
                        <button type="button" className="ghost small" onClick={() => flashCopied(u.url)}>
                          <Copy size={11} /> {copied === u.url ? "Copied" : ""}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {urls.length === 0 && <div className="empty-state" style={{ border: "none" }}>No URLs for this selection.</div>}
              <TableNote shown={Math.min(urls.length, 500)} total={urls.length} />
            </div>
          )}

          {tab === "endpoints" && (
            <div className="tac-panel table-scroll" style={{ padding: 0 }}>
              <table>
                <thead>
                  <tr>
                    <th>Method</th>
                    <th>Path</th>
                    <th>Host</th>
                    <th>Priority</th>
                    <th>Params</th>
                    <th style={{ textAlign: "right" }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {limitRows(endpoints, 500).map((e) => (
                    <tr key={e.id}>
                      <td><span className={`badge method ${String(e.method || "GET").toLowerCase()}`}>{e.method}</span></td>
                      <td className="mono small" style={{ wordBreak: "break-all" }}>{e.path}</td>
                      <td className="mono xs muted">{e.host}</td>
                      <td>
                        <span className={`badge ${e.priority === "critical" ? "risk-high" : e.priority === "high" ? "amber" : "cyan"}`}>
                          {e.priority}
                        </span>
                      </td>
                      <td className="mono xs">{e.params?.length ? e.params.join(", ") : "—"}</td>
                      <td style={{ textAlign: "right" }}>
                        <div className="table-actions">
                          <button type="button" className="ghost small" onClick={() => setSelectedEndpoint(e)}>Inspect</button>
                          <button type="button" className="cyan small" onClick={() => probe(e)}><Zap size={11} /> AI</button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {endpoints.length === 0 && <div className="empty-state" style={{ border: "none" }}>No endpoints for this selection.</div>}
              <TableNote shown={Math.min(endpoints.length, 500)} total={endpoints.length} />
            </div>
          )}

          {tab === "files" && (
            <div className="tac-panel table-scroll" style={{ padding: 0 }}>
              <table>
                <thead>
                  <tr>
                    <th>Type</th>
                    <th>File</th>
                    <th>Host</th>
                    <th style={{ textAlign: "right" }}>Copy</th>
                  </tr>
                </thead>
                <tbody>
                  {limitRows(files, 500).map((f) => (
                    <tr key={f.url}>
                      <td>
                        <span className={`badge ${f.sensitive ? "risk-high" : "cyan"}`}>
                          {f.sensitive ? "SENSITIVE" : "STATIC"} .{f.ext}
                        </span>
                      </td>
                      <td className="mono xs" style={{ wordBreak: "break-all" }}>{f.url}</td>
                      <td className="mono xs muted">{f.host}</td>
                      <td style={{ textAlign: "right" }}>
                        <button type="button" className="ghost small" onClick={() => flashCopied(f.url)}>
                          <Copy size={11} /> {copied === f.url ? "Copied" : ""}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {files.length === 0 && <div className="empty-state" style={{ border: "none" }}>No files for this selection.</div>}
              <TableNote shown={Math.min(files.length, 500)} total={files.length} />
            </div>
          )}

          {tab === "params" && (
            <div className="tac-panel table-scroll" style={{ padding: 0 }}>
              <table>
                <thead>
                  <tr><th>Parameter</th><th>Endpoint</th><th>Host</th><th style={{ textAlign: "right" }}>Copy URL</th></tr>
                </thead>
                <tbody>
                  {limitRows(params, 500).map((p) => (
                    <tr key={`${p.endpoint_id}-${p.name}`}>
                      <td><span className="badge emerald mono">{p.name}</span></td>
                      <td className="mono xs">{p.endpoint}</td>
                      <td className="mono xs muted">{p.host}</td>
                      <td style={{ textAlign: "right" }}>
                        <button type="button" className="ghost small" onClick={() => flashCopied(p.url || "")}>
                          <Copy size={11} /> {copied === p.url ? "Copied" : ""}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {params.length === 0 && <div className="empty-state" style={{ border: "none" }}>No parameters for this selection.</div>}
              <TableNote shown={Math.min(params.length, 500)} total={params.length} />
            </div>
          )}

          {tab === "other" && (
            <div className="recon-other-grid">
              {[
                { key: "api", title: "API surfaces", icon: <FileCode size={13} />, tone: "violet" },
                { key: "admin", title: "Admin panels", icon: <KeyRound size={13} />, tone: "risk-high" },
                { key: "assets", title: "Static assets", icon: <Files size={13} />, tone: "cyan" },
              ].map((group) => {
                const rows = ((others[group.key] || []) as AnyRec[]).filter((r) => !selectedHost || r.host === selectedHost);
                return (
                  <div key={group.key} className="tac-panel recon-other-card">
                    <div className="section-head">
                      <h3 className="section-title">{group.icon} {group.title}</h3>
                      <span className={`badge ${group.tone}`}>{rows.length}</span>
                    </div>
                    {rows.length === 0 ? (
                      <p className="xs muted" style={{ margin: 0 }}>None recorded.</p>
                    ) : (
                      <div className="recon-other-list">
                        {rows.slice(0, 120).map((r) => (
                          <button key={r.url} type="button" className="mono xs recon-other-row" onClick={() => flashCopied(r.url)} title={r.url}>
                            <span className="recon-other-host">{r.host}</span>
                            <span className="recon-other-path">{r.path}</span>
                            {copied === r.url && <span className="emerald">copied</span>}
                          </button>
                        ))}
                        {rows.length > 120 && <span className="xs muted">+{rows.length - 120} more</span>}
                      </div>
                    )}
                  </div>
                );
              })}

              <div className="tac-panel recon-other-card">
                <div className="section-head">
                  <h3 className="section-title"><FolderSearch size={13} /> ffuf hits</h3>
                  <span className="badge amber">{((others.ffuf || []) as AnyRec[]).filter((r) => !selectedHost || r.host === selectedHost).length}</span>
                </div>
                <div className="recon-other-list">
                  {((others.ffuf || []) as AnyRec[])
                    .filter((r) => !selectedHost || r.host === selectedHost)
                    .slice(0, 120)
                    .map((r) => (
                      <button key={r.url} type="button" className="mono xs recon-other-row" onClick={() => flashCopied(r.url)} title={r.url}>
                        <span className={`badge ${statusClass(r.status)}`}>{r.status}</span>
                        <span className="recon-other-host">{r.host}</span>
                        <span className="recon-other-path">{r.url}</span>
                      </button>
                    ))}
                </div>
              </div>

              <div className="tac-panel recon-other-card">
                <div className="section-head">
                  <h3 className="section-title"><ShieldAlert size={13} /> nuclei findings</h3>
                  <span className="badge risk-high">{((others.nuclei || []) as AnyRec[]).filter((r) => !selectedHost || r.host === selectedHost).length}</span>
                </div>
                {((others.nuclei || []) as AnyRec[]).filter((r) => !selectedHost || r.host === selectedHost).length === 0 ? (
                  <p className="xs muted" style={{ margin: 0 }}>No findings recorded.</p>
                ) : (
                  <div className="recon-other-list">
                    {((others.nuclei || []) as AnyRec[])
                      .filter((r) => !selectedHost || r.host === selectedHost)
                      .slice(0, 120)
                      .map((r, i) => (
                        <button key={`${r.template}-${i}`} type="button" className="mono xs recon-other-row" onClick={() => flashCopied(r.url)} title={r.url}>
                          <span className={`badge ${r.severity === "critical" || r.severity === "high" ? "risk-high" : "amber"}`}>{r.severity}</span>
                          <span className="recon-other-host">{r.template}</span>
                          <span className="recon-other-path">{r.url}</span>
                        </button>
                      ))}
                  </div>
                )}
              </div>
            </div>
          )}

          <div className="recon-detail-footer">
            <span className="mono xs muted">
              {surface.run_id} · {surface.outdir || "artifacts"}
            </span>
            <div className="row" style={{ gap: 6 }}>
              <button type="button" className="ghost small" onClick={() => copyText(window.location.href)}>
                <ExternalLink size={11} /> Copy view link
              </button>
              <button type="button" className="ghost small" onClick={load}><RefreshCw size={11} /> Reload</button>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
