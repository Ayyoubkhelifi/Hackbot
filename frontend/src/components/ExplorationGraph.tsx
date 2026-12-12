import { useMemo, useState } from "react";

type GraphNode = {
  id: number;
  kind: string;
  state: string;
  title: string;
  priority?: number;
  worker?: string;
  anchors?: { asset_id?: number | null; endpoint_id?: number | null }[];
};

type GraphEdge = {
  id: number;
  src_id: number;
  dst_id: number;
  rel: string;
};

const KIND_ORDER: Record<string, number> = {
  goal: 0,
  intent: 1,
  fact: 2,
  hint: 2,
  digest: 2,
  finding: 3,
};

const KIND_COLOR: Record<string, string> = {
  goal: "#8b5cf6",
  intent: "#06b6d4",
  fact: "#10b981",
  finding: "#ef4444",
  hint: "#f59e0b",
  digest: "#64748b",
};

export function ExplorationGraph({
  nodes,
  edges,
  emptyHint = "No exploration nodes recorded yet.",
}: {
  nodes: GraphNode[];
  edges: GraphEdge[];
  emptyHint?: string;
}) {
  const [selectedId, setSelectedId] = useState<number | null>(null);

  const layout = useMemo(() => {
    const cols: GraphNode[][] = [[], [], [], []];
    for (const n of nodes) {
      const colIdx = KIND_ORDER[n.kind] ?? 1;
      cols[colIdx].push(n);
    }
    const pos: Record<number, { x: number; y: number }> = {};
    const colWidth = 230;
    const rowHeight = 82;
    cols.forEach((col, cIdx) => {
      col.forEach((n, rIdx) => {
        pos[n.id] = { x: 24 + cIdx * colWidth, y: 24 + rIdx * rowHeight };
      });
    });
    const maxRows = Math.max(1, ...cols.map((c) => c.length));
    return {
      pos,
      width: 960,
      height: Math.max(220, 48 + maxRows * rowHeight),
    };
  }, [nodes]);

  if (!nodes.length) {
    return <div className="empty">{emptyHint}</div>;
  }

  const selected = nodes.find((n) => n.id === selectedId) || null;

  return (
    <div className="stack" style={{ gap: 10 }}>
      <div
        style={{
          overflowX: "auto",
          border: "1px solid var(--border)",
          borderRadius: "var(--radius-md)",
          background: "rgba(15, 23, 42, 0.45)",
        }}
      >
        <svg width={layout.width} height={layout.height} style={{ display: "block" }}>
          <defs>
            <marker id="arrow" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto">
              <path d="M0,0 L0,6 L7,3 z" fill="#64748b" />
            </marker>
          </defs>

          {edges.map((e) => {
            const p1 = layout.pos[e.src_id];
            const p2 = layout.pos[e.dst_id];
            if (!p1 || !p2) return null;
            const x1 = p1.x + 170;
            const y1 = p1.y + 26;
            const x2 = p2.x;
            const y2 = p2.y + 26;
            return (
              <g key={e.id}>
                <line
                  x1={x1}
                  y1={y1}
                  x2={x2}
                  y2={y2}
                  stroke="#475569"
                  strokeWidth={1.5}
                  markerEnd="url(#arrow)"
                />
                <text
                  x={(x1 + x2) / 2}
                  y={(y1 + y2) / 2 - 4}
                  fill="#94a3b8"
                  fontSize={10}
                  textAnchor="middle"
                >
                  {e.rel}
                </text>
              </g>
            );
          })}

          {nodes.map((n) => {
            const p = layout.pos[n.id];
            if (!p) return null;
            const color = KIND_COLOR[n.kind] || "#06b6d4";
            const isSel = selectedId === n.id;
            return (
              <g
                key={n.id}
                transform={`translate(${p.x}, ${p.y})`}
                onClick={() => setSelectedId(n.id)}
                style={{ cursor: "pointer" }}
              >
                <rect
                  width={170}
                  height={52}
                  rx={8}
                  fill="#0f172a"
                  stroke={isSel ? "#f8fafc" : color}
                  strokeWidth={isSel ? 2 : 1.5}
                />
                <text x={10} y={18} fill={color} fontSize={10} fontWeight={700}>
                  {n.kind.toUpperCase()} · {n.state}
                </text>
                <text x={10} y={36} fill="#e2e8f0" fontSize={11}>
                  {n.title.length > 22 ? `${n.title.slice(0, 21)}…` : n.title}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {selected && (
        <div className="tac-panel mono xs">
          <strong>
            #{selected.id} [{selected.kind}:{selected.state}]
          </strong>{" "}
          {selected.title}
          {selected.worker ? ` · worker=${selected.worker}` : ""}
          {selected.anchors?.length ? ` · anchors=${selected.anchors.length}` : ""}
        </div>
      )}
    </div>
  );
}
