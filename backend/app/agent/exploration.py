"""Dual-Graph Exploration Engine, Durable Attack-Chain Todolist & Context Compaction.

Matches & extends ARTEX's dual-graph architecture:
- ExplorationNode (goal | intent | fact | finding | hint | digest)
- ExplorationEdge (spawns | derived_from | yields | proves | covers)
- ExplorationAnchor (links nodes to Asset / Endpoint)
- ChainTodo (durable multi-step attack chain across wake-ups)
- Context Compaction (summarizes completed/cold branches to fit context windows)
"""
from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
import json
from typing import Any

from sqlmodel import Session, select

from backend.app.db.models import (
    ChainTodo,
    ExplorationAnchor,
    ExplorationEdge,
    ExplorationNode,
    JobEvent,
)


def add_exploration_node(
    session: Session,
    project_id: int,
    kind: str,
    title: str,
    state: str = "open",
    priority: int = 0,
    run_id: str = "",
    worker: str = "",
    payload: dict[str, Any] | None = None,
    asset_id: int | None = None,
    endpoint_id: int | None = None,
) -> ExplorationNode:
    node = ExplorationNode(
        project_id=project_id,
        run_id=run_id,
        kind=kind,
        state=state,
        title=title[:300],
        payload_json=json.dumps(payload or {}),
        priority=priority,
        worker=worker,
    )
    session.add(node)
    session.commit()
    session.refresh(node)
    if asset_id or endpoint_id:
        session.add(ExplorationAnchor(node_id=node.id, asset_id=asset_id, endpoint_id=endpoint_id))
        session.commit()
    return node


def add_exploration_edge(
    session: Session,
    project_id: int,
    src_id: int,
    dst_id: int,
    rel: str = "spawns",
) -> ExplorationEdge | None:
    if src_id == dst_id:
        return None
    edge = ExplorationEdge(project_id=project_id, src_id=src_id, dst_id=dst_id, rel=rel)
    session.add(edge)
    session.commit()
    session.refresh(edge)
    return edge


def claim_next_intent(session: Session, project_id: int, worker: str = "worker-1") -> ExplorationNode | None:
    """Claim the highest-priority open intent from the frontier queue."""
    node = session.exec(
        select(ExplorationNode)
        .where(
            ExplorationNode.project_id == project_id,
            ExplorationNode.kind == "intent",
            ExplorationNode.state == "open",
        )
        .order_by(ExplorationNode.priority.desc(), ExplorationNode.id.asc())
    ).first()
    if not node:
        return None
    node.state = "running"
    node.worker = worker
    node.updated_at = datetime.now(timezone.utc)
    session.add(node)
    session.commit()
    session.refresh(node)
    return node


def get_exploration_graph(session: Session, project_id: int) -> dict[str, Any]:
    nodes = session.exec(
        select(ExplorationNode)
        .where(ExplorationNode.project_id == project_id)
        .order_by(ExplorationNode.id.asc())
    ).all()
    edges = session.exec(
        select(ExplorationEdge)
        .where(ExplorationEdge.project_id == project_id)
        .order_by(ExplorationEdge.id.asc())
    ).all()
    node_ids = [n.id for n in nodes if n.id is not None]
    anchors = session.exec(
        select(ExplorationAnchor).where(ExplorationAnchor.node_id.in_(node_ids))
    ).all() if node_ids else []
    anchor_map: dict[int, list[dict[str, Any]]] = {}
    for a in anchors:
        anchor_map.setdefault(a.node_id, []).append({"asset_id": a.asset_id, "endpoint_id": a.endpoint_id})

    return {
        "nodes": [
            {
                **n.model_dump(mode="json"),
                "anchors": anchor_map.get(n.id, []),
            }
            for n in nodes
        ],
        "edges": [e.model_dump(mode="json") for e in edges],
    }


def get_finding_lineage(session: Session, project_id: int, node_id: int) -> dict[str, Any]:
    """Walk backwards from a finding/target node to collect its ancestor lineage subgraph."""
    graph = get_exploration_graph(session, project_id)
    nodes_by_id = {n["id"]: n for n in graph["nodes"]}
    if node_id not in nodes_by_id:
        return {"nodes": [], "edges": []}

    incoming: dict[int, list[dict[str, Any]]] = {}
    for e in graph["edges"]:
        incoming.setdefault(e["dst_id"], []).append(e)

    visited: set[int] = {node_id}
    lineage_edges: list[dict[str, Any]] = []
    q: deque[int] = deque([node_id])
    while q:
        cur = q.popleft()
        for e in incoming.get(cur, []):
            lineage_edges.append(e)
            src = e["src_id"]
            if src not in visited and src in nodes_by_id:
                visited.add(src)
                q.append(src)

    return {
        "nodes": [nodes_by_id[nid] for nid in sorted(visited)],
        "edges": lineage_edges,
    }


def compact_context_messages(
    messages: list[dict[str, str]],
    max_chars: int = 24000,
    keep_recent: int = 6,
) -> list[dict[str, str]]:
    """Compact older conversation turns into a single digest block when context grows large."""
    total_chars = sum(len(m.get("content", "")) for m in messages)
    if total_chars <= max_chars or len(messages) <= keep_recent + 1:
        return messages

    system_msgs = [m for m in messages if m.get("role") == "system"]
    non_system = [m for m in messages if m.get("role") != "system"]
    if len(non_system) <= keep_recent:
        return messages

    older = non_system[:-keep_recent]
    recent = non_system[-keep_recent:]
    summary_lines = [f"- [{m.get('role', 'user')}] {(m.get('content') or '')[:220].replace(chr(10), ' ')}" for m in older]
    digest_msg = {
        "role": "system",
        "content": "[Context Compaction Digest of earlier steps]\n" + "\n".join(summary_lines[:30]),
    }
    return system_msgs + [digest_msg] + recent


def search_worker_traces(session: Session, project_id: int, query: str, limit: int = 20) -> list[dict[str, Any]]:
    """Search raw job/worker event traces across the project so workers reuse observations."""
    from backend.app.db.models import Job

    q = (query or "").strip().lower()
    jobs = session.exec(select(Job).where(Job.project_id == project_id)).all()
    jids = [j.id for j in jobs if j.id is not None]
    if not jids:
        return []
    events = session.exec(
        select(JobEvent).where(JobEvent.job_id.in_(jids)).order_by(JobEvent.id.desc())
    ).all()
    hits: list[dict[str, Any]] = []
    for ev in events:
        if q and q not in (ev.payload_json or "").lower() and q not in (ev.kind or "").lower():
            continue
        hits.append(ev.model_dump(mode="json"))
        if len(hits) >= limit:
            break
    return hits
