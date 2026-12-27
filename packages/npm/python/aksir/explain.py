"""aksir explain + provenance trail.

Every applied patch appends one JSON line to a sidecar log next to the
.aks file (<name>.aks.provenance.jsonl): when, base/result graph hashes,
ops, and the patch's mandatory provenance (agent, intent, tokens).
`explain` reads graph + log and answers "what is this node and why does
it exist" for agents and humans. The log is audit data, never input to
the checker: a missing or damaged log must not break explain.
"""

from __future__ import annotations

import difflib
import json
import pathlib
from datetime import datetime, timezone

from .checker import budget_report
from .parser import Graph, Node
from .patch import serialize


def provenance_path(aks_path: str | pathlib.Path) -> pathlib.Path:
    return pathlib.Path(str(aks_path) + ".provenance.jsonl")


def read_provenance(aks_path: str | pathlib.Path) -> list[dict]:
    path = provenance_path(aks_path)
    if not path.exists():
        return []
    entries = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            continue  # damaged line: audit trail degrades, explain does not
        if isinstance(entry, dict):
            entries.append(entry)
    return entries


def record_patch(aks_path: str | pathlib.Path, base_hash: str,
                 result_hash: str, patch: dict,
                 prior_entries: list[dict] | None = None) -> dict:
    """Append one entry for an applied patch. Call only after success."""
    entry = {
        "timestamp": datetime.now(timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"),
        "base": base_hash,
        "result": result_hash,
        "ops": [{"op": op.get("op"), "node": op.get("node")}
                for op in patch.get("ops", [])],
        "provenance": {
            "agent": patch["provenance"]["agent"],
            "intent": patch["provenance"]["intent"],
            "tokens": patch["provenance"]["tokens"],
        },
    }
    path = provenance_path(aks_path)
    lines = []
    if prior_entries and not path.exists():
        # history follows the graph when patch --out writes a new file
        lines += [json.dumps(e, sort_keys=True) for e in prior_entries]
    lines.append(json.dumps(entry, sort_keys=True))
    with open(path, "a", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    return entry


def _entity_ref(type_name: str | None) -> str | None:
    if not type_name:
        return None
    return "entity." + type_name.strip("[]?")


def _edges_out(graph: Graph, node: Node) -> list[dict]:
    p, edges = node.props, []
    def add(rel: str, target: str | None):
        if target:
            edges.append({"rel": rel, "node": target})
    if node.kind == "api":
        add("input", _entity_ref(p.get("input")))
        add("output", _entity_ref(p.get("output")))
        if p.get("uses"):
            kind = "fn" if f"fn.{p['uses']}" in graph.nodes else "port"
            add("uses", f"{kind}.{p['uses']}")
    elif node.kind in ("port", "fn"):
        add("input", _entity_ref(p.get("input")))
        add("output", _entity_ref(p.get("output")))
    elif node.kind == "ui":
        add("lists", f"entity.{p['entity']}")
        add("form", f"api.{p['form_api']}" if p.get("form_api") else None)
    elif node.kind == "control-loop":
        add("reads", f"sensor.{p['reads']}")
        add("writes", f"actuator.{p['writes']}")
    return sorted(edges, key=lambda e: (e["rel"], e["node"]))


def _canonical_line(node: Node) -> str:
    text = serialize(Graph(nodes={node.id: node}))
    lines = [ln for ln in text.splitlines() if ln and ln != "aksir 1"]
    return lines[0] if lines else node.id


def explain_graph(graph: Graph, entries: list[dict]) -> dict:
    counts: dict[str, int] = {}
    for node in graph.nodes.values():
        counts[node.kind] = counts.get(node.kind, 0) + 1
    report = budget_report(graph)
    return {
        "graph_hash": graph.hash,
        "nodes": len(graph.nodes),
        "nodes_by_kind": dict(sorted(counts.items())),
        "budget": {
            "app": report["app"],
            "app_budget": report["app_budget"],
            "budget_unknown": sorted(report["budget_unknown"]),
        },
        "provenance": {
            "entries": len(entries),
            "last_patch": entries[-1] if entries else None,
        },
    }


def explain_node(graph: Graph, node_id: str,
                 entries: list[dict]) -> dict | None:
    node = graph.nodes.get(node_id)
    if node is None:
        return None
    incoming = []
    for other in graph.nodes.values():
        for edge in _edges_out(graph, other):
            if edge["node"] == node_id:
                incoming.append({"rel": edge["rel"], "node": other.id})
    history = []
    for entry in entries:
        for op in entry.get("ops", []):
            if op.get("node") == node_id:
                history.append({
                    "timestamp": entry.get("timestamp"),
                    "op": op.get("op"),
                    "agent": entry.get("provenance", {}).get("agent"),
                    "intent": entry.get("provenance", {}).get("intent"),
                    "tokens": entry.get("provenance", {}).get("tokens"),
                    "base": entry.get("base"),
                    "result": entry.get("result"),
                })
    return {
        "node": node.id,
        "kind": node.kind,
        "name": node.name,
        "hash": node.hash,
        "line": _canonical_line(node),
        "props": node.props,
        "capabilities": sorted(node.props.get("cap", [])),
        "auth": sorted(node.props.get("auth", [])),
        "budget": node.props.get("budget", {}),
        "edges_out": _edges_out(graph, node),
        "edges_in": sorted(incoming, key=lambda e: (e["rel"], e["node"])),
        "provenance": history,
    }


def similar_ids(graph: Graph, node_id: str) -> list[str]:
    ids = sorted(graph.nodes)
    close = difflib.get_close_matches(node_id, ids, n=5, cutoff=0.4)
    partial = [i for i in ids
               if node_id.lower() in i.lower() and i not in close]
    return (close + partial)[:5]
