"""Delta patches per node (spec section 6).

A patch applies only against the exact graph hash it was written for,
re-validates the whole graph, and is rejected whole on any violation.
Provenance (agent, intent, tokens) is mandatory.
"""

from __future__ import annotations

import copy

from .checker import check
from .parser import Graph, Node, ParseError, parse


class PatchError(Exception):
    def __init__(self, message, diagnostics=None):
        super().__init__(message)
        self.diagnostics = diagnostics or []


def rejection(exc):
    diagnostics = exc.diagnostics() if isinstance(exc, ParseError) else getattr(exc, "diagnostics", [])
    if not diagnostics:
        diagnostics = [{"code": "AKS-PATCH-001", "message": str(exc),
                        "repair": "check patch syntax and refresh the graph and node hashes"}]
    return {"ok": False, "error": f"patch rejected: {exc}", "diagnostics": diagnostics}


def _budget_text(budget: dict) -> str:
    parts = []
    for key, spec in budget.items():
        name = key.replace("_p", " p", 1) if "_p" in key else key
        value = spec["value"]
        text = f"{value:g}"
        if spec["unit"] == "/req":
            text = f"${text}/req"
        elif spec["unit"]:
            text = f"{text}{spec['unit']}"
        parts.append(f"{name}: {text}")
    return "budget { " + ", ".join(parts) + " }"


def serialize(graph: Graph) -> str:
    lines = ["aksir 1"]
    order = {"app": 0, "entity": 1, "sensor": 2, "actuator": 3,
             "control-loop": 4, "port": 5, "fn": 5, "api": 6, "ui": 7}
    for node in sorted(graph.nodes.values(),
                       key=lambda n: (order.get(n.kind, 9), n.id)):
        p = node.props
        if node.kind == "app":
            line = f"app {node.name}"
            if p.get("budget"):
                line += " " + _budget_text(p["budget"])
            if p.get("cap"):
                line += " cap { " + ", ".join(p["cap"]) + " }"
        elif node.kind == "entity":
            fields = ", ".join(
                f"{name}: {spec['type']}"
                + (f" {spec['label']}" if spec["label"] != "internal" else "")
                for name, spec in p["fields"].items())
            line = f"entity {node.name} {{ {fields} }}"
        elif node.kind == "api":
            line = f"api {node.name} {p['method']} {p['path']}"
            if p.get("input"):
                line += f" <- {p['input']}"
            if p.get("output"):
                line += f" -> {p['output']}"
            if p.get("uses"):
                line += f" uses {p['uses']}"
            if p.get("public"):
                line += " public"
            if p.get("auth"):
                line += " auth { " + ", ".join(p["auth"]) + " }"
            if p.get("cap"):
                line += " cap { " + ", ".join(p["cap"]) + " }"
            if p.get("budget"):
                line += " " + _budget_text(p["budget"])
        elif node.kind == "port":
            line = f"port {node.name} {p['method']} {p['url']}"
            if p.get("input"):
                line += f" <- {p['input']}"
            if p.get("output"):
                line += f" -> {p['output']}"
            if p.get("cap"):
                line += " cap { " + ", ".join(p["cap"]) + " }"
            if p.get("budget"):
                line += " " + _budget_text(p["budget"])
        elif node.kind == "fn":
            line = f"fn {node.name} {p['module']}#{p['export']}"
            if p.get("input"):
                line += f" <- {p['input']}"
            if p.get("output"):
                line += f" -> {p['output']}"
            if p.get("cap"):
                line += " cap { " + ", ".join(p["cap"]) + " }"
            if p.get("budget"):
                line += " " + _budget_text(p["budget"])
        elif node.kind == "ui":
            line = f"ui {node.name} {p['path']} list {p['entity']}"
            if p.get("fields"):
                line += " fields { " + ", ".join(p["fields"]) + " }"
            if p.get("list_api"):
                line += f" via {p['list_api']}"
            if p.get("form_api"):
                line += f" form {p['form_api']}"
            if p.get("cap"):
                line += " cap { " + ", ".join(p["cap"]) + " }"
            if p.get("budget"):
                line += " " + _budget_text(p["budget"])
        elif node.kind in ("sensor", "actuator"):
            line = f"{node.kind} {node.name} {p['signal']} {p['type']}"
            if p.get("cap"):
                line += " cap { " + ", ".join(p["cap"]) + " }"
            if p.get("limit"):
                items = ", ".join(
                    f"{k}: {v['min']:g}..{v['max']:g}"
                    for k, v in p["limit"].items())
                line += " limit { " + items + " }"
            if p.get("budget"):
                line += " " + _budget_text(p["budget"])
        elif node.kind == "control-loop":
            line = (f"control-loop {node.name} {p['hz']:g}hz "
                    f"reads {p['reads']} writes {p['writes']}")
            if p.get("safety"):
                items = ", ".join(f"{k}: {v:g}"
                                  for k, v in p["safety"].items())
                line += " safety { " + items + " }"
            if p.get("cap"):
                line += " cap { " + ", ".join(p["cap"]) + " }"
            if p.get("budget"):
                line += " " + _budget_text(p["budget"])
        else:
            continue
        lines.append(line)
    return "\n".join(lines) + "\n"


def _node_from_line(line: str) -> Node:
    if line.strip().startswith("app "):
        graph = parse("aksir 1\n" + line + "\n")
        nodes = list(graph.nodes.values())
    else:
        graph = parse("aksir 1\napp _patch\n" + line + "\n")
        nodes = [n for n in graph.nodes.values() if n.kind != "app"]
    if len(nodes) != 1:
        raise PatchError(f"patch line must define exactly one node: {line}")
    return nodes[0]


def apply_patch(graph: Graph, patch: dict) -> Graph:
    if not isinstance(patch, dict) or not isinstance(patch.get("ops"), list):
        raise PatchError("expected an object with ops array")
    prov = patch.get("provenance") or {}
    if (not isinstance(prov, dict)
            or not all(isinstance(prov.get(k), str) and prov[k].strip() for k in ("agent", "intent"))
            or type(prov.get("tokens")) is not int or prov["tokens"] < 0):
        raise PatchError("provenance requires agent, intent, tokens")
    if patch.get("base") != graph.hash:
        raise PatchError(
            f"stale base: patch expects {patch.get('base')}, "
            f"graph is {graph.hash}")
    new = Graph(nodes=copy.deepcopy(graph.nodes))
    for op in patch.get("ops", []):
        kind, node_id = op.get("op"), op.get("node")
        if kind == "add":
            if node_id in new.nodes:
                raise PatchError(f"add: node {node_id} already exists")
            node = _node_from_line(op["line"])
            if node.id != node_id:
                raise PatchError(f"add: line defines {node.id}, not {node_id}")
            new.nodes[node_id] = node
        elif kind == "replace":
            current = new.nodes.get(node_id)
            if current is None:
                raise PatchError(f"replace: unknown node {node_id}")
            if op.get("expect") != current.hash:
                raise PatchError(f"replace: stale expect hash for {node_id}")
            node = _node_from_line(op["line"])
            if node.id != node_id:
                raise PatchError(f"replace: line defines {node.id}")
            new.nodes[node_id] = node
        elif kind == "remove":
            current = new.nodes.get(node_id)
            if current is None:
                raise PatchError(f"remove: unknown node {node_id}")
            if op.get("expect") != current.hash:
                raise PatchError(f"remove: stale expect hash for {node_id}")
            del new.nodes[node_id]
        else:
            raise PatchError(f"unknown op {kind}")
    if len(new.by_kind("app")) != 1:
        raise PatchError("graph must have exactly one app")
    diags = check(new)
    if diags:
        raise PatchError("patched graph rejected by checker: "
                         + "; ".join(f"{d['code']} {d['node']}" for d in diags), diags)
    return new
