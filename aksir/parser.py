"""Line-based parser for the .aks surface syntax (Graph IR spec v0.1).

The graph is the source of truth; this text form is a projection agents
can emit cheaply. One node per line, magic header `aksir 1` first.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field


class ParseError(Exception):
    def __init__(self, line: int, message: str):
        super().__init__(f"line {line}: {message}")
        self.line = line
        self.message = message


@dataclass
class Node:
    id: str
    kind: str
    name: str
    props: dict = field(default_factory=dict)

    def canonical(self) -> dict:
        return {"id": self.id, "kind": self.kind, "name": self.name,
                "props": self.props}

    @property
    def hash(self) -> str:
        blob = json.dumps(self.canonical(), sort_keys=True,
                          separators=(",", ":")).encode()
        return "sha256:" + hashlib.sha256(blob).hexdigest()


@dataclass
class Graph:
    nodes: dict[str, Node] = field(default_factory=dict)

    def add(self, node: Node, line: int) -> None:
        if node.id in self.nodes:
            raise ParseError(line, f"duplicate node id {node.id}")
        self.nodes[node.id] = node

    def by_kind(self, kind: str) -> list[Node]:
        return [n for n in self.nodes.values() if n.kind == kind]

    @property
    def hash(self) -> str:
        canonical = [self.nodes[k].canonical() for k in sorted(self.nodes)]
        blob = json.dumps(canonical, sort_keys=True,
                          separators=(",", ":")).encode()
        return "sha256:" + hashlib.sha256(blob).hexdigest()


_BUDGET_ITEM = re.compile(r"(\w+)(?:\s+(p\d+))?\s*:\s*(\$?[\d.]+)(mb|gb|ms/req|/req)?")
_LABELS = {"public", "internal", "secret", "pii"}


def _parse_budget(text: str) -> dict:
    budget = {}
    for key, pct, value, unit in _BUDGET_ITEM.findall(text):
        name = f"{key}_{pct}" if pct else key
        budget[name] = {"value": float(value.lstrip("$")), "unit": unit or ""}
    return budget


def _parse_caps(text: str) -> list[str]:
    return sorted(c.strip() for c in text.split(",") if c.strip())


def _blocks(line: str) -> tuple[str, dict[str, str]]:
    """Split `head budget { ... } cap { ... }` into head + named blocks."""
    blocks: dict[str, str] = {}
    def grab(m: re.Match) -> str:
        blocks[m.group(1)] = m.group(2)
        return " "
    head = re.sub(r"\b(budget|cap|fields|limit|safety)\s*\{([^}]*)\}", grab, line)
    return " ".join(head.split()), blocks


def parse(source: str) -> Graph:
    lines = [ln.strip() for ln in source.splitlines()
             if ln.strip() and not ln.strip().startswith("#")]
    if not lines or lines[0] != "aksir 1":
        raise ParseError(1, "missing magic header `aksir 1`")
    graph = Graph()
    for lineno, line in enumerate(lines[1:], start=2):
        head, blocks = _blocks(line)
        budget = _parse_budget(blocks["budget"]) if "budget" in blocks else {}
        caps = _parse_caps(blocks["cap"]) if "cap" in blocks else []
        parts = head.split()
        kind = parts[0] if parts else ""

        if kind == "app" and len(parts) == 2:
            graph.add(Node(f"app.{parts[1]}", "app", parts[1],
                           {"budget": budget, "cap": caps}), lineno)
        elif kind == "entity":
            m = re.match(r"entity\s+(\w+)\s*\{(.*)\}$", line)
            if not m:
                raise ParseError(lineno, f"malformed entity: {line}")
            fields = {}
            for item in m.group(2).split(","):
                item = item.strip()
                if not item:
                    continue
                fm = re.match(r"(\w+)\s*:\s*([\w()\[\].?]+)(?:\s+(\w+))?$", item)
                if not fm:
                    raise ParseError(lineno, f"malformed field: {item}")
                label = fm.group(3) or "internal"
                if label not in _LABELS:
                    raise ParseError(lineno, f"unknown data label {label}")
                fields[fm.group(1)] = {"type": fm.group(2), "label": label}
            graph.add(Node(f"entity.{m.group(1)}", "entity", m.group(1),
                           {"fields": fields}), lineno)
        elif kind == "api":
            m = re.match(
                r"api\s+(\w+)\s+(GET|POST|PUT|PATCH|DELETE)\s+(\S+)"
                r"(?:\s*<-\s*(\[?\w+\]?))?(?:\s*->\s*(\[?\w+\]?))?(?:\s+uses\s+(\w+))?$", head)
            if not m:
                raise ParseError(lineno, f"malformed api: {line}")
            graph.add(Node(f"api.{m.group(1)}", "api", m.group(1), {
                "method": m.group(2), "path": m.group(3),
                "input": m.group(4), "output": m.group(5),
                "uses": m.group(6), "cap": caps, "budget": budget}), lineno)
        elif kind == "port":
            m = re.match(
                r"port\s+(\w+)\s+(GET|POST|PUT|PATCH|DELETE)\s+(\S+)"
                r"(?:\s*<-\s*(\[?\w+\]?))?(?:\s*->\s*(\[?\w+\]?))?$", head)
            if not m:
                raise ParseError(lineno, f"malformed port: {line}")
            graph.add(Node(f"port.{m.group(1)}", "port", m.group(1), {
                "method": m.group(2), "url": m.group(3),
                "input": m.group(4), "output": m.group(5),
                "cap": caps, "budget": budget}), lineno)
        elif kind == "ui":
            m = re.match(
                r"ui\s+(\w+)\s+(\S+)\s+list\s+(\w+)"
                r"(?:\s+form\s+(\w+))?$", head)
            if not m:
                raise ParseError(lineno, f"malformed ui: {line}")
            ui_fields = _parse_caps(blocks["fields"]) if "fields" in blocks else []
            graph.add(Node(f"ui.{m.group(1)}", "ui", m.group(1), {
                "path": m.group(2), "entity": m.group(3),
                "form_api": m.group(4), "fields": ui_fields,
                "cap": caps, "budget": budget}), lineno)
        elif kind in ("sensor", "actuator"):
            m = re.match(r"(sensor|actuator)\s+(\w+)\s+(\w+)\s+(\w+)$", head)
            if not m:
                raise ParseError(lineno, f"malformed {kind}: {line}")
            limit = {}
            for item in blocks.get("limit", "").split(","):
                lm = re.match(r"\s*(\w+)\s*:\s*(-?[\d.]+)\.\.(-?[\d.]+)\s*$", item)
                if lm:
                    limit[lm.group(1)] = {"min": float(lm.group(2)),
                                          "max": float(lm.group(3))}
            graph.add(Node(f"{kind}.{m.group(2)}", kind, m.group(2), {
                "signal": m.group(3), "type": m.group(4), "limit": limit,
                "cap": caps, "budget": budget}), lineno)
        elif kind == "control-loop":
            m = re.match(
                r"control-loop\s+(\w+)\s+([\d.]+)hz\s+reads\s+(\w+)"
                r"\s+writes\s+(\w+)$", head)
            if not m:
                raise ParseError(lineno, f"malformed control-loop: {line}")
            safety = {}
            for item in blocks.get("safety", "").split(","):
                sm = re.match(r"\s*(\w+)\s*:\s*(-?[\d.]+)\s*$", item)
                if sm:
                    safety[sm.group(1)] = float(sm.group(2))
            graph.add(Node(f"control-loop.{m.group(1)}", "control-loop",
                           m.group(1), {
                "hz": float(m.group(2)), "reads": m.group(3),
                "writes": m.group(4), "safety": safety,
                "cap": caps, "budget": budget}), lineno)
        else:
            raise ParseError(lineno, f"unknown node kind: {line}")
    if not graph.by_kind("app"):
        raise ParseError(1, "graph has no app node")
    return graph
