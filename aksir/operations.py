"""Operation resolution shared by the checker, UI, clients and graph tools."""
from __future__ import annotations

from .parser import Graph, Node


def write_fields(entity: Node) -> dict:
    return {name: field for name, field in entity.props["fields"].items()
            if name != "id" and field["label"] not in ("secret", "pii")}


def required_fields(entity: Node) -> list[str]:
    return [name for name, field in write_fields(entity).items()
            if not field["type"].endswith("?")]


def ui_route(graph: Graph, ui: Node) -> str:
    path = ui.props["path"]
    if any(api.props["path"] == path for api in graph.by_kind("api")):
        return f"/{ui.name}.html"
    return path


def write_api(graph: Graph, ui: Node, method: str) -> Node | None:
    if not ui.props.get("form_api") or "api.write" not in ui.props["cap"]:
        return None
    form = graph.nodes.get("api." + ui.props["form_api"])
    entity = ui.props["entity"]
    if (not form or form.props["method"] != "POST"
            or form.props.get("input") != entity or form.props.get("output") != entity):
        return None
    if method == "POST":
        return form
    # Auto-bind only siblings of this exact collection, never unrelated actions.
    path = form.props["path"].rstrip("/") + "/{id}"
    return next((api for api in graph.by_kind("api")
                 if api.props["method"] == method and api.props["path"] == path
                 and api.props.get("output") == entity), None)


def list_api(graph: Graph, ui: Node) -> Node | None:
    candidates = [api for api in graph.by_kind("api")
                  if api.props["method"] == "GET"
                  and api.props.get("output") == f'[{ui.props["entity"]}]'
                  and "{id}" not in api.props["path"]]
    if ui.props.get("list_api"):
        return next((a for a in candidates if a.name == ui.props["list_api"]), None)
    if len(candidates) == 1:
        return candidates[0]
    form = write_api(graph, ui, "POST")
    paths = {ui.props["path"]}
    if form:
        paths.add(form.props["path"])
    matches = [a for a in candidates if a.props["path"] in paths]
    return matches[0] if len(matches) == 1 else None


def ui_actions(graph: Graph, ui: Node):
    for rel, api in (("read", list_api(graph, ui)),
                     ("form", write_api(graph, ui, "POST")),
                     ("update", write_api(graph, ui, "PATCH") or write_api(graph, ui, "PUT")),
                     ("delete", write_api(graph, ui, "DELETE"))):
        if api:
            yield rel, api


class UnsupportedOperation(ValueError):
    def __init__(self, api: Node, target: str, port: str):
        message = f"{target} does not support the port {port} required by {api.id}"
        super().__init__(message)
        fix = "use --target ts for HTTP(S) ports"
        self.diagnostic = {"code": "AKS-TARGET-001", "node": api.id,
                           "line": api.line, "message": message, "rule": message,
                           "repair": fix, "hint": fix}
