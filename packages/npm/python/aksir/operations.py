"""Operation resolution shared by the checker, UI, clients and graph tools."""
from __future__ import annotations

from .parser import Graph, Node


def write_fields(entity: Node) -> dict:
    return {name: field for name, field in entity.props["fields"].items()
            if name != "id" and field["label"] not in ("secret", "pii")}


def sensitive_writes(api: Node, entity: Node) -> dict:
    """Only explicitly named admins can supply private fields on root writes."""
    if (api.kind != "api" or api.props["method"] not in ("POST", "PUT", "PATCH")
            or "admin" not in (api.props.get("auth") or [])):
        return {}
    return {k: v for k, v in entity.props["fields"].items()
            if k != "id" and v["label"] in ("secret", "pii")}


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
        fix = "use --target ts or --target rust for HTTP(S) ports"
        self.diagnostic = {"code": "AKS-TARGET-001", "node": api.id,
                           "line": api.line, "message": message, "rule": message,
                           "repair": fix, "hint": fix}


def mutating_port(graph: Graph, node: Node) -> bool:
    port = node if node.kind == "port" else graph.nodes.get("port." + (node.props.get("uses") or ""))
    return bool(port and port.props["method"] != "GET")


class UnsupportedField(ValueError):
    def __init__(self, entity: Node, field: str, reason: str):
        message = f"wasm cannot persist {entity.name}.{field} ({reason})"
        super().__init__(message)
        fix = "build with --target ts or --target rust to enforce SQLite storage"
        self.diagnostic = {"code": "AKS-TARGET-002", "node": entity.id,
                           "line": entity.line, "message": message, "rule": message,
                           "repair": fix, "hint": fix}


MAX_NESTING = 4
MAX_CREATE_ROWS = 100


def parent_routes(graph: Graph, api: Node) -> dict[str, Node]:
    """Allow only ordinary CRUD operations with compatible permissions.

    A protected route can reuse a public parent or the exact same role set.
    Requiring a plain route on each side prevents bypassing hooks and ports.
    """
    method = api.props.get("method")
    if api.kind != "api" or method not in ("GET", "POST") or api.props.get("uses"):
        return {}
    name = (api.props.get("output") or "").strip("[]")
    entity = graph.nodes.get("entity." + name)
    if not entity:
        return {}
    roles = set(api.props.get("auth", []))
    allowed = {}
    for parent in graph.by_kind("api"):
        props = parent.props
        if props.get("uses") or props["method"] != method:
            continue
        if props.get("auth") and set(props["auth"]) != roles:
            continue
        target = (props.get("output") or "").strip("[]")
        if target[:1].isupper() and "entity." + target in graph.nodes:
            # Prefer matching roles so further nested writes stay in scope.
            if target not in allowed or props.get("auth"):
                allowed[target] = parent
    return {k: allowed[t] for k, spec in write_fields(entity).items()
            if (t := spec["type"].removesuffix("?")) in allowed}


def nested_routes(graph: Graph) -> dict[str, Node]:
    """Generate one helper per participating create operation, even for cycles."""
    result = {}
    for api in graph.by_kind("api"):
        if api.props["method"] == "POST" and (parents := parent_routes(graph, api)):
            result[api.name] = api
            for parent in parents.values():
                result[parent.name] = parent
    return result
