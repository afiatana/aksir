"""Static checker: capabilities, budgets, data flow (spec sections 4-5).

A checker that only accepts valid graphs proves nothing; rejection with a
machine-readable diagnostic is the product.
"""

from __future__ import annotations

from .parser import Graph, Node

_WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def _diag(code: str, node: Node, rule: str, repair: str,
          path: list[str] | None = None) -> dict:
    d = {"code": code, "node": node.id, "rule": rule, "repair": repair}
    if path:
        d["path"] = path
    return d


def _entity_ref(type_name: str | None) -> str | None:
    if not type_name:
        return None
    return type_name.strip("[]?")


def check(graph: Graph) -> list[dict]:
    diags: list[dict] = []
    app = graph.by_kind("app")[0]
    app_budget = app.props.get("budget", {})
    app_caps = set(app.props.get("cap", []))
    entities = {n.name: n for n in graph.by_kind("entity")}
    apis = {n.name: n for n in graph.by_kind("api")}

    # --- references -----------------------------------------------------
    for api in graph.by_kind("api"):
        for slot in ("input", "output"):
            ref = _entity_ref(api.props.get(slot))
            if ref and ref not in entities:
                diags.append(_diag(
                    "AKS-REF-001", api,
                    f"{slot} references unknown entity {ref}",
                    f"declare entity {ref} or fix the type"))
    for ui in graph.by_kind("ui"):
        if ui.props["entity"] not in entities:
            diags.append(_diag(
                "AKS-REF-001", ui,
                f"lists unknown entity {ui.props['entity']}",
                "declare the entity or fix the ui node"))
        if ui.props.get("form_api") and ui.props["form_api"] not in apis:
            diags.append(_diag(
                "AKS-REF-001", ui,
                f"form references unknown api {ui.props['form_api']}",
                "declare the api or fix the form binding"))

    # --- capabilities ---------------------------------------------------
    for api in graph.by_kind("api"):
        declared = set(api.props.get("cap", []))
        needed = "db.write" if api.props["method"] in _WRITE_METHODS else "db.read"
        touches_entity = any(
            _entity_ref(api.props.get(s)) in entities
            for s in ("input", "output"))
        if touches_entity and needed not in declared:
            diags.append(_diag(
                "AKS-CAP-001", api,
                f"{api.props['method']} on an entity requires {needed}, "
                f"declared: {sorted(declared) or 'none'}",
                f"add {needed} to the cap block or make the api read-only"))
        if app_caps and not declared <= app_caps:
            diags.append(_diag(
                "AKS-CAP-002", api,
                f"capabilities {sorted(declared - app_caps)} exceed "
                f"what app grants {sorted(app_caps)}",
                "grant them on the app node or drop them here"))
    for ui in graph.by_kind("ui"):
        declared = set(ui.props.get("cap", []))
        if "api.read" not in declared:
            diags.append(_diag(
                "AKS-CAP-001", ui,
                "listing an entity requires api.read, "
                f"declared: {sorted(declared) or 'none'}",
                "add api.read to the cap block"))
        if ui.props.get("form_api") and "api.write" not in declared:
            diags.append(_diag(
                "AKS-CAP-001", ui,
                f"form {ui.props['form_api']} requires api.write, "
                f"declared: {sorted(declared) or 'none'}",
                "add api.write to the cap block or drop the form"))

    # --- data flow --------------------------------------------------------
    for ui in graph.by_kind("ui"):
        entity = entities.get(ui.props["entity"])
        if not entity:
            continue
        fields = entity.props["fields"]
        for fname in ui.props.get("fields", []):
            if fname not in fields:
                diags.append(_diag(
                    "AKS-REF-001", ui,
                    f"binds unknown field {ui.props['entity']}.{fname}",
                    "fix the field name or declare it on the entity"))
            elif fields[fname]["label"] in ("secret", "pii"):
                diags.append(_diag(
                    "AKS-FLOW-001", ui,
                    f"{fields[fname]['label']} field "
                    f"{ui.props['entity']}.{fname} reaches the UI",
                    "remove the field from the ui binding or add a "
                    "declassification policy"))

    # --- budgets ----------------------------------------------------------
    app_cpu = app_budget.get("cpu", {}).get("value")
    if app_cpu is not None:
        for api in graph.by_kind("api"):
            cpu = api.props.get("budget", {}).get("cpu", {}).get("value")
            if cpu is not None and cpu > app_cpu:
                diags.append(_diag(
                    "AKS-BUDGET-001", api,
                    f"cpu {cpu:g}ms/req exceeds app bound {app_cpu:g}ms/req",
                    "raise the app cpu bound or cut this api's cost "
                    "(pagination, caching, narrower query)",
                    path=[app.id, api.id]))
        # composed path: ui -> form/list api cpu sums along the call path
        for ui in graph.by_kind("ui"):
            ui_cpu = ui.props.get("budget", {}).get("cpu", {}).get("value", 0)
            for api_name in filter(None, [ui.props.get("form_api")]):
                api = apis.get(api_name)
                if not api:
                    continue
                api_cpu = api.props.get("budget", {}).get("cpu", {}).get("value")
                if api_cpu is not None and ui_cpu + api_cpu > app_cpu:
                    diags.append(_diag(
                        "AKS-BUDGET-001", ui,
                        f"cpu path {ui_cpu + api_cpu:g}ms/req exceeds app "
                        f"bound {app_cpu:g}ms/req",
                        "raise the app cpu bound or cut cost on this path",
                        path=[ui.id, api.id]))
    return diags


def budget_report(graph: Graph) -> dict:
    app = graph.by_kind("app")[0]
    nodes = {}
    for node in graph.nodes.values():
        if node.props.get("budget"):
            nodes[node.id] = node.props["budget"]
    unknown = [n.id for n in graph.nodes.values()
               if n.kind in ("api", "ui") and not n.props.get("budget")]
    return {"app": app.id, "app_budget": app.props.get("budget", {}),
            "node_budgets": nodes, "budget_unknown": unknown}
