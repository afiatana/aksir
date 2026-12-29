"""Static checker: capabilities, budgets, data flow (spec sections 4-5).

A checker that only accepts valid graphs proves nothing; rejection with a
machine-readable diagnostic is the product.
"""

from __future__ import annotations

import re
from decimal import Decimal

from .operations import list_api, ui_actions, ui_route
from .parser import (CAPABILITIES, Graph, Node, auth_roles_error,
                     fn_module_error, path_params)

_WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def _diag(code: str, node: Node, rule: str, repair: str,
          path: list[str] | None = None) -> dict:
    d = {"code": code, "node": node.id, "line": node.line or None,
         "rule": rule, "message": rule, "repair": repair, "hint": repair}
    if path:
        d["path"] = path
    return d


def _entity_ref(type_name: str | None) -> str | None:
    if not type_name:
        return None
    return type_name.strip("[]?")


def write_access_errors(graph: Graph) -> list[dict]:
    """Keep public reads compatible, require explicit access for mutations."""
    errors = []
    for api in graph.by_kind("api"):
        p = api.props
        method = p["method"]
        public = p.get("public") is True
        auth = p.get("auth")
        if (public and "auth" in p) or (method in _WRITE_METHODS and not (auth or public)):
            errors.append(_diag("AKS-AUTH-003", api,
                                f"{method} needs exactly one access declaration",
                                "declare auth { admin } or explicitly use public for non-sensitive writes"))
        if method not in _WRITE_METHODS or auth:
            continue
        for ref in sorted({p.get("input") or "", p.get("output") or ""}):
            entity = graph.nodes.get(f"entity.{_entity_ref(ref)}")
            if entity and any(f["label"] in ("secret", "pii")
                              for f in entity.props["fields"].values()):
                errors.append(_diag("AKS-AUTH-004", api,
                                    f"{method} affects {entity.name}, which contains secret or pii fields",
                                    "require auth { admin } or use an entity without sensitive fields"))
                break
    return errors


def check(graph: Graph) -> list[dict]:
    diags = write_access_errors(graph)
    app = graph.by_kind("app")[0]
    app_budget = app.props.get("budget", {})
    app_caps = set(app.props.get("cap", []))
    entities = {n.name: n for n in graph.by_kind("entity")}
    apis = {n.name: n for n in graph.by_kind("api")}
    ports = {n.name: n for n in graph.by_kind("port")}
    fns = {n.name: n for n in graph.by_kind("fn")}


    # --- vocabulary / routes (defense in depth: parser rejects these
    # too, but a graph built programmatically must not slip through) ---
    for node in graph.nodes.values():
        if app_caps and node.kind in ("ui", "sensor", "actuator", "control-loop"):
            extra = set(node.props.get("cap", [])) - app_caps
            if extra:
                diags.append(_diag("AKS-CAP-002", node,
                                   f"capabilities {sorted(extra)} exceed app grants",
                                   "grant them on app or remove them here"))
        if "auth" in node.props:
            if node.kind != "api":
                diags.append(_diag(
                    "AKS-AUTH-001", node,
                    f"auth block is not allowed on a {node.kind} node",
                    "auth is api-only: auth { admin } or auth { any }"))
            else:
                error = auth_roles_error(node.props.get("auth"))
                if error:
                    diags.append(_diag(
                        "AKS-AUTH-001", node, error,
                        "roles match [a-z][a-z0-9_-]*, are unique, and "
                        "auth { any } stands alone"))
        for cap in node.props.get("cap", []):
            if cap not in CAPABILITIES:
                diags.append(_diag(
                    "AKS-CAP-003", node,
                    f"unknown capability {cap!r}",
                    "valid capabilities are "
                    + ", ".join(sorted(CAPABILITIES))))
    role_env = {}
    for api in graph.by_kind("api"):
        for role in api.props.get("auth", []):
            key = role.upper().replace("-", "_")
            if role_env.setdefault(key, role) != role:
                diags.append(_diag("AKS-AUTH-002", api,
                                   f"roles {role} and {role_env[key]} share AKSIR_TOKEN_{key}",
                                   "choose distinct environment names for all roles"))
    seen_routes: dict[tuple[str, str], Node] = {}
    for api in graph.by_kind("api"):
        method, path = api.props["method"], api.props["path"]
        params = path_params(path)
        if method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
            diags.append(_diag(
                "AKS-METHOD-001", api,
                f"unsupported api method {method!r}",
                "implemented methods are GET, POST, PUT, PATCH, DELETE"))
        elif method in ("PUT", "PATCH", "DELETE") and params != ["id"]:
            diags.append(_diag(
                "AKS-METHOD-002", api,
                f"{method} api requires a {{id}} path parameter",
                "use a path like /products/{id}"))
        elif method == "POST" and params:
            diags.append(_diag(
                "AKS-METHOD-002", api,
                "POST (create) api must not have a path parameter",
                "drop the {id} segment; the server assigns ids"))
        elif any(name != "id" for name in params):
            diags.append(_diag(
                "AKS-METHOD-002", api,
                f"unsupported path parameter in {path!r}",
                "only {id} is implemented"))
        # Input/output shape per method (entity apis).
        inp, out = api.props.get("input"), api.props.get("output")
        out_ref = _entity_ref(out)
        if out_ref in entities or _entity_ref(inp) in entities:
            shape = None
            if method == "GET":
                expected = out_ref if params else f"[{out_ref}]"
                if inp or not out or out != expected:
                    shape = "GET requires -> Entity with {id}, else -> [Entity], no input"
            elif method in ("POST", "PUT", "PATCH") and (
                    inp not in entities or out != inp):
                shape = f"{method} needs <- Entity -> Entity (same entity)"
            elif method == "DELETE" and (inp or out not in entities):
                shape = "DELETE requires -> Entity and no input body"
            if shape:
                diags.append(_diag("AKS-METHOD-002", api, shape,
                                   "match the CRUD shapes in llms.txt"))
        route = (method, re.sub(r"\{[^}]+\}", "{}", path))
        if route in seen_routes:
            diags.append(_diag(
                "AKS-ROUTE-001", api,
                f"duplicate route {route[0]} {route[1]} also declared "
                f"by {seen_routes[route].id}",
                "give each api a unique method+path"))
        seen_routes[route] = api
    seen_ui: dict[str, Node] = {}
    for ui in graph.by_kind("ui"):
        route = ui_route(graph, ui)
        if route in seen_ui or ("GET", route) in seen_routes:
            diags.append(_diag(
                "AKS-ROUTE-001", ui,
                f"conflicting effective ui path {route}",
                "give each ui page a unique path"))
        seen_ui[route] = ui
    stored = {_entity_ref(a.props.get("output")) for a in apis.values()}
    for ent in graph.by_kind("entity"):
        if ent.name in stored:
            identity = ent.props["fields"].get("id", {})
            if identity.get("type") != "uuid" or identity.get("label") in ("secret", "pii"):
                diags.append(_diag("AKS-STORAGE-001", ent,
                                   "CRUD requires a public server-owned uuid id",
                                   "declare id: uuid on this entity"))
        for fname, spec in ent.props["fields"].items():
            ref = spec["type"].rstrip("?")
            if ref[:1].isupper() and ref in entities:
                parent_id = entities[ref].props["fields"].get("id", {})
                if (parent_id.get("type") != "uuid" or parent_id.get("label") in ("secret","pii")
                        or spec["label"] in ("secret", "pii") or fname == "id"):
                    diags.append(_diag("AKS-REL-001", ent,
                                       f"{fname} requires a visible UUID reference to {ref}.id",
                                       "declare a public uuid id on the parent and a non-sensitive reference field"))
            if ref[:1].isupper() and ref not in entities:
                diags.append(_diag(
                    "AKS-REF-001", ent,
                    f"field {fname} references unknown entity {ref}",
                    f"declare entity {ref} or fix the field type"))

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

        elif ui.props.get("form_api"):
            form = apis[ui.props["form_api"]]
            if form.props["method"] != "POST" or form.props.get("input") != ui.props["entity"]:
                diags.append(_diag("AKS-UI-002", ui,
                                   "form must refer to a POST of the listed entity",
                                   "bind a matching create api or remove form"))
        if ui.props["entity"] in entities and not list_api(graph, ui):
            diags.append(_diag("AKS-UI-001", ui,
                               "list API missing or ambiguous",
                               f"declare a GET -> [{ui.props['entity']}] and bind via <apiName>"))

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

    # --- interop ports ----------------------------------------------------
    for port in graph.by_kind("port"):
        for slot in ("input", "output"):
            ref = _entity_ref(port.props.get(slot))
            if ref and ref not in entities:
                diags.append(_diag(
                    "AKS-REF-001", port,
                    f"{slot} references unknown entity {ref}",
                    f"declare entity {ref} or fix the type"))
        declared = set(port.props.get("cap", []))
        if "net.egress" not in declared:
            diags.append(_diag(
                "AKS-CAP-001", port,
                "an external port requires net.egress, "
                f"declared: {sorted(declared) or 'none'}",
                "add net.egress to the cap block; egress must be explicit"))
        if app_caps and not declared <= app_caps:
            diags.append(_diag(
                "AKS-CAP-002", port,
                f"capabilities {sorted(declared - app_caps)} exceed "
                f"what app grants {sorted(app_caps)}",
                "grant them on the app node or drop them here"))
        ref = _entity_ref(port.props.get("input"))
        entity = entities.get(ref) if ref else None
        if entity:
            for fname, spec in entity.props["fields"].items():
                if spec["label"] in ("secret", "pii"):
                    diags.append(_diag(
                        "AKS-FLOW-002", port,
                        f"{spec['label']} field {ref}.{fname} would egress "
                        f"to {port.props['url']}",
                        "send a projection entity without secret/pii "
                        "fields, or add a declassification policy"))
    # --- custom-logic fn nodes (escape hatch, TS target) ---------------
    # Custom code is an untrusted boundary like a port: it receives
    # only a public projection, its declared input/output entities may
    # not carry secret/pii fields, its caps must be a subset of the
    # using api's caps, and its cpu composes api->fn like api->port.
    for fn in graph.by_kind("fn"):
        error = fn_module_error(fn.props.get("module", ""),
                                fn.props.get("export", ""))
        if error:
            diags.append(_diag(
                "AKS-FN-001", fn, error,
                "fn target is ./relative/path.ts#exportName"))
        for slot in ("input", "output"):
            ref = _entity_ref(fn.props.get(slot))
            if ref and ref not in entities:
                diags.append(_diag(
                    "AKS-REF-001", fn,
                    f"{slot} references unknown entity {ref}",
                    f"declare entity {ref} or fix the type"))
                continue
            entity = entities.get(ref) if ref else None
            if entity:
                for fname, spec in entity.props["fields"].items():
                    if spec["label"] in ("secret", "pii"):
                        diags.append(_diag(
                            "AKS-FLOW-003", fn,
                            f"{spec['label']} field {ref}.{fname} may "
                            f"not cross into custom code via fn {slot}",
                            "declare a projection entity without "
                            "secret/pii fields for the fn boundary"))
        declared = set(fn.props.get("cap", []))
        if app_caps and not declared <= app_caps:
            diags.append(_diag(
                "AKS-CAP-002", fn,
                f"capabilities {sorted(declared - app_caps)} exceed "
                f"what app grants {sorted(app_caps)}",
                "grant them on the app node or drop them here"))
    for api in graph.by_kind("api"):
        uses = api.props.get("uses")
        if not uses:
            continue
        if uses in ports and uses in fns:
            diags.append(_diag(
                "AKS-REF-001", api,
                f"uses {uses} is ambiguous: both port.{uses} and "
                f"fn.{uses} exist",
                "rename one of them; uses names a port or an fn"))
            continue
        if uses in ports:
            if api.props["method"] == "GET" and ports[uses].props["method"] != "GET":
                diags.append(_diag("AKS-PORT-001", api,
                                   "GET cannot invoke a mutating port",
                                   "use an authenticated write API with an Idempotency-Key"))
            if "net.egress" not in set(api.props.get("cap", [])):
                diags.append(_diag(
                    "AKS-CAP-001", api,
                    f"using port {uses} requires net.egress on the api too",
                    "add net.egress to the api cap block"))
            continue
        if uses not in fns:
            diags.append(_diag(
                "AKS-REF-001", api,
                f"uses unknown port or fn {uses}",
                f"declare port {uses} or fn {uses}, or fix the "
                f"uses clause"))
            continue
        fn = fns[uses]
        missing = set(fn.props.get("cap", [])) - set(api.props.get("cap", []))
        if missing:
            diags.append(_diag(
                "AKS-CAP-001", api,
                f"using fn {uses} requires its capabilities "
                f"{sorted(missing)} on the api too (fn caps must be a "
                f"subset of api caps)",
                "add them to the api cap block or narrow the fn caps"))
        # Type rule: the fn subject is the entity the handler operates
        # on (output, else input). Declared fn input/output entities
        # must be projections of it: every field a public field of
        # the subject with the same type. A list api passes rows, so
        # fn types there must be exactly the api output [Entity].
        subject_ref = _entity_ref(api.props.get("output")
                                  or api.props.get("input"))
        subject = entities.get(subject_ref) if subject_ref else None
        is_list = api.props["method"] == "GET" \
            and (api.props.get("output") or "").startswith("[")
        for slot in ("input", "output"):
            declared_type = fn.props.get(slot)
            if not declared_type or subject is None:
                continue
            if is_list:
                if declared_type != api.props.get("output"):
                    diags.append(_diag(
                        "AKS-FN-002", fn,
                        f"fn {slot} {declared_type} does not match list "
                        f"api {api.id} output {api.props.get('output')}: "
                        f"a list fn receives and returns rows",
                        f"declare fn {slot} as {api.props.get('output')} "
                        f"or drop the {slot} type"))
                continue
            if declared_type.startswith("["):
                diags.append(_diag(
                    "AKS-FN-002", fn,
                    f"fn {slot} {declared_type} is a list type but api "
                    f"{api.id} operates on single {subject_ref}",
                    "declare a projection entity, not a list"))
                continue
            proj = entities.get(_entity_ref(declared_type))
            if proj is None:
                continue  # AKS-REF-001 already reported
            for fname, spec in proj.props["fields"].items():
                if spec["label"] in ("secret", "pii"):
                    continue  # AKS-FLOW-003 already reported
                subj = subject.props["fields"].get(fname)
                if subj is None or subj["label"] in ("secret", "pii") \
                        or subj["type"] != spec["type"]:
                    diags.append(_diag(
                        "AKS-FN-002", fn,
                        f"fn {slot} field {proj.name}.{fname} "
                        f"({spec['type']}) is not a public field of "
                        f"{subject_ref} with the same type",
                        "make the fn type a projection of "
                        f"{subject_ref}: subset of its public fields, "
                        "same types"))

    # --- edge / robotics safety envelopes ---------------------------------
    sensors = {n.name: n for n in graph.by_kind("sensor")}
    actuators = {n.name: n for n in graph.by_kind("actuator")}
    for sensor in graph.by_kind("sensor"):
        if "device.read" not in set(sensor.props.get("cap", [])):
            diags.append(_diag(
                "AKS-CAP-001", sensor,
                "a sensor requires device.read",
                "add device.read to the cap block"))
    for actuator in graph.by_kind("actuator"):
        if "device.actuate" not in set(actuator.props.get("cap", [])):
            diags.append(_diag(
                "AKS-CAP-001", actuator,
                "an actuator requires device.actuate",
                "add device.actuate to the cap block; actuation must be "
                "explicit"))
        if actuator.props["signal"] not in actuator.props.get("limit", {}):
            diags.append(_diag(
                "AKS-SAFE-001", actuator,
                f"actuator {actuator.name} has no limit envelope for "
                f"{actuator.props['signal']}",
                "declare limit { signal: min..max }; unbounded actuation "
                "is rejected"))
    for loop in graph.by_kind("control-loop"):
        if loop.props["reads"] not in sensors:
            diags.append(_diag(
                "AKS-REF-001", loop,
                f"reads unknown sensor {loop.props['reads']}",
                "declare the sensor or fix the reads clause"))
        if loop.props["writes"] not in actuators:
            diags.append(_diag(
                "AKS-REF-001", loop,
                f"writes unknown actuator {loop.props['writes']}",
                "declare the actuator or fix the writes clause"))
        safety = loop.props.get("safety", {})
        if "stop_distance_m" not in safety or "max_speed" not in safety:
            diags.append(_diag(
                "AKS-SAFE-002", loop,
                "a control loop writing an actuator requires a safety "
                "envelope { stop_distance_m, max_speed }",
                "declare the safety block; no envelope, no actuation"))
        actuator = actuators.get(loop.props["writes"])
        if actuator and "max_speed" in safety:
            limit = actuator.props.get("limit", {}).get(
                actuator.props["signal"])
            if limit and safety["max_speed"] > limit["max"]:
                diags.append(_diag(
                    "AKS-SAFE-003", loop,
                    f"safety max_speed {safety['max_speed']:g} exceeds "
                    f"actuator limit {limit['max']:g}",
                    "lower max_speed inside the actuator envelope"))
            if limit and not limit["min"] <= 0 <= limit["max"]:
                diags.append(_diag("AKS-SAFE-004", loop,
                                   "actuator range excludes the stop command",
                                   "include zero in the actuator limit"))
        period_ms = 1000.0 / loop.props["hz"] if loop.props["hz"] else 0
        loop_cpu = loop.props.get("budget", {}).get("cpu", {}).get("value")
        sensor = sensors.get(loop.props["reads"])
        sensor_cpu = (sensor.props.get("budget", {}).get("cpu", {})
                      .get("value", 0) if sensor else 0)
        actuator_cpu = (actuator.props.get("budget", {}).get("cpu", {}).get("value", 0)
                        if actuator else 0)
        cost = (loop_cpu or 0) + sensor_cpu + actuator_cpu
        if cost > period_ms:
            diags.append(_diag(
                "AKS-BUDGET-002", loop,
                f"cpu {cost:g}ms exceeds the "
                f"{loop.props['hz']:g}hz period {period_ms:g}ms",
                "lower the loop rate or cut per-loop cost",
                path=[n.id for n in (sensor, loop, actuator) if n]))

    # --- budgets ----------------------------------------------------------
    for path in _call_paths(graph):
        for resource in ("cpu", "token"):
            bound = app_budget.get(resource)
            if not bound:
                continue
            values = [n.props.get("budget", {}).get(resource, {}).get("value")
                      for n in path]
            # Decimal arithmetic preserves boundaries such as 0.1 + 0.2.
            costs = [Decimal(str(v or 0)) for v in values]
            total = sum(costs)
            ceiling = Decimal(str(bound["value"]))
            if total <= ceiling or (path[0].kind == "ui" and sum(costs[1:]) > ceiling):
                continue
            units = bound["unit"]
            diag = _diag("AKS-BUDGET-001", path[0],
                         f"{resource} path {total:g}{units} exceeds app bound "
                         f"{bound['value']:g}{units}",
                         "reduce cost on this path or revise the app bound",
                         path=[n.id for n in path])
            diag["costs"] = dict(zip(diag["path"], values))
            diags.append(diag)
    return diags


def _call_paths(graph):
    def chain(api):
        name = api.props.get("uses")
        callee = (graph.nodes.get(f"fn.{name}") or graph.nodes.get(f"port.{name}")) if name else None
        return [api, callee] if callee else [api]

    for api in graph.by_kind("api"):
        yield chain(api)
    for ui in graph.by_kind("ui"):
        for _, api in ui_actions(graph, ui):
            yield [ui, *chain(api)]


def budget_report(graph: Graph) -> dict:
    app = graph.by_kind("app")[0]
    nodes = {}
    for node in graph.nodes.values():
        if node.props.get("budget"):
            nodes[node.id] = node.props["budget"]
    unknown = [n.id for n in graph.nodes.values()
               if n.kind in ("api", "ui", "fn", "port")
               and "cpu" not in n.props.get("budget", {})]
    return {"app": app.id, "app_budget": app.props.get("budget", {}),
            "cpu_paths": [{"path": [n.id for n in path],
                           "costs_ms": [n.props.get("budget", {}).get("cpu", {}).get("value")
                                        for n in path]} for path in _call_paths(graph)],
            "node_budgets": nodes, "budget_unknown": unknown}
