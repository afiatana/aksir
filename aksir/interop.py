"""Interop artifacts from one graph (Phase 3).

Every build target also emits:
- openapi.json    - the api surface, for existing stacks (Laravel, React,
                    Postman, gateways) to consume beside Aksir.
- mcp-tools.json  - api + port nodes as MCP tool definitions, so agents
                    can call the system through the same typed boundary.
- client.ts       - typed fetch client for apis and ports; secret/pii
                    fields never appear in any of the three.
"""

from __future__ import annotations

import json
import pathlib
import re

from .parser import Graph

_JSON_TYPES = {"uuid": "string", "str": "string", "money": "number",
               "int": "integer", "float": "number", "decimal": "number",
               "bool": "boolean", "time": "string", "bytes": "string"}
_TS_TYPES = {"uuid": "string", "str": "string", "money": "number",
             "int": "number", "float": "number", "decimal": "number",
             "bool": "boolean", "time": "string", "bytes": "string"}


def _base(t: str) -> str:
    return re.sub(r"\(.*\)", "", t).strip("[]?")


def _public_fields(entity) -> dict:
    return {k: v for k, v in entity.props["fields"].items()
            if v["label"] not in ("secret", "pii")}


def _schema(entity) -> dict:
    props = {}
    for fname, spec in _public_fields(entity).items():
        props[fname] = {"type": _JSON_TYPES.get(_base(spec["type"]), "string")}
        m = re.match(r"str\((\d+)\.\.(\d+)\)", spec["type"])
        if m:
            props[fname]["minLength"] = int(m.group(1))
            props[fname]["maxLength"] = int(m.group(2))
    return {"type": "object", "properties": props,
            "required": list(props)}


def _ref(type_name: str | None, entities: dict) -> dict | None:
    if not type_name:
        return None
    name = type_name.strip("[]?")
    if name not in entities:
        return None
    schema = {"$ref": f"#/components/schemas/{name}"}
    if type_name.startswith("["):
        return {"type": "array", "items": schema}
    return schema


def openapi(graph: Graph) -> dict:
    entities = {n.name: n for n in graph.by_kind("entity")}
    app = graph.by_kind("app")[0]
    paths: dict = {}
    for api in graph.by_kind("api"):
        op: dict = {"operationId": api.name,
                    "x-aksir-node": api.id,
                    "x-aksir-cap": api.props.get("cap", []),
                    "x-aksir-budget": api.props.get("budget", {})}
        if api.props.get("uses"):
            op["x-aksir-uses-port"] = f"port.{api.props['uses']}"
        if api.props.get("auth"):
            op["x-aksir-auth"] = api.props["auth"]
            op["security"] = [{"bearerAuth": []}]
        body = _ref(api.props.get("input"), entities)
        if body:
            op["requestBody"] = {"required": True, "content": {
                "application/json": {"schema": body}}}
        out = _ref(api.props.get("output"), entities)
        op["responses"] = {"200": {"description": "ok", **(
            {"content": {"application/json": {"schema": out}}} if out else {})}}
        if api.props.get("auth"):
            op["responses"]["401"] = {"description": "missing or invalid "
                                      "bearer token"}
            op["responses"]["403"] = {"description": "token role not "
                                      "allowed on this api"}
            op["responses"]["503"] = {"description": "auth declared but "
                                      "role token env not configured "
                                      "(fail closed)"}
        paths.setdefault(api.props["path"], {})[api.props["method"].lower()] = op
    components: dict = {"schemas": {name: _schema(ent)
                                    for name, ent in entities.items()}}
    if any(api.props.get("auth") for api in graph.by_kind("api")):
        components["securitySchemes"] = {"bearerAuth": {
            "type": "http", "scheme": "bearer",
            "description": "Role token from env AKSIR_TOKEN_<ROLE> on the "
                           "server; roles per operation in x-aksir-auth"}}
    return {"openapi": "3.1.0",
            "info": {"title": app.name, "version": "0.2.0",
                     "x-aksir-graph": graph.hash},
            "paths": paths,
            "components": components}


def mcp_tools(graph: Graph) -> dict:
    entities = {n.name: n for n in graph.by_kind("entity")}
    tools = []
    for node in graph.by_kind("api") + graph.by_kind("port"):
        ref = (node.props.get("input") or "").strip("[]?")
        schema = (_schema(entities[ref]) if ref in entities
                  else {"type": "object", "properties": {}})
        tools.append({
            "name": node.name,
            "description": (f"{node.props['method']} "
                            f"{node.props.get('path') or node.props.get('url')}"
                            f" ({node.id}, graph {graph.hash[:19]}...)"),
            "inputSchema": schema,
            "x-aksir-node": node.id,
            "x-aksir-cap": node.props.get("cap", []),
            "x-aksir-budget": node.props.get("budget", {}),
            **({"x-aksir-auth": node.props["auth"]}
               if node.props.get("auth") else {}),
        })
    return {"tools": tools, "x-aksir-graph": graph.hash}


def client_ts(graph: Graph) -> str:
    entities = {n.name: n for n in graph.by_kind("entity")}
    lines = [f"// Generated by Aksir from graph {graph.hash} - do not edit."]
    for name, ent in entities.items():
        fields = "; ".join(
            f"{json.dumps(f)}: {_TS_TYPES.get(_base(s['type']), 'string')}"
            for f, s in _public_fields(ent).items())
        lines.append(f"export interface {name} {{ {fields} }}")
    lines.append('const base = process.env.AKSIR_BASE ?? "http://localhost:8787";')
    lines.append("export interface AksirOptions { token?: string }")
    for node in graph.by_kind("api") + graph.by_kind("port"):
        url = (node.props.get("path") if node.kind == "api"
               else node.props.get("url"))
        url_expr = (f"base + {json.dumps(url)}" if node.kind == "api"
                    else json.dumps(url))
        inp = (node.props.get("input") or "").strip("[]?")
        out = (node.props.get("output") or "").strip("[]?")
        out_ts = (f"{out}[]" if (node.props.get("output") or "").startswith("[")
                  else out or "unknown")
        arg = f"input: {inp}" if inp in entities else ""
        if node.kind == "api":
            # Token option (or AKSIR_TOKEN env) for auth-declared apis.
            # Ports never receive it: they are external services.
            arg = (arg + ", " if arg else "") + "opts?: AksirOptions"
            content_type = ('"content-type": "application/json", '
                            if inp in entities else "")
            headers = ('headers: { ' + content_type +
                       '...((opts?.token ?? process.env.AKSIR_TOKEN) '
                       '? { authorization: "Bearer " + '
                       '(opts?.token ?? process.env.AKSIR_TOKEN) } : {}) }')
            body = (", body: JSON.stringify(input), " if inp in entities
                    else ", ") + headers
        else:
            body = (', body: JSON.stringify(input), '
                    'headers: {"content-type": "application/json"}'
                    if arg else "")
        lines.append(
            f"export async function {node.name}({arg}): Promise<{out_ts}> {{\n"
            f'  const r = await fetch({url_expr}, '
            f'{{ method: {json.dumps(node.props["method"])}{body} }});\n'
            f'  if (!r.ok) throw new Error({json.dumps(node.name + ": ")} + r.status);\n'
            f"  return r.json() as Promise<{out_ts}>;\n}}")
    return "\n".join(lines) + "\n"


def emit_interop(graph: Graph, out_dir: str) -> list[str]:
    out = pathlib.Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "openapi.json").write_text(
        json.dumps(openapi(graph), indent=2) + "\n", encoding="utf-8")
    (out / "mcp-tools.json").write_text(
        json.dumps(mcp_tools(graph), indent=2) + "\n", encoding="utf-8")
    (out / "client.ts").write_text(client_ts(graph), encoding="utf-8")
    return ["openapi.json", "mcp-tools.json", "client.ts"]
