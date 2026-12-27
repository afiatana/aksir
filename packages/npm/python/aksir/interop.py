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
            if f"fn.{api.props['uses']}" in graph.nodes:
                fn = graph.nodes[f"fn.{api.props['uses']}"]
                op["x-aksir-uses-fn"] = fn.id
                op["x-aksir-fn"] = {
                    "module": fn.props["module"],
                    "export": fn.props["export"],
                    "input": fn.props.get("input"),
                    "output": fn.props.get("output"),
                    "cap": fn.props.get("cap", []),
                    "budget": fn.props.get("budget", {})}
            else:
                op["x-aksir-uses-port"] = f"port.{api.props['uses']}"
        if api.props.get("auth"):
            op["x-aksir-auth"] = api.props["auth"]
            op["security"] = [{"bearerAuth": []}]
        params = []
        if "{id}" in api.props["path"]:
            params.append({"name": "id", "in": "path", "required": True,
                           "schema": {"type": "string", "format": "uuid"}})
        if api.props["method"] == "GET" and "{id}" not in api.props["path"] \
                and (api.props.get("output") or "").startswith("["):
            params += [
                {"name": "limit", "in": "query", "required": False,
                 "schema": {"type": "integer", "minimum": 1,
                            "maximum": 500, "default": 50},
                 "description": "page size, clamped to 500"},
                {"name": "offset", "in": "query", "required": False,
                 "schema": {"type": "integer", "minimum": 0,
                            "default": 0}}]
        if params:
            op["parameters"] = params
        body = _ref(api.props.get("input"), entities)
        if body:
            op["requestBody"] = {"required": True, "content": {
                "application/json": {"schema": body}}}
        out = _ref(api.props.get("output"), entities)
        if api.props["method"] == "GET" and out and \
                (api.props.get("output") or "").startswith("["):
            out = {"type": "object", "properties": {
                "data": out,
                "total": {"type": "integer"},
                "limit": {"type": "integer"},
                "offset": {"type": "integer"}},
                "required": ["data", "total", "limit", "offset"]}
        if api.props["method"] == "DELETE":
            out = {"type": "object", "properties": {
                "deleted": {"type": "boolean"}},
                "required": ["deleted"]}
        code = "201" if api.props["method"] == "POST" else "200"
        op["responses"] = {code: {"description": "ok", **(
            {"content": {"application/json": {"schema": out}}} if out else {})}}
        if "{id}" in api.props["path"]:
            op["responses"]["404"] = {"description": "no such id"}
            op["responses"]["422"] = {"description": "invalid id or body"}
        if "x-aksir-fn" in op:
            op["responses"]["502"] = {
                "description": "custom fn failed, timed out, or "
                               "returned invalid output"}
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
    for node in graph.by_kind("api") + graph.by_kind("port") \
            + graph.by_kind("fn"):
        ref = (node.props.get("input") or "").strip("[]?")
        schema = (_schema(entities[ref]) if ref in entities
                  else {"type": "object", "properties": {}})
        if node.kind == "api" and "{id}" in node.props.get("path", ""):
            schema = {"type": "object",
                      "properties": {"id": {"type": "string",
                                            "format": "uuid"},
                                     **schema.get("properties", {})},
                      "required": ["id"]}
        if node.kind == "api" and node.props.get("method") == "GET" \
                and "{id}" not in node.props.get("path", "") \
                and (node.props.get("output") or "").startswith("["):
            schema = {"type": "object", "properties": {
                "limit": {"type": "integer", "minimum": 1,
                          "maximum": 500, "default": 50},
                "offset": {"type": "integer", "minimum": 0,
                           "default": 0}}}
        if node.kind == "fn":
            description = (f"custom logic {node.props['module']}"
                           f"#{node.props['export']} ({node.id}, "
                           f"graph {graph.hash[:19]}...)")
        else:
            description = (f"{node.props['method']} "
                           f"{node.props.get('path') or node.props.get('url')}"
                           f" ({node.id}, graph {graph.hash[:19]}...)")
        fn_meta = {}
        if node.kind == "fn":
            fn_meta = {"x-aksir-fn": {
                "module": node.props["module"],
                "export": node.props["export"],
                "input": node.props.get("input"),
                "output": node.props.get("output")}}
        elif node.kind == "api" and node.props.get("uses") \
                and f"fn.{node.props['uses']}" in graph.nodes:
            fn = graph.nodes[f"fn.{node.props['uses']}"]
            fn_meta = {"x-aksir-uses-fn": fn.id, "x-aksir-fn": {
                "module": fn.props["module"],
                "export": fn.props["export"],
                "input": fn.props.get("input"),
                "output": fn.props.get("output")}}
        tools.append({
            "name": node.name,
            "description": description,
            "inputSchema": schema,
            "x-aksir-node": node.id,
            "x-aksir-cap": node.props.get("cap", []),
            "x-aksir-budget": node.props.get("budget", {}),
            **fn_meta,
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
    lines.append("export interface AksirOptions { token?: string; "
                 "limit?: number; offset?: number }")
    lines.append("export interface Page<T> { data: T[]; total: number; "
                 "limit: number; offset: number }")
    for node in graph.by_kind("api") + graph.by_kind("port"):
        url = (node.props.get("path") if node.kind == "api"
               else node.props.get("url"))
        inp = (node.props.get("input") or "").strip("[]?")
        out = (node.props.get("output") or "").strip("[]?")
        is_list = (node.props.get("output") or "").startswith("[")
        if node.kind == "api" and node.props["method"] == "DELETE":
            out_ts = "{ deleted: boolean }"
        elif is_list:
            out_ts = f"Page<{out}>"
        else:
            out_ts = out or "unknown"
        args = []
        if node.kind == "api" and "{id}" in url:
            args.append("id: string")
        if inp in entities:
            args.append(f"input: {inp}")
        if node.kind == "api":
            args.append("opts?: AksirOptions")
        url_expr = (f"base + {json.dumps(url)}" if node.kind == "api"
                    else json.dumps(url))
        if node.kind == "api" and "{id}" in url:
            url_expr = (f"base + {json.dumps(url.split('{id}')[0])} + "
                        f"encodeURIComponent(id) + "
                        f"{json.dumps(url.split('{id}')[1])}")
        if node.kind == "api" and is_list and node.props["method"] == "GET":
            url_expr = (f"({url_expr}) + \"?limit=\" + "
                        f"(opts?.limit ?? 50) + \"&offset=\" + "
                        f"(opts?.offset ?? 0)")
        if node.kind == "api":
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
                    if inp in entities else "")
        lines.append(
            f"export async function {node.name}({', '.join(args)}): "
            f"Promise<{out_ts}> {{\n"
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
