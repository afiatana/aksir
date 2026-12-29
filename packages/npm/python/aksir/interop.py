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

from . import __version__
from .operations import (MAX_NESTING, mutating_port, nested_routes,
                         parent_routes, required_fields, sensitive_writes, write_fields)
from .parser import Graph, Node

_JSON_TYPES = {"uuid": "string", "str": "string", "money": "number",
               "int": "integer", "float": "number", "decimal": "number",
               "bool": "boolean", "time": "string", "bytes": "string"}
_PAGINATION = {
    "q": {"type": "string", "maxLength": 100},
    "limit": {"type": "integer", "minimum": 1, "maximum": 500, "default": 50},
    "offset": {"type": "integer", "minimum": 0, "default": 0},
}
_INCLUDE = {"type": "string", "enum": ["parents"]}
_ID = {"type": "string", "format": "uuid"}


_KEY = {"type":"string","pattern":"^[a-zA-Z0-9._:-]{1,128}$"}


def _field_schema(raw: str) -> dict:
    t = raw.removesuffix("?")
    schema: dict = {"type": _JSON_TYPES.get(t, "string")}
    if t[:1].isupper():
        schema.update(format="uuid", **{"x-aksir-reference":t+".id"})
    elif t.startswith("["):
        schema = {"type": "array", "items": _field_schema(t[1:-1])}
    elif t.startswith("enum("):
        schema["enum"] = t[5:-1].split("|")
    elif bounds := re.fullmatch(r"str\((\d+)\.\.(\d+)\)", t):
        schema.update(minLength=int(bounds[1]), maxLength=int(bounds[2]))
    elif t in ("uuid", "time", "bytes"):
        schema["minLength"] = 1
    if raw.endswith("?"):
        schema["type"] = [schema["type"], "null"]
        if "enum" in schema:
            schema["enum"].append(None)
    return schema


def _public_fields(entity) -> dict:
    return {k: v for k, v in entity.props["fields"].items()
            if v["label"] not in ("secret", "pii")}


def _object(props: dict, required=None) -> dict:
    return {"type": "object", "properties": props,
            "required": list(props) if required is None else required}


def _schema(entity: Node, method: str | None = None) -> dict:
    """A method selects a public write body. Otherwise project a full record."""
    fields = write_fields(entity) if method else _public_fields(entity)
    props = {name: _field_schema(spec["type"]) for name, spec in fields.items()}
    if not method:
        if "id" in fields and fields["id"]["type"] == "uuid":
            props["id"] = _ID
        return _object(props, [k for k, f in fields.items() if not f["type"].endswith("?")])
    partial = method == "PATCH"
    schema = _object(props, [] if partial else required_fields(entity))
    schema["additionalProperties"] = False
    if partial:
        schema["minProperties"] = 1
    return schema


def _admin_props(node, entity):
    props = {}
    for key, field in sensitive_writes(node, entity).items():
        spec = _field_schema(field["type"].removesuffix("?") + "?")
        spec.update(writeOnly=True)
        spec["x-aksir-write-role"] = "admin"
        props[key] = spec
    return props


def _body(graph: Graph, node: Node, entities: dict, definitions=None, *, admin=False) -> dict | None:
    name = (node.props.get("input") or "").strip("[]?")
    if name not in entities:
        return None
    method = node.props["method"] if node.kind == "api" else None
    extra = _admin_props(node, entities[name]) if admin else {}
    if method != "POST":
        schema = _schema(entities[name], method)
        schema["properties"].update(extra)
        return schema
    # Name schemas by route and depth to bound cycles and shared subgraphs.
    local = definitions is None
    defs = {} if local else definitions
    prefix = "#/$defs/" if local else "#/components/schemas/"

    def create(route, depth):
        schema = _schema(entities[route.props["input"]], "POST")
        if depth < MAX_NESTING:
            for field, parent in parent_routes(graph, route).items():
                key = f"create.{parent.name}.{depth+1}"
                if key not in defs:
                    defs[key] = create(parent, depth+1)
                props = schema["properties"]
                props[field] = {"oneOf": [props[field], {"$ref": prefix + key}]}
        return schema

    schema = create(node, 0)
    schema["properties"].update(extra)
    if local and defs:
        schema["$defs"] = defs
    return schema


def _output(graph: Graph, api: Node, entities: dict, *, inline: bool = False) -> dict | None:
    if api.props["method"] == "DELETE":
        return _object({"deleted": {"type": "boolean", "const": True}})
    type_name = api.props.get("output") or ""
    name = type_name.strip("[]?")
    if name not in entities:
        return None
    schema = (_schema(entities[name]) if inline else
              {"$ref": f"#/components/schemas/{name}"})
    if api.props["method"] == "GET" and (parents := parent_routes(graph, api)):
        schema = _schema(entities[name])
        data = {}
        for key, parent in parents.items():
            target = parent.props["output"].strip("[]")
            obj = _schema(entities[target]) if inline else {"$ref": f"#/components/schemas/{target}"}
            data[key] = {"oneOf": [obj, {"type": "null"}]}
        schema["properties"]["$related"] = _object(data)
    if type_name.startswith("["):
        return _object({"data": {"type": "array", "items": schema},
                        "total": {"type": "integer"},
                        "limit": {"type": "integer"},
                        "offset": {"type": "integer"}})
    return schema


def _content(schema: dict) -> dict:
    return {"application/json": {"schema": schema}}


def openapi(graph: Graph, *, admin=False) -> dict:
    entities = {n.name: n for n in graph.by_kind("entity")}
    app = graph.by_kind("app")[0]
    paths: dict = {}
    definitions = {}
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
        if mutating_port(graph, api):
            params.append({"name":"Idempotency-Key","in":"header","required":True,
                           "schema":_KEY,"description":"Reuse the same key for one logical operation."})
        if "{id}" in api.props["path"]:
            params.append({"name": "id", "in": "path", "required": True,
                           "schema": _ID})
        if api.props["method"] == "GET" and "{id}" not in api.props["path"] \
                and (api.props.get("output") or "").startswith("["):
            params.extend({"name": k, "in": "query", "required": False, "schema": v}
                          for k, v in _PAGINATION.items())
        if api.props["method"] == "GET" and parent_routes(graph, api):
            params.append({"name": "include", "in": "query", "required": False, "schema": _INCLUDE})
        if params:
            op["parameters"] = params
        body = _body(graph, api, entities, definitions, admin=admin)
        if body:
            op["requestBody"] = {"required": True, "content": _content(body)}
        out = _output(graph, api, entities)
        code = "201" if api.props["method"] == "POST" else "200"
        op["responses"] = {code: {"description": "ok", **(
            {"content": _content(out)} if out else {})}}
        errors = {"422": "invalid id, pagination or body", "500": "internal error"}
        if api.props["method"] != "GET":
            errors["409"] = "reference conflict or conflicting operation"
        if "{id}" in api.props["path"]:
            errors["404"] = "no such id"
        if body:
            errors.update({"400": "invalid JSON", "413": "request body too large"})
        if api.props.get("uses"):
            errors["502"] = "port or custom function failed"
        if api.props.get("auth"):
            errors.update({"401": "missing or invalid bearer token",
                           "403": "token role not allowed on this api",
                           "503": "role token not configured"})
        for status, description in errors.items():
            op["responses"][status] = {
                "description": description,
                "content": _content(_object({"error": {"type": "string"}}))}
        paths.setdefault(api.props["path"], {})[api.props["method"].lower()] = op
    components: dict = {"schemas": {name: _schema(ent)
                                    for name, ent in entities.items()}}
    components["schemas"].update(definitions)
    if any(api.props.get("auth") for api in graph.by_kind("api")):
        components["securitySchemes"] = {"bearerAuth": {
            "type": "http", "scheme": "bearer",
            "description": "Role token from env AKSIR_TOKEN_<ROLE> on the "
                           "server; roles per operation in x-aksir-auth"}}
    return {"openapi": "3.1.0",
            "info": {"title": app.name, "version": __version__,
                     "x-aksir-graph": graph.hash},
            "paths": paths,
            "components": components}


def mcp_tools(graph: Graph, *, admin=False) -> dict:
    entities = {n.name: n for n in graph.by_kind("entity")}
    tools = []
    for node in graph.by_kind("api") + graph.by_kind("port") \
            + graph.by_kind("fn"):
        body = _body(graph, node, entities, admin=admin)
        schema = body or _object({})
        output = _output(graph, node, entities, inline=True) if node.kind == "api" else None
        if node.kind == "api" and "{id}" in node.props.get("path", ""):
            schema = _object({"id": _ID, **({"body": body} if body else {})})
        if node.kind == "api" and node.props.get("method") == "GET" \
                and "{id}" not in node.props.get("path", "") \
                and (node.props.get("output") or "").startswith("["):
            schema = _object(dict(_PAGINATION), [])
        if node.props.get("method") == "GET" and parent_routes(graph, node):
            schema["properties"]["include"] = _INCLUDE
        if mutating_port(graph,node):
            data = {"idempotencyKey":_KEY}
            if "{id}" in node.props.get("path",""):
                data["id"] = _ID
            if body:
                data["body"] = body
            schema = _object(data)
        schema["additionalProperties"] = False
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
        if mutating_port(graph,node):
            fn_meta["x-aksir-headers"] = {"Idempotency-Key":"idempotencyKey"}
        tools.append({
            "name": node.name,
            "description": description,
            "inputSchema": schema,
            **({"outputSchema": output} if output else {}),
            "x-aksir-node": node.id,
            "x-aksir-cap": node.props.get("cap", []),
            "x-aksir-budget": node.props.get("budget", {}),
            **fn_meta,
            **({"x-aksir-auth": node.props["auth"]}
               if node.props.get("auth") else {}),
        })
    return {"tools": tools, "x-aksir-graph": graph.hash}


def _ts_type(schema: dict) -> str:
    if "enum" in schema:
        return " | ".join(map(json.dumps, schema["enum"]))
    t = schema["type"]
    if isinstance(t, list):
        return _ts_type({**schema, "type": t[0]}) + " | null"
    if t == "array":
        return _ts_type(schema["items"]) + "[]"
    return "number" if t == "integer" else t


_CLIENT = r"""
export interface AksirOptions {
  baseUrl?: string;
  fetch?: typeof globalThis.fetch;
  token?: string;
  idempotencyKey?: string;
  getToken?: () => string | undefined | Promise<string | undefined>;
  limit?: number;
  offset?: number;
  q?: string;
}
export interface Page<T> { data: T[]; total: number; limit: number; offset: number }
export type AksirWrite<T> = Omit<T, "id"> & {id?: never};
type AtLeastOne<T> = {
  [K in keyof T]-?: Required<Pick<T, K>> & Partial<T>
}[keyof T];
export type AksirPatch<T> = AtLeastOne<Omit<T, "id">> & {id?: never};

export class AksirError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = "AksirError";
    this.status = status;
  }
}

async function aksirRequest<T>(path: string, method: string, input: unknown,
                               opts: AksirOptions = {}, external = false, keyed = false): Promise<T> {
  const headers: Record<string, string> = {};
  if (keyed) {
    if (!opts.idempotencyKey || !/^[a-zA-Z0-9._:-]{1,128}$/.test(opts.idempotencyKey))
      throw new AksirError(422, "Pass one idempotencyKey per operation");
    headers["Idempotency-Key"] = opts.idempotencyKey;
  }
  let url = path;
  if (!external) {
    const env = (globalThis as {process?: {env?: Record<string, string>}}).process?.env;
    const base = opts.baseUrl ?? env?.AKSIR_BASE ?? globalThis.location?.origin ?? "http://localhost:8787";
    url = base.replace(/\/+$/, "") + path;
    const token = opts.token ?? (opts.getToken ? await opts.getToken()
      : opts.baseUrl === undefined ? env?.AKSIR_TOKEN : undefined);
    if (token) headers.authorization = "Bearer " + token;
  }
  const init: RequestInit = {method, headers, redirect:"error"};
  if (input !== undefined) {
    headers["content-type"] = "application/json";
    init.body = JSON.stringify(input);
  }
  const response = await (opts.fetch ?? globalThis.fetch)(url, init);
  if (!response.ok) {
    const problem = await response.json().catch(() => null);
    throw new AksirError(response.status, typeof problem?.error === "string"
      ? problem.error : "HTTP " + response.status);
  }
  return response.json() as Promise<T>;
}
"""


def client_ts(graph: Graph, *, admin=False) -> str:
    entities = {n.name: n for n in graph.by_kind("entity")}
    lines = [f"// Generated by Aksir from graph {graph.hash} - do not edit."]
    for name, ent in entities.items():
        schema = _schema(ent)
        fields = []
        for key, prop in schema["properties"].items():
            optional = "" if key in schema["required"] else "?"
            fields.append(f"{json.dumps(key)}{optional}: {_ts_type(prop)}")
        lines.append(f"export interface {name} {{ {'; '.join(fields)} }}")
    lines.append(_CLIENT)
    nested = nested_routes(graph)
    for route in nested.values():
        name = route.props["input"]
        refs = parent_routes(graph, route)
        body_type = f"AksirWrite<{name}>"
        if refs:
            omit = " | ".join(json.dumps(k) for k in refs)
            fields = []
            for k, parent in refs.items():
                optional = "?" if entities[name].props["fields"][k]["type"].endswith("?") else ""
                fields.append(f'{k}{optional}: {name}["{k}"] | AksirCreate_{parent.name}')
            body_type = f'Omit<{body_type}, {omit}> & {{ {"; ".join(fields)} }}'
        lines.append(f"export type AksirCreate_{route.name} = {body_type};")
    for node in graph.by_kind("api") + graph.by_kind("port"):
        external = node.kind == "port"
        url = node.props["url" if external else "path"]
        method = node.props["method"]
        inp = (node.props.get("input") or "").strip("[]?")
        out = (node.props.get("output") or "").strip("[]?") or "unknown"
        is_list = (node.props.get("output") or "").startswith("[")
        args = []
        url_expr = json.dumps(url)
        if not external and "{id}" in url:
            args.append("id: string")
            before, after = url.split("{id}")
            url_expr = f"{json.dumps(before)} + encodeURIComponent(id) + {json.dumps(after)}"
        refs = parent_routes(graph, node) if method == "GET" else {}
        if refs:
            parents = "; ".join(f'{k}: {p.props["output"].strip("[]")} | null' for k,p in refs.items())
            out += f" & {{ $related?: {{ {parents} }} }}"
        if not external and method == "DELETE":
            out = "{ deleted: true }"
        elif is_list:
            out = f"{out}[]" if external else f"Page<{out}>"
            if not external:
                url_expr += (' + "?limit=" + (opts?.limit ?? 50) + "&offset=" + (opts?.offset ?? 0)'
                             ' + (opts?.q ? "&q=" + encodeURIComponent(opts.q) : "")')
        if refs:
            sep = "&" if is_list else "?"
            url_expr += f' + (opts?.include === "parents" ? "{sep}include=parents" : "")'
        body = "undefined"
        if inp in entities:
            input_type = inp
            if not external:
                kind = "AksirPatch" if method == "PATCH" else "AksirWrite"
                input_type = f"AksirCreate_{node.name}" if node.name in nested else f"{kind}<{inp}>"
                if admin and (props := _admin_props(node, entities[inp])):
                    private = "; ".join(f'{json.dumps(k)}?: {_ts_type(spec)}' for k, spec in props.items())
                    if method == "PATCH":
                        input_type = f"AksirPatch<{inp} & {{ {private} }}>"
                    else:
                        input_type += f" & {{ {private} }}"
            args.append(f"input: {input_type}")
            body = "input"
        keyed = mutating_port(graph, node)
        options = 'Pick<AksirOptions, "fetch">' if external else "AksirOptions"
        if refs:
            options += ' & { include?: "parents" }'
        args.append(f"opts: {options} & {{ idempotencyKey: string }}" if keyed else f"opts?: {options}")
        lines.append(
            f"export async function {node.name}({', '.join(args)}): Promise<{out}> {{\n"
            f"  return aksirRequest({url_expr}, {json.dumps(method)}, {body}, "
            f"opts, {json.dumps(external)}, {json.dumps(keyed)});\n}}")
    return "\n".join(lines) + "\n"


def emit_interop(graph: Graph, out_dir: str, *, admin=False) -> list[str]:
    out = pathlib.Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "openapi.json").write_text(
        json.dumps(openapi(graph, admin=admin), indent=2) + "\n", encoding="utf-8")
    (out / "mcp-tools.json").write_text(
        json.dumps(mcp_tools(graph, admin=admin), indent=2) + "\n", encoding="utf-8")
    (out / "client.ts").write_text(client_ts(graph, admin=admin), encoding="utf-8")
    return ["openapi.json", "mcp-tools.json", "client.ts"]
