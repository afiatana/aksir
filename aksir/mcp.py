"""aksir mcp: stdio MCP server (zero dependencies).

JSON-RPC 2.0, newline-delimited, per the MCP stdio transport: one
message per line on stdin/stdout, nothing else on stdout (logs would
corrupt the protocol). Tools wrap the same parser/checker/patch/
explain/build code as the CLI, so an agent can check, patch, explain,
budget, and build a graph in-band instead of shelling out, and fetch
llms.txt to learn the syntax from the server itself.

Protocol errors (unknown method/tool, bad params, malformed JSON) are
JSON-RPC error objects. Tool-level failures (diagnostics, a rejected
patch, a missing file) are tool results with isError=true and a
structured payload, so the agent can read and repair them.

Path safety: tools only touch paths the caller passes; no shell is
ever invoked. aksir_patch writes only to `path` (or explicit `out`),
aksir_build only under `out`.
"""

from __future__ import annotations

import json
import pathlib
import sys

from . import __version__
from .checker import budget_report, check
from .codegen import build as codegen_build
from .codegen_rust import build_rust
from .codegen_wasm import build_wasm
from .explain import (explain_graph, explain_node, read_provenance,
                      patch_impact, save_patch, similar_ids)
from .parser import ParseError, parse
from .patch import PatchError, apply_patch

PROTOCOL_VERSION = "2024-11-05"

# JSON-RPC error codes
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

_PARSE_FAILED = object()


class RpcError(Exception):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _schema(properties: dict, required: list[str]) -> dict:
    return {"type": "object", "properties": properties,
            "required": required, "additionalProperties": False}


_SOURCE_OR_PATH = {
    "source": {"type": "string",
               "description": "Inline .aks source text. Exactly one "
                              "of source/path."},
    "path": {"type": "string",
             "description": "Path to a .aks file. Exactly one of "
                            "source/path."},
}

TOOLS = [
    {
        "name": "aksir_llms",
        "description": "Return llms.txt: the compact guide an LLM "
                       "needs to write correct .aks first try "
                       "(syntax, capabilities, auth, budgets, patch "
                       "format, common mistakes). Call this first if "
                       "you have never seen Aksir.",
        "inputSchema": _schema({}, []),
    },
    {
        "name": "aksir_check",
        "description": "Parse and check a .aks graph. Returns ok, "
                       "graph_hash, node count, and ALL diagnostics "
                       "with line numbers and repair hints in one "
                       "pass. Fix every line named, then re-check.",
        "inputSchema": _schema(dict(_SOURCE_OR_PATH), []),
    },
    {
        "name": "aksir_budget",
        "description": "Budget report for a .aks graph: app budget, "
                       "per-node budgets, budget-unknown nodes, plus "
                       "checker diagnostics.",
        "inputSchema": _schema(dict(_SOURCE_OR_PATH), []),
    },
    {
        "name": "aksir_patch",
        "description": "Apply a delta patch (base graph hash, ops, "
                       "mandatory provenance {agent, intent, tokens}) "
                       "to a .aks file. Rejected whole if the base "
                       "is stale or the patched graph fails the "
                       "checker. Writes back to path (or out) and "
                       "appends to the provenance log. dry_run "
                       "validates without writing anything.",
        "inputSchema": _schema({
            "path": {"type": "string",
                     "description": "Path to the .aks file to patch."},
            "patch": {"type": "object",
                      "description": "Patch object: {base, ops, "
                                     "provenance} per llms.txt."},
            "out": {"type": "string",
                    "description": "Write patched graph here instead "
                                   "of overwriting path."},
            "dry_run": {"type": "boolean", "default": False,
                        "description": "Validate only; write nothing."},
        }, ["path", "patch"]),
    },
    {
        "name": "aksir_explain",
        "description": "Explain a graph (hash, nodes by kind, budget, "
                       "provenance summary) or one node (canonical "
                       "line, hash, capabilities, auth, edges, and "
                       "which patches/agent/intent created it). Node "
                       "hashes from here are the `expect` values "
                       "patches need.",
        "inputSchema": _schema({
            "path": {"type": "string",
                     "description": "Path to a .aks file."},
            "node": {"type": "string",
                     "description": "Optional node id, e.g. "
                                    "api.listProducts."},
        }, ["path"]),
    },
    {
        "name": "aksir_build",
        "description": "Build a .aks graph to a target (ts default, "
                       "rust, wasm). Refused while checker "
                       "diagnostics exist. Returns the file list "
                       "written under out.",
        "inputSchema": _schema({
            "path": {"type": "string",
                     "description": "Path to a .aks file."},
            "out": {"type": "string", "default": "dist",
                    "description": "Output directory."},
            "target": {"type": "string", "default": "ts",
                       "enum": ["ts", "rust", "wasm"]},
        }, ["path"]),
    },
]

_TOOL_NAMES = {t["name"] for t in TOOLS}


# --- parameter validation -------------------------------------------

def _bad(message: str):
    raise RpcError(INVALID_PARAMS, message)


def _check_args(tool: str, args) -> dict:
    if args is None:
        args = {}
    if not isinstance(args, dict):
        _bad(f"{tool}: arguments must be an object")
    schema = next(t["inputSchema"] for t in TOOLS if t["name"] == tool)
    unknown = sorted(set(args) - set(schema["properties"]))
    if unknown:
        _bad(f"{tool}: unknown argument(s) {', '.join(unknown)}; "
             f"valid: {', '.join(sorted(schema['properties'])) or 'none'}")
    for name in schema["required"]:
        if name not in args:
            _bad(f"{tool}: missing required argument {name!r}")
    return args


def _str_arg(tool: str, args: dict, name: str) -> str:
    value = args[name]
    if not isinstance(value, str) or not value:
        _bad(f"{tool}: {name} must be a non-empty string")
    if "\x00" in value:
        _bad(f"{tool}: {name} must not contain NUL")
    return value


def _load_graph(tool: str, args: dict):
    """(graph, None) or (None, error-result-dict) for source|path."""
    has_source, has_path = "source" in args, "path" in args
    if has_source == has_path:
        _bad(f"{tool}: give exactly one of source/path")
    if has_source:
        if not isinstance(args["source"], str):
            _bad(f"{tool}: source must be a string")
        text = args["source"]
    else:
        path = _str_arg(tool, args, "path")
        try:
            text = pathlib.Path(path).read_text(encoding="utf-8")
        except OSError as exc:
            return None, {"ok": False, "error": str(exc),
                          "diagnostics": []}
    try:
        return parse(text), None
    except ParseError as exc:
        return None, {"ok": False, "graph_hash": None,
                      "diagnostics": exc.diagnostics()}


def _load_path(tool: str, args: dict):
    path = _str_arg(tool, args, "path")
    try:
        text = pathlib.Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        return None, path, {"ok": False, "error": str(exc),
                            "diagnostics": []}
    try:
        return parse(text), path, None
    except ParseError as exc:
        return None, path, {"ok": False, "graph_hash": None,
                            "diagnostics": exc.diagnostics()}


# --- tools ------------------------------------------------------------

def _tool_llms(args: dict):
    here = pathlib.Path(__file__).resolve().parent
    for candidate in (here / "llms.txt", here.parent / "llms.txt",
                      pathlib.Path.cwd() / "llms.txt"):
        if candidate.is_file():
            text = candidate.read_text(encoding="utf-8")
            return {"ok": True, "llms_txt": text}, text, False
    result = {"ok": False,
              "error": "llms.txt not found next to the aksir package"}
    return result, None, True


def _tool_check(args: dict):
    graph, error = _load_graph("aksir_check", args)
    if error is not None:
        return error, None, False
    diags = check(graph)
    return {"ok": not diags, "graph_hash": graph.hash,
            "nodes": len(graph.nodes), "diagnostics": diags}, None, False


def _tool_budget(args: dict):
    graph, error = _load_graph("aksir_budget", args)
    if error is not None:
        return error, None, False
    diags = check(graph)
    report = budget_report(graph)
    report["ok"] = not diags
    report["graph_hash"] = graph.hash
    report["diagnostics"] = diags
    return report, None, False


def _tool_patch(args: dict):
    patch = args["patch"]
    if not isinstance(patch, dict):
        _bad("aksir_patch: patch must be an object "
             "{base, ops, provenance}")
    dry_run = args.get("dry_run", False)
    if not isinstance(dry_run, bool):
        _bad("aksir_patch: dry_run must be a boolean")
    graph, path, error = _load_path("aksir_patch", args)
    if error is not None:
        return error, None, True
    out = _str_arg("aksir_patch", args, "out") if "out" in args else path
    try:
        new = apply_patch(graph, patch)
    except (PatchError, ParseError, KeyError, TypeError,
            AttributeError) as exc:
        from .patch import rejection
        return {**rejection(exc), "base": graph.hash}, None, True
    result = {"ok": True, "base": graph.hash,
              "graph_hash": new.hash, "path": path, "out": out,
              "dry_run": dry_run, "impact": patch_impact(graph, new),
              "provenance": patch.get("provenance")}
    if dry_run:
        return result, None, False
    try:
        save_patch(path, out, graph, new, patch)
    except (PatchError, ParseError) as exc:
        from .patch import rejection
        return {**rejection(exc), "base": graph.hash}, None, True
    except OSError as exc:
        return {"ok": False, "error": str(exc),
                "graph_hash": new.hash}, None, True
    return result, None, False


def _tool_explain(args: dict):
    graph, path, error = _load_path("aksir_explain", args)
    if error is not None:
        return error, None, True
    entries = read_provenance(path)
    if "node" not in args:
        info = explain_graph(graph, entries)
        info["ok"] = True
        return info, None, False
    node = _str_arg("aksir_explain", args, "node")
    info = explain_node(graph, node, entries)
    if info is None:
        return {"ok": False, "error": f"unknown node {node}",
                "similar": similar_ids(graph, node)}, None, True
    info["ok"] = True
    return info, None, False


def _tool_build(args: dict):
    target = args.get("target", "ts")
    if target not in ("ts", "rust", "wasm"):
        _bad("aksir_build: target must be ts, rust, or wasm")
    out = (_str_arg("aksir_build", args, "out")
           if "out" in args else "dist")
    graph, path, error = _load_path("aksir_build", args)
    if error is not None:
        return error, None, True
    diags = check(graph)
    if diags:
        return {"ok": False,
                "error": "build refused: checker diagnostics must "
                         "be fixed first",
                "graph_hash": graph.hash,
                "diagnostics": diags}, None, True
    builder = {"rust": build_rust, "wasm": build_wasm}.get(
        target, codegen_build)
    try:
        files = builder(graph, out)
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": str(exc),
                "diagnostics": [getattr(exc, "diagnostic", {"code": "AKS-BUILD-001",
                                                             "message": str(exc)})]}, None, True
    return {"ok": True, "graph_hash": graph.hash, "out": out,
            "target": target, "files": files}, None, False


_HANDLERS = {
    "aksir_llms": _tool_llms,
    "aksir_check": _tool_check,
    "aksir_budget": _tool_budget,
    "aksir_patch": _tool_patch,
    "aksir_explain": _tool_explain,
    "aksir_build": _tool_build,
}


def call_tool(name, args) -> dict:
    if not isinstance(name, str) or name not in _TOOL_NAMES:
        _bad(f"unknown tool {name!r}; valid tools: "
             + ", ".join(sorted(_TOOL_NAMES)))
    args = _check_args(name, args)
    result, raw_text, is_error = _HANDLERS[name](args)
    text = raw_text if raw_text is not None else json.dumps(
        result, indent=2, sort_keys=True)
    return {"content": [{"type": "text", "text": text}],
            "structuredContent": result, "isError": is_error}


# --- JSON-RPC dispatch -------------------------------------------------

def _result(req_id, value: dict) -> dict:
    return {"jsonrpc": "2.0", "id": req_id, "result": value}


def _error(req_id, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": req_id,
            "error": {"code": code, "message": message}}


def handle(message) -> dict | None:
    """One JSON-RPC message -> response dict, or None (notification)."""
    if not isinstance(message, dict) \
            or message.get("jsonrpc") != "2.0" \
            or not isinstance(message.get("method"), str):
        req_id = message.get("id") if isinstance(message, dict) else None
        return _error(req_id, INVALID_REQUEST,
                      "invalid request: expected a JSON-RPC 2.0 "
                      "object with a method")
    method = message["method"]
    params = message.get("params") or {}
    if "id" not in message:  # notification: never answered
        return None
    req_id = message["id"]
    try:
        if method == "initialize":
            if not isinstance(params, dict):
                _bad("initialize: params must be an object")
            version = params.get("protocolVersion")
            return _result(req_id, {
                "protocolVersion": version if isinstance(version, str)
                and version else PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "aksir",
                               "version": __version__},
                "instructions": "Aksir graph IR tools. Call "
                                "aksir_llms first to learn the .aks "
                                "syntax, aksir_check to validate, "
                                "aksir_patch to edit by delta patch, "
                                "aksir_explain for node hashes and "
                                "provenance.",
            })
        if method == "ping":
            return _result(req_id, {})
        if method == "tools/list":
            return _result(req_id, {"tools": TOOLS})
        if method == "tools/call":
            if not isinstance(params, dict):
                _bad("tools/call: params must be an object")
            return _result(req_id, call_tool(params.get("name"),
                                             params.get("arguments")))
        raise RpcError(METHOD_NOT_FOUND, f"unknown method {method!r}")
    except RpcError as exc:
        return _error(req_id, exc.code, exc.message)
    except Exception as exc:  # never die on one bad message
        return _error(req_id, INTERNAL_ERROR,
                      f"internal error: {type(exc).__name__}: {exc}")


def serve(stdin=None, stdout=None) -> int:
    """Stdio transport loop: newline-delimited JSON-RPC until EOF."""
    stdin = stdin if stdin is not None else sys.stdin
    stdout = stdout if stdout is not None else sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except ValueError:
            message = _PARSE_FAILED
            responses = [_error(None, PARSE_ERROR, "parse error: "
                                "line is not valid JSON")]
        if message is _PARSE_FAILED:
            pass
        elif isinstance(message, list):  # JSON-RPC batch
            if not message:
                responses = [_error(None, INVALID_REQUEST,
                                    "invalid request: empty batch")]
            else:
                responses = [r for r in (handle(m) for m in message)
                             if r is not None]
        else:
            response = handle(message)
            responses = [response] if response is not None else []
        try:
            for response in responses:
                stdout.write(json.dumps(response) + "\n")
            stdout.flush()
        except (BrokenPipeError, OSError):
            return 0
    return 0
