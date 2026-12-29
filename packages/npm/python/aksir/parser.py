"""Line-based parser for the .aks surface syntax (Graph IR spec v0.1).

The graph is the source of truth; this text form is a projection agents
can emit cheaply. One node per line, magic header `aksir 1` first.

Strictness is a security property: .aks source is written by LLMs, so
anything the parser does not understand is an error, never silently
ignored. Unknown node kinds, blocks, budget keys/units, capabilities,
methods, field types, and unsafe path characters are all rejected with
a line-numbered diagnostic.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse


def _hint_for(message: str) -> str:
    """One-line repair hint for a parse error, aimed at an agent."""
    m = message.lower()
    if "magic header" in m:
        return "make the first line exactly: aksir 1"
    if "unknown capability" in m:
        return "capabilities are a closed whitelist; copy one verbatim"
    if "auth" in m or "role" in m:
        return ("auth is api-only: auth { admin } or auth { any }; roles "
                "match [a-z][a-z0-9_-]*")
    if "unsupported api method" in m:
        return "methods are GET, POST, PUT, PATCH, DELETE (uppercase)"
    if "path parameter" in m or "{id}" in m:
        return ("single/update/delete apis use a {id} path segment, "
                "e.g. /products/{id}; list/create paths have none")
    if "unsafe" in m and "path" in m:
        return "use a plain path like /products or /products/search"
    if "budget" in m:
        return "write budgets with units, e.g. cpu: 50ms/req, ram: 128mb"
    if "duplicate" in m:
        return "rename one of them; node ids, fields, and routes are unique"
    if "fn module" in m or "fn export" in m:
        return ("fn target is ./relative/path.ts#exportName: relative "
                "module (.ts/.mts/.js/.mjs), plain identifier export")
    if "unknown node kind" in m:
        return "one node per line, starting with app/entity/api/ui/port/fn"
    if "malformed" in m:
        return "compare with the syntax in llms.txt; one node per line"
    if "no app node" in m:
        return "add an app line, e.g. app shop budget { cpu: 50ms/req }"
    return "fix this line; unknown constructs are errors, never ignored"


class ParseError(Exception):
    """One or more parse errors, each with its line number.

    parse() recovers per line and reports every error in one pass.
    .line/.message keep the first error for single-error callers;
    .errors is the full [(line, message)] list and .diagnostics()
    the machine-readable form.
    """

    def __init__(self, line: int, message: str,
                 errors: list[tuple[int, str]] | None = None):
        self.errors = errors if errors is not None else [(line, message)]
        self.line, self.message = self.errors[0]
        text = f"line {self.line}: {self.message}"
        if len(self.errors) > 1:
            text += f" (+{len(self.errors) - 1} more parse errors)"
        super().__init__(text)

    def diagnostics(self) -> list[dict]:
        return [{"code": "AKS-PARSE-001", "line": line, "node": None,
                 "message": message, "rule": message,
                 "hint": _hint_for(message), "repair": _hint_for(message)}
                for line, message in self.errors]


@dataclass
class Node:
    id: str
    kind: str
    name: str
    props: dict = field(default_factory=dict)
    # Source line (1-based), for diagnostics. Not part of canonical
    # form or hash: moving a node in the file is not a graph change.
    line: int = 0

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
        node.line = line
        self.nodes[node.id] = node

    def by_kind(self, kind: str) -> list[Node]:
        return [n for n in self.nodes.values() if n.kind == kind]

    @property
    def hash(self) -> str:
        canonical = [self.nodes[k].canonical() for k in sorted(self.nodes)]
        blob = json.dumps(canonical, sort_keys=True,
                          separators=(",", ":")).encode()
        return "sha256:" + hashlib.sha256(blob).hexdigest()


# --- vocabularies -----------------------------------------------------------

IDENT = r"[A-Za-z_][A-Za-z0-9_]*"
_IDENT_RE = re.compile(rf"^{IDENT}$")

# Node/entity names become identifiers in generated TS/Rust; reserved
# words there would produce uncompilable or, worse, surprising code.
_RESERVED = {
    "break", "case", "catch", "class", "const", "continue", "debugger",
    "default", "delete", "do", "else", "export", "extends", "finally",
    "for", "function", "if", "import", "in", "instanceof", "new",
    "return", "super", "switch", "this", "throw", "try", "typeof",
    "var", "void", "while", "with", "yield", "let", "static", "enum",
    "await", "implements", "package", "protected", "interface",
    "private", "public", "abstract", "boolean", "byte", "char",
    "double", "final", "float", "goto", "int", "long", "native",
    "short", "synchronized", "transient", "volatile", "type", "async",
    "of", "fn", "mut", "ref", "struct", "impl", "trait", "match",
    "loop", "move", "where", "unsafe", "dyn", "mod", "pub", "crate",
    "self", "Self", "true", "false", "null", "undefined", "NaN",
    "constructor", "prototype",
}

_RESERVED_COLUMNS = {"constructor", "__proto__", "prototype", "rowid", "_rowid_", "oid"}

CAPABILITIES = frozenset({
    "db.read", "db.write", "api.read", "api.write", "net.egress",
    "fs.read", "fs.write", "device.read", "device.actuate",
})

# Auth roles: lowercase identifiers, e.g. admin, shop-manager. The
# special role `any` means any authenticated caller and must stand
# alone. A role's bearer token comes from env AKSIR_TOKEN_<ROLE>
# (uppercased, '-' -> '_') at deploy time, never from the graph.
ROLE_RE = re.compile(r"^[a-z][a-z0-9_-]*$")


def auth_roles_error(roles) -> str | None:
    """Why this auth role list is invalid, or None if it is valid."""
    if not isinstance(roles, list) or not roles:
        return "auth block must list at least one role, e.g. auth { admin }"
    for role in roles:
        if not isinstance(role, str) or not ROLE_RE.match(role):
            return (f"invalid auth role {role!r}: roles must match "
                    f"[a-z][a-z0-9_-]*")
    if len(set(roles)) != len(roles):
        return "duplicate auth role"
    if "any" in roles and len(roles) > 1:
        return "auth { any } must stand alone, not combine with roles"
    return None

_LABELS = {"public", "internal", "secret", "pii"}
_PRIMITIVE_TYPES = {"bool", "int", "float", "decimal", "money", "str",
                    "uuid", "time", "bytes"}

# Budget dimensions: key -> {unit: (canonical unit, multiplier)}.
# Values are normalized at parse time (2s/req -> 2000ms/req) so the
# checker compares like with like; an unconvertible unit is an error.
_BUDGET_UNITS: dict[str, dict[str, tuple[str, float]]] = {
    "ram": {"mb": ("mb", 1.0), "gb": ("mb", 1024.0), "kb": ("mb", 1 / 1024)},
    "vram": {"mb": ("mb", 1.0), "gb": ("mb", 1024.0), "kb": ("mb", 1 / 1024)},
    "cpu": {"ms/req": ("ms/req", 1.0), "s/req": ("ms/req", 1000.0),
            "us/req": ("ms/req", 0.001)},
    "latency": {"ms": ("ms", 1.0), "s": ("ms", 1000.0)},
    "token": {"/req": ("/req", 1.0)},
    "energy": {"mwh": ("mwh", 1.0), "wh": ("mwh", 1000.0)},
}
_PERCENTILES = {"p50", "p90", "p95", "p99"}

# Paths are interpolated into generated code and matched against request
# URLs. Only a conservative URL-path charset is legal: no quotes,
# backticks, ${}, semicolons, backslashes, whitespace, or controls -
# an LLM-written path must never become code.
_PATH_RE = re.compile(r"^/[A-Za-z0-9/._~!$&()*+,=:@%-]*$")
_URL_BAD = re.compile(r"[\s'\"`\\;<>^{|}\x00-\x1f\x7f]|\$\{")

_ALL_KINDS = frozenset({
    "app", "entity", "api", "ui", "port", "fn", "sensor", "actuator",
    "control-loop",
})

_BLOCKS_BY_KIND = {
    "app": {"budget", "cap"},
    "api": {"budget", "cap", "auth"},
    "port": {"budget", "cap"},
    "fn": {"budget", "cap"},
    "ui": {"budget", "cap", "fields"},
    "sensor": {"budget", "cap", "limit"},
    "actuator": {"budget", "cap", "limit"},
    "control-loop": {"budget", "cap", "safety"},
}


def _check_name(name: str, what: str, line: int) -> str:
    if not _IDENT_RE.match(name):
        raise ParseError(line, f"invalid {what} name {name!r}: must match "
                               f"[A-Za-z_][A-Za-z0-9_]*")
    if name in _RESERVED:
        raise ParseError(line, f"{what} name {name!r} is a reserved word "
                               f"in generated code; rename it")
    return name


def _check_path(path: str, what: str, line: int) -> str:
    if not _PATH_RE.match(path):
        raise ParseError(
            line, f"unsafe {what} path {path!r}: only / and "
                  f"[A-Za-z0-9._~!$&()*+,=:@%-] are allowed (no quotes, "
                  f"backticks, ${{...}}, semicolons, or whitespace)")
    segments = path.split("/")[1:]
    if any(seg in (".", "..") for seg in segments):
        raise ParseError(line, f"unsafe {what} path {path!r}: "
                               f"dot segments are not allowed")
    if "//" in path:
        raise ParseError(line, f"unsafe {what} path {path!r}: "
                               f"empty segments are not allowed")
    return path


_PARAM_SEG_RE = re.compile(r"^\{([A-Za-z_][A-Za-z0-9_]*)\}$")


def path_params(path: str) -> list[str]:
    """{name} path-parameter names in order (valid paths only)."""
    out = []
    for seg in path.split("/")[1:]:
        m = _PARAM_SEG_RE.match(seg)
        if m:
            out.append(m.group(1))
    return out


def _check_api_path(path: str, method: str, line: int) -> str:
    """Api path: literal segments or whole-segment {name} params.

    Braces are only legal as a complete {name} segment - a path is
    data, never code, so partial-brace or ${...} forms stay rejected.
    Single/update/delete semantics key on {id}: PUT/PATCH/DELETE must
    carry exactly that segment, GET may carry it (single) or not
    (list), POST (create) carries none.
    """
    params = []
    for seg in path.split("/")[1:]:
        if "{" in seg or "}" in seg:
            m = _PARAM_SEG_RE.match(seg)
            if not m:
                raise ParseError(
                    line, f"unsafe api path {path!r}: path parameter "
                          f"must be a whole segment like {{id}}")
            params.append(m.group(1))
        elif seg:
            _check_path("/" + seg, "api", line)
    if not path.startswith("/") or "//" in path or path != "/" and path.endswith("/"):
        raise ParseError(line, f"unsafe api path {path!r}: empty segments "
                               f"are not allowed")
    if len(set(params)) != len(params):
        raise ParseError(line, f"duplicate path parameter in {path!r}")
    for name in params:
        if name != "id":
            raise ParseError(
                line, f"unsupported path parameter {{{name}}} in "
                      f"{path!r}: only {{id}} is implemented")
    if method in ("PUT", "PATCH", "DELETE") and params != ["id"]:
        raise ParseError(
            line, f"{method} api requires a {{id}} path parameter, "
                  f"e.g. /products/{{id}}, got {path!r}")
    if method == "POST" and params:
        raise ParseError(
            line, f"POST (create) api must not have a path parameter, "
                  f"got {path!r}")
    return path


def _check_url(url: str, line: int) -> str:
    if _URL_BAD.search(url):
        raise ParseError(line, f"unsafe port url {url!r}: quotes, "
                               f"backticks, ${{...}}, semicolons, and "
                               f"whitespace are not allowed")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ParseError(line, f"port url must be http(s)://host/... : "
                               f"{url!r}")
    if parsed.username or parsed.password:
        raise ParseError(line, "port url must not embed credentials; "
                               "use a deployment env override instead")
    if parsed.hostname is None or not re.match(
            r"^[A-Za-z0-9.-]+$", parsed.hostname):
        raise ParseError(line, f"unsafe port url host in {url!r}")
    return url


_FN_MODULE_RE = re.compile(r"^(\.\.?/)+[A-Za-z0-9._/-]+$")
_FN_EXTS = (".ts", ".mts", ".js", ".mjs")


def fn_module_error(module: str, export: str) -> str | None:
    """Why this fn module#export target is unsafe, or None if valid.

    The module path is interpolated into a generated import, and .aks
    source is LLM-written: only a plain relative path (./ or up to
    three ../, then ordinary segments, .ts/.mts/.js/.mjs) and a plain
    identifier export are legal. No absolute paths, quotes, backticks,
    semicolons, ${}, or dot segments after the leading ../ run.
    """
    if not _IDENT_RE.match(export or "") or export in _RESERVED:
        return (f"unsafe fn export {export!r}: export must be a plain "
                f"identifier, e.g. ./handlers.ts#applyDiscount")
    if not _FN_MODULE_RE.match(module or "") \
            or not module.endswith(_FN_EXTS):
        return (f"unsafe fn module {module!r}: module must be a relative "
                f"path like ./handlers.ts or ../lib/handlers.ts "
                f"(.ts/.mts/.js/.mjs, no quotes/backticks/semicolons/"
                f"absolute paths)")
    segments = module.split("/")
    ups = 0
    for seg in segments:
        if seg == "..":
            if segments[0] == ".":
                return (f"unsafe fn module {module!r}: do not mix ./ "
                        f"and ../ segments")
            ups += 1
            if ups > 3:
                return (f"unsafe fn module {module!r}: at most three "
                        f"leading ../ segments")
        elif seg == ".":
            if ups or segments.index(seg) > 0:
                return (f"unsafe fn module {module!r}: dot segments are "
                        f"only allowed as the leading ./ or ../ run")
        else:
            break
    rest = segments[ups if ups else 1:]
    if not rest or any(seg in ("", ".", "..") for seg in rest):
        return (f"unsafe fn module {module!r}: empty or dot segments "
                f"are not allowed after the leading ./ or ../")
    stem = rest[-1].rsplit(".", 1)[0]
    if not re.match(r"^[A-Za-z0-9_-]+$", stem):
        return f"unsafe fn module {module!r}: bad file name {rest[-1]!r}"
    return None


def _parse_budget(text: str, line: int) -> dict:
    budget: dict = {}
    for item in text.split(","):
        item = item.strip()
        if not item:
            raise ParseError(line, "empty item in budget block")
        m = re.fullmatch(
            rf"({IDENT})(?:\s+(p\d+))?\s*:\s*(\$?)(\d+(?:\.\d+)?)([A-Za-z/]+)?",
            item)
        if not m:
            raise ParseError(
                line, f"malformed budget item {item!r}: expected e.g. "
                      f"'cpu: 50ms/req', 'ram: 128mb', 'token: $0.01/req'")
        key, pct, dollar, value, unit = m.groups()
        if key not in _BUDGET_UNITS:
            raise ParseError(
                line, f"unknown budget key {key!r}: valid keys are "
                      f"{', '.join(sorted(_BUDGET_UNITS))}")
        if pct and (key != "latency" or pct not in _PERCENTILES):
            raise ParseError(
                line, f"percentile {pct!r} is only valid on latency "
                      f"({'/'.join(sorted(_PERCENTILES))})")
        if dollar and key != "token":
            raise ParseError(line, f"'$' is only valid on the token budget")
        units = _BUDGET_UNITS[key]
        if unit is None or unit not in units:
            raise ParseError(
                line, f"budget {key} needs a unit "
                      f"({'/'.join(sorted(units))}), got {item!r}")
        canon_unit, mult = units[unit]
        name = f"{key}_{pct}" if pct else key
        if name in budget:
            raise ParseError(line, f"duplicate budget key {name!r}")
        budget[name] = {"value": float(value) * mult, "unit": canon_unit}
    return budget


def _parse_caps(text: str, line: int) -> list[str]:
    caps = []
    for item in text.split(","):
        cap = item.strip()
        if not cap:
            raise ParseError(line, "empty item in cap block")
        if cap not in CAPABILITIES:
            raise ParseError(
                line, f"unknown capability {cap!r}: valid capabilities "
                      f"are {', '.join(sorted(CAPABILITIES))}")
        if cap in caps:
            raise ParseError(line, f"duplicate capability {cap!r}")
        caps.append(cap)
    return sorted(caps)


def _parse_auth(text: str, line: int) -> list[str]:
    roles = []
    for item in text.split(","):
        role = item.strip()
        if not role:
            raise ParseError(line, "empty item in auth block")
        roles.append(role)
    error = auth_roles_error(roles)
    if error:
        raise ParseError(line, error)
    return sorted(roles)


def _parse_idents(text: str, what: str, line: int) -> list[str]:
    names = []
    for item in text.split(","):
        name = item.strip()
        if not name:
            raise ParseError(line, f"empty item in {what} block")
        if not _IDENT_RE.match(name):
            raise ParseError(line, f"invalid {what} name {name!r}")
        if name in names:
            raise ParseError(line, f"duplicate {what} name {name!r}")
        names.append(name)
    return names


def _check_type(type_name: str, line: int) -> str:
    """Validate an entity field type; unknown types are errors."""
    t = type_name
    optional = t.endswith("?")
    if optional:
        t = t[:-1]
    if t.startswith("[") and t.endswith("]"):
        inner = t[1:-1]
        if inner not in _PRIMITIVE_TYPES:
            raise ParseError(line, f"unsupported list element type "
                                   f"{inner!r} in {type_name!r}")
        return type_name
    m = re.fullmatch(r"str\((\d+)\.\.(\d+)\)", t)
    if m:
        if int(m.group(1)) > int(m.group(2)):
            raise ParseError(line, f"str bounds inverted in {type_name!r}")
        return type_name
    m = re.fullmatch(rf"enum\(({IDENT}(?:\|{IDENT})*)\)", t)
    if m:
        values = m.group(1).split("|")
        if len(set(values)) != len(values):
            raise ParseError(line, f"duplicate enum value in {type_name!r}")
        return type_name
    if t in _PRIMITIVE_TYPES:
        return type_name
    if _IDENT_RE.match(t) and t[:1].isupper():
        return type_name  # entity reference; checker resolves it
    raise ParseError(
        line, f"unknown field type {type_name!r}: valid types are "
              f"{', '.join(sorted(_PRIMITIVE_TYPES))}, str(min..max), "
              f"enum(a|b), [T], T?, or an Entity reference")


def _blocks(line: str, kind: str, lineno: int) -> tuple[str, dict[str, str]]:
    """Split `head budget { ... } cap { ... }` into head + named blocks.

    Only blocks legal for this node kind are accepted; any other
    `word { ... }` construct is an error, not ignored text.
    """
    allowed = _BLOCKS_BY_KIND.get(kind, set())
    blocks: dict[str, str] = {}

    def grab(m: re.Match) -> str:
        name = m.group(1)
        if name not in allowed:
            raise ParseError(
                lineno, f"block {name!r} is not allowed on a {kind} node"
                        + (f" (allowed: {', '.join(sorted(allowed))})"
                           if allowed else ""))
        if name in blocks:
            raise ParseError(lineno, f"duplicate {name} block")
        blocks[name] = m.group(2)
        return " "

    head = re.sub(rf"\b({IDENT})\s*\{{([^{{}}]*)\}}", grab, line)
    if "{" in head or "}" in head:
        raise ParseError(lineno, f"malformed braces in: {line}")
    return " ".join(head.split()), blocks


def parse(source: str) -> Graph:
    graph = Graph()
    seen_header = False
    errors: list[tuple[int, str]] = []
    for lineno, raw in enumerate(source.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if not seen_header:
            seen_header = True
            if line == "aksir 1":
                continue
            errors.append((lineno, "missing magic header `aksir 1` "
                           "as the first line"))
            if line.split(None, 1)[0] not in _ALL_KINDS:
                continue
            # fall through: still parse this line as a node so one
            # missing header does not hide every other error
        try:
            kind = line.split(None, 1)[0]

            if kind == "entity":
                if re.search(r"\bauth\s*\{", line):
                    raise ParseError(
                        lineno, "block 'auth' is not allowed on an entity "
                                "node (auth is api-only)")
                m = re.fullmatch(rf"entity\s+({IDENT})\s*\{{([^{{}}]*)\}}", line)
                if not m:
                    raise ParseError(lineno, f"malformed entity: {line}")
                _check_name(m.group(1), "entity", lineno)
                if m.group(1).lower() == "_aksir_port_keys":
                    raise ParseError(lineno, "entity name reserved for operation storage")
                fields: dict = {}
                columns = set()
                for item in m.group(2).split(","):
                    item = item.strip()
                    if not item:
                        raise ParseError(lineno, "empty field in entity "
                                                 f"{m.group(1)}")
                    fm = re.fullmatch(
                        rf"({IDENT})\s*:\s*([^\s]+)(?:\s+({IDENT}))?", item)
                    if not fm:
                        raise ParseError(lineno, f"malformed field: {item}")
                    fname, ftype, label = fm.group(1), fm.group(2), fm.group(3)
                    column = fname.lower()
                    if column in _RESERVED_COLUMNS:
                        raise ParseError(lineno, f"reserved field name {fname!r}")
                    if column in columns:
                        raise ParseError(lineno, f"duplicate field {fname!r} "
                                                 f"on entity {m.group(1)}")
                    columns.add(column)
                    _check_type(ftype, lineno)
                    label = label or "internal"
                    if label not in _LABELS:
                        raise ParseError(lineno, f"unknown data label {label!r}: "
                                                 f"valid labels are "
                                                 f"{', '.join(sorted(_LABELS))}")
                    fields[fname] = {"type": ftype, "label": label}
                if not fields:
                    raise ParseError(lineno, f"entity {m.group(1)} has no fields")
                graph.add(Node(f"entity.{m.group(1)}", "entity", m.group(1),
                               {"fields": fields}), lineno)
                continue

            if kind not in _BLOCKS_BY_KIND:
                raise ParseError(
                    lineno, f"unknown node kind {kind!r}: valid kinds are "
                            f"app, entity, api, ui, port, fn, sensor, "
                            f"actuator, control-loop")
            work = line
            if kind == "api":
                # Shield {name} path segments from block extraction;
                # restored in the api branch, validated there.
                work = re.sub(r"/\{([A-Za-z_][A-Za-z0-9_]*)\}",
                              r"/__AKSIR_PARAM_\1__", line)
            head, blocks = _blocks(work, kind, lineno)
            budget = (_parse_budget(blocks["budget"], lineno)
                      if "budget" in blocks else {})
            caps = _parse_caps(blocks["cap"], lineno) if "cap" in blocks else []

            if kind == "app":
                m = re.fullmatch(rf"app\s+({IDENT})", head)
                if not m:
                    raise ParseError(lineno, f"malformed app: {line}")
                _check_name(m.group(1), "app", lineno)
                if graph.by_kind("app"):
                    raise ParseError(lineno, "graph has more than one app node")
                graph.add(Node(f"app.{m.group(1)}", "app", m.group(1),
                               {"budget": budget, "cap": caps}), lineno)
            elif kind == "api":
                m = re.fullmatch(
                    rf"api\s+({IDENT})\s+({IDENT})\s+(\S+)"
                    rf"(?:\s*<-\s*(\[?{IDENT}\]?\??))?"
                    rf"(?:\s*->\s*(\[?{IDENT}\]?\??))?"
                    rf"(?:\s+uses\s+({IDENT}))?(?:\s+(public))?", head)
                if not m:
                    raise ParseError(lineno, f"malformed api: {line}")
                _check_name(m.group(1), "api", lineno)
                method = m.group(2)
                if method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                    raise ParseError(
                        lineno, f"unsupported api method {method!r}: "
                                f"implemented methods are GET, POST, PUT, "
                                f"PATCH, DELETE (uppercase)")
                path = re.sub(r"/__AKSIR_PARAM_([A-Za-z_][A-Za-z0-9_]*)__",
                              r"/{\1}", m.group(3))
                _check_api_path(path, method, lineno)
                props = {
                    "method": method, "path": path,
                    "input": m.group(4), "output": m.group(5),
                    "uses": m.group(6), "cap": caps, "budget": budget}
                if m.group(7):
                    props["public"] = True
                if "auth" in blocks:
                    props["auth"] = _parse_auth(blocks["auth"], lineno)
                graph.add(Node(f"api.{m.group(1)}", "api", m.group(1),
                               props), lineno)
            elif kind == "port":
                m = re.fullmatch(
                    rf"port\s+({IDENT})\s+({IDENT})\s+(\S+)"
                    rf"(?:\s*<-\s*(\[?{IDENT}\]?\??))?"
                    rf"(?:\s*->\s*(\[?{IDENT}\]?\??))?", head)
                if not m:
                    raise ParseError(lineno, f"malformed port: {line}")
                _check_name(m.group(1), "port", lineno)
                if m.group(2) not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                    raise ParseError(lineno, f"unsupported port method "
                                             f"{m.group(2)!r}")
                _check_url(m.group(3), lineno)
                graph.add(Node(f"port.{m.group(1)}", "port", m.group(1), {
                    "method": m.group(2), "url": m.group(3),
                    "input": m.group(4), "output": m.group(5),
                    "cap": caps, "budget": budget}), lineno)
            elif kind == "fn":
                m = re.fullmatch(
                    rf"fn\s+({IDENT})\s+(\S+)"
                    rf"(?:\s*<-\s*(\[?{IDENT}\]?\??))?"
                    rf"(?:\s*->\s*(\[?{IDENT}\]?\??))?", head)
                if not m:
                    raise ParseError(lineno, f"malformed fn: {line} "
                                             f"(expected: fn <name> "
                                             f"./module.ts#export "
                                             f"[<- Type] [-> Type])")
                _check_name(m.group(1), "fn", lineno)
                target = m.group(2)
                if target.count("#") != 1:
                    raise ParseError(
                        lineno, f"unsafe fn module target {target!r}: "
                                f"expected ./module.ts#exportName")
                module, export = target.split("#")
                error = fn_module_error(module, export)
                if error:
                    raise ParseError(lineno, error)
                graph.add(Node(f"fn.{m.group(1)}", "fn", m.group(1), {
                    "module": module, "export": export,
                    "input": m.group(3), "output": m.group(4),
                    "cap": caps, "budget": budget}), lineno)
            elif kind == "ui":
                m = re.fullmatch(
                    rf"ui\s+({IDENT})\s+(\S+)\s+list\s+({IDENT})"
                    rf"(?:\s+via\s+({IDENT}))?(?:\s+form\s+({IDENT}))?", head)
                if not m:
                    raise ParseError(lineno, f"malformed ui: {line}")
                _check_name(m.group(1), "ui", lineno)
                _check_path(m.group(2), "ui", lineno)
                ui_fields = (_parse_idents(blocks["fields"], "field", lineno)
                             if "fields" in blocks else [])
                graph.add(Node(f"ui.{m.group(1)}", "ui", m.group(1), {
                    "path": m.group(2), "entity": m.group(3),
                    **({"list_api": m.group(4)} if m.group(4) else {}),
                    "form_api": m.group(5), "fields": ui_fields,
                    "cap": caps, "budget": budget}), lineno)
            elif kind in ("sensor", "actuator"):
                m = re.fullmatch(rf"(?:sensor|actuator)\s+({IDENT})\s+"
                                 rf"({IDENT})\s+({IDENT})", head)
                if not m:
                    raise ParseError(lineno, f"malformed {kind}: {line}")
                _check_name(m.group(1), kind, lineno)
                if m.group(3) not in ("float", "int", "bool"):
                    raise ParseError(lineno, f"unsupported {kind} signal type "
                                             f"{m.group(3)!r}: float, int, bool")
                limit: dict = {}
                if "limit" in blocks:
                    for item in blocks["limit"].split(","):
                        lm = re.fullmatch(
                            rf"\s*({IDENT})\s*:\s*(-?\d+(?:\.\d+)?)"
                            rf"\.\.(-?\d+(?:\.\d+)?)\s*", item)
                        if not lm:
                            raise ParseError(lineno, f"malformed limit item "
                                                     f"{item.strip()!r}: "
                                                     f"expected 'signal: min..max'")
                        if lm.group(1) in limit:
                            raise ParseError(lineno, f"duplicate limit for "
                                                     f"{lm.group(1)!r}")
                        lo, hi = float(lm.group(2)), float(lm.group(3))
                        if lo > hi:
                            raise ParseError(lineno, f"limit range inverted: "
                                                     f"{item.strip()!r}")
                        limit[lm.group(1)] = {"min": lo, "max": hi}
                graph.add(Node(f"{kind}.{m.group(1)}", kind, m.group(1), {
                    "signal": m.group(2), "type": m.group(3), "limit": limit,
                    "cap": caps, "budget": budget}), lineno)
            elif kind == "control-loop":
                m = re.fullmatch(
                    rf"control-loop\s+({IDENT})\s+(\d+(?:\.\d+)?)hz\s+"
                    rf"reads\s+({IDENT})\s+writes\s+({IDENT})", head)
                if not m:
                    raise ParseError(lineno, f"malformed control-loop: {line}")
                _check_name(m.group(1), "control-loop", lineno)
                hz = float(m.group(2))
                if hz <= 0:
                    raise ParseError(lineno, "control-loop rate must be > 0hz")
                safety: dict = {}
                if "safety" in blocks:
                    for item in blocks["safety"].split(","):
                        sm = re.fullmatch(
                            rf"\s*({IDENT})\s*:\s*(-?\d+(?:\.\d+)?)\s*", item)
                        if not sm:
                            raise ParseError(lineno, f"malformed safety item "
                                                     f"{item.strip()!r}")
                        if sm.group(1) not in ("stop_distance_m", "max_speed"):
                            raise ParseError(
                                lineno, f"unknown safety key {sm.group(1)!r}: "
                                        f"valid keys are stop_distance_m, "
                                        f"max_speed")
                        if sm.group(1) in safety:
                            raise ParseError(lineno, f"duplicate safety key "
                                                     f"{sm.group(1)!r}")
                        if float(sm.group(2)) < 0:
                            raise ParseError(lineno, f"safety {sm.group(1)} "
                                                     f"must not be negative")
                        safety[sm.group(1)] = float(sm.group(2))
                graph.add(Node(f"control-loop.{m.group(1)}", "control-loop",
                               m.group(1), {
                    "hz": hz, "reads": m.group(3), "writes": m.group(4),
                    "safety": safety, "cap": caps, "budget": budget}), lineno)
        except ParseError as exc:
            # One node per line makes recovery exact: record this
            # line's error and keep checking the rest, so an agent
            # gets every parse error in one pass, not one per run.
            errors.append((exc.line, exc.message))

    if not seen_header:
        errors.append((1, "missing magic header `aksir 1` as the "
                          "first line"))
    elif not graph.by_kind("app"):
        errors.append((1, "graph has no app node"))
    # Table names are entity names lowercased; Product/product collide.
    tables: dict[str, str] = {}
    for ent in graph.by_kind("entity"):
        table = ent.name.lower()
        if table in tables:
            errors.append((ent.line or 1,
                           f"entities {tables[table]} and {ent.name} "
                           f"map to the same table {table!r}"))
        tables[table] = ent.name
    if errors:
        errors.sort(key=lambda e: e[0])
        raise ParseError(errors[0][0], errors[0][1], errors=errors)
    return graph
