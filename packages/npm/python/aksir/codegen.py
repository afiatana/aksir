"""Code generation: one graph -> backend + frontend (spec section 8).

Prototype scope: list/create APIs over entities, one page per ui node.
Generated code is a build artifact carrying the graph hash; secret/pii
fields are excluded from API output and UI bindings by construction.

Hardening (v0.2.0 audit): .aks source is LLM-written, so every value
interpolated into generated code is escaped (JSON string literals for
JS, quoted identifiers for SQL, HTML-escaped text for pages), request
bodies are size-capped and strictly type-validated, every handler runs
inside try/catch, schema changes migrate additively at startup, and
the generated UI builds DOM with textContent - never innerHTML.
"""

from __future__ import annotations

import html
import json
import pathlib
import re

from .interop import emit_interop
from .parser import Graph

_SQL_TYPES = {"uuid": "TEXT", "str": "TEXT", "money": "REAL",
              "int": "INTEGER", "float": "REAL", "bool": "INTEGER",
              "decimal": "REAL", "time": "TEXT", "bytes": "TEXT",
              "enum": "TEXT", "list": "TEXT"}

BODY_LIMIT = 1_000_000


def js_str(value: str) -> str:
    """A safe JS/TS string literal for any interpolated value."""
    return json.dumps(value, ensure_ascii=False)


def rust_str(value: str) -> str:
    """A safe Rust string literal for any interpolated value."""
    out = []
    for ch in value:
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append("\\u{%x}" % ord(ch))
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def sql_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _base_type(t: str) -> str:
    t = t.rstrip("?")
    if t.startswith("["):
        return "list"
    return re.sub(r"\(.*\)", "", t)


def _str_bounds(t: str) -> tuple[int, int] | None:
    m = re.match(r"str\((\d+)\.\.(\d+)\)", t.rstrip("?"))
    return (int(m.group(1)), int(m.group(2))) if m else None


def _enum_values(t: str) -> list[str] | None:
    m = re.match(r"enum\(([^)]*)\)", t.rstrip("?"))
    return m.group(1).split("|") if m else None


def _list_elem(t: str) -> str | None:
    t = t.rstrip("?")
    return t[1:-1] if t.startswith("[") and t.endswith("]") else None


def _entity_model(graph: Graph) -> dict:
    model = {}
    for ent in graph.by_kind("entity"):
        fields = {}
        for fname, f in ent.props["fields"].items():
            fields[fname] = {
                "type": _base_type(f["type"]), "raw_type": f["type"],
                "label": f["label"], "bounds": _str_bounds(f["type"]),
                "enum": _enum_values(f["type"]),
                "elem": _list_elem(f["type"]),
                "optional": f["type"].endswith("?"),
                "sql": _SQL_TYPES.get(_base_type(f["type"]), "TEXT"),
            }
        model[ent.name] = {"table": ent.name.lower(), "fields": fields,
                           "public_fields": [k for k, v in fields.items()
                                             if v["label"] not in ("secret", "pii")]}
    return model


def port_for(graph: Graph, api) -> object | None:
    """Port node an api `uses`, or None."""
    name = api.props.get("uses")
    return graph.nodes.get(f"port.{name}") if name else None


def fn_for(graph: Graph, api) -> object | None:
    """Fn (custom-logic) node an api `uses`, or None."""
    name = api.props.get("uses")
    return graph.nodes.get(f"fn.{name}") if name else None


def reject_fn_for_target(graph: Graph, target: str) -> None:
    """Fn nodes are TS-only: other targets refuse, never ignore."""
    fns = graph.by_kind("fn")
    if fns:
        raise ValueError(
            f"fn nodes are not supported on the {target} target "
            f"({', '.join(sorted(n.id for n in fns))}): custom logic "
            f"is TypeScript-only; build --target ts or remove the fn")


def used_fns(graph: Graph) -> list:
    """Fn nodes actually used by an api (only these are imported)."""
    seen, out = set(), []
    for api in graph.by_kind("api"):
        fn = fn_for(graph, api)
        if fn is not None and fn.id not in seen:
            seen.add(fn.id)
            out.append(fn)
    return sorted(out, key=lambda n: n.id)


def port_timeout_ms(port) -> int:
    """Port latency budget (latency / latency_p95, ms) else 5000."""
    for key, item in (port.props.get("budget") or {}).items():
        if key == "latency" or key.startswith("latency_"):
            return max(1, int(item["value"]))
    return 5000


def port_env_var(port) -> str:
    return "AKSIR_PORT_" + re.sub(r"(?<!^)(?=[A-Z])", "_",
                                   port.name).upper() + "_URL"


def auth_roles(api) -> list[str]:
    """Roles allowed on an api node; [] means public (no auth block)."""
    return list(api.props.get("auth") or [])


def graph_auth_roles(graph: Graph) -> list[str]:
    """Every role named by any api auth block, sorted (incl. `any`)."""
    return sorted({role for api in graph.by_kind("api")
                   for role in auth_roles(api)})


def token_env_var(role: str) -> str:
    """Env var carrying a role's bearer token at deploy time."""
    return "AKSIR_TOKEN_" + role.upper().replace("-", "_")


def _auth_guard_js(api) -> str:
    roles = auth_roles(api)
    if not roles:
        return ""
    return (f'{{const _auth=authCheck(req,{json.dumps(roles)});'
            f'if(_auth)return send(_auth,{{error:_auth===503?'
            f'"auth not configured":_auth===403?"forbidden":'
            f'"unauthorized"}});}}')


def _auth_runtime_js(graph: Graph) -> str:
    """Bearer-token check for generated JS servers (TS + WASM host).

    Fail closed: an auth-declared endpoint whose role tokens are not
    all configured in env answers 503, never silently public. Token
    comparison is constant-time over SHA-256 digests.
    """
    roles = graph_auth_roles(graph)
    if not roles:
        return ""
    tokens = "{" + ",".join(
        f"{js_str(role)}:{js_str(token_env_var(role))}"
        for role in roles) + "}"
    return f"""const AUTH_TOKENS={tokens};
const ctEq=(a,b)=>timingSafeEqual(createHash("sha256").update(a).digest(),createHash("sha256").update(b).digest());
const authCheck=(req,roles)=>{{
const allowed=roles.includes("any")?Object.keys(AUTH_TOKENS):roles;
const configured=allowed.map(r=>process.env[AUTH_TOKENS[r]]).filter(t=>t);
if(roles.includes("any")?configured.length===0:configured.length<roles.length)return 503;
const m=/^Bearer (.+)$/.exec(req.headers.authorization??"");
if(!m)return 401;
if(configured.some(t=>ctEq(m[1],t)))return 0;
const other=Object.keys(AUTH_TOKENS).filter(r=>!allowed.includes(r)).map(r=>process.env[AUTH_TOKENS[r]]).filter(t=>t);
return other.some(t=>ctEq(m[1],t))?403:401;
}};
"""


def _type_check_js(fname: str, spec: dict) -> str:
    """JS boolean expression: value v has the declared type."""
    t = spec["type"]
    if t == "str":
        lo, hi = spec["bounds"] or (0, 10**9)
        return (f'typeof v==="string"&&v.length>={lo}&&v.length<={hi}')
    if t == "enum":
        return f'{json.dumps(spec["enum"])}.includes(v)'
    if t in ("uuid", "time", "bytes"):
        return 'typeof v==="string"&&v.length>0'
    if t == "bool":
        return 'typeof v==="boolean"'
    if t == "int":
        return 'typeof v==="number"&&Number.isInteger(v)'
    if t in ("money", "float", "decimal"):
        return 'typeof v==="number"&&Number.isFinite(v)'
    if t == "list":
        elem = {"str": 'typeof x==="string"', "bool": 'typeof x==="boolean"',
                "int": 'typeof x==="number"&&Number.isInteger(x)'}.get(
                    spec["elem"],
                    'typeof x==="number"&&Number.isFinite(x)'
                    if spec["elem"] in ("money", "float", "decimal")
                    else 'typeof x==="string"')
        return f'Array.isArray(v)&&v.every(x=>{elem})'
    return 'typeof v==="string"'  # entity reference: id string


def _validate_js(ent: dict, partial: bool = False) -> list[str]:
    """Strict validation: exact types, no coercion, unknown keys 422."""
    lines = []
    known = [f for f in ent["fields"] if f != "id"]
    lines.append(
        f'for(const k of Object.keys(b))if(!{json.dumps(known)}.includes(k))'
        f'return send(422,{{error:"unknown field: "+k}});')
    for fname, spec in ent["fields"].items():
        if fname == "id":
            continue
        access = f'b[{js_str(fname)}]'
        required = (not partial and not spec["optional"]
                    and spec["label"] not in ("secret", "pii"))
        check = _type_check_js(fname, spec)
        if required:
            lines.append(
                f'{{const v={access};if(!({check}))return send(422,'
                "{error:" + js_str(fname + " has the wrong type or is missing") + "});}")
        else:
            lines.append(
                f'{{const v={access};if(v!==undefined&&v!==null&&!({check}))'
                "return send(422,{error:" + js_str(fname + " has the wrong type") + "});}")
    return lines


def _bind_js(fname: str, spec: dict) -> str:
    if fname == "id":
        return "id"
    access = f'b[{js_str(fname)}]'
    if spec["type"] == "bool":
        return f'{access}===undefined||{access}===null?null:({access}?1:0)'
    if spec["type"] == "list":
        return (f'{access}===undefined||{access}===null?null:'
                f'JSON.stringify({access})')
    return f'{access}??null'


def _pub_js(fname: str, spec: dict) -> str:
    if fname == "id":
        return "id"
    access = f'b[{js_str(fname)}]'
    return f'{access}??null'


def _row_fix_js(ent: dict, var: str = "rows") -> str:
    """Convert stored bool/list columns back to JSON types after SELECT."""
    fixes = []
    for fname in ent["public_fields"]:
        spec = ent["fields"][fname]
        if spec["type"] == "bool":
            fixes.append(
                f'for(const r of {var})if(r[{js_str(fname)}]!==null)'
                f'r[{js_str(fname)}]=!!r[{js_str(fname)}];')
        elif spec["type"] == "list":
            fixes.append(
                f'for(const r of {var})if(typeof r[{js_str(fname)}]==="string")'
                f'{{try{{r[{js_str(fname)}]=JSON.parse(r[{js_str(fname)}])}}'
                f'catch{{r[{js_str(fname)}]=[]}}}}')
    return "".join(fixes)


_UUID_JS = ("/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
            "[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/")

def _route_match_js(api) -> tuple[str, str]:
    """(condition, param-extraction) for a possibly-parameterized path.

    Literal segments compare exactly; {id} captures one segment,
    URL-decoded. Malformed percent-encoding simply does not match.
    """
    path = api.props["path"]
    if "{id}" not in path:
        return (f'req.method==={js_str(api.props["method"])}'
                f'&&url.pathname==={js_str(path)}'), ""
    pattern = "^" + re.escape(path).replace(r"\{id\}", "([^/]+)") + "$"
    regex = f'new RegExp({js_str(pattern)})'
    cond = (f'req.method==={js_str(api.props["method"])}'
            f'&&{regex}.test(url.pathname)')
    extract = (f'let id;try{{id=decodeURIComponent('
               f'url.pathname.match({regex})[1]);}}'
               f'catch{{return send(422,{{error:"invalid id"}});}}')
    return cond, extract


def _id_check_js(ent: dict) -> str:
    spec = ent["fields"].get("id")
    if spec and spec["type"] == "uuid":
        return (f'if(!{_UUID_JS}.test(id))'
                f'return send(422,{{error:"invalid id"}});')
    return ""


_PAGINATION_JS = (
    'let limit=50,offset=0;'
    'for(const [k,v] of url.searchParams){'
    'if(k!=="limit"&&k!=="offset")continue;'
    'if(!/^\\d+$/.test(v))return send(422,{error:"invalid "+k});'
    'if(k==="limit")limit=Number(v);else offset=Number(v);}'
    'if(limit<1)return send(422,{error:"invalid limit"});'
    'if(limit>500)limit=500;')



def _migration_js(model: dict) -> str:
    """Additive migration: create missing tables, add missing columns.

    Adding a field to an entity must not crash a server reading an
    older database; new columns arrive nullable, old rows read null.
    """
    stmts = []
    for ent in model.values():
        cols = ",".join(f'{sql_ident(f)} {spec["sql"]}'
                        for f, spec in ent["fields"].items())
        create = (f'CREATE TABLE IF NOT EXISTS {sql_ident(ent["table"])}'
                  f'({cols})')
        adds = []
        for fname, spec in ent["fields"].items():
            alter = (f'ALTER TABLE {sql_ident(ent["table"])} ADD COLUMN '
                     f'{sql_ident(fname)} {spec["sql"]}')
            adds.append(
                f'if(!have.has({js_str(fname)}))db.exec({js_str(alter)});')
        pragma = f'PRAGMA table_info({sql_ident(ent["table"])})'
        stmts.append(
            f'db.exec({js_str(create)});'
            f'{{const have=new Set(db.prepare({js_str(pragma)}).all()'
            f'.map(r=>r.name));{"".join(adds)}}}')
    return "".join(stmts)


def _port_call_js(port, created_expr: str | None) -> str:
    """fetch() the port; on any failure answer 502 (no partial write)."""
    has_body = port.props["method"] not in ("GET", "DELETE")
    opts = [f'method:{js_str(port.props["method"])}']
    if created_expr is not None and has_body:
        opts.append('headers:{"content-type":"application/json"}')
        opts.append(f'body:JSON.stringify({created_expr})')
    opts.append(f'signal:AbortSignal.timeout({port_timeout_ms(port)})')
    return (
        f'let portRes;try{{const pr=await fetch('
        f'process.env[{js_str(port_env_var(port))}]??'
        f'{js_str(port.props["url"])},{{{",".join(opts)}}});'
        f'const pt=await pr.text();'
        f'if(!pr.ok)throw new Error("port status "+pr.status);'
        f'try{{portRes=JSON.parse(pt)}}catch{{portRes=pt}}}}'
        f'catch(e){{return send(502,{{error:'
        + js_str("port " + port.name + " failed") + "});}")


def _fn_validate_obj_js(var: str, ent: dict, fn_name: str,
                        partial: bool = False) -> str:
    """Strict fn-output validation: object, public keys only, exact
    types. Failure is 502 (the fn broke its contract), never a crash
    and never a partial write. `id` is server-owned: optional in fn
    output, type-checked if present, overwritten by the handler."""
    err = ('return send(502,{error:'
           + js_str(f"fn {fn_name} returned invalid output") + "});")
    known = ent["public_fields"]
    lines = [
        f'if({var}===null||typeof {var}!=="object"'
        f'||Array.isArray({var})){err}',
        f'for(const k of Object.keys({var}))'
        f'if(!{json.dumps(known)}.includes(k)){err}',
    ]
    for fname in known:
        spec = ent["fields"][fname]
        check = _type_check_js(fname, spec)
        required = (not partial and fname != "id"
                    and not spec["optional"])
        if required:
            lines.append(
                f'{{const v={var}[{js_str(fname)}];'
                f'if(!({check})){err}}}')
        else:
            lines.append(
                f'{{const v={var}[{js_str(fname)}];'
                f'if(v!==undefined&&v!==null&&!({check})){err}}}')
    return "".join(lines)


def _fn_call_js(graph: Graph, model: dict, api, fn, subject_expr: str,
                ent: dict, partial: bool = False) -> str:
    """Call the custom fn with the public projection + ctx.

    subject_expr is already secret-free by construction; when the fn
    declares an input projection, only those fields are passed. The
    result lands in `fnRes`, validated against the declared output
    projection. Throw / timeout / invalid output -> 502, and the
    caller invokes this before any write, so no partial write.
    Timeout is the fn latency budget (else 5000ms); it bounds how
    long the handler waits, it does not cancel the fn.
    """
    is_list = api.props["method"] == "GET" \
        and (api.props.get("output") or "").startswith("[")
    subject = subject_expr
    in_ref = (fn.props.get("input") or "").strip("[]?")
    if in_ref and not is_list and in_ref in model:
        fields = list(model[in_ref]["fields"])
        picks = ",".join(f'{js_str(f)}:_s[{js_str(f)}]' for f in fields)
        subject = f'(()=>{{const _s={subject_expr};return {{{picks}}};}})()'
    params = "{id}" if "{id}" in api.props["path"] else "{}"
    ctx = (f'{{method:{js_str(api.props["method"])},'
           f'path:{js_str(api.props["path"])},params:{params},'
           f'auth:{{roles:{json.dumps(auth_roles(api))}}}}}')
    call = (
        f'let fnRes;try{{fnRes=await Promise.race(['
        f'(async()=>__aksir_fn_{fn.name}({subject},{ctx}))(),'
        f'new Promise((_,rej)=>setTimeout('
        f'()=>rej(new Error("fn timeout")),{port_timeout_ms(fn)}))]);}}'
        f'catch(e){{return send(502,{{error:'
        + js_str(f"fn {fn.name} failed") + "});}")
    out_ref = (fn.props.get("output") or "").strip("[]?")
    if not out_ref:
        return call
    out_ent = model.get(out_ref, ent)
    if is_list:
        err = ('return send(502,{error:'
               + js_str(f"fn {fn.name} returned invalid output") + "});")
        call += (f'if(!Array.isArray(fnRes)){err}'
                 f'for(const _row of fnRes){{'
                 + _fn_validate_obj_js("_row", out_ent, fn.name)
                 + "}")
    else:
        call += _fn_validate_obj_js("fnRes", out_ent, fn.name,
                                    partial=partial)
    return call


def _bind_from_js(var: str, fname: str, spec: dict) -> str:
    """SQL bind value for a field taken from a JS object variable."""
    access = f'{var}[{js_str(fname)}]'
    if fname == "id":
        return "id"
    if spec["type"] == "bool":
        return f'{access}===undefined||{access}===null?null:({access}?1:0)'
    if spec["type"] == "list":
        return (f'{access}===undefined||{access}===null?null:'
                f'JSON.stringify({access})')
    return f'{access}??null'


def _handlers_js(graph: Graph, model: dict) -> list[str]:
    handlers = []
    # Literal routes before {id} routes so /products/search is not
    # captured as an id.
    apis = sorted(graph.by_kind("api"),
                  key=lambda a: "{id}" in a.props["path"])
    for api in apis:
        ref = (api.props.get("output") or api.props.get("input")
               or "").strip("[]?")
        ent = model.get(ref)
        if ent is None:
            continue
        method = api.props["method"]
        pub = ",".join(sql_ident(f) for f in ent["public_fields"])
        select = f'SELECT {pub} FROM {sql_ident(ent["table"])}'
        cond, extract = _route_match_js(api)
        guard = _auth_guard_js(api)
        port = port_for(graph, api)
        fnn = fn_for(graph, api)
        single = "{id}" in api.props["path"]
        if method == "GET" and not single:
            count = f'SELECT COUNT(*) AS n FROM {sql_ident(ent["table"])}'
            page = (f'{_PAGINATION_JS}'
                    f'const total=db.prepare({js_str(count)}).get().n;'
                    f'const rows=db.prepare({js_str(select + " LIMIT ? OFFSET ?")})'
                    f'.all(limit,offset);' + _row_fix_js(ent))
            if fnn is not None:
                data = "fnRes" if fnn.props.get("output") else "rows"
                handlers.append(
                    f'if({cond}){{{guard}{page}'
                    f'{_fn_call_js(graph, model, api, fnn, "rows", ent)}'
                    f'return send(200,{{data:{data},total,limit,offset}});}}')
            elif port is None:
                handlers.append(
                    f'if({cond}){{{guard}{page}'
                    f'return send(200,{{data:rows,total,limit,offset}});}}')
            else:
                handlers.append(
                    f'if({cond}){{{guard}{page}{_port_call_js(port, None)}'
                    f'return send(200,{{data:rows,total,limit,offset,'
                    f'port:portRes}});}}')
        elif method == "GET":
            where = select + f' WHERE {sql_ident("id")}=?'
            if fnn is not None:
                tail = (_fn_call_js(graph, model, api, fnn, "row", ent)
                        + ('return send(200,{...row,...fnRes,id:row.id});}'
                           if fnn.props.get("output")
                           else 'return send(200,row);}'))
            elif port:
                tail = (f'{_port_call_js(port, "row")}'
                        f'return send(200,{{...row,port:portRes}});}}')
            else:
                tail = 'return send(200,row);}'
            handlers.append(
                f'if({cond}){{{guard}{extract}{_id_check_js(ent)}'
                f'const row=db.prepare({js_str(where)}).get(id);'
                f'if(!row)return send(404,{{error:"not found"}});'
                f'const rows=[row];{_row_fix_js(ent)}' + tail)
        elif method == "DELETE":
            delete = (f'DELETE FROM {sql_ident(ent["table"])} '
                      f'WHERE {sql_ident("id")}=?')
            exists = (f'SELECT {sql_ident("id")} FROM '
                      f'{sql_ident(ent["table"])} WHERE {sql_ident("id")}=?')
            port_call = ""
            final = '{deleted:true}'
            if fnn is not None:
                port_call = _fn_call_js(graph, model, api, fnn,
                                        "{id}", ent)
                if fnn.props.get("output"):
                    final = '{deleted:true,fn:fnRes}'
            elif port:
                port_call = (f'const created={{id}};'
                             + _port_call_js(port, "created"))
                final = '{deleted:true,port:portRes}'
            handlers.append(
                f'if({cond}){{{guard}{extract}{_id_check_js(ent)}'
                f'if(!db.prepare({js_str(exists)}).get(id))'
                f'return send(404,{{error:"not found"}});{port_call}'
                f'db.prepare({js_str(delete)}).run(id);'
                f'return send(200,{final});}}')
        else:  # POST create, PUT full update, PATCH partial update
            partial = method == "PATCH"
            body = "".join(_validate_js(ent, partial=partial))
            if partial:
                body += ('if(Object.keys(b).length===0)'
                         'return send(422,{error:"empty patch"});')
            pub_obj = ",".join(
                f'{js_str(f)}:{_pub_js(f, ent["fields"][f])}'
                for f in ent["public_fields"])
            def bind(f):
                # With a transforming fn, public fields are written
                # from the merged fn output; secret/pii fields still
                # come from the validated body, never from the fn.
                if fnn is not None and fnn.props.get("output") \
                        and not partial and f in ent["public_fields"]:
                    return _bind_from_js("created", f, ent["fields"][f])
                return _bind_js(f, ent["fields"][f])
            if method == "POST":
                all_fields = list(ent["fields"])
                cols = ",".join(sql_ident(f) for f in all_fields)
                marks = ",".join("?" * len(all_fields))
                write = (f'INSERT INTO {sql_ident(ent["table"])}({cols})'
                         f'VALUES({marks})')
                vals = ",".join(bind(f) for f in all_fields)
                pre = 'const id=randomUUID();'
                status = 201
            else:
                fields = [f for f in ent["fields"] if f != "id"]
                if partial:
                    # Only provided fields update; bind list is built
                    # at runtime from the validated body keys.
                    write = None
                    vals = None
                else:
                    sets = ",".join(f'{sql_ident(f)}=?' for f in fields)
                    write = (f'UPDATE {sql_ident(ent["table"])} SET {sets} '
                             f'WHERE {sql_ident("id")}=?')
                    vals = ",".join(
                        [bind(f) for f in fields]
                        + ["id"])
                exists = (f'SELECT {sql_ident("id")} FROM '
                          f'{sql_ident(ent["table"])} '
                          f'WHERE {sql_ident("id")}=?')
                pre = (f'{extract}{_id_check_js(ent)}'
                       f'if(!db.prepare({js_str(exists)}).get(id))'
                       f'return send(404,{{error:"not found"}});')
                status = 200
            if fnn is not None:
                if partial:
                    pub_list = json.dumps(ent["public_fields"])
                    subject = (f'(()=>{{const _s={{id}};'
                               f'for(const k of Object.keys(b))'
                               f'if({pub_list}.includes(k))_s[k]=b[k];'
                               f'return _s;}})()')
                    port_call = _fn_call_js(
                        graph, model, api, fnn, subject, ent, partial=True)
                    if fnn.props.get("output"):
                        port_call += (
                            'for(const k of Object.keys(fnRes))'
                            'if(k!=="id")b[k]=fnRes[k];')
                    created = "row"
                else:
                    port_call = (
                        f'const created={{{pub_obj}}};'
                        + _fn_call_js(graph, model, api, fnn,
                                      "created", ent))
                    if fnn.props.get("output"):
                        port_call += ('Object.assign(created,fnRes);'
                                      'created.id=id;')
                    created = "created"
            elif port is None:
                created = f'{{{pub_obj}}}'
                port_call = ""
                if partial:
                    # Response = stored row after update (secret-free).
                    created = "row"
            else:
                created = f'{{...created,port:portRes}}'
                port_call = (f'const created={{{pub_obj}}};'
                             + _port_call_js(port, "created"))
                if partial:
                    created = '{...row,port:portRes}'
            if partial:
                bind_map = "{" + ",".join(
                    f'{js_str(f)}:{_bind_js(f, ent["fields"][f])}'
                    for f in ent["fields"] if f != "id") + "}"
                col_map = "{" + ",".join(
                    f'{js_str(f)}:{js_str(sql_ident(f))}'
                    for f in ent["fields"] if f != "id") + "}"
                where = select + f' WHERE {sql_ident("id")}=?'
                write_js = (
                    f'const _binds={bind_map};const _cols={col_map};'
                    f'const _keys=Object.keys(b);'
                    f'db.prepare({js_str("UPDATE " + sql_ident(ent["table"]) + " SET ")}'
                    f'+_keys.map(k=>_cols[k]+"=?").join(",")'
                    f'+{js_str(" WHERE " + sql_ident("id") + "=?")})'
                    f'.run(..._keys.map(k=>_binds[k]),id);'
                    f'const row=db.prepare({js_str(where)}).get(id);'
                    f'const rows=[row];{_row_fix_js(ent)}')
                # Port/fn call must precede the write; it needs the
                # would-be public projection, built from b + id.
                if port or fnn is not None:
                    write_js = port_call + write_js
                    port_call = ""
            else:
                write_js = (f'db.prepare({js_str(write)}).run({vals});')
            handlers.append(
                f'if({cond}){{{guard}'
                + (pre if method != "POST" else "")
                + f'const b=await readBody(req,res);'
                f'if(b===null)return;'
                f'{body}'
                + (pre if method == "POST" else "")
                + f'{port_call}{write_js}'
                f'return send({status},{created});}}')
    return handlers


def ui_pages(graph: Graph, model: dict) -> list[tuple[str, str, str]]:
    """(route, ui name, html) for every ui node, in declaration order.

    A page is served at its declared path unless an api route owns that
    path (the shop example: ui /products vs api GET /products), in
    which case it is served at /<uiName>.html. The first page is also
    served at / and emitted as index.html.
    """
    api_paths = {a.props["path"] for a in graph.by_kind("api")}
    pages = []
    for ui in graph.by_kind("ui"):
        route = ui.props["path"] if ui.props["path"] not in api_paths \
            else f'/{ui.name}.html'
        pages.append((route, ui.name, _page_html(graph, model, ui)))
    return pages


def _server_ts(graph: Graph, model: dict) -> str:
    pages = ui_pages(graph, model)
    pages_obj = "{" + ",".join(
        f'{js_str(route)}:{js_str(html_text)}'
        for route, _name, html_text in pages) + "}"
    first_route = pages[0][0] if pages else "/"
    handlers = "\n".join(_handlers_js(graph, model))
    # Custom-logic imports: module paths are relative to this
    # generated server.ts (the build out dir); build copies nothing,
    # the user places the hand-written file at that relative path.
    fn_imports = "\n".join(
        f'import {{{fn.props["export"]} as __aksir_fn_{fn.name}}} '
        f'from {js_str(fn.props["module"])};'
        for fn in used_fns(graph))
    return f"""// Generated by Aksir from graph {graph.hash} - do not edit.
{fn_imports}
import {{createServer}} from "node:http";
import {{DatabaseSync}} from "node:sqlite";
import {{randomUUID,createHash,timingSafeEqual}} from "node:crypto";
const db=new DatabaseSync(process.env.AKSIR_DB??"aksir.db");
{_migration_js(model)}
{_auth_runtime_js(graph)}
const PAGES={pages_obj};
const FIRST_PAGE={js_str(first_route)};
createServer(async(req,res)=>{{
const send=(code,body,type="application/json")=>{{if(res.headersSent)return;res.writeHead(code,{{"content-type":type,"x-aksir-graph":{js_str(graph.hash)}}});res.end(typeof body==="string"?body:JSON.stringify(body));}};
const readBody=(req,res)=>new Promise(resolve=>{{
let size=0;const chunks=[];let done=false;
const finish=v=>{{if(!done){{done=true;resolve(v);}}}};
req.on("data",c=>{{size+=c.length;if(size>{BODY_LIMIT}){{send(413,{{error:"request body too large"}});req.destroy();finish(null);return;}}chunks.push(c);}});
req.on("end",()=>{{let b;try{{b=JSON.parse(Buffer.concat(chunks).toString("utf8")||"{{}}");}}catch{{send(400,{{error:"invalid json"}});return finish(null);}}
if(b===null||typeof b!=="object"||Array.isArray(b)){{send(422,{{error:"request body must be a JSON object"}});return finish(null);}}
finish(b);}});
req.on("error",()=>{{send(400,{{error:"request error"}});finish(null);}});
}});
try{{
const url=new URL(req.url??"/","http://localhost");
if(req.method==="GET"&&(url.pathname==="/"||url.pathname==="/index.html")){{
const page=PAGES[FIRST_PAGE];if(page!==undefined)return send(200,page,"text/html");}}
if(req.method==="GET"&&Object.prototype.hasOwnProperty.call(PAGES,url.pathname))
return send(200,PAGES[url.pathname],"text/html");
{handlers}
send(404,{{error:"not found"}});
}}catch(e){{send(500,{{error:"internal error"}});}}
}}).listen(Number(process.env.PORT??8787),()=>console.log({js_str("aksir app graph " + graph.hash)}));
"""


def _page_html(graph: Graph, model: dict, ui) -> str:
    ent = model[ui.props["entity"]]
    fields = [f for f in ui.props.get("fields", [])
              if f in ent["public_fields"]]
    form_fields = [f for f in fields if f != "id"]
    list_node = next((a for a in graph.by_kind("api")
                      if a.props["method"] == "GET"
                      and "{id}" not in a.props["path"]
                      and (a.props.get("output") or "").startswith("[")
                      and (a.props.get("output") or "").strip("[]?")
                      == ui.props["entity"]), None)
    list_api = list_node.props["path"] if list_node else "/"
    form_api = next((a for a in graph.by_kind("api")
                     if a.name == ui.props.get("form_api")), None)
    post_path = form_api.props["path"] if form_api else list_api
    needs_auth = bool((list_node and auth_roles(list_node))
                      or (form_api and auth_roles(form_api)))
    field_types = {f: ent["fields"][f]["type"] for f in form_fields}
    inputs = []
    for f in form_fields:
        t = ent["fields"][f]["type"]
        input_type = ("checkbox" if t == "bool"
                      else "number" if t in ("money", "int", "float",
                                             "decimal") else "text")
        required = "" if t == "bool" or ent["fields"][f]["optional"] \
            else " required"
        inputs.append(
            f'      <label>{html.escape(f)} '
            f'<input name="{html.escape(f, quote=True)}" '
            f'type="{input_type}"{required}></label>')
    title = html.escape(ui.name)
    heading = html.escape(ui.props["entity"])
    page = f"""<!doctype html>
<!-- Generated by Aksir from graph {graph.hash} - do not edit. -->
<html lang="en"><head><meta charset="utf-8">
<title>{title}</title></head><body>
<h1>{heading}</h1>
<ul id="items"></ul>
<form id="create">
{chr(10).join(inputs)}
  <button type="submit">Create</button>
</form>
<script>
const API = {js_str(list_api)};
const POST_API = {js_str(post_path)};
const FIELDS = {json.dumps(fields)};
const FIELD_TYPES = {json.dumps(field_types)};
const NEEDS_AUTH = {json.dumps(needs_auth)};
function authHeaders() {{
  if (!NEEDS_AUTH) return {{}};
  let t = sessionStorage.getItem("aksir-token");
  if (!t) {{
    t = prompt("Bearer token") || "";
    if (t) sessionStorage.setItem("aksir-token", t);
  }}
  return t ? {{ authorization: "Bearer " + t }} : {{}};
}}
async function load() {{
  const resp = await fetch(API, {{ headers: authHeaders() }});
  if (resp.status === 401 || resp.status === 403)
    sessionStorage.removeItem("aksir-token");
  const data = await resp.json().catch(() => []);
  const rows = Array.isArray(data) ? data : (data.data || []);
  const list = document.getElementById("items");
  list.replaceChildren();
  for (const r of rows) {{
    const li = document.createElement("li");
    li.textContent = FIELDS.map(f => r[f] ?? "").join(" - ");
    list.appendChild(li);
  }}
}}
document.getElementById("create").addEventListener("submit", async (e) => {{
  e.preventDefault();
  const data = {{}};
  for (const [k, t] of Object.entries(FIELD_TYPES)) {{
    const el = e.target.elements.namedItem(k);
    if (!el) continue;
    if (t === "bool") data[k] = el.checked;
    else if (["money", "int", "float", "decimal"].includes(t))
      data[k] = Number(el.value);
    else data[k] = el.value;
  }}
  const resp = await fetch(POST_API, {{ method: "POST",
    headers: {{ ...authHeaders(), "content-type": "application/json" }},
    body: JSON.stringify(data) }});
  if (resp.status === 401 || resp.status === 403)
    sessionStorage.removeItem("aksir-token");
  e.target.reset(); load();
}});
load();
</script></body></html>
"""
    return "\n".join(ln.strip() for ln in page.splitlines() if ln.strip()) + "\n"


def _index_html(graph: Graph, model: dict) -> str:
    pages = ui_pages(graph, model)
    if not pages:
        return "<!doctype html><title>Aksir</title><p>No UI node.</p>\n"
    return pages[0][2]


def build(graph: Graph, out_dir: str) -> list[str]:
    model = _entity_model(graph)
    out = pathlib.Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "server.ts").write_text(_server_ts(graph, model),
                                   encoding="utf-8")
    (out / "index.html").write_text(_index_html(graph, model),
                                    encoding="utf-8")
    (out / "graph.json").write_text(json.dumps(
        {"graph_hash": graph.hash,
         "nodes": [graph.nodes[k].canonical() for k in sorted(graph.nodes)]},
        indent=2), encoding="utf-8")
    return ["server.ts", "index.html", "graph.json"] + emit_interop(graph, out_dir)


# Shared generated-Rust JSON helpers (native + WASM targets). Strict
# top-level object parsing: a key inside a nested object value can
# never masquerade as a top-level field, and wrong-typed values
# (null/object/array for a bool, string for a number) fail validation
# instead of being coerced or crashing the server.
RUST_JSON_RUNTIME = r'''
fn json_string(s: &str) -> Option<(String, usize)> {
    let b = s.as_bytes();
    if b.first() != Some(&b'"') { return None; }
    let mut out = String::new();
    let mut i = 1;
    while i < b.len() {
        match b[i] {
            b'"' => return Some((out, i + 1)),
            b'\\' => {
                i += 1;
                match *b.get(i)? {
                    b'n' => out.push('\n'),
                    b't' => out.push('\t'),
                    b'r' => out.push('\r'),
                    b'b' => out.push('\u{8}'),
                    b'f' => out.push('\u{c}'),
                    b'u' => {
                        let hex = s.get(i + 1..i + 5)?;
                        let mut cp = u32::from_str_radix(hex, 16).ok()?;
                        i += 4;
                        if (0xD800..0xDC00).contains(&cp)
                            && s.get(i + 1..i + 3) == Some("\\u") {
                            if let Some(lo) = s.get(i + 3..i + 7)
                                .and_then(|h| u32::from_str_radix(h, 16).ok()) {
                                if (0xDC00..0xE000).contains(&lo) {
                                    cp = 0x10000 + ((cp - 0xD800) << 10)
                                        + (lo - 0xDC00);
                                    i += 6;
                                }
                            }
                        }
                        out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                    }
                    c => out.push(c as char),
                }
                i += 1;
            }
            _ => {
                let ch_len = s[i..].chars().next()?.len_utf8();
                out.push_str(&s[i..i + ch_len]);
                i += ch_len;
            }
        }
    }
    None
}
fn json_value_len(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    match *b.first()? {
        b'"' => json_string(s).map(|(_, n)| n),
        b'{' | b'[' => {
            let mut depth = 0i32;
            let mut i = 0;
            while i < b.len() {
                match b[i] {
                    b'"' => { i += json_string(&s[i..])?.1; continue; }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth -= 1;
                        if depth == 0 { return Some(i + 1); }
                    }
                    _ => {}
                }
                i += 1;
            }
            None
        }
        _ => {
            let end = s.find(|c: char| c == ',' || c == '}' || c.is_whitespace())
                .unwrap_or(s.len());
            if end == 0 { None } else { Some(end) }
        }
    }
}
fn parse_fields(body: &str) -> Option<Vec<(String, String)>> {
    let s = body.trim();
    let mut rest = s.strip_prefix('{')?.trim_start();
    let mut out = Vec::new();
    if let Some(r) = rest.strip_prefix('}') {
        return if r.trim().is_empty() { Some(out) } else { None };
    }
    loop {
        let (key, n) = json_string(rest)?;
        rest = rest[n..].trim_start().strip_prefix(':')?.trim_start();
        let vlen = json_value_len(rest)?;
        out.push((key, rest[..vlen].to_string()));
        rest = rest[vlen..].trim_start();
        if let Some(r) = rest.strip_prefix(',') {
            rest = r.trim_start();
        } else if let Some(r) = rest.strip_prefix('}') {
            return if r.trim().is_empty() { Some(out) } else { None };
        } else {
            return None;
        }
    }
}
fn field_raw(body: &str, key: &str) -> Option<String> {
    parse_fields(body)?.into_iter().find(|(k, _)| k == key).map(|(_, v)| v)
}
fn get_str(body: &str, key: &str) -> Option<String> {
    let raw = field_raw(body, key)?;
    let (v, n) = json_string(raw.trim())?;
    if n == raw.trim().len() { Some(v) } else { None }
}
fn get_num(body: &str, key: &str) -> Option<f64> {
    let raw = field_raw(body, key)?;
    let t = raw.trim();
    if !(t.starts_with(|c: char| c.is_ascii_digit()) || t.starts_with('-')) {
        return None;
    }
    t.parse::<f64>().ok().filter(|v| v.is_finite())
}
fn get_bool(body: &str, key: &str) -> Option<bool> {
    match field_raw(body, key)?.trim() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}
fn has_key(body: &str, key: &str) -> bool { field_raw(body, key).is_some() }
fn is_null_field(body: &str, key: &str) -> bool {
    field_raw(body, key).map(|v| v.trim() == "null").unwrap_or(false)
}
fn body_keys_ok(body: &str, known: &[&str]) -> bool {
    let fields = match parse_fields(body) { Some(f) => f, None => return false };
    let mut seen: Vec<&str> = Vec::new();
    for (k, _) in &fields {
        if !known.contains(&k.as_str()) || seen.contains(&k.as_str()) {
            return false;
        }
        seen.push(k.as_str());
    }
    true
}
'''
