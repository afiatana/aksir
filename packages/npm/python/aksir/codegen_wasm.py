"""WASM target: one graph -> wasm32 module + tiny host.

`aksir build --target wasm` emits main.rs (compile with
`rustc --target wasm32-unknown-unknown -O -C strip=symbols
--crate-type cdylib`), index.html, and host.mjs, a zero-dependency Node
host that instantiates the module and serves HTTP. The module is the
whole backend core: routing, validation, secret exclusion, in-memory
store. It exports aksir_alloc/aksir_handle; input is
"METHOD path\\nbody", output "code\\ncontent-type\\nbody".

Honest scope: in-memory store (persistence is a host concern, Phase 3
port), single instance, no sockets inside the module - which is exactly
what makes it portable to browsers, edge runtimes, and robotics hosts.
Fn (custom-logic) nodes are rejected at build time on this
target: custom logic is TypeScript-only. A graph requiring port invocation is rejected before writing
output because the host does not provide an egress import.

Auth IS enforced, by the generated host.mjs, before the module is
called: the module itself receives no headers, so anyone embedding the
module directly must enforce the same env-token check themselves.

Hardening mirrors the other targets: escaped literals, size-capped
bodies (host 413 + module check), strict top-level JSON validation
with exact types and unknown-key rejection, and a host try/catch so a
module trap answers 500 instead of killing the process.
"""

from __future__ import annotations

import json
import pathlib

from .codegen import (BODY_LIMIT, RUST_JSON_RUNTIME, _auth_runtime_js,
                      _entity_model, _index_html, auth_roles, js_str,
                      reject_fn_for_target, rust_str, ui_pages,
                      search_columns, response_headers, _pages_js)
from .codegen_rust import _field_check, _pub_part
from .interop import emit_interop
from .parser import Graph

_RUNTIME = r'''
use std::sync::Mutex;
fn esc(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""), '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"), '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}
static COUNTER: Mutex<u64> = Mutex::new(0);
fn uuid(seed: &str) -> String {
    // Deterministic content-derived id: no RNG in bare wasm32. Hosts that
    // need unguessable ids inject them through a port (Phase 3).
    let mut n = COUNTER.lock().unwrap_or_else(|e| e.into_inner());
    *n += 1;
    let mut h1: u64 = 0xcbf29ce484222325;
    for b in seed.bytes().chain(n.to_le_bytes()) {
        h1 = (h1 ^ b as u64).wrapping_mul(0x100000001b3);
    }
    let h2 = h1.rotate_left(32) ^ 0x9e3779b97f4a7c15;
    format!("{:08x}-{:04x}-4{:03x}-a{:03x}-{:012x}",
            h1 as u32, (h1 >> 32) as u16, (h1 >> 48) & 0xfff,
            h2 & 0xfff, (h2 >> 12) & 0xffff_ffff_ffff)
}
#[no_mangle]
pub extern "C" fn aksir_alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}
#[no_mangle]
pub extern "C" fn aksir_handle(ptr: *const u8, len: usize) -> u64 {
    let input = unsafe {
        String::from_utf8_lossy(std::slice::from_raw_parts(ptr, len)).into_owned()
    };
    let out = handle(&input);
    let bytes = out.into_bytes();
    let out_len = bytes.len();
    let out_ptr = aksir_alloc(out_len);
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_ptr, out_len); }
    ((out_ptr as u64) << 32) | out_len as u64
}

fn url_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            out.push(u8::from_str_radix(s.get(i + 1..i + 3)?, 16).ok()?);
            i += 3;
        } else { out.push(b[i]); i += 1; }
    }
    String::from_utf8(out).ok()
}
fn match_id(pattern: &str, path: &str) -> Option<String> {
    let p: Vec<&str> = pattern.split('/').collect();
    let a: Vec<&str> = path.split('/').collect();
    if p.len() != a.len() { return None; }
    let mut id = None;
    for (x, y) in p.iter().zip(a.iter()) {
        if *x == "{id}" {
            if y.is_empty() { return None; }
            id = Some(url_decode(y)?);
        } else if x != y { return None; }
    }
    id
}
fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36 && b.iter().enumerate().all(|(i, c)| {
        if [8, 13, 18, 23].contains(&i) { *c == b'-' }
        else { c.is_ascii_hexdigit() }
    })
}
fn pagination(query: &str) -> Option<(usize, usize)> {
    let (mut limit, mut offset) = (50usize, 0usize);
    for pair in query.split('&') {
        if pair.is_empty() { continue; }
        let (k, v) = pair.split_once('=')?;
        if k != "limit" && k != "offset" { continue; }
        if v.is_empty() || !v.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let n: usize = v.parse().ok()?;
        if k == "limit" { limit = n; } else { offset = n; }
    }
    if limit < 1 { return None; }
    Some((limit.min(500), offset))
}
fn reply(code: u32, body: &str) -> String {
    format!("{}\napplication/json\n{}", code, body)
}
'''


def _err422(message: str) -> str:
    body = json.dumps({"error": message})
    return f'return reply(422,{rust_str(body)});'


def _handlers(graph: Graph, model: dict) -> str:
    stores, arms = [], []
    for name in model:
        stores.append(f'static STORE_{name.upper()}: Mutex<Vec<String>> '
                      f'= Mutex::new(Vec::new());')
    apis = sorted(graph.by_kind("api"),
                  key=lambda a: "{id}" in a.props["path"])
    for api in apis:
        ref = (api.props.get("output") or api.props.get("input")
               or "").strip("[]?")
        ent = model.get(ref)
        if ent is None:
            continue
        store = f"STORE_{ref.upper()}"
        method, path = api.props["method"], api.props["path"]
        single = "{id}" in path
        if single:
            cond = (f'if method == {rust_str(method)} '
                    f'&& match_id({rust_str(path)}, path).is_some()')
            extract = (f'let id = match_id({rust_str(path)}, path)'
                       f'.unwrap_or_default();')
            if ent["fields"].get("id", {}).get("type") == "uuid":
                extract += (' if !is_uuid(&id) { '
                            + _err422("invalid id") + ' }')
        else:
            cond = (f'if method == {rust_str(method)} '
                    f'&& path == {rust_str(path)}')
            extract = ""
        if method == "GET" and not single:
            matches = " || ".join(
                f'get_str(r, {rust_str(f)}).is_some_and(|s| s.to_ascii_lowercase().contains(&q))'
                for f in search_columns(ent)) or "false"
            arms.append(f"""
    {cond} {{
        let (limit, offset) = match pagination(query) {{
            Some(v) => v,
            None => {{ {_err422("invalid limit/offset")} }}
        }};
        let rows = {store}.lock().unwrap_or_else(|e| e.into_inner());
        let Some(q) = search_query(query) else {{ {_err422("invalid q")} }};
        let mut total = 0usize;
        let mut page = Vec::new();
        for r in rows.iter().filter(|r| q.is_empty() || {matches}) {{
            if total >= offset && page.len() < limit {{ page.push(r); }}
            total += 1;
        }}
        let data = page.iter().map(|r| r.as_str())
            .collect::<Vec<_>>().join(",");
        return reply(200, &format!(
            "{{{{\\"data\\":[{{}}],\\"total\\":{{}},\\"limit\\":{{}},\\"offset\\":{{}}}}}}",
            data, total, limit, offset));
    }}""")
        elif method == "GET":
            arms.append(f"""
    {cond} {{
        {extract}
        let rows = {store}.lock().unwrap_or_else(|e| e.into_inner());
        match rows.iter().find(|r| get_str(r, "id").as_deref()
                == Some(id.as_str())) {{
            Some(row) => return reply(200, row),
            None => return reply(404,
                "{{\\"error\\":\\"not found\\"}}"),
        }}
    }}""")
        elif method == "DELETE":
            arms.append(f"""
    {cond} {{
        {extract}
        let mut rows = {store}.lock().unwrap_or_else(|e| e.into_inner());
        let before = rows.len();
        rows.retain(|r| get_str(r, "id").as_deref()
            != Some(id.as_str()));
        if rows.len() == before {{
            return reply(404, "{{\\"error\\":\\"not found\\"}}");
        }}
        return reply(200, "{{\\"deleted\\":true}}");
    }}""")
        else:
            partial = method == "PATCH"
            checks = []
            known = [f for f in ent["fields"] if f != "id"]
            known_rs = ", ".join(rust_str(k) for k in known)
            checks.append(
                f'if !body_keys_ok(body,&[{known_rs}]) '
                f'{{ {_err422("request body must be a JSON object with known fields only")} }}')
            if partial:
                checks.append(
                    'if parse_fields(body).map(|f| f.is_empty())'
                    '.unwrap_or(true) { ' + _err422("empty patch") + ' }')
            for fname, spec in ent["fields"].items():
                if fname == "id":
                    continue
                code, _bind, _rtype = _field_check(
                    fname, spec, partial=partial,
                    err_stmt=_err422(
                        f"{fname} has the wrong type or is missing"))
                checks.append(code)
            parts = ", ".join(_pub_part(f, ent["fields"][f])
                              for f in ent["public_fields"])
            created_expr = 'format!("{{{}}}", [' + parts + '].join(","))'
            if method == "POST":
                arms.append(f"""
    {cond} {{
        {"".join(checks)}
        let id = uuid(body);
        let row = {created_expr};
        {store}.lock().unwrap_or_else(|e| e.into_inner())
            .push(row.clone());
        return reply(201, &row);
    }}""")
            elif method == "PUT":
                arms.append(f"""
    {cond} {{
        {extract}
        {"".join(checks)}
        let row = {created_expr};
        let mut rows = {store}.lock().unwrap_or_else(|e| e.into_inner());
        match rows.iter_mut().find(|r| get_str(r, "id").as_deref()
                == Some(id.as_str())) {{
            Some(slot) => {{ *slot = row.clone(); }}
            None => return reply(404,
                "{{\\"error\\":\\"not found\\"}}"),
        }}
        return reply(200, &row);
    }}""")
            else:  # PATCH merge provided public fields into stored row
                public_rs = ", ".join(
                    rust_str(f) for f in ent["public_fields"] if f != "id")
                arms.append(f"""
    {cond} {{
        {extract}
        {"".join(checks)}
        let mut rows = {store}.lock().unwrap_or_else(|e| e.into_inner());
        let slot = match rows.iter_mut().find(|r|
                get_str(r, "id").as_deref() == Some(id.as_str())) {{
            Some(s) => s,
            None => return reply(404,
                "{{\\"error\\":\\"not found\\"}}"),
        }};
        let mut merged = parse_fields(slot).unwrap_or_default();
        if let Some(fields) = parse_fields(body) {{
            for (k, v) in fields {{
                if [{public_rs}].contains(&k.as_str()) {{
                    if let Some(pair) = merged.iter_mut()
                            .find(|(mk, _)| *mk == k) {{
                        pair.1 = v;
                    }} else {{
                        merged.push((k, v));
                    }}
                }}
            }}
        }}
        // Normalize bool/list raw values are already JSON; secret/pii
        // keys were validated above and are never stored here.
        let row = format!("{{{{{{}}}}}}", merged.iter()
            .map(|(k, v)| format!("\\"{{}}\\":{{}}", esc(k), v))
            .collect::<Vec<_>>().join(","));
        *slot = row.clone();
        return reply(200, &row);
    }}""")
    return "\n".join(stores) + "\nfn handle(input: &str) -> String {" + f"""
    let (head, body) = input.split_once('\\n').unwrap_or((input, ""));
    if body.len() > {BODY_LIMIT} {{
        return reply(413, "{{\\"error\\":\\"request body too large\\"}}");
    }}
    let mut parts = head.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("/");
    let (path, query) = match raw_path.split_once('?') {{
        Some((p, q)) => (p, q),
        None => (raw_path, ""),
    }};
""" + "\n".join(arms) + """
    reply(404, "{\\"error\\":\\"not found\\"}")
}
"""


def _host(graph: Graph, model: dict) -> str:
    pages = ui_pages(graph, model)
    pages_obj = _pages_js(pages)
    first_route = pages[0][0] if pages else "/"
    auth_routes = {f"{a.props['method']} {a.props['path']}": auth_roles(a)
                   for a in graph.by_kind("api") if auth_roles(a)}
    auth_check = ""
    if auth_routes:
        auth_check = """
    const _roles = Object.entries(AUTH_ROUTES).find(([k]) => {
      const [m, p] = k.split(" ");
      if (m !== req.method) return false;
      const ps = p.split("/"), as = url.pathname.split("/");
      return ps.length === as.length &&
        ps.every((seg, i) => seg === "{id}" ? as[i].length > 0
                                           : seg === as[i]);
    })?.[1];
    if (_roles) {
      const _a = authCheck(req, _roles);
      if (_a) return send(_a, JSON.stringify({ error: _a === 503
        ? "auth not configured" : _a === 403 ? "forbidden"
        : "unauthorized" }));
    }"""
    return f"""// Generated by Aksir from graph {graph.hash} - do not edit.
// Zero-dependency host: node host.mjs  (PORT env, default 8787)
// Auth is enforced here, before the module runs: the module receives
// no headers, so direct embedders must enforce the same check.
import {{ createServer }} from "node:http";
import {{ readFileSync }} from "node:fs";
import {{ createHash, timingSafeEqual }} from "node:crypto";
if (process.env.AKSIR_USERS_FILE !== undefined) throw Error("Private mode requires target ts");
const wasm = readFileSync(new URL("./app.wasm", import.meta.url));
const HEADERS = {json.dumps(response_headers(pages))};
const PAGES = {pages_obj};
const FIRST_PAGE = {js_str(first_route)};
const AUTH_ROUTES = {json.dumps(auth_routes)};
{_auth_runtime_js(graph)}
const {{ instance }} = await WebAssembly.instantiate(wasm, {{}});
const {{ memory, aksir_alloc, aksir_handle }} = instance.exports;
const enc = new TextEncoder(), dec = new TextDecoder();
function handle(method, path, body) {{
  const input = enc.encode(method + " " + path + "\\n" + body);
  const ptr = aksir_alloc(input.length);
  new Uint8Array(memory.buffer, ptr, input.length).set(input);
  const packed = aksir_handle(ptr, input.length);
  const outPtr = Number(packed >> 32n), outLen = Number(packed & 0xffffffffn);
  const out = dec.decode(new Uint8Array(memory.buffer, outPtr, outLen));
  const [code, ctype, ...rest] = out.split("\\n");
  return {{ code: Number(code), ctype, body: rest.join("\\n") }};
}}
createServer((req, res) => {{
  const send = (code, body, type = "application/json") => {{
    if (res.headersSent) return;
    res.writeHead(code, {{ ...HEADERS, "content-type": type,
      "x-aksir-graph": {js_str(graph.hash)} }});
    res.end(body);
  }};
  try {{
    const url = new URL(req.url ?? "/", "http://localhost");
    if (req.method === "GET" &&
        (url.pathname === "/" || url.pathname === "/index.html")) {{
      const page = PAGES[FIRST_PAGE];
      if (page !== undefined) return send(200, page, "text/html");
    }}
    if (req.method === "GET" &&
        Object.prototype.hasOwnProperty.call(PAGES, url.pathname))
      return send(200, PAGES[url.pathname], "text/html");{auth_check}
    let size = 0; const chunks = [];
    req.on("data", (c) => {{
      if (res.headersSent) return;
      size += c.length;
      if (size > {BODY_LIMIT}) {{
        send(413, JSON.stringify({{ error: "request body too large" }}));
        chunks.length = 0;
        return;
      }}
      chunks.push(c);
    }});
    req.on("end", () => {{
      if (res.headersSent) return;
      try {{
        const r = handle(req.method, url.pathname + url.search,
                         Buffer.concat(chunks).toString("utf8"));
        send(r.code, r.body, r.ctype);
      }} catch (e) {{
        send(500, JSON.stringify({{ error: "internal error" }}));
      }}
    }});
    req.on("error", () =>
      send(400, JSON.stringify({{ error: "request error" }})));
  }} catch (e) {{
    send(500, JSON.stringify({{ error: "internal error" }}));
  }}
}}).listen(Number(process.env.PORT ?? 8787),
          () => console.log({js_str("aksir wasm app graph " + graph.hash)}));
"""


def build_wasm(graph: Graph, out_dir: str) -> list[str]:
    reject_fn_for_target(graph, "wasm")
    for api in graph.by_kind("api"):
        if api.props.get("uses"):
            from .operations import UnsupportedOperation
            raise UnsupportedOperation(api, "wasm", api.props["uses"])
    model = _entity_model(graph)
    from .operations import UnsupportedField
    for entity in sorted(graph.by_kind("entity"), key=lambda e: e.id):
        for name, spec in sorted(model[entity.name]["fields"].items()):
            if spec["label"] in ("secret", "pii"):
                raise UnsupportedField(entity, name, spec["label"])
            if spec.get("reference"):
                raise UnsupportedField(entity, name, "foreign key")
    out = pathlib.Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    main_rs = (f"// Generated by Aksir from graph {graph.hash} - do not edit.\n"
               "// Build: rustc --target wasm32-unknown-unknown -O "
               "-C strip=symbols --crate-type cdylib main.rs -o app.wasm\n"
               + _RUNTIME + RUST_JSON_RUNTIME + _handlers(graph, model))
    (out / "main.rs").write_text(main_rs, encoding="utf-8")
    (out / "host.mjs").write_text(_host(graph, model), encoding="utf-8")
    (out / "index.html").write_text(_index_html(graph, model),
                                    encoding="utf-8")
    (out / "graph.json").write_text(json.dumps(
        {"graph_hash": graph.hash, "nodes": sorted(graph.nodes)},
        indent=2) + "\n", encoding="utf-8")
    return ["main.rs", "host.mjs", "index.html", "graph.json"] + emit_interop(graph, out_dir)
