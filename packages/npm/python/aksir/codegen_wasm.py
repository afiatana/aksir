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
Port invocation is NOT implemented here: an api that `uses` a port is
served without calling it, because egress needs a host import that does
not exist yet. Checker/build behavior is unchanged; see spec Phase 3.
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
                      rust_str, ui_pages)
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
            h2 & 0xfff, h2 >> 12)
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
    for api in graph.by_kind("api"):
        ref = (api.props.get("output") or "").strip("[]?")
        ent = model.get(ref)
        if ent is None:
            continue
        store = f"STORE_{ref.upper()}"
        cond = (f'if method == {rust_str(api.props["method"])} '
                f'&& path == {rust_str(api.props["path"])}')
        if api.props["method"] == "GET":
            arms.append(f'''
    {cond} {{
        let rows = {store}.lock().unwrap_or_else(|e| e.into_inner());
        return reply(200, &format!("[{{}}]", rows.join(",")));
    }}''')
        else:
            checks = []
            known = [f for f in ent["fields"] if f != "id"]
            known_rs = ", ".join(rust_str(k) for k in known)
            checks.append(
                f'if !body_keys_ok(body,&[{known_rs}]) '
                f'{{ {_err422("request body must be a JSON object with known fields only")} }}')
            for fname, spec in ent["fields"].items():
                if fname == "id":
                    continue
                code, _bind, _rtype = _field_check(
                    fname, spec,
                    err_stmt=_err422(
                        f"{fname} has the wrong type or is missing"))
                checks.append(code)
            parts = ", ".join(_pub_part(f, ent["fields"][f])
                              for f in ent["public_fields"])
            created_expr = 'format!("{{{}}}", [' + parts + '].join(","))'
            arms.append(f'''
    {cond} {{
        {"".join(checks)}
        let id = uuid(body);
        let row = {created_expr};
        {store}.lock().unwrap_or_else(|e| e.into_inner())
            .push(row.clone());
        return reply(201, &row);
    }}''')
    return "\n".join(stores) + "\nfn handle(input: &str) -> String {" + f'''
    let (head, body) = input.split_once('\\n').unwrap_or((input, ""));
    if body.len() > {BODY_LIMIT} {{
        return reply(413, "{{\\"error\\":\\"request body too large\\"}}");
    }}
    let mut parts = head.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/").split('?').next().unwrap_or("/");
''' + "\n".join(arms) + '''
    reply(404, "{\\"error\\":\\"not found\\"}")
}
'''


def _host(graph: Graph, model: dict) -> str:
    pages = ui_pages(graph, model)
    pages_obj = "{" + ",".join(
        f'{js_str(route)}:{js_str(html_text)}'
        for route, _name, html_text in pages) + "}"
    first_route = pages[0][0] if pages else "/"
    auth_routes = {f"{a.props['method']} {a.props['path']}": auth_roles(a)
                   for a in graph.by_kind("api") if auth_roles(a)}
    auth_check = ""
    if auth_routes:
        auth_check = """
    const _roles = AUTH_ROUTES[req.method + " " + url.pathname];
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
const wasm = readFileSync(new URL("./app.wasm", import.meta.url));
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
    res.writeHead(code, {{ "content-type": type,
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
      size += c.length;
      if (size > {BODY_LIMIT}) {{
        send(413, JSON.stringify({{ error: "request body too large" }}));
        req.destroy();
        return;
      }}
      chunks.push(c);
    }});
    req.on("end", () => {{
      try {{
        const r = handle(req.method, url.pathname,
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
    model = _entity_model(graph)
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
