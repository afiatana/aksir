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
"""

from __future__ import annotations

import json
import pathlib

from .codegen import _entity_model, _index_html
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
fn get_str(body: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\"", key);
    let mut rest = &body[body.find(&pat)? + pat.len()..];
    rest = rest.trim_start().strip_prefix(':')?.trim_start();
    let mut chars = rest.strip_prefix('"')?.chars();
    let mut out = String::new();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                'n' => out.push('\n'), 't' => out.push('\t'),
                'r' => out.push('\r'), other => out.push(other),
            },
            c => out.push(c),
        }
    }
    None
}
fn get_num(body: &str, key: &str) -> Option<f64> {
    let pat = format!("\"{}\"", key);
    let rest = &body[body.find(&pat)? + pat.len()..];
    let rest = rest.trim_start().strip_prefix(':')?.trim_start();
    let end = rest.find(|c: char| !(c.is_ascii_digit() || ".-+eE".contains(c)))
        .unwrap_or(rest.len());
    rest[..end].parse().ok()
}
fn has_key(body: &str, key: &str) -> bool { body.contains(&format!("\"{}\"", key)) }
static COUNTER: Mutex<u64> = Mutex::new(0);
fn uuid(seed: &str) -> String {
    // Deterministic content-derived id: no RNG in bare wasm32. Hosts that
    // need unguessable ids inject them through a port (Phase 3).
    let mut n = COUNTER.lock().unwrap();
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


def _handlers(graph: Graph, model: dict) -> str:
    stores, arms = [], []
    for name, ent in model.items():
        stores.append(f'static STORE_{name.upper()}: Mutex<Vec<String>> '
                      f'= Mutex::new(Vec::new());')
    for api in graph.by_kind("api"):
        ref = (api.props.get("output") or "").strip("[]?")
        ent = model.get(ref)
        if ent is None:
            continue
        store = f"STORE_{ref.upper()}"
        if api.props["method"] == "GET":
            arms.append(f'''
    if method == "GET" && path == "{api.props['path']}" {{
        let rows = {store}.lock().unwrap();
        return reply(200, &format!("[{{}}]", rows.join(",")));
    }}''')
        else:
            checks, pub_parts, fmt_args = [], [], []
            for fname, spec in ent["fields"].items():
                if fname == "id":
                    pub_parts.append(f'\\"{fname}\\":\\"{{}}\\"')
                    fmt_args.append("id")
                    continue
                if spec["type"] == "str":
                    lo, hi = spec["bounds"] or (0, 10**9)
                    checks.append(
                        f'let v_{fname} = match get_str(body,"{fname}") '
                        f'{{Some(v) if v.chars().count()>={lo} '
                        f'&& v.chars().count()<={hi} => v, _ => return '
                        f'reply(422,"{{\\"error\\":\\"{fname} length must be '
                        f'{lo}..{hi}\\"}}")}};')
                    if spec["label"] not in ("secret", "pii"):
                        pub_parts.append(f'\\"{fname}\\":\\"{{}}\\"')
                        fmt_args.append(f"esc(&v_{fname})")
                elif spec["type"] in ("money", "int", "float", "decimal"):
                    if spec["label"] in ("secret", "pii"):
                        checks.append(
                            f'if has_key(body,"{fname}") '
                            f'&& get_num(body,"{fname}").is_none() '
                            f'{{return reply(422,"{{\\"error\\":\\"{fname} '
                            f'must be a number\\"}}");}}')
                    else:
                        checks.append(
                            f'let v_{fname} = match get_num(body,"{fname}") '
                            f'{{Some(v)=>v,_=>return reply(422,'
                            f'"{{\\"error\\":\\"{fname} must be a '
                            f'number\\"}}")}};')
                        pub_parts.append(f'\\"{fname}\\":{{}}')
                        fmt_args.append(f"v_{fname}")
            fmt = "{{" + ",".join(pub_parts) + "}}"
            arms.append(f'''
    if method == "POST" && path == "{api.props['path']}" {{
        {"".join(checks)}
        let id = uuid(body);
        let row = format!("{fmt}", {", ".join(fmt_args)});
        {store}.lock().unwrap().push(row.clone());
        return reply(201, &row);
    }}''')
    return "\n".join(stores) + "\nfn handle(input: &str) -> String {" + '''
    let (head, body) = input.split_once('\\n').unwrap_or((input, ""));
    let mut parts = head.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/").split('?').next().unwrap_or("/");
''' + "\n".join(arms) + '''
    reply(404, "{\\"error\\":\\"not found\\"}")
}
'''


_HOST = """// Generated by Aksir from graph __HASH__ - do not edit.
// Zero-dependency host: node host.mjs  (PORT env, default 8787)
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
const wasm = readFileSync(new URL("./app.wasm", import.meta.url));
const ui = readFileSync(new URL("./index.html", import.meta.url), "utf8");
const { instance } = await WebAssembly.instantiate(wasm, {});
const { memory, aksir_alloc, aksir_handle } = instance.exports;
const enc = new TextEncoder(), dec = new TextDecoder();
function handle(method, path, body) {
  const input = enc.encode(`${method} ${path}\\n${body}`);
  const ptr = aksir_alloc(input.length);
  new Uint8Array(memory.buffer, ptr, input.length).set(input);
  const packed = aksir_handle(ptr, input.length);
  const outPtr = Number(packed >> 32n), outLen = Number(packed & 0xffffffffn);
  const out = dec.decode(new Uint8Array(memory.buffer, outPtr, outLen));
  const [code, ctype, ...rest] = out.split("\\n");
  return { code: Number(code), ctype, body: rest.join("\\n") };
}
createServer((req, res) => {
  const url = new URL(req.url ?? "/", "http://localhost");
  if (url.pathname === "/" || url.pathname.endsWith(".html")) {
    res.writeHead(200, { "content-type": "text/html" });
    return res.end(ui);
  }
  let raw = "";
  req.on("data", (c) => (raw += c));
  req.on("end", () => {
    const r = handle(req.method, url.pathname, raw);
    res.writeHead(r.code, { "content-type": r.ctype,
                            "x-aksir-graph": "__HASH__" });
    res.end(r.body);
  });
}).listen(Number(process.env.PORT ?? 8787),
          () => console.log("aksir wasm app graph __HASH__"));
"""


def build_wasm(graph: Graph, out_dir: str) -> list[str]:
    model = _entity_model(graph)
    out = pathlib.Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    main_rs = (f"// Generated by Aksir from graph {graph.hash} - do not edit.\n"
               "// Build: rustc --target wasm32-unknown-unknown -O "
               "-C strip=symbols --crate-type cdylib main.rs -o app.wasm\n"
               + _RUNTIME + _handlers(graph, model))
    (out / "main.rs").write_text(main_rs, encoding="utf-8")
    (out / "host.mjs").write_text(_HOST.replace("__HASH__", graph.hash),
                                  encoding="utf-8")
    (out / "index.html").write_text(_index_html(graph, model),
                                    encoding="utf-8")
    (out / "graph.json").write_text(json.dumps(
        {"graph_hash": graph.hash, "nodes": sorted(graph.nodes)},
        indent=2) + "\n", encoding="utf-8")
    return ["main.rs", "host.mjs", "index.html", "graph.json"] + emit_interop(graph, out_dir)
