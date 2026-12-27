"""Native Rust target: one graph -> single-file Rust, zero crates.

`aksir build --target rust` emits main.rs + index.html. The generated
program uses only std (TcpListener) and FFI to the system libsqlite3, so
`rustc -O -C strip=symbols main.rs -l sqlite3` yields a small native
binary whose idle RSS is single-digit MB, versus the ~82 MB Node floor
of the TypeScript target. Same graph, same checker gates, same secret
exclusion by construction.
"""

from __future__ import annotations

import json
import pathlib

from .codegen import (_entity_model, _index_html, port_env_var, port_for,
                      port_timeout_ms)
from .interop import emit_interop
from .parser import Graph

_RUNTIME = r'''
use std::ffi::{c_char, c_int, c_void, CString};
use std::io::{Read, Write};
use std::net::TcpListener;
extern "C" {
    fn sqlite3_open(name: *const c_char, db: *mut *mut c_void) -> c_int;
    fn sqlite3_exec(db: *mut c_void, sql: *const c_char, cb: *const c_void,
                    arg: *mut c_void, err: *mut *mut c_char) -> c_int;
    fn sqlite3_prepare_v2(db: *mut c_void, sql: *const c_char, n: c_int,
                          stmt: *mut *mut c_void, tail: *mut *const c_char) -> c_int;
    fn sqlite3_bind_text(stmt: *mut c_void, i: c_int, v: *const c_char,
                         n: c_int, d: *const c_void) -> c_int;
    fn sqlite3_bind_double(stmt: *mut c_void, i: c_int, v: f64) -> c_int;
    fn sqlite3_bind_null(stmt: *mut c_void, i: c_int) -> c_int;
    fn sqlite3_step(stmt: *mut c_void) -> c_int;
    fn sqlite3_column_text(stmt: *mut c_void, i: c_int) -> *const u8;
    fn sqlite3_column_double(stmt: *mut c_void, i: c_int) -> f64;
    fn sqlite3_column_type(stmt: *mut c_void, i: c_int) -> c_int;
    fn sqlite3_finalize(stmt: *mut c_void) -> c_int;
}
const TRANSIENT: *const c_void = -1isize as *const c_void;
static mut DB: *mut c_void = std::ptr::null_mut();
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
fn has_key(body: &str, key: &str) -> bool {
    body.contains(&format!("\"{}\"", key))
}
fn uuid() -> String {
    let mut b = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut b);
    }
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: Vec<String> = b.iter().map(|x| format!("{:02x}", x)).collect();
    format!("{}-{}-{}-{}-{}", h[0..4].join(""), h[4..6].join(""),
            h[6..8].join(""), h[8..10].join(""), h[10..16].join(""))
}
fn exec(sql: &str) {
    let c = CString::new(sql).unwrap();
    unsafe { sqlite3_exec(DB, c.as_ptr(), std::ptr::null(),
                          std::ptr::null_mut(), std::ptr::null_mut()); }
}
fn prepare(sql: &str) -> *mut c_void {
    let c = CString::new(sql).unwrap();
    let mut stmt: *mut c_void = std::ptr::null_mut();
    unsafe { sqlite3_prepare_v2(DB, c.as_ptr(), -1, &mut stmt,
                                std::ptr::null_mut()); }
    stmt
}
fn col_text(stmt: *mut c_void, i: c_int) -> String {
    unsafe {
        let p = sqlite3_column_text(stmt, i);
        if p.is_null() { return String::new(); }
        let mut n = 0;
        while *p.add(n) != 0 { n += 1; }
        String::from_utf8_lossy(std::slice::from_raw_parts(p, n)).into_owned()
    }
}
fn respond(stream: &mut std::net::TcpStream, code: u32, ctype: &str, body: &str) {
    let head = format!("HTTP/1.1 {} X\r\ncontent-type: {}\r\ncontent-length: {}\r\nx-aksir-graph: __HASH__\r\nconnection: close\r\n\r\n",
                       code, ctype, body.len());
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
}
'''


_PORT_RUNTIME = r'''
// Port invocation (std only): plain HTTP/1.1. https:// ports return Err
// here and the handler answers 502 - TLS needs a crate, which this
// zero-crate target deliberately does not take.
fn port_call(method: &str, url: &str, body: Option<&str>, timeout_ms: u64)
    -> Result<String, String> {
    let rest = url.strip_prefix("http://")
        .ok_or_else(|| "https port unsupported in rust target".to_string())?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let addr: std::net::SocketAddr = {
        use std::net::ToSocketAddrs;
        let hp = if hostport.contains(':') { hostport.to_string() }
                 else { format!("{}:80", hostport) };
        hp.to_socket_addrs().map_err(|e| e.to_string())?
            .next().ok_or("dns: no address")?
    };
    let dur = std::time::Duration::from_millis(timeout_ms);
    let mut s = std::net::TcpStream::connect_timeout(&addr, dur)
        .map_err(|e| e.to_string())?;
    let _ = s.set_read_timeout(Some(dur));
    let _ = s.set_write_timeout(Some(dur));
    let payload = body.unwrap_or("");
    let req = format!("{} {} HTTP/1.1\r\nhost: {}\r\ncontent-type: \
        application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
        method, path, hostport, payload.len(), payload);
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut raw = String::new();
    s.read_to_string(&mut raw).map_err(|e| e.to_string())?;
    let mut parts = raw.splitn(2, "\r\n\r\n");
    let head = parts.next().unwrap_or("");
    let mut resp_body = parts.next().unwrap_or("").to_string();
    let status: u32 = head.split_whitespace().nth(1)
        .and_then(|v| v.parse().ok()).unwrap_or(0);
    if head.to_lowercase().contains("transfer-encoding: chunked") {
        let mut out = String::new();
        let mut rest = resp_body.as_str();
        loop {
            let nl = match rest.find("\r\n") { Some(i) => i, None => break };
            let size = usize::from_str_radix(rest[..nl].trim(), 16)
                .unwrap_or(0);
            if size == 0 { break; }
            let start = nl + 2;
            out.push_str(&rest[start..(start + size).min(rest.len())]);
            rest = &rest[(start + size + 2).min(rest.len())..];
        }
        resp_body = out;
    }
    if (200..300).contains(&status) { Ok(resp_body) }
    else { Err(format!("port status {}", status)) }
}
fn port_json(raw: &str) -> String {
    // Embed JSON responses verbatim; quote anything else as a string.
    let t = raw.trim();
    if t.starts_with('{') || t.starts_with('[') { t.to_string() }
    else { format!("\"{}\"", esc(raw)) }
}
'''


def _handlers(graph: Graph, model: dict) -> str:
    out = []
    for api in graph.by_kind("api"):
        ref = (api.props.get("output") or "").strip("[]?")
        ent = model.get(ref)
        if ent is None:
            continue
        method, path = api.props["method"], api.props["path"]
        if method == "GET":
            cols = []
            for i, f in enumerate(ent["public_fields"]):
                sep = "," if i else ""
                if ent["fields"][f]["type"] in ("money", "int", "float",
                                               "decimal"):
                    cols.append(
                        f'if sqlite3_column_type(stmt,{i})==5 '
                        f'{{row.push_str("{sep}\\"{f}\\":null");}} else '
                        f'{{row.push_str(&format!("{sep}\\"{f}\\":{{}}",'
                        f'sqlite3_column_double(stmt,{i})));}}')
                else:
                    cols.append(
                        f'row.push_str(&format!("{sep}\\"{f}\\":\\"{{}}\\"",'
                        f'esc(&col_text(stmt,{i}))));')
            body = "\n".join(cols)
            pub = ",".join(f'\\"{f}\\"' for f in ent["public_fields"])
            port = port_for(graph, api)
            if port is None:
                get_tail = ('return respond(&mut stream, 200, '
                            '"application/json", &rows);')
            else:
                get_tail = f'''
            let port_url = std::env::var("{port_env_var(port)}")
                .unwrap_or_else(|_| "{port.props['url']}".to_string());
            match port_call("{port.props['method']}", &port_url, None,
                    {port_timeout_ms(port)}) {{
                Ok(r) => {{
                    let merged = format!("{{\\"data\\":{{}},\\"port\\":{{}}}}",
                                         rows, port_json(&r));
                    return respond(&mut stream, 200, "application/json",
                                   &merged);
                }}
                Err(_) => return respond(&mut stream, 502,
                    "application/json",
                    "{{\\"error\\":\\"port {port.name} failed\\"}}"),
            }}'''
            out.append(f'''
        if method == "GET" && path == "{path}" {{
            let stmt = prepare("SELECT {pub} FROM \\"{ent['table']}\\"");
            let mut rows = String::from("[");
            let mut first = true;
            unsafe {{
                while sqlite3_step(stmt) == 100 {{
                    if !first {{ rows.push(','); }}
                    first = false;
                    let mut row = String::from("{{");
                    {body}
                    row.push('}}');
                    rows.push_str(&row);
                }}
                sqlite3_finalize(stmt);
            }}
            rows.push(']');
            {get_tail}
        }}''')
        else:
            checks, binds, pub_parts = [], [], []
            idx = 0
            for fname, spec in ent["fields"].items():
                idx += 1
                if fname == "id":
                    binds.append(
                        f'{{let c=CString::new(id.as_str()).unwrap();'
                        f'sqlite3_bind_text(stmt,{idx},c.as_ptr(),-1,TRANSIENT);}}')
                    pub_parts.append(f'\\"{fname}\\":\\"{{}}\\"')
                    continue
                if spec["type"] == "str":
                    lo, hi = spec["bounds"] or (0, 10**9)
                    checks.append(
                        f'let v_{fname} = match get_str(&body,"{fname}") '
                        f'{{Some(v) if v.chars().count()>={lo} '
                        f'&& v.chars().count()<={hi} => v, _ => return '
                        f'respond(&mut stream,422,"application/json",'
                        f'"{{\\"error\\":\\"{fname} length must be '
                        f'{lo}..{hi}\\"}}")}};')
                    binds.append(
                        f'{{let c=CString::new(v_{fname}.as_str()).unwrap();'
                        f'sqlite3_bind_text(stmt,{idx},c.as_ptr(),-1,TRANSIENT);}}')
                    if spec["label"] not in ("secret", "pii"):
                        pub_parts.append(
                            f'\\"{fname}\\":\\"{{}}\\"')
                elif spec["type"] in ("money", "int", "float", "decimal"):
                    if spec["label"] in ("secret", "pii"):
                        checks.append(
                            f'let v_{fname} = get_num(&body,"{fname}");'
                            f'if has_key(&body,"{fname}") && v_{fname}.is_none() '
                            f'{{return respond(&mut stream,422,'
                            f'"application/json","{{\\"error\\":\\"{fname} '
                            f'must be a number\\"}}");}}')
                        binds.append(
                            f'match v_{fname} {{Some(v)=>{{sqlite3_bind_double'
                            f'(stmt,{idx},v);}}None=>{{sqlite3_bind_null'
                            f'(stmt,{idx});}}}}')
                    else:
                        checks.append(
                            f'let v_{fname} = match get_num(&body,"{fname}") '
                            f'{{Some(v)=>v,_=>return respond(&mut stream,422,'
                            f'"application/json","{{\\"error\\":\\"{fname} '
                            f'must be a number\\"}}")}};')
                        binds.append(
                            f'sqlite3_bind_double(stmt,{idx},v_{fname});')
                        pub_parts.append(f'\\"{fname}\\":{{}}')
            all_fields = list(ent["fields"])
            cols = ",".join(f'\\"{f}\\"' for f in all_fields)
            marks = ",".join("?" * len(all_fields))
            fmt_args = []
            for f in ent["public_fields"]:
                if f == "id":
                    fmt_args.append("id")
                elif ent["fields"][f]["type"] == "str":
                    fmt_args.append(f"esc(&v_{f})")
                else:
                    fmt_args.append(f"v_{f}")
            fmt = "{{" + ",".join(pub_parts) + "}}"
            port = port_for(graph, api)
            port_call = ""
            final_expr = "created"
            if port is not None:
                has_body = port.props["method"] not in ("GET", "DELETE")
                body_arg = "Some(&created)" if has_body else "None"
                port_call = f'''
            let created = format!("{fmt}", {", ".join(fmt_args)});
            let port_url = std::env::var("{port_env_var(port)}")
                .unwrap_or_else(|_| "{port.props['url']}".to_string());
            let port_res = match port_call("{port.props['method']}",
                    &port_url, {body_arg}, {port_timeout_ms(port)}) {{
                Ok(r) => port_json(&r),
                Err(_) => return respond(&mut stream, 502,
                    "application/json",
                    "{{\\"error\\":\\"port {port.name} failed\\"}}"),
            }};'''
                final_expr = ('format!("{},\\"port\\":{}}}", '
                              '&created[..created.len()-1], port_res)')
            out.append(f'''
        if method == "POST" && path == "{path}" {{
            {"".join(checks)}
            let id = uuid();{port_call}
            let stmt = prepare("INSERT INTO \\"{ent['table']}\\"({cols})VALUES({marks})");
            unsafe {{
                {"".join(binds)}
                sqlite3_step(stmt);
                sqlite3_finalize(stmt);
            }}
            {"let created = format!(\"" + fmt + "\", " + ", ".join(fmt_args) + ");" if port is None else ""}
            return respond(&mut stream, 201, "application/json", &{final_expr});
        }}''')
    return "\n".join(out)


def _main_rs(graph: Graph, model: dict) -> str:
    schema = []
    for ent in model.values():
        cols = ",".join(f'\\"{f}\\" {spec["sql"]}'
                        for f, spec in ent["fields"].items())
        schema.append(f'exec("CREATE TABLE IF NOT EXISTS '
                      f'\\"{ent["table"]}\\"({cols})");')
    return f"""// Generated by Aksir from graph {graph.hash} - do not edit.
// Build: rustc -O -C strip=symbols main.rs -l sqlite3 -o app
{_RUNTIME.replace("__HASH__", graph.hash)}{_PORT_RUNTIME if any(port_for(graph, a) for a in graph.by_kind("api")) else ""}
fn main() {{
    let db_path = std::env::var("AKSIR_DB").unwrap_or_else(|_| "aksir.db".into());
    let c = CString::new(db_path).unwrap();
    unsafe {{ sqlite3_open(c.as_ptr(), &mut DB); }}
    {"".join(schema)}
    let ui = std::fs::read_to_string(
        std::env::current_exe().unwrap().parent().unwrap().join("index.html"))
        .unwrap_or_default();
    let port: u16 = std::env::var("PORT").ok()
        .and_then(|p| p.parse().ok()).unwrap_or(8787);
    let listener = TcpListener::bind(("0.0.0.0", port)).unwrap();
    println!("aksir app graph {graph.hash}");
    for stream in listener.incoming() {{
        let mut stream = match stream {{ Ok(s) => s, Err(_) => continue }};
        let mut buf = [0u8; 65536];
        let mut n = 0;
        loop {{
            match stream.read(&mut buf[n..]) {{
                Ok(0) | Err(_) => break,
                Ok(m) => {{
                    n += m;
                    let text = String::from_utf8_lossy(&buf[..n]);
                    if let Some(pos) = text.find("\\r\\n\\r\\n") {{
                        let clen: usize = text[..pos].lines()
                            .find_map(|l| l.to_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse().ok()))
                            .unwrap_or(0);
                        if n >= pos + 4 + clen {{ break; }}
                    }}
                    if n == buf.len() {{ break; }}
                }}
            }}
        }}
        let text = String::from_utf8_lossy(&buf[..n]).into_owned();
        let mut parts = text.splitn(2, "\\r\\n\\r\\n");
        let head = parts.next().unwrap_or("");
        let body = parts.next().unwrap_or("").to_string();
        let mut line = head.lines().next().unwrap_or("").split_whitespace();
        let method = line.next().unwrap_or("").to_string();
        let path = line.next().unwrap_or("/")
            .split('?').next().unwrap_or("/").to_string();
        (|| {{
        if path == "/" || path.ends_with(".html") {{
            return respond(&mut stream, 200, "text/html", &ui);
        }}
{_handlers(graph, model)}
        respond(&mut stream, 404, "application/json",
                "{{\\"error\\":\\"not found\\"}}");
        }})();
    }}
}}
"""


def build_rust(graph: Graph, out_dir: str) -> list[str]:
    model = _entity_model(graph)
    out = pathlib.Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "main.rs").write_text(_main_rs(graph, model), encoding="utf-8")
    (out / "index.html").write_text(_index_html(graph, model),
                                    encoding="utf-8")
    (out / "graph.json").write_text(json.dumps(
        {"graph_hash": graph.hash, "nodes": sorted(graph.nodes)},
        indent=2) + "\n", encoding="utf-8")
    return ["main.rs", "index.html", "graph.json"] + emit_interop(graph, out_dir)
