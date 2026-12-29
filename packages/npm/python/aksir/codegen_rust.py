"""Native Rust target: one graph -> single-file Rust, zero crates.

`aksir build --target rust` emits main.rs + index.html. The generated
program uses only std (TcpListener) and FFI to the system libsqlite3, so
`rustc -O -C strip=symbols main.rs -l sqlite3` yields a small native
binary whose idle RSS is single-digit MB, versus the ~82 MB Node floor
of the TypeScript target. Same graph, same checker gates, same secret
exclusion by construction. Invoking HTTP(S) ports requires system curl.

Hardening mirrors the TypeScript target: every interpolated literal is
escaped, bodies are size-capped and strictly type-validated (top-level
JSON object only, exact types, unknown keys rejected), schema migrates
additively at startup, and each request runs under catch_unwind so a
handler panic answers 500 instead of killing the server.
"""

from __future__ import annotations

import json
import pathlib

from .codegen import (BODY_LIMIT, RUST_JSON_RUNTIME, _entity_model,
                      _index_html, auth_roles, graph_auth_roles,
                      port_env_var, port_for, port_timeout_ms,
                      reject_fn_for_target, rust_str,
                      sql_ident, token_env_var, ui_pages,
                      response_headers, search_clause, relation_sql, dependent_queries,
                      insert_sql, joined_select)
from .interop import emit_interop
from .operations import MAX_CREATE_ROWS, MAX_NESTING, mutating_port, nested_routes, parent_routes, sensitive_writes
from .port_runtime import LEDGER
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
    fn sqlite3_bind_int64(stmt: *mut c_void, i: c_int, v: i64) -> c_int;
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
    if let Ok(c) = CString::new(sql) {
        let rc = unsafe { sqlite3_exec(DB, c.as_ptr(), std::ptr::null(),
                                       std::ptr::null_mut(), std::ptr::null_mut()) };
        assert_eq!(rc, 0, "database command failed");
    }
}
fn prepare(sql: &str) -> *mut c_void {
    let c = CString::new(sql).unwrap_or_default();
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
fn require_row(sql:&str, message:&str) {
    let stmt = prepare(sql);
    let rc = unsafe { let rc = sqlite3_step(stmt); sqlite3_finalize(stmt); rc };
    assert!(rc == 100, "{}", message);
}
fn migrate(table: &str, cols: &[(&str, &str)]) {
    // Additive migration: create the table if missing, then add any
    // column an older database does not have yet (nullable, so old
    // rows read back as null instead of crashing the server).
    let defs: Vec<String> = cols.iter()
        .map(|(n, t)| format!("\"{}\" {}{}", n.replace('"', "\"\""), t,
                              if *n == "id" { " PRIMARY KEY NOT NULL" } else { "" }))
        .collect();
    exec(&format!("CREATE TABLE IF NOT EXISTS \"{}\"({})",
                  table.replace('"', "\"\""), defs.join(",")));
    let stmt = prepare(&format!("PRAGMA table_info(\"{}\")",
                                table.replace('"', "\"\"")));
    let mut have: Vec<String> = Vec::new();
    unsafe {
        while sqlite3_step(stmt) == 100 { have.push(col_text(stmt, 1)); }
        sqlite3_finalize(stmt);
    }
    let table = table.replace('"', "\"\"");
    for (name, ty) in cols {
        if !have.iter().any(|h| h == name) {
            exec(&format!("ALTER TABLE \"{}\" ADD COLUMN \"{}\" {}",
                          table.replace('"', "\"\""),
                          name.replace('"', "\"\""), ty));
        }
    }
    if cols.iter().any(|(name, _)| *name == "id") {
        let stmt = prepare(&format!(r#"SELECT 1 FROM "{}" WHERE id IS NULL OR trim(id)='' LIMIT 1"#, table));
        let clean = unsafe { let rc = sqlite3_step(stmt); sqlite3_finalize(stmt); rc == 101 };
        assert!(clean, "invalid id during migration");
        if have.iter().any(|name| name == "id") {
            let pk = prepare(&format!(r#"SELECT 1 FROM pragma_table_info('{}') WHERE name='id' AND pk>0"#, table));
            let indexed = unsafe { let rc = sqlite3_step(pk); sqlite3_finalize(pk); rc == 100 };
            if !indexed {
                exec(&format!(r#"CREATE UNIQUE INDEX IF NOT EXISTS "aksir_id_{0}" ON "{0}"(id)"#, table));
            }
        }
    }
}
fn respond(stream: &mut std::net::TcpStream, code: u32, ctype: &str, body: &str) {
    let head = format!("HTTP/1.1 {} X\r\ncontent-type: {}\r\ncontent-length: {}\r\nx-aksir-graph: __HASH__\r\n__HEADERS__connection: close\r\n\r\n",
                       code, ctype, body.len());
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
}
fn url_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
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
        } else if x != y {
            return None;
        }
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
fn pagination(query: &str) -> Option<(i64, i64)> {
    let (mut limit, mut offset) = (50i64, 0i64);
    for pair in query.split('&') {
        if pair.is_empty() { continue; }
        let (k, v) = pair.split_once('=')?;
        if k != "limit" && k != "offset" { continue; }
        if v.is_empty() || !v.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let n: i64 = v.parse().ok()?;
        if k == "limit" { limit = n; } else { offset = n; }
    }
    if limit < 1 { return None; }
    Some((limit.min(500), offset))
}
enum Bind { Text(String), Num(f64), Bool(bool), Null }
fn bind_all(stmt: *mut c_void, binds: &[Bind]) {
    unsafe {
        for (i, b) in binds.iter().enumerate() {
            let idx = (i + 1) as c_int;
            match b {
                Bind::Text(x) => {
                    let c = CString::new(x.as_str()).unwrap_or_default();
                    sqlite3_bind_text(stmt, idx, c.as_ptr(), -1, TRANSIENT);
                }
                Bind::Num(x) => { sqlite3_bind_double(stmt, idx, *x); }
                Bind::Bool(x) => { sqlite3_bind_int64(stmt, idx, *x as i64); }
                Bind::Null => { sqlite3_bind_null(stmt, idx); }
            }
        }
    }
}
'''


_PORT_RUNTIME = r'''
// The transport uses the installed curl executable, without a shell or
// curlrc. Do not follow redirects, retry automatically, or disable TLS.
// Return a durable conflict on every duplicate, including after a restart.
fn reserve_port(head: &str) -> Result<String,u32> {
    let keys: Vec<_> = head.lines().skip(1).filter_map(|line| {
        let (name,val)=line.split_once(':')?;
        if name.trim().eq_ignore_ascii_case("Idempotency-Key") {Some(val.trim())} else {None}
    }).collect();
    if keys.len()!=1 || keys[0].is_empty() || keys[0].len()>128 ||
        !keys[0].bytes().all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c)) {
        return Err(422);
    }
    let key=keys[0].to_owned();
    let stmt=prepare("INSERT INTO _aksir_port_keys(key) VALUES(?)");
    bind_all(stmt,&[Bind::Text(key.clone())]);
    let rc=unsafe { let rc=sqlite3_step(stmt); sqlite3_finalize(stmt); rc };
    match rc { 101=>Ok(key), 19=>Err(409), _=>Err(500) }
}
fn port_call(method: &str, url: &str, body: Option<&str>, timeout_ms: u64, key: &str)
    -> Result<String, String> {
    use std::process::{Command, Stdio};
    if !(url.starts_with("https://") || url.starts_with("http://")) ||
        url.chars().any(char::is_control) {
        return Err("invalid port URL".into());
    }
    let mut cmd = Command::new("curl");
    cmd.env_clear().env("PATH",std::env::var_os("PATH").unwrap_or_default())
        .args(["--disable","--silent","--globoff","--proto","=http,https",
               "--max-time",&format!("{:.3}",timeout_ms as f64 / 1000.0),
               "--max-filesize","1048576","--request",method,
               "--header","Content-Type: application/json",
               "--write-out","%{http_code}","--url",url])
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    if let Some(bundle) = std::env::var_os("AKSIR_CA_BUNDLE") {
        cmd.arg("--cacert").arg(bundle);
    }
    if !key.is_empty() {
        cmd.arg("--header").arg(format!("Idempotency-Key: {}",key));
    }
    if body.is_some() {
        cmd.args(["--data-binary","@-"]).stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    let mut output = Vec::new();
    let read = (|| -> std::io::Result<()> {
        if let Some(mut pipe) = child.stdin.take() {
            pipe.write_all(body.unwrap_or("").as_bytes())?;
        }
        child.stdout.take().unwrap().take(1048580).read_to_end(&mut output)?;
        Ok(())
    })();
    if read.is_err() || output.len() > 1048579 { let _ = child.kill(); }
    let status = child.wait().map_err(|e| e.to_string())?;
    if !status.success() || read.is_err() || output.len()<3 || output.len()>1048579 {
        return Err("port transport failure".into());
    }
    let pos = output.len()-3;
    if output[pos]!=b'2' { return Err("port rejected request".into()); }
    output.truncate(pos);
    String::from_utf8(output).map_err(|e| e.to_string())
}
fn port_json(raw: &str) -> String {
    // Embed JSON responses verbatim; quote anything else as a string.
    let t = raw.trim();
    if t.starts_with('{') || t.starts_with('[') { t.to_string() }
    else { format!("\"{}\"", esc(raw)) }
}
'''


def _auth_runtime_rs(graph: Graph) -> str:
    """Bearer-token check, fail closed (503) when env tokens missing.

    Comparison is manual constant-time over the full token length;
    a token valid for another role is 403, anything else 401.
    """
    roles = graph_auth_roles(graph)
    if not roles:
        return ""
    pairs = ", ".join(f"({rust_str(r)}, {rust_str(token_env_var(r))})"
                      for r in roles)
    return f'''
const AUTH_TOKENS: &[(&str, &str)] = &[{pairs}];
fn ct_eq(a: &str, b: &str) -> bool {{
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut diff = (a.len() ^ b.len()) as u32;
    for i in 0..a.len().max(b.len()) {{
        diff |= (a.get(i).copied().unwrap_or(0)
            ^ b.get(i).copied().unwrap_or(0)) as u32;
    }}
    diff == 0
}}
fn auth_status(header: Option<&str>, roles: &[&str]) -> u32 {{
    let any = roles.contains(&"any");
    let allowed: Vec<&str> = if any {{
        AUTH_TOKENS.iter().map(|(r, _)| *r).collect()
    }} else {{ roles.to_vec() }};
    let configured: Vec<String> = allowed.iter()
        .filter_map(|r| AUTH_TOKENS.iter().find(|(x, _)| x == r)
            .and_then(|(_, e)| std::env::var(e).ok())
            .filter(|t| !t.is_empty()))
        .collect();
    if (any && configured.is_empty())
        || (!any && configured.len() < roles.len()) {{ return 503; }}
    let token = match header.and_then(|h| h.strip_prefix("Bearer ")) {{
        Some(t) if !t.is_empty() => t,
        _ => return 401,
    }};
    if configured.iter().any(|t| ct_eq(token, t)) {{ return 0; }}
    let other: Vec<String> = AUTH_TOKENS.iter()
        .filter(|(r, _)| !allowed.contains(r))
        .filter_map(|(_, e)| std::env::var(e).ok())
        .filter(|t| !t.is_empty())
        .collect();
    if other.iter().any(|t| ct_eq(token, t)) {{ 403 }} else {{ 401 }}
}}
'''


def _auth_guard_rs(api) -> str:
    roles = auth_roles(api)
    if not roles:
        return ""
    role_list = ", ".join(rust_str(r) for r in roles)
    return f'''
            let _auth = auth_status(authorization.as_deref(), &[{role_list}]);
            if _auth != 0 {{
                return respond(&mut stream, _auth, "application/json",
                    match _auth {{
                        503 => "{{\\"error\\":\\"auth not configured\\"}}",
                        403 => "{{\\"error\\":\\"forbidden\\"}}",
                        _ => "{{\\"error\\":\\"unauthorized\\"}}",
                    }});
            }}'''


def _err422(message: str) -> str:
    body = json.dumps({"error": message})
    return (f'return respond(&mut stream,422,"application/json",'
            f'{rust_str(body)});')


def _field_check(fname: str, spec: dict,
                 err_stmt: str | None = None, partial: bool = False) -> tuple[str, str, str]:
    """(check code, bind kind, rust type) for one non-id field.

    Required fields bind a plain value; optional or secret/pii fields
    bind Option<T> (absent or explicit null -> None -> SQL NULL).
    """
    t = spec["type"]
    optional = partial or spec["optional"] or spec["label"] in ("secret", "pii")
    key = rust_str(fname)
    err = err_stmt or _err422(f"{fname} has the wrong type or is missing")
    if t in ("str", "enum", "uuid", "time", "bytes") or \
            t not in ("bool", "int", "money", "float", "decimal", "list"):
        lo, hi = spec["bounds"] or (1, 10**9) if t in ("uuid", "time",
                                                       "bytes") \
            else (spec["bounds"] or (0, 10**9))
        extra = ""
        if t == "enum":
            values = ", ".join(rust_str(v) for v in spec["enum"])
            extra = f' || ![{values}].contains(&v.as_str())'
        valid = (f'v.chars().count()>={lo} && v.chars().count()<={hi}'
                 f' && !v.contains(\'\\0\'){extra}')
        if spec.get("reference"):
            valid = "is_uuid(&v)"
        get = f'get_str(&body,{key})'
        rtype, bind = "String", "text"
    elif t == "bool":
        valid, get, rtype, bind = "true", f'get_bool(&body,{key})', \
            "bool", "bool"
    elif t == "list":
        valid = 'v.trim_start().starts_with(\'[\')'
        get = f'field_raw(&body,{key})'
        rtype, bind = "String", "text"
    else:  # numeric
        valid = "v.fract()==0.0" if t == "int" else "true"
        get = f'get_num(&body,{key})'
        rtype, bind = "f64", "num"
    if optional:
        absent = f"!has_key(&body,{key})"
        if spec["optional"] or spec["label"] in ("secret", "pii"):
            absent += f" || is_null_field(&body,{key})"
        code = (f'let v_{fname}: Option<{rtype}> = '
                f'if {absent} '
                f'{{ None }} else {{ match {get} '
                f'{{ Some(v) if {valid} => Some(v), _ => {{ {err} }} }} }};')
    else:
        code = (f'let v_{fname}: {rtype} = match {get} '
                f'{{ Some(v) if {valid} => v, _ => {{ {err} }} }};')
    return code, bind, rtype


def _bind_code(fname: str, spec: dict, bind: str, idx: int) -> str:
    optional = spec["optional"] or spec["label"] in ("secret", "pii")
    if bind == "text":
        inner = (f'let c=CString::new(x.as_str()).unwrap_or_default();'
                 f'sqlite3_bind_text(stmt,{idx},c.as_ptr(),-1,TRANSIENT);')
        if optional:
            return (f'match &v_{fname} {{Some(x)=>{{{inner}}}'
                    f'None=>{{sqlite3_bind_null(stmt,{idx});}}}}')
        return f'{{let x=&v_{fname};{inner}}}'
    if bind == "bool":
        if optional:
            return (f'match v_{fname} {{Some(x)=>{{sqlite3_bind_int64'
                    f'(stmt,{idx},x as i64);}}'
                    f'None=>{{sqlite3_bind_null(stmt,{idx});}}}}')
        return f'sqlite3_bind_int64(stmt,{idx},v_{fname} as i64);'
    if optional:
        return (f'match v_{fname} {{Some(x)=>{{sqlite3_bind_double'
                f'(stmt,{idx},x);}}None=>{{sqlite3_bind_null(stmt,{idx});}}}}')
    return f'sqlite3_bind_double(stmt,{idx},v_{fname});'


def _pub_part(fname: str, spec: dict) -> str:
    """Rust expression producing one `"field":value` JSON fragment."""
    key = json.dumps(fname).replace('"', '\\"')
    if fname == "id":
        return f'format!("{key}:\\"{{}}\\"", esc(&id))'
    optional = spec["optional"] or spec["label"] in ("secret", "pii")
    t = spec["type"]
    if t == "bool":
        value = "x"
    elif t in ("int", "money", "float", "decimal"):
        value = "x"
    elif t == "list":
        value = "x"
    else:
        value = 'format!("\\"{}\\"", esc(x))'
    if optional:
        return (f'match &v_{fname} {{Some(x)=>format!("{key}:{{}}",{value}),'
                f'None=>format!("{key}:null")}}')
    if t in ("bool", "int", "money", "float", "decimal", "list"):
        return f'format!("{key}:{{}}", v_{fname})'
    return f'format!("{key}:\\"{{}}\\"", esc(&v_{fname}))'


def _row_builder(ent: dict) -> str:
    """Rust code building `row` JSON string from current stmt row."""
    cols = []
    for i, f in enumerate(ent["public_fields"]):
        sep = "," if i else ""
        key = json.dumps(f)
        t = ent["fields"][f]["type"]
        if t in ("money", "int", "float", "decimal"):
            value = f'sqlite3_column_double(stmt,{i})'
            cols.append(
                f'if sqlite3_column_type(stmt,{i})==5 '
                f'{{row.push_str({rust_str(sep + key + ":null")});}} '
                f'else {{row.push_str(&format!('
                f'{rust_str(sep + key + ":{}")},{value}));}}')
        elif t == "bool":
            cols.append(
                f'if sqlite3_column_type(stmt,{i})==5 '
                f'{{row.push_str({rust_str(sep + key + ":null")});}} '
                f'else {{row.push_str(&format!('
                f'{rust_str(sep + key + ":{}")},'
                f'sqlite3_column_double(stmt,{i})!=0.0));}}')
        elif t == "list":
            cols.append(
                f'if sqlite3_column_type(stmt,{i})==5 '
                f'{{row.push_str({rust_str(sep + key + ":null")});}} '
                f'else {{row.push_str(&format!('
                f'{rust_str(sep + key + ":{}")},'
                f'col_text(stmt,{i})));}}')
        else:
            quoted_fmt = rust_str(sep + key + ':"{}"')
            cols.append(
                f'if sqlite3_column_type(stmt,{i})==5 '
                f'{{row.push_str({rust_str(sep + key + ":null")});}} '
                f'else {{row.push_str(&format!('
                f'{quoted_fmt},'
                f'esc(&col_text(stmt,{i}))));}}')
    return "\n".join(cols)


def _port_rs(port, body_arg: str) -> str:
    has_body = port.props["method"] not in ("GET", "DELETE")
    arg = body_arg if has_body else "None"
    reservation = 'let port_key = String::new();'
    if port.props["method"] != "GET":
        reservation = r"""
            let port_key = match reserve_port(&head) {
                Ok(key)=>key,
                Err(status)=>return respond(&mut stream,status,"application/json",
                    if status==422 { r#"{"error":"missing or invalid Idempotency-Key"}"# }
                    else { r#"{"error":"operation unavailable or already reserved, reconcile before retrying"}"# })
            };"""
    return f"""
            {reservation}
            let port_url = std::env::var({rust_str(port_env_var(port))})
                .unwrap_or_else(|_| {rust_str(port.props['url'])}.to_string());
            let port_res = match port_call({rust_str(port.props['method'])},
                    &port_url, {arg}, {port_timeout_ms(port)}, &port_key) {{
                Ok(r) => port_json(&r),
                Err(_) => return respond(&mut stream, 502,
                    "application/json",
                    {rust_str(json.dumps({"error": "port " + port.name + " failed"}))}),
            }};"""


def _check_relation_rs(query, value, *, dependent=False):
    # Check before reserving a payment key. SQLite still enforces the FK
    # during the write if another process changed the parent in the meantime.
    expected = 101 if dependent else 100  # SQLITE_DONE vs SQLITE_ROW
    return f"""
            {{
                let stmt = prepare({rust_str(query)});
                bind_all(stmt,&[Bind::Text({value}.to_string())]);
                let rc = unsafe {{ let rc=sqlite3_step(stmt); sqlite3_finalize(stmt); rc }};
                if rc != {expected} {{
                    let code = if rc == 100 || rc == 101 {{ 409 }} else {{ 500 }};
                    return respond(&mut stream, code, "application/json",
                                   r#"{{"error":"related record missing or still in use"}}"#);
                }}
            }}"""


def _nested_rs(graph, model):
    helpers = []
    for name, api in nested_routes(graph).items():
        ent = model[api.props["input"]]
        parents = parent_routes(graph, api)
        keys = ", ".join(rust_str(k) for k in ent["fields"] if k != "id")
        checks = [f'if depth>{MAX_NESTING} || !body_keys_ok(body,&[{keys}]) {{return Err(422);}}']
        binds = []
        for idx, (key, spec) in enumerate(ent["fields"].items(), start=1):
            if key == "id":
                binds.append(f'sqlite3_bind_text(stmt,{idx},uid.as_ptr(),-1,TRANSIENT);')
                continue
            if key not in ent["public_fields"]:
                checks.append(f'if depth>0 && has_key(body,{rust_str(key)}) {{return Err(422);}}')
            code, bind, _ = _field_check(key, spec, err_stmt="return Err(422);")
            if key in parents:
                call = f'insert_{parents[key].name}(&nested,depth+1,remaining)?.0'
                if spec["optional"]:
                    call = f'Some({call})'
                code = (f'let v_{key} = if let Some(nested) = field_raw(body,{rust_str(key)})'
                        ".filter(|s| s.starts_with('{')) "
                        f'{{ {call} }} else {{ {code} v_{key} }};')
            checks.append(code)
            binds.append(_bind_code(key, spec, bind, idx))
        parts = ", ".join(_pub_part(k, ent["fields"][k]) for k in ent["public_fields"])
        helpers.append(f"""
#[allow(non_snake_case)]
fn insert_{name}(body:&str,depth:usize,remaining:&mut usize)->Result<(String,String),u32>{{
    if *remaining==0 {{return Err(422);}}
    *remaining-=1;
    {"".join(checks)}
    let id=uuid();
    let uid=CString::new(id.as_str()).unwrap();
    let stmt=prepare({rust_str(insert_sql(ent))});
    let rc=unsafe{{
        {"".join(binds)}
        let rc=sqlite3_step(stmt);
        sqlite3_finalize(stmt);
        rc
    }};
    if rc!=101 {{return Err(if rc==19 {{409}} else {{500}});}}
    let created=format!("{{{{{{}}}}}}", [{parts}].join(","));
    Ok((id,created))
}}""")
    if not helpers:
        return ""
    # The single-threaded native server cannot let a panic or a failed commit
    # leave an open transaction on its shared connection.
    return r"""
struct PendingWrite(bool);
impl Drop for PendingWrite {
    fn drop(&mut self) {
        if self.0 {
            unsafe { sqlite3_exec(DB,b"ROLLBACK\0".as_ptr() as *const c_char,
                                  std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut()); }
        }
    }
}
""" + "\n".join(helpers)


def _handlers(graph: Graph, model: dict) -> str:
    out = []
    apis = sorted(graph.by_kind("api"),
                  key=lambda a: "{id}" in a.props["path"])
    for api in apis:
        ref = (api.props.get("output") or api.props.get("input")
               or "").strip("[]?")
        ent = model.get(ref)
        if ent is None:
            continue
        method, path = api.props["method"], api.props["path"]
        single = "{id}" in path
        if single:
            cond = (f'if method == {rust_str(method)} '
                    f'&& match_id({rust_str(path)}, &path).is_some()')
            extract = (f'let id = match_id({rust_str(path)}, &path)'
                       f'.unwrap_or_default();')
            if ent["fields"].get("id", {}).get("type") == "uuid":
                extract += (' if !is_uuid(&id) { return respond('
                            '&mut stream,422,"application/json",'
                            '"{\\"error\\":\\"invalid id\\"}"); }')
        else:
            cond = (f'if method == {rust_str(method)} '
                    f'&& path == {rust_str(path)}')
            extract = ""
        pub = ",".join(sql_ident(f) for f in ent["public_fields"])
        select = f'SELECT {pub} FROM {sql_ident(ent["table"])}'
        port = port_for(graph, api)
        guard = _auth_guard_rs(api)
        private = [k for k in ent["fields"] if k not in ent["public_fields"]]
        if private and method in ("POST", "PUT", "PATCH"):
            role_check = ('auth_status(authorization.as_deref(), &["admin"]) != 0' if
                          sensitive_writes(api, graph.nodes["entity." + ref]) else 'true')
            supplied = " || ".join(f'has_key(&body,{rust_str(k)})' for k in private)
            guard += (f'if ({supplied}) && {role_check} {{'
                      'return respond(&mut stream,403,"application/json",r#"{"error":"forbidden"}"#);}')
        if method == "POST" and parent_routes(graph, api):
            out.append(f"""
        {cond} {{{guard}
            exec("BEGIN IMMEDIATE");
            let mut tx=PendingWrite(true);
            let mut remaining={MAX_CREATE_ROWS}usize;
            match insert_{api.name}(&body,0,&mut remaining) {{
                Ok((_,created)) => {{
                    exec("COMMIT");
                    tx.0=false;
                    return respond(&mut stream,201,"application/json",&created);
                }},
                Err(code) => {{
                    drop(tx);
                    return respond(&mut stream,code,"application/json",
                        r#"{{"error":"nested create rejected"}}"#);
                }}
            }}
        }}""")
            continue
        if method == "GET":
            joined = joined_select(graph, model, api, ent)
            guard += """
            let mut includes=query.split('&').filter_map(|part| part.strip_prefix("include="));
            let expand=match includes.next() {
                None=>false,
                Some("parents") if includes.next().is_none() && HAS_PARENTS => true,
                _=>return respond(&mut stream,422,"application/json",r#"{"error":"invalid include"}"#)
            };
            """.replace("HAS_PARENTS", "true" if joined else "false")
            builder = _row_builder(ent)
            if joined:
                builder += ('if expand {row.push_str(r#","$related":"#);'
                            f'row.push_str(&col_text(stmt,{len(ent["public_fields"])}));}}')

            def query_sql(tail):
                plain = rust_str(select + tail)
                if not joined:
                    return plain
                expanded = rust_str(joined + tail.replace("ORDER BY rowid", 'ORDER BY "$rid"'))
                return f'if expand {{ {expanded} }} else {{ {plain} }}'
        if method == "GET" and not single:
            count = f'SELECT COUNT(*) FROM {sql_ident(ent["table"])}'
            clause = search_clause(ent, "?1")
            if port is None:
                tail = ('let merged = format!("{{\\"data\\":{},'
                        '\\"total\\":{},\\"limit\\":{},'
                        '\\"offset\\":{}}}", rows, total, limit, offset);'
                        'return respond(&mut stream, 200, '
                        '"application/json", &merged);')
                port_call = ""
            else:
                port_call = _port_rs(port, "None")
                tail = ('let merged = format!("{{\\"data\\":{},'
                        '\\"total\\":{},\\"limit\\":{},'
                        '\\"offset\\":{},\\"port\\":{}}}", '
                        'rows, total, limit, offset, port_res);'
                        'return respond(&mut stream, 200, '
                        '"application/json", &merged);')
            out.append(f"""
        {cond} {{{guard}
            let (limit, offset) = match pagination(&query) {{
                Some(v) => v,
                None => return respond(&mut stream,422,
                    "application/json",
                    "{{\\"error\\":\\"invalid limit/offset\\"}}"),
            }};
            let Some(q) = search_query(&query) else {{
                return respond(&mut stream,422,"application/json",r#"{{"error":"invalid q"}}"#);
            }};
            let needle = CString::new(q.as_str()).unwrap();
            let stmt = prepare(if q.is_empty() {{ {rust_str(count)} }} else {{ {rust_str(count + clause)} }});
            if !q.is_empty() {{ unsafe {{ sqlite3_bind_text(stmt, 1, needle.as_ptr(), -1, TRANSIENT); }} }}
            let total = unsafe {{
                let t = if sqlite3_step(stmt) == 100 {{
                    sqlite3_column_double(stmt, 0) as i64 }} else {{ 0 }};
                sqlite3_finalize(stmt); t
            }};
            let stmt = prepare(if q.is_empty() {{
                {query_sql(" ORDER BY rowid LIMIT ?2 OFFSET ?3")}
            }} else {{
                {query_sql(clause + " ORDER BY rowid LIMIT ?2 OFFSET ?3")}
            }});
            unsafe {{
                if !q.is_empty() {{ sqlite3_bind_text(stmt, 1, needle.as_ptr(), -1, TRANSIENT); }}
                sqlite3_bind_int64(stmt, 2, limit);
                sqlite3_bind_int64(stmt, 3, offset);
            }}
            let mut rows = String::from("[");
            let mut first = true;
            unsafe {{
                while sqlite3_step(stmt) == 100 {{
                    if !first {{ rows.push(','); }}
                    first = false;
                    let mut row = String::from("{{");
                    {builder}
                    row.push('}}');
                    rows.push_str(&row);
                }}
                sqlite3_finalize(stmt);
            }}
            rows.push(']');{port_call}
            {tail}
        }}""")
        elif method == "GET":
            where = query_sql(' WHERE "id"=?')
            if port is None:
                tail = ('return respond(&mut stream, 200, '
                        '"application/json", &row);')
                port_call = ""
            else:
                port_call = _port_rs(port, "Some(&row)")
                tail = ('let merged = format!("{},\\"port\\":{}}}", '
                        '&row[..row.len()-1], port_res);'
                        'return respond(&mut stream, 200, '
                        '"application/json", &merged);')
            out.append(f"""
        {cond} {{{guard}
            {extract}
            let stmt = prepare({where});
            unsafe {{
                let c = CString::new(id.as_str()).unwrap_or_default();
                sqlite3_bind_text(stmt, 1, c.as_ptr(), -1, TRANSIENT);
            }}
            let mut row = String::new();
            unsafe {{
                if sqlite3_step(stmt) == 100 {{
                    row = String::from("{{");
                    {builder}
                    row.push('}}');
                }}
                sqlite3_finalize(stmt);
            }}
            if row.is_empty() {{
                return respond(&mut stream, 404, "application/json",
                               "{{\\"error\\":\\"not found\\"}}");
            }}{port_call}
            {tail}
        }}""")
        elif method == "DELETE":
            exists = (f'SELECT {sql_ident("id")} FROM '
                      f'{sql_ident(ent["table"])} WHERE {sql_ident("id")}=?')
            delete = (f'DELETE FROM {sql_ident(ent["table"])} '
                      f'WHERE {sql_ident("id")}=?')
            if port is None:
                port_call, final = "", '"{\\"deleted\\":true}"'
            else:
                port_call = ('let created = format!("{{\\"id\\":'
                             '\\"{}\\"}}", esc(&id));'
                             + _port_rs(port, "Some(&created)"))
                if mutating_port(graph, api):
                    port_call = "".join(_check_relation_rs(sql, "id", dependent=True)
                                        for sql in dependent_queries(model, ent)) + port_call
                final = ('&format!("{{\\"deleted\\":true,'
                         '\\"port\\":{}}}", port_res)')
            out.append(f"""
        {cond} {{{guard}
            {extract}
            let stmt = prepare({rust_str(exists)});
            let found = unsafe {{
                let c = CString::new(id.as_str()).unwrap_or_default();
                sqlite3_bind_text(stmt, 1, c.as_ptr(), -1, TRANSIENT);
                let f = sqlite3_step(stmt) == 100;
                sqlite3_finalize(stmt); f
            }};
            if !found {{
                return respond(&mut stream, 404, "application/json",
                               "{{\\"error\\":\\"not found\\"}}");
            }}{port_call}
            let stmt = prepare({rust_str(delete)});
            unsafe {{
                let c = CString::new(id.as_str()).unwrap_or_default();
                sqlite3_bind_text(stmt, 1, c.as_ptr(), -1, TRANSIENT);
                let rc = sqlite3_step(stmt);
                sqlite3_finalize(stmt);
                if rc != 101 {{
                    let code = if rc == 19 {{ 409 }} else {{ 500 }};
                    return respond(&mut stream, code, "application/json", r#"{{"error":"database write rejected"}}"#);
                }}
            }}
            return respond(&mut stream, 200, "application/json", {final});
        }}""")
        else:  # POST / PUT / PATCH
            partial = method == "PATCH"
            checks, binds = [], []
            known = [f for f in ent["fields"] if f != "id"]
            known_rs = ", ".join(rust_str(k) for k in known)
            checks.append(
                f'if !body_keys_ok(&body,&[{known_rs}]) '
                f'{{ {_err422("request body must be a JSON object with known fields only")} }}')
            if partial:
                checks.append(
                    'if parse_fields(&body).map(|f| f.is_empty())'
                    '.unwrap_or(true) { '
                    + _err422("empty patch") + ' }')
            field_codes = {}
            for fname, spec in ent["fields"].items():
                if fname == "id":
                    continue
                code, bind, _rtype = _field_check(
                    fname, spec, partial=partial)
                field_codes[fname] = (code, bind)
                checks.append(code)
                if spec.get("reference") and mutating_port(graph, api):
                    table = sql_ident(spec["reference"].lower())
                    lookup = f'SELECT 1 FROM {table} WHERE id=?'
                    if partial or spec["optional"]:
                        checks.append(f'if let Some(ref parent_id) = v_{fname} {{'
                                      + _check_relation_rs(lookup, "parent_id") + '}')
                    else:
                        checks.append(_check_relation_rs(lookup, f'v_{fname}'))
            parts = ", ".join(_pub_part(f, ent["fields"][f])
                              for f in ent["public_fields"])
            if method == "POST":
                for idx, (fname, spec) in enumerate(
                        ent["fields"].items(), start=1):
                    if fname == "id":
                        binds.append(
                            f'{{let c=CString::new(id.as_str())'
                            f'.unwrap_or_default();'
                            f'sqlite3_bind_text(stmt,{idx},c.as_ptr(),-1,'
                            f'TRANSIENT);}}')
                    else:
                        binds.append(_bind_code(
                            fname, spec, field_codes[fname][1], idx))
                write_sql = insert_sql(ent)
                pre = 'let id = uuid();'
                status = 201
                created_expr = ('format!("{{{}}}", [' + parts
                                + '].join(","))')
                write_js = f"""
            let stmt = prepare({rust_str(write_sql)});
            unsafe {{
                {"".join(binds)}
                let rc = sqlite3_step(stmt);
                sqlite3_finalize(stmt);
                if rc != 101 {{
                    let code = if rc == 19 {{ 409 }} else {{ 500 }};
                    return respond(&mut stream, code, "application/json", r#"{{"error":"database write rejected"}}"#);
                }}
            }}"""
            else:  # PUT replaces public fields, PATCH only updates supplied keys.
                exists = (f'SELECT {sql_ident("id")} FROM '
                          f'{sql_ident(ent["table"])} '
                          f'WHERE {sql_ident("id")}=?')
                pre = extract + f"""
            let stmt = prepare({rust_str(exists)});
            let found = unsafe {{
                let c = CString::new(id.as_str()).unwrap_or_default();
                sqlite3_bind_text(stmt, 1, c.as_ptr(), -1, TRANSIENT);
                let f = sqlite3_step(stmt) == 100;
                sqlite3_finalize(stmt); f
            }};
            if !found {{
                return respond(&mut stream, 404, "application/json",
                               "{{\\"error\\":\\"not found\\"}}");
            }}"""
                status = 200
                arms = []
                for fname, spec in ent["fields"].items():
                    if fname == "id":
                        continue
                    bind = field_codes[fname][1]
                    sensitive = spec["label"] in ("secret", "pii")
                    variant = {"text": "Text", "bool": "Bool", "num": "Num"}[bind]
                    var = f"v_{fname}" + (".clone()" if bind == "text" else "")
                    if partial or spec["optional"] or sensitive:
                        value = f"{var}.map(Bind::{variant}).unwrap_or(Bind::Null)"
                    else:
                        value = f"Bind::{variant}({var})"
                    add = (f'sets.push({rust_str(sql_ident(fname) + "=?")}); '
                           f'binds.push({value});')
                    if partial or sensitive:
                        add = f'if has_key(&body,{rust_str(fname)}) {{ {add} }}'
                    arms.append(add)
                where = select + f' WHERE {sql_ident("id")}=?'
                created_expr = ('row.clone()' if partial else
                                'format!("{{{}}}", [' + parts + '].join(","))')
                write_js = f"""
            let mut sets: Vec<&str> = Vec::new();
            let mut binds: Vec<Bind> = Vec::new();
            {"".join(arms)}
            if !sets.is_empty() {{
            binds.push(Bind::Text(id.clone()));
            let sql = format!("UPDATE {{}} SET {{}} WHERE {{}}=?",
                {rust_str(sql_ident(ent["table"]))}, sets.join(","),
                {rust_str(sql_ident("id"))});
            let stmt = prepare(&sql);
            bind_all(stmt, &binds);
            unsafe {{ let rc = sqlite3_step(stmt);
                sqlite3_finalize(stmt);
                if rc != 101 {{
                    let code = if rc == 19 {{ 409 }} else {{ 500 }};
                    return respond(&mut stream, code, "application/json", r#"{{"error":"database write rejected"}}"#);
                }} }}
            }}"""
                if partial:
                    write_js += f"""
            let stmt = prepare({rust_str(where)});
            unsafe {{
                let c = CString::new(id.as_str()).unwrap_or_default();
                sqlite3_bind_text(stmt, 1, c.as_ptr(), -1, TRANSIENT);
            }}
            let mut row = String::new();
            unsafe {{
                if sqlite3_step(stmt) == 100 {{
                    row = String::from("{{");
                    {_row_builder(ent)}
                    row.push('}}');
                }}
                sqlite3_finalize(stmt);
            }}"""
            if port is None:
                port_call, final_expr = "", "created"
            else:
                if partial:
                    public_rs = ", ".join(
                        rust_str(f) for f in ent["public_fields"]
                        if f != "id")
                    proj = f"""
            let mut created = format!("{{\\"id\\":\\"{{}}\\"", esc(&id));
            if let Some(fields) = parse_fields(&body) {{
                for (k, v) in fields {{
                    if [{public_rs}].contains(&k.as_str()) {{
                        created.push_str(&format!(",\\"{{}}\\":{{}}",
                            esc(&k), v));
                    }}
                }}
            }}
            created.push('}}');"""
                    port_call = proj + _port_rs(port, "Some(&created)")
                else:
                    port_call = _port_rs(port, "Some(&created)")
                final_expr = ('format!("{},\\"port\\":{}}}", '
                              '&created[..created.len()-1], port_res)'
                              if not partial else
                              'format!("{},\\"port\\":{}}}", '
                              '&row[..row.len()-1], port_res)')
            # created is defined before port call (except PATCH row,
            # which only exists after the write; port uses projection)
            if partial:
                body_code = f"""
            {pre}
            {"".join(checks)}{port_call}{write_js}
            let created = {created_expr};
            return respond(&mut stream, {status}, "application/json",
                           &{final_expr});"""
            else:
                body_code = f"""
            {pre}
            {"".join(checks)}
            let created = {created_expr};{port_call}{write_js}
            return respond(&mut stream, {status}, "application/json",
                           &{final_expr});"""
            out.append(f"""
        {cond} {{{guard}{body_code}
        }}""")
    return "\n".join(out)


def _main_rs(graph: Graph, model: dict) -> str:
    migrations = []
    for api in graph.by_kind("api"):
        if mutating_port(graph, api):
            if api.props["method"] == "GET":
                raise ValueError("GET cannot invoke a mutating port")
            if not migrations:
                migrations.extend(['assert!(!db_path.is_empty() && db_path != ":memory:", "mutating ports require persistent SQLite");',
                                   f"exec({rust_str(LEDGER)});"])
    for ent in model.values():
        cols = ", ".join(f'({rust_str(f)}, {rust_str(spec["sql"])})'
                         for f, spec in ent["fields"].items())
        migrations.append(f'migrate({rust_str(ent["table"])}, &[{cols}]);')
    for create, check, message in relation_sql(model):
        migrations.append(f"require_row({rust_str(check)}, {rust_str(message)});exec({rust_str(create)});")
    if any(relation_sql(model)):
        migrations.append('require_row("SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM pragma_foreign_key_check)", "orphaned reference");')
    pages = ui_pages(graph, model)
    headers = "".join(f"{k}: {v}\\r\\n" for k,v in response_headers(pages).items())
    page_routes = []
    for route, _name, html_text in pages:
        page_routes.append(
            f'if method == "GET" && path == {rust_str(route)} '
            f'{{ return respond(&mut stream, 200, "text/html", '
            f'{rust_str(html_text)}); }}')
    first_page = pages[0][2] if pages else \
        "<!doctype html><title>Aksir</title><p>No UI node.</p>\n"
    return f"""// Generated by Aksir from graph {graph.hash} - do not edit.
// Build: rustc -O -C strip=symbols main.rs -l sqlite3 -o app
{_RUNTIME.replace("__HASH__", graph.hash).replace("__HEADERS__", headers)}{RUST_JSON_RUNTIME}{_nested_rs(graph, model)}{_auth_runtime_rs(graph)}{_PORT_RUNTIME if any(port_for(graph, a) for a in graph.by_kind("api")) else ""}
fn main() {{
    assert!(std::env::var_os("AKSIR_USERS_FILE").is_none(), "Private mode requires target ts");
    let db_path = std::env::var("AKSIR_DB").unwrap_or_else(|_| "aksir.db".into());
    let c = CString::new(db_path.as_str()).unwrap_or_default();
    unsafe {{ sqlite3_open(c.as_ptr(), &mut DB); }}
    exec("PRAGMA foreign_keys=ON;BEGIN IMMEDIATE");
    {"".join(migrations)}
    exec("COMMIT");
    let port: u16 = std::env::var("PORT").ok()
        .and_then(|p| p.parse().ok()).unwrap_or(8787);
    let listener = TcpListener::bind(("0.0.0.0", port)).unwrap();
    println!({rust_str("aksir app graph " + graph.hash)});
    for stream in listener.incoming() {{
        let mut stream = match stream {{ Ok(s) => s, Err(_) => continue }};
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 16384];
        let mut too_large = false;
        loop {{
            match stream.read(&mut chunk) {{
                Ok(0) | Err(_) => break,
                Ok(m) => {{
                    buf.extend_from_slice(&chunk[..m]);
                    let text = String::from_utf8_lossy(&buf);
                    if let Some(pos) = text.find("\\r\\n\\r\\n") {{
                        let clen: usize = text[..pos].lines()
                            .find_map(|l| l.to_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse().ok()))
                            .unwrap_or(0);
                        if clen > {BODY_LIMIT} {{ too_large = true; break; }}
                        if buf.len() >= pos + 4 + clen {{ break; }}
                    }}
                    if buf.len() > {BODY_LIMIT} + 65536 {{
                        too_large = true; break;
                    }}
                }}
            }}
        }}
        if too_large {{
            respond(&mut stream, 413, "application/json",
                    "{{\\"error\\":\\"request body too large\\"}}");
            // Drain what the client already sent (bounded) so closing
            // the socket does not RST the 413 response away.
            let _ = stream.shutdown(std::net::Shutdown::Write);
            let _ = stream.set_read_timeout(
                Some(std::time::Duration::from_secs(2)));
            let mut drained = buf.len();
            while drained < {BODY_LIMIT} * 8 {{
                match stream.read(&mut chunk) {{
                    Ok(0) | Err(_) => break,
                    Ok(m) => drained += m,
                }}
            }}
            continue;
        }}
        let text = String::from_utf8_lossy(&buf).into_owned();
        let mut parts = text.splitn(2, "\\r\\n\\r\\n");
        let head = parts.next().unwrap_or("");
        let body = parts.next().unwrap_or("").to_string();
        let mut line = head.lines().next().unwrap_or("").split_whitespace();
        let method = line.next().unwrap_or("").to_string();
        let raw_path = line.next().unwrap_or("/").to_string();
        let (path, query) = match raw_path.split_once('?') {{
            Some((p, q)) => (p.to_string(), q.to_string()),
            None => (raw_path, String::new()),
        }};
        let authorization: Option<String> = head.lines().skip(1)
            .find_map(|l| {{
                let (k, v) = l.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("authorization") {{
                    Some(v.trim().to_string())
                }} else {{ None }}
            }});
        let result = std::panic::catch_unwind(
            std::panic::AssertUnwindSafe(|| {{
        if method == "GET" && (path == "/" || path == "/index.html") {{
            return respond(&mut stream, 200, "text/html",
                           {rust_str(first_page)});
        }}
        {"".join(page_routes)}
{_handlers(graph, model)}
        respond(&mut stream, 404, "application/json",
                "{{\\"error\\":\\"not found\\"}}");
        }}));
        if result.is_err() {{
            respond(&mut stream, 500, "application/json",
                    "{{\\"error\\":\\"internal error\\"}}");
        }}
    }}
}}
"""


def build_rust(graph: Graph, out_dir: str) -> list[str]:
    reject_fn_for_target(graph, "rust")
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
