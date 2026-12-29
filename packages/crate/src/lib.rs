//! Aksir Rust front-end subset: `.aks` parser, canonical graph hash, and a
//! checker subset (secret/pii fields must not reach UI bindings).
//!
//! Alpha / design phase. The reference compiler is the Python package.
//! The canonical form hashed here is line-based and is not yet byte-identical
//! to the Python reference hash; hashes are implementation-scoped until the
//! spec freezes canonical serialization.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const KINDS: [&str; 9] = [
    "app",
    "entity",
    "api",
    "ui",
    "port",
    "fn",
    "sensor",
    "actuator",
    "control-loop",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub id: String,
    pub kind: String,
    pub name: String,
    /// Whitespace-normalized source line for the node.
    pub line: String,
    /// Entity fields: name -> data label (public/internal/secret/pii).
    pub fields: BTreeMap<String, String>,
    /// UI-bound field names from `fields { ... }`.
    pub ui_fields: Vec<String>,
    /// Entity name a ui node lists, if any.
    pub lists: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Graph {
    pub nodes: BTreeMap<String, Node>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub line: usize,
    pub message: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}
impl std::error::Error for ParseError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub code: &'static str,
    pub node: String,
    pub rule: String,
    pub repair: &'static str,
}

fn normalize(line: &str) -> String {
    line.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Extract the contents of a named `{ ... }` block, e.g. `fields { a, b }`.
fn block<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let start = line.find(name)? + name.len();
    let rest = line[start..].trim_start();
    let inner = rest.strip_prefix('{')?;
    let end = inner.find('}')?;
    Some(&inner[..end])
}

fn parse_entity_fields(line: &str, lineno: usize) -> Result<BTreeMap<String, String>, ParseError> {
    let open = line.find('{').ok_or_else(|| ParseError {
        line: lineno,
        message: format!("malformed entity: {line}"),
    })?;
    let close = line.rfind('}').ok_or_else(|| ParseError {
        line: lineno,
        message: format!("malformed entity: {line}"),
    })?;
    let mut fields = BTreeMap::new();
    let mut columns = BTreeSet::new();
    for item in line[open + 1..close].split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let (name, rest) = item.split_once(':').ok_or_else(|| ParseError {
            line: lineno,
            message: format!("malformed field: {item}"),
        })?;
        let column = name.trim().to_ascii_lowercase();
        if matches!(column.as_str(), "constructor" | "__proto__" | "prototype" | "rowid" | "_rowid_" | "oid")
            || !columns.insert(column)
        {
            return Err(err(lineno, format!("reserved or duplicate field name: {name}")));
        }
        let mut parts = rest.split_whitespace();
        let _ty = parts.next().ok_or_else(|| ParseError {
            line: lineno,
            message: format!("malformed field: {item}"),
        })?;
        let label = parts.next().unwrap_or("internal");
        if !matches!(label, "public" | "internal" | "secret" | "pii") {
            return Err(ParseError {
                line: lineno,
                message: format!("unknown data label {label}"),
            });
        }
        fields.insert(name.trim().to_string(), label.to_string());
    }
    Ok(fields)
}


const CAPABILITIES: [&str; 9] = [
    "db.read", "db.write", "api.read", "api.write", "net.egress",
    "fs.read", "fs.write", "device.read", "device.actuate",
];

fn err(lineno: usize, message: String) -> ParseError {
    ParseError { line: lineno, message }
}

/// Strict vocabulary checks mirroring the Python reference parser:
/// unknown capabilities, unsupported api methods, unsafe paths, and
/// malformed budget items are errors, never silently ignored.
fn validate_line(kind: &str, line: &str, lineno: usize) -> Result<(), ParseError> {
    if let Some(auth) = block(line, "auth") {
        if kind != "api" {
            return Err(err(lineno, format!(
                "block `auth` is not allowed on a {kind} node (auth is api-only)")));
        }
        let roles: Vec<&str> = auth.split(',').map(str::trim).collect();
        if roles.iter().any(|r| r.is_empty()) {
            return Err(err(lineno, "empty item in auth block".to_string()));
        }
        for role in &roles {
            let ok = role.chars().next().is_some_and(|c| c.is_ascii_lowercase())
                && role.chars().all(|c| c.is_ascii_lowercase()
                    || c.is_ascii_digit() || c == '_' || c == '-');
            if !ok {
                return Err(err(lineno, format!(
                    "invalid auth role `{role}`: roles must match [a-z][a-z0-9_-]*")));
            }
        }
        let mut seen: Vec<&str> = Vec::new();
        for role in &roles {
            if seen.contains(role) {
                return Err(err(lineno, "duplicate auth role".to_string()));
            }
            seen.push(role);
        }
        if roles.contains(&"any") && roles.len() > 1 {
            return Err(err(lineno,
                "auth { any } must stand alone, not combine with roles".to_string()));
        }
    }
    if let Some(caps) = block(line, "cap") {
        for cap in caps.split(',').map(str::trim).filter(|c| !c.is_empty()) {
            if !CAPABILITIES.contains(&cap) {
                return Err(err(lineno, format!(
                    "unknown capability `{cap}`: valid capabilities are {}",
                    CAPABILITIES.join(", "))));
            }
        }
    }
    if let Some(budget) = block(line, "budget") {
        for item in budget.split(',').map(str::trim).filter(|i| !i.is_empty()) {
            let (key, value) = item.split_once(':').ok_or_else(|| {
                err(lineno, format!("malformed budget item `{item}`"))
            })?;
            let key = key.trim().split_whitespace().next().unwrap_or("");
            if !matches!(key, "ram" | "vram" | "cpu" | "latency" | "token" | "energy") {
                return Err(err(lineno, format!("unknown budget key `{key}`")));
            }
            let value = value.trim().trim_start_matches('$');
            let numeric: String = value.chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.').collect();
            let unit = &value[numeric.len()..];
            if numeric.parse::<f64>().is_err() || unit.is_empty() {
                return Err(err(lineno, format!(
                    "malformed budget item `{item}`: expected e.g. `cpu: 50ms/req`")));
            }
            let units: &[&str] = match key {
                "ram" | "vram" => &["kb", "mb", "gb"],
                "cpu" => &["us/req", "ms/req", "s/req"],
                "latency" => &["ms", "s"],
                "token" => &["/req"],
                _ => &["mwh", "wh"],
            };
            if !units.contains(&unit) {
                return Err(err(lineno, format!(
                    "budget {key} needs a unit ({}), got `{item}`",
                    units.join("/"))));
            }
        }
    }
    let toks: Vec<&str> = line.split_whitespace().collect();
    if kind == "api" {
        let method = toks.get(2).copied().unwrap_or("");
        if !matches!(method, "GET" | "POST" | "PUT" | "PATCH" | "DELETE") {
            return Err(err(lineno, format!(
                "unsupported api method `{method}`: implemented methods are GET, POST, PUT, PATCH, DELETE")));
        }
        let path = toks.get(3).copied().unwrap_or("");
        let params: Vec<&str> = path.split('/')
            .filter(|seg| seg.starts_with('{') && seg.ends_with('}'))
            .collect();
        if matches!(method, "PUT" | "PATCH" | "DELETE")
            && params != ["{id}"] {
            return Err(err(lineno, format!(
                "{method} api requires a {{id}} path parameter")));
        }
        if method == "POST" && !params.is_empty() {
            return Err(err(lineno,
                "POST (create) api must not have a path parameter"
                    .to_string()));
        }
        if params.iter().any(|p| *p != "{id}") {
            return Err(err(lineno,
                "unsupported path parameter: only {id} is implemented"
                    .to_string()));
        }
        validate_path(path, lineno)?;
    }
    if kind == "ui" {
        validate_path(toks.get(2).copied().unwrap_or(""), lineno)?;
    }
    if kind == "fn" {
        // fn target: ./relative/module.ts#export, plain identifier
        // export, no absolute paths or injection characters.
        let target = toks.get(2).copied().unwrap_or("");
        let (module, export) = target.split_once('#').unwrap_or(("", ""));
        let export_ok = !export.is_empty()
            && export.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && export.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        let ext_ok = [".ts", ".mts", ".js", ".mjs"]
            .iter().any(|e| module.ends_with(e));
        let segs: Vec<&str> = module.split('/').collect();
        let ups = segs.iter().take_while(|s| **s == "..").count();
        let prefix_ok = (module.starts_with("./") && !segs.contains(&".."))
            || (ups >= 1 && ups <= 3);
        let rest = if ups > 0 { &segs[ups..] } else { &segs[1.min(segs.len())..] };
        let chars_ok = module.chars().all(|c| c.is_ascii_alphanumeric()
            || "._/-".contains(c));
        if !export_ok || !ext_ok || !prefix_ok || !chars_ok
            || rest.is_empty()
            || rest.iter().any(|s| s.is_empty() || *s == "." || *s == "..") {
            return Err(err(lineno, format!(
                "unsafe fn module target `{target}`: expected ./module.ts#export")));
        }
    }
    Ok(())
}

fn validate_path(path: &str, lineno: usize) -> Result<(), ParseError> {
    let ok = path.starts_with('/')
        && path.split('/').all(|seg| seg == "{id}"
            || seg.chars().all(|c| c.is_ascii_alphanumeric()
                || "._~!$&()*+,=:@%-".contains(c)))
        && !path.contains("//")
        && !path.split('/').any(|seg| seg == "." || seg == "..");
    if ok {
        Ok(())
    } else {
        Err(err(lineno, format!("unsafe path `{path}`")))
    }
}

/// Parse `.aks` source: magic header `aksir 1`, then one node per line.
pub fn parse(source: &str) -> Result<Graph, ParseError> {
    let mut lines = source
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'));
    match lines.next() {
        Some("aksir 1") => {}
        _ => {
            return Err(ParseError {
                line: 1,
                message: "missing magic header `aksir 1`".to_string(),
            })
        }
    }
    let mut graph = Graph::default();
    let mut tables = BTreeSet::new();
    for (i, raw) in lines.enumerate() {
        let lineno = i + 2;
        let line = normalize(raw);
        let mut parts = line.split_whitespace();
        let kind = parts.next().unwrap_or("");
        if !KINDS.contains(&kind) {
            return Err(ParseError {
                line: lineno,
                message: format!("unknown node kind `{kind}`"),
            });
        }
        let name = parts.next().ok_or_else(|| ParseError {
            line: lineno,
            message: format!("{kind} node missing a name"),
        })?;
        let id = format!("{kind}.{name}");
        if graph.nodes.contains_key(&id) {
            return Err(ParseError {
                line: lineno,
                message: format!("duplicate node id {id}"),
            });
        }
        validate_line(kind, &line, lineno)?;
        let fields = if kind == "entity" {
            if name.eq_ignore_ascii_case("_aksir_port_keys") || !tables.insert(name.to_ascii_lowercase()) {
                return Err(err(lineno, format!("reserved or duplicate table name: {name}")));
            }
            parse_entity_fields(&line, lineno)?
        } else {
            BTreeMap::new()
        };
        let ui_fields = if kind == "ui" {
            block(&line, "fields")
                .map(|b| {
                    b.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let lists = if kind == "ui" {
            let toks: Vec<&str> = line.split_whitespace().collect();
            toks.iter()
                .position(|t| *t == "list")
                .and_then(|p| toks.get(p + 1))
                .map(|s| s.to_string())
        } else {
            None
        };
        graph.nodes.insert(
            id.clone(),
            Node {
                id,
                kind: kind.to_string(),
                name: name.to_string(),
                line,
                fields,
                ui_fields,
                lists,
            },
        );
    }
    Ok(graph)
}

impl Graph {
    /// Canonical form: nodes sorted by id, `id<TAB>normalized-line` per row.
    pub fn canonical(&self) -> String {
        self.nodes
            .values()
            .map(|n| format!("{}\t{}", n.id, n.line))
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn hash(&self) -> String {
        format!("sha256:{}", sha256_hex(self.canonical().as_bytes()))
    }
}

/// Checker subset: secret/pii entity fields must not be bound into a UI.
pub fn check(graph: &Graph) -> Vec<Diagnostic> {
    let mut diags = Vec::new();
    for node in graph.nodes.values().filter(|n| n.kind == "api") {
        let words: Vec<_> = node.line.split_whitespace().collect();
        let method = words.get(2).copied().unwrap_or_default();
        let auth = block(&node.line, "auth").is_some();
        // Only the marker in the API head counts, never a role or a type name.
        let head: Vec<_> = words.iter().skip(4).copied()
            .take_while(|w| !matches!(*w, "auth" | "cap" | "budget") && !w.contains('{'))
            .collect();
        let public = head.last() == Some(&"public")
            && !matches!(head.iter().rev().nth(1).copied(), Some("<-" | "->" | "uses"));
        if (auth && public) || (method != "GET" && !auth && !public) {
            diags.push(Diagnostic {
                code: "AKS-AUTH-003", node: node.id.clone(),
                rule: "ambiguous or missing API access declaration".into(),
                repair: "choose auth { admin } or explicit public for non-sensitive writes",
            });
        }
        if !auth && matches!(method, "POST" | "PUT" | "PATCH" | "DELETE")
            && head.windows(2).any(|pair| {
                matches!(pair[0], "<-" | "->") &&
                graph.nodes.get(&format!("entity.{}", pair[1])).is_some_and(|entity|
                    entity.fields.values().any(|label| label == "secret" || label == "pii"))
            }) {
            diags.push(Diagnostic {
                code: "AKS-AUTH-004", node: node.id.clone(),
                rule: "sensitive entity writes and deletes require authentication".into(),
                repair: "require auth { admin } or use an entity without sensitive fields",
            });
        }
    }
    for node in graph.nodes.values().filter(|n| n.kind == "ui") {
        let Some(entity_name) = &node.lists else {
            continue;
        };
        let Some(entity) = graph.nodes.get(&format!("entity.{entity_name}")) else {
            continue;
        };
        for field in &node.ui_fields {
            if let Some(label) = entity.fields.get(field) {
                if label == "secret" || label == "pii" {
                    diags.push(Diagnostic {
                        code: "AKS-FLOW-001",
                        node: node.id.clone(),
                        rule: format!("{label} field {entity_name}.{field} reaches the UI"),
                        repair: "remove the field from the ui binding or add a declassification policy",
                    });
                }
            }
        }
    }
    diags
}

// --- SHA-256 (FIPS 180-4), zero external crates ---------------------------

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, val) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(val);
        }
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHOP: &str = "aksir 1\n\
        app shop budget { ram: 128mb, cpu: 50ms/req }\n\
        entity Product { id: uuid, name: str(1..120), price: money, cost: money secret }\n\
        api listProducts GET /products -> [Product] cap { db.read }\n\
        ui productsPage /products list Product fields { name, price } cap { api.read }\n";

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn parses_shop_and_hash_is_stable() {
        let g = parse(SHOP).unwrap();
        assert_eq!(g.nodes.len(), 4);
        assert!(g.hash().starts_with("sha256:"));
        assert_eq!(g.hash(), parse(SHOP).unwrap().hash());
        assert!(check(&g).is_empty());
    }

    #[test]
    fn explicit_write_access() {
        let check_api = |api: &str| check(&parse(&format!("{SHOP}api save POST /p {api} cap {{ db.write }}\n")).unwrap());
        assert_eq!(check_api("<- Product -> Product")[0].code, "AKS-AUTH-003");
        assert_eq!(check_api("<- Product -> Product public")[0].code, "AKS-AUTH-004");
        assert!(check_api("<- Product -> Product auth { admin }").is_empty());
        assert!(check_api("<- Product -> Product auth { public }").is_empty());
        assert_eq!(check_api("<- Product -> Product public auth { admin }")[0].code, "AKS-AUTH-003");
    }

    #[test]
    fn sensitive_delete_needs_auth() {
        for label in ["secret", "pii"] {
            let src = format!("aksir 1\napp shop\nentity P {{ id: uuid, data: str {label} }}\n\
                               api remove DELETE /p/{{id}} -> P public cap {{ db.write }}\n");
            let issues = check(&parse(&src).unwrap());
            assert_eq!(issues.len(), 1);
            assert_eq!(issues[0].code, "AKS-AUTH-004");
            assert!(check(&parse(&src.replace("public", "auth { admin }")).unwrap()).is_empty());
        }
    }

    #[test]
    fn reject_ambiguous_storage_names() {
        for name in ["constructor", "__proto__", "prototype", "rowid", "RowID", "_rowid_", "OID", "ID"] {
            let src = format!("aksir 1\napp s\nentity Q {{ id: uuid, {name}: str }}\n");
            assert!(parse(&src).is_err(), "{name}");
        }
        assert!(parse(&format!("{SHOP}entity product {{ id: uuid }}\n")).is_err());
        assert!(parse(&format!("{SHOP}entity _Aksir_Port_Keys {{ id: uuid }}\n")).is_err());
    }

    #[test]
    fn secret_field_in_ui_is_rejected() {
        let bad = SHOP.replace("fields { name, price }", "fields { name, price, cost }");
        let diags = check(&parse(&bad).unwrap());
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, "AKS-FLOW-001");
        assert_eq!(diags[0].node, "ui.productsPage");
    }

    #[test]
    fn missing_header_is_parse_error() {
        assert!(parse("app shop\n").is_err());
    }


    #[test]
    fn strict_vocabulary_is_enforced() {
        for bad in [
            "api d DELETE /x -> [Product] cap { db.write }",
            "api d GET /x\";evil()// -> [Product] cap { db.read }",
            "api d GET /x -> [Product] cap { db.raed }",
            "api d GET /x -> [Product] cap { db.read } budget { cpu: fast }",
            "api d GET /x -> [Product] cap { db.read } budget { cpu: 2 }",
        ] {
            let src = format!("aksir 1\napp s\nentity Product {{ id: uuid }}\n{bad}\n");
            assert!(parse(&src).is_err(), "should reject: {bad}");
        }
    }

    #[test]
    fn auth_block_is_api_only_and_roles_strict() {
        let ok = "aksir 1\napp s\nentity Product { id: uuid }\n\
            api c POST /x <- Product -> Product auth { admin, shop-manager } cap { db.write }\n";
        assert!(parse(ok).is_ok());
        for bad in [
            "api c POST /x auth { Admin } cap { db.write }",
            "api c POST /x auth { any, admin } cap { db.write }",
            "api c POST /x auth { admin, admin } cap { db.write }",
            "ui p /p list Product auth { admin } cap { api.read }",
        ] {
            let src = format!("aksir 1\napp s\nentity Product {{ id: uuid }}\n{bad}\n");
            assert!(parse(&src).is_err(), "should reject: {bad}");
        }
    }

    #[test]
    fn robotics_kinds_parse() {
        let src = "aksir 1\n\
            app rover budget { ram: 32mb }\n\
            sensor lidar range_m float cap { device.read }\n\
            actuator motor speed float cap { device.actuate } limit { speed: -1..1 }\n\
            control-loop drive 20hz reads lidar writes motor safety { stop_distance_m: 0.5, max_speed: 0.8 }\n";
        assert_eq!(parse(src).unwrap().nodes.len(), 4);
    }
}
