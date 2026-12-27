"""Code generation: one graph -> backend + frontend (spec section 8).

Prototype scope: list/create APIs over entities, one UI page per ui node.
Generated code is a build artifact carrying the graph hash; secret/pii
fields are excluded from API output and UI bindings by construction.
"""

from __future__ import annotations

import json
import pathlib
import re

from .interop import emit_interop
from .parser import Graph

_SQL_TYPES = {"uuid": "TEXT", "str": "TEXT", "money": "REAL",
              "int": "INTEGER", "float": "REAL", "bool": "INTEGER",
              "decimal": "REAL", "time": "TEXT", "bytes": "BLOB"}


def _base_type(t: str) -> str:
    return re.sub(r"\(.*\)", "", t).strip("[]?")


def _str_bounds(t: str) -> tuple[int, int] | None:
    m = re.match(r"str\((\d+)\.\.(\d+)\)", t)
    return (int(m.group(1)), int(m.group(2))) if m else None


def _entity_model(graph: Graph) -> dict:
    model = {}
    for ent in graph.by_kind("entity"):
        fields = {}
        for fname, f in ent.props["fields"].items():
            fields[fname] = {
                "type": _base_type(f["type"]), "label": f["label"],
                "bounds": _str_bounds(f["type"]),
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


def port_timeout_ms(port) -> int:
    """Port latency budget (latency / latency_p95, ms) else 5000."""
    for key, item in (port.props.get("budget") or {}).items():
        if key == "latency" or key.startswith("latency_"):
            return max(1, int(item["value"]))
    return 5000


def port_env_var(port) -> str:
    return "AKSIR_PORT_" + re.sub(r"(?<!^)(?=[A-Z])", "_",
                                   port.name).upper() + "_URL"


def _validate_js(ent: dict) -> list[str]:
    """Specialized validation statements; no generic runtime model."""
    lines = []
    for fname, spec in ent["fields"].items():
        if fname == "id":
            continue
        if spec["type"] == "str":
            lo, hi = spec["bounds"] or (0, 10**9)
            lines.append(
                f'if(typeof b.{fname}!=="string"||b.{fname}.length<{lo}'
                f'||b.{fname}.length>{hi})return send(422,{{error:"{fname} '
                f'length must be {lo}..{hi}"}});')
        elif spec["type"] in ("money", "int", "float", "decimal"):
            req = "" if spec["label"] == "secret" else                 f'b.{fname}===undefined||'
            lines.append(
                f'if({req}(b.{fname}!==undefined&&typeof b.{fname}!=="number"))'
                f'return send(422,{{error:"{fname} must be a number"}});')
    return lines


def _server_ts(graph: Graph, model: dict) -> str:
    """Emit specialized handlers per route.

    Optimization (maintainer directive, 27 Dec 2026): no embedded graph
    model, no generic config/validator at runtime. Only the routes,
    columns, and checks this graph actually uses are emitted, which cuts
    artifact size and idle memory versus a generic interpreter runtime.
    """
    schema = []
    for ent in model.values():
        cols = ",".join(f'"{f}" {spec["sql"]}'
                        for f, spec in ent["fields"].items())
        schema.append(f'CREATE TABLE IF NOT EXISTS "{ent["table"]}"({cols})')
    handlers = []
    for api in graph.by_kind("api"):
        ref = (api.props.get("output") or "").strip("[]?")
        ent = model.get(ref)
        if ent is None:
            continue
        pub = ",".join(f'"{f}"' for f in ent["public_fields"])
        cond = (f'if(req.method==="{api.props["method"]}"'
                f'&&url.pathname==="{api.props["path"]}")')
        if api.props["method"] == "GET":
            q = chr(39)
            rows = ('db.prepare(' + q
                    + f'SELECT {pub} FROM "{ent["table"]}"' + q + ').all()')
            port = port_for(graph, api)
            if port is None:
                handlers.append(f'{cond}return send(200,{rows});')
            else:
                handlers.append(
                    f'{cond}{{let portRes;try{{const pr=await fetch('
                    f'process.env.{port_env_var(port)}??'
                    f'{json.dumps(port.props["url"])},'
                    f'{{method:"{port.props["method"]}",'
                    f'signal:AbortSignal.timeout({port_timeout_ms(port)})}});'
                    f'const pt=await pr.text();'
                    f'if(!pr.ok)throw new Error("port status "+pr.status);'
                    f'try{{portRes=JSON.parse(pt)}}catch{{portRes=pt}}}}'
                    f'catch(e){{return send(502,{{error:"port '
                    f'{port.name} failed"}})}}'
                    f'return send(200,{{data:{rows},port:portRes}});}}')
        else:
            all_fields = list(ent["fields"])
            cols = ",".join(f'"{f}"' for f in all_fields)
            marks = ",".join("?" * len(all_fields))
            vals = ",".join("id" if f == "id" else f"b.{f}??null"
                            for f in all_fields)
            pub_obj = ",".join(
                f"{f}:{'id' if f == 'id' else 'b.' + f}"
                for f in ent["public_fields"])
            body = "".join(_validate_js(ent))
            port = port_for(graph, api)
            port_call = ""
            created = f"{{{pub_obj}}}"
            if port is not None:
                # Call the port after validation, before the insert, so a
                # port failure (502) leaves no partial write. Body carries
                # only public fields - secret/pii never egress (checker
                # AKS-FLOW-002 plus this projection).
                created = f"{{...created,port:portRes}}"
                has_body = port.props["method"] not in ("GET", "DELETE")
                fetch_opts = (
                    f'{{method:"{port.props["method"]}",'
                    f'headers:{{"content-type":"application/json"}},'
                    + (f'body:JSON.stringify(created),' if has_body else "")
                    + f'signal:AbortSignal.timeout({port_timeout_ms(port)})}}')
                port_call = (
                    f'const created={{{pub_obj}}};let portRes;'
                    f'try{{const pr=await fetch(process.env.'
                    f'{port_env_var(port)}??{json.dumps(port.props["url"])},'
                    f'{fetch_opts});'
                    f'const pt=await pr.text();'
                    f'if(!pr.ok)throw new Error("port status "+pr.status);'
                    f'try{{portRes=JSON.parse(pt)}}catch{{portRes=pt}}}}'
                    f'catch(e){{return send(502,{{error:"port '
                    f'{port.name} failed"}})}}')
            handlers.append(
                f'{cond}{{let raw="";req.on("data",c=>raw+=c);'
                f'req.on("end",async()=>{{let b;try{{b=JSON.parse(raw||"{{}}")}}'
                f'catch{{return send(400,{{error:"invalid json"}})}}'
                f'{body}const id=randomUUID();{port_call}'
                "db.prepare('INSERT INTO \"" + ent["table"] + "\"(" + cols
                + ")VALUES(" + marks + ")').run(" + vals + ");"
                f'send(201,{created});}});return;}}')
    schema_js = ";".join("db.exec('" + stmt + "')" for stmt in schema)
    return f"""// Generated by Aksir from graph {graph.hash} - do not edit.
import {{createServer}} from "node:http";
import {{DatabaseSync}} from "node:sqlite";
import {{randomUUID}} from "node:crypto";
import {{readFileSync}} from "node:fs";
const db=new DatabaseSync(process.env.AKSIR_DB??"aksir.db");
{schema_js};
const ui=readFileSync(new URL("./index.html",import.meta.url),"utf8");
createServer(async(req,res)=>{{
const send=(code,body,type="application/json")=>{{res.writeHead(code,{{"content-type":type,"x-aksir-graph":"{graph.hash}"}});res.end(typeof body==="string"?body:JSON.stringify(body));}};
const url=new URL(req.url??"/","http://localhost");
if(url.pathname==="/"||url.pathname.endsWith(".html"))return send(200,ui,"text/html");
{chr(10).join(handlers)}
send(404,{{error:"not found"}});
}}).listen(Number(process.env.PORT??8787),()=>console.log("aksir app graph {graph.hash}"));
"""


def _index_html(graph: Graph, model: dict) -> str:
    ui = graph.by_kind("ui")[0] if graph.by_kind("ui") else None
    if ui is None:
        return "<!doctype html><title>Aksir</title><p>No UI node.</p>\n"
    ent = model[ui.props["entity"]]
    fields = [f for f in ui.props.get("fields", []) if f in ent["public_fields"]]
    form_fields = [f for f in fields if f != "id"]
    api_path = next((a.props["path"] for a in graph.by_kind("api")
                     if a.props["method"] == "GET"), "/")
    inputs = "\n".join(
        f'      <label>{f} <input name="{f}" required></label>'
        for f in form_fields)
    html = f"""<!doctype html>
<!-- Generated by Aksir from graph {graph.hash} - do not edit. -->
<html lang="en"><head><meta charset="utf-8">
<title>{ui.name}</title></head><body>
<h1>{ui.props["entity"]}</h1>
<ul id="items"></ul>
<form id="create">
{inputs}
  <button type="submit">Create</button>
</form>
<script>
const API = {json.dumps(api_path)};
const FIELDS = {json.dumps(fields)};
async function load() {{
  const rows = await (await fetch(API)).json();
  document.getElementById("items").innerHTML =
    rows.map(r => "<li>" + FIELDS.map(f => r[f]).join(" - ") + "</li>").join("");
}}
document.getElementById("create").addEventListener("submit", async (e) => {{
  e.preventDefault();
  const data = Object.fromEntries(new FormData(e.target));
  for (const k in data) if (!isNaN(Number(data[k])) && data[k] !== "") data[k] = Number(data[k]);
  await fetch(API, {{ method: "POST", headers: {{ "content-type": "application/json" }},
                      body: JSON.stringify(data) }});
  e.target.reset(); load();
}});
load();
</script></body></html>
"""
    return "\n".join(ln.strip() for ln in html.splitlines() if ln.strip()) + "\n"


def build(graph: Graph, out_dir: str) -> list[str]:
    model = _entity_model(graph)
    out = pathlib.Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    server = _server_ts(graph, model).replace("__GRAPH_HASH__", graph.hash)
    (out / "server.ts").write_text(server, encoding="utf-8")
    (out / "index.html").write_text(_index_html(graph, model), encoding="utf-8")
    (out / "graph.json").write_text(json.dumps(
        {"graph_hash": graph.hash,
         "nodes": [graph.nodes[k].canonical() for k in sorted(graph.nodes)]},
        indent=2), encoding="utf-8")
    return ["server.ts", "index.html", "graph.json"] + emit_interop(graph, out_dir)
