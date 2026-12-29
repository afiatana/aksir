"""CRUD basics: {id} path params, PUT/PATCH/DELETE, pagination.

List responses are an envelope {data,total,limit,offset} on every
target; DELETE answers {deleted:true}; missing rows 404; invalid
ids/pagination/patch bodies 422; secret fields are updatable but
never returned; auth applies to writes exactly like POST.
"""

import hashlib
import json
import os
import pathlib
import shutil
import socket
import sqlite3
from contextlib import closing
import subprocess
import time
import unittest

from server_support import server_dir, stop_server
import urllib.error
import urllib.request

from aksir.checker import check
from aksir.codegen import build
from aksir.interop import client_ts, mcp_tools, openapi
from aksir.parser import ParseError, parse
from aksir.patch import serialize

EXAMPLE = pathlib.Path(__file__).parent.parent / "examples" / "shop-crud.aks"
GRAPH = EXAMPLE.read_text(encoding="utf-8").replace("cost: money secret", "cost: money secret, owner: str pii, memo: str?")
TOKENS = {"AKSIR_TOKEN_ADMIN": "admin-secret"}
RUSTC = shutil.which("rustc") or str(
    pathlib.Path.home() / ".cargo" / "bin" / "rustc")
MISSING = "00000000-0000-4000-8000-000000000000"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def request(port, method, path, body=None, token="admin-secret"):
    headers = {"content-type": "application/json"}
    if token is not None:
        headers["authorization"] = f"Bearer {token}"
    raw = json.dumps(body).encode() if body is not None else None
    if method in ("PUT", "PATCH", "POST") and raw is None:
        raw = b"{}"
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", data=raw, method=method,
        headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        with e:
            return e.code, json.loads(e.read() or b"{}")


def wait_up(port, proc, path="/products"):
    for _ in range(100):
        if proc.poll() is not None:
            raise AssertionError(f"server exited early: {proc.returncode}")
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}{path}",
                                   timeout=1)
            return
        except Exception:
            time.sleep(0.1)
    raise AssertionError("server did not come up")


def verify_storage(test, port, tmp):
    """Read SQLite itself because the HTTP projection hides sensitive columns."""
    code, item = request(port, "POST", "/products",
                         {"name":"A", "price":10, "active":True, "cost":7, "owner":"Ada", "memo":"old"})
    test.assertEqual(code, 201, item)
    pid = item["id"]
    base = {"name":"B", "price":12, "active":False}
    with closing(sqlite3.connect(pathlib.Path(tmp) / "test.db")) as db:
        def update(method, fields, expected):
            code, result = request(port, method, "/products/" + pid, fields)
            test.assertEqual(code, 200, result)
            test.assertNotIn("cost", result)
            test.assertNotIn("owner", result)
            row = db.execute('SELECT name,price,cost,owner,memo FROM product WHERE id=?', (pid,)).fetchone()
            test.assertEqual(row, expected)
        db.execute("CREATE TRIGGER no_private_update BEFORE UPDATE OF cost,owner ON product "
                   "BEGIN SELECT RAISE(ABORT,'omitted column in SET'); END")
        update("PATCH", {"price":11}, ("A",11,7,"Ada","old"))
        update("PUT", base, ("B",12,7,"Ada",None))
        db.execute("DROP TRIGGER no_private_update")
        update("PUT", {**base,"cost":0}, ("B",12,0,"Ada",None))
        update("PATCH", {"owner":"Kim"}, ("B",12,0,"Kim",None))
        update("PUT", {**base,"owner":None}, ("B",12,0,None,None))
        update("PATCH", {"cost":None}, ("B",12,None,None,None))
    test.assertEqual(request(port, "DELETE", "/products/"+pid)[0], 200)


def crud_flow(test, port, sensitive=True):
    """create -> get -> patch -> put -> delete -> 404, all targets."""
    code, created = request(port, "POST", "/products",
                            {"name": "Kopi", "price": 15000,
                             **({"cost":9000} if sensitive else {}), "active": True})
    test.assertEqual(code, 201, created)
    test.assertNotIn("cost", created)
    pid = created["id"]
    code, got = request(port, "GET", f"/products/{pid}", token=None)
    test.assertEqual((code, got["name"]), (200, "Kopi"))
    code, patched = request(port, "PATCH", f"/products/{pid}",
                            {"price": 16000, **({"cost":9500} if sensitive else {})})
    test.assertEqual((code, patched["price"], patched["name"]),
                     (200, 16000, "Kopi"))
    test.assertNotIn("cost", patched)
    code, _ = request(port, "PATCH", f"/products/{pid}",
                      {"unknown": 1})
    test.assertEqual(code, 422)
    code, _ = request(port, "PATCH", f"/products/{pid}", {})
    test.assertEqual(code, 422)  # empty patch
    code, _ = request(port, "PATCH", f"/products/{pid}", {"price": None})
    test.assertEqual(code, 422)  # a present required field cannot be null
    code, put = request(port, "PUT", f"/products/{pid}",
                        {"name": "Teh", "price": 8000, "active": False})
    test.assertEqual((code, put["name"], put["active"]),
                     (200, "Teh", False))
    test.assertNotIn("cost", put)
    code, _ = request(port, "PUT", f"/products/{pid}",
                      {"name": "Teh"})  # missing required fields
    test.assertEqual(code, 422)
    code, _ = request(port, "GET", f"/products/{MISSING}", token=None)
    test.assertEqual(code, 404)
    code, _ = request(port, "GET", "/products/not-a-uuid", token=None)
    test.assertEqual(code, 422)
    code, _ = request(port, "DELETE", f"/products/{pid}", token=None)
    test.assertEqual(code, 401)  # auth on DELETE
    code, deleted = request(port, "DELETE", f"/products/{pid}")
    test.assertEqual((code, deleted), (200, {"deleted": True}))
    code, _ = request(port, "GET", f"/products/{pid}", token=None)
    test.assertEqual(code, 404)
    code, _ = request(port, "DELETE", f"/products/{pid}")
    test.assertEqual(code, 404)  # delete missing
    return pid


def pagination_flow(test, port):
    for i in range(3):
        code, _ = request(port, "POST", "/products",
                          {"name": f"P{i}", "price": i, "active": True})
        test.assertEqual(code, 201)
    code, page = request(port, "GET", "/products", token=None)
    test.assertEqual(code, 200)
    test.assertEqual((page["total"], page["limit"], page["offset"],
                      len(page["data"])), (3, 50, 0, 3))
    code, page = request(port, "GET", "/products?limit=2&offset=2",
                         token=None)
    test.assertEqual((page["total"], len(page["data"])), (3, 1))
    code, page = request(port, "GET", "/products?limit=9999", token=None)
    test.assertEqual(page["limit"], 500)  # clamped, documented
    for query, count in (("p2", 1), ("P", 3), ("%25", 0), ("unknown", 0)):
        code, page = request(port, "GET", "/products?q="+query+"&limit=1", token=None)
        test.assertEqual((code, page["total"], len(page["data"])), (200, count, min(count, 1)))
    for bad in ("limit=abc", "limit=0", "limit=-1", "offset=-1",
                "offset=1.5"):
        code, _ = request(port, "GET", f"/products?{bad}", token=None)
        test.assertEqual(code, 422, bad)


class ParserCheckerCrudTest(unittest.TestCase):
    def test_example_checks_clean_and_round_trips(self):
        graph = parse(GRAPH)
        self.assertEqual(check(graph), [])
        self.assertEqual(parse(serialize(graph)).hash, graph.hash)

    def test_bad_shapes_rejected(self):
        def reject(line):
            src = ("aksir 1\napp s\nentity P { id: uuid, name: str }\n"
                   + line + "\n")
            with self.assertRaises(ParseError, msg=line):
                parse(src)
        reject("api d DELETE /p cap { db.write }")
        reject("api u PUT /p <- P -> P cap { db.write }")
        reject("api c POST /p/{id} <- P -> P cap { db.write }")
        reject("api g GET /p/{slug} -> P cap { db.read }")
        reject("api g GET /p/{id}/{id} -> P cap { db.read }")
        reject("api g GET /p/x{id} -> P cap { db.read }")
        reject("api g GET /p/${id} -> P cap { db.read }")

    def test_checker_shape_and_caps(self):
        graph = parse(GRAPH)
        graph.nodes["api.deleteProduct"].props["cap"] = ["db.read"]
        graph.nodes["api.getProduct"].props["output"] = "[Product]"
        codes = [d["code"] for d in check(graph)]
        self.assertIn("AKS-CAP-001", codes)      # DELETE needs db.write
        self.assertIn("AKS-METHOD-002", codes)   # GET single -> [Entity]

    def test_interop_crud(self):
        graph = parse(GRAPH)
        doc = openapi(graph)
        get_one = doc["paths"]["/products/{id}"]["get"]
        self.assertEqual(get_one["parameters"][0]["name"], "id")
        self.assertIn("404", get_one["responses"])
        self.assertIn("delete", doc["paths"]["/products/{id}"])
        list_params = {p["name"] for p in
                       doc["paths"]["/products"]["get"]["parameters"]}
        self.assertEqual(list_params, {"limit", "offset", "q"})
        tools = {t["name"]: t for t in mcp_tools(graph)["tools"]}
        self.assertIn("id", tools["deleteProduct"]["inputSchema"]
                      ["properties"])
        self.assertIn("limit", tools["listProducts"]["inputSchema"]
                      ["properties"])
        client = client_ts(graph)
        self.assertIn("getProduct(id: string", client)
        self.assertIn("deleteProduct(id: string", client)
        self.assertIn("Page<Product>", client)
        self.assertIn("encodeURIComponent(id)", client)


@unittest.skipUnless(shutil.which("node"), "node required")
class TypeScriptCrudTest(unittest.TestCase):
    def run_server(self, tmp):
        build(parse(GRAPH), tmp)
        port = free_port()
        env = {k: v for k, v in os.environ.items()
               if not k.startswith("AKSIR_TOKEN_")}
        env.update({"PORT": str(port),
                    "AKSIR_DB": str(pathlib.Path(tmp) / "test.db"),
                    **TOKENS})
        proc = subprocess.Popen(
            ["node", "server.ts"], cwd=tmp, env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(stop_server, proc)
        wait_up(port, proc)
        return port

    def test_personal_databases_are_isolated(self):
        with server_dir(self) as tmp:
            private = GRAPH.replace("-> [Product] cap", "-> [Product] auth { any } cap").replace(
                "-> Product cap", "-> Product auth { any } cap")
            build(parse(private), tmp)
            users = [{"id": name, "role": "admin", "expires": expiry,
                      "tokenSha256": hashlib.sha256(name.encode()).hexdigest()}
                     for name, expiry in (("alice",4102444800), ("bob",4102444800), ("old",1))]
            config = pathlib.Path(tmp)/"users.json"
            config.write_text(json.dumps(users))
            port = free_port()
            proc = subprocess.Popen(["node","server.ts"], cwd=tmp, stdout=subprocess.DEVNULL,
                env={**os.environ, "PORT":str(port), "AKSIR_USERS_FILE":str(config), **TOKENS})
            self.addCleanup(stop_server,proc)
            wait_up(port,proc,path="/")
            code, row = request(port,"POST","/products",{"name":"Private","price":1,"active":True},"alice")
            self.assertEqual(code,201)
            self.assertEqual(request(port,"GET","/products",token="alice")[1]["total"],1)
            self.assertEqual(request(port,"GET","/products",token="bob")[1]["total"],0)
            for method in ("GET","DELETE"):
                self.assertEqual(request(port,method,"/products/"+row["id"],token="bob")[0],404)
            for token in ("old", "admin-secret", None):
                self.assertEqual(request(port,"GET","/products",token=token)[0],401)

    def test_put_patch_database(self):
        with server_dir(self) as tmp:
            verify_storage(self, self.run_server(tmp), tmp)

    def test_crud_flow(self):
        with server_dir(self) as tmp:
            crud_flow(self, self.run_server(tmp))

    def test_pagination(self):
        with server_dir(self) as tmp:
            pagination_flow(self, self.run_server(tmp))


@unittest.skipUnless(pathlib.Path(RUSTC).exists() and pathlib.Path("/lib/x86_64-linux-gnu/libsqlite3.so.0").exists(),
                     "requires rustc and the Linux x86-64 SQLite linker target")
class RustCrudTest(unittest.TestCase):
    def test_crud_and_pagination(self):
        from aksir.codegen_rust import build_rust
        with server_dir(self) as tmp:
            build_rust(parse(GRAPH), tmp)
            proc_build = subprocess.run(
                [RUSTC, "-O", "main.rs", "-C",
                 "link-arg=/lib/x86_64-linux-gnu/libsqlite3.so.0",
                 "-o", "app"], cwd=tmp, capture_output=True, text=True)
            self.assertEqual(proc_build.returncode, 0, proc_build.stderr)
            port = free_port()
            env = {**os.environ, "PORT": str(port),
                   "AKSIR_DB": str(pathlib.Path(tmp) / "test.db"),
                   **TOKENS}
            proc = subprocess.Popen([str(pathlib.Path(tmp) / "app")],
                                    cwd=tmp, env=env,
                                    stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL)
            self.addCleanup(stop_server, proc)
            wait_up(port, proc)
            verify_storage(self, port, tmp)
            crud_flow(self, port)
            pagination_flow(self, port)


@unittest.skipUnless(pathlib.Path(RUSTC).exists() and shutil.which("node"),
                     "rustc+node required")
class WasmCrudTest(unittest.TestCase):
    def test_crud_and_pagination(self):
        from aksir.codegen_wasm import build_wasm
        with server_dir(self) as tmp:
            build_wasm(parse(GRAPH.replace(", cost: money secret, owner: str pii", "")), tmp)
            proc_build = subprocess.run(
                [RUSTC, "--target", "wasm32-unknown-unknown", "-O",
                 "-C", "strip=symbols", "--crate-type", "cdylib",
                 "main.rs", "-o", "app.wasm"],
                cwd=tmp, capture_output=True, text=True)
            if proc_build.returncode != 0 and "target may not be installed" in proc_build.stderr:
                self.skipTest("wasm32 target not installed: "
                              + proc_build.stderr[:200])
            self.assertEqual(proc_build.returncode, 0, proc_build.stderr)
            port = free_port()
            env = {**os.environ, "PORT": str(port), **TOKENS}
            proc = subprocess.Popen(["node", "host.mjs"], cwd=tmp,
                                    env=env, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL)
            self.addCleanup(stop_server, proc)
            wait_up(port, proc)
            crud_flow(self, port, sensitive=False)
            pagination_flow(self, port)


if __name__ == "__main__":
    unittest.main()
