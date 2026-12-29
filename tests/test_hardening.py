"""Regression tests for the v0.2.0 audit bugs.

Each test names the bug it pins: hostile bodies must not kill the
server, DELETE must not become an insert, old databases must migrate,
LLM-written paths must not inject code, budget units must convert,
typos must be errors, UI must not innerHTML data, bodies are capped,
and every UI page is generated.
"""

import json
import os
import pathlib
import shutil
import socket
import sqlite3
import subprocess
import time
import unittest

from server_support import server_dir, stop_server
import urllib.error
import urllib.request

from aksir.checker import check
from aksir.codegen import build
from aksir.parser import ParseError, parse

GRAPH = """aksir 1
app shop budget { ram: 128mb, cpu: 50ms/req }
entity Item { id: uuid, name: str(1..120), active: bool, price: money, note: str(0..50)?, cost: money secret }
api listItems GET /items -> [Item] cap { db.read } budget { cpu: 10ms/req }
api createItem POST /items <- Item -> Item auth { admin } cap { db.write } budget { cpu: 15ms/req }
ui itemsPage /items-ui list Item fields { name, active } form createItem cap { api.read, api.write }
ui secondPage /second list Item fields { name } cap { api.read }
"""

RUSTC = shutil.which("rustc") or str(
    pathlib.Path.home() / ".cargo" / "bin" / "rustc")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def request(port, method, path, raw=None):
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", data=raw, method=method,
        headers={"content-type": "application/json", "authorization": "Bearer local-test"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        with e:
            return e.code, e.read().decode()


def wait_up(port, proc):
    for _ in range(100):
        if proc.poll() is not None:
            raise AssertionError(f"server exited early: {proc.returncode}")
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=1)
            return
        except Exception:
            time.sleep(0.1)
    raise AssertionError("server did not come up")


class ParserStrictTest(unittest.TestCase):
    def reject(self, line):
        src = ("aksir 1\napp s budget { cpu: 50ms/req }\n"
               "entity P { id: uuid, name: str }\n" + line + "\n")
        with self.assertRaises(ParseError, msg=line):
            parse(src)

    def test_sql_and_object_names_are_unambiguous(self):
        for name in ("constructor", "__proto__", "prototype", "rowid", "RowID", "_rowid_", "OID"):
            with self.subTest(name=name):
                self.reject(f"entity Q {{ id: uuid, {name}: str }}")
        self.reject("entity Q { id: uuid, Price: money, price: money secret }")
        self.reject("entity Q { id: uuid, ID: str }")
        self.reject("entity _Aksir_Port_Keys { id: uuid }")
        parse("aksir 1\napp sample\nentity Q { id: uuid, rowIdValue: int, orderId: uuid }\n")

    def test_unsupported_methods_rejected_not_inserted(self):
        # Lowercase/unknown methods are parse errors; PUT/PATCH/DELETE
        # without a {id} segment are too (never generated as inserts).
        for method in ("delete", "FETCH", "OPTIONS"):
            self.reject(f"api d {method} /x/{{id}} -> P cap {{ db.write }}")
        for method in ("DELETE", "PUT", "PATCH"):
            self.reject(f"api d {method} /x -> [P] cap {{ db.write }}")

    def test_path_injection_rejected(self):
        for path in ('/x";evil()//', "/x';evil()//", "/x`${evil}`",
                     "/x;evil", "/x\\evil", "/../etc", "/x//y",
                     '/x" onmouseover="evil'):
            self.reject(f"api d GET {path} -> [P] cap {{ db.read }}")
            self.reject(f"ui page {path} list P cap {{ api.read }}")

    def test_budget_strictness(self):
        self.reject("api d GET /x -> [P] cap { db.read } "
                    "budget { cpu: fast }")
        self.reject("api d GET /x -> [P] cap { db.read } "
                    "budget { cpu: 2 }")
        self.reject("api d GET /x -> [P] cap { db.read } "
                    "budget { speed: 2ms/req }")
        self.reject("api d GET /x -> [P] cap { db.read } "
                    "budget { cpu: 2fortnights/req }")

    def test_cpu_seconds_convert_and_bust_budget(self):
        graph = parse("aksir 1\napp s budget { cpu: 50ms/req }\n"
                      "entity P { id: uuid }\n"
                      "api d GET /x -> [P] cap { db.read } "
                      "budget { cpu: 2s/req }\n")
        self.assertEqual([d["code"] for d in check(graph)],
                         ["AKS-BUDGET-001"])
        ok = parse("aksir 1\napp s budget { cpu: 50ms/req }\n"
                   "entity P { id: uuid }\n"
                   "api d GET /x -> [P] cap { db.read } "
                   "budget { cpu: 0.04s/req }\n")
        self.assertEqual(check(ok), [])

    def test_capability_typo_rejected_with_valid_list(self):
        with self.assertRaises(ParseError) as ctx:
            parse("aksir 1\napp s\nentity P { id: uuid }\n"
                  "api d GET /x -> [P] cap { db.raed }\n")
        self.assertIn("db.read", str(ctx.exception))

    def test_unknown_constructs_rejected(self):
        self.reject("widget thing")
        self.reject("api d GET /x -> [P] cap { db.read } "
                    "magic { sparkle }")
        self.reject("entity Q { id: uuid, id: uuid }")
        self.reject("entity Q { id: uuid, when: banana }")
        self.reject("api d GET /x -> [P] cap { db.read } extra")

    def test_duplicate_route_rejected_by_checker(self):
        graph = parse("aksir 1\napp s\nentity P { id: uuid }\n"
                      "api a GET /x -> [P] cap { db.read }\n"
                      "api b GET /x -> [P] cap { db.read }\n")
        self.assertIn("AKS-ROUTE-001", [d["code"] for d in check(graph)])


@unittest.skipUnless(shutil.which("node"), "node required")
class TypeScriptHardeningTest(unittest.TestCase):
    def run_server(self, tmp, graph_text=GRAPH, db_name="test.db"):
        build(parse(graph_text), tmp)
        port = free_port()
        env = {**os.environ, "AKSIR_TOKEN_ADMIN": "local-test", "PORT": str(port),
               "AKSIR_DB": str(pathlib.Path(tmp) / db_name)}
        proc = subprocess.Popen(
            ["node", "server.ts"], cwd=tmp, env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(stop_server, proc)
        wait_up(port, proc)
        return port, proc

    def test_legacy_id_index_and_headers(self):
        with server_dir(self) as tmp:
            db = pathlib.Path(tmp, "old.db")
            with sqlite3.connect(db) as conn:
                conn.execute('CREATE TABLE item(id TEXT, name TEXT)')
            conn.close()
            port, _ = self.run_server(tmp, db_name="old.db")
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/") as resp:
                self.assertIn("sha256-",resp.headers.get("Content-Security-Policy",""))
                self.assertEqual(resp.headers.get("X-Content-Type-Options"),"nosniff")
            with sqlite3.connect(db) as conn:
                plan = conn.execute("EXPLAIN QUERY PLAN SELECT name FROM item WHERE id=?", ("x",)).fetchone()
            conn.close()
            self.assertIn("SEARCH",plan[-1])

    def test_duplicate_id_migration_rolls_back(self):
        with server_dir(self) as tmp:
            db = pathlib.Path(tmp, "old.db")
            with sqlite3.connect(db) as conn:
                conn.execute('CREATE TABLE item(id TEXT)')
                conn.executemany("INSERT INTO item VALUES(?)", [("x",), ("x",)])
            conn.close()
            build(parse(GRAPH),tmp)
            result = subprocess.run(["node","server.ts"],cwd=tmp,timeout=4,
                capture_output=True,env={**os.environ,"PORT":"0","AKSIR_DB":str(db)})
            self.assertNotEqual(result.returncode,0)
            with sqlite3.connect(db) as conn:
                cols = conn.execute("pragma table_info(item)").fetchall()
            conn.close()
            self.assertEqual([c[1] for c in cols],["id"])

    def test_hostile_bodies_422_and_server_survives(self):
        with server_dir(self) as tmp:
            port, proc = self.run_server(tmp)
            for raw in (b"null", b"[1,2]", b'"text"', b"42",
                        b'{"name":"x","active":{},"price":1}',
                        b'{"name":"x","active":"yes","price":1}',
                        b'{"name":{},"active":true,"price":1}',
                        b'{"name":"x","active":true,"price":"1"}',
                        b'{"name":"x","active":true,"price":1,"evil":1}',
                        b'{"active":true,"price":1}'):
                code, _ = request(port, "POST", "/items", raw)
                self.assertEqual(code, 422, raw)
            code, body = request(
                port, "POST", "/items",
                json.dumps({"name": "<img src=x onerror=alert(1)>",
                            "active": True, "price": 5}).encode())
            self.assertEqual(code, 201)
            self.assertIs(json.loads(body)["active"], True)
            code, body = request(port, "GET", "/items")
            self.assertEqual(code, 200)
            self.assertIs(json.loads(body)["data"][0]["active"], True)
            self.assertIsNone(proc.poll())

    def test_body_size_limit_413(self):
        with server_dir(self) as tmp:
            port, proc = self.run_server(tmp)
            big = json.dumps({"name": "x" * 1_100_000, "active": True,
                              "price": 1}).encode()
            for _ in range(5):
                code, response = request(port, "POST", "/items", big)
                self.assertEqual(code, 413)
                self.assertEqual(json.loads(response)["error"], "request body too large")
            code, page = request(port, "GET", "/items")
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(page)["total"], 0)
            self.assertIsNone(proc.poll())

    def test_two_ui_pages_both_served_and_no_innerhtml(self):
        with server_dir(self) as tmp:
            port, _proc = self.run_server(tmp)
            code1, page1 = request(port, "GET", "/items-ui")
            code2, page2 = request(port, "GET", "/second")
            self.assertEqual((code1, code2), (200, 200))
            self.assertIn("itemsPage", page1)
            self.assertIn("secondPage", page2)
            for page in (page1, page2):
                self.assertNotIn("innerHTML", page)
                self.assertIn("textContent", page)
            server = pathlib.Path(tmp, "server.ts").read_text()
            self.assertNotIn("innerHTML", server)

    def test_additive_migration_old_database(self):
        with server_dir(self) as tmp:
            db = pathlib.Path(tmp) / "old.db"
            conn = sqlite3.connect(db)
            conn.execute('CREATE TABLE "item"("id" TEXT, "name" TEXT)')
            conn.execute("INSERT INTO item VALUES ('old-1', 'Legacy')")
            conn.commit()
            conn.close()
            port, _proc = self.run_server(tmp, db_name="old.db")
            code, body = request(port, "GET", "/items")
            self.assertEqual(code, 200)
            rows = json.loads(body)["data"]
            self.assertEqual(rows[0]["name"], "Legacy")
            self.assertIsNone(rows[0]["active"])
            code, _ = request(
                port, "POST", "/items",
                json.dumps({"name": "New", "active": False,
                            "price": 2}).encode())
            self.assertEqual(code, 201)


@unittest.skipUnless(pathlib.Path(RUSTC).exists() and pathlib.Path("/lib/x86_64-linux-gnu/libsqlite3.so.0").exists(),
                     "requires rustc and the Linux x86-64 SQLite linker target")
class RustHardeningTest(unittest.TestCase):
    def test_rust_target_hostile_bodies_migration_pages(self):
        from aksir.codegen_rust import build_rust
        with server_dir(self) as tmp:
            build_rust(parse(GRAPH), tmp)
            subprocess.run(
                [RUSTC, "-O", "main.rs",
                 "-C", "link-arg=/lib/x86_64-linux-gnu/libsqlite3.so.0",
                 "-o", "app"], cwd=tmp, check=True,
                capture_output=True, text=True)
            db = pathlib.Path(tmp) / "old.db"
            conn = sqlite3.connect(db)
            conn.execute('CREATE TABLE "item"("id" TEXT, "name" TEXT)')
            conn.execute("INSERT INTO item VALUES ('old-1', 'Legacy')")
            conn.commit()
            conn.close()
            port = free_port()
            env = {**os.environ, "AKSIR_TOKEN_ADMIN": "local-test", "PORT": str(port), "AKSIR_DB": str(db)}
            proc = subprocess.Popen(
                ["./app"], cwd=tmp, env=env,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.addCleanup(stop_server, proc)
            wait_up(port, proc)
            for raw in (b"null",
                        b'{"name":"x","active":{},"price":1}',
                        b'{"name":"x","active":true,"price":1,"evil":1}'):
                code, _ = request(port, "POST", "/items", raw)
                self.assertEqual(code, 422, raw)
            code, body = request(port, "GET", "/items")
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(body)["data"][0]["name"], "Legacy")
            code, body = request(
                port, "POST", "/items",
                json.dumps({"name": "New", "active": True,
                            "price": 2}).encode())
            self.assertEqual(code, 201)
            self.assertIs(json.loads(body)["active"], True)
            big = json.dumps({"name": "x" * 1_100_000, "active": True,
                              "price": 1}).encode()
            code, _ = request(port, "POST", "/items", big)
            self.assertEqual(code, 413)
            for path, marker in (("/items-ui", "itemsPage"),
                                 ("/second", "secondPage")):
                code, page = request(port, "GET", path)
                self.assertEqual(code, 200)
                self.assertIn(marker, page)
                self.assertNotIn("innerHTML", page)
            self.assertIsNone(proc.poll())


@unittest.skipUnless(pathlib.Path(RUSTC).exists() and shutil.which("node"),
                     "rustc+node required")
class WasmHardeningTest(unittest.TestCase):
    def test_wasm_target_hostile_bodies_and_pages(self):
        from aksir.codegen_wasm import build_wasm
        with server_dir(self) as tmp:
            build_wasm(parse(GRAPH.replace(", cost: money secret", "")), tmp)
            proc_build = subprocess.run(
                [RUSTC, "--target", "wasm32-unknown-unknown", "-O",
                 "-C", "panic=abort", "-C", "strip=symbols",
                 "--crate-type", "cdylib", "main.rs", "-o", "app.wasm"],
                cwd=tmp, capture_output=True, text=True)
            if proc_build.returncode != 0 and "target may not be installed" in proc_build.stderr:
                self.skipTest("wasm32 target not installed: "
                              + proc_build.stderr[-200:])
            self.assertEqual(proc_build.returncode, 0, proc_build.stderr)
            port = free_port()
            env = {**os.environ, "AKSIR_TOKEN_ADMIN": "local-test", "PORT": str(port)}
            proc = subprocess.Popen(
                ["node", "host.mjs"], cwd=tmp, env=env,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.addCleanup(stop_server, proc)
            wait_up(port, proc)
            for raw in (b"null",
                        b'{"name":"x","active":{},"price":1}',
                        b'{"name":"x","active":true,"price":1,"evil":1}'):
                code, _ = request(port, "POST", "/items", raw)
                self.assertEqual(code, 422, raw)
            code, body = request(
                port, "POST", "/items",
                json.dumps({"name": "New", "active": True,
                            "price": 2}).encode())
            self.assertEqual(code, 201)
            self.assertIs(json.loads(body)["active"], True)
            big = json.dumps({"name": "x" * 1_100_000, "active": True,
                              "price": 1}).encode()
            code, _ = request(port, "POST", "/items", big)
            self.assertEqual(code, 413)
            for path, marker in (("/items-ui", "itemsPage"),
                                 ("/second", "secondPage")):
                code, page = request(port, "GET", path)
                self.assertEqual(code, 200)
                self.assertIn(marker, page)
            self.assertIsNone(proc.poll())


if __name__ == "__main__":
    unittest.main()
