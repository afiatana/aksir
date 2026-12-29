"""Auth: `auth { role }` on api nodes, bearer tokens from env.

401 missing/invalid, 403 valid token wrong role, 503 fail-closed
when role token env is not configured, public endpoints stay public.
"""

import json
import os
import pathlib
import shutil
import socket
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

GRAPH = """aksir 1
app shop budget { ram: 128mb, cpu: 50ms/req }
entity Item { id: uuid, name: str(1..120), price: money, cost: money secret }
api listItems GET /items -> [Item] auth { any } cap { db.read } budget { cpu: 10ms/req }
api createItem POST /items <- Item -> Item auth { admin, editor } cap { db.write } budget { cpu: 15ms/req }
api stats GET /stats -> [Item] auth { viewer } cap { db.read } budget { cpu: 10ms/req }
api publicItems GET /public -> [Item] cap { db.read } budget { cpu: 10ms/req }
ui itemsPage /items-ui list Item fields { name, price } form createItem cap { api.read, api.write }
"""

TOKENS = {"AKSIR_TOKEN_ADMIN": "admin-secret",
          "AKSIR_TOKEN_EDITOR": "editor-secret",
          "AKSIR_TOKEN_VIEWER": "viewer-secret"}

RUSTC = shutil.which("rustc") or str(
    pathlib.Path.home() / ".cargo" / "bin" / "rustc")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def request(port, method, path, raw=None, token=None):
    headers = {"content-type": "application/json"}
    if token is not None:
        headers["authorization"] = f"Bearer {token}"
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", data=raw, method=method,
        headers=headers)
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
            urllib.request.urlopen(f"http://127.0.0.1:{port}/public",
                                   timeout=1)
            return
        except Exception:
            time.sleep(0.1)
    raise AssertionError("server did not come up")


class ParserAuthTest(unittest.TestCase):
    def reject(self, line):
        src = ("aksir 1\napp s budget { cpu: 50ms/req }\n"
               "entity P { id: uuid, name: str }\n" + line + "\n")
        with self.assertRaises(ParseError, msg=line):
            parse(src)

    def test_write_access_declaration(self):
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            path = "/p" if method == "POST" else "/p/{id}"
            inp = "" if method == "DELETE" else " <- P"
            line = f"api save {method} {path}{inp} -> P"
            def graph(access="", field=""):
                return parse("aksir 1\napp sample\nentity P { id: uuid, name: str" + field +
                             " }\n" + line + access + " cap { db.write }\n")
            with self.subTest(method=method):
                self.assertIn("AKS-AUTH-003", [d["code"] for d in check(graph())])
                public = graph(" public")
                self.assertEqual(check(public), [])
                self.assertEqual(parse(serialize(public)).hash, public.hash)
                self.assertNotEqual(public.hash, graph().hash)
                self.assertIn("AKS-AUTH-003", [d["code"] for d in check(graph(" public auth { admin }"))])
                for label in ("secret", "pii"):
                    field = ", privateData: str " + label
                    self.assertEqual(check(graph(" auth { admin }", field)), [])
                    for access in ("", " public"):
                        self.assertIn("AKS-AUTH-004", [d["code"] for d in check(graph(access, field))])

    def test_sensitive_delete_is_refused_before_codegen(self):
        for label in ("secret", "pii"):
            src = ("aksir 1\napp sample\nentity P { id: uuid, data: str " + label +
                   " }\napi remove DELETE /p/{id} -> P public cap { db.write }\n")
            with self.subTest(label=label), server_dir(self) as tmp:
                graph = parse(src)
                self.assertEqual([d["code"] for d in check(graph)], ["AKS-AUTH-004"])
                with self.assertRaisesRegex(ValueError, "AKS-AUTH-004"):
                    build(graph, tmp)
                self.assertFalse(list(pathlib.Path(tmp).iterdir()))
                self.assertEqual(check(parse(src.replace("public", "auth { admin }"))), [])

    def test_auth_accepted_and_round_trips(self):
        graph = parse(GRAPH)
        self.assertEqual(check(graph), [])
        self.assertEqual(graph.nodes["api.createItem"].props["auth"],
                         ["admin", "editor"])
        self.assertNotIn("auth", graph.nodes["api.publicItems"].props)
        self.assertEqual(parse(serialize(graph)).hash, graph.hash)

    def test_auth_rejected_off_api(self):
        self.reject("ui p /p list P auth { admin } cap { api.read }")
        self.reject("entity Q { id: uuid } auth { admin }")
        self.reject("port pay POST https://x.example.com/c auth { admin } "
                    "cap { net.egress }")

    def test_bad_roles_rejected(self):
        for auth in ("Admin", "1admin", "admin, admin", "any, admin",
                     "", "admin,,editor", "ad min"):
            self.reject(f"api a GET /a -> [P] auth {{ {auth} }} "
                        f"cap {{ db.read }}")

    def test_checker_rejects_programmatic_auth(self):
        graph = parse(GRAPH)
        graph.nodes["ui.itemsPage"].props["auth"] = ["admin"]
        graph.nodes["api.stats"].props["auth"] = ["any", "viewer"]
        codes = [d["code"] for d in check(graph)]
        self.assertEqual(codes.count("AKS-AUTH-001"), 2)

    def test_example_checks_clean(self):
        example = (pathlib.Path(__file__).parent.parent
                   / "examples" / "shop-auth.aks")
        graph = parse(example.read_text(encoding="utf-8"))
        self.assertEqual(check(graph), [])


class InteropAuthTest(unittest.TestCase):
    def test_openapi_mcp_client_carry_auth(self):
        graph = parse(GRAPH)
        doc = openapi(graph)
        self.assertEqual(
            doc["components"]["securitySchemes"]["bearerAuth"]["scheme"],
            "bearer")
        post = doc["paths"]["/items"]["post"]
        self.assertEqual(post["security"], [{"bearerAuth": []}])
        self.assertEqual(post["x-aksir-auth"], ["admin", "editor"])
        self.assertIn("401", post["responses"])
        self.assertNotIn("security", doc["paths"]["/public"]["get"])
        tools = {t["name"]: t for t in mcp_tools(graph)["tools"]}
        self.assertEqual(tools["createItem"]["x-aksir-auth"],
                         ["admin", "editor"])
        self.assertNotIn("x-aksir-auth", tools["publicItems"])
        client = client_ts(graph)
        self.assertIn("opts?: AksirOptions", client)
        self.assertIn("authorization", client)
        self.assertIn("AKSIR_TOKEN", client)


@unittest.skipUnless(shutil.which("node"), "node required")
class TypeScriptAuthTest(unittest.TestCase):
    def test_explicit_public_write(self):
        source = GRAPH.replace(", cost: money secret", "").replace("auth { admin, editor }", "public")
        with server_dir(self) as tmp:
            port, _ = self.run_server(tmp, TOKENS, source)
            body = json.dumps({"name":"New", "price":2}).encode()
            self.assertEqual(request(port, "POST", "/items", body)[0], 201)
            extra = json.dumps({"name":"New", "price":2, "cost":9}).encode()
            self.assertEqual(request(port, "POST", "/items", extra)[0], 422)

    def run_server(self, tmp, tokens, source=GRAPH):
        build(parse(source), tmp)
        port = free_port()
        env = {k: v for k, v in os.environ.items()
               if not k.startswith("AKSIR_TOKEN_")}
        env.update({"PORT": str(port),
                    "AKSIR_DB": str(pathlib.Path(tmp) / "test.db"),
                    **tokens})
        proc = subprocess.Popen(
            ["node", "server.ts"], cwd=tmp, env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(stop_server, proc)
        wait_up(port, proc)
        return port, proc

    def test_status_matrix(self):
        with server_dir(self) as tmp:
            port, proc = self.run_server(tmp, TOKENS)
            body = json.dumps({"name": "New", "price": 2}).encode()
            # public stays public
            self.assertEqual(request(port, "GET", "/public")[0], 200)
            # missing / wrong token -> 401
            self.assertEqual(request(port, "GET", "/items")[0], 401)
            self.assertEqual(
                request(port, "GET", "/items", token="nope")[0], 401)
            self.assertEqual(
                request(port, "POST", "/items", body)[0], 401)
            # valid token, wrong role -> 403
            self.assertEqual(request(port, "POST", "/items", body,
                                     token="viewer-secret")[0], 403)
            # correct roles -> 201 / 200; any accepts every role token
            code, created = request(port, "POST", "/items", body,
                                    token="admin-secret")
            self.assertEqual(code, 201)
            self.assertNotIn("cost", created)
            self.assertEqual(request(port, "POST", "/items", body,
                                     token="editor-secret")[0], 201)
            self.assertEqual(request(port, "GET", "/items",
                                     token="viewer-secret")[0], 200)
            self.assertEqual(request(port, "GET", "/stats",
                                     token="viewer-secret")[0], 200)
            self.assertEqual(request(port, "GET", "/stats",
                                     token="admin-secret")[0], 403)
            # UI keeps token in memory, sends header, no innerHTML
            code, page = request(port, "GET", "/items-ui")
            self.assertEqual(code, 200)
            self.assertNotIn("sessionStorage", page)
            self.assertIn("authorization", page)
            self.assertNotIn("innerHTML", page)
            self.assertIsNone(proc.poll())

    def test_fail_closed_503_when_env_missing(self):
        with server_dir(self) as tmp:
            # editor token missing: createItem must not go public,
            # not even for the configured admin token
            port, _proc = self.run_server(
                tmp, {"AKSIR_TOKEN_ADMIN": "admin-secret"})
            body = json.dumps({"name": "New", "price": 2}).encode()
            self.assertEqual(request(port, "POST", "/items", body,
                                     token="admin-secret")[0], 503)
            self.assertEqual(request(port, "POST", "/items", body)[0],
                             503)
            # any-auth still works with the one configured role token
            self.assertEqual(request(port, "GET", "/items",
                                     token="admin-secret")[0], 200)
            # viewer endpoint has no configured token at all -> 503
            self.assertEqual(request(port, "GET", "/stats",
                                     token="viewer-secret")[0], 503)


@unittest.skipUnless(pathlib.Path(RUSTC).exists() and pathlib.Path("/lib/x86_64-linux-gnu/libsqlite3.so.0").exists(),
                     "requires rustc and the Linux x86-64 SQLite linker target")
class RustAuthTest(unittest.TestCase):
    def test_rust_target_auth(self):
        from aksir.codegen_rust import build_rust
        with server_dir(self) as tmp:
            build_rust(parse(GRAPH), tmp)
            subprocess.run(
                [RUSTC, "-O", "main.rs",
                 "-C", "link-arg=/lib/x86_64-linux-gnu/libsqlite3.so.0",
                 "-o", "app"], cwd=tmp, check=True,
                capture_output=True, text=True)
            port = free_port()
            env = {k: v for k, v in os.environ.items()
                   if not k.startswith("AKSIR_TOKEN_")}
            env.update({"PORT": str(port),
                        "AKSIR_DB": str(pathlib.Path(tmp) / "test.db"),
                        **TOKENS})
            proc = subprocess.Popen(
                ["./app"], cwd=tmp, env=env,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.addCleanup(stop_server, proc)
            wait_up(port, proc)
            body = json.dumps({"name": "New", "price": 2}).encode()
            self.assertEqual(request(port, "GET", "/public")[0], 200)
            self.assertEqual(request(port, "GET", "/items")[0], 401)
            self.assertEqual(request(port, "POST", "/items", body,
                                     token="viewer-secret")[0], 403)
            self.assertEqual(request(port, "POST", "/items", body,
                                     token="admin-secret")[0], 201)
            self.assertEqual(request(port, "GET", "/items",
                                     token="editor-secret")[0], 200)
            self.assertIsNone(proc.poll())


@unittest.skipUnless(pathlib.Path(RUSTC).exists() and shutil.which("node"),
                     "rustc+node required")
class WasmAuthTest(unittest.TestCase):
    def test_wasm_host_enforces_auth(self):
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
            env = {k: v for k, v in os.environ.items()
                   if not k.startswith("AKSIR_TOKEN_")}
            env.update({"PORT": str(port), **TOKENS})
            proc = subprocess.Popen(
                ["node", "host.mjs"], cwd=tmp, env=env,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.addCleanup(stop_server, proc)
            wait_up(port, proc)
            body = json.dumps({"name": "New", "price": 2}).encode()
            self.assertEqual(request(port, "GET", "/public")[0], 200)
            self.assertEqual(request(port, "GET", "/items")[0], 401)
            self.assertEqual(request(port, "POST", "/items", body,
                                     token="viewer-secret")[0], 403)
            self.assertEqual(request(port, "POST", "/items", body,
                                     token="admin-secret")[0], 201)
            self.assertIsNone(proc.poll())


if __name__ == "__main__":
    unittest.main()
