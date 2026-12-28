"""Custom-logic escape hatch: fn nodes (TS target only).

Runs the generated TypeScript server with a real hand-written
handlers.ts: discount transform before write, secret never passed,
throw/invalid output -> 502 with no partial write. Parser rejects
module/export injection; checker enforces caps/budget/secret flow;
Rust/WASM builds refuse fn nodes clearly.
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
from aksir.cli import main as cli_main
from aksir.codegen import build
from aksir.codegen_rust import build_rust
from aksir.codegen_wasm import build_wasm
from aksir.explain import explain_node
from aksir.interop import mcp_tools, openapi
from aksir.parser import ParseError, parse
from aksir.patch import serialize

EXAMPLES = pathlib.Path(__file__).parent.parent / "examples"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def request(method, url, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        url, data=data, method=method,
        headers={"content-type": "application/json", "authorization": "Bearer local-test"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        with e:
            return e.code, json.loads(e.read())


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


def discount_graph():
    return parse((EXAMPLES / "shop-discount.aks").read_text(
        encoding="utf-8"))


@unittest.skipUnless(shutil.which("node"), "node required")
class FnServerTest(unittest.TestCase):
    def run_server(self, tmp, handlers=None):
        build(discount_graph(), tmp)
        if handlers is None:
            shutil.copy(EXAMPLES / "handlers.ts",
                        pathlib.Path(tmp) / "handlers.ts")
        else:
            (pathlib.Path(tmp) / "handlers.ts").write_text(handlers)
        port = free_port()
        env = {**os.environ, "AKSIR_TOKEN_ADMIN": "local-test", "PORT": str(port),
               "AKSIR_DB": str(pathlib.Path(tmp) / "test.db")}
        proc = subprocess.Popen(
            ["node", "server.ts"], cwd=tmp, env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(stop_server, proc)
        wait_up(port, proc)
        return port

    def test_discount_transforms_before_write_secret_never_passed(self):
        # handlers.ts throws if `cost` reaches it, so a 201 also
        # proves the secret was not passed to the fn.
        with server_dir(self) as tmp:
            port = self.run_server(tmp)
            code, body = request(
                "POST", f"http://127.0.0.1:{port}/products",
                {"name": "Widget", "price": 100, "cost": 40})
            self.assertEqual(code, 201)
            self.assertEqual(body["price"], 90)
            self.assertNotIn("cost", body)
            code, listing = request(
                "GET", f"http://127.0.0.1:{port}/products")
            self.assertEqual(code, 200)
            self.assertEqual(listing["total"], 1)
            self.assertEqual(listing["data"][0]["price"], 90)
            self.assertNotIn("cost", listing["data"][0])

    def test_fn_throws_502_no_partial_write(self):
        handlers = ("export async function applyDiscount() "
                    "{ throw new Error('boom'); }\n")
        with server_dir(self) as tmp:
            port = self.run_server(tmp, handlers)
            code, body = request(
                "POST", f"http://127.0.0.1:{port}/products",
                {"name": "Widget", "price": 100, "cost": 40})
            self.assertEqual(code, 502)
            self.assertIn("applyDiscount", body["error"])
            code, listing = request(
                "GET", f"http://127.0.0.1:{port}/products")
            self.assertEqual(listing["total"], 0)

    def test_fn_invalid_output_502_no_partial_write(self):
        handlers = ("export async function applyDiscount(input) "
                    "{ return { ...input, price: 'cheap' }; }\n")
        with server_dir(self) as tmp:
            port = self.run_server(tmp, handlers)
            code, body = request(
                "POST", f"http://127.0.0.1:{port}/products",
                {"name": "Widget", "price": 100, "cost": 40})
            self.assertEqual(code, 502)
            self.assertIn("invalid output", body["error"])
            code, listing = request(
                "GET", f"http://127.0.0.1:{port}/products")
            self.assertEqual(listing["total"], 0)

    def test_fn_secret_in_output_rejected(self):
        handlers = ("export async function applyDiscount(input) "
                    "{ return { ...input, cost: 1 }; }\n")
        with server_dir(self) as tmp:
            port = self.run_server(tmp, handlers)
            code, _ = request(
                "POST", f"http://127.0.0.1:{port}/products",
                {"name": "Widget", "price": 100, "cost": 40})
            self.assertEqual(code, 502)


BASE = """aksir 1
app shop budget { cpu: 50ms/req } cap { db.read, db.write, net.egress }
entity Product { id: uuid, name: str(1..120), price: money, cost: money secret }
entity ProductPublic { id: uuid, name: str(1..120), price: money }
api createProduct POST /products <- Product -> Product uses applyDiscount auth { admin } cap { db.write } budget { cpu: 15ms/req }
"""


class FnParserCheckerTest(unittest.TestCase):
    def test_example_checks_clean(self):
        self.assertEqual(check(discount_graph()), [])

    def test_parser_rejects_module_export_injection(self):
        bad = [
            "./handlers.ts#applyDiscount;evil()",
            "./handlers.ts#applyDiscount`",
            "./handlers.ts#${evil}",
            "/etc/handlers.ts#applyDiscount",
            "handlers.ts#applyDiscount",
            "../../../../etc/passwd#applyDiscount",
            "./handlers.ts#apply-discount",
            "./handlers.ts#class",
            "./han'dlers.ts#applyDiscount",
            "./handlers.py#applyDiscount",
            "./a/../handlers.ts#applyDiscount",
            "./handlers.ts",
            "https://evil.example/x.ts#applyDiscount",
        ]
        for target in bad:
            with self.subTest(target=target):
                with self.assertRaises(ParseError):
                    parse(BASE + f"fn applyDiscount {target} "
                                 f"cap {{ db.write }}\n")

    def test_parser_accepts_parent_relative_module(self):
        graph = parse(BASE + "fn applyDiscount ../lib/handlers.ts#applyDiscount "
                             "<- ProductPublic -> ProductPublic "
                             "cap { db.write }\n")
        self.assertEqual(check(graph), [])

    def test_checker_cap_subset_and_budget_composition(self):
        graph = parse(BASE + "fn applyDiscount ./handlers.ts#applyDiscount "
                             "<- ProductPublic -> ProductPublic "
                             "cap { net.egress } budget { cpu: 40ms/req }\n")
        codes = {(d["code"], d["node"]) for d in check(graph)}
        self.assertIn(("AKS-CAP-001", "api.createProduct"), codes)
        self.assertIn(("AKS-BUDGET-001", "api.createProduct"), codes)
        budget = [d for d in check(graph) if d["code"] == "AKS-BUDGET-001"]
        self.assertEqual(budget[0]["path"],
                         ["api.createProduct", "fn.applyDiscount"])

    def test_checker_secret_fn_input_rejected(self):
        graph = parse(BASE + "fn applyDiscount ./handlers.ts#applyDiscount "
                             "<- Product -> ProductPublic "
                             "cap { db.write }\n")
        codes = {d["code"] for d in check(graph)}
        self.assertIn("AKS-FLOW-003", codes)

    def test_checker_projection_type_mismatch(self):
        src = BASE.replace(
            "entity ProductPublic { id: uuid, name: str(1..120), price: money }",
            "entity ProductPublic { id: uuid, name: str(1..120), "
            "price: money, rating: int }")
        graph = parse(src + "fn applyDiscount ./handlers.ts#applyDiscount "
                            "<- ProductPublic -> ProductPublic "
                            "cap { db.write }\n")
        codes = {d["code"] for d in check(graph)}
        self.assertIn("AKS-FN-002", codes)

    def test_checker_unknown_uses_and_ambiguous(self):
        graph = parse(BASE)
        self.assertIn("AKS-REF-001", {d["code"] for d in check(graph)})
        graph = parse(BASE
                      + "port applyDiscount POST https://x.example/c "
                        "cap { net.egress }\n"
                      + "fn applyDiscount ./handlers.ts#applyDiscount "
                        "cap { db.write }\n")
        messages = " ".join(d["rule"] for d in check(graph))
        self.assertIn("ambiguous", messages)

    def test_rust_wasm_build_reject_fn_clearly(self):
        graph = discount_graph()
        with server_dir(self) as tmp:
            with self.assertRaisesRegex(ValueError, "fn.*rust|rust.*fn"):
                build_rust(graph, tmp)
            with self.assertRaisesRegex(ValueError, "fn.*wasm|wasm.*fn"):
                build_wasm(graph, tmp)

    def test_cli_rust_build_refused_exit_1(self):
        with server_dir(self) as tmp:
            code = cli_main(["build", str(EXAMPLES / "shop-discount.aks"),
                             "--target", "rust", "--out", tmp, "--json"])
            self.assertEqual(code, 1)

    def test_patch_serialize_round_trip_and_explain(self):
        graph = discount_graph()
        again = parse(serialize(graph))
        self.assertEqual(again.hash, graph.hash)
        info = explain_node(graph, "fn.applyDiscount", [])
        self.assertEqual(info["kind"], "fn")
        self.assertIn({"rel": "input", "node": "entity.ProductPublic"},
                      info["edges_out"])
        self.assertIn({"rel": "uses", "node": "api.createProduct"},
                      info["edges_in"])
        api = explain_node(graph, "api.createProduct", [])
        self.assertIn({"rel": "uses", "node": "fn.applyDiscount"},
                      api["edges_out"])

    def test_interop_metadata(self):
        graph = discount_graph()
        op = openapi(graph)["paths"]["/products"]["post"]
        self.assertEqual(op["x-aksir-uses-fn"], "fn.applyDiscount")
        self.assertEqual(op["x-aksir-fn"]["module"], "./handlers.ts")
        self.assertIn("502", op["responses"])
        tools = {t["name"]: t for t in mcp_tools(graph)["tools"]}
        self.assertEqual(tools["applyDiscount"]["x-aksir-fn"]["export"],
                         "applyDiscount")
        self.assertEqual(tools["createProduct"]["x-aksir-uses-fn"],
                         "fn.applyDiscount")


if __name__ == "__main__":
    unittest.main()
