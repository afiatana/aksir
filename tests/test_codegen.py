import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import time
import unittest
import urllib.request

from aksir.codegen import build
from aksir.parser import parse

EXAMPLES = pathlib.Path(__file__).parent.parent / "examples"


class CodegenTest(unittest.TestCase):
    def test_build_emits_backend_frontend_and_graph(self):
        graph = parse((EXAMPLES / "shop.aks").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            files = build(graph, tmp)
            self.assertEqual(files, ["server.ts", "index.html", "graph.json",
                                     "openapi.json", "mcp-tools.json",
                                     "client.ts"])
            server = (pathlib.Path(tmp) / "server.ts").read_text()
            self.assertIn(graph.hash, server)
            ui = (pathlib.Path(tmp) / "index.html").read_text()
            self.assertNotIn("cost", ui)  # secret field never reaches UI

    @unittest.skipUnless(shutil.which("node"), "node not available")
    def test_generated_app_runs_end_to_end(self):
        graph = parse((EXAMPLES / "shop.aks").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            build(graph, tmp)
            env = {**os.environ, "AKSIR_TOKEN_ADMIN": "local-test", "PORT": "8793",
                   "AKSIR_DB": str(pathlib.Path(tmp) / "test.db")}
            proc = subprocess.Popen(
                ["node", "server.ts"], cwd=tmp, env=env,
                stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT, text=True)
            try:
                deadline = time.time() + 10
                while True:
                    try:
                        urllib.request.urlopen(
                            "http://localhost:8793/products", timeout=1)
                        break
                    except Exception:
                        if time.time() > deadline:
                            raise
                        time.sleep(0.2)
                req = urllib.request.Request(
                    "http://localhost:8793/products",
                    data=json.dumps({"name": "Kopi", "price": 15000,
                                     "cost": 9000}).encode(),
                    headers={"content-type": "application/json", "authorization": "Bearer local-test"})
                created = json.loads(urllib.request.urlopen(req).read())
                self.assertEqual(created["name"], "Kopi")
                self.assertNotIn("cost", created)  # secret excluded
                rows = json.loads(urllib.request.urlopen(
                    "http://localhost:8793/products").read())
                self.assertEqual(rows["total"], 1)
                self.assertEqual(len(rows["data"]), 1)
                ui = urllib.request.urlopen(
                    "http://localhost:8793/").read().decode()
                self.assertIn("Create", ui)
            finally:
                proc.terminate()
                proc.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()


class RustTargetTest(unittest.TestCase):
    def test_rust_target_emits_native_source(self):
        from aksir.codegen_rust import build_rust
        graph = parse((EXAMPLES / "shop.aks").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            files = build_rust(graph, tmp)
            self.assertEqual(files[:3], ["main.rs", "index.html", "graph.json"])
            main_rs = pathlib.Path(tmp, "main.rs").read_text()
            self.assertIn(graph.hash, main_rs)
            self.assertNotIn('"cost\\":', main_rs.split("INSERT")[0]
                             .split("SELECT")[-1])


class WasmTargetTest(unittest.TestCase):
    def test_wasm_target_emits_module_and_host(self):
        from aksir.codegen_wasm import build_wasm
        graph = parse((EXAMPLES / "shop-wasm.aks").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            files = build_wasm(graph, tmp)
            self.assertEqual(files[:4], ["main.rs", "host.mjs",
                                          "index.html", "graph.json"])
            self.assertIn("aksir_handle",
                          pathlib.Path(tmp, "main.rs").read_text())
            self.assertIn(graph.hash,
                          pathlib.Path(tmp, "host.mjs").read_text())
