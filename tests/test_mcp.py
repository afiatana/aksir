"""MCP server: real subprocess, stdio JSON-RPC handshake + tools."""

import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SHOP = (ROOT / "examples" / "shop.aks").read_text(encoding="utf-8")
PATCH = json.loads((ROOT / "examples" / "add-search.patch.json")
                   .read_text(encoding="utf-8"))


class McpClient:
    """One `aksir mcp` subprocess, newline-delimited JSON-RPC."""

    def __init__(self):
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "aksir", "mcp"], cwd=ROOT,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True)
        self.next_id = 0

    def send_raw(self, line: str) -> dict:
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()
        return json.loads(self.proc.stdout.readline())

    def call(self, method: str, params: dict | None = None) -> dict:
        self.next_id += 1
        msg = {"jsonrpc": "2.0", "id": self.next_id, "method": method}
        if params is not None:
            msg["params"] = params
        return self.send_raw(json.dumps(msg))

    def notify(self, method: str) -> None:
        self.proc.stdin.write(json.dumps(
            {"jsonrpc": "2.0", "method": method}) + "\n")
        self.proc.stdin.flush()

    def tool(self, name: str, arguments: dict | None = None) -> dict:
        return self.call("tools/call", {"name": name,
                                        "arguments": arguments or {}})

    def close(self):
        self.proc.stdin.close()
        self.proc.wait(timeout=10)
        self.proc.stdout.close()
        self.proc.stderr.close()


class McpTest(unittest.TestCase):
    def setUp(self):
        self.client = McpClient()
        self.addCleanup(self.client.close)
        resp = self.client.call("initialize", {
            "protocolVersion": "2025-03-26", "capabilities": {},
            "clientInfo": {"name": "test", "version": "0"}})
        self.init = resp["result"]
        self.client.notify("notifications/initialized")

    def structured(self, resp: dict) -> dict:
        result = resp["result"]
        self.assertIn("structuredContent", result)
        self.assertEqual(result["content"][0]["type"], "text")
        return result["structuredContent"]

    def test_initialize_handshake_and_ping(self):
        self.assertEqual(self.init["protocolVersion"], "2025-03-26")
        self.assertEqual(self.init["serverInfo"]["name"], "aksir")
        self.assertIn("tools", self.init["capabilities"])
        self.assertEqual(self.client.call("ping")["result"], {})

    def test_tools_list_declares_schemas(self):
        tools = self.client.call("tools/list")["result"]["tools"]
        names = {t["name"] for t in tools}
        self.assertEqual(names, {"aksir_llms", "aksir_check",
                                 "aksir_budget", "aksir_patch",
                                 "aksir_explain", "aksir_build"})
        for tool in tools:
            self.assertEqual(tool["inputSchema"]["type"], "object")
            self.assertTrue(tool["description"])

    def test_llms_tool_returns_guide(self):
        resp = self.client.tool("aksir_llms")
        data = self.structured(resp)
        self.assertTrue(data["ok"])
        self.assertIn("aksir 1", data["llms_txt"])
        self.assertIn("aksir mcp", data["llms_txt"])
        self.assertEqual(resp["result"]["content"][0]["text"],
                         data["llms_txt"])
        # packaged copy must not drift from the repo-root guide
        self.assertEqual((ROOT / "aksir" / "llms.txt").read_bytes(),
                         (ROOT / "llms.txt").read_bytes())

    def test_check_valid_and_multi_error_source(self):
        data = self.structured(self.client.tool(
            "aksir_check", {"source": SHOP}))
        self.assertTrue(data["ok"])
        self.assertTrue(data["graph_hash"].startswith("sha256:93f03b7408074999d3a730bce9161ac5f01f84c840047b9b9db7d92a6b97b468"))
        self.assertEqual(data["diagnostics"], [])

        bad = ("aksir 1\n"
               "app shop budget { cpu: 50ms/req }\n"
               "entity Product { id: uuid, name: str(1..120) }\n"
               "api a GET /a -> [Product] cap { db.raed }\n"
               "api b DELETE /b cap { db.write }\n"
               "api c GET /c -> [Product] cap { db.read } "
               "budget { cpu: fast }\n")
        data = self.structured(self.client.tool(
            "aksir_check", {"source": bad}))
        self.assertFalse(data["ok"])
        self.assertIsNone(data["graph_hash"])
        self.assertEqual([d["line"] for d in data["diagnostics"]],
                         [4, 5, 6])
        for diag in data["diagnostics"]:
            self.assertEqual(diag["code"], "AKS-PARSE-001")
            self.assertTrue(diag["hint"])

    def test_budget_and_explain_tools(self):
        data = self.structured(self.client.tool(
            "aksir_budget", {"path": "examples/shop.aks"}))
        self.assertTrue(data["ok"])
        self.assertIn("app_budget", data)

        data = self.structured(self.client.tool(
            "aksir_explain", {"path": "examples/shop.aks"}))
        self.assertTrue(data["ok"])
        self.assertEqual(data["nodes"], 5)

        data = self.structured(self.client.tool(
            "aksir_explain", {"path": "examples/shop.aks",
                              "node": "api.listProducts"}))
        self.assertTrue(data["ok"])
        self.assertEqual(data["node"], "api.listProducts")
        self.assertTrue(data["hash"].startswith("sha256:"))

        resp = self.client.tool(
            "aksir_explain", {"path": "examples/shop.aks",
                              "node": "api.nope"})
        self.assertTrue(resp["result"]["isError"])
        self.assertFalse(self.structured(resp)["ok"])

    def test_patch_dry_run_then_real_apply(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = pathlib.Path(tmp) / "shop.aks"
            shutil.copy(ROOT / "examples" / "shop.aks", target)
            before = target.read_text(encoding="utf-8")

            data = self.structured(self.client.tool("aksir_patch", {
                "path": str(target), "patch": PATCH, "dry_run": True}))
            self.assertTrue(data["ok"])
            self.assertTrue(data["dry_run"])
            self.assertEqual(target.read_text(encoding="utf-8"), before)
            self.assertFalse(pathlib.Path(
                str(target) + ".provenance.jsonl").exists())

            data = self.structured(self.client.tool("aksir_patch", {
                "path": str(target), "patch": PATCH}))
            self.assertTrue(data["ok"])
            self.assertIn("searchProducts",
                          target.read_text(encoding="utf-8"))
            self.assertTrue(pathlib.Path(
                str(target) + ".provenance.jsonl").exists())

            # same patch again: base is now stale, rejected whole
            resp = self.client.tool("aksir_patch", {
                "path": str(target), "patch": PATCH})
            self.assertTrue(resp["result"]["isError"])
            self.assertIn("stale base",
                          self.structured(resp)["error"])

    def test_build_tool_and_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = str(pathlib.Path(tmp) / "dist")
            data = self.structured(self.client.tool("aksir_build", {
                "path": "examples/shop.aks", "out": out}))
            self.assertTrue(data["ok"])
            self.assertIn("server.ts", data["files"])
            self.assertTrue((pathlib.Path(out) / "server.ts").exists())

            resp = self.client.tool("aksir_build", {
                "path": "examples/shop-budget-violation.aks",
                "out": out})
            self.assertTrue(resp["result"]["isError"])
            self.assertTrue(self.structured(resp)["diagnostics"])

    def test_protocol_errors(self):
        resp = self.client.tool("aksir_nope")
        self.assertEqual(resp["error"]["code"], -32602)
        self.assertIn("unknown tool", resp["error"]["message"])

        resp = self.client.call("bogus/method")
        self.assertEqual(resp["error"]["code"], -32601)

        resp = self.client.tool("aksir_check",
                                {"source": SHOP, "path": "x.aks"})
        self.assertEqual(resp["error"]["code"], -32602)

        resp = self.client.tool("aksir_patch", {"path": "x.aks"})
        self.assertEqual(resp["error"]["code"], -32602)

        resp = self.client.send_raw("this is not json")
        self.assertEqual(resp["error"]["code"], -32700)
        self.assertIsNone(resp["id"])

        # server survives all of the above
        self.assertEqual(self.client.call("ping")["result"], {})


if __name__ == "__main__":
    unittest.main()
