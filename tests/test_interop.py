import json
import pathlib
import tempfile
import unittest

from aksir.checker import check
from aksir.interop import client_ts, emit_interop, mcp_tools, openapi
from aksir.parser import parse
from aksir.patch import serialize

EXAMPLES = pathlib.Path(__file__).parent.parent / "examples"


def payments():
    return parse((EXAMPLES / "shop-payments.aks").read_text(encoding="utf-8"))


class InteropPortTest(unittest.TestCase):
    def test_port_graph_is_valid_and_round_trips(self):
        graph = payments()
        self.assertEqual(check(graph), [])
        self.assertEqual(parse(serialize(graph)).hash, graph.hash)

    def test_secret_egress_through_port_is_rejected(self):
        src = (EXAMPLES / "shop-payments.aks").read_text(encoding="utf-8")
        graph = parse(src.replace("<- Receipt", "<- Product"))
        codes = [d["code"] for d in check(graph)]
        self.assertIn("AKS-FLOW-002", codes)

    def test_port_without_net_egress_is_rejected(self):
        src = (EXAMPLES / "shop-payments.aks").read_text(encoding="utf-8")
        graph = parse(src.replace(
            "port chargePayment POST https://payments.example.com/charge "
            "<- Receipt -> Receipt cap { net.egress }",
            "port chargePayment POST https://payments.example.com/charge "
            "<- Receipt -> Receipt"))
        codes = [d["code"] for d in check(graph)]
        self.assertIn("AKS-CAP-001", codes)

    def test_composed_port_budget_is_checked(self):
        src = (EXAMPLES / "shop-payments.aks").read_text(encoding="utf-8")
        graph = parse(src.replace("cpu: 20ms/req", "cpu: 40ms/req"))
        diags = [d for d in check(graph) if d["code"] == "AKS-BUDGET-001"]
        self.assertTrue(any(d.get("path") == ["api.checkout",
                                              "port.chargePayment"]
                            for d in diags))

    def test_port_key_contract(self):
        graph = payments()
        op = openapi(graph)["paths"]["/checkout"]["post"]
        param = next(p for p in op["parameters"] if p["name"]=="Idempotency-Key")
        self.assertEqual((param["in"],param["required"]),("header",True))
        self.assertNotIn("idempotencyKey",op["requestBody"]["content"]["application/json"]["schema"]["properties"])
        for tool in mcp_tools(graph)["tools"]:
            if tool["name"] in ("checkout","chargePayment"):
                self.assertIn("idempotencyKey", tool["inputSchema"]["required"])
                self.assertIn("body",tool["inputSchema"]["properties"])
        self.assertIn("idempotencyKey: string",client_ts(graph))

    def test_interop_artifacts_exclude_secret(self):
        graph = payments()
        self.assertNotIn("cost", json.dumps(openapi(graph)))
        self.assertNotIn("cost", json.dumps(mcp_tools(graph)))
        self.assertNotIn("cost", client_ts(graph))
        tools = {t["name"] for t in mcp_tools(graph)["tools"]}
        self.assertEqual(tools, {"listProducts", "checkout", "chargePayment"})
        with tempfile.TemporaryDirectory() as tmp:
            files = emit_interop(graph, tmp)
            self.assertEqual(files, ["openapi.json", "mcp-tools.json",
                                     "client.ts"])


if __name__ == "__main__":
    unittest.main()
