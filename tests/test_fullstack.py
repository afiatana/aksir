import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from aksir.checker import check, budget_report
from aksir.cli import main
from aksir.codegen import build
from aksir.codegen_wasm import build_wasm
from aksir.explain import explain_node
from aksir.mcp import call_tool
from aksir.parser import parse
from aksir.patch import serialize
from aksir.simulate import simulate

EX = Path(__file__).resolve().parents[1] / "examples"
SHOP = (EX/"shop.aks").read_text()
ROBOT = (EX/"robot.aks").read_text()
DISCOUNT = (EX/"shop-discount.aks").read_text()


class Integration(unittest.TestCase):
    def cli(self, *args):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            rc = main(list(args) + ["--json"])
        return rc, json.loads(output.getvalue())

    def test_no_build_with_public_sensitive_input(self):
        from aksir.codegen_rust import build_rust
        source = SHOP.replace("auth { admin }", "public")
        with tempfile.TemporaryDirectory() as tmp:
            path, out = Path(tmp)/"bad.aks", Path(tmp)/"out"
            path.write_text(source)
            for target, emit in (("ts", build), ("rust", build_rust), ("wasm", build_wasm)):
                code, data = self.cli("build",str(path),"--target",target,"--out",str(out))
                self.assertEqual(code, 1)
                self.assertIn("AKS-AUTH-004", [d["code"] for d in data["diagnostics"]])
                with self.assertRaisesRegex(ValueError,"AKS-AUTH-004"):
                    emit(parse(source), str(out))
                self.assertFalse(out.exists())

    def test_whole_path(self):
        for ms in (14, 15, 16):
            g = parse(DISCOUNT.strip() + " budget { cpu: %dms/req }" % ms)
            ds = check(g)
            if ms <= 15:
                self.assertEqual(ds, [])
            else:
                self.assertEqual([d["path"] for d in ds],
                                 [["ui.productsPage", "api.createProduct", "fn.applyDiscount"]])
                self.assertIn("51", ds[0]["rule"])

    def test_list_path_and_unknown_cpu(self):
        g = parse(SHOP.strip() + " budget { cpu: 41ms/req }")
        self.assertIn(["ui.productsPage", "api.listProducts"], [d.get("path") for d in check(g)])
        self.assertIn("ui.productsPage", budget_report(parse(SHOP.strip() +
                      " budget { ram: 1mb }"))["budget_unknown"])

    def test_order_does_not_change_ui(self):
        lines = SHOP.splitlines()
        other = "api other GET /other -> [Product] cap { db.read }"
        pages = []
        for pair in ([other, lines[3]], [lines[3], other]):
            g = parse("\n".join(lines[:3]+pair+lines[4:]))
            self.assertEqual(check(g), [])
            with tempfile.TemporaryDirectory() as folder:
                build(g, folder)
                pages.append((Path(folder)/"index.html").read_text(encoding="utf-8"))
        self.assertEqual(*pages)

    def test_ambiguous_route_needs_binding(self):
        source = (SHOP.replace("/products list", "/catalog list").replace(" form createProduct", "")
                  + "api other GET /other -> [Product] cap { db.read }\n")
        self.assertIn("AKS-UI-001", [d["code"] for d in check(parse(source))])
        graph = parse(source.replace("list Product", "list Product via other"))
        self.assertEqual(check(graph), [])
        self.assertEqual(parse(serialize(graph)).hash, graph.hash)
        self.assertIn({"rel":"read", "node":"api.other"},
                      explain_node(graph, "ui.productsPage", [])["edges_out"])

    def test_wrong_form_and_mismatched_post_rejected(self):
        self.assertIn("AKS-UI-002", [d["code"] for d in check(parse(
            SHOP.replace("form createProduct", "form listProducts")))])
        source = SHOP.replace("<- Product", "<- Other")+"entity Other { id: uuid, label: str }\n"
        self.assertIn("AKS-METHOD-002", [d["code"] for d in check(parse(source))])

    def test_no_silent_wasm_data_loss(self):
        for label in ("secret","pii"):
            with tempfile.TemporaryDirectory() as tmp:
                path, out = Path(tmp)/"case.aks", Path(tmp)/"app"
                path.write_text(SHOP.replace("money secret","money "+label))
                rc,obj = self.cli("build",str(path),"--out",str(out),"--target","wasm")
                self.assertEqual(rc,1)
                diag = obj["diagnostics"][0]
                self.assertEqual(diag["code"],"AKS-TARGET-002")
                self.assertEqual(diag["node"],"entity.Product")
                self.assertIn("cost",diag["message"])
                self.assertIn(label,diag["message"])
                ret = call_tool("aksir_build", {"path":str(path),"target":"wasm","out":str(out)})
                self.assertEqual(ret["structuredContent"]["diagnostics"],[diag])
                self.assertFalse(out.exists())

    def test_port_refusal_before_wasm_output(self):
        path = EX/"shop-payments.aks"
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)/"app"
            with self.assertRaisesRegex(ValueError, "chargePayment"):
                build_wasm(parse(path.read_text()), str(out))
            rc, obj = self.cli("build", str(path), "--out",str(out),"--target","wasm")
            self.assertEqual(rc,1)
            self.assertEqual(obj["diagnostics"][0]["node"],"api.checkout")
            ret = call_tool("aksir_build", {"path":str(path),"target":"wasm","out":str(out)})
            self.assertTrue(ret["isError"])
            self.assertEqual(ret["structuredContent"]["diagnostics"],obj["diagnostics"])
            self.assertFalse(out.exists())

    def test_patch_keeps_repair_diagnostics(self):
        data = json.loads((EX/"add-search.patch.json").read_text())
        data["ops"][0]["line"] = data["ops"][0]["line"].replace("12ms","90ms")
        ret = call_tool("aksir_patch", {"path":str(EX/"shop.aks"),"patch":data,"dry_run":True})
        obj = ret["structuredContent"]
        self.assertIn("diagnostics",obj)
        self.assertTrue(obj["diagnostics"][0]["repair"])

    def test_robot_faults_and_all_loops(self):
        g = parse(ROBOT + ROBOT.splitlines()[-1].replace("drive","rear")+"\n")
        res = simulate(g)
        self.assertIn("loops",res)
        self.assertEqual(len(res["loops"]),2)
        fault = simulate(g, missing_at=3)
        self.assertEqual(fault["stopped_at"]["step"],3)
        self.assertEqual(fault["loops"][1]["fault_stops"],1)

    def test_robot_zero_command_and_cpu(self):
        self.assertIn("AKS-SAFE-004",[d["code"] for d in check(parse(
            ROBOT.replace("-1..1","0.1..1")))])
        self.assertIn("AKS-BUDGET-002",[d["code"] for d in check(parse(
            ROBOT.replace("limit { speed: -1..1 }", "limit { speed: -1..1 } budget { cpu: 45ms/req }")))])

    def test_cli_dry_run_shows_impact_without_writing(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)/"next.aks"
            rc, data = self.cli("patch", str(EX/"shop.aks"), str(EX/"add-search.patch.json"),
                                "--out",str(out),"--dry-run")
            self.assertEqual(rc,0)
            self.assertIn("api.searchProducts",data["impact"]["added"])
            impact = data["impact"]
            key = "api.searchProducts"
            self.assertEqual(impact["endpoints"][key], {
                "before": None, "after": {"method": "GET", "path": "/products/search"}})
            self.assertIsNone(impact["budgets"][key]["before"])
            self.assertEqual(impact["budgets"][key]["after"]["cpu"],
                             {"value": 12, "unit": "ms/req"})
            self.assertFalse(out.exists())

    def test_role_names_cannot_map_to_same_environment_variable(self):
        graph = parse(SHOP.replace("auth { admin }","auth { billing-team, billing_team }"))
        self.assertIn("AKS-AUTH-002",[d["code"] for d in check(graph)])

    def test_in_place_conflict_never_overwrites_another_patch(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"app.aks"
            path.write_text(SHOP)
            lock = Path(str(path)+".lock")
            lock.write_text("another patch in progress")
            code, result = self.cli("patch", str(path),str(EX/"add-search.patch.json"),"--out",str(path))
            self.assertEqual(code,1)
            self.assertEqual(path.read_text(),SHOP)
            self.assertTrue(lock.exists())

    def test_api_storage_requires_valid_id(self):
        for change in ("id: int, ", "id: uuid secret, ", ""):
            with self.subTest(change=change):
                diags = check(parse(SHOP.replace("id: uuid, ",change)))
                self.assertIn("AKS-STORAGE-001",[d["code"] for d in diags])

    def test_capability_ceiling_includes_device_and_ui(self):
        self.assertIn("AKS-CAP-002",[d["code"] for d in check(parse(
            ROBOT.replace("device.read, device.actuate", "device.read")))])
        graph = parse(SHOP.replace("app shop","app shop cap { db.read, db.write, api.read }"))
        self.assertIn("AKS-CAP-002",[d["code"] for d in check(graph)])

    def test_decimal_budget_at_limit(self):
        src = SHOP.replace("50ms/req", "0.3ms/req").replace("10ms/req", "0.1ms/req")
        src = src.replace("15ms/req", "0.1ms/req").strip() + " budget { cpu: 0.2ms/req }"
        self.assertEqual(check(parse(src)),[])

    def test_landing_page_stored_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            build(parse(SHOP),tmp)
            root = Path(tmp)
            page = (root/"index.html").read_text(encoding="utf-8")
            server = (root/"server.ts").read_text(encoding="utf-8")
            self.assertLess(len(server),len(page))
