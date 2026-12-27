import contextlib
import io
import json
import pathlib
import shutil
import tempfile
import unittest

from aksir.cli import main
from aksir.explain import explain_graph, explain_node, read_provenance
from aksir.parser import parse

EXAMPLES = pathlib.Path(__file__).parent.parent / "examples"


def run_cli(argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = main(argv)
    return code, out.getvalue()


class ExplainTest(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.shop = self.dir / "shop.aks"
        shutil.copy(EXAMPLES / "shop.aks", self.shop)
        self.patch = self.dir / "add-search.patch.json"
        shutil.copy(EXAMPLES / "add-search.patch.json", self.patch)

    def tearDown(self):
        shutil.rmtree(self.dir)

    def test_patch_then_explain_node_shows_provenance(self):
        out = self.dir / "shop2.aks"
        code, _ = run_cli(["patch", str(self.shop), str(self.patch),
                           "--out", str(out), "--json"])
        self.assertEqual(code, 0)
        entries = read_provenance(out)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["ops"],
                         [{"op": "add", "node": "api.searchProducts"}])
        self.assertEqual(entries[0]["provenance"]["agent"], "example")
        code, text = run_cli(["explain", str(out), "api.searchProducts",
                              "--json"])
        self.assertEqual(code, 0)
        info = json.loads(text)
        self.assertEqual(info["kind"], "api")
        self.assertEqual(info["capabilities"], ["db.read"])
        self.assertIn({"rel": "output", "node": "entity.Product"},
                      info["edges_out"])
        self.assertEqual(len(info["provenance"]), 1)
        hist = info["provenance"][0]
        self.assertEqual(hist["op"], "add")
        self.assertEqual(hist["intent"], "add product search endpoint")
        self.assertEqual(hist["result"],
                         parse(out.read_text(encoding="utf-8")).hash)

    def test_failed_patch_records_nothing(self):
        bad = json.loads(self.patch.read_text(encoding="utf-8"))
        bad["base"] = "sha256:stale"
        bad_file = self.dir / "bad.patch.json"
        bad_file.write_text(json.dumps(bad), encoding="utf-8")
        out = self.dir / "shop2.aks"
        code, _ = run_cli(["patch", str(self.shop), str(bad_file),
                           "--out", str(out), "--json"])
        self.assertEqual(code, 1)
        self.assertEqual(read_provenance(out), [])
        self.assertFalse(pathlib.Path(str(out) + ".provenance.jsonl")
                         .exists())

    def test_explain_graph_summary(self):
        graph = parse(self.shop.read_text(encoding="utf-8"))
        info = explain_graph(graph, [])
        self.assertEqual(info["nodes"], 5)
        self.assertEqual(info["nodes_by_kind"]["api"], 2)
        self.assertEqual(info["provenance"]["entries"], 0)
        self.assertIsNone(info["provenance"]["last_patch"])
        code, text = run_cli(["explain", str(self.shop), "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(text)["graph_hash"], graph.hash)

    def test_unknown_node_error_with_suggestions(self):
        code, text = run_cli(["explain", str(self.shop),
                              "api.listProduct", "--json"])
        self.assertEqual(code, 1)
        payload = json.loads(text)
        self.assertFalse(payload["ok"])
        self.assertIn("api.listProducts", payload["similar"])

    def test_explain_without_provenance_file(self):
        graph = parse(self.shop.read_text(encoding="utf-8"))
        info = explain_node(graph, "ui.productsPage", [])
        self.assertEqual(info["provenance"], [])
        self.assertIn({"rel": "lists", "node": "entity.Product"},
                      info["edges_out"])
        self.assertIn({"rel": "form", "node": "api.createProduct"},
                      info["edges_out"])
        entity = explain_node(graph, "entity.Product", [])
        self.assertIn({"rel": "output", "node": "api.listProducts"},
                      entity["edges_in"])


if __name__ == "__main__":
    unittest.main()
