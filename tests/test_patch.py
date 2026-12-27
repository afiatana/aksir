import json
import pathlib
import unittest

from aksir.parser import parse
from aksir.patch import PatchError, apply_patch, serialize

EXAMPLES = pathlib.Path(__file__).parent.parent / "examples"


def shop():
    return parse((EXAMPLES / "shop.aks").read_text(encoding="utf-8"))


class PatchTest(unittest.TestCase):
    def test_add_search_patch_applies_and_revalidates(self):
        patch = json.loads(
            (EXAMPLES / "add-search.patch.json").read_text(encoding="utf-8"))
        new = apply_patch(shop(), patch)
        self.assertIn("api.searchProducts", new.nodes)
        self.assertEqual(parse(serialize(new)).hash, new.hash)

    def test_stale_base_rejected_atomically(self):
        patch = json.loads(
            (EXAMPLES / "add-search.patch.json").read_text(encoding="utf-8"))
        patch["base"] = "sha256:stale"
        with self.assertRaises(PatchError):
            apply_patch(shop(), patch)

    def test_patch_breaking_budget_rejected_whole(self):
        graph = shop()
        patch = {
            "base": graph.hash,
            "ops": [{"op": "add", "node": "api.heavy",
                     "line": "api heavy GET /heavy -> [Product] "
                             "cap { db.read } budget { cpu: 999ms/req }"}],
            "provenance": {"agent": "test", "intent": "break budget",
                           "tokens": 1},
        }
        with self.assertRaises(PatchError):
            apply_patch(graph, patch)
        self.assertNotIn("api.heavy", graph.nodes)

    def test_provenance_is_mandatory(self):
        graph = shop()
        with self.assertRaises(PatchError):
            apply_patch(graph, {"base": graph.hash, "ops": []})


if __name__ == "__main__":
    unittest.main()
