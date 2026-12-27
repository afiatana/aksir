import pathlib
import unittest

from aksir.checker import check
from aksir.parser import ParseError, parse

EXAMPLES = pathlib.Path(__file__).parent.parent / "examples"


def codes(name: str) -> list[str]:
    graph = parse((EXAMPLES / name).read_text(encoding="utf-8"))
    return [d["code"] for d in check(graph)]


class CheckerTest(unittest.TestCase):
    def test_valid_shop_passes(self):
        self.assertEqual(codes("shop.aks"), [])

    def test_budget_violation_rejected(self):
        self.assertEqual(codes("shop-budget-violation.aks"),
                         ["AKS-BUDGET-001"])

    def test_capability_violation_rejected(self):
        self.assertEqual(codes("shop-capability-violation.aks"),
                         ["AKS-CAP-001"])

    def test_secret_flow_to_ui_rejected(self):
        self.assertEqual(codes("shop-flow-violation.aks"),
                         ["AKS-FLOW-001"])

    def test_missing_magic_header_rejected(self):
        with self.assertRaises(ParseError):
            parse("app shop budget { cpu: 50ms/req }\n")

    def test_canonical_hash_is_order_independent(self):
        a = parse("aksir 1\napp s budget { cpu: 50ms/req }\n"
                  "entity P { id: uuid }\n")
        b = parse("aksir 1\nentity P { id: uuid }\n"
                  "app s budget { cpu: 50ms/req }\n")
        self.assertEqual(a.hash, b.hash)


if __name__ == "__main__":
    unittest.main()
