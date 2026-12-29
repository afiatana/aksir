"""LLM tooling: llms.txt examples must be valid, grammar must cover
the language, and parse errors must all arrive in one pass with
line numbers (an agent fixes one round-trip, not one error per run).
"""

import contextlib
import io
import json
import pathlib
import re
import tempfile
import unittest

from aksir.checker import check
from aksir.cli import main
from aksir.parser import ParseError, parse

ROOT = pathlib.Path(__file__).resolve().parent.parent


class LlmsTxtTest(unittest.TestCase):
    def test_target_limits_and_optional_tools(self):
        text = (ROOT / "llms.txt").read_text(encoding="utf-8")
        self.assertIn("AKS-TARGET-002", text)
        self.assertIn("Idempotency-Key", text)
        for extra in ("quantum","guard"):
            self.assertNotIn("aksir "+extra,text)
            for source in (ROOT/"aksir", ROOT/"packages/npm/python/aksir"):
                self.assertFalse((source/(extra+".py")).exists())

    def test_examples_parse_and_check_clean(self):
        text = (ROOT / "llms.txt").read_text(encoding="utf-8")
        blocks = re.findall(r"```aks\n(.*?)```", text, re.S)
        self.assertGreaterEqual(len(blocks), 3)
        for block in blocks:
            graph = parse(block)
            self.assertEqual(check(graph), [], block)

    def test_patch_example_shape(self):
        text = (ROOT / "llms.txt").read_text(encoding="utf-8")
        patch = json.loads(re.search(r"```json\n(.*?)```", text, re.S)
                           .group(1))
        self.assertEqual(set(patch), {"base", "ops", "provenance"})
        self.assertEqual(set(patch["provenance"]),
                         {"agent", "intent", "tokens"})
        self.assertEqual({op["op"] for op in patch["ops"]},
                         {"add", "replace", "remove"})

    def test_compact_and_site_copy_identical(self):
        root = (ROOT / "llms.txt").read_bytes()
        self.assertLess(len(root), 8192)
        self.assertEqual(root, (ROOT / "site" / "llms.txt").read_bytes())


class GrammarTest(unittest.TestCase):
    def test_grammar_covers_node_kinds_and_vocabularies(self):
        grammar = (ROOT / "docs" / "grammar.ebnf").read_text(
            encoding="utf-8")
        for kind in ("app", "entity", "api", "ui", "port", "sensor",
                     "actuator", "control-loop"):
            self.assertIn(kind, grammar)
        for cap in ("db.read", "db.write", "api.read", "api.write",
                    "net.egress", "fs.read", "fs.write", "device.read",
                    "device.actuate"):
            self.assertIn(cap, grammar)
        for key in ("ram", "vram", "cpu", "latency", "token", "energy"):
            self.assertIn(key, grammar)
        self.assertIn("Beyond the grammar", grammar)


BAD = """aksir 1
app shop budget { cpu: 50ms/req }
entity Product { id: uuid, name: str(1..120) }
api listProducts GET /products -> [Product] cap { db.raed }
api deleteProduct DELETE /products -> [Product] cap { db.write }
api createProduct POST /products <- Product -> Product cap { db.write } budget { cpu: fast }
"""


class MultiErrorTest(unittest.TestCase):
    def test_three_bad_lines_three_diagnostics(self):
        with self.assertRaises(ParseError) as ctx:
            parse(BAD)
        self.assertEqual([line for line, _ in ctx.exception.errors],
                         [4, 5, 6])
        diags = ctx.exception.diagnostics()
        self.assertEqual([d["line"] for d in diags], [4, 5, 6])
        for d in diags:
            self.assertEqual(d["code"], "AKS-PARSE-001")
            self.assertTrue(d["message"])
            self.assertTrue(d["hint"])

    def test_cli_json_reports_all_and_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "bad.aks"
            path.write_text(BAD, encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = main(["check", str(path), "--json"])
            self.assertEqual(code, 2)
            payload = json.loads(out.getvalue())
            self.assertFalse(payload["ok"])
            self.assertEqual(
                [d["line"] for d in payload["diagnostics"]], [4, 5, 6])

    def test_cli_human_shows_line_numbers(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "bad.aks"
            path.write_text(BAD, encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = main(["check", str(path)])
            self.assertEqual(code, 2)
            for line in (4, 5, 6):
                self.assertIn(f"line {line}", out.getvalue())

    def test_missing_header_recovers_rest_of_file(self):
        src = ("app shop budget { cpu: 50ms/req }\n"
               "entity Product { id: uuid }\n"
               "api listProducts GET /products -> [Product] "
               "cap { db.read }\n")
        with self.assertRaises(ParseError) as ctx:
            parse(src)
        self.assertEqual([line for line, _ in ctx.exception.errors], [1])
        self.assertIn("magic header", ctx.exception.message)

    def test_checker_diagnostic_carries_node_line(self):
        graph = parse(
            "aksir 1\n"
            "app shop budget { cpu: 50ms/req }\n"
            "entity Product { id: uuid }\n"
            "api slow GET /products -> [Product] cap { db.read } "
            "budget { cpu: 2s/req }\n")
        diags = check(graph)
        self.assertEqual([d["code"] for d in diags], ["AKS-BUDGET-001"])
        self.assertEqual(diags[0]["line"], 4)
        self.assertEqual(diags[0]["node"], "api.slow")


if __name__ == "__main__":
    unittest.main()
