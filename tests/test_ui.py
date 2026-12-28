"""Contracts visible to the browser before it runs any generated JavaScript."""

from html.parser import HTMLParser
from pathlib import Path
import unittest

from aksir.codegen import _entity_model, ui_pages
from aksir.parser import parse


EXAMPLES = Path(__file__).parent.parent / "examples"
CRUD = (EXAMPLES / "shop-crud.aks").read_text(encoding="utf-8")


class Page(HTMLParser):
    def __init__(self, source):
        super().__init__()
        self.source = source
        self.tags = {}
        self.controls = {}
        self.feed(source)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        self.tags.setdefault(tag, []).append(attrs)
        if tag in ("input", "textarea", "select") and "name" in attrs:
            self.controls[attrs["name"]] = (tag, attrs)


def render(source):
    graph = parse(source)
    return Page(ui_pages(graph, _entity_model(graph))[0][2])


class GeneratedPageTests(unittest.TestCase):
    def test_form_uses_the_public_input_even_if_list_omits_active(self):
        page = render(CRUD)
        self.assertEqual(set(page.controls), {"name", "price", "active"})
        self.assertEqual(page.controls["active"][1]["type"], "checkbox")
        self.assertNotIn("required", page.controls["active"][1])
        self.assertEqual(page.controls["name"][1]["maxlength"], "120")
        self.assertEqual(page.controls["price"][1]["step"], "any")
        self.assertNotIn("cost", page.source)

    def test_no_writes_without_both_form_and_capability(self):
        for source in (CRUD.replace(" form createProduct", ""),
                       CRUD.replace(", api.write", ""),
                       (EXAMPLES / "shop-payments.aks").read_text(encoding="utf-8")):
            with self.subTest(ui=source.splitlines()[-1]):
                page = render(source)
                self.assertNotIn("form", page.tags)
                self.assertNotIn("Create", page.source)
                self.assertNotIn("DELETE", page.source)
                self.assertNotIn("POST", page.source)
                self.assertNotIn("PATCH", page.source)

    def test_controls_for_nullable_boolean_enum_array_and_private_fields(self):
        page = render(CRUD.replace("active: bool", "active: bool?, "
                      "status: enum(draft|live), tags: [str]?, phone: str pii"))
        self.assertEqual(page.controls["active"][0], "select")
        self.assertNotIn("required", page.controls["active"][1])
        self.assertEqual(page.controls["status"][0], "select")
        self.assertIn("required", page.controls["status"][1])
        self.assertTrue({"draft", "live"} <= {a.get("value") for a in page.tags["option"]})
        self.assertEqual(page.controls["tags"][0], "textarea")
        self.assertNotIn("phone", page.source)

    def test_protected_writes_use_masked_nonpersistent_credentials(self):
        page = render(CRUD)
        self.assertTrue(any(a.get("type") == "password" for a in page.tags["input"]))
        self.assertNotIn("sessionStorage", page.source)
        self.assertNotIn("localStorage", page.source)
        self.assertNotIn("innerHTML", page.source)
        self.assertTrue(any(a.get("name") == "viewport" for a in page.tags["meta"]))
        self.assertIn("main", page.tags)
        self.assertIn("dialog", page.tags)
        self.assertIn("table", page.tags)
