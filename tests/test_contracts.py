"""Public contracts must describe the requests the generated server accepts."""

import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import unittest

from aksir.codegen import build
from aksir.interop import client_ts, mcp_tools, openapi
from aksir.parser import parse


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
CRUD = (EXAMPLES / "shop-crud.aks").read_text(encoding="utf-8")


def json_schema(message):
    return message["content"]["application/json"]["schema"]


class ContractsTest(unittest.TestCase):
    def setUp(self):
        graph = parse(CRUD)
        self.paths = openapi(graph)["paths"]
        self.tools = {t["name"]: t for t in mcp_tools(graph)["tools"]}

    def test_public_create_and_replace_exclude_server_owned_fields(self):
        post = json_schema(self.paths["/products"]["post"]["requestBody"])
        put = json_schema(self.paths["/products/{id}"]["put"]["requestBody"])
        self.assertEqual(set(post.get("required", [])), {"name", "price", "active"})
        self.assertEqual(set(post["properties"]), {"name", "price", "active"})
        self.assertFalse(post["additionalProperties"])
        self.assertEqual(post, put)
        self.assertEqual(self.tools["createProduct"]["inputSchema"], post)
        update = self.tools["updateProduct"]["inputSchema"]
        self.assertEqual(set(update["required"]), {"id", "body"})
        self.assertEqual(update["properties"]["body"], put)

    def test_patch_requires_one_writable_field_besides_path_id(self):
        patch = json_schema(self.paths["/products/{id}"]["patch"]["requestBody"])
        self.assertEqual(patch.get("minProperties"), 1)
        self.assertFalse(patch.get("required"))
        self.assertFalse(patch["additionalProperties"])
        self.assertEqual(set(patch["properties"]), {"name", "price", "active"})
        tool = self.tools["patchProduct"]["inputSchema"]
        self.assertEqual(set(tool["required"]), {"id", "body"})
        self.assertEqual(tool["properties"]["body"], patch)

    def test_optional_nullable_enum_array_and_sensitive_fields(self):
        graph = parse(CRUD.replace("active: bool", "active: bool, state: enum(on|off)?, "
                                   "scores: [int], phone: str pii, note: str(2..7)?"))
        doc = openapi(graph)
        body = json_schema(doc["paths"]["/products"]["post"]["requestBody"])
        self.assertEqual(set(body.get("required", [])), {"active", "name", "price", "scores"})
        props = body["properties"]
        self.assertEqual(props["state"]["enum"], ["on", "off", None])
        self.assertEqual(props["scores"], {"type": "array", "items": {"type": "integer"}})
        self.assertEqual(props["note"], {"type": ["string", "null"],
                                         "minLength": 2, "maxLength": 7})
        entity = doc["components"]["schemas"]["Product"]
        self.assertIn("id", entity["required"])
        self.assertNotIn("note", entity["required"])
        for artifact in (json.dumps(doc), json.dumps(mcp_tools(graph)), client_ts(graph)):
            self.assertNotIn("phone", artifact)
            self.assertNotIn("cost", artifact)

    def test_page_delete_and_validation_error_shapes(self):
        page = self.tools["listProducts"].get("outputSchema", {})
        self.assertEqual(set(page.get("required", [])), {"data", "total", "limit", "offset"})
        self.assertIn("id", page["properties"]["data"]["items"]["required"])
        deleted = self.tools["deleteProduct"]["outputSchema"]
        self.assertEqual(deleted["required"], ["deleted"])
        for method in ("get", "post"):
            error = json_schema(self.paths["/products"][method]["responses"]["422"])
            self.assertEqual(error["properties"]["error"], {"type": "string"})

    def test_list_search_is_optional_in_both_contracts(self):
        params = self.paths["/products"]["get"]["parameters"]
        search = [p for p in params if p["name"] == "q"]
        self.assertEqual(search, [{"name": "q", "in": "query", "required": False,
                                   "schema": {"type": "string", "maxLength": 100}}])
        schema = self.tools["listProducts"]["inputSchema"]
        self.assertEqual(schema["properties"]["q"], {"type": "string", "maxLength": 100})
        self.assertNotIn("q", schema["required"])

    @unittest.skipUnless(shutil.which("node"), "node required")
    def test_generated_client_over_http_without_process(self):
        with tempfile.TemporaryDirectory() as tmp:
            build(parse(CRUD), tmp)
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = str(sock.getsockname()[1])
            env = {**os.environ, "PORT": port, "AKSIR_TOKEN_ADMIN": "test-admin",
                   "AKSIR_DB": str(Path(tmp) / "test.db")}
            with subprocess.Popen(["node", "server.ts"], cwd=tmp, env=env,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as proc:
                try:
                    result = subprocess.run(
                        ["node", "--input-type=module", "-e", CLIENT_FLOW, port],
                        cwd=tmp, text=True, capture_output=True, timeout=20)
                    self.assertEqual(result.returncode, 0, result.stderr)
                finally:
                    proc.kill()

    @unittest.skipUnless(shutil.which("node"), "node required")
    def test_port_never_receives_api_token(self):
        graph = parse((EXAMPLES / "shop-payments.aks").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "client.ts").write_text(client_ts(graph), encoding="utf-8")
            result = subprocess.run(["node", "--input-type=module", "-e", PORT_FLOW],
                                    cwd=tmp, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)


CLIENT_FLOW = """
import assert from 'node:assert/strict';
const baseUrl = 'http://127.0.0.1:' + process.argv[1] + '/';
for (let i = 0; i < 100; ++i) {
  try { if ((await fetch(baseUrl + 'products')).ok) break; }
  catch { await new Promise(resolve => setTimeout(resolve, 50)); }
}
globalThis.process = undefined;
const api = await import('./client.ts');
const opts = {baseUrl, fetch: globalThis.fetch, getToken: async () => 'test-admin'};
const input = {name:'Kopi', price:15, active:false};
const {id} = await api.createProduct(input, opts);
assert.equal((await api.patchProduct(id, {price:16}, opts)).price, 16);
assert.equal((await api.getProduct(id, opts)).active, false);
assert.equal((await api.updateProduct(id, input, opts)).price, 15);
const page = await api.listProducts({...opts,limit:1});
assert.equal(page.limit, 1);
assert.equal(page.data[0].id, id);
await assert.rejects(api.patchProduct(id, {}, opts), {status:422});
assert.deepEqual(await api.deleteProduct(id, opts), {deleted:true});
await assert.rejects(api.getProduct(id, opts), {status:404});
"""

PORT_FLOW = """
import assert from 'node:assert/strict';
globalThis.fetch = () => {throw Error('port must use configured fetch')};
const api = await import('./client.ts');
const receipt = {id:'abc', total:5, status:'ok'};
const result = await api.chargePayment(receipt, {
  idempotencyKey: 'invoice-51',
  token: 'api-only',
  getToken: () => {throw Error('unexpected token lookup')},
  fetch: async (url, init) => {
    assert.equal(new Headers(init.headers).get('idempotency-key'), 'invoice-51');
    assert.equal(new Headers(init.headers).has('authorization'), false);
    assert.deepEqual(JSON.parse(init.body), receipt);
    return Response.json(receipt);
  }
});
assert.deepEqual(result, receipt);
"""
