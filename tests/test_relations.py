"""Real SQLite foreign keys in generated servers."""
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import unittest
from contextlib import closing
from test_crud import free_port, request, wait_up, MISSING, TOKENS, RUSTC
from server_support import server_dir, stop_server
from test_port_invoke import MockPort, post
from aksir.parser import parse
from aksir.checker import check
from aksir.codegen import build
from aksir.codegen_rust import build_rust
from aksir.codegen_wasm import build_wasm
from aksir.interop import openapi

SOURCE = (Path(__file__).resolve().parents[1]/"examples/orders.aks").read_text()
SQLITE = "/lib/x86_64-linux-gnu/libsqlite3.so.0"


class Relations(unittest.TestCase):
    def test_reference_contract(self):
        g = parse(SOURCE)
        self.assertEqual(check(g), [])
        prop = openapi(g)["components"]["schemas"]["Order"]["properties"]["customerId"]
        self.assertEqual(prop["format"],"uuid")
        self.assertEqual(prop["x-aksir-reference"],"Customer.id")
        with server_dir(self) as tmp:
            with self.assertRaisesRegex(ValueError, "Line.orderId"):
                build_wasm(g,tmp)
        bad = SOURCE.replace("entity Customer { id: uuid,", "entity Customer {")
        self.assertIn("AKS-REL-001",[d["code"] for d in check(parse(bad))])

    def flow(self, native=False):
        # When a port is attached, reject invalid relationships before
        # reserving a key or making any external request.
        source = SOURCE.replace("customerId: Customer,", "customerId: Customer?,")
        source = source.replace("-> Order auth", "-> Order uses bill auth", 1)
        source = source.replace("Order uses bill auth { admin } cap { db.write }",
                                "Order uses bill auth { admin } cap { db.write, net.egress }")
        source += "port bill POST https://example.com/bill <- Order -> Order cap { net.egress }\n"
        source = source.replace("DELETE /customers/{id} -> Customer auth { admin } cap { db.write }",
                                "DELETE /customers/{id} -> Customer uses cancel auth { admin } cap { db.write, net.egress }")
        source += "port cancel POST https://example.com/cancel <- Customer -> Customer cap { net.egress }\n"
        self.assertEqual(check(parse(source)), [])
        with server_dir(self) as tmp, MockPort() as mock:
            db = Path(tmp)/"test.db"
            port = free_port()
            if native:
                build_rust(parse(source),tmp)
                subprocess.run([RUSTC,"main.rs","-C","link-arg="+SQLITE,"-o","server"],cwd=tmp,check=True)
                cmd = ["./server"]
            else:
                build(parse(source),tmp)
                cmd = ["node","server.ts"]
            proc = subprocess.Popen(cmd,cwd=tmp,stdout=subprocess.DEVNULL,
                env={**os.environ,**TOKENS,"AKSIR_PORT_BILL_URL":mock.url,"AKSIR_PORT_CANCEL_URL":mock.url,"AKSIR_DB":str(db),"PORT":str(port)})
            self.addCleanup(stop_server,proc)
            wait_up(port,proc,"/customers")
            def call(code,method,path,data=None):
                status,body = request(port,method,path,data)
                self.assertEqual(status,code,body)
                return body
            customer = call(201,"POST","/customers",{"name":"Ana"})["id"]
            call(422,"POST","/orders",{"customerId":"bad","total":3})
            url = f"http://127.0.0.1:{port}/orders"
            def pay(ref, key="order1"):
                return post(url, {"customerId":ref,"total":3}, key, token="admin-secret")
            self.assertEqual(pay(MISSING)[0],409)
            self.assertEqual(mock.received, [])
            status, value = pay(customer)
            self.assertEqual(status,201,value)
            order = value["id"]
            status, other = pay(None,"order2")
            self.assertEqual(status,201,other)
            self.assertEqual(mock.keys, ["order1","order2"])
            call(200,"DELETE","/orders/"+other["id"])
            call(409,"PATCH","/orders/"+order,{"customerId":MISSING})
            cancel = f"http://127.0.0.1:{port}/customers/{customer}"
            self.assertEqual(post(cancel,None,"cancel1",token="admin-secret",method="DELETE")[0],409)
            self.assertEqual(mock.keys, ["order1","order2"])
            call(201,"POST","/lines",{"orderId":order,"sku":"tea","quantity":2})
            call(409,"DELETE","/orders/"+order)
            with closing(sqlite3.connect(db)) as conn:
                self.assertEqual(conn.execute('SELECT customerId FROM "order"').fetchall(),[(customer,)])
                self.assertEqual(conn.execute('PRAGMA foreign_key_list("order")').fetchone()[2],"customer")
                self.assertEqual(conn.execute("PRAGMA foreign_key_check").fetchall(),[])

    @unittest.skipUnless(shutil.which("node"),"node required")
    def test_refuse_plain_column_without_fk(self):
        with server_dir(self) as tmp:
            db = Path(tmp) / "test.db"
            with closing(sqlite3.connect(db)) as conn:
                conn.execute('CREATE TABLE "order" (id TEXT PRIMARY KEY, customerId TEXT NOT NULL, total REAL)')
            build(parse(SOURCE),tmp)
            proc = subprocess.run(["node","server.ts"],cwd=tmp,timeout=10,capture_output=True,
                env={**os.environ,**TOKENS,"AKSIR_DB":str(db),"PORT":"0"})
            self.assertNotEqual(proc.returncode,0)
            self.assertIn(b"migrate order.customerId",proc.stderr)
            with closing(sqlite3.connect(db)) as conn:
                self.assertEqual(conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall(),[("order",)])

    @unittest.skipUnless(shutil.which("node"),"node required")
    def test_ts_relations(self):
        self.flow()

    @unittest.skipUnless(Path(RUSTC).exists() and Path(SQLITE).exists(),"native Linux SQLite required")
    def test_rust_relations(self):
        self.flow(True)

    def nested(self, native):
        source = SOURCE.replace("name: str(1..80)", "name: str(1..80), email: str pii")
        source += "api order GET /orders/{id} -> Order cap { db.read }\n"
        with server_dir(self) as tmp:
            db = Path(tmp)/"nested.db"
            port = free_port()
            g = parse(source)
            self.assertEqual(check(g), [])
            if native:
                build_rust(g,tmp)
                subprocess.run([RUSTC,"main.rs","-C","link-arg="+SQLITE,"-o","server"],cwd=tmp,check=True)
                cmd = ["./server"]
            else:
                build(g,tmp)
                cmd = ["node","server.ts"]
            proc = subprocess.Popen(cmd,cwd=tmp,stdout=subprocess.DEVNULL,
                env={**os.environ,**TOKENS,"AKSIR_DB":str(db),"PORT":str(port)})
            self.addCleanup(stop_server,proc)
            wait_up(port,proc,"/customers")
            payload = {"orderId":{"customerId":{"name":"Ana"},"total":17},"sku":"tea","quantity":2}
            self.assertEqual(request(port,"POST","/lines",payload,token=None)[0],401)
            self.assertEqual(request(port,"POST","/lines",{**payload,"quantity":"wrong"})[0],422)
            with closing(sqlite3.connect(db)) as conn:
                for table in ("customer","order","line"):
                    self.assertEqual(conn.execute(f'SELECT count(*) FROM "{table}"').fetchone(),(0,))
            status, item = request(port,"POST","/lines",payload)
            self.assertEqual(status,201,item)
            path = "/orders/"+item["orderId"]
            order = request(port,"GET",path)[1]
            self.assertNotIn("$related",order)
            with closing(sqlite3.connect(db)) as conn:
                conn.execute("UPDATE customer SET email='private'")
                conn.commit()
            parent = {"name":"Ana","id":order["customerId"]}
            expected = {**order,"$related":{"customerId":parent}}
            self.assertEqual(request(port,"GET",path+"?include=parents"),(200,expected))
            result = request(port,"GET","/orders?include=parents&limit=1")[1]
            self.assertEqual(result["data"],[expected])
            self.assertEqual(result["total"],1)
            self.assertEqual(request(port,"GET","/orders?include=bad")[0],422)
            self.assertEqual(request(port,"GET","/lines?include=parents&q=tea")[1]["data"][0]["$related"]["orderId"],order)

    @unittest.skipUnless(shutil.which("node"),"node required")
    def test_nested_and_join_ts(self):
        self.nested(False)

    @unittest.skipUnless(Path(RUSTC).exists() and Path(SQLITE).exists(),"native Linux SQLite required")
    def test_nested_and_join_rust(self):
        self.nested(True)

    def test_related_permissions(self):
        def spec(source):
            return openapi(parse(source))["paths"]["/orders"]
        schema = spec(SOURCE)
        self.assertIn("include",[p["name"] for p in schema["get"]["parameters"]])
        def field(s):
            return s["post"]["requestBody"]["content"]["application/json"]["schema"]["properties"]["customerId"]
        self.assertIn("oneOf",field(schema))
        locked = spec(SOURCE.replace("[Customer] cap", "[Customer] auth { owner } cap")
                      .replace("-> Customer auth { admin }","-> Customer auth { owner }"))
        self.assertNotIn("include",[p["name"] for p in locked["get"]["parameters"]])
        self.assertNotIn("oneOf",field(locked))
