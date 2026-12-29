"""A separate privileged input contract, with identical public output."""
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import unittest
from contextlib import closing
from pathlib import Path

from aksir.codegen import build
from aksir.codegen_rust import build_rust
from aksir.parser import parse
from server_support import server_dir, stop_server
from test_crud import GRAPH, RUSTC, TOKENS, free_port, request, wait_up

SOURCE = GRAPH.replace("auth { admin }", "auth { admin, editor }")
SQLITE = "/lib/x86_64-linux-gnu/libsqlite3.so.0"


class SensitiveWrites(unittest.TestCase):
    def test_privileged_schemas_are_opt_in_and_write_only(self):
        with server_dir(self) as tmp:
            root = Path(tmp)
            src, public, admin = root/"app.aks", root/"dist", root/"internal"
            src.write_text(SOURCE, encoding="utf-8")
            cmd = [sys.executable,"-m","aksir","build",str(src),"--out",str(public),
                   "--admin-contracts",str(admin),"--json"]
            run = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr)
            for name in ("openapi.json","mcp-tools.json","client.ts","index.html"):
                for key in ("cost","owner"):
                    self.assertNotIn(key, (public/name).read_text(encoding="utf-8"))
            load = lambda name: json.loads((admin/name).read_text(encoding="utf-8"))
            doc = load("openapi.json")
            tools = {t["name"]:t for t in load("mcp-tools.json")["tools"]}
            for verb in ("post","put","patch"):
                api = doc["paths"]["/products" if verb=="post" else "/products/{id}"][verb]
                schema = api["requestBody"]["content"]["application/json"]["schema"]
                tool = tools[api["operationId"]]
                body = tool["inputSchema"]
                self.assertEqual(body if verb=="post" else body["properties"]["body"], schema)
                for prop, kind in (("cost","number"),("owner","string")):
                    field = schema["properties"][prop]
                    self.assertEqual(field["type"],[kind,"null"])
                    self.assertIs(field["writeOnly"],True)
                    self.assertEqual(field["x-aksir-write-role"],"admin")
                    self.assertNotIn(prop, schema["required"])
                    self.assertNotIn(prop,json.dumps(api["responses"]))
                    self.assertNotIn(prop,json.dumps(tool["outputSchema"]))
                    self.assertIn(prop,(admin/"client.ts").read_text())
            self.assertNotIn("cost", json.dumps(doc["components"]["schemas"]["Product"]))
            self.assertNotIn("owner", json.dumps(doc["components"]["schemas"]["Product"]))
            cmd[-2] = str(public/"admin")
            self.assertNotEqual(subprocess.run(cmd,capture_output=True).returncode,0)
            self.assertFalse((public/"admin").exists())

    def verify_roles(self, native):
        with server_dir(self) as tmp:
            db = Path(tmp)/"test.db"
            port = free_port()
            (build_rust if native else build)(parse(SOURCE),tmp)
            if native:
                subprocess.run([RUSTC,"main.rs","-C","link-arg="+SQLITE,"-o","app"],
                               cwd=tmp,check=True)
            proc = subprocess.Popen(["./app"] if native else ["node","server.ts"], cwd=tmp,
                stdout=subprocess.DEVNULL,
                env={**os.environ,**TOKENS,"AKSIR_TOKEN_EDITOR":"edit",
                     "AKSIR_DB":str(db),"PORT":str(port)})
            self.addCleanup(stop_server,proc)
            wait_up(port,proc)
            base = {"name":"Tea","price":2,"active":True}
            for key in ("cost","owner"):
                self.assertEqual(request(port,"POST","/products",{**base,key:None},"edit")[0],403)
            self.assertEqual(request(port,"POST","/products",base,"edit")[0],201)
            status, item = request(port,"POST","/products",{**base,"cost":1,"owner":"Ana"})
            self.assertEqual(status,201)
            path = "/products/"+item["id"]
            self.assertEqual(request(port,"PUT",path,{**base,"cost":5},"edit")[0],403)
            self.assertEqual(request(port,"PATCH",path,{"owner":None},"edit")[0],403)
            self.assertEqual(request(port,"PUT",path,base,"edit")[0],200)
            with closing(sqlite3.connect(db)) as conn:
                self.assertEqual(conn.execute("SELECT cost,owner FROM product ORDER BY rowid").fetchall(),
                                 [(None,None),(1,"Ana")])
            self.assertNotIn("owner",request(port,"GET",path)[1])

    @unittest.skipUnless(shutil.which("node"),"node required")
    def test_admin_only_ts(self):
        self.verify_roles(False)

    @unittest.skipUnless(Path(RUSTC).exists() and Path(SQLITE).exists(),"requires rustc and Linux SQLite")
    def test_admin_only_rust(self):
        self.verify_roles(True)
