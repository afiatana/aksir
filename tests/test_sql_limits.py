"""Exercise generated servers against their actual SQLite file."""
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from contextlib import closing, contextmanager
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import unittest

from aksir.codegen import build
from aksir.codegen_rust import build_rust
from aksir.parser import parse
from server_support import server_dir, stop_server
from test_crud import RUSTC, TOKENS, free_port, request, wait_up

SOURCE = """aksir 1
app trees
entity Tree { id: uuid, a: Tree?, b: Tree?, c: Tree?, d: Tree? }
api trees GET /trees -> [Tree] cap { db.read }
api plant POST /trees <- Tree -> Tree auth { admin } cap { db.write }
"""
SQLITE = "/lib/x86_64-linux-gnu/libsqlite3.so.0"
NATIVE = Path(RUSTC).exists() and Path(SQLITE).exists()


def tree(count):
    root = {}
    rows = [root]
    for i in range(count-1):
        child = {}
        rows[i//4]["abcd"[i%4]] = child
        rows.append(child)
    return root


class SQLiteLimits(unittest.TestCase):
    @contextmanager
    def server(self, native):
        with server_dir(self) as tmp:
            db = Path(tmp)/"trees.db"
            (build_rust if native else build)(parse(SOURCE),tmp)
            if native:
                subprocess.run([RUSTC,"main.rs","-C","link-arg="+SQLITE,"-o","app"],
                               cwd=tmp,check=True)
            def start():
                port = free_port()
                proc = subprocess.Popen(["./app"] if native else ["node","server.ts"],cwd=tmp,
                    stdout=subprocess.DEVNULL,
                    env={**os.environ,**TOKENS,"AKSIR_DB":str(db),"PORT":str(port)})
                self.addCleanup(stop_server,proc)
                wait_up(port,proc,"/trees")
                return port
            port = start()
            with closing(sqlite3.connect(db)) as conn:
                yield port,conn,start

    def check_width(self, native):
        with self.server(native) as (port, conn, _):
            self.assertEqual(request(port,"POST","/trees",tree(101))[0],422)
            self.assertEqual(conn.execute("SELECT count(*) FROM tree").fetchone(),(0,))
            self.assertEqual(request(port,"POST","/trees",tree(100))[0],201)
            self.assertEqual(conn.execute("SELECT count(*) FROM tree").fetchone(),(100,))

    @unittest.skipUnless(shutil.which("node"),"node required")
    def test_nested_width_ts(self):
        self.check_width(False)

    @unittest.skipUnless(NATIVE,"requires rustc and Linux SQLite")
    def test_nested_width_rust(self):
        self.check_width(True)

    def check_writers(self, native):
        with self.server(native) as (port, conn, start):
            second = start()
            self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone(), ("wal",))
            with ThreadPoolExecutor(max_workers=2) as pool:
                conn.execute("BEGIN IMMEDIATE")
                writes = [pool.submit(request, p, "POST", "/trees", {}) for p in (port, second)]
                try:
                    # A default zero timeout would return a write error immediately.
                    with self.assertRaises(TimeoutError):
                        writes[0].result(timeout=0.25)
                finally:
                    conn.commit()
                self.assertEqual([w.result(timeout=10)[0] for w in writes], [201,201])
            self.assertEqual(conn.execute("SELECT count(*) FROM tree").fetchone(),(2,))

    @unittest.skipUnless(shutil.which("node"),"node required")
    def test_multiple_writers_ts(self):
        self.check_writers(False)

    @unittest.skipUnless(NATIVE,"requires rustc and Linux SQLite")
    def test_multiple_writers_rust(self):
        self.check_writers(True)
