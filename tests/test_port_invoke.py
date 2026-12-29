"""Server-side port invocation: generated handlers call the port.

Runs the generated TypeScript (and Rust) server against a local mock
port server and proves the call happens, the response shape is
{...created, port: <port response>}, and port failure yields 502
with no partial write.
"""

import json
import sqlite3
import ssl
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
import os
import pathlib
import shutil
import socket
import subprocess
import threading
import time
import unittest

from server_support import server_dir, stop_server
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from aksir.codegen import build
from aksir.codegen_rust import build_rust
from aksir.parser import parse

EXAMPLES = pathlib.Path(__file__).parent.parent / "examples"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class MockPort:
    def __init__(self, status=200, *, response_bytes=None, declare_length=True):
        self.received = []
        self.keys = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(
                    int(self.headers.get("content-length", 0)))
                outer.received.append(json.loads(body or b"{}"))
                outer.keys.append(self.headers.get("Idempotency-Key"))
                if status is None:
                    self.close_connection = True
                    return
                payload = json.dumps(
                    {"charged": True, "ref": "pay-1"}).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                if response_bytes is not None:
                    payload = b'"' + b'x' * (response_bytes-2) + b'"'
                if declare_length:
                    self.send_header("content-length", str(len(payload)))
                self.end_headers()
                try:
                    self.wfile.write(payload)
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                    if response_bytes is None:
                        raise

            def log_message(self, *args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/charge"
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


def post(url, payload, key="order-2026-001", token="local-test", method="POST"):
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode() if payload is not None else None,
        headers={"content-type": "application/json", "authorization": f"Bearer {token}",
                 **({"Idempotency-Key":key} if key else {})}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        with e:
            return e.code, json.loads(e.read())


def wait_up(port, proc):
    for _ in range(100):
        if proc.poll() is not None:
            raise AssertionError(f"server exited early: {proc.returncode}")
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=1)
            return
        except Exception:
            time.sleep(0.1)
    raise AssertionError("server did not come up")


def payments_graph():
    return parse((EXAMPLES / "shop-payments.aks").read_text(encoding="utf-8"))


@unittest.skipUnless(shutil.which("node"), "node required")
class TypeScriptPortInvokeTest(unittest.TestCase):
    def run_server(self, tmp, mock_url, graph=None, tokens=None):
        build(graph or payments_graph(), tmp)
        port = free_port()
        env = {**os.environ, "AKSIR_TOKEN_ADMIN": "local-test", "PORT": str(port),
               "AKSIR_DB": str(pathlib.Path(tmp) / "test.db"),
               "AKSIR_PORT_CHARGE_PAYMENT_URL": mock_url, **(tokens or {})}
        proc = subprocess.Popen(
            ["node", "server.ts"], cwd=tmp, env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(stop_server, proc)
        wait_up(port, proc)
        return port

    def test_rotation_preserves_replay_but_never_crosses_roles(self):
        graph = payments_graph()
        graph.nodes["api.checkout"].props["auth"] = ["admin", "billing"]
        with server_dir(self) as tmp, MockPort() as mock:
            def start(admin, billing):
                port = self.run_server(tmp, mock.url, graph, {
                    "AKSIR_TOKEN_ADMIN": admin, "AKSIR_TOKEN_BILLING": billing})
                return f"http://127.0.0.1:{port}/checkout"
            payload = {"total": 12, "status": "new"}
            first = post(start("a", "b"), payload, token="a")
            self.assertEqual(first[0], 201)
            rotated = start("a-new", "a")
            self.assertEqual(post(rotated, payload, token="a-new"), first)
            # Even an identical credential reassigned to another role cannot replay.
            self.assertEqual(post(rotated, payload, token="a")[0], 409)
            self.assertEqual(post(rotated, payload, token="bad")[0], 401)
            self.assertEqual(mock.keys, ["order-2026-001"])

    def test_idempotent_checkout(self):
        with server_dir(self) as tmp, MockPort() as mock:
            port = self.run_server(tmp, mock.url)
            url = f"http://127.0.0.1:{port}/checkout"
            payload = {"total":42,"status":"new"}
            for bad in (None, "two keys", "x"*129):
                self.assertEqual(post(url, payload, bad)[0], 422)
            self.assertEqual(mock.received, [])
            with ThreadPoolExecutor(max_workers=4) as pool:
                results = list(pool.map(lambda _: post(url, payload), range(4)))
            first = next(r for r in results if r[0] == 201)
            self.assertTrue(all(r == first or r[0] == 409 for r in results))
            self.assertEqual(post(url, {"status":"new","total":42}), first)
            self.assertEqual(post(url, {**payload,"total":43})[0],409)
            other = self.run_server(tmp, mock.url)
            self.assertEqual(post(f"http://127.0.0.1:{other}/checkout",payload), first)
            self.assertEqual(mock.keys, ["order-2026-001"])
            with closing(sqlite3.connect(pathlib.Path(tmp)/"test.db")) as db:
                self.assertEqual(db.execute("SELECT id FROM receipt").fetchall(), [(first[1]["id"],)])
            self.assertEqual(post(url, payload, "order-2026-002")[0],201)
            self.assertEqual(len(mock.received),2)

    def test_local_rollback_does_not_release_key(self):
        with server_dir(self) as tmp, MockPort() as mock:
            port = self.run_server(tmp, mock.url)
            url = f"http://127.0.0.1:{port}/checkout"
            payload = {"total":9,"status":"new"}
            with closing(sqlite3.connect(pathlib.Path(tmp)/"test.db")) as db:
                db.execute("CREATE TRIGGER fail_cache BEFORE UPDATE ON _aksir_port_keys "
                           "BEGIN SELECT RAISE(ABORT,'cache unavailable'); END")
                self.assertEqual(post(url, payload)[0],500)
                self.assertEqual(db.execute("SELECT count(*) FROM receipt").fetchone(),(0,))
                self.assertEqual(db.execute("SELECT result FROM _aksir_port_keys").fetchall(),[(None,)])
                self.assertEqual(post(url, payload)[0],409)
                self.assertEqual(mock.keys, ["order-2026-001"])

    def test_response_byte_limit_with_and_without_length(self):
        limit = 1024 * 1024
        for size, declared in ((limit,False), (limit+1,False), (limit+1,True)):
            with self.subTest(size=size, declared=declared), server_dir(self) as tmp, \
                    MockPort(response_bytes=size, declare_length=declared) as mock:
                port = self.run_server(tmp, mock.url)
                url = f"http://127.0.0.1:{port}/checkout"
                payload = {"total":42,"status":"new"}
                code, body = post(url,payload)
                if size <= limit:
                    self.assertEqual(code,201)
                    self.assertEqual(len(body["port"]),limit-2)
                else:
                    self.assertEqual(code,502)
                    self.assertEqual(post(url,payload)[0],409)
                    with closing(sqlite3.connect(pathlib.Path(tmp)/"test.db")) as db:
                        self.assertEqual(db.execute("SELECT count(*) FROM receipt").fetchone(),(0,))
                self.assertEqual(len(mock.received),1)

    def test_lost_port_response_never_reissues_charge(self):
        with server_dir(self) as tmp, MockPort(None) as mock:
            payload = {"total":9,"status":"new"}
            for expected in (502,409):
                port = self.run_server(tmp, mock.url)
                self.assertEqual(post(f"http://127.0.0.1:{port}/checkout",payload)[0],expected)
            self.assertEqual(mock.keys, ["order-2026-001"])
            with closing(sqlite3.connect(pathlib.Path(tmp)/"test.db")) as db:
                self.assertEqual(db.execute("SELECT count(*) FROM receipt").fetchone(), (0,))

    def test_handler_calls_port_and_merges_response(self):
        with server_dir(self) as tmp, MockPort() as mock:
            port = self.run_server(tmp, mock.url)
            code, body = post(f"http://127.0.0.1:{port}/checkout",
                              {"total": 42, "status": "new"})
            self.assertEqual(code, 201)
            self.assertEqual(body["total"], 42)
            self.assertEqual(body["port"], {"charged": True, "ref": "pay-1"})
            self.assertEqual(len(mock.received), 1)
            self.assertEqual(mock.received[0]["total"], 42)
            self.assertNotIn("cost", json.dumps(mock.received))

    def test_port_failure_is_502_without_partial_write(self):
        with server_dir(self) as tmp, MockPort(500) as mock:
            port = self.run_server(tmp, mock.url)
            code, body = post(f"http://127.0.0.1:{port}/checkout",
                              {"total": 42, "status": "new"})
            self.assertEqual(code, 502)
            self.assertIn("chargePayment", body["error"])
            with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/products", timeout=5) as r:
                page = json.loads(r.read())
                self.assertEqual(page["data"], [])
                self.assertEqual(page["total"], 0)


RUSTC = shutil.which("rustc") or str(
    pathlib.Path.home() / ".cargo" / "bin" / "rustc")


@unittest.skipUnless(pathlib.Path(RUSTC).exists() and pathlib.Path("/lib/x86_64-linux-gnu/libsqlite3.so.0").exists(),
                     "requires rustc and the Linux x86-64 SQLite linker target")
class RustPortInvokeTest(unittest.TestCase):
    def test_handler_calls_http_port_and_merges_response(self):
        with server_dir(self) as tmp, MockPort() as mock:
            build_rust(payments_graph(), tmp)
            subprocess.run(
                [RUSTC, "-O", "main.rs", "-C",
                 "link-arg=/lib/x86_64-linux-gnu/libsqlite3.so.0",
                 "-o", "app"], cwd=tmp, check=True,
                capture_output=True, timeout=180)
            port = free_port()
            env = {**os.environ, "AKSIR_TOKEN_ADMIN": "local-test", "PORT": str(port),
                   "AKSIR_DB": str(pathlib.Path(tmp) / "test.db"),
                   "AKSIR_PORT_CHARGE_PAYMENT_URL": mock.url}
            proc = subprocess.Popen(
                [str(pathlib.Path(tmp) / "app")], cwd=tmp, env=env,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.addCleanup(stop_server, proc)
            wait_up(port, proc)
            code, body = post(f"http://127.0.0.1:{port}/checkout",
                              {"total": 42, "status": "new"})
            self.assertEqual(code, 201)
            self.assertEqual(body["port"], {"charged": True, "ref": "pay-1"})
            self.assertEqual(len(mock.received), 1)

            self.assertEqual(post(f"http://127.0.0.1:{port}/checkout",
                                  {"total":42,"status":"new"})[0],409)
            self.assertEqual(mock.keys, ["order-2026-001"])

    def test_https_verified_ca_and_untrusted_rejected(self):
        with server_dir(self) as tmp, MockPort() as mock:
            cert = pathlib.Path(tmp)/"ca.pem"
            key = pathlib.Path(tmp)/"key.pem"
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                            "-subj","/CN=localhost","-addext","subjectAltName=IP:127.0.0.1",
                            "-keyout",str(key),"-out",str(cert)],check=True,capture_output=True)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert,key)
            mock.server.socket = context.wrap_socket(mock.server.socket,server_side=True)
            build_rust(payments_graph(), tmp)
            subprocess.run([RUSTC,"main.rs","-C","link-arg=/lib/x86_64-linux-gnu/libsqlite3.so.0",
                            "-o","app"],cwd=tmp,check=True,timeout=180)
            for trusted, status in [(False,502),(True,201)]:
                port = free_port()
                env = {**os.environ,"AKSIR_TOKEN_ADMIN":"local-test","PORT":str(port),
                       "AKSIR_DB":str(pathlib.Path(tmp)/"test.db"),
                       "AKSIR_PORT_CHARGE_PAYMENT_URL":mock.url.replace("http:","https:")}
                if trusted:
                    env["AKSIR_CA_BUNDLE"] = str(cert)
                proc = subprocess.Popen(["./app"],cwd=tmp,env=env,stdout=subprocess.DEVNULL)
                self.addCleanup(stop_server,proc)
                wait_up(port,proc)
                url = f"http://127.0.0.1:{port}/checkout"
                payload = {"total":42,"status":"new"}
                self.assertEqual(post(url,payload,str(trusted))[0],status)
                self.assertEqual(post(url,payload,str(trusted))[0],409)
            self.assertEqual(mock.keys,["True"])
            self.assertEqual(mock.received[0]["total"],42)


if __name__ == "__main__":
    unittest.main()
