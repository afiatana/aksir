"""Server-side port invocation: generated handlers call the port.

Runs the generated TypeScript (and Rust) server against a local mock
port server and proves the call happens, the response shape is
{...created, port: <port response>}, and port failure yields 502
with no partial write.
"""

import json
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
    def __init__(self, status=200):
        self.received = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(
                    int(self.headers.get("content-length", 0)))
                outer.received.append(json.loads(body or b"{}"))
                payload = json.dumps(
                    {"charged": True, "ref": "pay-1"}).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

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


def post(url, payload):
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(),
        headers={"content-type": "application/json", "authorization": "Bearer local-test"}, method="POST")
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
    def run_server(self, tmp, mock_url):
        build(payments_graph(), tmp)
        port = free_port()
        env = {**os.environ, "AKSIR_TOKEN_ADMIN": "local-test", "PORT": str(port),
               "AKSIR_DB": str(pathlib.Path(tmp) / "test.db"),
               "AKSIR_PORT_CHARGE_PAYMENT_URL": mock_url}
        proc = subprocess.Popen(
            ["node", "server.ts"], cwd=tmp, env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(stop_server, proc)
        wait_up(port, proc)
        return port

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

    def test_https_port_is_502_not_crash(self):
        # Example port URL is https; without env override the zero-crate
        # Rust target must answer a clean 502.
        with server_dir(self) as tmp:
            build_rust(payments_graph(), tmp)
            subprocess.run(
                [RUSTC, "-O", "main.rs", "-C",
                 "link-arg=/lib/x86_64-linux-gnu/libsqlite3.so.0",
                 "-o", "app"], cwd=tmp, check=True,
                capture_output=True, timeout=180)
            port = free_port()
            env = {**os.environ, "AKSIR_TOKEN_ADMIN": "local-test", "PORT": str(port),
                   "AKSIR_DB": str(pathlib.Path(tmp) / "test.db")}
            env.pop("AKSIR_PORT_CHARGE_PAYMENT_URL", None)
            proc = subprocess.Popen(
                [str(pathlib.Path(tmp) / "app")], cwd=tmp, env=env,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.addCleanup(stop_server, proc)
            wait_up(port, proc)
            code, body = post(f"http://127.0.0.1:{port}/checkout",
                              {"total": 42, "status": "new"})
            self.assertEqual(code, 502)
            self.assertIn("chargePayment", body["error"])


if __name__ == "__main__":
    unittest.main()
