"""One isolated BCA virtual-account exercise. Only Midtrans Sandbox is reachable."""
import argparse
import base64
from decimal import Decimal, InvalidOperation
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import threading
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from uuid import UUID, uuid4

from aksir.checker import check
from aksir.codegen import build
from aksir.parser import parse

BASE = "https://api.sandbox.midtrans.com/v2"
AMOUNT = 10000


class SandboxError(Exception):
    pass


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def _send(req):
    try:
        with build_opener(NoRedirect()).open(req, timeout=10) as response:
            if response.status not in (200, 201):
                raise SandboxError("Charge unresolved. Look up the original order.")
            return json.loads(response.read(65536))
    except HTTPError as err:
        raise SandboxError(f"Sandbox HTTP {err.code}. Check the original order.") from None
    except (URLError, OSError, ValueError):
        raise SandboxError("Unknown sandbox outcome. Reconcile the original order.") from None


def request(server_key, key, *, charge=False):
    """Use a stable merchant order ID even after provider key expiry."""
    if not server_key.startswith("SB-Mid-server-") or not server_key.isascii():
        raise SandboxError("Set MIDTRANS_SERVER_KEY to a sandbox server key.")
    try:
        if str(UUID(key)) != key:
            raise ValueError()
    except ValueError:
        raise SandboxError("Expected a canonical UUID.") from None
    order = "aksir-" + key
    auth = base64.b64encode((server_key + ":").encode()).decode()
    headers = {"Authorization": "Basic " + auth, "Accept": "application/json"}
    url, data = f"{BASE}/{order}/status", None
    if charge:
        url = BASE + "/charge"
        headers.update({"Idempotency-Key": key, "Content-Type": "application/json"})
        data = json.dumps({"payment_type": "bank_transfer", "bank_transfer": {"bank": "bca"},
                           "transaction_details": {"order_id": order, "gross_amount": AMOUNT}}).encode()
    reply = _send(Request(url, data=data, headers=headers))
    try:
        state = reply["transaction_status"]
        transaction = reply["transaction_id"]
        if (str(reply["status_code"]) not in ("200", "201") or reply["order_id"] != order
                or not isinstance(transaction, str) or not transaction
                or Decimal(str(reply["gross_amount"])) != AMOUNT or reply["currency"] != "IDR"
                or state not in ("pending", "settlement")
                or reply.get("fraud_status", "accept") != "accept"):
            raise ValueError()
    except (InvalidOperation, KeyError, TypeError, ValueError):
        raise SandboxError("Unconfirmed or mismatched sandbox response. Check order status.") from None
    return {"order_id": order, "transaction_id": transaction, "transaction_status": state,
            "paid": state == "settlement"}


# Listen only on loopback with an ephemeral port. The generated server and the
# HTTP client never receive the provider credential.
LAUNCH = """
import {Server} from 'node:http';
const listen = Server.prototype.listen;
Server.prototype.listen = function() {
  return listen.call(this,0,'127.0.0.1',()=>console.log(this.address().port));
};
await import('./server.ts');
"""


def exercise(server_key, key):
    token = secrets.token_hex(24)
    graph = parse(Path(__file__).with_name("midtrans.aks").read_text(encoding="utf-8"))
    if check(graph):
        raise SandboxError("Sandbox graph failed validation.")
    calls = []
    failures = []

    class Bridge(BaseHTTPRequestHandler):
        def do_POST(self):
            if self.path != "/charge" or self.headers.get("Idempotency-Key") != key or calls:
                return self.send_error(409)
            calls.append(key)
            size = int(self.headers.get("Content-Length", 0))
            if not 0 < size < 1024 or json.loads(self.rfile.read(size)).get("total") != AMOUNT:
                return self.send_error(422)
            try:
                value = json.dumps(request(server_key, key, charge=True)).encode()
            except SandboxError as err:
                failures.append(err)
                return self.send_error(502)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(value)))
            self.end_headers()
            self.wfile.write(value)

        def log_message(self, *args):
            pass

    with tempfile.TemporaryDirectory() as folder, HTTPServer(("127.0.0.1", 0), Bridge) as bridge:
        build(graph, folder)
        env = {k: v for k, v in os.environ.items()
               if k.upper() in ("PATH", "SYSTEMROOT", "TEMP", "TMP", "WINDIR")}
        env.update(AKSIR_TOKEN_ADMIN=token, AKSIR_DB=str(Path(folder) / "checkout.db"),
                   AKSIR_PORT_SANDBOX_URL=f"http://127.0.0.1:{bridge.server_port}/charge")
        with subprocess.Popen(["node", "--input-type=module", "-e", LAUNCH], cwd=folder,
                              stdout=subprocess.PIPE, text=True, env=env) as proc:
            thread = threading.Thread(target=bridge.serve_forever, daemon=True)
            thread.start()
            try:
                port = int(proc.stdout.readline())
                opener = build_opener(ProxyHandler({}), NoRedirect())
                def checkout():
                    req = Request(f"http://127.0.0.1:{port}/checkout",
                                  data=json.dumps({"total": AMOUNT}).encode(),
                                  headers={"Authorization": "Bearer " + token, "Idempotency-Key": key,
                                           "Content-Type": "application/json"})
                    with opener.open(req, timeout=20) as response:
                        return json.load(response)
                result = checkout()
                if result != checkout() or calls != [key]:
                    raise SandboxError("Checkout replay failed.")
            except (OSError, ValueError):
                raise failures[0] if failures else SandboxError("Checkout failed. Look up the original order.")
            finally:
                proc.kill()
                bridge.shutdown()
                thread.join()
    status = request(server_key, key)
    if status["transaction_id"] != result["port"]["transaction_id"]:
        raise SandboxError("Transaction mismatch.")
    return status


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--status", metavar="UUID", help="Only look up an existing sandbox order")
    args = parser.parse_args()
    server = os.environ.get("MIDTRANS_SERVER_KEY", "")
    key = args.status or str(uuid4())
    if not args.status:
        print(f"Sandbox IDR {AMOUNT}. Reconcile with --status {key}", flush=True)
    try:
        print(json.dumps(request(server, key) if args.status else exercise(server, key)))
    except SandboxError as err:
        parser.exit(1, str(err) + "\n")
