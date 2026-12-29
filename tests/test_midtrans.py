"""Run the generated checkout. Substitute only the external Midtrans transport."""
import base64
import json
import shutil
import unittest
from unittest.mock import patch
from uuid import uuid4

from examples import midtrans_sandbox as mid


class Sandbox(unittest.TestCase):
    def setUp(self):
        self.key = str(uuid4())
        self.server_key = "SB-Mid-server-test-only"
        self.reply = {"order_id": "aksir-" + self.key, "gross_amount": "10000.00",
                      "transaction_id": "provider-123", "transaction_status": "pending",
                      "status_code": "201", "currency": "IDR", "fraud_status": "accept",
                      "va_numbers": [{"bank": "bca", "va_number": "do-not-cache"}]}

    @unittest.skipUnless(shutil.which("node"), "requires Node")
    def test_checkout_replay_and_status(self):
        with patch.object(mid, "_send", side_effect=[self.reply, {**self.reply,"status_code":"200"}]) as send:
            result = mid.exercise(self.server_key, self.key)
        self.assertEqual(result, {"order_id":"aksir-"+self.key, "transaction_id":"provider-123",
                                  "transaction_status":"pending", "paid":False})
        self.assertEqual(send.call_count,2)
        charge, read = [call.args[0] for call in send.call_args_list]
        self.assertEqual(charge.full_url,"https://api.sandbox.midtrans.com/v2/charge")
        self.assertEqual(charge.get_header("Idempotency-key"),self.key)
        self.assertEqual(charge.get_header("Authorization"),
                         "Basic "+base64.b64encode((self.server_key+":").encode()).decode())
        self.assertEqual(json.loads(charge.data),{
            "payment_type":"bank_transfer","bank_transfer":{"bank":"bca"},
            "transaction_details":{"order_id":"aksir-"+self.key,"gross_amount":10000}})
        self.assertEqual(read.get_method(),"GET")
        self.assertEqual(read.full_url,"https://api.sandbox.midtrans.com/v2/aksir-"+self.key+"/status")

    def test_settlement_requires_matching_order_amount_and_currency(self):
        settled = {**self.reply,"transaction_status":"settlement","status_code":"200"}
        with patch.object(mid, "_send", return_value=settled):
            self.assertTrue(mid.request(self.server_key,self.key)["paid"])
        for update in ({"order_id":"other"},{"currency":"USD"},{"gross_amount":"1"},
                       {"fraud_status":"deny"},{"status_code":"202"},{"transaction_id":""},
                       {"transaction_status":"deny"},{"status_code":"401"}):
            with self.subTest(update=update), patch.object(mid, "_send", return_value={**settled,**update}):
                with self.assertRaises(mid.SandboxError):
                    mid.request(self.server_key,self.key)

    def test_reject_non_sandbox_key_or_invalid_order_before_network(self):
        with patch.object(mid, "_send") as send:
            for server, key in [("Mid-server-invalid",self.key),("",self.key),
                                (self.server_key,"bad/key")]:
                with self.assertRaises(mid.SandboxError):
                    mid.request(server,key,charge=True)
            send.assert_not_called()
