"""Directed direct-wallet BOLT11 amount regressions; no real backend access."""
import json
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs

import httpx
from fastapi import HTTPException
from pydantic import ValidationError

import test_lightning_backends as fixture
from test_amp_payments import amp_invoice, owner_request
from test_lightning_backends import app_module as backend, config, HASH, PREIMAGE, INSTANCE


class Bolt11AmountTests(unittest.IsolatedAsyncioTestCase):
    setUp = fixture.BackendTests.setUp
    use_lnd_transport = fixture.BackendTests.use_lnd_transport

    async def test_signed_preview_four_variants_and_sub_sat(self):
        for selected in ("lnd-default", INSTANCE["id"]):
            config.save_config({"lightning_backend": {"active": selected, "phoenixd": INSTANCE}})
            with patch.object(backend, "require_pay_auth"):
                for bits, amp in (((9, 15, 17), False), ((9, 15, 30), True)):
                    for msat in (21000, None, 1):
                        with self.subTest(backend=selected, amp=amp, msat=msat):
                            inv = amp_invoice(*bits, amount=msat)
                            preview = await backend.preview_pay_target(
                                backend.PreviewPayTargetRequest(target=inv), owner_request())
                            self.assertIs(preview["amountless"], msat is None)
                            self.assertIs(preview["amp"], amp)
                            self.assertEqual(preview["amount_sat"], (msat or 0) / 1000)
                            self.assertEqual(preview["titleKey"],
                                "history.amp_invoice" if amp else "history.bolt11_invoice")
        self.assertEqual(self.http_requests, [])

    def use_lnd(self, response_handler):
        config.save_config({"lightning_backend": {"active": "lnd-default"}})
        self.enterContext(patch.object(backend, "require_pay_auth"))
        return self.use_lnd_transport(response_handler)

    async def pay(self, inv, amount=None, backend_id="lnd-default"):
        return await backend.pay_bolt11(
            backend.PayBolt11Request(invoice=inv, amount_sat=amount, backend_id=backend_id),
            owner_request())

    async def test_amountless_lnd_legacy_and_history(self):
        sent = []
        inv = amp_invoice(9, 15, 17, amount=None)
        async def handler(req):
            self.assertEqual(req.url.path, "/v1/channels/transactions")
            sent.append(json.loads(req.content))
            return httpx.Response(200, json={"payment_hash": HASH, "payment_preimage": PREIMAGE})
        self.use_lnd(handler)
        result = await self.pay(inv, 37)
        self.assertEqual(json.loads(result.raw_output)["mode"], "bolt11")
        self.assertEqual(sent, [{"payment_request": inv, "amt": "37"}])
        row = backend.list_tx_history(backend_id="lnd-default")[0]
        self.assertEqual((row["amount_sat"], row["status"]), (37, "settled"))
        with self.assertRaises(HTTPException):
            await self.pay(inv, 37)
        self.assertEqual(len(sent), 1)

    async def test_amountless_lnd_router_fallback_and_fee(self):
        sent = []
        inv = amp_invoice(9, 15, amount=None)
        async def handler(req):
            sent.append((req.url.path, json.loads(req.content)))
            if req.url.path == "/v1/channels/transactions":
                return httpx.Response(404, json={"code": 5, "message": "Not Found"})
            self.assertEqual(req.url.path, "/v2/router/send")
            return httpx.Response(200, json={"result": {
                "payment_hash": HASH, "status": "SUCCEEDED", "value_sat": 42, "fee_sat": 1}})
        self.use_lnd(handler)
        await backend._pay_bolt11_invoice(payment_request=inv, amount_sat_override=42, fee_limit_sat=9)
        self.assertEqual(sent, [
            ("/v1/channels/transactions", {"payment_request": inv, "amt": "42", "fee_limit_sat": "9"}),
            ("/v2/router/send", {"payment_request": inv, "amt": "42", "fee_limit_sat": "9",
                "timeout_seconds": max(1, min(60, int(backend.LND_REST_TIMEOUT)))})])

    async def test_fixed_lnd_invoice_has_no_amount_override(self):
        inv = amp_invoice(9, 15, amount=21000)
        sent = []
        async def handler(req):
            sent.append(json.loads(req.content))
            return httpx.Response(200, json={"payment_hash": HASH, "payment_preimage": PREIMAGE})
        self.use_lnd(handler)
        with self.assertRaises(HTTPException) as error:
            await self.pay(inv, 22)
        self.assertEqual(error.exception.status_code, 400)
        self.assertEqual(sent, [])
        await self.pay(inv)
        self.assertEqual(sent, [{"payment_request": inv}])

    async def test_missing_and_invalid_amount_never_submitted(self):
        inv = amp_invoice(9, 15, amount=None)
        async def unexpected(req):
            self.fail("Invalid amount reached LND")
        calls = self.use_lnd(unexpected)
        with self.assertRaises(HTTPException) as error:
            await self.pay(inv)
        self.assertEqual(error.exception.status_code, 400)
        for value in (0, -1, 1.5, True, "1", backend.MAX_MONEY + 1):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                backend.PayBolt11Request(invoice=inv, amount_sat=value)
        self.assertEqual(calls, [])
        self.assertEqual(backend.list_tx_history(), [])

    async def test_amountless_phoenix_native_amount(self):
        self.enterContext(patch.object(backend, "require_pay_auth"))
        inv = amp_invoice(9, 15, amount=None)
        with self.assertRaises(HTTPException) as error:
            await self.pay(inv, backend_id=INSTANCE["id"])
        self.assertEqual(error.exception.status_code, 400)
        self.assertEqual(self.http_requests, [])
        self.pay_result["recipientAmountSat"] = 37
        await self.pay(inv, 37, INSTANCE["id"])
        calls = [r for r in self.http_requests if r.url.path == "/payinvoice"]
        self.assertEqual(len(calls), 1)
        self.assertEqual(parse_qs(calls[0].content.decode())["amountSat"], ["37"])
        self.assertEqual(backend.list_tx_history(backend_id=INSTANCE["id"])[0]["amount_sat"], 37)
