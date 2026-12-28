"""Directed outgoing AMP regressions with signed fixtures, SQLite, mock HTTP."""
import asyncio
import base64
import hashlib
import json
import time
import unittest
from unittest.mock import patch, AsyncMock

import httpx
from bitstring import Bits
from bolt11 import Bolt11, decode, encode
from bolt11.models.features import Features
from bolt11.models.tags import TagChar, Tags
from fastapi import HTTPException
from starlette.requests import Request

from backend import amp_payments as amp
import test_lightning_backends as fixture
from test_lightning_backends import HASH, NODE, INSTANCE, app_module as backend, config

SET_A = "ab" * 32
SET_B = "cd" * 32
INFO = {"identity_pubkey": NODE, "chains": [{"network": "mainnet"}], "version": "0.21.8-beta"}


def amp_invoice(*bits, amount=21000, currency="bc", date=None):
    if not bits:
        bits = (9, 15, 30)
    features = Features.from_bitstring(Bits(uint=sum(1 << bit for bit in bits), length=40))
    tags = Tags.from_dict({"p": HASH, "s": "33" * 32, "d": "Synthetic AMP test",
                           "x": 3600})
    # bolt11 2.2.0's from_dict expects a dictionary for feature tags.
    # Add the already constructed raw-bit Features directly on both versions.
    tags.add(TagChar.features, features)
    return encode(Bolt11(currency=currency, date=int(time.time()) if date is None else date,
                         amount_msat=amount, tags=tags), private_key="01" * 32)


def frame(invoice, sid=SET_A, status="SUCCEEDED", value="21000", fee="1200"):
    return {"payment_hash": sid, "payment_request": invoice, "status": status,
            "value_msat": value, "fee_msat": fee, "payment_preimage": "ef" * 32}


def owner_request():
    return Request({"type": "http", "headers": [
        (b"cookie", b"csrf_token=test; " + backend.PAY_UI_COOKIE_NAME.encode() + b"=test-session"),
        (b"x-csrf-token", b"test")]})

# Reuse the fixture setup, not its unrelated test cases.
class AmpTests(unittest.IsolatedAsyncioTestCase):
    setUp = fixture.BackendTests.setUp
    use_lnd_transport = fixture.BackendTests.use_lnd_transport

    def init_amp(self):
        config.save_config({"lightning_backend": {"active": "lnd-default"}})
        self.invoice = amp_invoice()
        self.req = owner_request()
        self.journal = amp.Journal(backend._db_conn)
        self.enterContext(patch.object(backend, "require_pay_auth"))
        self.enterContext(patch.object(backend, "_lnd_getinfo", AsyncMock(return_value=INFO)))
        self.sent = []
        self.native = None
        async def handler(req):
            if req.url.path != "/v2/router/send":
                raise AssertionError(req.url.path)
            self.sent.append(json.loads(req.content))
            if isinstance(self.native, Exception):
                raise self.native
            return self.native
        self.use_lnd_transport(handler)

    async def prepare(self, invoice=None, amount=None):
        p = backend.PayBolt11Request(invoice=invoice or self.invoice,
                                     backend_id="lnd-default", amount_sat=amount)
        response = await backend.prepare_amp_payment(p, self.req)
        return backend.PayBolt11Request(**p.model_dump(exclude={"amp_confirmation","amp_previous_attempt"}),
                                        **{k: v for k,v in json.loads(response.body).items()
                                           if k in ("amp_confirmation", "amp_previous_attempt")})

    async def send(self, p):
        return json.loads((await backend.pay_bolt11(p, self.req)).raw_output)["payment_result"]

    def stream(self, *frames):
        self.native = httpx.Response(200, text="\n".join(json.dumps({"result": x}) for x in frames))

    async def test_native_success_and_duplicate_and_reusable_invoice(self):
        self.init_amp()
        p = await self.prepare()
        self.stream(frame(self.invoice, status="IN_FLIGHT"), frame(self.invoice))
        result = await self.send(p)
        self.assertEqual(result["payment_hash"], SET_A)
        row = self.journal.get(amp.attempt_id(p.amp_confirmation))
        self.assertEqual(row["state"], "settled")
        self.assertEqual(row["set_id"], SET_A)
        self.assertNotIn("preimage", row["evidence_json"])
        self.assertEqual(self.sent[0], {"payment_request": self.invoice, "amp": True,
            "fee_limit_sat": "5000", "timeout_seconds": max(1,min(60,int(backend.LND_REST_TIMEOUT))),
            "no_inflight_updates": False})
        self.assertEqual(await self.send(p), result)
        self.assertEqual(len(self.sent), 1)
        p2 = await self.prepare()
        self.assertEqual(p2.amp_previous_attempt, row["attempt_id"])
        self.stream(frame(self.invoice, SET_B))
        await self.send(p2)
        self.assertEqual(len(self.sent), 2)
        rows = backend.list_tx_history(backend_id="lnd-default")
        self.assertEqual({r["payment_hash"] for r in rows}, {SET_A, SET_B})
        self.assertTrue(all(r["method"] == "amp" and r["status"] == "settled" for r in rows))

    async def test_stale_confirmation_and_parallel_requests(self):
        self.init_amp()
        p1, p2 = await self.prepare(), await self.prepare()
        self.stream(frame(self.invoice))
        results = await asyncio.gather(self.send(p1), self.send(p2), return_exceptions=True)
        self.assertEqual(sum(isinstance(x, dict) for x in results), 1)
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(next(x for x in results if isinstance(x, HTTPException)).detail["code"],
                         "amp_confirmation_required")

    async def test_persist_before_handoff_and_recover_set(self):
        self.init_amp()
        p = await self.prepare()
        aid = amp.attempt_id(p.amp_confirmation)
        journal = self.journal
        async def respond(req):
            row = journal.get(aid)
            self.assertEqual(row["state"], "submitted")
            self.assertIsNone(row["set_id"])
            self.assertEqual(row["invoice_hash"], HASH)
            return httpx.Response(200, text=json.dumps({"result":frame(self.invoice, status="IN_FLIGHT")}))
        self.use_lnd_transport(respond)
        with self.assertRaises(HTTPException) as exc:
            await self.send(p)
        self.assertEqual(exc.exception.detail["code"], "amp_unresolved")
        row = journal.get(aid)
        self.assertEqual((row["state"],row["set_id"]), ("in_flight", SET_A))
        with patch.object(backend, "_track_lnd_payment", AsyncMock(return_value=(False, frame(self.invoice)))) as track:
            self.assertEqual(await backend._check_pending_amp_payment(SET_A, INFO), "lnd_reconcile_settled")
            track.assert_awaited_once_with(SET_A)
        self.assertEqual(journal.get(aid)["state"], "settled")
        self.assertEqual(await self.send(p), backend._amp_result(journal.get(aid)))

    async def test_no_first_frame_is_never_released(self):
        self.init_amp()
        p = await self.prepare()
        self.native = httpx.ReadTimeout("synthetic read interruption")
        with self.assertRaises(HTTPException) as exc:
            await self.send(p)
        self.assertEqual(exc.exception.detail["code"], "amp_unresolved")
        aid = amp.attempt_id(p.amp_confirmation)
        self.assertEqual(self.journal.get(aid)["state"], "submitted")
        with patch.object(backend, "_track_lnd_payment", AsyncMock()) as track:
            self.assertEqual(await backend._check_pending_amp_payment(amp.PREFIX+aid, INFO),
                             "amp_reconcile_unknown")
            track.assert_not_awaited()
        # An unrelated native history payment of the exact invoice isn't proof.
        self.assertIsNone(self.journal.get(aid)["set_id"])
        with self.assertRaises(HTTPException):
            await self.prepare()
        with self.assertRaises(HTTPException):
            await self.send(p)
        self.assertEqual(len(self.sent), 1)

    async def test_terminal_failure_allows_new_confirmed_attempt(self):
        self.init_amp()
        p = await self.prepare()
        self.stream(frame(self.invoice, status="FAILED"))
        with self.assertRaises(HTTPException) as exc:
            await self.send(p)
        self.assertEqual(exc.exception.detail["code"], "amp_failed")
        self.assertEqual(self.journal.get(amp.attempt_id(p.amp_confirmation))["state"], "failed")
        p2 = await self.prepare()
        self.stream(frame(self.invoice, SET_B))
        await self.send(p2)
        with self.assertRaises(HTTPException):
            await self.send(p)
        self.assertEqual(len(self.sent), 2)

    async def test_mismatch_and_fee_ceiling_fail_closed(self):
        self.init_amp()
        p = await self.prepare()
        self.stream(frame(self.invoice, status="IN_FLIGHT"), frame(self.invoice, SET_B))
        with self.assertRaises(HTTPException):
            await self.send(p)
        row = self.journal.get(amp.attempt_id(p.amp_confirmation))
        self.assertEqual((row["state"],row["set_id"]), ("in_flight", SET_A))
        for bad in (frame(self.invoice, fee="5000001"), frame(self.invoice, value="22000"),
                    frame(amp_invoice(amount=25000)), frame(self.invoice, SET_B)):
            self.assertEqual(await backend._check_pending_amp_payment(SET_A, INFO, bad),
                             "amp_reconcile_unknown")
        self.assertEqual(self.journal.get(row["attempt_id"])["state"], "in_flight")
        with self.assertRaises(HTTPException):
            await self.prepare()

    async def test_amountless_and_amount_network_backend_validation(self):
        self.init_amp()
        with self.assertRaises(HTTPException):
            await self.prepare(amount=22)
        with self.assertRaises(HTTPException):
            await self.prepare(invoice=amp_invoice(currency="tb"))
        with self.assertRaises(HTTPException):
            await self.prepare(invoice=amp_invoice(date=int(time.time())-7200))
        with patch.object(backend, "_lnd_getinfo", AsyncMock(return_value={**INFO,"version":"0.13.4-beta"})):
            with self.assertRaises(HTTPException):
                await self.prepare()
        empty = amp_invoice(amount=None)
        with self.assertRaises(HTTPException):
            await self.prepare(invoice=empty)
        p = await self.prepare(invoice=empty, amount=23)
        self.stream(frame(empty, value="23000"))
        await self.send(p)
        self.assertEqual(self.sent[0]["amt_msat"],"23000")
        config.save_config({"lightning_backend":{"active":INSTANCE["id"],"phoenixd":INSTANCE}})
        with self.assertRaises(HTTPException) as exc:
            await backend.pay_bolt11(backend.PayBolt11Request(invoice=self.invoice,backend_id=INSTANCE["id"]),self.req)
        self.assertEqual(exc.exception.detail["code"],"amp_incompatible")
        self.assertEqual(len(self.sent),1)

    async def test_expired_amp_is_rejected_before_confirmation_or_journal(self):
        self.init_amp()
        expired = amp_invoice(date=int(time.time()) - 3601)
        with self.assertRaises(HTTPException) as exc:
            await self.prepare(invoice=expired)
        self.assertEqual(exc.exception.status_code, 400)
        self.assertEqual(exc.exception.detail, {
            "code": "amp_expired", "message": "This AMP invoice has expired.",
        })
        self.assertIsNone(self.journal.head(HASH))
        self.assertEqual(self.sent, [])
        self.assertEqual(backend.list_tx_history(), [])

    async def test_amp_expiry_boundary_rechecked_after_confirmation(self):
        self.init_amp()
        date = 1700000000
        invoice = amp_invoice(date=date)
        boundary = date + 3600
        with patch.object(backend.time, "time", return_value=boundary - 0.001):
            p = await self.prepare(invoice=invoice)
        aid = amp.attempt_id(p.amp_confirmation)
        self.assertIsNone(self.journal.get(aid))
        for now in (boundary, boundary + 1):
            with self.subTest(now=now), patch.object(backend.time, "time", return_value=now):
                with self.assertRaises(HTTPException) as prepared:
                    await self.prepare(invoice=invoice)
                self.assertEqual(prepared.exception.detail["code"], "amp_expired")
                with self.assertRaises(HTTPException) as sent:
                    await self.send(p)
                self.assertEqual(sent.exception.status_code, 400)
                self.assertEqual(sent.exception.detail["code"], "amp_expired")
        self.assertIsNone(self.journal.get(aid))
        self.assertIsNone(self.journal.head(HASH))
        self.assertEqual(self.sent, [])
        self.assertEqual(backend.list_tx_history(), [])

    async def test_expiry_does_not_mask_invalid_amp_evidence(self):
        self.init_amp()
        from bech32 import bech32_decode, bech32_encode
        expired_date = int(time.time()) - 7200
        expired = amp_invoice(date=expired_date)
        hrp, data = bech32_decode(expired)
        # Native BOLT11 signature recovery ID is the last byte; setting
        # its low five bits to 31 makes it invalid even with a valid checksum.
        bad_signature = bech32_encode(hrp, data[:-1] + [31])
        for invoice, amount in (
            (amp_invoice(currency="tb", date=expired_date), None),
            (expired, 22),
            (amp_invoice(amount=None, date=expired_date), None),
            (amp_invoice(9, 15, 30, 31, date=expired_date), None),
            (bad_signature, None),
            # Invalid ECDSA r/s, not just an invalid recovery flag.
            (bech32_encode(hrp, data[:-104] + [0] * 104), None),
        ):
            with self.subTest(case=amount, length=len(invoice)):
                with self.assertRaises(HTTPException) as exc:
                    await self.prepare(invoice=invoice, amount=amount)
                self.assertEqual(exc.exception.status_code, 400)
                self.assertEqual(exc.exception.detail["code"], "amp_invalid")
        # A self-payment is still rejected even if the invoice has expired.
        with patch.object(backend, "_lnd_getinfo", AsyncMock(return_value={
            **INFO, "identity_pubkey": decode(expired).payee,
        })):
            with self.assertRaises(HTTPException) as exc:
                await self.prepare(invoice=expired)
            self.assertEqual(exc.exception.detail["code"], "amp_invalid")
        self.assertIsNone(self.journal.head(HASH))
        self.assertEqual(self.sent, [])
        self.assertEqual(backend.list_tx_history(), [])

    async def test_node_mismatch_and_missing_set_do_not_reconcile(self):
        self.init_amp()
        p = await self.prepare()
        self.stream(frame(self.invoice,status="IN_FLIGHT"))
        with self.assertRaises(HTTPException):
            await self.send(p)
        with patch.object(backend, "_track_lnd_payment", AsyncMock(return_value=(True,None))) as track:
            self.assertEqual(await backend._check_pending_amp_payment(SET_A,{**INFO,"identity_pubkey":"03"+"44"*32}),
                             "lnd_reconcile_identity")
            track.assert_not_awaited()
            self.assertEqual(await backend._check_pending_amp_payment(SET_A,INFO),"amp_reconcile_unknown")

    async def test_prepared_cas_and_generic_amp_reject(self):
        self.init_amp()
        p = await self.prepare()
        spec = backend._amp_payment_spec(p,decode(self.invoice),INFO)
        aid = amp.attempt_id(p.amp_confirmation)
        self.journal.begin(aid,spec,None,self.invoice,"test")
        self.assertEqual(await backend._check_pending_amp_payment(amp.PREFIX+aid,INFO),"lnd_reconcile_failed")
        self.assertFalse(self.journal.mark_submitted(aid))
        with self.assertRaises(HTTPException):
            await backend._pay_bolt11_invoice(payment_request=self.invoice)
        self.assertEqual(self.sent,[])

    async def test_ordinary_features_and_no_confirmation(self):
        self.init_amp()
        for bits, expected in (((9,15,17),False),((9,15),False),((9,15,30),True),((9,15,31),True)):
            decoded = decode(amp_invoice(*bits))
            self.assertEqual(decoded.features.data.uint, sum(1 << bit for bit in bits))
            self.assertEqual(amp.is_amp(decoded),expected)
        p = backend.PayBolt11Request(invoice=self.invoice,backend_id="lnd-default")
        with self.assertRaises(HTTPException) as exc:
            await self.send(p)
        self.assertEqual(exc.exception.detail["code"],"amp_confirmation_required")
        self.assertEqual(self.sent,[])
        self.assertEqual(backend.list_tx_history(),[])

    async def test_known_set_observation_and_snapshot_fence(self):
        self.init_amp()
        p = await self.prepare()
        self.stream(frame(self.invoice,status="IN_FLIGHT"))
        with self.assertRaises(HTTPException):
            await self.send(p)
        # Reconciliation through the periodic native ListPayments snapshot.
        await backend._sync_lnd_payment_history([frame(self.invoice)])
        self.assertEqual(self.journal.get(amp.attempt_id(p.amp_confirmation))["state"],"settled")
        await backend._sync_lnd_payment_history([frame(self.invoice,status="IN_FLIGHT")])
        history, = backend.list_tx_history()
        self.assertEqual((history["status"],history["method"]),("settled","amp"))
        self.assertNotIn("payment_preimage",history["raw_json"])

    async def test_invalid_terminal_details_keep_exact_set_id(self):
        self.init_amp()
        p = await self.prepare()
        self.stream(frame(self.invoice, fee="5000001"))
        with self.assertRaises(HTTPException) as exc:
            await self.send(p)
        self.assertEqual(exc.exception.detail["code"], "amp_unresolved")
        row = self.journal.get(amp.attempt_id(p.amp_confirmation))
        self.assertEqual((row["state"], row["set_id"]), ("in_flight", SET_A))
        self.assertEqual(await backend._check_pending_amp_payment(SET_A, INFO, frame(self.invoice)),
                         "lnd_reconcile_settled")

    async def test_ordinary_and_mpp_native_dispatch_unchanged(self):
        self.init_amp()
        for bits in [(9,15), (9,15,17)]:
            invoice = amp_invoice(*bits)
            async def ordinary(req):
                if req.url.path == "/v1/channels/transactions":
                    return httpx.Response(404,json={"code":5,"message":"Not Found"})
                self.assertEqual(req.url.path, "/v2/router/send")
                self.assertNotIn("amp", json.loads(req.content))
                self.sent.append(json.loads(req.content))
                return httpx.Response(200,json={"result":{
                    "payment_hash":HASH,"status":"SUCCEEDED","value_sat":21,"fee_sat":1}})
            self.use_lnd_transport(ordinary)
            result = await self.send(backend.PayBolt11Request(invoice=invoice, backend_id="lnd-default"))
            self.assertEqual(result["status"], "SUCCEEDED")
            with backend._db_conn() as conn:
                conn.execute("DELETE FROM tx_history")  # Independent signed test scenario.
        self.assertEqual(len(self.sent), 2)
        self.assertEqual(backend.list_tx_history(), [])

    async def test_session_binding_and_unauthorized_prepare(self):
        self.init_amp()
        p = await self.prepare()
        wrong = Request({"type":"http","headers":[
            (b"cookie", b"csrf_token=test; "+backend.PAY_UI_COOKIE_NAME.encode()+b"=other-session"),
            (b"x-csrf-token",b"test")]})
        with self.assertRaises(HTTPException) as exc:
            await backend.pay_bolt11(p, wrong)
        self.assertEqual(exc.exception.detail["code"], "amp_confirmation_required")
        self.assertEqual(self.sent, [])
        missing_csrf = Request({"type":"http","headers":[]})
        with self.assertRaises(HTTPException):
            await backend.prepare_amp_payment(p, missing_csrf)
        with patch.object(backend, "require_pay_auth", side_effect=HTTPException(401)), \
             patch.object(backend, "_lnd_getinfo", AsyncMock()) as info:
            with self.assertRaises(HTTPException):
                await backend.prepare_amp_payment(p, self.req)
            info.assert_not_awaited()
        self.assertEqual(self.sent, [])

    async def test_orphan_pending_journal_blocks_privacy_cleanup(self):
        self.init_amp()
        p = await self.prepare()
        self.native = httpx.ReadTimeout("synthetic interruption")
        with self.assertRaises(HTTPException):
            await self.send(p)
        from backend import privacy_cleanup
        with backend._db_conn() as conn:
            conn.execute("DELETE FROM tx_history")
            with self.assertRaises(privacy_cleanup.CleanupBlocked):
                privacy_cleanup._assert_idle(conn, "lnd-default", int(time.time()))
