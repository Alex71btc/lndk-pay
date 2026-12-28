"""Directed native receive AMP coverage using signed invoices and mock LND."""
import base64
import json
import time
import unittest
from urllib.parse import parse_qs
from unittest.mock import patch, AsyncMock

import httpx
from bitstring import Bits
from bolt11 import Bolt11, decode, encode
from bolt11.models.features import Features
from bolt11.models.tags import Tags, TagChar
from fastapi import HTTPException
from pydantic import ValidationError
from starlette.requests import Request

import test_lightning_backends as fixture
from test_amp_payments import owner_request
from test_lightning_backends import app_module as backend, config, HASH, INSTANCE
from backend import amp_invoices

def signed(*, amount=21, expiry=2592000, memo="Test AMP", bits=(9, 15, 30), currency="bc"):
    tags = Tags.from_dict({"p": HASH, "s": "33"*32, "d": memo, "x": expiry})
    tags.add(TagChar.features, Features.from_bitstring(Bits(uint=sum(1 << bit for bit in bits), length=40)))
    return encode(Bolt11(currency=currency,date=int(time.time()),
        amount_msat=None if amount is None else amount*1000,tags=tags),private_key="01"*32)


class AmpInvoiceCreationTests(unittest.IsolatedAsyncioTestCase):
    setUp = fixture.BackendTests.setUp
    use_lnd_transport = fixture.BackendTests.use_lnd_transport

    def init_lnd(self, invoice, *, version="0.21.8-beta", node_id=None, payment_hash=HASH):
        config.save_config({"lightning_backend":{"active":"lnd-default"}})
        self.sent=[]
        self.enterContext(patch.object(backend,"require_pay_auth"))
        self.info = {"identity_pubkey":node_id or decode(invoice).payee,"chains":[{"network":"mainnet"}],"version":version,"features":{"31":{"name":"amp","is_known":True}}}
        self.enterContext(patch.object(backend,"_lnd_getinfo",AsyncMock(return_value=self.info)))
        async def handler(req):
            self.assertEqual(req.url.path, "/v1/invoices")
            self.sent.append(json.loads(req.content))
            return httpx.Response(200,json={"payment_request":invoice,
                "r_hash":base64.b64encode(bytes.fromhex(payment_hash)).decode()})
        self.use_lnd_transport(handler)

    def payload(self, amount=21, **kwargs):
        return backend.CreateInvoiceRequest(backend_id="lnd-default",amount_sat=amount,
            is_amp=True,memo="Test AMP",**kwargs)

    async def test_fixed_native_amp_default_expiry_no_history(self):
        inv=signed()
        self.init_lnd(inv)
        result=await backend.create_invoice(self.payload(),owner_request())
        self.assertTrue(result.is_amp)
        self.assertEqual(result.payment_request,inv)
        self.assertIsNotNone(result.expires_at)
        self.assertEqual(self.sent,[{"value":"21","memo":"Test AMP","expiry":"2592000","is_amp":True}])
        self.assertEqual(backend.list_tx_history(),[])

    async def test_variable_native_amp_custom_expiry(self):
        inv=signed(amount=None,expiry=31536000,bits=(9,15,31))
        self.init_lnd(inv)
        result=await backend.create_invoice(self.payload(None,expiry=31536000),owner_request())
        self.assertTrue(result.is_amp)
        self.assertIsNone(decode(result.payment_request).amount_msat)
        self.assertEqual(self.sent,[{"value":"0","memo":"Test AMP","expiry":"31536000","is_amp":True}])
        self.assertEqual(backend.list_tx_history(),[])

    async def test_ordinary_creation_preserves_existing_wire_and_history(self):
        inv=signed(bits=(9,15),expiry=3600)
        self.init_lnd(inv)
        result=await backend.create_invoice(backend.CreateInvoiceRequest(amount_sat=21,memo="Test AMP"),owner_request())
        self.assertFalse(result.is_amp)
        self.assertEqual(self.sent,[{"value":"21","memo":"Test AMP","expiry":"3600"}])
        self.assertEqual(backend.list_tx_history()[0]["status"],"pending")

    async def test_unsupported_version_and_backend_never_create(self):
        self.init_lnd(signed(),version="0.13.4-beta")
        self.assertFalse(await backend._amp_receive_available("lnd-default"))
        with self.assertRaises(HTTPException):
            await backend.create_invoice(self.payload(),owner_request())
        self.info["version"]="0.14.0-beta"
        self.assertTrue(await backend._amp_receive_available("lnd-default"))
        self.info["features"]={"17":{}}
        self.assertFalse(await backend._amp_receive_available("lnd-default"))
        with self.assertRaises(HTTPException):
            await backend.create_invoice(self.payload(),owner_request())
        self.info["features"]={"31":{}}
        self.assertFalse(await backend._amp_receive_available(INSTANCE["id"]))
        config.save_config({"lightning_backend":{"active":INSTANCE["id"],"phoenixd":INSTANCE}})
        for target in ("lnd-default",INSTANCE["id"],None):
            with self.assertRaises(HTTPException):
                await backend.create_invoice(backend.CreateInvoiceRequest(backend_id=target,amount_sat=21,is_amp=True),owner_request())
        self.assertEqual(self.sent,[])
        self.assertEqual(self.http_requests,[])

    async def test_bad_amount_expiry_memo_and_missing_amount(self):
        for amp in (False, True):
            for value in (-1,True,False,"21","0","", "foo",1.0,1.5,backend.MAX_MONEY+1):
                with self.subTest(amp=amp,amount=value),self.assertRaises(ValidationError):
                    backend.CreateInvoiceRequest(amount_sat=value,is_amp=amp)
            with self.assertRaises(ValidationError):
                backend.CreateInvoiceRequest(is_amp=amp)
        for value in (0,-1,True,"3600",1.5,31536001):
            with self.subTest(expiry=value),self.assertRaises(ValidationError):
                self.payload(expiry=value)
        for extra in ({"is_amp":True,"memo":"x"*201},):
            with self.assertRaises(ValidationError):
                backend.CreateInvoiceRequest(**({"amount_sat":21}|extra))

    async def test_amountless_lnd_ordinary_null_and_zero(self):
        inv=signed(amount=None,bits=(9,15),expiry=3600)
        self.init_lnd(inv)
        for amount in (None,0):
            result=await backend.create_invoice(backend.CreateInvoiceRequest(
                backend_id="lnd-default",amount_sat=amount,memo="Test AMP"),owner_request())
            self.assertFalse(result.is_amp)
            self.assertIsNone(decode(result.payment_request).amount_msat)
            self.assertEqual(self.sent[-1],{"value":"0","memo":"Test AMP","expiry":"3600"})
            row=backend.list_tx_history()[0]
            self.assertEqual((row["status"],row["amount_sat"],row["backend_id"]),("pending",0,"lnd-default"))

    async def test_amountless_amp_explicit_zero(self):
        inv=signed(amount=None)
        self.init_lnd(inv)
        result=await backend.create_invoice(self.payload(0),owner_request())
        self.assertTrue(result.is_amp)
        self.assertIsNone(decode(result.payment_request).amount_msat)
        self.assertEqual(self.sent[0]["value"],"0")
        self.assertEqual(backend.list_tx_history(),[])

    async def test_phoenix_native_fixed(self):
        await self.check_phoenix_amounts((21,))

    async def test_phoenix_native_amountless(self):
        await self.check_phoenix_amounts((None,0))

    async def check_phoenix_amounts(self, amounts):
        with patch.object(backend,"require_pay_auth"), patch.object(backend,"_read_macaroon_hex",side_effect=AssertionError("LND accessed")):
            for amount in amounts:
                self.invoice=signed(amount=21 if amount==21 else None,bits=(9,15),expiry=3600)
                result=await backend.create_invoice(backend.CreateInvoiceRequest(
                    backend_id=INSTANCE["id"],amount_sat=amount,memo="Test AMP"),owner_request())
                self.assertFalse(result.is_amp)
                self.assertEqual(decode(result.payment_request).amount_msat,21000 if amount==21 else None)
                req=self.http_requests[-1]
                self.assertEqual(req.url.path,"/createinvoice")
                form=parse_qs(req.content.decode())
                self.assertEqual(form,{"description":["Test AMP"],"expirySeconds":["3600"],**({"amountSat":["21"]} if amount==21 else {})})
                row=backend.list_tx_history()[0]
                self.assertEqual((row["status"],row["amount_sat"],row["backend_id"]),("pending",amount or 0,INSTANCE["id"]))
            with self.assertRaises(HTTPException) as err:
                await backend.create_invoice(backend.CreateInvoiceRequest(
                    backend_id="lnd-default",amount_sat=None),owner_request())
            self.assertEqual(err.exception.status_code,409)
            self.assertEqual(len([r for r in self.http_requests if r.url.path=="/createinvoice"]),len(amounts))

    async def test_amountless_wrong_native_response_rejected(self):
        self.init_lnd(signed(amount=21,bits=(9,15),expiry=3600))
        with self.assertRaises(HTTPException) as err:
            await backend.create_invoice(backend.CreateInvoiceRequest(amount_sat=None),owner_request())
        self.assertEqual(err.exception.status_code,502)
        self.assertEqual(backend.list_tx_history(),[])

    async def test_phoenix_wrong_native_response_rejected(self):
        self.enterContext(patch.object(backend,"require_pay_auth"))
        self.invoice=signed(amount=None,bits=(9,15,30),expiry=3600)
        with self.assertRaises(HTTPException) as err:
            await backend.create_invoice(backend.CreateInvoiceRequest(backend_id=INSTANCE["id"],amount_sat=0),owner_request())
        self.assertEqual(err.exception.status_code,502)
        self.assertEqual(backend.list_tx_history(),[])

    async def test_auth_csrf_no_dispatch(self):
        self.init_lnd(signed())
        with patch.object(backend,"require_pay_auth",side_effect=HTTPException(401)):
            with self.assertRaises(HTTPException) as error:
                await backend.create_invoice(self.payload(),owner_request())
            self.assertEqual(error.exception.status_code,401)
        with self.assertRaises(HTTPException) as error:
            await backend.create_invoice(self.payload(),Request({"type":"http","headers":[]}))
        self.assertEqual(error.exception.status_code,403)
        self.assertEqual(self.sent,[])

    async def test_wrong_native_invoice_rejected_without_history(self):
        for changes in ({"bits":(9,15)},{"bits":(9,15,30,31)},{"amount":22},
                        {"amount":None},{"expiry":3600},{"memo":"other"},{"currency":"tb"}):
            with self.subTest(changes=changes):
                inv=signed(**changes)
                self.init_lnd(inv)
                with self.assertRaises(HTTPException) as err:
                    await backend.create_invoice(self.payload(),owner_request())
                self.assertEqual(err.exception.status_code,502)
                self.assertEqual(len(self.sent),1)
                self.assertEqual(backend.list_tx_history(),[])

    async def test_wrong_native_identity_or_hash_never_returned(self):
        inv=signed()
        for overrides in ({"node_id":"02"+"22"*32},{"payment_hash":"ab"*32}):
            with self.subTest(overrides=overrides):
                self.init_lnd(inv,**overrides)
                with self.assertRaises(HTTPException) as error:
                    await backend.create_invoice(self.payload(),owner_request())
                self.assertEqual(error.exception.status_code,502)
                self.assertEqual(len(self.sent),1)
                self.assertEqual(backend.list_tx_history(),[])

    async def test_amp_aggregates_do_not_change_history_or_notify(self):
        inv=signed(amount=None)
        self.init_lnd(inv)
        aggregate={"r_hash":HASH,"payment_request":inv,"is_amp":True,"state":"SETTLED",
            "settled":True,"value":"0","amt_paid_sat":"42","amp_invoice_state":{"a"*64:{"state":"SETTLED"}}}
        with patch.object(backend.companion_push,"queue_settled_payment") as notify:
            self.assertFalse(backend._upsert_invoice_history(aggregate))
            self.assertEqual(backend.list_tx_history(),[])
            # Preserve a previously imported legacy history row without rewriting it.
            ordinary={"r_hash":HASH,"memo":"old","value":"1","state":"OPEN","creation_date":"1"}
            backend._upsert_invoice_history(ordinary,notify=False)
            old=backend.list_tx_history()[0]
            for evidence in ({"is_amp":True},{"amp_invoice_state":{"a"*64:{}}},
                             {"features":{"30":{}}},{"payment_request":inv},
                             {"htlcs":[{"amp":{"set_id":"a"*64}}]}):
                raw={"r_hash":HASH,"value":"0","state":"SETTLED","settled":True,**evidence}
                self.assertFalse(backend._upsert_invoice_history(raw))
                self.assertEqual(backend.list_tx_history()[0],old)
            notify.assert_not_called()
