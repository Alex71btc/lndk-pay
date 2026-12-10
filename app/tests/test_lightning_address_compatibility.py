"""WP2: explicit LNURL, strict BIP353, mapped peers and NWC invoice hashes."""
import asyncio
import base64
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import AsyncMock, patch

import httpx
from fastapi import HTTPException
from backend import app, lnurl_egress, lnurl_pay, nwc_runtime
from tests.test_lnurl_payment_integrity import invoice


class ProtocolIsolationTests(unittest.IsolatedAsyncioTestCase):
    async def test_explicit_lnurl_preview_does_not_wait_for_or_probe_bip353(self):
        with patch.object(app,'_resolve_payment_bip353_address',side_effect=AssertionError('No BIP353 for LNURL')), \
             patch.object(app,'_resolve_compatible_bip353_candidate',side_effect=AssertionError('No unsigned probe')), \
             patch.object(app,'_fetch_lnurl_metadata_from_url',AsyncMock(return_value={'callback':'https://wallet.test/callback'})) as metadata:
            result=await app._resolve_pay_address_methods('alex71btc@strike.me',payment_method='lnurl',allow_unsigned=True)
        self.assertEqual(result['available_methods'],['lnurl'])
        self.assertFalse(result['bolt12']['attempted'])
        metadata.assert_awaited_once()

    async def test_explicit_bip353_preview_never_calls_lnurl(self):
        async def inline(fn,*args):return fn(*args)
        with patch.object(app.asyncio,'to_thread',inline), \
             patch.object(app,'_resolve_payment_bip353_address',return_value='lno1test'), \
             patch.object(app,'_fetch_lnurl_metadata_from_url',AsyncMock(side_effect=AssertionError('No LNURL fallback'))):
            result=await app._resolve_pay_address_methods('alice@wallet.test',payment_method='bolt12')
        self.assertEqual(result['available_methods'],['bolt12'])
        self.assertFalse(result['lnurl']['attempted'])

    async def test_explicit_lnurl_payment_bypasses_dnssec_for_each_reported_address(self):
        with patch.object(app,'require_pay_auth'), patch.object(app,'_require_csrf'), \
             patch.object(app.lightning_backends,'selected',return_value=None), \
             patch.object(app,'_resolve_payment_bip353_address',side_effect=AssertionError('No BIP353')), \
             patch.object(app,'_pay_address_via_lnurl',AsyncMock(return_value=app.PayOfferResponse(resolved_offer='test',raw_output='{}'))) as pay:
            for target in ('sats@lawallet.alex71btc.com','sats@la.alex71btc.com','alex71btc@strike.me','alex71btc@getalby.com'):
                await app.pay_address(app.PayAddressRequest(target=target,amount_sat=21,payment_method='lnurl'),None)
        self.assertEqual(pay.await_count,4)


class MappedPeerTests(unittest.IsolatedAsyncioTestCase):
    async def test_os_mapped_public_peers_are_canonicalized_and_deduplicated(self):
        original=httpx.AsyncClient;requests=[]
        def respond(request):
            requests.append(request)
            return httpx.Response(200,json={'ok':True})
        with patch.object(lnurl_egress,'_resolve',AsyncMock(return_value=['::ffff:188.114.96.3','188.114.96.3','2606:4700::1111'])), \
             patch.object(lnurl_egress.httpx,'AsyncClient',side_effect=lambda **kw:original(transport=httpx.MockTransport(respond),**kw)):
            response=await lnurl_egress.get('https://lawallet.alex71btc.com/metadata',timeout=1)
        self.assertEqual(response.status_code,200)
        self.assertEqual(requests[0].url.host,'188.114.96.3')
        self.assertEqual(requests[0].headers['host'],'lawallet.alex71btc.com')
        self.assertEqual(requests[0].extensions['sni_hostname'],'lawallet.alex71btc.com')

    async def test_mapped_private_special_and_mixed_peers_remain_blocked(self):
        for peer in ('::ffff:127.0.0.1','::ffff:10.0.0.1','::ffff:192.168.1.1',
                     '::ffff:169.254.169.254','::ffff:100.64.0.1','::ffff:198.18.0.1',
                     '64:ff9b::a00:1','2002:7f00:1::'):
            with self.subTest(peer=peer), patch.object(lnurl_egress,'_resolve',AsyncMock(return_value=['188.114.96.3',peer])), \
                 patch.object(lnurl_egress.httpx,'AsyncClient',side_effect=AssertionError('Must reject before connecting')):
                with self.assertRaises(HTTPException):await lnurl_egress.get('https://wallet.test/',timeout=1)


class CallbackDiagnosticsTests(unittest.TestCase):
    def test_exact_lawallet_failure_is_distinct_from_invalid_bolt11(self):
        response=httpx.Response(503,json={'success':False,'error':{'message':'Wallet returned inconsistent payment hashes','code':'SERVICE_UNAVAILABLE'}})
        with self.assertRaises(HTTPException) as caught:lnurl_pay.callback_invoice_response(response)
        self.assertEqual(caught.exception.detail['code'],'lnurl_service_invoice_hash')
        self.assertEqual(caught.exception.detail['http_status'],503)

    def test_http_status_is_visible_without_leaking_remote_body(self):
        for status in (400,401,403,429,500,502,503):
            with self.subTest(status=status),self.assertRaises(HTTPException) as caught:
                lnurl_pay.callback_invoice_response(httpx.Response(status,text='<html>private-token</html>'))
            self.assertEqual(caught.exception.detail['http_status'],status)
            self.assertNotIn('private-token',str(caught.exception.detail))

    def test_malformed_success_still_uses_invoice_integrity_rejection(self):
        with self.assertRaises(HTTPException) as caught:
            lnurl_pay.callback_invoice_response(httpx.Response(200,json={'pr':None}))
        self.assertEqual(caught.exception.detail['code'],'lnurl_invoice_invalid')


class NwcHashTests(unittest.IsolatedAsyncioTestCase):
    async def test_lnd_base64_and_uppercase_hashes_are_returned_as_matching_hex(self):
        raw=invoice(description=True)
        from bolt11 import decode
        expected=decode(raw).payment_hash
        for encoded in (base64.b64encode(bytes.fromhex(expected)).decode(),expected.upper(),expected):
            with self.subTest(encoding=encoded), \
                 patch.object(app,'_create_bolt11_invoice',AsyncMock(return_value={'payment_request':raw,'payment_hash':encoded})), \
                 patch.object(nwc_runtime,'_send_nwc_success',AsyncMock()) as success, \
                 patch.object(nwc_runtime,'_send_nwc_error',AsyncMock()) as error:
                await nwc_runtime._handle_make_invoice_request(None,{}, {'permissions':{'get_info':True}}, {'amount':21000})
                result=success.await_args.args[-1]
                self.assertEqual(result['payment_hash'],expected)
                self.assertEqual(result['invoice'],raw)
                self.assertEqual(result['amount'],21000)
                error.assert_not_awaited()

    async def test_nwc_receive_permission_is_unchanged(self):
        with patch.object(app,'_create_bolt11_invoice',AsyncMock()) as create, \
             patch.object(nwc_runtime,'_send_nwc_error',AsyncMock()) as error:
            await nwc_runtime._handle_make_invoice_request(None,{}, {'permissions':{'get_info':False}}, {'amount':21000})
        create.assert_not_awaited()
        self.assertEqual(error.await_args.args[2],'RESTRICTED')


if __name__=='__main__':unittest.main()
