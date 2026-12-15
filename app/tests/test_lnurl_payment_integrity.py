"""Synthetic LNURL invoices and simulated handoffs only; no wallets or funds."""
import hashlib
import json
import re
import subprocess
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

import httpx
from bech32 import CHARSET, bech32_decode, bech32_encode, convertbits
from bolt11 import Bolt11, encode
from bolt11.models.tags import Tags
from coincurve import PrivateKey
from fastapi import HTTPException

from backend import app, lnurl_pay, lnurl_egress

NOW = int(time.time())
KEY = '01' * 32
METADATA = '[ ["text/plain", "Kaffee ☕ / café"], ["text/identifier", "alice@wallet.test"] ]'
URL = 'https://wallet.test/.well-known/lnurlp/alice'
CALLBACK = 'https://wallet.test/callback'
INSTANCE = {'id': 'phoenixd-test'}


def invoice(amount=21000, *, metadata=METADATA, currency='bc', date=NOW,
            expiry=3600, description=False, extra_tags=None):
    fields = {'p': '11' * 32, 's': '22' * 32}
    fields.update({'d': description if isinstance(description, str) else 'Test'}
                  if description else {'h': hashlib.sha256(metadata.encode()).hexdigest()})
    if expiry is not None:
        fields['x'] = expiry
    tags = Tags.from_dict(fields)
    for tag in extra_tags or []:
        tags.add(*tag)
    return encode(Bolt11(currency=currency, date=date, amount_msat=amount, tags=tags), private_key=KEY, ignore_exceptions=bool(extra_tags))


def resign(value, *, suffix=(), hrp=None, signature=None):
    original_hrp, words = bech32_decode(value)
    hrp = hrp or original_hrp
    data = words[:-104] + list(suffix)
    signature = signature or PrivateKey(bytes.fromhex(KEY)).sign_recoverable(
        hrp.encode() + bytes(convertbits(data, 5, 8, True)))
    return bech32_encode(hrp, data + convertbits(signature, 8, 5, True))


def payee_field(key):
    words = convertbits(key.public_key.format(), 8, 5, True)
    return [CHARSET.index('n'), len(words) // 32, len(words) % 32] + words


def high_s(value):
    _, words = bech32_decode(value)
    signature = bytes(convertbits(words[-104:], 5, 8, False))
    order = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    changed = signature[:32] + (order - int.from_bytes(signature[32:64], 'big')).to_bytes(32, 'big')
    return resign(value, signature=changed + bytes([signature[64] ^ 1]))


class InvoiceValidationTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(lnurl_pay.time, 'time', return_value=NOW))

    def validate(self, value, *, metadata=METADATA, network='mainnet'):
        return lnurl_pay.validate_invoice(value, amount_msat=21000, metadata=metadata, network=network)

    def assert_rejected(self, value, reason, **kwargs):
        with self.assertRaises(HTTPException) as caught:
            self.validate(value, **kwargs)
        self.assertEqual(caught.exception.detail['code'], 'lnurl_invoice_' + reason)
        self.assertNotIn(METADATA, str(caught.exception.detail))
        self.assertNotIn(str(value), str(caught.exception.detail))

    def test_exact_amount_and_original_utf8_metadata_are_accepted(self):
        self.assertEqual(self.validate(invoice()).amount_msat, 21000)
        self.assertEqual(self.validate(invoice().upper()).amount_msat, 21000)

    def test_higher_lower_and_fractional_sat_amounts_are_rejected_exactly(self):
        for amount in (500_000_000, 22000, 20000, 21001, 20999, 1):
            with self.subTest(amount=amount):
                self.assert_rejected(invoice(amount), 'amount')

    def test_amountless_is_rejected(self):
        self.assert_rejected(invoice(None), 'amount')

    def test_wrong_metadata_hash_is_rejected(self):
        self.assert_rejected(invoice(metadata='[]'), 'metadata')

    def test_signed_text_description_without_hash_is_accepted(self):
        for description in ('Wallet of Satoshi: alice', 'payment comment ☕'):
            with self.subTest(description=description):
                decoded = self.validate(invoice(description=description))
                self.assertIsNone(decoded.description_hash)
                self.assertEqual(decoded.description, description)

    def test_text_description_does_not_bypass_other_validation(self):
        self.assert_rejected(invoice(20999, description=True), 'amount')
        self.assert_rejected(invoice(None, description=True), 'amount')
        self.assert_rejected(invoice(date=NOW-3601, description=True), 'expired')
        self.assert_rejected(invoice(currency='tb', description=True), 'network')
        self.assert_rejected(resign(invoice(description=True), signature=b'\x00'*65), 'invalid')
        for raw in (None, '', [], {}, 23, '\ud800'):
            with self.subTest(raw=raw):
                self.assert_rejected(invoice(description=True), 'metadata', metadata=raw)

    def test_metadata_is_never_normalized_or_reserialized(self):
        compact = json.dumps(json.loads(METADATA), ensure_ascii=False, separators=(',', ':'))
        self.assert_rejected(invoice(metadata=compact), 'metadata')
        escaped = METADATA.replace('☕', r'\u2615')
        self.assert_rejected(invoice(metadata=escaped), 'metadata')
        for raw in (None, '', [], {}, 23):
            with self.subTest(raw=raw):
                self.assert_rejected(invoice(), 'metadata', metadata=raw)

    def test_explicit_and_default_expiry_and_exact_boundary(self):
        for value in (invoice(date=NOW-3601), invoice(date=NOW-3601, expiry=None),
                      invoice(date=NOW-3600, expiry=None),
                      resign(invoice(expiry=None), suffix=[CHARSET.index('x'), 0, 1, 0])):
            self.assert_rejected(value, 'expired')
        self.validate(invoice(date=NOW-3599, expiry=None))
        self.validate(invoice(date=NOW-3599))

    def test_network_matches_the_selected_backend_and_unknown_is_rejected(self):
        for currency, network in (('bc', 'mainnet'), ('bc', 'bitcoin'),
                                  ('tb', 'testnet'), ('tb', 'testnet3'), ('bcrt', 'regtest')):
            self.validate(invoice(currency=currency), network=network)
        for currency in ('tb', 'bcrt'):
            self.assert_rejected(invoice(currency=currency), 'network')
        for network in (None, '', 'signet', 'unknown'):
            self.assert_rejected(invoice(), 'network_unknown', network=network)

    def test_signature_verified_with_recovered_and_explicit_payee(self):
        self.validate(resign(invoice(), suffix=payee_field(PrivateKey(bytes.fromhex(KEY)))))
        self.assert_rejected(resign(invoice(), suffix=payee_field(PrivateKey(b'\x02'*32))), 'invalid')
        self.assert_rejected(resign(invoice(), signature=b'\x00'*65), 'invalid')
        self.assert_rejected(resign(invoice(), signature=b'\x01'*64+b'\x04'), 'invalid')

    def test_explicit_payee_requires_low_s_but_recovered_signatures_allow_high_s(self):
        value = high_s(invoice())
        decoded = self.validate(value)
        self.assertEqual(decoded.payee, PrivateKey(bytes.fromhex(KEY)).public_key.format().hex())
        self.assertEqual(decoded.signature.signature_data,
                         bytes(convertbits(bech32_decode(value)[1][-104:], 5, 8, False)))
        explicit = resign(invoice(), suffix=payee_field(PrivateKey(bytes.fromhex(KEY))))
        self.assert_rejected(high_s(explicit), 'invalid')

    def test_malformed_checksum_invoice_and_value_types_are_rejected(self):
        value = invoice()
        for invalid in (value[:-1] + ('q' if value[-1] != 'q' else 'p'), 'lnbc1bad', None, {}, 42):
            with self.subTest(invalid=invalid):
                self.assert_rejected(invalid, 'invalid')

    def test_pico_amount_cannot_be_truncated_to_the_confirmed_msat(self):
        self.assert_rejected(resign(invoice(), hrp='lnbc210001p'), 'invalid')

    def test_duplicate_or_conflicting_binding_and_expiry_are_rejected(self):
        from bolt11.models.tags import TagChar
        for extra in ([(TagChar.description_hash, '33'*32)],
                      [(TagChar.description, 'other')],
                      [(TagChar.expire_time, 9000)],
                      [(TagChar.payment_hash, '33'*32)]):
            self.assert_rejected(invoice(extra_tags=extra), 'invalid')
        for extra in ([(TagChar.description, 'other')],
                      [(TagChar.description_hash, '33'*32)]):
            self.assert_rejected(invoice(description=True, extra_tags=extra), 'invalid')


class PaymentPathTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.enterContext(patch.object(lnurl_pay.time, 'time', return_value=NOW))
        self.enterContext(patch.object(app, 'require_pay_auth'))
        self.enterContext(patch.object(app, '_require_csrf'))
        self.enterContext(patch.object(app, 'load_config', return_value={}))
        self.selected = self.enterContext(patch.object(app.lightning_backends, 'selected'))
        self.lnd = self.enterContext(patch.object(app, '_pay_bolt11_invoice', AsyncMock(return_value={'status': 'SUCCEEDED'})))
        self.phoenix = Mock(pay=AsyncMock(return_value={'status': 'SUCCEEDED'}), pay_offer=AsyncMock())
        self.enterContext(patch.object(app, '_phoenix_backend', return_value=self.phoenix))
        self.lnd_info = self.enterContext(patch.object(app, '_lnd_getinfo', AsyncMock(return_value={'chains': [{'network': 'mainnet'}]})))
        client = Mock(get_info=AsyncMock(return_value={'chain': 'mainnet'}))
        self.phoenix_info = client.get_info
        self.checked = self.enterContext(patch.object(app.lightning_backends, 'checked_client', AsyncMock(return_value=(client, 'node'))))
        self.enterContext(patch.object(app.asyncio, 'to_thread', AsyncMock(side_effect=lambda fn, *args: fn(*args))))
        self.bip353 = self.enterContext(patch.object(app, '_resolve_payment_bip353_address', side_effect=HTTPException(404, 'no record')))
        self.normalized = self.enterContext(patch.object(app, '_normalize_offer_or_hrn', side_effect=HTTPException(404, 'no record')))
        self.offer = self.enterContext(patch.object(app, '_submit_lnd_offer', AsyncMock()))
        self.requests = []
        self.value = invoice()
        self.metadata = METADATA
        self.callback_payload = None
        self.callback_text = None
        self.callback_url = CALLBACK
        self.enterContext(patch.object(lnurl_egress, "_resolve", AsyncMock(return_value=["93.184.216.34"])))
        original = httpx.AsyncClient
        def respond(request):
            self.requests.append(request)
            if request.url.path == '/.well-known/lnurlp/alice':
                return httpx.Response(200, json={'tag': 'payRequest', 'callback': self.callback_url,
                    'metadata': self.metadata, 'minSendable': 1000, 'maxSendable': 999999999,
                    'commentAllowed': 10})
            if request.url.path == '/callback':
                if self.callback_text is not None:
                    return httpx.Response(200, text=self.callback_text)
                return httpx.Response(200, json=self.callback_payload if self.callback_payload is not None else {'pr': self.value})
            raise AssertionError('Unexpected HTTP request')
        self.enterContext(patch.object(app.httpx, 'AsyncClient', side_effect=lambda **kw:
            original(transport=httpx.MockTransport(respond), **kw)))

    async def pay(self, backend, path='address', method='lnurl', fallback_status=404):
        self.selected.return_value = INSTANCE if backend == 'phoenix' else None
        self.bip353.side_effect = HTTPException(fallback_status, 'resolution failed')
        self.normalized.side_effect = HTTPException(fallback_status, 'resolution failed')
        if path == 'lnurl':
            return await app.pay_lnurl(app.PayLnurlRequest(
                lnurl=app._encode_lnurl(URL), amount_sat=21, comment='test comment'), None)
        return await app.pay_address(app.PayAddressRequest(
            target='alice@wallet.test', amount_sat=21, payer_note='test comment', payment_method=method), None)

    async def test_invalid_invoices_never_reach_either_backend_in_any_lnurl_path(self):
        values = [invoice(500_000_000), invoice(20000), invoice(21001), invoice(20999),
                  invoice(None), invoice(metadata='[]'),
                  invoice(20000, description=True), invoice(None, description=True),
                  invoice(date=NOW-3601, description=True), invoice(currency='tb', description=True),
                  resign(invoice(description=True), suffix=payee_field(PrivateKey(b'\x02'*32))),
                  invoice(date=NOW-3601), invoice(date=NOW-3601, expiry=None),
                  invoice(currency='tb'), invoice(currency='bcrt'),
                  resign(invoice(), suffix=payee_field(PrivateKey(b'\x02'*32))), 'lnbc1invalid']
        for backend in ('lnd', 'phoenix'):
            for path, method, status in (('lnurl', 'lnurl', 404), ('address', 'lnurl', 404),
                                         ('address', 'auto', 404), ('address', 'auto', 502),
                                         ('address', 'auto', 504)):
                for value in values:
                    with self.subTest(backend=backend, path=path, method=method, status=status, value=value[:16]):
                        self.value = value
                        with self.assertRaises(HTTPException):
                            await self.pay(backend, path, method, status)
        self.lnd.assert_not_awaited()
        self.phoenix.pay.assert_not_awaited()
        self.phoenix.pay_offer.assert_not_awaited()
        self.offer.assert_not_awaited()

    async def test_valid_paths_preserve_invoice_wallet_method_comment_and_amount(self):
        for value in (invoice(), invoice(description='Wallet of Satoshi: alice'),
                      invoice(description='test comme'), high_s(invoice())):
            self.value = value
            for backend in ('lnd', 'phoenix'):
                for path, method in (('lnurl', 'lnurl'), ('address', 'lnurl'), ('address', 'auto')):
                    with self.subTest(backend=backend, path=path, method=method):
                        self.requests.clear()
                        self.lnd.reset_mock()
                        self.phoenix.pay.reset_mock()
                        self.lnd_info.reset_mock()
                        self.checked.reset_mock()
                        result = await self.pay(backend, path, method)
                        self.assertEqual(json.loads(result.raw_output)['mode'], 'lnurl')
                        self.assertEqual(len(self.requests), 2)
                        self.assertEqual(self.requests[-1].url.params['amount'], '21000')
                        self.assertEqual(self.requests[-1].url.params['comment'], 'test comme')
                        target = app._encode_lnurl(URL) if path == 'lnurl' else 'alice@wallet.test'
                        if backend == 'phoenix':
                            self.phoenix.pay.assert_awaited_once_with(self.value, 21, method='lnurl', counterparty=target)
                            self.lnd.assert_not_awaited()
                            self.lnd_info.assert_not_awaited()
                        else:
                            self.lnd.assert_awaited_once_with(payment_request=self.value,
                                method='lnurl' if path == 'lnurl' else 'lightning_address',
                                counterparty=target, memo='test comment')
                            self.phoenix.pay.assert_not_awaited()
                            self.checked.assert_not_awaited()

    async def test_unknown_or_mismatched_actual_backend_network_blocks_handoff(self):
        for backend in ('lnd', 'phoenix'):
            for network in (None, 'testnet', 'regtest', 'unknown'):
                self.lnd_info.return_value = {'chains': [{'network': network}]}
                self.phoenix_info.return_value = {'chain': network}
                with self.subTest(backend=backend, network=network), self.assertRaises(HTTPException):
                    await self.pay(backend)
        self.lnd.assert_not_awaited()
        self.phoenix.pay.assert_not_awaited()

    async def test_testnet_invoice_can_pay_only_the_testnet_backend(self):
        self.value = invoice(currency='tb')
        self.lnd_info.return_value = {'chains': [{'network': 'testnet'}]}
        self.phoenix_info.return_value = {'chain': 'testnet'}
        for backend in ('lnd', 'phoenix'):
            await self.pay(backend)
        self.lnd.assert_awaited_once()
        self.phoenix.pay.assert_awaited_once()

    async def test_unavailable_network_has_safe_error_and_never_pays(self):
        self.lnd_info.side_effect = httpx.ConnectError('private-token')
        self.phoenix_info.side_effect = httpx.ReadTimeout('private-token')
        for backend in ('lnd', 'phoenix'):
            with self.assertRaises(HTTPException) as caught:
                await self.pay(backend)
            self.assertEqual(caught.exception.detail['code'], 'lnurl_invoice_network_unknown')
            self.assertNotIn('private-token', str(caught.exception.detail))
        self.lnd.assert_not_awaited()
        self.phoenix.pay.assert_not_awaited()

    async def test_missing_or_malformed_invoice_and_metadata_never_pay(self):
        for backend in ('lnd', 'phoenix'):
            for path in ('address', 'lnurl'):
                for payload in ({}, [], {'pr': 123}, {'pr': {}}, {'pr': ''}):
                    self.callback_payload = payload
                    with self.subTest(backend=backend, path=path, payload=payload), self.assertRaises(HTTPException):
                        await self.pay(backend, path)
                self.callback_payload = None
                for metadata in (None, '', [], 42):
                    self.metadata = metadata
                    with self.subTest(backend=backend, path=path, metadata=metadata), self.assertRaises(HTTPException):
                        await self.pay(backend, path)
        self.lnd.assert_not_awaited()
        self.phoenix.pay.assert_not_awaited()

    async def test_non_json_invoice_response_uses_the_localized_rejection(self):
        self.callback_text = '<html>private-token</html>'
        for backend in ('lnd', 'phoenix'):
            for path in ('address', 'lnurl'):
                with self.assertRaises(HTTPException) as caught:
                    await self.pay(backend, path)
                self.assertEqual(caught.exception.detail['code'], 'lnurl_invoice_invalid')
                self.assertNotIn('private-token', str(caught.exception.detail))
        self.lnd.assert_not_awaited()
        self.phoenix.pay.assert_not_awaited()

    async def test_rejected_lnurl_callback_never_reaches_either_payment_backend(self):
        for backend in ('lnd', 'phoenix'):
            for path, method in (('lnurl', 'lnurl'), ('address', 'lnurl'), ('address', 'auto')):
                for callback in ('http://wallet.test/callback', 'https://user@wallet.test/callback',
                                 'https://wallet.test/callback#fragment', 'https://internal.test/callback'):
                    self.requests.clear()
                    self.callback_url = callback
                    with patch.object(lnurl_egress, '_resolve', AsyncMock(side_effect=lambda host, port:
                            ['127.0.0.1'] if host == 'internal.test' else ['93.184.216.34'])):
                        with self.subTest(backend=backend, path=path, callback=callback), self.assertRaises(HTTPException):
                            await self.pay(backend, path, method)
                    self.assertEqual(len(self.requests), 1)
        self.lnd.assert_not_awaited()
        self.phoenix.pay.assert_not_awaited()
        self.offer.assert_not_awaited()
        self.phoenix.pay_offer.assert_not_awaited()

    async def test_no_retry_or_fallback_after_lnurl_handoff_error_or_unknown_outcome(self):
        for backend in ('lnd', 'phoenix'):
            for path in ('address', 'lnurl'):
                for error in (HTTPException(502, 'outcome unknown'), HTTPException(504, 'timeout'),
                              httpx.ReadTimeout('response lost')):
                    self.lnd.reset_mock()
                    self.phoenix.pay.reset_mock()
                    self.requests.clear()
                    sender = self.phoenix.pay if backend == 'phoenix' else self.lnd
                    sender.side_effect = error
                    with self.subTest(backend=backend, path=path, error=error), self.assertRaises(type(error)):
                        await self.pay(backend, path, 'auto')
                    sender.assert_awaited_once()
                    self.assertEqual(len(self.requests), 2, 'No second invoice callback or payment attempt')
                sender.side_effect = None
        self.phoenix.pay_offer.assert_not_awaited()
        self.offer.assert_not_awaited()

    async def test_no_lnurl_fallback_after_bolt12_handoff(self):
        for backend in ('lnd', 'phoenix'):
            self.selected.return_value = INSTANCE if backend == 'phoenix' else None
            self.bip353.side_effect = None
            self.bip353.return_value = 'lno1synthetic'
            self.normalized.side_effect = None
            self.normalized.return_value = 'lno1synthetic'
            self.offer.side_effect = HTTPException(504, 'outcome unknown')
            self.phoenix.pay_offer.side_effect = HTTPException(504, 'outcome unknown')
            with self.assertRaises(HTTPException):
                await app.pay_address(app.PayAddressRequest(target='alice@wallet.test', amount_sat=21), None)
        self.assertEqual(self.requests, [])
        self.lnd.assert_not_awaited()
        self.phoenix.pay.assert_not_awaited()

    async def test_direct_bolt11_and_amountless_routes_do_not_use_lnurl_gate(self):
        for backend in ('lnd', 'phoenix'):
            for value, amount in ((invoice(description=True), None), (invoice(None, description=True), 21)):
                self.selected.return_value = INSTANCE if backend == 'phoenix' else None
                with patch.object(lnurl_pay, 'validate_invoice', side_effect=AssertionError('Direct BOLT11 must stay independent')):
                    await app.pay_bolt11(app.PayBolt11Request(invoice=value, amount_sat=amount), None)
        self.assertEqual(self.requests, [])
        self.lnd_info.assert_not_awaited()
        self.checked.assert_not_awaited()


class PaymentErrorLanguageTests(unittest.TestCase):
    def test_api_errors_render_in_all_five_languages(self):
        root = Path(__file__).resolve().parents[1]
        html = (root / 'frontend/admin/index.html').read_text()
        function = re.search(r'^      async function readJsonOrThrow\([^\n]*\) \{.*?^      \}',
                             html, re.MULTILINE | re.DOTALL).group(0)
        catalogs = {lang: json.loads((root / f'i18n/pay/{lang}.json').read_text())
                    for lang in ('en', 'de', 'es', 'fr', 'pl')}
        reasons = ('invalid', 'amount', 'metadata', 'expired', 'network', 'network_unknown')
        script = "const assert = require('node:assert/strict');\n" + function + "\n" + r'''
const {catalogs, reasons} = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
let translations;
const window = {__t: key => translations[key] || key};
(async () => {
  for (const [lang, catalog] of Object.entries(catalogs)) {
    translations = catalog;
    for (const reason of reasons) {
      const code = 'lnurl_invoice_' + reason;
      const expected = catalog['payment_error.' + code];
      assert.equal(typeof expected, 'string', lang + ':' + reason);
      assert.ok(expected.length > 20);
      await assert.rejects(readJsonOrThrow({ok: false,
        text: async () => JSON.stringify({detail: {code, message: 'fallback diagnostic'}}),
      }), error => error.message === expected && !error.liquidity);
    }
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
'''
        result = subprocess.run(['node', '-e', script],
                                input=json.dumps({'catalogs': catalogs, 'reasons': reasons}),
                                text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
