"""Bound sender-controlled Zap work before verifying signatures or issuing invoices."""
import base64
import hashlib
import json
import unittest
from unittest.mock import AsyncMock, patch

from starlette.requests import Request

from backend import app as backend


RECIPIENT = '11' * 32
AMOUNT = 21000


def event_fixture():
    return {
        'id': 'aa' * 32, 'sig': 'bb' * 64, 'pubkey': 'cc' * 32,
        'kind': 9734, 'created_at': 1700000000, 'content': 'Zap ⚡',
        'tags': [['p', RECIPIENT], ['amount', str(AMOUNT)],
                 ['relays', 'wss://relay.example']],
    }


def signed(event):
    key = backend.coincurve.PrivateKey(bytes.fromhex('33' * 32))
    event['pubkey'] = key.public_key_xonly.format().hex()
    event['id'] = backend._nostr_event_id_hex(event)
    event['sig'] = key.sign_schnorr(bytes.fromhex(event['id']), aux_randomness=b'\0' * 32).hex()
    return json.dumps(event, ensure_ascii=False)


class ZapRequestLimitTests(unittest.TestCase):
    def parse(self, raw):
        return backend._parse_zap_request(raw, RECIPIENT, AMOUNT)

    def reject_before_signature(self, raw, message=None):
        with patch.object(backend, '_nostr_event_id_hex') as event_hash:
            with self.assertRaises(backend.HTTPException) as exc:
                self.parse(raw)
            self.assertEqual(exc.exception.status_code, 400)
            if message:
                self.assertEqual(exc.exception.detail, message)
            event_hash.assert_not_called()

    def test_raw_character_and_utf8_limit_before_json_decode(self):
        for raw in ('x' * 16385, 'é' * 8193):
            with self.subTest(length=len(raw)), patch.object(backend.json, 'loads') as loads:
                self.reject_before_signature(raw, 'Zap request too large')
                loads.assert_not_called()

    def test_malformed_and_deep_json_is_controlled(self):
        for raw in ('{"bad":', '[' * 2000 + ']' * 2000, '[]', '\ud800'):
            with self.subTest(length=len(raw)):
                self.reject_before_signature(raw)

    def test_tag_count_and_width(self):
        for extra in ([['x']] * 62, [['x'] * 33]):
            event = event_fixture()
            event['tags'].extend(extra)
            self.reject_before_signature(json.dumps(event), 'Invalid or oversized zap request tags')

    def test_nonstring_tag_fields_and_invalid_event_shape(self):
        for extra in ([['x', {'nested': True}]], [['x', 1]], ['x']):
            event = event_fixture()
            event['tags'].extend(extra)
            self.reject_before_signature(json.dumps(event))
        for field, value in (('created_at', True), ('content', []), ('kind', 9734.0)):
            event = event_fixture()
            event[field] = value
            self.reject_before_signature(json.dumps(event))

    def test_raw_relay_count_including_duplicates(self):
        event = event_fixture()
        event['tags'][-1] = ['relays'] + ['wss://relay.example'] * 17
        self.reject_before_signature(json.dumps(event), 'Too many Zap relays')

    def test_duplicate_missing_and_empty_relay_tags(self):
        for tags in ([], [['relays']], [['relays', 'wss://a.example'], ['relays', 'wss://b.example']]):
            event = event_fixture()
            event['tags'] = event['tags'][:2] + tags
            self.reject_before_signature(json.dumps(event), 'Zap request must contain one nonempty relays tag')

    def test_relay_length_whitespace_and_invalid_authorities(self):
        for relay in ('wss://relay.example/' + 'é' * 256,
                      'wss://a.example\nwss://b.example', 'wss://a.example\r',
                      'wss://a.example\t', 'wss://user:pass@a.example',
                      'wss://a.example#fragment', 'wss://a.example:65536',
                      'wss://a.example:0', 'wss://', 'https://a.example'):
            with self.subTest(relay=relay[:40]):
                event = event_fixture()
                event['tags'][-1] = ['relays', relay]
                self.reject_before_signature(json.dumps(event), 'Invalid Zap relay URL')

    def test_valid_signed_request_at_all_structural_limits(self):
        event = event_fixture()
        relay = 'wss://relay.example/'
        relay += 'a' * (512 - len(relay))
        event['tags'][-1] = ['relays', relay] + [f'wss://relay{i}.example' for i in range(15)]
        event['tags'].extend([['x'] * 32] + [['x']] * 60)
        raw = signed(event)
        raw += ' ' * (16384 - len(raw.encode('utf-8')))
        self.assertEqual(len(raw.encode('utf-8')), 16384)
        parsed = self.parse(raw)
        self.assertEqual(parsed, event)
        self.assertEqual(len(backend._zap_request_relays(parsed['tags'])), 16)
        self.assertEqual(len(backend._zap_request_relays(parsed['tags'])[0]), 512)

    def test_deduplication_does_not_change_signed_event(self):
        event = event_fixture()
        event['tags'][-1] = ['relays', 'wss://relay.example', 'ws://relay2.example/path', 'wss://relay.example']
        raw = signed(event)
        parsed = self.parse(raw)
        self.assertEqual(parsed, event)
        self.assertEqual(backend._zap_request_relays(parsed['tags']),
                         ['wss://relay.example', 'ws://relay2.example/path'])


class ZapRequestLimitCallbackTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.enterContext(patch.object(backend, '_PUBLIC_ALIAS_INVOICE_RATE_LIMITS', {}))
        self.enterContext(patch.object(backend, '_PUBLIC_INVOICE_IN_FLIGHT', 0))
        self.enterContext(patch.object(backend, '_ZAP_QUEUE_IN_FLIGHT', 0))
        self.enterContext(patch.object(backend, 'load_config', return_value={}))
        self.enterContext(patch.object(backend, 'privacy_mode_enabled', return_value=False))
        self.enterContext(patch.object(backend, '_lnurl_metadata_for_alias', return_value='[]'))
        self.enterContext(patch.object(backend, '_get_nostr_pubkey_hex_for_name', return_value=RECIPIENT))
        self.enterContext(patch.object(backend, '_nostr_server_pubkey_hex', return_value='aa' * 32))
        self.create = self.enterContext(patch.object(backend, '_create_bound_invoice',
            AsyncMock(return_value={'payment_request': 'lnbc-test', 'payment_hash': 'ab' * 32})))
        self.queue = self.enterContext(patch.object(backend, '_queue_pending_zap'))
        self.enterContext(patch.object(backend, 'NOSTR_ZAP_WAKE_EVENT'))

    async def callback(self, raw, backend_id):
        alias = {'username': 'zap', 'identifier': 'zap@example.com', 'fixed_amount_sat': None,
                 'description': 'Test', 'backend_id': backend_id}
        with patch.object(backend, '_receiving_lnurl_alias', return_value=alias):
            return await backend.lnurl_callback('zap', AMOUNT, None, raw, None,
                request=Request({'type': 'http', 'headers': [], 'client': ('192.0.2.1', 12345)}))

    async def test_invalid_requests_never_create_invoice_or_queue_on_either_backend(self):
        event = event_fixture()
        event['tags'][-1] = ['relays'] + ['wss://relay.example'] * 17
        for backend_id, raw in ((backend.lightning_backends.LND_ID, 'é' * 8193),
                                ('phoenix-test', json.dumps(event))):
            with self.assertRaises(backend.HTTPException) as exc:
                await self.callback(raw, backend_id)
            self.assertEqual(exc.exception.status_code, 400)
        self.create.assert_not_awaited()
        self.queue.assert_not_called()

    async def test_valid_callback_keeps_raw_description_hash_and_bounded_queue(self):
        event = event_fixture()
        event['tags'][-1] = ['relays', 'wss://relay.example', 'wss://relay.example']
        raw = signed(event) + '\n '
        result = await self.callback(raw, 'phoenix-test')
        self.assertEqual(result['pr'], 'lnbc-test')
        self.create.assert_awaited_once()
        self.assertEqual(self.create.await_args.kwargs['description_hash'],
                         base64.b64encode(hashlib.sha256(raw.encode('utf-8')).digest()).decode('ascii'))
        self.queue.assert_called_once()
        key, item = self.queue.call_args.args
        self.assertEqual(key, 'phoenix-test:' + 'ab' * 32)
        self.assertEqual(item['zap_request_raw'], raw)
        self.assertEqual(item['zap_request_event'], event)
        self.assertEqual(item['relays'], ['wss://relay.example'])
