"""Both public invoice protocols share a bounded, proxy-safe admission budget."""
import asyncio
import concurrent.futures
import copy
import unittest
from unittest.mock import AsyncMock, patch

import httpx
from fastapi import HTTPException
from starlette.requests import Request

from backend import app as backend


def peer(ip='192.0.2.1', forwarded=''):
    return Request({'type': 'http', 'client': (ip, 12345),
                    'headers': [(b'x-forwarded-for', forwarded.encode())]})


class PublicInvoiceAdmissionTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.enterContext(patch.multiple(
            backend, _PUBLIC_ALIAS_INVOICE_RATE_LIMITS={}, _PUBLIC_INVOICE_IN_FLIGHT=0,
            _TRUSTED_PROXIES=frozenset(), PUBLIC_ALIAS_INVOICE_RATE_LIMIT_WINDOW_SECONDS=60,
            PUBLIC_ALIAS_INVOICE_RATE_LIMIT_MAX_REQUESTS=3,
            PUBLIC_ALIAS_INVOICE_GLOBAL_RATE_LIMIT_MAX_REQUESTS=30,
            PUBLIC_INVOICE_CLIENT_RATE_LIMIT_MAX_REQUESTS=12,
            PUBLIC_INVOICE_TOTAL_RATE_LIMIT_MAX_REQUESTS=120,
            _PUBLIC_ALIAS_MAX_KEYS=8192, _PUBLIC_INVOICE_MAX_IN_FLIGHT=8,
        ))
        self.invoice = self.enterContext(patch.object(backend, '_create_bound_invoice',
            AsyncMock(return_value={'payment_request': 'lnbc-test', 'payment_hash': '11' * 32})))
        self.enterContext(patch.object(backend, 'privacy_mode_enabled', return_value=False))
        self.enterContext(patch.object(backend, '_lnurl_metadata_for_alias', return_value='[]'))
        self.enterContext(patch.object(backend, '_get_nostr_pubkey_hex_for_name', return_value=''))
        self.enterContext(patch.object(backend, '_nostr_server_pubkey_hex', return_value=''))
        self.enterContext(patch.object(backend, 'get_lnurl_base_domain', return_value='pay.example'))
        self.enterContext(patch.object(backend, 'load_config', return_value={'aliases': {
            'alice': {'description': 'Alice', 'backend_id': 'lnd-default'},
            'bob': {'description': 'Bob', 'backend_id': 'phoenix-test'},
        }}))
        self.enterContext(patch.object(backend.lightning_backends, 'can_issue_public_invoice', return_value=True))
        self.enterContext(patch.object(backend, '_receiving_lnurl_alias', side_effect=self.resolve))

    @staticmethod
    def resolve(name):
        name = backend._normalize_lnurl_username(name)
        return {'username': name, 'identifier': f'{name}@pay.example', 'fixed_amount_sat': None,
                'description': 'Test', 'backend_id': 'phoenix-test' if name == 'bob' else 'lnd-default'}

    async def lnurl(self, name='alice', request=None, nostr=None):
        return await backend.lnurl_callback(name, 21000, None, nostr, None, request=request or peer())

    def check(self, name, request=None):
        backend._check_public_alias_invoice_rate_limit(request or peer(), name)

    async def test_real_routes_share_target_budget_and_normalization(self):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=backend.app,
                client=('192.0.2.1', 12345)), base_url='http://test') as client:
            a = await client.get('/api/lnurl/callback/Alice?amount=21000')
            b = await client.post('/api/alias/alice/bolt11-fallback', json={'amount_sat': 21})
            c = await client.get('/api/lnurl/callback/alice?amount=21000')
            d = await client.post('/api/alias/ALICE/bolt11-fallback', json={'amount_sat': 21},
                                  headers={'X-Forwarded-For': '203.0.113.1'})
        self.assertEqual([r.status_code for r in (a, b, c, d)], [200, 200, 200, 429])
        self.assertIn('no-store', d.headers['cache-control'])
        self.assertGreater(int(d.headers['retry-after']), 0)
        self.assertEqual(self.invoice.await_count, 3)

    async def test_client_budget_spans_wildcards_and_wallets(self):
        with patch.object(backend, 'PUBLIC_INVOICE_CLIENT_RATE_LIMIT_MAX_REQUESTS', 2):
            await self.lnurl('alice')
            await self.lnurl('bob', peer(forwarded='198.51.100.2'))
            with self.assertRaises(HTTPException) as exc:
                await self.lnurl('random-wildcard', peer(forwarded='198.51.100.3'))
            self.assertEqual(exc.exception.status_code, 429)
        self.assertEqual([call.args[0] for call in self.invoice.await_args_list], ['lnd-default', 'phoenix-test'])

    async def test_total_budget_spans_distinct_clients_and_names(self):
        with patch.object(backend, 'PUBLIC_INVOICE_TOTAL_RATE_LIMIT_MAX_REQUESTS', 2):
            await self.lnurl('alice', peer('192.0.2.1'))
            await self.lnurl('bob', peer('192.0.2.2'))
            with self.assertRaises(HTTPException) as exc:
                await self.lnurl('wildcard', peer('192.0.2.3'))
            self.assertEqual(exc.exception.status_code, 429)
        self.assertEqual(self.invoice.await_count, 2)

    def test_target_budget_spans_distinct_clients(self):
        with patch.object(backend, 'PUBLIC_ALIAS_INVOICE_GLOBAL_RATE_LIMIT_MAX_REQUESTS', 2):
            self.check('alice', peer('192.0.2.1'))
            self.check('alice', peer('192.0.2.2'))
            with self.assertRaises(HTTPException) as exc:
                self.check('alice', peer('192.0.2.3'))
            self.assertEqual(exc.exception.status_code, 429)
            self.check('bob', peer('192.0.2.3'))

    async def test_denial_precedes_zap_signature_work_and_backend(self):
        with patch.object(backend, 'PUBLIC_ALIAS_INVOICE_RATE_LIMIT_MAX_REQUESTS', 1):
            self.check('alice')
            with (patch.object(backend, '_parse_zap_request') as parse,
                  patch.object(backend, '_nostr_server_pubkey_hex', return_value='11' * 32)):
                with self.assertRaises(HTTPException) as exc:
                    await self.lnurl(nostr='synthetic zap')
                self.assertEqual(exc.exception.status_code, 429)
                parse.assert_not_called()
        self.invoice.assert_not_awaited()

    def test_expiry_capacity_and_rejected_attempts_do_not_grow_state(self):
        with patch.object(backend, '_PUBLIC_ALIAS_MAX_KEYS', 4):
            with patch.object(backend.time, 'monotonic', return_value=100):
                self.check('alice')
                before = copy.deepcopy(backend._PUBLIC_ALIAS_INVOICE_RATE_LIMITS)
                for i in range(10):
                    with self.assertRaises(HTTPException):
                        self.check(f'wildcard-{i}', peer(f'192.0.2.{i+2}'))
                self.assertEqual(backend._PUBLIC_ALIAS_INVOICE_RATE_LIMITS, before)
            with patch.object(backend.time, 'monotonic', return_value=161):
                self.check('bob', peer('192.0.2.2'))
            self.assertEqual(set(backend._PUBLIC_ALIAS_INVOICE_RATE_LIMITS),
                             {'all', 'ip:192.0.2.2', 'alias:bob', 'client:192.0.2.2:bob'})

    def test_threaded_admission_is_atomic(self):
        def attempt(i):
            try:
                self.check('alice', peer(forwarded=f'198.51.100.{i+1}'))
            except HTTPException as exc:
                self.assertEqual(exc.status_code, 429)
                return False
            return True
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(sum(pool.map(attempt, range(24))), 3)
        self.assertEqual(len(backend._PUBLIC_ALIAS_INVOICE_RATE_LIMITS['all']), 3)

    async def test_failed_invoice_consumes_admission_no_retry(self):
        self.invoice.side_effect = HTTPException(503, 'synthetic backend failure')
        with patch.object(backend, 'PUBLIC_ALIAS_INVOICE_RATE_LIMIT_MAX_REQUESTS', 1):
            with self.assertRaises(HTTPException) as first:
                await self.lnurl()
            self.assertEqual(first.exception.status_code, 503)
            with self.assertRaises(HTTPException) as second:
                await self.lnurl()
            self.assertEqual(second.exception.status_code, 429)
        self.invoice.assert_awaited_once()
        self.assertEqual(backend._PUBLIC_INVOICE_IN_FLIGHT, 0)

    async def test_concurrent_backend_limit_releases_on_cancellation(self):
        entered = asyncio.Event()
        release = asyncio.Event()
        async def hold(*args, **kwargs):
            entered.set()
            await release.wait()
            return {'payment_request': 'lnbc-test', 'payment_hash': '11' * 32}
        self.invoice.side_effect = hold
        with patch.object(backend, '_PUBLIC_INVOICE_MAX_IN_FLIGHT', 1):
            task = asyncio.create_task(self.lnurl('alice'))
            try:
                await asyncio.wait_for(entered.wait(), 2)
                with self.assertRaises(HTTPException) as exc:
                    await self.lnurl('bob')
                self.assertEqual(exc.exception.status_code, 429)
                self.assertEqual(self.invoice.await_count, 1)
            finally:
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
            self.assertEqual(backend._PUBLIC_INVOICE_IN_FLIGHT, 0)
            release.set()
            await self.lnurl('bob')
        self.assertEqual(self.invoice.await_count, 2)
        self.assertEqual(backend._PUBLIC_INVOICE_IN_FLIGHT, 0)

    async def test_private_bound_invoice_is_not_subject_to_public_budget(self):
        with patch.object(backend, 'PUBLIC_INVOICE_TOTAL_RATE_LIMIT_MAX_REQUESTS', 1):
            self.check('alice')
            with self.assertRaises(HTTPException):
                await self.lnurl('bob')
            await backend._create_bound_invoice('phoenix-test', amount_sat=21)
        self.invoice.assert_awaited_once_with('phoenix-test', amount_sat=21)
