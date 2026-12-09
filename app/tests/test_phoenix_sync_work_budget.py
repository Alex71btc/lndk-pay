"""Read-only connection reuse and cooperative Phoenix history work slices."""
import asyncio
import unittest
from unittest.mock import AsyncMock, Mock, patch

import httpx
from fastapi import HTTPException
from backend import lightning_backends as backends
from backend.phoenixd import PhoenixdClient
from test_phoenix_sync_scaling import INSTANCE, raw


class PhoenixSyncWorkBudgetTests(unittest.IsolatedAsyncioTestCase):
    def service(self):
        service = backends.PhoenixBackend(INSTANCE, Mock(), Mock(), require_connected=Mock())
        service.store = Mock(return_value=True)
        return service

    def transport(self, handler):
        clients = []
        real = httpx.AsyncClient
        def factory(**kwargs):
            client = real(transport=httpx.MockTransport(handler), **kwargs)
            clients.append(client)
            return client
        self.enterContext(patch('backend.phoenixd.httpx.AsyncClient', side_effect=factory))
        return clients

    async def test_real_scan_reuses_one_pool_and_preserves_full_pagination(self):
        requests = []
        def respond(request):
            requests.append(request)
            if request.url.path == '/getinfo':
                return httpx.Response(200, json={'nodeId': INSTANCE['node_id']})
            offset = int(request.url.params['offset'])
            rows = ([raw(i) for i in range(offset, min(offset + 100, 101))]
                    if request.url.path == '/payments/incoming' else [])
            return httpx.Response(200, json=rows)
        clients = self.transport(respond)
        service = self.service()
        self.assertEqual(await service.sync(), 101)
        self.assertEqual(len(clients), 2)  # identity probe, then one scan pool
        self.assertTrue(all(client.is_closed for client in clients))
        self.assertEqual([r.url.path for r in requests], ['/getinfo', '/payments/incoming',
                         '/payments/incoming', '/payments/outgoing'])
        self.assertEqual([dict(r.url.params) for r in requests[1:]], [
            {'limit': '100', 'offset': '0', 'all': 'true'},
            {'limit': '100', 'offset': '100', 'all': 'true'},
            {'limit': '100', 'offset': '0', 'all': 'true'},
        ])
        self.assertTrue(all(r.headers.get('authorization') for r in requests))

    async def test_pool_closes_on_failed_later_page(self):
        def respond(request):
            if request.url.path == '/getinfo':
                return httpx.Response(200, json={'nodeId': INSTANCE['node_id']})
            if request.url.params['offset'] == '0':
                return httpx.Response(200, json=[raw(i) for i in range(100)])
            return httpx.Response(503, json={})
        clients = self.transport(respond)
        service = self.service()
        with self.assertRaises(httpx.HTTPStatusError):
            await service.sync()
        self.assertTrue(all(client.is_closed for client in clients))
        service.store.assert_not_called()

    async def test_pool_closes_when_last_waiter_cancels(self):
        started = asyncio.Event()
        async def respond(request):
            if request.url.path == '/getinfo':
                return httpx.Response(200, json={'nodeId': INSTANCE['node_id']})
            started.set()
            await asyncio.Future()
        clients = self.transport(respond)
        task = asyncio.create_task(self.service().sync())
        await started.wait()
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        for _ in range(20):
            if all(client.is_closed for client in clients) and not backends._PHOENIX_SYNC_TASKS:
                break
            await asyncio.sleep(0)
        self.assertTrue(all(client.is_closed for client in clients))
        self.assertFalse(backends._PHOENIX_SYNC_TASKS)

    async def test_scoped_client_cannot_issue_payment_and_does_not_mutate_original(self):
        requests = []
        def respond(request):
            requests.append(request)
            return httpx.Response(200, json=[])
        clients = self.transport(respond)
        original = PhoenixdClient(INSTANCE['url'], INSTANCE['password'])
        async with original.history_session() as scoped:
            self.assertIsNot(original, scoped)
            await scoped.list_incoming()
            with self.assertRaises(ValueError):
                await scoped.pay_invoice('fixture')
            await original.list_outgoing()
            self.assertFalse(clients[0].is_closed)
            self.assertTrue(clients[1].is_closed)
        self.assertTrue(clients[0].is_closed)
        self.assertEqual([r.url.path for r in requests], ['/payments/incoming', '/payments/outgoing'])

    async def test_stage_yields_and_rechecks_connection_before_any_import(self):
        service = self.service()
        client = Mock(list_incoming=AsyncMock(return_value=[raw(i) for i in range(50)]),
                      list_outgoing=AsyncMock(return_value=[]))
        original = backends.history_item
        calls = []
        def item(*args):
            calls.append(1)
            if len(calls) == 1:
                asyncio.get_running_loop().call_soon(setattr, service.require_connected,
                    'side_effect', HTTPException(409, 'changed'))
            return original(*args)
        with patch.object(backends, 'history_item', side_effect=item), \
             patch.object(backends, '_PHOENIX_SYNC_SLICE_SECONDS', 100):
            with self.assertRaises(HTTPException):
                await service._scan_history(client)
        self.assertEqual(len(calls), 24)
        service.store.assert_not_called()

    async def test_import_yields_and_rechecks_connection_before_next_batch(self):
        service = self.service()
        client = Mock(list_incoming=AsyncMock(return_value=[raw(i) for i in range(50)]),
                      list_outgoing=AsyncMock(return_value=[]))
        calls = []
        def store(item):
            calls.append(item)
            if len(calls) == 1:
                asyncio.get_running_loop().call_soon(setattr, service.require_connected,
                    'side_effect', HTTPException(409, 'changed'))
            return True
        service.store.side_effect = store
        with patch.object(backends, '_PHOENIX_SYNC_SLICE_SECONDS', 100):
            with self.assertRaises(HTTPException):
                await service._scan_history(client)
        self.assertEqual(len(calls), 24)
        client.list_outgoing.assert_not_awaited()

    async def test_elapsed_time_budget_yields_even_below_item_limit(self):
        work = backends._HistoryWorkSlice(Mock())
        work.started -= 1
        ran = []
        asyncio.get_running_loop().call_soon(ran.append, True)
        await work.step()
        self.assertEqual(ran, [True])
        work.check.assert_called_once()
        self.assertEqual(work.items, 0)
