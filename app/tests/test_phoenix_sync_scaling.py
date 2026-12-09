import asyncio
import sqlite3
import unittest
from unittest.mock import AsyncMock, Mock, patch

from fastapi import HTTPException
from backend import lightning_backends as backends


INSTANCE = {'id': 'phoenixd-scaling', 'node_id': '02' + '11' * 32,
            'revision': 'one', 'url': 'http://phoenix.test', 'password': 'fixture'}


def raw(index, **changes):
    return {'paymentHash': f'{index:064x}', 'invoice': 'lnbc-fixture',
            'subType': 'lightning', 'isPaid': True, 'createdAt': 1700000000000,
            'completedAt': 1700000001000, 'receivedSat': 21, 'requestedSat': 21,
            'sent': 22, 'fees': 1000, **changes}


class PhoenixSyncScalingTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.db = Mock()
        self.require = Mock()
        self.service = backends.PhoenixBackend(INSTANCE, self.db, Mock(),
                                               require_connected=self.require)
        self.service.store = Mock(return_value=True)
        self.client = Mock(list_incoming=AsyncMock(return_value=[]),
                           list_outgoing=AsyncMock(return_value=[]))
        self.checked = self.enterContext(patch.object(backends, 'checked_client',
            AsyncMock(return_value=(self.client, INSTANCE['node_id']))))

    async def test_cross_page_rank_and_first_wins_ties(self):
        failed = raw(1, isPaid=False, description='older failure')
        pending = raw(1, isPaid=False, completedAt=None, description='pending')
        settled = raw(1, description='first settled')
        self.client.list_outgoing.side_effect = [
            [failed, raw(2, description='first')] + [raw(i) for i in range(3, 101)],
            [pending, settled, raw(1, description='equal rank later'),
             raw(2, createdAt=1700000002000, description='newer'),
             {'subType': 'auto_liquidity', 'paymentHash': None}],
        ]
        self.assertEqual(await self.service.sync(), 100)
        items = [c.args[0] for c in self.service.store.call_args_list]
        self.assertEqual([x['payment_hash'] for x in items], [f'{i:064x}' for i in range(1, 101)])
        self.assertEqual(items[0]['status'], 'settled')
        self.assertEqual(items[0]['memo'], 'first settled')
        self.assertEqual(items[1]['memo'], 'newer')
        self.assertEqual([c.kwargs['offset'] for c in self.client.list_outgoing.await_args_list], [0, 100])

    async def test_failed_or_malformed_later_page_does_not_import_direction(self):
        for invalid in (ValueError('network'), [None], [raw(999)] * 101):
            self.client.list_incoming.side_effect = [[raw(i) for i in range(100)], invalid]
            with self.assertRaises(ValueError):
                await self.service.sync()
            self.service.store.assert_not_called()
            self.assertFalse(backends._PHOENIX_SYNC_TASKS)
        self.client.list_incoming.side_effect = None
        self.client.list_incoming.return_value = [raw(1)]
        self.assertEqual(await self.service.sync(), 1)

    async def test_temp_database_closed_on_failure_and_success(self):
        connections = []
        real_connect = sqlite3.connect
        def connect(path):
            self.assertEqual(path, '')
            conn = real_connect(path)
            connections.append(conn)
            return conn
        with patch.object(backends.sqlite3, 'connect', side_effect=connect):
            self.client.list_incoming.side_effect = ValueError('bad page')
            with self.assertRaises(ValueError):
                await self.service.sync()
            self.client.list_incoming.side_effect = None
            self.assertEqual(await self.service.sync(), 0)
        self.assertEqual(len(connections), 3)
        for conn in connections:
            with self.assertRaises(sqlite3.ProgrammingError):
                conn.execute('SELECT 1')

    async def test_concurrent_same_connection_shares_scan_and_no_stale_cache(self):
        started, release = asyncio.Event(), asyncio.Event()
        async def list_incoming(**kwargs):
            started.set()
            await release.wait()
            return [raw(1)]
        self.client.list_incoming.side_effect = list_incoming
        other = backends.PhoenixBackend(INSTANCE, self.db, Mock(), require_connected=Mock())
        other.store = Mock(return_value=True)
        first = asyncio.create_task(self.service.sync())
        await started.wait()
        second = asyncio.create_task(other.sync())
        await asyncio.sleep(0)
        release.set()
        self.assertEqual(await asyncio.gather(first, second), [1, 1])
        self.checked.assert_awaited_once()
        self.client.list_incoming.assert_awaited_once()
        self.service.store.assert_called_once()
        other.store.assert_not_called()
        self.assertEqual(await other.sync(), 1)
        self.assertEqual(self.checked.await_count, 2)
        other.store.assert_called_once()

    async def test_cancelled_waiter_does_not_cancel_other_waiter(self):
        started, release = asyncio.Event(), asyncio.Event()
        async def list_incoming(**kwargs):
            started.set()
            await release.wait()
            return [raw(1)]
        self.client.list_incoming.side_effect = list_incoming
        first = asyncio.create_task(self.service.sync())
        await started.wait()
        second = asyncio.create_task(self.service.sync())
        await asyncio.sleep(0)
        first.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await first
        release.set()
        self.assertEqual(await second, 1)
        self.checked.assert_awaited_once()
        self.assertFalse(backends._PHOENIX_SYNC_TASKS)

    async def test_last_waiter_cancel_releases_scan_and_next_call_restarts(self):
        started, stopped = asyncio.Event(), asyncio.Event()
        async def list_incoming(**kwargs):
            started.set()
            try:
                await asyncio.Future()
            finally:
                stopped.set()
        self.client.list_incoming.side_effect = list_incoming
        first = asyncio.create_task(self.service.sync())
        await started.wait()
        first.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await first
        await asyncio.wait_for(stopped.wait(), timeout=1)
        await asyncio.sleep(0)
        self.assertFalse(backends._PHOENIX_SYNC_TASKS)
        self.client.list_incoming.side_effect = None
        self.client.list_incoming.return_value = [raw(1)]
        self.assertEqual(await self.service.sync(), 1)
        self.checked.assert_awaited()
        self.assertEqual(self.checked.await_count, 2)

    async def test_different_revision_never_shares_scan(self):
        started, release = asyncio.Event(), asyncio.Event()
        async def list_incoming(**kwargs):
            started.set()
            await release.wait()
            return []
        self.client.list_incoming.side_effect = list_incoming
        other = backends.PhoenixBackend({**INSTANCE, 'revision': 'two'}, self.db, Mock())
        first = asyncio.create_task(self.service.sync())
        await started.wait()
        second = asyncio.create_task(other.sync())
        for _ in range(5):
            await asyncio.sleep(0)
        release.set()
        self.assertEqual(await asyncio.gather(first, second), [0, 0])
        self.assertEqual(self.checked.await_count, 2)

    async def test_connection_change_before_import_keeps_local_history(self):
        async def list_incoming(**kwargs):
            self.require.side_effect = HTTPException(409, 'changed')
            return [raw(1)]
        self.client.list_incoming.side_effect = list_incoming
        with self.assertRaises(HTTPException):
            await self.service.sync()
        self.service.store.assert_not_called()
        self.assertFalse(backends._PHOENIX_SYNC_TASKS)

    async def test_large_history_stages_every_candidate_and_preserves_late_settlement(self):
        count = 1001
        async def list_incoming(*, limit, offset):
            return [raw(i, isPaid=i != 0, completedAt=None if i == 0 else 1700000001000,
                        description='x' * 4096) for i in range(offset, min(offset + limit, count))]
        self.client.list_incoming.side_effect = list_incoming
        self.assertEqual(await self.service.sync(), count)
        self.assertEqual(self.service.store.call_args_list[0].args[0]['status'], 'pending')
        self.service.store.reset_mock()
        async def settled(*, limit, offset):
            rows = await list_incoming(limit=limit, offset=offset)
            if offset == 0:
                rows[0].update(isPaid=True, completedAt=1900000000000)
            return rows
        self.client.list_incoming.side_effect = settled
        self.assertEqual(await self.service.sync(), count)
        first = self.service.store.call_args_list[0].args[0]
        self.assertEqual(first['status'], 'settled')
        self.assertEqual(first['settled_at'], '1900000000')
