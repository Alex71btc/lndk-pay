"""Bound Zap publication and retention without losing unsettled receipt jobs."""
import asyncio
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from starlette.requests import Request

from backend import app as backend
from backend import config
from test_zap_receipt_publisher import FakeRelayConnection, pending_zap


class RelayBudgetTests(unittest.IsolatedAsyncioTestCase):
    async def test_legacy_fanout_is_batched_and_attempt_count_bounded(self):
        active = peak = 0
        async def publish(relay, event):
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            try:
                await asyncio.sleep(0)
                return {'relay': relay, 'ok': True, 'accepted': True, 'message': 'x' * 4000}
            finally:
                active -= 1
        relays = [f'wss://relay{i}.example' for i in range(400)]
        with patch.object(backend, '_publish_nostr_event_to_relay', side_effect=publish) as mock:
            results = await backend._publish_nostr_event(relays, {'kind': 9735})
        self.assertEqual(mock.await_count, 16)
        self.assertEqual(peak, 4)
        self.assertEqual(active, 0)
        self.assertEqual([r['relay'] for r in results], relays[:16])
        self.assertTrue(all(len(r['message']) == 512 for r in results))

    async def test_timeouts_are_joined_and_total_budget_stops_next_batch(self):
        active = 0
        async def hang(relay, event):
            nonlocal active
            active += 1
            try:
                await asyncio.Event().wait()
            finally:
                active -= 1
        with (patch.object(backend, '_publish_nostr_event_to_relay', side_effect=hang) as mock,
              patch.object(backend, '_ZAP_RELAY_PASS_SECONDS', .03),
              patch.object(backend, '_ZAP_RELAY_ATTEMPT_SECONDS', 5)):
            results = await asyncio.wait_for(backend._publish_nostr_event(
                [f'wss://relay{i}.example' for i in range(16)], {'kind': 9735}), 1)
        self.assertEqual(mock.await_count, 4)
        self.assertEqual(active, 0)
        self.assertEqual(len(results), 4)
        self.assertTrue(all(not r['ok'] for r in results))

    async def test_cancellation_releases_all_running_relay_calls(self):
        active = 0
        ready = asyncio.Event()
        async def hang(relay, event):
            nonlocal active
            active += 1
            if active == 4:
                ready.set()
            try:
                await asyncio.Event().wait()
            finally:
                active -= 1
        with patch.object(backend, '_publish_nostr_event_to_relay', side_effect=hang):
            task = asyncio.create_task(backend._publish_nostr_event(
                [f'wss://relay{i}.example' for i in range(20)], {'kind': 9735}))
            await asyncio.wait_for(ready.wait(), 1)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        self.assertEqual(active, 0)

    async def test_nonmatching_ack_frames_are_bounded(self):
        relay = FakeRelayConnection([json.dumps(["NOTICE", "x"]) for _ in range(100)])
        with patch.object(backend, 'connect_public_zap_relay', AsyncMock(return_value=relay)):
            result = await backend._publish_nostr_event_to_relay('wss://relay.example', {'id': 'id', 'kind': 9735})
        self.assertEqual(result['error'], 'relay acknowledgement frame limit')
        self.assertFalse(result['ok'])
        self.assertEqual(len(relay.messages), 36)

    async def test_unattempted_legacy_relays_get_priority_on_retry(self):
        relays = [f'wss://relay{i}.example' for i in range(24)]
        item = pending_zap(relays=relays)
        item['receipt_event'] = {'id': 'existing', 'sig': 'signature'}
        item['receipt_relay_results'] = {r: {'relay': r, 'ok': False} for r in relays[:16]}
        publish = AsyncMock(return_value=[{'relay': relays[16], 'ok': True}])
        with (patch.object(backend, '_lookup_invoice', AsyncMock(return_value={'settled': True})),
              patch.object(backend, '_upsert_invoice_history'),
              patch.object(backend, '_publish_nostr_event', publish)):
            result = await backend._process_pending_zap_item('legacy', item)
        self.assertEqual(publish.await_args.args[0][:8], relays[16:])
        self.assertEqual(publish.await_args.args[1], item['receipt_event'])
        self.assertTrue(result['published'])
        self.assertIn('finished_at', result)


class ZapQueueBudgetTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.enterContext(patch.object(backend, 'NOSTR_ZAP_NEXT_ATTEMPT_MONOTONIC', {}))
        self.enterContext(patch.object(backend, '_ZAP_QUEUE_IN_FLIGHT', 0))

    def test_retention_drops_only_verified_terminal_entries(self):
        now = int(time.time())
        old = now - backend._ZAP_TERMINAL_RETENTION_SECONDS - 1
        pending = {
            'published': {'published': True, 'finished_at': old},
            'canceled': {'processing_finished': True, 'finished_at': old, 'terminal_reason': 'invoice canceled unpaid'},
            'unpaid_verified': {'processing_finished': True, 'finished_at': old,
                               'terminal_reason': 'invoice expired unpaid', 'terminal_verified': True},
            'unpaid_legacy': {'processing_finished': True, 'finished_at': old,
                              'terminal_reason': 'invoice expired unpaid'},
            'settled_incomplete': {'processing_finished': True, 'finished_at': old,
                                   'settlement_detected_at': old, 'receipt_published': True},
            'open': {'created_at': old, 'published': False},
            'uncertain': {'created_at': old, 'last_error': 'timeout'},
            'recent': {'published': True, 'finished_at': now - 1},
            'legacy_published': {'published': True, 'created_at': old},
        }
        self.assertTrue(backend._prune_terminal_zaps(pending, now))
        self.assertEqual(set(pending), {'unpaid_legacy', 'settled_incomplete', 'open', 'uncertain', 'recent', 'legacy_published'})
        self.assertEqual(pending['legacy_published']['finished_at'], now)
        self.assertFalse(backend._prune_terminal_zaps(pending, now))

    def test_terminal_count_cap_never_evicts_active_items(self):
        now = int(time.time())
        pending = {'open': {'created_at': now-10000}, 'old': {'published': True, 'finished_at': now-3},
                   'middle': {'published': True, 'finished_at': now-2}, 'new': {'published': True, 'finished_at': now-1}}
        with patch.object(backend, '_ZAP_MAX_TERMINAL', 2):
            self.assertTrue(backend._prune_terminal_zaps(pending, now))
        self.assertEqual(set(pending), {'open', 'middle', 'new'})

    def test_maintenance_rereads_latest_config_and_preserves_concurrent_changes(self):
        now = int(time.time())
        old = now - backend._ZAP_TERMINAL_RETENTION_SECONDS - 1
        snapshot = {'done': {'published': True, 'finished_at': old}}
        latest = {'pending_zaps': {'done': {'published': False, 'settlement_detected_at': old},
                                   'new': {'published': False}}, 'other': {'keep': True}}
        with patch.object(backend, 'mutate_runtime_config', side_effect=lambda mutate: mutate(latest)):
            result = backend._maintain_pending_zaps(snapshot)
        self.assertEqual(result, latest['pending_zaps'])
        self.assertEqual(set(result), {'done', 'new'})
        self.assertEqual(latest['other'], {'keep': True})

    async def test_queue_capacity_reserved_across_await_and_released_after_exception(self):
        with (patch.object(backend, 'load_config', return_value={'pending_zaps': {'old': {'published': False}}}),
              patch.object(backend, '_ZAP_MAX_PENDING', 2)):
            with self.assertRaises(RuntimeError):
                async with backend._zap_queue_admission(True):
                    with self.assertRaises(backend.HTTPException) as exc:
                        async with backend._zap_queue_admission(True):
                            self.fail('unexpected admission')
                    self.assertEqual(exc.exception.status_code, 429)
                    async with backend._zap_queue_admission(False):
                        pass  # ordinary Lightning Address invoice still allowed
                    raise RuntimeError('backend failure')
            self.assertEqual(backend._ZAP_QUEUE_IN_FLIGHT, 0)
            async with backend._zap_queue_admission(True):
                self.assertEqual(backend._ZAP_QUEUE_IN_FLIGHT, 1)
            self.assertEqual(backend._ZAP_QUEUE_IN_FLIGHT, 0)

    async def test_full_queue_and_storage_failure_do_not_return_payable_zap(self):
        alias = {'username': 'zap', 'identifier': 'zap@example.com', 'fixed_amount_sat': None,
                 'description': 'fixture', 'backend_id': 'lnd-default'}
        event = {'tags': [['relays', 'wss://relay.example']], 'pubkey': 'aa' * 32}
        request = Request({'type': 'http', 'headers': [], 'client': ('192.0.2.1', 12345)})
        create = AsyncMock(return_value={'payment_request': 'lnbc-fixture', 'payment_hash': 'aa' * 32})
        with (patch.object(backend, 'privacy_mode_enabled', return_value=False),
              patch.object(backend, '_receiving_lnurl_alias', return_value=alias),
              patch.object(backend, '_check_public_alias_invoice_rate_limit'),
              patch.object(backend, '_lnurl_metadata_for_alias', return_value='[]'),
              patch.object(backend, '_get_nostr_pubkey_hex_for_name', return_value='bb' * 32),
              patch.object(backend, '_nostr_server_pubkey_hex', return_value='cc' * 32),
              patch.object(backend, '_parse_zap_request', return_value=event),
              patch.object(backend, '_create_public_bound_invoice', create),
              patch.object(backend, 'load_config', return_value={'pending_zaps': {'active': {}}}) as load,
              patch.object(backend, '_ZAP_MAX_PENDING', 1),
              patch.object(backend, '_queue_pending_zap', side_effect=OSError('synthetic disk error')) as queue):
            with self.assertRaises(backend.HTTPException) as full:
                await backend.lnurl_callback('zap', 21000, None, 'fixture', None, request=request)
            self.assertEqual(full.exception.status_code, 429)
            create.assert_not_awaited()
            queue.assert_not_called()
            load.return_value = {}
            with self.assertRaises(backend.HTTPException) as disk:
                await backend.lnurl_callback('zap', 21000, None, 'fixture', None, request=request)
            self.assertEqual(disk.exception.status_code, 503)
            create.assert_awaited_once()
            queue.assert_called_once()
            self.assertEqual(create.await_args.kwargs['expiry'], backend.NOSTR_ZAP_INVOICE_EXPIRY_SECONDS)
        self.assertEqual(backend._ZAP_QUEUE_IN_FLIGHT, 0)

    async def test_worker_limit_is_fair_and_stale_retry_keys_are_removed(self):
        pending = {key: {'backend_id': 'phoenix-test', 'published': False} for key in ('a', 'b', 'c')}
        backend.NOSTR_ZAP_NEXT_ATTEMPT_MONOTONIC['removed'] = 1
        process = AsyncMock(return_value=None)
        with (patch.object(backend, '_get_pending_zaps', return_value=pending),
              patch.object(backend, '_ZAP_WORKER_MAX_ITEMS', 1),
              patch.object(backend, '_process_pending_zap_item', process)):
            for _ in range(3):
                await backend._process_pending_zaps_once()
        self.assertEqual([call.args[0] for call in process.await_args_list], ['a', 'b', 'c'])
        self.assertNotIn('removed', backend.NOSTR_ZAP_NEXT_ATTEMPT_MONOTONIC)

    async def test_expired_but_paid_and_legacy_misclassified_jobs_are_recovered(self):
        now = int(time.time())
        item = pending_zap(relays=['wss://relay.example'])
        item.update(created_at=now-10000, expires_at=now-5000, processing_finished=True,
                    terminal_reason='invoice expired unpaid', finished_at=now-4000)
        with (patch.object(backend, '_lookup_invoice', AsyncMock(return_value={'settled': True})),
              patch.object(backend, '_upsert_invoice_history'),
              patch.object(backend, '_build_zap_receipt_event', return_value={'id': 'receipt', 'sig': 'sig'}),
              patch.object(backend, '_publish_nostr_event', AsyncMock(return_value=[{'relay': 'wss://relay.example', 'ok': True}]))):
            result = await backend._process_pending_zap_item('legacy', item)
        self.assertTrue(result['published'])
        self.assertNotIn('processing_finished', result)
        self.assertNotIn('terminal_reason', result)

    async def test_expiry_with_unavailable_or_conflicting_backend_is_not_terminal(self):
        now = int(time.time())
        item = pending_zap(relays=['wss://relay.example'])
        item.update(created_at=now-10000, expires_at=now-5000)
        with patch.object(backend, '_lookup_invoice', AsyncMock(side_effect=OSError('offline'))):
            with self.assertRaises(OSError):
                await backend._process_pending_zap_item('pending', item)
        self.assertFalse(backend._zap_is_terminal(item))
        item['settlement_detected_at'] = now-6000
        with patch.object(backend, '_lookup_invoice', AsyncMock(return_value={'settled': False, 'state': 'OPEN'})):
            with self.assertRaises(ValueError):
                await backend._process_pending_zap_item('pending', item)
        self.assertFalse(backend._zap_is_terminal(item))

    async def test_backend_expiry_and_accepted_htlc_are_respected(self):
        now = int(time.time())
        item = pending_zap(relays=['wss://relay.example'])
        item.update(created_at=now-10000, expires_at=now-5000)
        for response in ({'settled': False, 'state': 'ACCEPTED'},
                         {'settled': False, 'state': 'OPEN', 'creation_date': now-10000, 'expiry': 20000}):
            with patch.object(backend, '_lookup_invoice', AsyncMock(return_value=response)):
                self.assertIsNone(await backend._process_pending_zap_item('pending', item))

    def test_real_config_retention_and_capacity_preserve_unrelated_state(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(config, 'CONFIG_PATH', str(root/'config.json')))
        now = int(time.time())
        old = now - backend._ZAP_TERMINAL_RETENTION_SECONDS - 1
        config.mutate_runtime_config(lambda cfg: cfg.update(
            custom={'keep': True}, pending_zaps={'done': {'published': True, 'finished_at': old},
                                                 'open': {'published': False}}) or True)
        with patch.object(backend, '_ZAP_MAX_PENDING', 1):
            with self.assertRaises(ValueError):
                backend._queue_pending_zap('new', {'published': False})
        backend._maintain_pending_zaps(backend._get_pending_zaps())
        current = config.load_config()
        self.assertEqual(set(current['pending_zaps']), {'open'})
        self.assertEqual(current['custom'], {'keep': True})

    async def test_real_sqlite_history_update_survives_terminal_retention(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name, value in (('APP_DATA_DIR', root), ('DB_PATH', root/'bolt12pay.db')):
            self.enterContext(patch.object(backend, name, value))
        self.enterContext(patch.object(config, 'CONFIG_PATH', str(root/'config.json')))
        backend.init_db()
        payment_hash = 'aa' * 32
        now = int(time.time())
        invoice = {'r_hash': payment_hash, 'settled': True, 'state': 'SETTLED', 'memo': 'Nostr zap',
                   'value': '21', 'creation_date': str(now-10), 'settle_date': str(now)}
        item = pending_zap(relays=['wss://relay.example'])
        with (patch.object(backend, '_lookup_invoice', AsyncMock(return_value=invoice)),
              patch.object(backend, '_build_zap_receipt_event', return_value={'id': 'receipt', 'sig': 'sig'}),
              patch.object(backend, '_publish_nostr_event', AsyncMock(return_value=[{'relay': 'wss://relay.example', 'ok': True}]))):
            result = await backend._process_pending_zap_item(payment_hash, item)
        self.assertTrue(result['published'])
        pending = {payment_hash: result}
        self.assertTrue(backend._prune_terminal_zaps(pending, result['finished_at'] + backend._ZAP_TERMINAL_RETENTION_SECONDS))
        self.assertEqual(pending, {})
        with backend._db_conn() as conn:
            row = conn.execute('SELECT status, amount_sat, method FROM tx_history WHERE payment_hash=?', (payment_hash,)).fetchone()
        self.assertEqual(tuple(row), ('settled', 21, 'zap'))


if __name__ == '__main__':
    unittest.main()
