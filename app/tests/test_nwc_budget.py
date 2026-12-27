"""Durable NWC debits with real SQLite and simulated wallet evidence only."""
import asyncio
import copy
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

import httpx
from bolt11 import Bolt11, encode
from bolt11.models.tags import Tags

from backend import app as owner, config, nwc, nwc_budget as budget, nwc_runtime as runtime
from backend.payment_outcomes import PaymentRejected
from backend import privacy_cleanup

NODE = '02' + '42' * 32
PHOENIX = 'phoenixd-' + 'a' * 32
PREIMAGE = '11' * 32
HASH = hashlib.sha256(bytes.fromhex(PREIMAGE)).hexdigest()
NOW = int(datetime(2026, 12, 1, 12, tzinfo=timezone.utc).timestamp())


def invoice(sats=6000, msat=None):
    import time
    return encode(Bolt11(currency='bc', date=int(time.time()), amount_msat=sats * 1000 if msat is None else msat,
        tags=Tags.from_dict({'p': HASH, 's': '33' * 32, 'd': 'Budget fixture', 'x': 3600})), private_key='01' * 32)


class BudgetFixture:
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(owner, 'APP_DATA_DIR', self.root))
        self.enterContext(patch.object(owner, 'DB_PATH', self.root / 'wallet.db'))
        self.enterContext(patch.object(config, 'CONFIG_PATH', str(self.root / 'config.json')))
        self.enterContext(patch.object(nwc, 'NWC_CONNECTIONS_PATH', self.root / 'config/nwc_connections.json'))
        self.cfg = {'lightning_backend': {'active': 'lnd-default', 'phoenixd': {
            'id': PHOENIX, 'node_id': NODE, 'url': 'https://phoenix.fixture', 'password': 'fixture'}}}
        self.enterContext(patch.object(owner, 'load_config', side_effect=lambda: copy.deepcopy(self.cfg)))
        self.item = {'id': 'connection-fixture', 'backend_id': 'lnd-default', 'name': 'Fixture',
            'client_pubkey': 'a' * 64, 'wallet_service_pubkey': 'b' * 64, 'enabled': True,
            'permissions': {'pay_invoice': True, 'get_balance': True},
            'limits': {'max_payment_sat': 9000, 'budget_period': 'day', 'budget_amount_sat': 10000},
            'usage': {'period_key': budget.period_key('day', NOW), 'spent_sat': 1000}}
        self.items = [self.item]
        self.save_connections()
        owner.init_db()
        self.store = budget.BudgetStore(owner._db_conn)

    def save_connections(self):
        nwc.NWC_CONNECTIONS_PATH.parent.mkdir(parents=True, exist_ok=True)
        nwc.NWC_CONNECTIONS_PATH.write_text(json.dumps(self.items))

    def reserve(self, event='a' * 64, payment=HASH, amount=6000, **kwargs):
        return self.store.reserve(self.item, event, payment, amount, NODE, 'mainnet', now=NOW, **kwargs)

    def rows(self):
        with owner._db_conn() as db:
            return [dict(row) for row in db.execute('SELECT * FROM nwc_budget_reservations ORDER BY event_id')]


class BudgetStoreTests(BudgetFixture, unittest.TestCase):
    def failing_connection(self, when):
        class Connection:
            def __init__(inner):
                inner.db = owner._db_conn()
            def __getattr__(inner, name):
                return getattr(inner.db, name)
            def commit(inner):
                if when == 'before':
                    raise sqlite3.OperationalError('simulated commit failure')
                inner.db.commit()
                raise sqlite3.OperationalError('simulated lost commit acknowledgement')
        return Connection

    def test_readonly_management_summary_matches_ledger_without_writes(self):
        settled = self.reserve(amount=2000)
        self.store.resolve(settled, 'settled', now=NOW)
        uncertain = self.reserve(event='c' * 64, payment='33' * 32, amount=3000)
        self.store.uncertain(uncertain)
        self.edit(period='week')
        current = nwc.load_connection_metadata()[0]
        expected = self.store.summary(current, now=NOW)
        before = self.rows()
        file_before = nwc.NWC_CONNECTIONS_PATH.read_bytes()
        with patch.object(self.store, '_ensure', side_effect=AssertionError('read must not write')):
            self.assertEqual(self.store.read_summary(current, now=NOW), expected)
        self.assertEqual(expected, {'period_key': budget.period_key('week', NOW),
                                    'spent_sat': 6000, 'reserved_sat': 3000})
        self.assertEqual(self.rows(), before)
        self.assertEqual(nwc.NWC_CONNECTIONS_PATH.read_bytes(), file_before)

    def test_readonly_management_summary_does_not_import_or_initialize(self):
        with self.assertRaises(budget.BudgetError):
            self.store.read_summary(self.item, now=NOW)
        self.store.ensure()
        new = {**self.item, 'id': 'new-fixture'}
        self.items.append(new)
        self.save_connections()
        result = self.store.read_summary(new, now=NOW)
        with owner._db_conn() as db:
            self.assertIsNone(db.execute('SELECT 1 FROM nwc_budget_accounts WHERE connection_id=?',
                                         (new['id'],)).fetchone())
            self.assertIsNone(db.execute('SELECT 1 FROM nwc_budget_usage WHERE connection_id=?',
                                         (new['id'],)).fetchone())
        self.assertEqual(result, {'period_key': budget.period_key('day', NOW),
                                  'spent_sat': 1000, 'reserved_sat': 0})
        self.assertEqual(result, self.store.summary(new, now=NOW))

    def test_reservation_commit_failure_before_and_after_durable_commit(self):
        self.store.ensure()
        for index, when in enumerate(('before', 'after')):
            with self.subTest(when=when):
                store = budget.BudgetStore(self.failing_connection(when))
                event = ('c' if index == 0 else 'd') * 64
                with self.assertRaises(sqlite3.OperationalError):
                    store.reserve(self.item, event, HASH, 6000, NODE, 'mainnet', now=NOW)
                self.assertEqual(len(self.rows()), index)
        self.store.recover_at_startup()
        self.assertEqual(self.store.summary(self.item, now=NOW)['reserved_sat'], 6000)
        with self.assertRaises(budget.BudgetDuplicate):
            self.reserve(event='d' * 64)

    def test_settlement_transaction_rolls_back_or_is_already_exactly_once(self):
        event = self.reserve()
        with self.assertRaises(sqlite3.OperationalError):
            budget.BudgetStore(self.failing_connection('before')).resolve(event, 'settled', now=NOW)
        self.assertEqual(self.rows()[0]['state'], 'reserved')
        with self.assertRaises(sqlite3.OperationalError):
            budget.BudgetStore(self.failing_connection('after')).resolve(event, 'settled', now=NOW)
        self.assertEqual(self.rows()[0]['state'], 'settled')
        self.store.resolve(event, 'settled', now=NOW)
        self.assertEqual(self.store.summary(self.item, now=NOW)['spent_sat'], 7000)

    def test_competing_terminal_updates_charge_only_once(self):
        event = self.reserve()
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(lambda _: self.store.resolve(event, 'settled', now=NOW), (1, 2)))
        self.assertEqual(self.store.summary(self.item, now=NOW)['spent_sat'], 7000)

    def test_migration_seeds_legacy_usage_once_without_rewriting_connections(self):
        before = nwc.NWC_CONNECTIONS_PATH.read_bytes()
        self.store.ensure()
        self.assertEqual(self.store.summary(self.item, now=NOW)['spent_sat'], 1000)
        self.item['usage']['spent_sat'] = 9999
        self.save_connections()
        self.store.ensure()
        self.assertEqual(self.store.summary(self.item, now=NOW)['spent_sat'], 1000)
        self.assertEqual(json.loads(before)[0]['id'], nwc.load_connection_metadata()[0]['id'])

    def test_reservation_survives_restart_and_blocks_another_invoice(self):
        self.reserve()
        self.store = budget.BudgetStore(owner._db_conn)
        self.assertEqual(self.store.summary(self.item, now=NOW)['spent_sat'], 7000)
        with self.assertRaises(budget.BudgetExceeded):
            self.reserve(event='b' * 64, payment='22' * 32)

    def test_existing_zero_budget_blocks_each_period(self):
        for period in ('day', 'week', 'month', None):
            with self.subTest(period=period):
                self.item['limits'].update(budget_period=period, budget_amount_sat=0)
                self.save_connections()
                with self.assertRaises(budget.BudgetExceeded):
                    self.reserve(amount=1)
                self.assertEqual(self.rows(), [])

    def test_zero_budget_retains_an_unresolved_payment_across_restart(self):
        event = self.reserve()
        self.store.uncertain(event)
        original = self.rows()
        self.item['limits']['budget_amount_sat'] = 0
        self.save_connections()
        self.store = budget.BudgetStore(owner._db_conn)
        self.store.recover_at_startup()
        with self.assertRaises(budget.BudgetExceeded):
            self.reserve(event='b' * 64, payment='22' * 32, amount=1)
        self.assertEqual(self.rows(), original)
        self.store.resolve(event, 'settled', now=NOW)
        self.assertEqual(self.store.summary(self.item, now=NOW)['spent_sat'], 7000)
        self.assertEqual(self.rows()[0]['state'], 'settled')

    def test_simultaneous_process_style_reservations_cannot_overspend(self):
        def reserve(index):
            try:
                self.reserve(event=f'{index:064x}', payment=f'{index+100:064x}')
                return 'reserved'
            except budget.BudgetExceeded:
                return 'blocked'
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(reserve, (1, 2)))
        self.assertEqual(sorted(results), ['blocked', 'reserved'])
        self.assertEqual(len(self.rows()), 1)

    def test_event_and_invoice_duplicates_do_not_consume_twice(self):
        self.reserve()
        for event, payment in [('a' * 64, '22' * 32), ('b' * 64, HASH)]:
            with self.assertRaises(budget.BudgetDuplicate):
                self.reserve(event=event, payment=payment)
        self.assertEqual(self.store.summary(self.item, now=NOW)['spent_sat'], 7000)

    def test_success_and_release_are_exactly_once_and_cannot_reverse(self):
        event = self.reserve()
        self.store.resolve(event, 'settled', now=NOW)
        self.store.resolve(event, 'settled', now=NOW)
        self.assertEqual(self.store.summary(self.item, now=NOW), {
            'period_key': budget.period_key('day', NOW), 'spent_sat': 7000, 'reserved_sat': 0})
        with self.assertRaises(budget.BudgetError):
            self.store.resolve(event, 'released', now=NOW)

    def test_only_explicit_terminal_rejection_releases(self):
        event = self.reserve()
        self.store.resolve(event, 'released', now=NOW)
        self.store.resolve(event, 'released', now=NOW)
        self.assertEqual(self.store.summary(self.item, now=NOW)['spent_sat'], 1000)
        self.reserve(event='b' * 64)  # A genuinely rejected invoice can be retried intentionally.

    def test_period_change_keeps_unknown_and_late_success_as_one_debit(self):
        event = self.reserve()
        next_day = NOW + 86400
        self.assertEqual(self.store.summary(self.item, now=next_day)['spent_sat'], 6000)
        self.store.resolve(event, 'settled', now=next_day)
        self.store.resolve(event, 'settled', now=next_day)
        self.assertEqual(self.store.summary(self.item, now=next_day)['spent_sat'], 6000)
        self.assertEqual(self.store.summary(self.item, now=next_day + 86400)['spent_sat'], 0)

    def test_week_and_month_changes_keep_unknown_debits(self):
        for period in ('week', 'month'):
            with self.subTest(period=period):
                ident = 'connection-' + period
                item = {**self.item, 'id': ident, 'limits': {**self.item['limits'], 'budget_period': period}, 'usage': {}}
                self.items.append(item)
                self.save_connections()
                self.store.reserve(item, hashlib.sha256(ident.encode()).hexdigest(),
                    hashlib.sha256(period.encode()).hexdigest(), 6000, NODE, 'mainnet', now=NOW)
                self.assertEqual(self.store.summary(item, now=NOW + 40 * 86400)['spent_sat'], 6000)

    def test_deleted_or_disabled_connection_keeps_reservation(self):
        self.reserve()
        self.item['enabled'] = False
        self.save_connections()
        with self.assertRaises(budget.BudgetError):
            self.reserve(event='b' * 64, payment='22' * 32, amount=100)
        self.items.clear()
        self.save_connections()
        self.assertEqual(len(self.store.pending('lnd-default')), 1)
        self.store.resolve('a' * 64, 'settled', now=NOW)
        self.assertEqual(self.rows()[0]['state'], 'settled')

    def test_revoked_permission_or_changed_binding_is_checked_again(self):
        matched = copy.deepcopy(self.item)
        self.item['permissions']['pay_invoice'] = False
        self.save_connections()
        with self.assertRaises(budget.BudgetError):
            self.store.reserve(matched, 'a' * 64, HASH, 1, NODE, 'mainnet', now=NOW)
        self.assertEqual(self.rows(), [])

    def test_per_payment_limit_and_fee_rules_are_preserved(self):
        with self.assertRaises(budget.BudgetExceeded):
            self.reserve(amount=9001)
        self.reserve(amount=9000)
        self.store.resolve('a' * 64, 'settled', now=NOW)
        self.assertEqual(self.store.summary(self.item, now=NOW)['spent_sat'], 10000)

    def edit(self, *, period, amount=10000, maximum=9000, allow_pay=True, revision=0, now=NOW):
        self.store.edit_connection(
            self.item['id'], name='Renamed fixture', revision=revision, now=now,
            permissions={'pay_invoice': allow_pay, 'get_balance': False, 'get_info': True},
            limits={'budget_period': period, 'budget_amount_sat': amount, 'max_payment_sat': maximum},
        )

    def test_edit_preserves_consumption_and_in_flight_or_unknown_reservation(self):
        settled = self.reserve(amount=2000)
        self.store.resolve(settled, 'settled', now=NOW)
        in_flight = self.reserve(event='b' * 64, payment='22' * 32, amount=3000)
        uncertain = self.reserve(event='c' * 64, payment='33' * 32, amount=2000)
        self.store.uncertain(uncertain)
        previous = self.rows()
        self.edit(period='week', amount=8100, maximum=500)
        self.assertEqual(self.rows(), previous)
        self.assertEqual(self.store.summary(self.item, now=NOW), {
            'period_key': budget.period_key('week', NOW), 'spent_sat': 8000, 'reserved_sat': 5000})
        with self.assertRaises(budget.BudgetExceeded):
            self.reserve(event='e' * 64, payment='55' * 32, amount=101)
        with self.assertRaises(budget.BudgetExceeded):
            self.reserve(event='e' * 64, payment='55' * 32, amount=501)

        self.store.resolve(in_flight, 'settled', now=NOW + 86400)
        self.store.resolve(in_flight, 'settled', now=NOW + 86400)
        self.assertEqual(self.store.summary(self.item, now=NOW + 86400)['spent_sat'], 8000)
        self.assertEqual(self.store.summary(self.item, now=NOW + 86400)['reserved_sat'], 2000)
        self.store.resolve(uncertain, 'released', now=NOW + 86400)
        self.assertEqual(self.store.summary(self.item, now=NOW + 86400)['spent_sat'], 6000)

    def test_period_changes_cannot_reset_an_active_windows_spend(self):
        event = self.reserve(amount=2000)
        self.store.resolve(event, 'settled', now=NOW)
        self.edit(period='month', now=NOW + 86400)
        self.assertEqual(self.store.summary(self.item, now=NOW + 86400)['spent_sat'], 3000)
        self.edit(period='none', revision=1, now=NOW + 86400)
        self.edit(period='day', revision=2, now=NOW + 86400)
        self.assertEqual(self.store.summary(self.item, now=NOW + 86400)['spent_sat'], 3000)
        self.assertEqual(self.store.summary(self.item, now=NOW + 2 * 86400)['spent_sat'], 3000)
        self.assertEqual(self.store.summary(self.item, now=NOW + 31 * 86400)['spent_sat'], 0)

    def test_initially_unlimited_payments_get_dated_when_a_budget_is_added(self):
        self.item['limits']['budget_period'] = 'none'
        self.item['usage'] = {}
        self.save_connections()
        event = self.reserve(amount=4000)
        self.store.resolve(event, 'settled', now=NOW)
        self.edit(period='day', amount=4200)
        self.assertEqual(self.store.summary(self.item, now=NOW)['spent_sat'], 4000)
        with self.assertRaises(budget.BudgetExceeded):
            self.reserve(event='b' * 64, payment='22' * 32, amount=201)
        self.assertEqual(self.store.summary(self.item, now=NOW + 86400)['spent_sat'], 0)

    def test_edit_revokes_a_stale_request_without_touching_pending_debit(self):
        event = self.reserve(amount=100)
        self.edit(period='day', allow_pay=False)
        with self.assertRaises(budget.BudgetEditConflict):
            self.edit(period='month', allow_pay=True)
        with self.assertRaises(budget.BudgetError):
            self.reserve(event='b' * 64, payment='22' * 32, amount=1)
        self.assertTrue(self.rows()[0]['in_flight'])
        self.store.resolve(event, 'settled', now=NOW)
        self.assertEqual(self.store.summary(self.item, now=NOW)['spent_sat'], 1100)

    def test_interrupted_edit_preserves_previous_policy_and_is_retryable(self):
        self.reserve(amount=5000)
        before = nwc.NWC_CONNECTIONS_PATH.read_bytes()
        with patch.object(nwc, '_write_store', side_effect=OSError('synthetic disk error')):
            with self.assertRaises(OSError):
                self.edit(period='month')
        self.assertEqual(nwc.NWC_CONNECTIONS_PATH.read_bytes(), before)
        self.assertEqual(self.store.summary(self.item, now=NOW)['spent_sat'], 6000)
        self.edit(period='month')
        self.assertEqual(self.store.summary(self.item, now=NOW)['spent_sat'], 6000)

    def test_unlimited_budget_still_keeps_a_durable_request(self):
        self.item['limits'].update(budget_period='none', budget_amount_sat=0)
        self.save_connections()
        self.reserve()
        with self.assertRaises(budget.BudgetExceeded):
            self.reserve(event='b' * 64, payment='22' * 32, amount=9001)
        self.reserve(event='b' * 64, payment='22' * 32)
        self.assertEqual(len(self.rows()), 2)

    def test_missing_budget_table_fails_closed_instead_of_resetting_usage(self):
        self.reserve()
        with owner._db_conn() as db:
            db.execute('DROP TABLE nwc_budget_usage')
        with self.assertRaises(sqlite3.Error):
            self.reserve(event='b' * 64, payment='22' * 32)
        with self.assertRaises(budget.BudgetError):
            owner.init_db()  # Restart cannot silently recreate a missing ledger table.

    def test_privacy_cleanup_refuses_unknown_and_preserves_other_backend(self):
        self.reserve()
        with owner._db_conn() as db:
            with self.assertRaises(privacy_cleanup.CleanupBlocked):
                privacy_cleanup.purge_database(db, 'lnd-default')
            privacy_cleanup.purge_database(db, PHOENIX)
        self.assertEqual(self.rows()[0]['state'], 'reserved')

    def test_privacy_cleanup_removes_closed_scoped_budget_data(self):
        self.reserve()
        self.store.resolve('a' * 64, 'released')
        with owner._db_conn() as db:
            privacy_cleanup.purge_database(db, 'lnd-default')
            self.assertEqual(db.execute('SELECT count(*) FROM nwc_budget_accounts').fetchone()[0], 0)
            self.assertEqual(db.execute('SELECT count(*) FROM nwc_budget_usage').fetchone()[0], 0)
        self.assertEqual(self.rows(), [])

    def test_history_lookup_uses_exact_hash_and_the_requested_backend(self):
        with owner._db_conn() as db:
            db.executemany("INSERT INTO tx_history (backend_id,payment_hash,direction,type,method,"
                           "amount_sat,status) VALUES (?,?,'incoming','invoice','nwc',?,?)",
                           [('lnd-default', HASH, 5, 'pending'), (PHOENIX, HASH, 17, 'settled')])
        self.assertEqual(runtime._lookup_wallet_transaction('lnd-default', HASH)['status'], 'pending')
        self.assertEqual(runtime._lookup_wallet_transaction(PHOENIX, HASH)['amount_sat'], 17)
        self.assertIsNone(runtime._lookup_wallet_transaction('unrelated-wallet', HASH))

    def test_legacy_unknown_is_imported_without_forgiving_it_at_rollover(self):
        with owner._db_conn() as db:
            db.execute('''INSERT INTO tx_history (backend_id,payment_hash,direction,type,method,
                counterparty,origin,amount_sat,status,raw_json) VALUES (?,?,?,?,?,?,?,?,?,?)''',
                ('lnd-default', HASH, 'outgoing', 'invoice', 'nwc', self.item['name'], 'nwc', 6000,
                 'pending', json.dumps({'lnd_node_id': NODE, 'lnd_network': 'mainnet'})))
        self.store.ensure()
        self.assertEqual(self.store.summary(self.item, now=NOW + 86400)['spent_sat'], 6000)
        self.assertEqual(self.rows()[0]['node_id'], NODE)
        self.store.ensure()
        self.assertEqual(len(self.rows()), 1)

    def test_ambiguous_legacy_owner_is_backend_scoped_and_conservative(self):
        other = {**self.item, 'id': 'other', 'name': self.item['name'], 'usage': {}}
        phoenix = {**self.item, 'id': 'phoenix', 'backend_id': PHOENIX, 'usage': {}}
        self.items.extend([other, phoenix])
        self.save_connections()
        with owner._db_conn() as db:
            db.execute('''INSERT INTO tx_history (backend_id,payment_hash,direction,type,method,
                counterparty,amount_sat,status) VALUES (?,?,?,?,?,?,?,?)''',
                ('lnd-default', HASH, 'outgoing', 'invoice', 'nwc', self.item['name'], 6000, 'unknown'))
        self.store.ensure()
        self.assertIsNone(self.rows()[0]['connection_id'])
        self.assertEqual(self.store.summary(other, now=NOW)['reserved_sat'], 6000)
        self.assertEqual(self.store.summary(phoenix, now=NOW)['reserved_sat'], 0)


class RuntimeBudgetTests(BudgetFixture, unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        super().setUp()
        secret = "01" * 32
        self.signer = self.enterContext(patch.object(runtime, '_get_server_privkey', return_value=secret))
        self.item['wallet_service_pubkey'] = nwc._derive_nostr_pubkey_from_privkey_hex(secret)
        self.item['usage'] = {}
        self.save_connections()
        self.identity = self.enterContext(patch.object(runtime, '_nwc_payment_identity',
            AsyncMock(return_value=(NODE, 'mainnet', ''))))
        self.success = self.enterContext(patch.object(runtime, '_send_nwc_success', AsyncMock()))
        self.error = self.enterContext(patch.object(runtime, '_send_nwc_error', AsyncMock()))
        self.pay = self.enterContext(patch.object(owner, '_pay_bolt11_invoice', AsyncMock(return_value={
            'payment_hash': HASH, 'payment_preimage': PREIMAGE, 'fee_sat': 5000})))

    async def submit(self, event='a' * 64, target=None):
        await runtime._handle_pay_invoice_request(None, {'id': event}, self.item,
            {'invoice': target or invoice()})

    async def test_reservation_is_durable_before_the_wallet_is_called(self):
        async def paid(**kwargs):
            self.assertEqual(self.rows()[0]['state'], 'reserved')
            self.assertEqual(self.store.summary(self.item)['spent_sat'], 6000)
            return {'payment_hash': HASH, 'payment_preimage': PREIMAGE, 'fee_sat': 5000}
        self.pay.side_effect = paid
        await self.submit()
        self.assertEqual(self.rows()[0]['state'], 'settled')
        self.assertEqual(self.store.summary(self.item)['spent_sat'], 6000)  # Fees excluded, as before.
        self.success.assert_awaited_once()

    async def test_periodic_zero_budget_blocks_wallet_handoff_and_allows_balance_read(self):
        self.item['limits']['budget_amount_sat'] = 0
        self.save_connections()
        await self.submit()
        self.pay.assert_not_awaited()
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.error.await_args.args[2], 'QUOTA_EXCEEDED')
        self.success.assert_not_awaited()

        event = {'id': 'b' * 64}
        await runtime._handle_get_balance_request(None, event, self.item)
        self.success.assert_awaited_once_with(None, event, 'get_balance', {'balance': 0})

    async def test_edit_during_wallet_submission_keeps_exactly_one_settlement(self):
        async def edit_while_paying(**kwargs):
            self.store.edit_connection(
                self.item['id'], name='Renamed during request', revision=0,
                permissions={'pay_invoice': False, 'get_balance': True, 'get_info': True},
                limits={'budget_period': 'week', 'budget_amount_sat': 5000, 'max_payment_sat': 500},
            )
            self.assertEqual(self.store.summary(self.item)['reserved_sat'], 6000)
            self.assertTrue(self.rows()[0]['in_flight'])
            return {'payment_hash': HASH, 'payment_preimage': PREIMAGE, 'fee_sat': 5000}

        self.pay.side_effect = edit_while_paying
        await self.submit()
        self.assertEqual(self.rows()[0]['state'], 'settled')
        self.assertEqual(self.store.summary(self.item)['spent_sat'], 6000)
        self.pay.assert_awaited_once()
        self.success.assert_awaited_once()

    async def test_fractional_satoshi_cannot_be_under_reserved(self):
        await self.submit(target=invoice(msat=6000001))
        self.assertEqual(self.rows()[0]['amount_sat'], 6001)
        self.assertEqual(self.store.summary(self.item)['spent_sat'], 6001)
        self.assertEqual(self.pay.await_args.kwargs['amount_sat_override'], 6000)

    async def test_payment_reports_exact_fee_and_normalized_receipt(self):
        import base64

        self.pay.return_value = {
            'payment_hash': base64.b64encode(bytes.fromhex(HASH)).decode(),
            'payment_preimage': base64.b64encode(bytes.fromhex(PREIMAGE)).decode(),
            'fee_sat': 0, 'fee_msat': '987',
        }
        await self.submit()
        self.assertEqual(self.rows()[0]['state'], 'settled')
        result = self.success.await_args.args[-1]
        self.assertEqual(result, {'payment_hash': HASH, 'preimage': PREIMAGE, 'fees_paid': 987})
        self.assertEqual(self.store.summary(self.item)['spent_sat'], 6000)

    async def test_signer_change_during_wallet_identity_check_stops_new_reservation(self):
        async def change_signer(*args):
            self.signer.return_value = "02" * 32
            return NODE, 'mainnet', ''

        self.identity.side_effect = change_signer
        await self.submit()
        self.pay.assert_not_awaited()
        self.assertEqual(self.rows(), [])

    async def test_request_amount_must_match_signed_invoice(self):
        await runtime._handle_pay_invoice_request(None, {'id': 'a' * 64}, self.item,
            {'invoice': invoice(), 'amount': 1000})
        self.identity.assert_not_awaited()
        self.pay.assert_not_awaited()
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.error.await_args.args[-2], 'INVALID_REQUEST')

    async def test_unknown_payment_cannot_make_budget_available_again(self):
        self.pay.side_effect = httpx.ReadTimeout('accepted, response lost')
        await self.submit()
        self.assertEqual(self.rows()[0]['state'], 'reserved')
        self.assertIn('Budget remains reserved', self.error.await_args.args[-1])
        self.pay.assert_awaited_once()

    async def test_generic_http_400_is_not_definitive_rejection(self):
        from fastapi import HTTPException
        self.pay.side_effect = HTTPException(400, 'intermediary error')
        await self.submit()
        self.assertEqual(self.rows()[0]['state'], 'reserved')

    async def test_definitive_rejection_releases_budget(self):
        self.pay.side_effect = PaymentRejected(400, 'verified terminal failure')
        await self.submit()
        self.assertEqual(self.rows()[0]['state'], 'released')
        self.assertEqual(self.store.summary(self.item)['spent_sat'], 0)

    async def test_cancellation_keeps_reservation_without_another_submission(self):
        self.pay.side_effect = asyncio.CancelledError()
        with self.assertRaises(asyncio.CancelledError):
            await self.submit()
        self.assertEqual(self.rows()[0]['state'], 'reserved')
        self.pay.assert_awaited_once()

    async def test_malformed_success_cannot_release_or_commit_a_debit(self):
        self.pay.return_value = {'payment_hash': HASH, 'payment_preimage': '22' * 32}
        await self.submit()
        self.assertEqual(self.rows()[0]['state'], 'reserved')
        self.success.assert_not_awaited()

    async def test_reservation_database_failure_never_calls_wallet(self):
        with patch.object(budget.BudgetStore, 'reserve', side_effect=sqlite3.OperationalError('disk full')):
            await self.submit()
        self.pay.assert_not_awaited()
        self.assertEqual(self.error.await_args.args[-2], 'INTERNAL')

    async def test_post_payment_database_failure_keeps_the_existing_reservation(self):
        with patch.object(budget.BudgetStore, 'resolve', side_effect=sqlite3.OperationalError('disk full')):
            await self.submit()
        self.assertEqual(self.rows()[0]['state'], 'reserved')
        self.success.assert_not_awaited()
        self.pay.assert_awaited_once()

    async def test_pending_budget_blocks_lnd_deactivation(self):
        self.pay.side_effect = httpx.ReadTimeout('uncertain')
        await self.submit()
        from fastapi import HTTPException
        with self.assertRaises(HTTPException):
            owner._assert_lnd_idle()

    async def reconcile_lnd(self, response):
        self.enterContext(patch.object(owner, '_lnd_getinfo', AsyncMock(return_value={
            'identity_pubkey': NODE, 'chains': [{'network': 'mainnet'}]})))
        track = self.enterContext(patch.object(owner, '_track_lnd_payment', AsyncMock(return_value=(False, response))))
        await runtime.reconcile_nwc_budgets()
        return track

    async def test_later_verified_lnd_success_commits_once_without_resending(self):
        self.pay.side_effect = httpx.ReadTimeout('lost')
        await self.submit()
        await self.reconcile_lnd({'payment_hash': HASH, 'status': 'SUCCEEDED', 'payment_preimage': PREIMAGE})
        await runtime.reconcile_nwc_budgets()
        self.assertEqual(self.rows()[0]['state'], 'settled')
        self.assertEqual(self.store.summary(self.item)['spent_sat'], 6000)
        self.pay.assert_awaited_once()

    async def test_later_lnd_failure_and_absence_keep_budget_reserved(self):
        self.pay.side_effect = httpx.ReadTimeout('lost')
        await self.submit()
        await self.reconcile_lnd(None)
        self.assertEqual(self.rows()[0]['state'], 'reserved')
        await self.reconcile_lnd({'payment_hash': HASH, 'status': 'FAILED'})
        self.assertEqual(self.rows()[0]['state'], 'reserved')
        self.assertEqual(self.store.summary(self.item)['reserved_sat'], 6000)

    async def test_wrong_hash_or_invalid_preimage_cannot_resolve(self):
        self.pay.side_effect = httpx.ReadTimeout('lost')
        await self.submit()
        for response in ({'payment_hash': '22' * 32, 'status': 'FAILED'},
                         {'payment_hash': HASH, 'status': 'SUCCEEDED', 'payment_preimage': '22' * 32}):
            await self.reconcile_lnd(response)
            self.assertEqual(self.rows()[0]['state'], 'reserved')

    async def test_changed_lnd_identity_or_network_does_not_query_payment(self):
        self.pay.side_effect = httpx.ReadTimeout('lost')
        await self.submit()
        track = self.enterContext(patch.object(owner, '_track_lnd_payment', AsyncMock()))
        for node, network in [('03' + '22' * 32, 'mainnet'), (NODE, 'testnet')]:
            with patch.object(owner, '_lnd_getinfo', AsyncMock(return_value={
                    'identity_pubkey': node, 'chains': [{'network': network}]})):
                await runtime.reconcile_nwc_budgets()
        track.assert_not_awaited()
        self.assertEqual(self.rows()[0]['state'], 'reserved')

    async def test_deactivated_lnd_retains_budget_without_accessing_node(self):
        self.pay.side_effect = httpx.ReadTimeout('lost')
        await self.submit()
        self.cfg['lightning_backend']['lnd'] = {'enabled': False, 'removed': True}
        with patch.object(owner, '_lnd_getinfo', AsyncMock()) as info:
            await runtime.reconcile_nwc_budgets()
        info.assert_not_awaited()
        self.assertEqual(self.rows()[0]['state'], 'reserved')

    async def test_active_handoff_is_not_reconciled_against_an_old_failure(self):
        self.reserve()
        with patch.object(owner, '_track_lnd_payment', AsyncMock()) as track:
            await runtime.reconcile_nwc_budgets()
        track.assert_not_awaited()
        self.assertEqual(self.rows()[0]['state'], 'reserved')
        self.store.recover_at_startup()
        self.assertEqual(self.rows()[0]['in_flight'], 0)

    async def test_old_and_new_failed_attempts_cannot_release_an_uncertain_retry(self):
        old = {'payment_hash': HASH, 'status': 'FAILED', 'creation_time_ns': '100',
               'htlcs': [{'attempt_id': 1, 'resolve_time_ns': '110'}]}
        self.identity.return_value = (NODE, 'mainnet', runtime._failure_version(old, 'lnd-default'))
        self.pay.side_effect = httpx.ReadTimeout('unknown retry')
        await self.submit()
        await self.reconcile_lnd(old)
        self.assertEqual(self.rows()[0]['state'], 'reserved')
        new = {**old, 'htlcs': [{'attempt_id': 2, 'resolve_time_ns': '210'}]}
        await self.reconcile_lnd(new)
        self.assertEqual(self.rows()[0]['state'], 'reserved')
        self.assertEqual(self.store.summary(self.item)['reserved_sat'], 6000)

    async def test_unknown_legacy_attempt_cannot_be_freed_by_an_unattributed_failure(self):
        self.identity.return_value = (NODE, 'mainnet', 'unverifiable')
        self.pay.side_effect = httpx.ReadTimeout('unknown')
        await self.submit()
        await self.reconcile_lnd({'payment_hash': HASH, 'status': 'FAILED'})
        self.assertEqual(self.rows()[0]['state'], 'reserved')

    async def test_reconciler_waits_for_the_request_dispatch_lock(self):
        self.pay.side_effect = httpx.ReadTimeout('unknown')
        await self.submit()
        lock = asyncio.Lock()
        with patch.object(runtime, '_nwc_dispatch_lock', lock):
            async with lock:
                task = asyncio.create_task(runtime.reconcile_nwc_budgets())
                await asyncio.sleep(.01)
                self.assertFalse(task.done())
            await asyncio.wait_for(task, 2)

    async def prepare_phoenix_reservation(self):
        self.item['backend_id'] = PHOENIX
        self.save_connections()
        self.store.reserve(self.item, 'a' * 64, HASH, 6000, NODE, 'mainnet', '')
        self.store.uncertain('a' * 64)
        client = AsyncMock()
        client.get_info.return_value = {'nodeId': NODE, 'chain': 'mainnet'}
        self.enterContext(patch.object(owner.lightning_backends, 'checked_client',
                                    AsyncMock(return_value=(client, NODE))))
        return client

    async def test_phoenix_terminal_evidence_resolves_only_the_original_hash(self):
        client = await self.prepare_phoenix_reservation()
        client.get_outgoing.return_value = {'paymentHash': '33' * 32, 'isPaid': False, 'completedAt': 1}
        await runtime.reconcile_nwc_budgets()
        self.assertEqual(self.rows()[0]['state'], 'reserved')
        client.get_outgoing.return_value = {'paymentHash': HASH, 'isPaid': True, 'preimage': PREIMAGE}
        await runtime.reconcile_nwc_budgets()
        await runtime.reconcile_nwc_budgets()
        self.assertEqual(self.rows()[0]['state'], 'settled')
        self.assertEqual(self.store.summary(self.item)['spent_sat'], 6000)
        self.pay.assert_not_awaited()

    async def test_phoenix_pending_unavailable_and_terminal_failure_keep_budget_reserved(self):
        client = await self.prepare_phoenix_reservation()
        client.get_outgoing.side_effect = httpx.ReadTimeout('offline')
        await runtime.reconcile_nwc_budgets()
        client.get_outgoing.side_effect = None
        client.get_outgoing.return_value = {'paymentHash': HASH, 'isPaid': False, 'completedAt': None}
        await runtime.reconcile_nwc_budgets()
        self.assertEqual(self.rows()[0]['state'], 'reserved')
        client.get_outgoing.return_value.update(completedAt=1, paymentId='external-attempt')
        await runtime.reconcile_nwc_budgets()
        self.assertEqual(self.rows()[0]['state'], 'reserved')
        self.assertEqual(self.store.summary(self.item)['reserved_sat'], 6000)

    async def test_paused_or_removed_phoenix_keeps_budget_without_querying_it(self):
        client = await self.prepare_phoenix_reservation()
        self.cfg['lightning_backend']['phoenixd']['paused'] = True
        await runtime.reconcile_nwc_budgets()
        self.cfg['lightning_backend']['phoenixd'] = None
        await runtime.reconcile_nwc_budgets()
        client.get_outgoing.assert_not_awaited()
        self.assertEqual(self.rows()[0]['state'], 'reserved')

    async def test_phoenix_pause_resume_retains_uncertain_payments_and_reconciles_without_resend(self):
        client = await self.prepare_phoenix_reservation()
        self.cfg['lightning_backend']['active'] = PHOENIX
        owner.save_tx_history_item({
            'backend_id': PHOENIX, 'payment_hash': HASH, 'direction': 'outgoing',
            'type': 'payment', 'amount_sat': 6000, 'status': 'pending', 'raw_json': {},
        })
        with owner._db_conn() as db:
            db.execute("""INSERT INTO wallet_intents VALUES (
                'splice','splice-request',?,'fingerprint','broadcast',0,0,'{}',?,NULL)""",
                (PHOENIX, '34' * 32))
        from tests.test_lightning_backends import request
        def save(cfg, *, expected_config=None):
            from backend.config import _merge_setup_changes
            self.cfg = _merge_setup_changes(self.cfg, cfg, expected_config)
            return copy.deepcopy(self.cfg)
        with (patch.object(owner, 'require_pay_auth'), patch.object(owner, '_require_csrf'),
              patch.object(owner, 'save_config', side_effect=save),
              patch.object(owner, '_start_wallet_workers'),
              patch.object(owner, '_delete_phoenixd_publications', side_effect=AssertionError('DNS cleanup'))):
            await owner.manage_phoenix_connection(owner.PhoenixConnectionAction(
                action='pause', backend_id=PHOENIX), request())
            await runtime.reconcile_nwc_budgets()
            client.get_outgoing.assert_not_awaited()
            self.assertEqual(self.rows()[0]['state'], 'reserved')
            self.assertEqual(owner.list_tx_history()[0]['status'], 'pending')
            self.assertEqual(self.cfg['public_receiving_backend_id'], PHOENIX)
            instance = self.cfg['lightning_backend']['phoenixd']
            self.assertTrue(instance['paused'])
            await owner.manage_phoenix_connection(owner.PhoenixConnectionAction(
                action='resume', backend_id=PHOENIX, revision=instance.get('revision')), request())
        client.get_outgoing.return_value = {'paymentHash': HASH, 'isPaid': True, 'preimage': PREIMAGE}
        await runtime.reconcile_nwc_budgets()
        await runtime.reconcile_nwc_budgets()
        self.assertEqual(self.rows()[0]['state'], 'settled')
        self.assertEqual(self.store.summary(self.item)['spent_sat'], 6000)
        self.pay.assert_not_awaited()
        with owner._db_conn() as db:
            self.assertEqual(db.execute('SELECT status FROM wallet_intents').fetchone()[0], 'broadcast')

    async def test_history_deletion_refuses_reserved_phoenix_data(self):
        await self.prepare_phoenix_reservation()
        from fastapi import HTTPException
        from tests.test_lightning_backends import request
        instance = self.cfg['lightning_backend']['phoenixd']
        with patch.object(owner, 'require_pay_auth'), patch.object(owner, '_require_csrf'):
            with self.assertRaises(HTTPException):
                await owner.manage_phoenix_connection(owner.PhoenixConnectionAction(
                    action='remove', backend_id=PHOENIX, revision=instance.get('revision'), delete_history=True), request())
        self.assertIsNotNone(self.cfg['lightning_backend']['phoenixd'])
