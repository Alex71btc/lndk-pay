"""History DNS deletion retains publication evidence until all operations succeed."""
import asyncio
import copy
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx
from fastapi import HTTPException
from backend import app as owner, lightning_backends

CF = {'enabled': True, 'zone_id': 'zone', 'zone_name': 'example.com', 'api_token': 'fixture'}
OFFER = 'lno1owned'
NAME = 'tip.user._bitcoin-payment.wallet.example.com'


class HistoryDnsDeleteTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = self.enterContext(TemporaryDirectory())
        self.db = Path(tmp) / 'history.db'
        self.cfg = {'dns_mode': 'cloudflare', 'cloudflare': copy.deepcopy(CF), 'aliases': {}}
        self.enterContext(patch.object(owner, 'DB_PATH', self.db))
        self.enterContext(patch.object(lightning_backends, 'CONFIG_LOCK', asyncio.Lock()))
        for name, value in {
            'load_config': lambda: copy.deepcopy(self.cfg),
            'require_pay_auth': lambda request: None,
            '_require_csrf': lambda request: None,
            '_assert_no_pending_privacy_cleanup': lambda: None,
            'PUBLIC_BIP353_ADDRESS': '',
        }.items():
            self.enterContext(patch.object(owner, name, value))
        with closing(sqlite3.connect(self.db)) as conn:
            # Exact historical schema: migrations must preserve old rows.
            conn.executescript('''CREATE TABLE offer_history(id TEXT PRIMARY KEY, offer TEXT NOT NULL,
                label TEXT, amount_text TEXT, created_at TEXT);
                CREATE TABLE history_bip353(history_id TEXT NOT NULL, alias TEXT NOT NULL,
                address TEXT NOT NULL, dns_name TEXT NOT NULL, created_at TEXT NOT NULL);
                CREATE UNIQUE INDEX idx_history_bip353_alias ON history_bip353(alias);''')
            conn.execute('INSERT INTO offer_history VALUES (?,?,?,?,?)', ('one', OFFER, '', '', 'now'))
            conn.execute('INSERT INTO history_bip353 VALUES (?,?,?,?,?)',
                         ('one', 'tip', 'tip@wallet.example.com', NAME, 'now'))
            owner._ensure_history_dns_evidence_columns(conn)
            owner._ensure_history_dns_evidence_columns(conn)
            conn.commit()
        self.delete_dns = self.enterContext(patch.object(owner, '_cloudflare_delete_txt_record',
            AsyncMock(return_value={'deleted_record_ids': ['mine'], 'retained_bolt12': False})))
        self.lookup = self.enterContext(patch.object(owner, '_cloudflare_lookup_txt_records',
            AsyncMock(return_value=[{'name': NAME, 'type': 'TXT', 'content': owner.build_bip353_txt_value(OFFER)}])))

    def snapshot(self):
        with closing(owner._db_conn()) as conn:
            return owner._history_dns_delete_snapshot(conn)

    def bind(self, zone='zone', offer=OFFER):
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute('UPDATE history_bip353 SET dns_zone_id=?, published_offer=?', (zone, offer))
            conn.commit()

    def add_second(self):
        owner.save_offer_history_item({'id': 'two', 'offer': 'lno1second'})
        owner.save_history_bip353('two', 'other', 'other@wallet.example.com',
                                 'other.user._bitcoin-payment.wallet.example.com',
                                 dns_zone_id='zone', published_offer='lno1second')

    async def test_old_schema_migrates_without_granting_ownership(self):
        rows, offers = self.snapshot()
        self.assertEqual((rows[0]['dns_zone_id'], rows[0]['published_offer']), (None, None))
        self.assertEqual(offers[0]['offer'], OFFER)
        with self.assertRaises(HTTPException) as raised:
            await owner.api_delete_history_bip353('one', 'tip', None)
        self.assertEqual(raised.exception.detail['code'], 'history_dns_legacy_confirmation')
        self.assertEqual(raised.exception.detail['zone_id'], 'zone')
        self.lookup.assert_not_awaited()
        self.delete_dns.assert_not_awaited()
        self.assertEqual(self.snapshot(), (rows, offers))

    async def test_legacy_confirmation_is_bound_to_zone_and_persisted_before_delete(self):
        with self.assertRaises(HTTPException):
            await owner.api_delete_history_bip353('one', 'tip', None, confirm_legacy_dns='old-zone')
        self.lookup.assert_not_awaited()
        async def remote(**kwargs):
            row = self.snapshot()[0][0]
            self.assertEqual((row['dns_zone_id'], row['published_offer']), ('zone', OFFER))
            raise httpx.ReadTimeout('secret fixture')
        self.delete_dns.side_effect = remote
        with self.assertRaises(HTTPException) as raised:
            await owner.api_delete_history_bip353('one', 'tip', None, confirm_legacy_dns='zone')
        self.assertEqual(raised.exception.status_code, 502)
        self.assertNotIn('secret', str(raised.exception.detail))
        self.delete_dns.side_effect = None
        self.delete_dns.return_value = {'deleted_record_ids': [], 'retained_bolt12': False}
        await owner.api_delete_history_bip353('one', 'tip', None)
        self.assertEqual(self.snapshot()[0], [])
        self.assertEqual(len(self.snapshot()[1]), 1)
        self.assertEqual(self.lookup.await_count, 1)

    async def test_legacy_wrong_content_never_adopted(self):
        before = self.snapshot()
        self.lookup.return_value = [{'name': NAME, 'type': 'TXT',
            'content': owner.build_bip353_txt_value(OFFER) + '&extra=x'}]
        with self.assertRaises(HTTPException):
            await owner.api_delete_offer_history_item('one', None, confirm_legacy_dns='zone')
        self.delete_dns.assert_not_awaited()
        self.assertEqual(self.snapshot(), before)

    async def test_wrong_zone_or_changed_offer_is_not_deleted(self):
        for zone, offer in [('other-zone', OFFER), ('zone', 'lno1foreign')]:
            self.bind(zone, offer)
            before = self.snapshot()
            with self.assertRaises(HTTPException):
                await owner.api_delete_offer_history_item('one', None)
            self.assertEqual(self.snapshot(), before)
        self.delete_dns.assert_not_awaited()

    async def test_conflicting_local_publications_are_preserved(self):
        self.bind()
        for extra in [{'public_bolt12_address': 'tip@wallet.example.com'},
                      {'aliases': {'other': {'dns_name': NAME}}},
                      {'bip353_publications': [{'dns_name': NAME}]}]:
            original = copy.deepcopy(self.cfg)
            self.cfg.update(extra)
            with self.assertRaises(HTTPException):
                await owner.api_delete_offer_history_item('one', None)
            self.cfg = original
        self.delete_dns.assert_not_awaited()

    async def test_single_history_address_removal_leaves_offer(self):
        self.bind()
        result = await owner.api_delete_history_bip353('one', 'tip', None)
        self.assertTrue(result['ok'])
        self.delete_dns.assert_awaited_once_with(name=NAME, cloudflare_config=CF,
                                                expected_offers={OFFER}, recheck=True)
        self.assertEqual(self.snapshot()[0], [])
        self.assertEqual(len(self.snapshot()[1]), 1)

    async def test_whole_offer_deletion_preserves_other_offers(self):
        self.bind()
        self.add_second()
        self.assertEqual((await owner.api_delete_offer_history_item('one', None))['deleted_bip353'], 1)
        self.assertEqual([r['id'] for r in self.snapshot()[1]], ['two'])
        self.assertEqual([r['alias'] for r in self.snapshot()[0]], ['other'])

    async def test_bulk_partial_failure_retains_all_rows_for_retry(self):
        self.bind()
        self.add_second()
        before = self.snapshot()
        self.delete_dns.side_effect = [{'deleted_record_ids': ['first'], 'retained_bolt12': False},
                                       httpx.ReadTimeout('fixture')]
        with self.assertRaises(HTTPException):
            await owner.api_clear_offer_history(None, unpublished_only=False)
        self.assertEqual(self.snapshot(), before)
        self.delete_dns.side_effect = None
        self.delete_dns.return_value = {'deleted_record_ids': [], 'retained_bolt12': False}
        self.assertEqual((await owner.api_clear_offer_history(None, unpublished_only=False))['deleted_bip353'], 2)
        self.assertEqual(self.snapshot(), ([], []))

    async def test_bulk_preflight_checks_every_zone_before_remote_delete(self):
        self.bind()
        self.add_second()
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute("UPDATE history_bip353 SET dns_zone_id='different' WHERE history_id='one'")
            conn.commit()
        before = self.snapshot()
        with self.assertRaises(HTTPException):
            await owner.api_clear_offer_history(None, unpublished_only=False)
        self.delete_dns.assert_not_awaited()
        self.assertEqual(self.snapshot(), before)

    async def test_bulk_concurrent_history_creation_not_erased(self):
        self.bind()
        async def remote(**kwargs):
            self.add_second()
            return {'deleted_record_ids': ['mine'], 'retained_bolt12': False}
        self.delete_dns.side_effect = remote
        with self.assertRaises(HTTPException) as raised:
            await owner.api_clear_offer_history(None, unpublished_only=False)
        self.assertEqual(raised.exception.status_code, 409)
        self.assertEqual([r['id'] for r in self.snapshot()[1]], ['one', 'two'])

    async def test_foreign_payment_record_and_explicit_local_only(self):
        self.bind()
        self.delete_dns.return_value = {'deleted_record_ids': ['mine'], 'retained_bolt12': True}
        before = self.snapshot()
        with self.assertRaises(HTTPException):
            await owner.api_delete_offer_history_item('one', None)
        self.assertEqual(self.snapshot(), before)
        self.delete_dns.reset_mock()
        await owner.api_delete_offer_history_item('one', None, delete_dns=False)
        self.delete_dns.assert_not_awaited()
        self.assertEqual(self.snapshot(), ([], []))

    def test_published_offer_cannot_be_replaced_through_history_save(self):
        before = self.snapshot()
        with self.assertRaises(HTTPException):
            owner.save_offer_history_item({'id': 'one', 'offer': 'lno1foreign'})
        self.assertEqual(self.snapshot(), before)

    async def test_disabled_cloudflare_retains_known_publication_until_explicit_local_only(self):
        self.bind()
        self.cfg['dns_mode'] = 'manual'
        with self.assertRaises(HTTPException):
            await owner.api_clear_offer_history(None, unpublished_only=False)
        self.delete_dns.assert_not_awaited()
        self.assertEqual(len(self.snapshot()[0]), 1)
        await owner.api_clear_offer_history(None, delete_dns=False, unpublished_only=False)
        self.assertEqual(self.snapshot(), ([], []))

    def prepare_publish(self):
        for name, value in {
            '_check_cloudflare_rate_limit': lambda request: None,
            '_alias_dns_name': lambda alias: f'{alias}.user._bitcoin-payment.wallet.example.com',
            '_offer_backend_id': lambda offer: 'lnd-default',
            '_assert_alias_name_available': lambda cfg, alias: None,
        }.items():
            self.enterContext(patch.object(owner, name, value))
        self.enterContext(patch.object(lightning_backends, 'bound', lambda cfg, backend_id: None))
        return self.enterContext(patch.object(owner, '_cloudflare_upsert_txt_record', AsyncMock()))

    async def test_publish_existing_exact_record_saves_zone_and_offer_without_overwrite(self):
        upsert = self.prepare_publish()
        result = await owner.api_publish_history_bip353('one', SimpleNamespace(alias='tip'), None)
        self.assertTrue(result['ok'])
        upsert.assert_not_awaited()
        row = self.snapshot()[0][0]
        self.assertEqual((row['dns_zone_id'], row['published_offer']), ('zone', OFFER))

    async def test_publish_conflicting_record_never_overwrites(self):
        upsert = self.prepare_publish()
        before = self.snapshot()
        self.lookup.return_value = [{'name': NAME, 'type': 'TXT', 'content': 'foreign TXT'}]
        with self.assertRaises(HTTPException):
            await owner.api_publish_history_bip353('one', SimpleNamespace(alias='tip'), None)
        upsert.assert_not_awaited()
        self.assertEqual(self.snapshot(), before)

    async def test_new_publication_uses_exact_zone_and_checks_result_before_binding(self):
        upsert = self.prepare_publish()
        owner.save_offer_history_item({'id': 'new', 'offer': 'lno1new'})
        name = 'new.user._bitcoin-payment.wallet.example.com'
        self.lookup.side_effect = [[], [{'name': name, 'type': 'TXT', 'content': 'foreign TXT'}]]
        with self.assertRaises(HTTPException):
            await owner.api_publish_history_bip353('new', SimpleNamespace(alias='new'), None)
        self.assertIsNone(owner.get_history_bip353_by_alias('new'))
        self.lookup.side_effect = [[], [{'name': name, 'type': 'TXT',
                                          'content': owner.build_bip353_txt_value('lno1new')}]]
        await owner.api_publish_history_bip353('new', SimpleNamespace(alias='new'), None)
        self.assertEqual(owner.get_history_bip353_by_alias('new')['dns_zone_id'], 'zone')
        self.assertEqual(upsert.await_args.kwargs['cloudflare_config'], CF)
        self.assertEqual(upsert.await_args.kwargs['existing_records'], [])



if __name__ == '__main__':
    unittest.main()
