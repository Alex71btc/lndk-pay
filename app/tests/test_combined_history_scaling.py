import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import backend.app as owner


class CombinedHistoryScalingTests(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(owner, 'APP_DATA_DIR', Path(temp)))
        self.enterContext(patch.object(owner, 'DB_PATH', Path(temp) / 'history.db'))
        owner.init_db()

    def save(self, payment_hash, created_at, **fields):
        owner.save_tx_history_item({
            'payment_hash': payment_hash, 'direction': 'outgoing', 'type': 'payment',
            'method': 'bolt11', 'amount_sat': 21, 'status': 'settled',
            'created_at': created_at, 'raw_json': {'source': payment_hash}, **fields,
        })

    def seed(self):
        self.save('bolt12-outgoing-1', '1767225601', method='bolt12', memo='match')
        self.save('real-1', '1767225600', fee_sat=5, settled_at='1767225602', memo='match')
        self.save('real-1', '1767225600', direction='incoming', type='invoice')
        self.save('a', '2026-01-01T00:00:02Z', backend_id='phoenixd-test', memo='match')
        self.save('b', '1767225602000', backend_id='phoenixd-test')
        self.save('c', '1767225602000000', backend_id='phoenixd-test')
        self.save('d', '1767225602000000000', backend_id='phoenixd-test')
        self.save('fallback', None, settled_at='1767225603')
        self.save('invalid', 'bad', settled_at='bad')
        self.save('memo', '1767225604', memo='  =1+2', payer_note='Danke\n👋')
        self.save('tie', '1767225602', backend_id='phoenixd-test')
        return sorted([
            {'type': 'transfer', 'backend_id': 'phoenixd-test', 'created_at': 1767225602,
             'onchain_txid': 'tie', 'direction': 'outgoing', 'amount_sat': 999},
            {'type': 'transfer', 'backend_id': 'phoenixd-test', 'created_at': 1767225605,
             'onchain_txid': 'f' * 64, 'direction': 'incoming'},
        ], key=owner._activity_sort_key, reverse=True)

    def test_activity_order_and_fiat_pages_match_legacy(self):
        self.seed()
        for filters in ({}, {'wallet': 'lnd'}, {'wallet': 'phoenixd'}, {'search': 'match'}):
            expected = sorted(owner._read_tx_history(**filters), key=owner._activity_sort_key, reverse=True)
            for size in (1, 3, 200):
                for offset in range(0, len(expected) + 2, size):
                    self.assertEqual(owner.list_activity_payments(size, offset, **filters), expected[offset:offset+size])
        self.assertEqual(owner.list_activity_payments(5, 2**80), [])

    def test_combined_pages_preserve_stable_order_payment_offsets_and_more(self):
        transfers = self.seed()
        for wallet in (None, 'lnd', 'phoenixd'):
            selected = [] if wallet == 'lnd' else transfers
            expected = sorted(owner._read_tx_history(wallet=wallet) + selected,
                              key=owner._activity_sort_key, reverse=True)
            for size in (1, 4, 200):
                for offset in range(0, len(expected) + 2, size):
                    page, payment_offset, more = owner._combined_activity_page('', wallet, selected, size, offset)
                    self.assertEqual(page, expected[offset:offset+size])
                    self.assertEqual(payment_offset, sum(x['type'] != 'transfer' for x in expected[:offset]))
                    self.assertEqual(more, offset + size < len(expected))

    def test_csv_bytes_and_headers_identical_for_full_and_filtered_exports(self):
        transfers = self.seed()
        for wallet in (None, 'lnd', 'phoenixd'):
            payments = owner._read_tx_history(wallet=wallet)
            for selected in (None, [] if wallet == 'lnd' else transfers):
                expected = payments if selected is None else sorted(payments + selected, key=owner._activity_sort_key, reverse=True)
                options = {'include_transfers': selected is not None, 'transfers_partial': True, 'transfers_unavailable': True}
                for since, before in ((None, None), (1767225601, 1767225604)):
                    old = owner._tx_history_csv_response(expected, since, before, **options)
                    new = owner._export_history_response(wallet, since, before, transfers=selected, **options)
                    self.assertEqual(new.body, old.body)
                    self.assertEqual(dict(new.headers), dict(old.headers))

    def test_page_only_decodes_returned_payments_even_at_deep_offset(self):
        payload = json.dumps({'blob': 'x' * 4096})
        with owner._db_conn() as conn:
            conn.executemany('''INSERT INTO tx_history(payment_hash,direction,type,method,
                amount_sat,status,created_at,raw_json,backend_id)
                VALUES (?, 'incoming','invoice','bolt11',21,'settled',?,?,'lnd-default')''',
                ((f'hash-{i}', str(1700000000+i), payload) for i in range(3000)))
        with patch.object(owner, '_decode_history_row', wraps=owner._decode_history_row) as decode:
            page, offset, more = owner._combined_activity_page('', None, [], 3, 1200)
        self.assertEqual(decode.call_count, 3)
        self.assertEqual(offset, 1200)
        self.assertTrue(more)
        self.assertEqual([x['payment_hash'] for x in page], ['hash-1799', 'hash-1798', 'hash-1797'])
        with patch.object(owner, '_decode_history_row', wraps=owner._decode_history_row) as decode:
            self.assertEqual(owner.list_activity_payments(3, 1200), page)
        self.assertEqual(decode.call_count, 3)

    def test_export_iterator_is_lazy_and_closes_on_early_exit(self):
        self.seed()
        conn = owner._db_conn()
        with patch.object(owner, '_db_conn', return_value=conn), patch.object(owner, '_decode_history_row', wraps=owner._decode_history_row) as decode:
            items = owner._iter_export_history(None)
            self.assertEqual(decode.call_count, 0)
            next(items)
            self.assertEqual(decode.call_count, 1)
            items.close()
        import sqlite3
        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute('SELECT 1')


if __name__ == '__main__':
    unittest.main()
