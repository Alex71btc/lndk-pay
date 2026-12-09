import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import backend.app as owner


class HistoryPageScalingTests(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(owner, 'APP_DATA_DIR', Path(temp)))
        self.enterContext(patch.object(owner, 'DB_PATH', Path(temp) / 'history.db'))
        owner.init_db()

    def save(self, payment_hash, created_at='1000', **fields):
        owner.save_tx_history_item({
            'payment_hash': payment_hash, 'direction': 'outgoing', 'type': 'payment',
            'method': 'bolt11', 'amount_sat': 21, 'status': 'settled',
            'created_at': created_at, 'raw_json': {'source': payment_hash}, **fields,
        })

    def assert_pages(self, **filters):
        expected = owner._read_tx_history(**filters)
        for size in (1, 2, 5, 200):
            for offset in range(0, len(expected) + 2, size):
                self.assertEqual(owner.list_tx_history(size, offset, **filters),
                                 expected[offset:offset + size])

    def test_paginated_matches_preserve_full_semantics_and_raw_payload(self):
        self.save('bip353-outgoing-1', '1001', method='bolt12', type='offer', memo='match')
        self.save('real-1', '1000', fee_sat=3, settled_at='1002', memo='match')
        self.save('real-1', '1000', direction='incoming', type='invoice')
        self.save('real-1', '1000', backend_id='phoenixd-test')
        self.save('bolt12-outgoing-2', '1100', method='bolt12', amount_sat=22)
        self.save('real-2', '1099', amount_sat=22, method='unknown')
        self.save('pending', '1100', amount_sat=22, status='pending')
        self.save('invoice', '1100', amount_sat=22, raw_json={'payment_request': 'lnbc1'})
        self.save('bolt12-outgoing-ambiguous', '1200', method='bolt12')
        self.save('ambiguous-one', '1199')
        self.save('ambiguous-two', '1201')
        for filters in ({}, {'search': 'match'}, {'search': 'real-1'},
                        {'wallet': 'lnd'}, {'wallet': 'phoenixd'},
                        {'backend_id': 'phoenixd-test'}, {'backend_id': 'lnd-default'}):
            self.assert_pages(**filters)
        merged = next(row for row in owner.list_tx_history() if row['payment_hash'] == 'bip353-outgoing-1')
        self.assertEqual(merged['raw_json']['lnd_payment'], {'source': 'real-1'})
        self.assertEqual(merged['fee_sat'], 3)
        self.assertEqual(merged['settled_at'], '1002')

    def test_contact_search_preserves_filter_before_matching(self):
        self.save('bolt12-outgoing-1', method='bolt12', counterparty='alice@example.org')
        self.save('real', counterparty='alice@example.org')
        self.save('other', counterparty='bob@example.org')
        with owner._db_conn() as conn:
            contact = conn.execute("INSERT INTO contacts(alias, created_at, updated_at) VALUES ('Friend', 1, 1)").lastrowid
            conn.execute("INSERT INTO contact_entries(contact_id, type, identifier, created_at) VALUES (?, 'lightning_address', 'alice@example.org', 1)", (contact,))
        self.assert_pages(search='friend')
        self.assertEqual(len(owner.list_tx_history(search='friend')), 1)

    def test_equal_timestamps_stable_and_oversized_offset_empty(self):
        for index in range(12):
            self.save(f'payment-{index}', direction='incoming')
        self.assert_pages()
        self.assertEqual(owner.list_tx_history(offset=2**80), [])

    def test_large_history_decodes_only_requested_page_without_matches(self):
        payload = json.dumps({'blob': 'x' * 4096})
        with owner._db_conn() as conn:
            conn.executemany("""INSERT INTO tx_history(payment_hash,direction,type,method,
                amount_sat,status,created_at,raw_json,backend_id)
                VALUES (?, 'incoming','invoice','bolt11',21,'settled',?,?,'lnd-default')""",
                ((f'hash-{i}', f'{100000+i}', payload) for i in range(3000)))
        with patch.object(owner, '_decode_history_row', wraps=owner._decode_history_row) as decode:
            page = owner.list_tx_history(limit=3, offset=1200)
        self.assertEqual(decode.call_count, 3)
        self.assertEqual([row['payment_hash'] for row in page], ['hash-1799','hash-1798','hash-1797'])
        self.assertEqual(page[0]['raw_json']['blob'], 'x' * 4096)
        with owner._db_conn() as conn:
            indexes = {row[1] for row in conn.execute('PRAGMA index_list(tx_history)')}
        self.assertIn('idx_tx_history_created', indexes)
        self.assertIn('idx_tx_history_backend_created', indexes)
        self.assertIn('idx_tx_history_bolt12_match', indexes)

    def test_same_amount_outside_match_window_skips_large_raw_payloads(self):
        self.save('bolt12-outgoing-1', '2.0e6', method='bolt12')
        self.save('real-1', '1999999', fee_sat=5)
        for i in range(100):
            self.save(f'old-{i}', str(100000+i), raw_json={'blob': 'x' * 4096})
        expected = owner._read_tx_history()
        original_loads = json.loads
        with patch.object(owner.json, 'loads', wraps=original_loads) as loads:
            actual = owner.list_tx_history(limit=1)
        self.assertEqual(actual, expected[:1])
        self.assertEqual(actual[0]['raw_json']['lnd_payment_hash'], 'real-1')
        # One candidate check plus the two returned payloads; not 100 old rows.
        self.assertEqual(loads.call_count, 3)

    def test_matching_reads_only_page_payloads_and_never_mutates_history(self):
        self.save('bolt12-outgoing-1', '1001', method='bolt12')
        self.save('real-1', '1000', fee_sat=4)
        for i in range(40):
            self.save(f'incoming-{i}', str(2000 + i), direction='incoming')
        with patch.object(owner, '_decode_history_row', wraps=owner._decode_history_row) as decode:
            page = owner.list_tx_history(limit=1, offset=40)
        self.assertEqual(decode.call_count, 2)
        self.assertEqual(page[0]['raw_json']['lnd_payment_hash'], 'real-1')
        with owner._db_conn() as conn:
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM tx_history').fetchone()[0], 42)
            self.assertEqual(conn.execute("SELECT fee_sat FROM tx_history WHERE payment_hash = 'bolt12-outgoing-1'").fetchone()[0], None)


if __name__ == '__main__':
    unittest.main()
