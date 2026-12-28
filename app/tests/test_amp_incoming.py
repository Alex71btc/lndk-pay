"""WP2c: real SQLite history/outbox, synthetic native LND results only."""
import asyncio
import csv
import io
import json
import os
import sqlite3
import subprocess
import sys
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import AsyncMock, patch

import test_lightning_backends as fixture
from test_lightning_backends import app_module as app, NODE, INSTANCE
from backend import amp_incoming, companion_push, privacy_cleanup
from backend.wallet_fiat_history import HistoricalRates

PARENT = "ab" * 32
A, B, C = "11"*32, "22"*32, "33"*32
BASE = 1700000000


def parent(sets, *, key=PARENT, add_index=1):
    return {"r_hash": key, "is_amp": True, "settled": True, "value": "0",
            "amt_paid_msat": "9999999", "memo": "Reusable AMP", "add_index": str(add_index),
            "htlcs": [{"amp": {"set_id": A, "root_share": "never persist"}}] * 2,
            "amp_invoice_state": sets}


def settled(msat=21000, timestamp=BASE+1, index=1):
    return {"state": "SETTLED", "settle_time": str(timestamp),
            "settle_index": str(index), "amt_paid_msat": str(msat)}


class IncomingAMPTests(unittest.IsolatedAsyncioTestCase):
    setUp = fixture.BackendTests.setUp

    def scan(self, now=BASE):
        with app._db_conn() as conn:
            return amp_incoming.scan_state(conn, NODE, "mainnet", now=now)

    def store(self, invoice, scan=None):
        scan = scan or self.scan()
        with app._db_conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            return amp_incoming.store_parent(conn, invoice, invoice["r_hash"], scan)

    def events(self):
        with app._db_conn() as conn:
            return [json.loads(r[0]) for r in conn.execute(
                "SELECT payload FROM companion_push_events ORDER BY created_at,id")]

    def rows(self):
        return app.list_tx_history()

    async def test_sets_independent_amounts_times_and_dedup(self):
        inv = parent({A: settled(21001), B: settled(43000, BASE+2, 2),
                      C: {"state": "ACCEPTED"}, "44"*32: {"state":"CANCELED"}})
        self.assertEqual(self.store(inv), (2, True))
        events = self.events()
        self.assertEqual(self.store(inv), (0, False))
        self.assertEqual(self.events(), events)  # same payloads and event IDs
        self.assertTrue(all(e["version"] == 1 and e["type"] == "payment_received"
                            and e["payment_type"] == "invoice" for e in events))
        rows = self.rows()
        self.assertEqual([r["amount_sat"] for r in rows], [43, 21.001])
        self.assertEqual([r["raw_json"]["amp_set_id"] for r in rows], [B,A])
        self.assertEqual(int(rows[0]["settled_at"]), BASE+2)
        self.assertNotEqual(rows[0]["payment_hash"], PARENT)
        self.assertNotIn("root_share", json.dumps(rows))
        self.assertEqual({e["amount_sat"] for e in self.events()}, {21,43})
        self.assertEqual({e["payment_hash"] for e in self.events()}, {r["payment_hash"] for r in rows})
        self.assertTrue(all(e["backend"]=="lnd" and e["method"]=="amp" for e in self.events()))
        self.assertNotIn("amp_set_id", json.dumps(self.events()))

    async def test_initial_import_is_silent_and_conflicting_evidence_fails_closed(self):
        self.assertEqual(self.store(parent({A:settled(timestamp=BASE-100)})), (1,False))
        self.assertEqual(self.events(), [])
        self.assertTrue(self.rows()[0]["raw_json"]["amp_historical_import"])
        with self.assertRaises(ValueError):
            self.store(parent({A:settled(22000, BASE-100)}))
        with self.assertRaises(ValueError):
            self.store(parent({B:{"state":"SETTLED","settle_time":"1"}}))
        self.assertEqual(len(self.rows()), 1)

    async def test_concurrent_projection_and_backend_isolation(self):
        scan = self.scan()
        inv = parent({A:settled()})
        with ThreadPoolExecutor(2) as pool:
            result = list(pool.map(lambda _: self.store(inv,scan), range(2)))
        self.assertEqual(sorted(r[0] for r in result),[0,1])
        self.assertEqual(len(self.events()),1)
        item = self.rows()[0]
        app.save_tx_history_item({**item,"backend_id":INSTANCE["id"],"method":"bolt11"})
        self.assertEqual(len(self.rows()),2)
        with self.assertRaises(ValueError):
            with app._db_conn() as conn:
                amp_incoming.scan_state(conn, "03"+"55"*32,"mainnet")

    async def test_later_old_invoice_set_and_durable_pagination(self):
        self.scan()
        old = parent({A:settled(timestamp=BASE-1)})
        recent = parent({},key="cd"*32,add_index=201)
        middle = parent({},key="ef"*32,add_index=101)
        async def list_invoices(index_offset=None):
            if index_offset is None:
                return {"invoices":[recent],"first_index_offset":"201"}
            if index_offset == 0:
                return {"invoices":[old],"last_index_offset":"100"}
            self.assertEqual(index_offset,100)
            return {"invoices":[middle],"last_index_offset":"200"}
        with patch.object(app,"_lnd_getinfo",AsyncMock(return_value={
            "identity_pubkey":NODE,"chains":[{"network":"mainnet"}]})), \
             patch.object(app,"_list_invoices",side_effect=list_invoices), \
             patch.object(app,"_get_incoming_bolt12_payer_notes",return_value={}):
            self.assertEqual(await app._sync_lnd_invoices(),1)
            self.assertEqual(self.scan()["cursor"],100)
            self.assertEqual(await app._sync_lnd_invoices(),0)
            self.assertEqual(self.scan()["cursor"],0)
            old["amp_invoice_state"][B] = settled(42000,BASE+3,2)
            self.assertEqual(await app._sync_lnd_invoices(),1)
        self.assertEqual(len(self.rows()),2)
        self.assertEqual(len(self.events()),1)

    async def test_empty_baseline_then_new_payment_and_cursor_failure(self):
        info = {"identity_pubkey":NODE,"chains":[{"network":"mainnet"}]}
        with patch.object(app,"_lnd_getinfo",AsyncMock(return_value=info)), \
             patch.object(app,"_list_invoices",AsyncMock(return_value={"invoices":[]})):
            self.assertEqual(await app._sync_lnd_invoices(),0)
        scan = self.scan()
        self.assertGreater(scan["notify_after"],BASE)
        recent = parent({},key="cd"*32,add_index=201)
        with patch.object(app,"_lnd_getinfo",AsyncMock(return_value=info)), \
             patch.object(app,"_get_incoming_bolt12_payer_notes",return_value={}), \
             patch.object(app,"_list_invoices",AsyncMock(side_effect=[
                 {"invoices":[recent],"first_index_offset":"201"},
                 {"invoices":[parent({A:{"state":"SETTLED"}})],"last_index_offset":"100"}])):
            with self.assertRaises(ValueError):
                await app._sync_lnd_invoices()
        self.assertEqual(self.scan()["cursor"],0)

    async def test_bad_amp_parent_keeps_valid_parent_and_outgoing_sync(self):
        scan = self.scan()
        bad = parent({A:{"state":"SETTLED"}})
        good = parent({B:settled()},key="cd"*32)
        with patch.object(app,"_get_incoming_bolt12_payer_notes",return_value={}):
            with self.assertRaises(ValueError):
                await app._sync_lnd_invoice_history([bad,good],notify=True,scan=scan)
        self.assertEqual(len(self.rows()),1)
        with patch.object(app,"_sync_lnd_invoices",AsyncMock(side_effect=ValueError("incomplete"))), \
             patch.object(app,"_list_payments",AsyncMock(return_value={"payments":[]})), \
             patch.object(app,"_sync_lnd_payment_history",AsyncMock(return_value=0)) as outgoing:
            with self.assertRaises(ValueError):
                await app._sync_lnd_tx_history_once()
            outgoing.assert_awaited_once()

    async def test_ordinary_paid_amount_and_existing_zero_repair(self):
        inv={"r_hash":PARENT,"settled":True,"state":"SETTLED","value":"0",
             "creation_date":str(BASE),"settle_date":str(BASE+1),"memo":"Amountless"}
        self.assertFalse(app._upsert_invoice_history(inv,notify=False))
        app.save_tx_history_item({"payment_hash":PARENT,"direction":"incoming",
            "type":"invoice","method":"bolt11","amount_sat":0,"status":"settled",
            "raw_json":inv,"created_at":BASE,"settled_at":BASE+1})
        self.assertEqual(self.rows()[0]["amount_sat"],0)
        self.assertFalse(app._upsert_invoice_history({**inv,"value":"42"},notify=False))
        self.assertEqual(self.rows()[0]["amount_sat"],0)
        inv["amt_paid_msat"]="42000"
        self.assertTrue(app._upsert_invoice_history(inv,notify=True))
        self.assertEqual(self.rows()[0]["amount_sat"],42)
        self.assertEqual(self.events(),[])
        inv["value"]="20";inv["amt_paid_msat"]="23000"
        self.assertTrue(app._upsert_invoice_history(inv,notify=False))
        self.assertEqual(self.rows()[0]["amount_sat"],23)
        app.save_tx_history_item({"payment_hash":"ambiguous","direction":"incoming",
            "type":"invoice","method":"bolt11","amount_sat":0,"status":"settled",
            "raw_json":{},"created_at":BASE,"settled_at":BASE+1})
        self.assertFalse(app._upsert_invoice_history({**inv,"r_hash":"ambiguous"},notify=False))
        self.assertEqual(next(r for r in self.rows() if r["payment_hash"]=="ambiguous")["amount_sat"],0)

    async def test_phoenix_amountless_already_uses_received_amount(self):
        from backend.lightning_backends import history_item
        raw={"paymentHash":PARENT,"isPaid":True,"requestedSat":0,"receivedSat":42,
             "createdAt":BASE*1000,"completedAt":(BASE+1)*1000}
        self.assertEqual(history_item(raw,"incoming",INSTANCE["id"])["amount_sat"],42)

    async def test_legacy_aggregate_preserved_but_not_double_counted(self):
        inv = parent({A:settled()})
        app.save_tx_history_item({"payment_hash":PARENT,"direction":"incoming",
            "type":"invoice","method":"bolt11","amount_sat":999,"status":"settled",
            "raw_json":inv,"created_at":BASE,"settled_at":BASE+1})
        self.store(inv)
        self.assertEqual(len(self.rows()),1)
        with app._db_conn() as conn:
            row=conn.execute("SELECT status,amount_sat FROM tx_history WHERE payment_hash=?",(PARENT,)).fetchone()
            self.assertEqual(tuple(row),("superseded",999))

    async def test_privacy_cleanup_prevents_reimport(self):
        self.store(parent({A:settled()}))
        with app._db_conn() as conn:
            privacy_cleanup.purge_database(conn, "lnd-default", now=BASE+10)
        self.assertEqual(self.rows(),[])
        self.assertEqual(self.events(),[])
        scan=self.scan(now=BASE+10)
        self.assertEqual(self.store(parent({A:settled()}),scan),(0,False))
        self.assertEqual(self.store(parent({A:settled(),B:settled(42000,BASE+11,2)}),scan),(1,True))
        self.assertEqual(len(self.rows()),1)
        self.assertFalse(app._upsert_invoice_history({"r_hash":PARENT,"settled":True,
            "creation_date":BASE,"settle_date":BASE+1,"value":"0","amt_paid_sat":"42"}))

    async def test_csv_and_fiat_exact_msat(self):
        self.store(parent({A:settled(21001),B:settled(42002,BASE+2,2)}))
        rows=self.rows()
        response=app._tx_history_csv_response(rows,None,None)
        body=response.body
        exported=list(csv.DictReader(io.StringIO(body.decode())))
        self.assertEqual([r["amount_sat"] for r in exported],["42.002","21.001"])
        self.assertEqual({r["method"] for r in exported},{"amp"})
        self.assertEqual({r["payment_hash"] for r in exported},{A,B})
        from types import SimpleNamespace
        rates=HistoricalRates(SimpleNamespace(db_conn=app._db_conn))
        rate={"rate":"100000000","provider":"kraken","basis":"minute_close",
              "reference_at":BASE,"interval_seconds":60,"fetched_at":BASE}
        self.assertEqual(rates.enrich(rows[0],"eur",["kraken"],False,rate)["fiat"]["value"],"42.00200000")

    async def test_actual_process_abort_boundaries(self):
        scan=self.scan()
        for phase in ("before_insert","after_insert_before_queue","after_queue_before_commit","after_commit"):
            with self.subTest(phase=phase):
                with app._db_conn() as conn:
                    conn.execute("DELETE FROM tx_history")
                    conn.execute("DELETE FROM companion_push_deliveries")
                    conn.execute("DELETE FROM companion_push_events")
                payload=json.dumps(parent({A:settled()}))
                # Child uses the production SQLite and outbox functions; no HTTP.
                result=subprocess.run([sys.executable,"-c",CHILD,str(app.DB_PATH),phase,payload],
                                      timeout=20,capture_output=True,text=True)
                self.assertEqual(result.returncode,73,result.stderr)
                self.assertEqual(len(self.rows()),int(phase=="after_commit"))
                self.assertEqual(len(self.events()),int(phase=="after_commit"))
                # A fresh OS process reopens the durable database after the
                # abrupt exit, replays the native evidence, and commits.
                result=subprocess.run([sys.executable,"-c",CHILD,str(app.DB_PATH),"restart",payload],
                                      timeout=20,capture_output=True,text=True)
                self.assertEqual(result.returncode,0,result.stderr)
                self.store(json.loads(payload),scan)
                self.assertEqual(len(self.rows()),1)
                self.assertEqual(len(self.events()),1)

    async def test_process_abort_before_and_after_external_delivery_ack(self):
        from test_companion_push import SUBSCRIPTION
        pairing, _ = companion_push.create_pairing_token(app.DB_PATH, now=BASE)
        companion_push.register_device(app.DB_PATH, pairing_token=pairing, name="Synthetic",
                                       now=BASE+1, **SUBSCRIPTION)
        self.store(parent({A:settled()}))
        event_id=self.events()[0]["event_id"]
        log=app.DB_PATH.with_name("synthetic-delivery-ids")
        for phase in ("before_ack","after_ack","restart"):
            result=subprocess.run([sys.executable,"-c",DISPATCH_CHILD,str(app.DB_PATH),str(log),phase],
                                  timeout=20,capture_output=True,text=True)
            self.assertEqual(result.returncode,0 if phase=="restart" else 73,result.stderr)
            # Repeated LND evidence cannot create a new outbox event.
            self.store(parent({A:settled()}))
        self.assertEqual(log.read_text().splitlines(),[event_id,event_id])
        with app._db_conn() as conn:
            self.assertEqual(conn.execute("SELECT status FROM companion_push_deliveries").fetchone()[0],
                             "delivered")
            # Even after outbox retention removes the delivered event, the
            # immutable history identity prevents any new notification.
            conn.execute("DELETE FROM companion_push_deliveries")
            conn.execute("DELETE FROM companion_push_events")
        self.assertEqual(self.store(parent({A:settled()})),(0,False))
        self.assertEqual(self.events(),[])


CHILD = """
import json, os, sqlite3, sys
from backend import amp_incoming, companion_push
db, phase, payload = sys.argv[1:]
conn=sqlite3.connect(db); conn.row_factory=sqlite3.Row
original=companion_push.queue_settled_payment_in_transaction
def queue(*args, **kwargs):
    if phase=='after_insert_before_queue': os._exit(73)
    result=original(*args, **kwargs)
    if phase=='after_queue_before_commit': os._exit(73)
    return result
companion_push.queue_settled_payment_in_transaction=queue
conn.execute('BEGIN IMMEDIATE')
scan=dict(conn.execute('SELECT * FROM amp_incoming_scan').fetchone())
if phase=='before_insert': os._exit(73)
invoice=json.loads(payload)
amp_incoming.store_parent(conn,invoice,invoice['r_hash'],scan)
conn.commit()
os._exit(0 if phase=="restart" else 73)
"""


DISPATCH_CHILD = """
import asyncio, json, os, sys
from backend import companion_push
db, log, phase = sys.argv[1:]
async def sender(**kwargs):
    # Simulated external acceptance, never a network call.
    data=json.loads(kwargs['data'])
    with open(log,'a') as f:
        f.write(data['event_id']+'\\n')
        f.flush(); os.fsync(f.fileno())
    if phase=='before_ack': os._exit(73)
    return object()
asyncio.run(companion_push.dispatch_due(db,
    vapid_private_key=companion_push.generate_vapid_private_key(),
    vapid_subject='https://pay.example.com', sender=sender, now=2000000000))
os._exit(73 if phase=='after_ack' else 0)
"""
