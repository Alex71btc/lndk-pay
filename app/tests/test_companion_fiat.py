"""Notification estimates only read existing fresh spot quotes; no provider I/O."""
import asyncio
import json
import sqlite3
import tempfile
import unittest
from unittest.mock import AsyncMock, patch
from pathlib import Path
from backend import companion_push as push, wallet_rates

class CompanionFiatTests(unittest.TestCase):
    def setUp(self):
        self.root=self.enterContext(tempfile.TemporaryDirectory());self.db=Path(self.root)/'wallet.db'
        with sqlite3.connect(self.db) as c:wallet_rates.init_db(c)
    def rate(self,currency,rate,stamp=1000,day='current',provider='kraken'):
        with sqlite3.connect(self.db) as c:
            c.execute('INSERT OR REPLACE INTO wallet_provider_rates VALUES (?,?,?,?,?,?)',(provider,currency,day,rate,stamp,'spot'))
    def test_both_notification_types_receive_cached_quotes_without_changing_sats_or_stored_history(self):
        self.rate('eur','50000');self.rate('usd','60000')
        for kind in ('payment_received','onchain_event'):
            original=json.dumps({'type':kind,'amount_sat':100000,'event_id':'fixture'})
            data=json.loads(push._with_cached_fiat(self.db,original,1001))
            self.assertEqual(data['amount_sat'],100000)
            self.assertEqual(data['fiat'],{'rates':{'eur':'50000','usd':'60000'},'as_of':1000,'fetched_at':{'eur':1000,'usd':1000}})
        with sqlite3.connect(self.db) as c:self.assertEqual(c.execute('SELECT count(*) FROM wallet_provider_rates').fetchone()[0],2)
    def test_missing_stale_historical_future_invalid_and_crypto_quotes_are_ignored(self):
        original=json.dumps({'type':'payment_received','amount_sat':1})
        self.assertEqual(push._with_cached_fiat(self.db,original,1001),original)
        for code,rate,stamp,day in [('eur','50000',700,'current'),('usd','60000',1000,'2026-01-01'),('jpy','NaN',1000,'current'),('btc','1',1000,'current'),('gbp','50000',2000,'current')]:self.rate(code,rate,stamp,day)
        self.assertEqual(push._with_cached_fiat(self.db,original,1001),original)
        with sqlite3.connect(self.db) as c:c.execute('DROP TABLE wallet_provider_rates')
        self.assertEqual(push._with_cached_fiat(self.db,original,1001),original)
    def test_non_payment_messages_remain_unchanged(self):
        self.rate('eur','50000')
        payload=json.dumps({'type':'device_revoked'})
        self.assertEqual(push._with_cached_fiat(self.db,payload,1001),payload)

    def test_selected_currency_has_its_own_freshness_for_all_onchain_stages(self):
        self.rate('eur','50000',stamp=702);self.rate('dkk','375000.12345678',stamp=1000)
        for stage in ('received','confirmed','sent','sent_confirmed','lightning_available'):
            data=json.loads(push._with_cached_fiat(self.db,json.dumps({'type':'onchain_event','stage':stage,'amount_sat':100000}),1001))
            self.assertEqual(data['stage'],stage);self.assertEqual(data['amount_sat'],100000)
            self.assertEqual(data['fiat']['fetched_at']['dkk'],1000)
            self.assertEqual(data['fiat']['rates']['dkk'],'375000.12345678')
            self.assertEqual(data['fiat']['as_of'],702)

    def test_enabled_device_capabilities_control_refill_and_changes_without_repairing(self):
        push.init_db(self.db)
        from tests.test_companion_push import SUBSCRIPTION
        token,_=push.create_pairing_token(self.db)
        device=push.register_device(self.db,pairing_token=token,name='Test',**SUBSCRIPTION)
        client={'version_name':'1.2.1','version_code':20,'capabilities':['onchain_v1','fiat_dkk']}
        push.report_client(self.db,device['device_token'],client)
        cache=type('Cache',(),{})();cache.get=AsyncMock()
        asyncio.run(push.refresh_requested_rates(self.db,cache))
        cache.get.assert_awaited_once_with('dkk',provider='kraken',fallback=True)
        client['capabilities']=['onchain_v1','fiat_usd'];push.report_client(self.db,device['device_token'],client)
        cache.get.reset_mock();asyncio.run(push.refresh_requested_rates(self.db,cache))
        cache.get.assert_awaited_once_with('usd',provider='kraken',fallback=True)
        client['capabilities']=['onchain_v1'];push.report_client(self.db,device['device_token'],client)
        cache.get.reset_mock();asyncio.run(push.refresh_requested_rates(self.db,cache));cache.get.assert_not_awaited()
        client['capabilities']=['onchain_v1','fiat_dkk'];push.report_client(self.db,device['device_token'],client)
        push.unregister_device_token(self.db,device['device_token'])
        asyncio.run(push.refresh_requested_rates(self.db,cache));cache.get.assert_not_awaited()

    def test_slow_background_refill_does_not_block_delivery_and_is_cancelled_with_worker(self):
        from backend import app as owner
        from types import SimpleNamespace
        async def run():
            started=asyncio.Event();dispatched=asyncio.Event();cancelled=asyncio.Event()
            async def refill(*args):
                started.set()
                try: await asyncio.Event().wait()
                finally: cancelled.set()
            async def dispatch(*args,**kwargs):
                await started.wait();dispatched.set()
            with patch.object(push,'refresh_requested_rates',side_effect=refill),patch.object(push,'dispatch_due',side_effect=dispatch),patch.object(owner,'_companion_vapid_private_key',return_value='synthetic'),patch.object(owner,'_companion_vapid_subject',return_value='mailto:test@example.com'),patch.object(owner.app.state,'wallet_service',SimpleNamespace(rates=object())):
                task=asyncio.create_task(owner._companion_push_loop())
                try: await asyncio.wait_for(dispatched.wait(),1)
                finally:
                    task.cancel()
                    try: await task
                    except asyncio.CancelledError: pass
                self.assertTrue(cancelled.is_set())
        asyncio.run(run())

    def test_outgoing_dispatch_uses_only_requested_dkk_and_preserves_comments_and_sats(self):
        from tests.test_companion_push import SUBSCRIPTION
        push.init_db(self.db)
        token,_=push.create_pairing_token(self.db,now=990)
        push.register_device(self.db,pairing_token=token,name='DKK Test',now=991,
            client={'version_name':'1.2.1','version_code':20,'capabilities':['onchain_v1','fiat_dkk']},**SUBSCRIPTION)
        self.rate('eur','50000',stamp=702);self.rate('dkk','375000.12345678',stamp=1000)
        push.queue_onchain_event(self.db,{'id':'a'*64,'txid':'b'*64,'stage':'sent',
            'amount_sat':100000,'direction':'outgoing','backend_id':'lnd-default',
            'network':'mainnet','created_at':1000},now=1000)
        push.queue_settled_payment(self.db,{'payment_hash':'c'*64,'direction':'incoming','status':'settled',
            'amount_sat':100000,'method':'keysend','memo':'Synthetic comment'},now=1000)
        sender=AsyncMock()
        count=asyncio.run(push.dispatch_due(self.db,vapid_private_key='synthetic',vapid_subject='mailto:test@example.com',sender=sender,now=1001))
        self.assertEqual(count,2)
        values=[json.loads(call.kwargs['data']) for call in sender.await_args_list]
        for value in values:
            self.assertEqual(value['amount_sat'],100000)
            self.assertEqual(value['fiat']['rates'],{'dkk':'375000.12345678'})
            self.assertEqual(value['fiat']['as_of'],1000)
        self.assertTrue(any(value.get('stage')=='sent' for value in values))
        self.assertTrue(any(value.get('comment')=='Synthetic comment' for value in values))
