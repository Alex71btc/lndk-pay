"""Durable notification lifecycle and encrypted queue; no real delivery."""
import json
import sqlite3
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path

from backend import wallet_notifications as notices, companion_push
from tests.test_companion_push import SUBSCRIPTION


NODE='02'+'42'*32
CTX={'backend_id':'lnd-default','network':'mainnet','info':{'identity_pubkey':NODE},'client':None}
TXID='ab'*32


def incoming(**changes):
    return {'txid':TXID,'direction':'incoming','kind':'onchain','amount_sat':1000,
            'status':'pending','timestamp':101,'outputs':[],**changes}


class WalletNotificationTests(unittest.TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path=self.root/'notifications.db'
        companion_push.init_db(self.path)
        with self.db() as conn: notices.init_db(conn)
        self.store=notices.Notifications(self.db)

    @contextmanager
    def db(self):
        conn=sqlite3.connect(self.path);conn.row_factory=sqlite3.Row
        try:
            with conn:yield conn
        finally:conn.close()

    def events(self):
        return self.store.feed(0,lambda _:True)['items']

    def test_receipt_confirmation_and_restart_have_one_event_per_stage(self):
        self.store.observe(CTX,[],now=100)
        self.store.observe(CTX,[incoming()],now=101)
        self.store.observe(CTX,[incoming(status='confirmed',confirmations=1)],now=102)
        self.store=notices.Notifications(self.db)
        self.store.observe(CTX,[incoming(status='confirmed',confirmations=20)],now=200)
        self.assertEqual([event['stage'] for event in self.events()],['received','confirmed'])
        self.assertEqual(len({event['id'] for event in self.events()}),2)
        self.assertEqual(self.store.feed(None,lambda _:True)['items'],[],'opening a new browser establishes a baseline')

    def test_replacement_inherits_payment_stages_for_both_wallets_on_the_same_network(self):
        sender=CTX
        receiver={**CTX,'backend_id':'phoenixd-fixture','client':True,'info':{'nodeId':NODE}}
        other_network={**CTX,'network':'signet'}
        for ctx in (sender,receiver,other_network):self.store.observe(ctx,[],now=100)
        sent=incoming(direction='outgoing',amount_sat=1010,recipient_amount_sat=1000,fee_sat=10)
        received=incoming(kind='swapin_deposit',outputs=[{'is_ours':True,'amount_sat':1000}])
        self.store.observe(sender,[sent],now=101)
        self.store.observe(receiver,[received],now=101)
        self.store.observe(other_network,[sent],now=101)
        replacement='cd'*32
        self.store.inherit(TXID,replacement,'mainnet')
        self.store.observe(sender,[{**sent,'txid':replacement,'status':'confirmed'}],now=102)
        self.store.observe(receiver,[{**received,'txid':replacement,'status':'confirmed'}],now=102)
        self.store.observe(other_network,[{**sent,'txid':replacement}],now=102)
        events=self.events()
        mainnet=[event['stage'] for event in events if event['network']=='mainnet']
        self.assertEqual(mainnet,['sent','received','sent_confirmed','confirmed'])
        self.assertEqual([event['stage'] for event in events if event['network']=='signet'],['sent','sent'])

    def test_initial_history_and_later_imports_are_silent(self):
        self.store.observe(CTX,[incoming(status='confirmed',timestamp=1)],now=100)
        self.store.observe(CTX,[incoming(txid='cd'*32,status='confirmed',timestamp=20)],now=200)
        self.assertEqual(self.events(),[])

    def test_initial_pending_receipt_can_later_notify_confirmation(self):
        self.store.observe(CTX,[incoming(timestamp=1)],now=100)
        self.store.observe(CTX,[incoming(timestamp=1,status='confirmed')],now=200)
        self.assertEqual([event['stage'] for event in self.events()],['confirmed'])

    def test_phoenix_first_import_and_delayed_explorer_proofs_are_silent(self):
        ctx = {**CTX, 'backend_id': 'phoenixd-fixture', 'info': {'nodeId': NODE}, 'client': True}
        now = 1_790_000_000
        old = 1_740_000_000
        withdrawal = incoming(direction='outgoing', kind='splice_out', status='broadcast',
                              timestamp=str(old * 1000))
        deposit = incoming(txid='cd' * 32, kind='swapin_deposit', status='confirmed',
                           timestamp=old, block_time=old, splice={'stage': 'waiting'},
                           outputs=[{'is_ours': True}])
        self.store.observe(ctx, [withdrawal, deposit], now=now)
        self.store = notices.Notifications(self.db)
        self.store.observe(ctx, [
            {**withdrawal, 'status': 'confirmed', 'block_time': old},
            {**deposit, 'splice': {'stage': 'confirmed'}},
            {**withdrawal, 'txid': 'ef' * 32, 'status': 'confirmed', 'block_time': old},
        ], now=now + 30)
        self.assertEqual(self.events(), [])

    def test_old_deposit_with_proven_pending_splice_can_become_available(self):
        ctx = {**CTX, 'backend_id': 'phoenixd-fixture', 'info': {'nodeId': NODE}, 'client': True}
        deposit = incoming(kind='swapin_deposit', status='confirmed', timestamp=10,
                           outputs=[{'is_ours': True}], splice={'stage': 'pending'})
        self.store.observe(ctx, [deposit], now=100)
        self.store.observe(ctx, [{**deposit, 'splice': {'stage': 'confirmed'}}], now=110)
        self.assertEqual([event['stage'] for event in self.events()], ['lightning_available'])

    def test_imported_legacy_progress_does_not_emit_historical_confirmation(self):
        self.store.observe(CTX, [incoming(direction='outgoing', status='broadcast', timestamp=10)], now=100)
        with self.db() as conn:
            conn.execute('UPDATE wallet_notification_transactions SET data=?',
                         (json.dumps({'stages': ['sent'], 'progress': True}),))
        self.store.observe(CTX, [incoming(direction='outgoing', status='confirmed', timestamp=10)], now=110)
        self.assertEqual(self.events(), [])

    def test_fresh_millisecond_and_future_timestamps(self):
        now = 1_790_000_000
        self.store.observe(CTX, [], now=now)
        self.store.observe(CTX, [incoming(timestamp=(now + 1) * 1000),
                                 incoming(txid='cd' * 32, timestamp=(now + 3600) * 1000)], now=now + 1)
        self.assertEqual([(e['txid'], e['stage']) for e in self.events()], [(TXID, 'received')])

    def test_splice_completion_is_its_own_event_not_a_second_receipt(self):
        ctx={**CTX,'backend_id':'phoenixd-fixture','info':{'nodeId':NODE},'client':True}
        self.store.observe(ctx,[],now=100)
        deposit=incoming(kind='swapin_deposit',outputs=[{'is_ours':True,'amount_sat':1000}])
        self.store.observe(ctx,[deposit],now=101)
        deposit.update(status='confirmed',splice={'stage':'pending'})
        self.store.observe(ctx,[deposit],now=102)
        deposit['splice']={'stage':'confirmed'}
        self.store.observe(ctx,[deposit],now=103)
        self.store.observe(ctx,[deposit],now=104)
        self.assertEqual([event['stage'] for event in self.events()],['received','confirmed','lightning_available'])
        self.assertEqual(sum(event['stage']=='received' for event in self.events()),1)

    def test_manual_watches_channel_close_and_stale_results_do_not_become_receipts(self):
        self.store.observe(CTX,[],now=100)
        self.store.observe(CTX,[incoming(kind='channel_close'),incoming(txid='cd'*32,stale=True)],now=101)
        ctx={**CTX,'backend_id':'phoenixd-fixture','info':{'nodeId':NODE},'client':True}
        self.store.observe(ctx,[],now=100)
        self.store.observe(ctx,[incoming(kind='swapin_deposit',outputs=[{'is_ours':None,'is_watched':True}])],now=101)
        self.assertEqual(self.events(),[])

    def test_provider_change_and_reorg_do_not_repeat_an_existing_stage(self):
        self.store.observe(CTX,[],now=100)
        self.store.observe(CTX,[incoming(source='first')],now=101)
        self.store.observe(CTX,[incoming(source='second',status='confirmed')],now=102)
        self.store.observe(CTX,[incoming(source='second')],now=103)
        self.store.observe(CTX,[incoming(source='second',status='confirmed')],now=104)
        self.assertEqual([event['stage'] for event in self.events()],['received','confirmed'])

    def test_submitted_withdrawal_confirms_once_and_uses_recipient_amount(self):
        withdrawal=incoming(direction='outgoing',amount_sat=1424,fee_sat=424,recipient_amount_sat=1000,status='broadcast')
        self.store.observe(CTX,[withdrawal],now=101,submitted=True)
        self.store.observe(CTX,[{**withdrawal,'status':'confirmed'}],now=102)
        self.assertEqual([event['stage'] for event in self.events()],['sent','sent_confirmed'])
        self.assertTrue(all(event['amount_sat']==1000 for event in self.events()))

    def test_wallet_and_network_identity_prevent_cross_wallet_delivery(self):
        self.store.observe(CTX,[],now=100)
        self.store.observe(CTX,[incoming()],now=101)
        event=self.events()[0]
        self.assertTrue(self.store.allowed(event['id'],{},True))
        other={**CTX,'network':'signet'}
        self.store.observe(other,[],now=102)
        self.assertFalse(self.store.allowed(event['id'],{},True))
        self.assertEqual(self.store.feed(0,lambda event_id:self.store.allowed(event_id,{},True))['items'],[])

    def test_encrypted_queue_reuses_event_id_and_omits_addresses_and_raw_fields(self):
        self.store.observe(CTX,[],now=100)
        self.store.observe(CTX,[incoming(address='private-address',preimage='private-preimage')],now=101)
        event=self.store.pending_push()[0]
        self.assertTrue(companion_push.queue_onchain_event(self.path,event,now=102))
        self.assertFalse(companion_push.queue_onchain_event(self.path,event,now=103))
        with self.db() as conn:
            raw=conn.execute('SELECT payload FROM companion_push_events').fetchone()['payload']
        payload=json.loads(raw)
        self.assertEqual((payload['event_id'],payload['txid'],payload['stage']),(event['id'],TXID,'received'))
        self.assertNotIn('private-address',raw);self.assertNotIn('private-preimage',raw)
        self.assertNotIn('node_id',raw);self.assertNotIn('wallet_id',raw)
        self.store.pushed(event['id']);self.assertEqual(self.store.pending_push(),[])

    def test_newly_paired_and_disabled_devices_do_not_receive_older_events(self):
        self.store.observe(CTX,[],now=100)
        self.store.observe(CTX,[incoming()],now=101)
        token,_=companion_push.create_pairing_token(self.path,now=102)
        device=companion_push.register_device(self.path,pairing_token=token,name='Isolated test',now=103,**SUBSCRIPTION)
        event=self.store.pending_push()[0]
        companion_push.queue_onchain_event(self.path,event,now=104)
        with self.db() as conn:
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM companion_push_deliveries').fetchone()[0],0)
            conn.execute('UPDATE companion_devices SET enabled=0')
        self.store.observe(CTX,[incoming(status='confirmed')],now=105)
        companion_push.queue_onchain_event(self.path,self.store.pending_push()[-1],now=106)
        with self.db() as conn:
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM companion_push_deliveries').fetchone()[0],0)

    def test_ledger_progress_survives_push_queue_failure(self):
        self.store.observe(CTX,[],now=100)
        self.store.observe(CTX,[incoming()],now=101)
        event=self.store.pending_push()[0]
        # A crash before the delivery outbox is acknowledged can safely retry.
        companion_push.queue_onchain_event(self.path,event,now=102)
        self.store=notices.Notifications(self.db)
        self.assertEqual(self.store.pending_push()[0]['id'],event['id'])
        self.assertFalse(companion_push.queue_onchain_event(self.path,event,now=103))


class OnchainDeliveryTests(unittest.IsolatedAsyncioTestCase):
    async def test_paused_wallet_is_not_dispatched_and_allowed_events_use_encrypted_sender(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/'push.db';companion_push.init_db(path)
            token,_=companion_push.create_pairing_token(path,now=100)
            companion_push.register_device(path,pairing_token=token,name='Fake receiver',now=101,**SUBSCRIPTION)
            event={'id':'ab'*32,'backend_id':'phoenixd-test','network':'mainnet','txid':'cd'*32,
                   'stage':'sent','direction':'outgoing','amount_sat':1000,'created_at':102}
            companion_push.queue_onchain_event(path,event,now=102)
            calls=[]
            async def sender(**kwargs): calls.append(kwargs)
            args=dict(vapid_private_key=companion_push.generate_vapid_private_key(),
                      vapid_subject='https://pay.example.com',sender=sender,now=103)
            self.assertEqual(await companion_push.dispatch_due(path,allow_delivery=lambda _:False,**args),0)
            self.assertEqual(calls,[])
            self.assertEqual(await companion_push.dispatch_due(path,allow_delivery=lambda key:key=='phoenixd-test:onchain:'+event['id'],**args),1)
            self.assertEqual(calls[0]['subscription_info']['keys'],{'p256dh':SUBSCRIPTION['p256dh'],'auth':SUBSCRIPTION['auth']})
            self.assertEqual(json.loads(calls[0]['data'])['event_id'],event['id'])
            self.assertEqual(await companion_push.dispatch_due(path,**args),0)
