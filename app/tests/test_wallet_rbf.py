"""Original-transaction RBF with an extra confirmed input; no live RPC calls."""
import base64
import json
import time
import unittest
from unittest.mock import AsyncMock,patch

import httpx
from fastapi import HTTPException

import backend.app as app_module
from backend import bitcoin_wallet as bitcoin,wallet
from tests import test_wallet as fixtures


class ReplacementTests(unittest.IsolatedAsyncioTestCase):
    setUp=fixtures.WalletTests.setUp
    request=fixtures.WalletTests.request
    sent=fixtures.WalletTests.sent

    def respond(self,request):
        payload=json.loads(request.content) if request.content else {}
        if request.url.path=='/v2/wallet/sweeps/pending':return httpx.Response(200,json={'pending_sweeps':[]})
        if request.url.path=='/v2/wallet/psbt/fund' and 'coin_select' in payload:
            self.calls.append((request.method,request.url.path,payload))
            self.assertEqual((payload['min_confs'],payload['spend_unconfirmed']),(1,False))
            previous=bitcoin.psbt(payload['coin_select']['psbt'])
            self.assertEqual(previous['outputs'],[self.recipient])
            self.assertTrue(payload['coin_select']['add'])
            points=[item['outpoint'] for item in previous['inputs']]
            self.assertTrue(set(points)<=self.spent,'spent original inputs stay spent while funding')
            added=fixtures.B
            if added in self.leases:return httpx.Response(400,json={'error':'locked'})
            points.append(added)
            fee=int(payload['sat_per_vbyte'])*250
            outputs=[(self.recipient['amount_sat'],bytes.fromhex(self.recipient['script'])),
                     (sum(self.values[point] for point in points)-self.recipient['amount_sat']-fee,b'\x00\x14'+b'\x23'*20)]
            if getattr(self,'bad_recipient',False):outputs[0]=(outputs[0][0]+1,outputs[0][1])
            encoded,self.raw_final=fixtures.funded_psbt(points,[self.values[point] for point in points],outputs)
            lease={'id':payload['custom_lock_id'],'outpoint':wallet.rpc_outpoint(added),'expiration':str(int(time.time())+360)}
            self.leases[added]=lease
            return httpx.Response(200,json={'funded_psbt':encoded,'change_output_index':1,'locked_utxos':[lease]})
        if request.url.path=='/v2/wallet/psbt/finalize' and getattr(self,'confirm_during_sign',False):
            self.transactions[0]['num_confirmations']=1
        if request.url.path=='/v2/wallet/psbt/finalize' and getattr(self,'bad_final',False):
            tx=bitcoin.transaction(self.raw_final)
            outputs=[(out['amount_sat'],bytes.fromhex(out['script'])) for out in tx['outputs']]
            outputs[0]=(outputs[0][0]-1,outputs[0][1])
            return httpx.Response(200,json={'raw_final_tx':fixtures.b64(fixtures.wire([item['outpoint'] for item in tx['inputs']],outputs))})
        if request.url.path=='/v2/wallet/tx' and payload.get('label','').startswith('BOLT12 Pay RBF'):
            try:return fixtures.WalletTests.respond(self,request)
            finally:
                if self.record_publish:
                    self.transactions[:]=[item for item in self.transactions if item['tx_hash']!=self.parent]
                    self.transactions[-1]['raw_tx_hex']=self.raw_final.hex()
        return fixtures.WalletTests.respond(self,request)

    async def seed(self):
        self.values={fixtures.A:10000,fixtures.B:30000};self.fee=153
        initial=await self.service.prepare(self.request(amount_sat=10000,subtract_fee=True))
        result=await self.service.confirm(initial['token'],'lnd-default')
        self.parent=result['txid'];self.intent_token=initial['token']
        self.transactions[0]['raw_tx_hex']=self.raw_final.hex()
        self.spent.add(fixtures.A)
        self.leases.pop(fixtures.A,None)  # The original confirmed-send fixture retains old spent leases.
        self.recipient=bitcoin.transaction(self.raw_final)['outputs'][0]
        self.assertEqual(self.recipient['amount_sat'],9847)
        self.original_sends=len(self.sent())

    def bump(self,**changes):
        return wallet.AccelerationPrepareRequest(**{'backend_id':'lnd-default','request_id':'rbf-fixture-00001',
            'txid':self.parent,'fee_rate':4,'budget_sat':2000,**changes})

    def confirm(self,quote):
        return wallet.AccelerationConfirmRequest(backend_id='lnd-default',token=quote['token'])

    async def test_no_change_quote_exact_recipient_and_confirm_once(self):
        await self.seed()
        _,options=await self.service.accelerations.options('lnd-default',self.parent)
        self.assertEqual((options['scope'],options['method'],options['outputs']),('transaction','rbf',[]))
        quote=await self.service.accelerations.prepare(self.bump())
        self.assertEqual((quote['fee_sat'],quote['additional_fee_sat'],quote['recipient_amount_sat']),(1000,847,9847))
        self.assertEqual(quote['added_inputs'],[fixtures.B]);self.assertEqual(len(self.sent()),self.original_sends)
        self.assertFalse(any(key.startswith('_') for key in quote),'PSBTs, leases and signed bytes never leave the server')
        self.assertFalse(any(call[1]=='/v2/wallet/psbt/finalize' for call in self.calls[self.calls.index(self.sent()[-1])+1:]))
        result=await self.service.accelerations.confirm(self.confirm(quote))
        self.assertEqual(result['status'],'submitted')
        signed=bitcoin.transaction(base64.b64decode(self.sent()[-1][2]['tx_hex']))
        self.assertEqual(signed['outputs'][0],self.recipient)
        self.assertEqual({item['outpoint'] for item in signed['inputs']},{fixtures.A,fixtures.B})
        self.assertFalse(any(call[1].endswith('/remove') for call in self.calls))
        self.service=wallet.WalletService(app_module)
        await self.service.accelerations.confirm(self.confirm(quote))
        self.assertEqual(len(self.sent()),self.original_sends+1)
        activity=await self.service.activity('lnd-default')
        original=next(item for item in activity['items'] if item['txid']==self.parent)
        replacement=next(item for item in activity['items'] if item['txid']==result['child_txid'])
        self.assertEqual((original['status'],original['replaced_by']),('replaced',result['child_txid']))
        self.assertEqual(replacement['kind'],'onchain','replacement is the payment, not a separate child fee')
        self.assertEqual(replacement['replaces_txid'],self.parent)
        status=await self.service.status(self.intent_token,'lnd-default')
        self.assertEqual(status['txid'],result['child_txid'])
        self.transactions[0]['num_confirmations']=1
        self.assertEqual((await self.service.accelerations.status('lnd-default',quote['token']))['status'],'confirmed')
        events=self.service.notifications.feed(0,lambda _:True)['items']
        self.assertEqual([event['stage'] for event in events],['sent','sent_confirmed'])
        self.assertTrue(all(event['amount_sat']==9847 for event in events))

    async def test_direct_rbf_while_phoenix_is_active(self):
        await self.seed()
        self.cfg['lightning_backend']['active'] = fixtures.INSTANCE['id']

        quote = await self.service.accelerations.prepare(self.bump())

        self.assertEqual(quote['backend_id'], 'lnd-default')
        self.assertEqual(quote['method'], 'rbf')
        self.assertEqual(quote['recipient_amount_sat'], 9847)
        self.assertEqual(len(self.sent()), self.original_sends)
        self.assertIn(fixtures.B, self.leases)

        # Cancelling a different wallet's review releases its own inputs.
        await self.service.accelerations.cancel(
            'lnd-default', quote['token']
        )
        self.assertFalse(self.leases)

        quote = await self.service.accelerations.prepare(
            self.bump(request_id='rbf-fixture-inactive-02')
        )
        result = await self.service.accelerations.confirm(
            self.confirm(quote)
        )
        self.assertEqual(result['status'], 'submitted')

        signed = bitcoin.transaction(
            base64.b64decode(self.sent()[-1][2]['tx_hex'])
        )
        self.assertEqual(signed['outputs'][0], self.recipient)

        await self.service.accelerations.confirm(self.confirm(quote))
        self.assertEqual(len(self.sent()), self.original_sends + 1)
        self.assertEqual(
            self.cfg['lightning_backend']['active'],
            fixtures.INSTANCE['id'],
        )

    async def test_budget_and_tampered_funding_release_extra_inputs(self):
        await self.seed()
        for changes in ({'budget_sat':10},{'fee_rate':1}):
            with self.assertRaises(HTTPException):await self.service.accelerations.prepare(self.bump(**changes))
            self.assertFalse(self.leases)
        self.bad_recipient=True
        with self.assertRaises(HTTPException):await self.service.accelerations.prepare(self.bump())
        self.assertFalse(self.leases);self.assertEqual(len(self.sent()),self.original_sends)

    async def test_cancel_and_expiry_release_only_the_quote_fee_input(self):
        await self.seed();quote=await self.service.accelerations.prepare(self.bump())
        self.assertIn(fixtures.B,self.leases)
        await self.service.accelerations.cancel('lnd-default',quote['token']);self.assertFalse(self.leases)
        quote=await self.service.accelerations.prepare(self.bump(request_id='rbf-fixture-00002'))
        with app_module._db_conn() as conn:conn.execute('UPDATE wallet_accelerations SET expires_at=1 WHERE token=?',(quote['token'],))
        self.assertEqual((await self.service.accelerations.status('lnd-default',quote['token']))['status'],'expired')
        self.assertFalse(self.leases);self.assertEqual(len(self.sent()),self.original_sends)

    async def test_confirmation_race_and_tampered_signature_do_not_publish(self):
        await self.seed();quote=await self.service.accelerations.prepare(self.bump())
        self.confirm_during_sign=True
        result=await self.service.accelerations.confirm(self.confirm(quote))
        self.assertEqual(result['status'],'failed');self.assertFalse(self.leases)
        self.assertEqual(len(self.sent()),self.original_sends)
        self.confirm_during_sign=False;self.transactions[0]['num_confirmations']=0
        quote=await self.service.accelerations.prepare(self.bump(request_id='rbf-fixture-00002'))
        self.bad_final=True
        self.assertEqual((await self.service.accelerations.confirm(self.confirm(quote)))['status'],'failed')
        self.assertFalse(self.leases);self.assertEqual(len(self.sent()),self.original_sends)

    async def test_lost_publication_response_never_repeats_payment(self):
        await self.seed();quote=await self.service.accelerations.prepare(self.bump())
        self.publish_timeout=True;self.record_publish=False
        result=await self.service.accelerations.confirm(self.confirm(quote))
        self.assertEqual(result['status'],'unknown');self.assertIsNotNone(result['child_txid'])
        await self.service.accelerations.confirm(self.confirm(quote))
        self.assertEqual(len(self.sent()),self.original_sends+1)
        with self.assertRaises(HTTPException):await self.service.prepare(self.request(request_id='another-send-00001'))
        self.publish_timeout=False
        self.transactions=[{'tx_hash':result['child_txid'],'amount':'-10847','total_fees':'1000','num_confirmations':0,'time_stamp':str(int(time.time())),'raw_tx_hex':self.raw_final.hex()}]
        self.assertEqual((await self.service.accelerations.status('lnd-default',quote['token']))['status'],'submitted')
        self.assertEqual(len(self.sent()),self.original_sends+1)

    async def test_foreign_or_unproven_parent_and_no_confirmed_fee_coin_are_rejected(self):
        await self.seed()
        self.values={fixtures.A:10000}
        with self.assertRaises(HTTPException):await self.service.accelerations.options('lnd-default',self.parent)
        self.values[fixtures.B]=30000
        with app_module._db_conn() as conn:conn.execute('UPDATE wallet_intents SET fingerprint=?',('changed',))
        with self.assertRaises(HTTPException):await self.service.accelerations.prepare(self.bump())
        self.assertEqual(len(self.sent()),self.original_sends)

    async def test_existing_wallet_descendant_is_not_silently_replaced(self):
        await self.seed()
        raw=fixtures.wire([self.parent+':0'],[(9000,b'\x00\x14'+b'\x23'*20)])
        self.transactions.append({'tx_hash':bitcoin.transaction(raw)['txid'],'amount':'-847','total_fees':'847','num_confirmations':0,'raw_tx_hex':raw.hex()})
        with self.assertRaises(HTTPException):await self.service.accelerations.prepare(self.bump())
        self.assertFalse(self.leases)
