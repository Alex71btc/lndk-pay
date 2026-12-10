"""Isolated wallet API/transport tests. No real node or money is accessed."""
import asyncio
import base64
import copy
import json
import sqlite3
import struct
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
from fastapi import HTTPException

import backend.app as app_module
from backend import bitcoin_wallet as bitcoin, lightning_backends as backends, wallet, wallet_rates, wallet_fees
from tests.certificate_fixtures import certificates

ADDRESS = '1BoatSLRHtKNngkdXEeobR76b53LETtpyT'
OTHER = '1BitcoinEaterAddressDontSendf59kuE'
NODE = '02' + '42' * 32
A, B = 'ab' * 32 + ':0', 'cd' * 32 + ':1'
INSTANCE = {'id': 'phoenixd-wallet-test', 'node_id': NODE, 'url': 'http://phoenixd:9740', 'password': 'fixture-only', 'revision': 'one'}


def b64(value):
    return base64.b64encode(value).decode()


def var(value):
    assert len(value) < 253
    return bytes([len(value)]) + value


def wire(inputs, outputs):
    result = struct.pack('<I', 2) + bytes([len(inputs)])
    for item in inputs:
        txid, index = item.split(':')
        result += bytes.fromhex(txid)[::-1] + struct.pack('<I', int(index)) + b'\0' + bytes.fromhex('feffffff')
    result += bytes([len(outputs)])
    for amount, script in outputs:
        result += struct.pack('<Q', amount) + var(script)
    return result + b'\0' * 4


def funded_psbt(inputs, values, outputs):
    unsigned = wire(inputs, outputs)
    result = b'psbt\xff' + var(b'\x00') + var(unsigned) + b'\0'
    for value in values:
        utxo = struct.pack('<Q', value) + var(b'\x00\x14' + b'\x42' * 20)
        result += var(b'\x01') + var(utxo) + b'\0'
    result += b'\0' * len(outputs)
    return b64(result), unsigned


def http_error(status=400, body='UTXO not available'):
    return httpx.HTTPStatusError('fixture', request=httpx.Request('POST', 'http://fixture'), response=httpx.Response(status, text=body))


class WalletTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(temp)
        for name, value in {'APP_DATA_DIR':self.root, 'DB_PATH':self.root/'wallet.db'}.items():
            self.enterContext(patch.object(app_module, name, value))
        app_module.init_db()
        self.cfg = {'lightning_backend': {'active': backends.LND_ID, 'phoenixd': copy.deepcopy(INSTANCE)}}
        self.enterContext(patch.object(app_module, 'load_config', side_effect=lambda:self.cfg))
        self.enterContext(patch.object(app_module, 'LND_REST_URL', 'https://lnd.fixture'))
        self.enterContext(patch.object(app_module, '_lnd_rest_verify_setting', return_value=False))
        self.enterContext(patch.object(app_module, '_read_macaroon_hex', return_value='00'))
        self.service = wallet.WalletService(app_module)
        self.enterContext(patch.object(wallet.wallet_explorer.DepositWatch,'ensure_live',new_callable=AsyncMock))
        self.info = {'identity_pubkey':NODE, 'chains':[{'chain':'bitcoin','network':'mainnet'}], 'version':'0.20.0-beta'}
        self.values = {A:20000, B:30000}
        self.leases = {}
        self.spent = set()
        self.fee = 250
        self.calls = []
        self.channel_balance = {'local_balance':{'sat':'1234','msat':'1234567'},
            'remote_balance':{'sat':'9999'}, 'unsettled_local_balance':{'sat':'21'},
            'pending_open_local_balance':{'sat':'42'}}
        self.balance_offline = False
        self.transactions = []
        self.closed = []
        self.liquidity_channels = []
        self.raw_final = None
        self.publish_timeout = False
        self.record_publish = True
        self.fund_override = None
        self.auto_minimal = False
        self.fee_by_count = {}
        self.original_factory = httpx.AsyncClient
        self.enterContext(patch('backend.wallet.httpx.AsyncClient', side_effect=lambda **kw:
            self.original_factory(transport=httpx.MockTransport(self.respond), **kw)))

    def respond(self, req):
        self.calls.append((req.method,req.url.path, json.loads(req.content) if req.content else None))
        path = req.url.path
        payload = self.calls[-1][2]
        if path == '/v1/getinfo': return httpx.Response(200,json=self.info)
        if path == '/v1/balance/channels':
            if self.balance_offline: raise httpx.ReadTimeout('synthetic interruption')
            return httpx.Response(200,json=self.channel_balance)
        if path == '/v1/channels': return httpx.Response(200,json={'channels':self.liquidity_channels})
        if path == '/v1/balance/blockchain': return httpx.Response(200,json={
            'total_balance':'50000','confirmed_balance':'40000','unconfirmed_balance':'10000',
            'locked_balance':'20000','reserved_balance_anchor_chan':'10000'})
        if path in ('/v2/wallet/utxos','/v2/wallet/utxos/leases') and req.method != 'POST':
            return httpx.Response(405,json={'error':'Method Not Allowed'})
        if path == '/v2/wallet/utxos':
            self.assertEqual(payload,{'min_confs':0,'max_confs':2147483647})
            return httpx.Response(200,json={'utxos':[
            {'outpoint':wallet.rpc_outpoint(key), 'amount_sat':str(value), 'confirmations':2}
            for key,value in self.values.items() if key not in self.spent and key not in self.leases]})
        if path == '/v2/wallet/utxos/leases':
            self.assertEqual(payload,{})
            return httpx.Response(200,json={'locked_utxos':list(self.leases.values())})
        if path == '/v2/wallet/utxos/release':
            key=wallet.outpoint(payload['outpoint'])
            if key in self.leases and self.leases[key]['id'] != payload['id']: return httpx.Response(400,json={'error':'locked by another application'})
            self.leases.pop(key,None)
            return httpx.Response(200,json={})
        if path == '/v2/wallet/psbt/fund':
            self.assertNotIn('coin_select',payload)
            inputs = [wallet.outpoint(i) for i in payload['raw'].get('inputs',[])] or [k for k in self.values if k not in self.spent and k not in self.leases]
            address,amount=next(iter(payload['raw']['outputs'].items()));amount=int(amount)
            if self.auto_minimal and not payload['raw'].get('inputs'):
                chosen=[]
                for key in inputs:
                    chosen.append(key)
                    if sum(self.values[k] for k in chosen) >= amount+self.fee_by_count.get(len(chosen),self.fee): break
                inputs=chosen
            if self.fund_override: inputs = self.fund_override
            if any(k in self.spent or k in self.leases for k in inputs): return httpx.Response(400,json={'error':'not available'})
            total=sum(self.values[k] for k in inputs)
            fee=self.fee_by_count.get(len(inputs),self.fee)
            if total < amount+fee: return httpx.Response(400,json={'error':'insufficient funds including fee'})
            outputs=[(amount,bitcoin.address_script(address,'mainnet'))]
            change=total-amount-fee
            if change >= 294: outputs.append((change,b'\x00\x14'+b'\x23'*20))
            psbt,self.raw_final = funded_psbt(inputs,[self.values[k] for k in inputs],outputs)
            leases=[{'id':payload['custom_lock_id'],'outpoint':wallet.rpc_outpoint(k),'expiration':str(int(time.time())+600)} for k in inputs]
            self.leases.update({wallet.outpoint(i['outpoint']):i for i in leases})
            return httpx.Response(200,json={'funded_psbt':psbt,'change_output_index':1 if len(outputs)>1 else -1,'locked_utxos':leases})
        if path == '/v2/wallet/psbt/finalize': return httpx.Response(200,json={'raw_final_tx':b64(self.raw_final)})
        if path == '/v2/wallet/tx':
            tx=bitcoin.transaction(base64.b64decode(payload['tx_hex']))
            fee=sum(self.values[i['outpoint']] for i in tx['inputs'])-sum(o['amount_sat'] for o in tx['outputs'])
            if self.record_publish: self.transactions.append({'tx_hash':tx['txid'],'amount':str(-tx['outputs'][0]['amount_sat']-fee),'num_confirmations':0,'time_stamp':str(int(time.time())),'total_fees':str(fee)})
            if self.publish_timeout: raise httpx.ReadTimeout('lost response')
            return httpx.Response(200,json={})
        if path == '/v1/transactions': return httpx.Response(200,json={'transactions':self.transactions})
        if path == '/v1/channels/closed': return httpx.Response(200,json={'channels':self.closed})
        if path == '/v1/newaddress': return httpx.Response(200,json={'address':ADDRESS})
        raise AssertionError(path)

    def request(self, **changes):
        return wallet.PrepareRequest(**{'backend_id':'lnd-default', 'request_id':'request-fixture-0001', 'target':ADDRESS,
            'amount_sat':10000,'fee_rate':2,'utxos':[A],**changes})

    def sent(self):
        return [c for c in self.calls if c[1]=='/v2/wallet/tx']

    async def test_own_balances_not_remote_liquidity(self):
        self.info.update(alias='Example ⚡',color='#a84fb0')
        result=await self.service.overview('lnd-default')
        self.assertEqual((result['lightning_sat'],result['lightning_msat']),(1234,1234567))
        self.assertEqual((result['confirmed_sat'],result['unconfirmed_sat'],result['locked_sat'],result['reserved_sat']),(40000,10000,20000,10000))
        self.assertEqual(result['network'],'mainnet')
        self.assertEqual((result['node_id'],result['node_alias'],result['node_color']),(NODE,'Example ⚡','#a84fb0'))
        self.info.update(alias=None,color='url(https://invalid.example)')
        result=await self.service.overview('lnd-default')
        self.assertIsNone(result['node_alias'])
        self.assertIsNone(result['node_color'])

    async def test_balance_is_fresh_after_interruption_and_never_uses_active_liquidity_as_total(self):
        self.channel_balance['local_balance'] = {'sat':'24255236','msat':'24255236000'}
        first = await self.service.overview('lnd-default')
        self.assertEqual(first['lightning_sat'], 24255236)
        self.balance_offline = True
        with self.assertRaises(httpx.ReadTimeout):
            await self.service.overview('lnd-default')
        self.balance_offline = False
        self.channel_balance['local_balance'] = {'sat':'24256236','msat':'24256236000'}
        recovered = await self.service.overview('lnd-default')
        self.assertEqual(recovered['lightning_sat'], 24256236)
        self.assertEqual((recovered['unsettled_sat'], recovered['pending_open_sat']), (21, 42))
        self.assertEqual(sum(path == '/v1/balance/channels' for _,path,_ in self.calls), 3)
        self.assertNotIn('/v1/channels', [path for _,path,_ in self.calls])
        self.assertFalse(self.sent())

    async def test_phoenix_balance_is_fresh_after_interruption_and_retains_fee_credit_definition(self):
        client = await self.phoenix()
        client.get_balance.return_value = {'balanceSat':1000,'feeCreditSat':50}
        self.assertEqual((await self.service.overview(INSTANCE['id']))['lightning_sat'], 1000)
        client.get_balance.side_effect = httpx.ReadTimeout('synthetic interruption')
        with self.assertRaises(httpx.ReadTimeout):
            await self.service.overview(INSTANCE['id'])
        client.get_balance.side_effect = None
        client.get_balance.return_value = {'balanceSat':2000,'feeCreditSat':50}
        result = await self.service.overview(INSTANCE['id'])
        self.assertEqual((result['lightning_sat'],result['fee_credit_sat']), (2000,50))

    async def test_total_and_active_channel_balances_keep_inactive_funds_and_aggregate_rounding(self):
        self.liquidity_channels = [
            {'active':True,'chan_id':str(i),'local_balance':'1000','remote_balance':'2000'}
            for i in range(9)
        ] + [{'active':False,'chan_id':'offline','local_balance':'700','remote_balance':'300',
              'peer_alias':'Offline peer'}]
        # Ten channels each hold another 500 msat: the aggregate reports 5 sats
        # that ten individually floored ListChannels balances cannot express.
        self.channel_balance['local_balance'] = {'sat':'9705','msat':'9705000'}
        result = await self.service.overview('lnd-default')
        with patch.object(app_module, 'require_pay_auth'):
            liquidity = json.loads((await app_module.api_liquidity(object())).body)
        active = sum(row['outgoing_sat'] for row in liquidity['channels'])
        inactive = sum(row['outgoing_sat'] for row in liquidity['inactive_channels'])
        self.assertEqual((len(liquidity['channels']),len(liquidity['inactive_channels'])), (9,1))
        self.assertEqual((result['lightning_sat'],active,inactive), (9705,9000,700))
        self.assertEqual(result['lightning_sat']-active-inactive, 5)
        self.assertFalse(self.sent())

    async def test_receive_and_coin_control_are_private_snapshots(self):
        received=await self.service.receive('lnd-default')
        self.assertEqual(received['uri'],'bitcoin:'+ADDRESS)
        self.assertEqual(received['qr_data'],app_module.qr_data(received['uri']))
        utxos=await self.service.utxos('lnd-default')
        self.assertEqual([i['outpoint'] for i in utxos['items']],[A,B])
        self.assertEqual([c[0] for c in self.calls if c[1] in ('/v2/wallet/utxos','/v2/wallet/utxos/leases')],['POST','POST'])

    async def test_receive_address_is_returned_even_if_qr_rendering_fails(self):
        with patch.object(app_module,'qr_data',side_effect=OSError('fixture image failure')):
            received=await self.service.receive('lnd-default')
        self.assertEqual(received['address'],ADDRESS)
        self.assertIsNone(received['qr_data'])

    async def test_exact_manual_selection_and_durable_duplicate_protection(self):
        prepared=await self.service.prepare(self.request())
        self.assertEqual(prepared['inputs'],[A]);self.assertEqual(prepared['fee_sat'],250)
        self.assertFalse(self.sent())
        again=await self.service.prepare(self.request(target=OTHER,amount_sat=11000))
        self.assertEqual(again['token'],prepared['token']);self.assertEqual(again['address'],ADDRESS)
        result=await self.service.confirm(prepared['token'],'lnd-default')
        self.assertEqual(result['status'],'broadcast')
        # Both preparation and confirmation must supply the same complete set.
        funds=[call[2]['raw']['inputs'] for call in self.calls if call[1]=='/v2/wallet/psbt/fund']
        self.assertEqual(funds,[[wallet.rpc_outpoint(A)],[wallet.rpc_outpoint(A)]])
        restarted=wallet.WalletService(app_module)
        await restarted.confirm(prepared['token'],'lnd-default')
        self.assertEqual(len(self.sent()),1)

    async def test_concurrent_confirm_claims_once(self):
        prepared=await self.service.prepare(self.request())
        results=await asyncio.gather(self.service.confirm(prepared['token'],'lnd-default'),self.service.confirm(prepared['token'],'lnd-default'),return_exceptions=True)
        self.assertTrue(any(isinstance(r,dict) for r in results))
        self.assertEqual(len(self.sent()),1)

    async def test_spent_utxo_at_confirmation_cannot_be_replaced(self):
        prepared=await self.service.prepare(self.request())
        self.spent.add(A)
        with self.assertRaises(HTTPException) as error: await self.service.confirm(prepared['token'],'lnd-default')
        self.assertEqual(error.exception.detail['code'],'wallet.utxo_unavailable')
        self.assertFalse(self.sent())
        self.assertEqual(self.service.read(prepared['token'])['status'],'failed')

    async def test_locked_utxo_at_confirmation_cannot_be_replaced(self):
        prepared=await self.service.prepare(self.request())
        self.leases[A]['id']=b64(b'\xff'*32)
        with self.assertRaises(HTTPException): await self.service.confirm(prepared['token'],'lnd-default')
        self.assertFalse(self.sent())

    async def test_insufficient_selected_utxo_is_not_topped_up(self):
        with self.assertRaises(HTTPException): await self.service.prepare(self.request(amount_sat=19900))
        self.assertFalse(self.sent())
        self.assertFalse(self.leases)

    async def test_unexpected_added_input_is_rejected(self):
        self.fund_override=[A,B]
        with self.assertRaises(HTTPException): await self.service.prepare(self.request())
        self.assertFalse(self.leases);self.assertFalse(self.sent())

    async def test_automatic_selection_is_frozen_at_confirmation(self):
        prepared=await self.service.prepare(self.request(utxos=None))
        self.assertEqual(set(prepared['inputs']),{A,B})
        await self.service.confirm(prepared['token'],'lnd-default')
        funds=[c[2] for c in self.calls if c[1]=='/v2/wallet/psbt/fund']
        self.assertNotIn('inputs',funds[0]['raw']);self.assertEqual(len(funds[1]['raw']['inputs']),2)

    async def test_fee_changes_require_new_confirmation(self):
        prepared=await self.service.prepare(self.request())
        self.fee=350
        with self.assertRaises(HTTPException) as error: await self.service.confirm(prepared['token'],'lnd-default')
        self.assertEqual(error.exception.detail['code'],'wallet.fee_changed')
        self.assertFalse(self.sent());self.assertFalse(self.leases)

    async def test_subtract_fee_quotes_exact_total_and_freezes_recipient(self):
        self.values={A:10000};self.fee=141
        prepared=await self.service.prepare(self.request(amount_sat=5000,subtract_fee=True))
        self.assertEqual((prepared['requested_amount_sat'],prepared['amount_sat'],prepared['fee_sat'],prepared['total_sat']),
                         (5000,4859,141,5000))
        self.assertTrue(prepared['subtract_fee']);self.assertEqual(prepared['inputs'],[A])
        self.assertFalse(self.sent());self.assertEqual(set(self.leases),{A})
        original_count=len(self.calls)
        again=await self.service.prepare(self.request(amount_sat=6000,subtract_fee=False))
        self.assertEqual(again['token'],prepared['token']);self.assertTrue(again['subtract_fee'])
        self.assertEqual(again['amount_sat'],4859)
        self.assertFalse(any(path=='/v2/wallet/psbt/fund' for _,path,_ in self.calls[original_count:]))
        await self.service.confirm(prepared['token'],'lnd-default')
        final=bitcoin.transaction(self.raw_final)
        self.assertEqual(final['outputs'][0]['amount_sat'],4859)
        self.assertEqual(sum(self.values[i['outpoint']] for i in final['inputs'])-sum(o['amount_sat'] for o in final['outputs']),141)
        self.assertEqual(len(self.sent()),1)

    async def test_subtract_fee_can_spend_entire_selected_input(self):
        self.values={A:5000}
        prepared=await self.service.prepare(self.request(amount_sat=5000,subtract_fee=True))
        self.assertEqual((prepared['amount_sat'],prepared['fee_sat'],prepared['total_sat']),(4750,250,5000))
        await self.service.confirm(prepared['token'],'lnd-default')
        self.assertEqual(len(bitcoin.transaction(self.raw_final)['outputs']),1)
        funds=[body for _,path,body in self.calls if path=='/v2/wallet/psbt/fund']
        self.assertTrue(all(body['raw']['inputs']==[wallet.rpc_outpoint(A)] for body in funds))

    async def test_subtract_fee_automatic_probes_can_select_more_inputs(self):
        self.values={A:1000,B:9000};self.auto_minimal=True;self.fee_by_count={1:150,2:250}
        prepared=await self.service.prepare(self.request(amount_sat=8000,subtract_fee=True,utxos=None))
        self.assertEqual((prepared['amount_sat'],prepared['fee_sat'],prepared['total_sat']),(7750,250,8000))
        self.assertEqual(set(prepared['inputs']),{A,B})
        funds=[body for _,path,body in self.calls if path=='/v2/wallet/psbt/fund']
        self.assertTrue(all('inputs' not in body['raw'] for body in funds))
        await self.service.confirm(prepared['token'],'lnd-default')
        last=[body for _,path,body in self.calls if path=='/v2/wallet/psbt/fund'][-1]
        self.assertEqual(last['raw']['inputs'],[wallet.rpc_outpoint(A),wallet.rpc_outpoint(B)])
        self.assertEqual(set(self.leases),{A,B})

    async def test_subtract_fee_rejects_dust_and_unlocks_probes(self):
        for budget in (100,600):
            with self.subTest(budget=budget):
                with self.assertRaises(HTTPException) as error:
                    await self.service.prepare(self.request(amount_sat=budget,subtract_fee=True))
                self.assertEqual(error.exception.detail['code'],'wallet.fee_subtraction_too_small')
                self.assertFalse(self.leases);self.assertFalse(self.sent())

    async def test_subtract_fee_never_exceeds_budget_when_change_would_be_dust(self):
        self.values={A:5100};self.fee=141
        with self.assertRaises(HTTPException) as error:
            await self.service.prepare(self.request(amount_sat=5000,subtract_fee=True))
        self.assertEqual(error.exception.detail['code'],'wallet.fee_budget_unavailable')
        self.assertFalse(self.leases);self.assertFalse(self.sent())
        self.assertLessEqual(len([1 for _,path,_ in self.calls if path=='/v2/wallet/psbt/fund']),8)

    async def test_subtract_fee_change_after_preview_requires_new_confirmation(self):
        prepared=await self.service.prepare(self.request(amount_sat=5000,subtract_fee=True))
        self.fee=350
        with self.assertRaises(HTTPException) as error:
            await self.service.confirm(prepared['token'],'lnd-default')
        self.assertEqual(error.exception.detail['code'],'wallet.fee_changed')
        self.assertEqual(self.service.read(prepared['token'])['data']['amount_sat'],4750)
        self.assertFalse(self.sent());self.assertFalse(self.leases)
        self.assertFalse(any(path=='/v2/wallet/psbt/finalize' for _,path,_ in self.calls))

    async def test_subtract_fee_cannot_reduce_a_fixed_bip21_request(self):
        for parameter in ('amount','%61mount'):
            with self.subTest(parameter=parameter):
                with self.assertRaises(HTTPException) as error:
                    await self.service.prepare(self.request(target=f'bitcoin:{ADDRESS}?{parameter}=0.00005',amount_sat=5000,subtract_fee=True))
                self.assertEqual(error.exception.detail['code'],'wallet.fee_subtraction_bip21')
        self.assertFalse(self.leases);self.assertFalse(self.sent())
        self.assertFalse(any(path=='/v2/wallet/psbt/fund' for _,path,_ in self.calls))

    async def test_subtract_fee_is_rejected_for_phoenix_without_sending(self):
        client=await self.phoenix()
        with self.assertRaises(HTTPException) as error:
            await self.service.prepare(self.request(backend_id=INSTANCE['id'],utxos=None,subtract_fee=True))
        self.assertEqual(error.exception.detail['code'],'wallet.fee_subtraction_unavailable')
        client.send_to_address.assert_not_awaited();client.probe_onchain_send.assert_not_awaited()

    def test_fee_subtraction_is_opt_in_and_requires_a_boolean(self):
        self.assertFalse(self.request().subtract_fee)
        for value in (1,'true',None):
            with self.subTest(value=value),self.assertRaises(ValueError): self.request(subtract_fee=value)

    async def test_signed_output_cannot_change_after_confirmation(self):
        prepared=await self.service.prepare(self.request())
        original=self.service.lnd
        async def tampered(method,path,payload=None,params=None):
            if path == '/v2/wallet/psbt/finalize':
                raw=wire([A],[(10000,bitcoin.address_script(OTHER,'mainnet')),(9750,b'\x00\x14'+b'\x23'*20)])
                return {'raw_final_tx':b64(raw)}
            return await original(method,path,payload,params)
        self.service.lnd=tampered
        with self.assertRaises(HTTPException) as error: await self.service.confirm(prepared['token'],'lnd-default')
        self.assertEqual(error.exception.detail['code'],'wallet.invalid_transaction');self.assertFalse(self.sent())

    async def test_switch_network_or_node_rejects_saved_confirmation(self):
        prepared=await self.service.prepare(self.request())
        self.cfg['lightning_backend']['active']=INSTANCE['id']
        with self.assertRaises(HTTPException): await self.service.confirm(prepared['token'],'lnd-default')
        self.cfg['lightning_backend']['active']='lnd-default'
        self.info['chains'][0]['network']='regtest'
        with self.assertRaises(HTTPException): await self.service.confirm(prepared['token'],'lnd-default')
        self.info['chains'][0]['network']='mainnet';self.info['identity_pubkey']='03'+'11'*32
        with self.assertRaises(HTTPException): await self.service.confirm(prepared['token'],'lnd-default')
        self.assertFalse(self.sent())

    async def test_timeout_reconciles_before_any_retry(self):
        prepared=await self.service.prepare(self.request())
        self.publish_timeout=True
        result=await self.service.confirm(prepared['token'],'lnd-default')
        self.assertEqual(result['status'],'broadcast')
        self.assertEqual(result['confirmation_status'],'pending')
        self.transactions[0]['num_confirmations']=3
        result=await self.service.confirm(prepared['token'],'lnd-default')
        self.assertEqual(result['confirmation_status'],'confirmed');self.assertEqual(result['confirmations'],3)
        self.assertEqual(len(self.sent()),1)

    async def test_unknown_timeout_survives_restart_and_blocks_new_sends(self):
        prepared=await self.service.prepare(self.request())
        self.publish_timeout=True;self.record_publish=False
        result=await self.service.confirm(prepared['token'],'lnd-default')
        self.assertEqual(result['status'],'unknown');self.assertTrue(result['txid'])
        restarted=wallet.WalletService(app_module)
        await restarted.confirm(prepared['token'],'lnd-default')
        with self.assertRaises(HTTPException) as error: await restarted.prepare(self.request(request_id='new-request-fixture-0002',utxos=None))
        self.assertEqual(error.exception.detail['code'],'wallet.uncertain_send');self.assertEqual(len(self.sent()),1)

    async def test_expired_quote_releases_reservations(self):
        prepared=await self.service.prepare(self.request())
        self.service.update(prepared['token'],expires_at=1)
        with self.assertRaises(HTTPException): await self.service.confirm(prepared['token'],'lnd-default')
        self.assertFalse(self.leases);self.assertFalse(self.sent())

    async def test_incoming_outgoing_and_channel_close_attribution(self):
        self.transactions=[{'tx_hash':'1'*64,'amount':'500','num_confirmations':0},
            {'tx_hash':'2'*64,'amount':'300','num_confirmations':4},
            {'tx_hash':'3'*64,'amount':'-200','num_confirmations':-1}]
        self.closed=[{'closing_tx_hash':'2'*64}]
        result=await self.service.activity('lnd-default')
        self.assertEqual([i['status'] for i in result['items']],['pending','confirmed','conflicted'])
        self.assertEqual([i['kind'] for i in result['items']],['onchain','channel_close','onchain'])
        self.assertEqual(result['items'][2]['direction'],'outgoing')

    async def test_activity_keeps_first_seen_order_after_confirmation_and_restart(self):
        older,newer='1'*64,'2'*64
        self.transactions=[
            {'tx_hash':older,'amount':'-1000','num_confirmations':0,'time_stamp':'1000'},
            {'tx_hash':newer,'amount':'-2000','num_confirmations':0,'time_stamp':'2000'}]
        first=await self.service.activity('lnd-default')
        self.assertEqual([tx['txid'] for tx in first['items']],[newer,older])
        self.transactions[0].update(num_confirmations=1,time_stamp='3000')
        restarted=wallet.WalletService(app_module)
        result=await restarted.activity('lnd-default')
        self.assertEqual([tx['txid'] for tx in result['items']],[newer,older])
        self.assertEqual(result['items'][1]['timestamp'],1000)
        self.assertEqual((result['items'][1]['status'],result['items'][1]['confirmations']),('confirmed',1))

    async def test_activity_recovers_legacy_app_send_order_before_applying_limit(self):
        ctx=await self.service.context('lnd-default')
        older,newer='3'*64,'4'*64
        with app_module._db_conn() as conn:
            for txid,stamp in ((older,1000),(newer,1700)):
                conn.execute('''INSERT INTO wallet_intents
                    (token,request_id,backend_id,fingerprint,status,created_at,expires_at,data,txid)
                    VALUES (?,?,?,?,?,?,?,?,?)''',
                    (txid,txid,'lnd-default',ctx['fingerprint'],'broadcast',stamp,stamp+300,'{}',txid))
        self.transactions=[
            {'tx_hash':older,'amount':'-5000','num_confirmations':1,'time_stamp':'4000'},
            {'tx_hash':newer,'amount':'-5131','num_confirmations':0,'time_stamp':'2000'}]
        result=await self.service.activity('lnd-default',limit=1)
        self.assertEqual(result['items'][0]['txid'],newer)
        with app_module._db_conn() as conn:
            timestamps={row['txid']:row['timestamp'] for row in conn.execute('SELECT txid,timestamp FROM wallet_activity_times')}
        self.assertEqual(timestamps,{older:1000,newer:2000})
        self.transactions[1].update(num_confirmations=1,time_stamp='6000')
        result=await self.service.activity('lnd-default',limit=None)
        self.assertEqual([tx['timestamp'] for tx in result['items']],[2000,1000])

    async def test_activity_uses_submission_time_saved_before_broadcast(self):
        with patch.object(wallet.time,'time',return_value=1000):
            prepared=await self.service.prepare(self.request())
        original=self.service.lnd
        async def inspected(method,path,payload=None,params=None):
            if path=='/v2/wallet/tx':
                with app_module._db_conn() as conn:
                    stamp=conn.execute('SELECT timestamp,source FROM wallet_activity_times').fetchone()
                self.assertEqual((stamp['timestamp'],stamp['source']),(1100,'submitted'))
            return await original(method,path,payload,params)
        self.service.lnd=inspected
        with patch.object(wallet.time,'time',return_value=1100):
            result=await self.service.confirm(prepared['token'],'lnd-default')
        self.transactions[0].update(num_confirmations=1,time_stamp='5000')
        activity=await self.service.activity('lnd-default')
        self.assertEqual(activity['items'][0]['txid'],result['txid'])
        self.assertEqual(activity['items'][0]['timestamp'],1100)

    async def test_activity_times_are_isolated_by_node_and_network(self):
        self.transactions=[{'tx_hash':'5'*64,'amount':'1000','num_confirmations':0,'time_stamp':'1000'}]
        await self.service.activity('lnd-default')
        self.info['identity_pubkey']='03'+'11'*32
        self.transactions[0]['time_stamp']='2000'
        result=await self.service.activity('lnd-default')
        self.assertEqual(result['items'][0]['timestamp'],2000)
        self.info['identity_pubkey']=NODE;self.info['chains'][0]['network']='regtest'
        self.transactions[0]['time_stamp']='3000'
        result=await self.service.activity('lnd-default')
        self.assertEqual(result['items'][0]['timestamp'],3000)

    async def test_activity_unknown_time_is_not_invented_or_frozen_at_zero(self):
        self.transactions=[{'tx_hash':'6'*64,'amount':'1000','num_confirmations':0}]
        result=await self.service.activity('lnd-default')
        self.assertEqual(result['items'][0]['timestamp'],0)
        with app_module._db_conn() as conn:
            self.assertEqual(conn.execute('SELECT COUNT(*) FROM wallet_activity_times').fetchone()[0],0)
        self.transactions[0]['time_stamp']='1234'
        result=await self.service.activity('lnd-default')
        self.assertEqual(result['items'][0]['timestamp'],1234)
        self.transactions[0].update(num_confirmations=1,time_stamp='9999')
        result=await self.service.activity('lnd-default')
        self.assertEqual(result['items'][0]['timestamp'],1234)

    async def test_activity_imported_confirmed_time_stays_stable(self):
        self.transactions=[{'tx_hash':'7'*64,'amount':'-1000','num_confirmations':4,'time_stamp':'1000'}]
        await self.service.activity('lnd-default')
        self.transactions[0].update(num_confirmations=5,time_stamp='2000')
        result=await self.service.activity('lnd-default')
        self.assertEqual((result['items'][0]['timestamp'],result['items'][0]['confirmations']),(1000,5))

    async def test_activity_time_migration_preserves_existing_intents(self):
        prepared=await self.service.prepare(self.request())
        with app_module._db_conn() as conn:
            conn.execute('DROP TABLE wallet_activity_times')
            wallet.init_db(conn)
        self.assertEqual(self.service.read(prepared['token'])['status'],'prepared')
        result=await self.service.confirm(prepared['token'],'lnd-default')
        activity=await self.service.activity('lnd-default')
        self.assertEqual(activity['items'][0]['txid'],result['txid'])

    async def test_activity_preserves_output_addresses_and_wallet_ownership(self):
        self.transactions=[{'tx_hash':'1'*64,'amount':'10000','num_confirmations':0,'output_details':[
            {'address':ADDRESS,'amount':'10000','is_our_address':True},
            {'address':OTHER,'amount':'90000','output_index':1,'is_our_address':False}]},
            {'tx_hash':'2'*64,'amount':'-20250','num_confirmations':1,'output_details':[
                {'address':OTHER,'amount':'20000','output_index':0,'is_our_address':False},
                {'address':ADDRESS,'amount':'29750','output_index':1,'is_our_address':True}]}]
        result=await self.service.activity('lnd-default')
        incoming,outgoing=result['items']
        self.assertEqual(incoming['outputs'],[
            {'address':ADDRESS,'amount_sat':10000,'output_index':0,'is_ours':True},
            {'address':OTHER,'amount_sat':90000,'output_index':1,'is_ours':False}])
        self.assertEqual(outgoing['outputs'][0]['is_ours'],False)
        self.assertEqual(outgoing['outputs'][1],{'address':ADDRESS,'amount_sat':29750,'output_index':1,'is_ours':True})

    async def test_activity_missing_legacy_and_invalid_addresses_are_not_claimed_as_receipts(self):
        self.transactions=[{'tx_hash':'1'*64,'amount':'10000','num_confirmations':0,'dest_addresses':[ADDRESS,ADDRESS]},
            {'tx_hash':'2'*64,'amount':'1','num_confirmations':0,'output_details':[
                {'address':'javascript:alert(1)','amount':'1','is_our_address':True},
                {'address':ADDRESS,'amount':'-1','is_our_address':True},
                {'address':OTHER,'amount':'1','is_our_address':'true'}]},
            {'tx_hash':'3'*64,'amount':'1','num_confirmations':0}]
        result=await self.service.activity('lnd-default')
        self.assertEqual(result['items'][0]['outputs'],[
            {'address':ADDRESS,'amount_sat':None,'output_index':None,'is_ours':None}])
        self.assertEqual(result['items'][1]['outputs'],[
            {'address':OTHER,'amount_sat':1,'output_index':0,'is_ours':None}])
        self.assertEqual(result['items'][2]['outputs'],[])

    async def phoenix(self, version='0.9.1'):
        self.cfg['lightning_backend']['active']=INSTANCE['id']
        client=AsyncMock()
        client.get_info.return_value={'nodeId':NODE,'chain':'mainnet','version':version}
        client.get_balance.return_value={'balanceSat':12345,'feeCreditSat':543,'swapIn':{
            'unconfirmedBalanceSat':100,'weaklyConfirmedBalanceSat':200,'deeplyConfirmedBalanceSat':300}}
        client.probe_onchain_send.return_value='Request parameter amountSat is missing'
        client.get_swapin_address.return_value={'address':ADDRESS,'index':1}
        client.send_to_address.return_value='34'*32
        client.list_outgoing.return_value=[]
        self.enterContext(patch.object(backends,'checked_client',AsyncMock(return_value=(client,NODE))))
        return client

    async def test_phoenix_swapin_balances_credit_and_receive(self):
        await self.phoenix()
        result=await self.service.overview(INSTANCE['id'])
        self.assertEqual((result['lightning_sat'],result['fee_credit_sat'],result['onchain_sat']),(12345,543,600))
        self.assertEqual(result['swapin'],{'unconfirmed_sat':100,'confirming_sat':200,'ready_sat':300})
        self.assertEqual(result['node_id'],NODE)
        self.assertIsNone(result['node_alias'])
        self.assertIsNone(result['node_color'])
        self.assertEqual((await self.service.receive(INSTANCE['id']))['kind'],'swapin')

    async def test_phoenix_receive_addresses_survive_rotation_and_connection_revision(self):
        client=await self.phoenix('0.9.3')
        await self.service.receive(INSTANCE['id'])
        client.get_swapin_address.return_value={'address':OTHER,'index':2}
        await self.service.receive(INSTANCE['id'])
        self.cfg['lightning_backend']['phoenixd']['revision']='changed-password'
        watch=(await self.service.receive_addresses(INSTANCE['id']))['watch']
        self.assertEqual({a['address'] for a in watch['addresses']},{ADDRESS,OTHER})
        self.assertFalse(watch['enabled'])
        saved=await self.service.follow_receive_address(INSTANCE['id'],ADDRESS)
        self.assertEqual(saved['qr_data'],app_module.qr_data('bitcoin:'+ADDRESS))
        self.service.deposits.ensure_live.assert_awaited_with(await self.service.context(INSTANCE['id'],active=False),wait=True,address=ADDRESS)
        with self.assertRaises(HTTPException):await self.service.follow_receive_address(INSTANCE['id'],'not-saved')
        await self.service.add_receive_address(INSTANCE['id'],ADDRESS)
        self.assertEqual(next(a for a in self.service.deposits.addresses(await self.service.context(INSTANCE['id'])) if a['address']==ADDRESS)['origin'],'phoenixd')
        with self.assertRaises(HTTPException) as error:
            await self.service.add_receive_address(INSTANCE['id'],'not-a-valid-address')
        self.assertEqual(error.exception.detail['code'],'wallet.watch_address_invalid')
        with self.assertRaises(HTTPException) as error:
            await self.service.configure_watch(INSTANCE['id'],True,None)
        self.assertEqual(error.exception.detail['code'],'wallet.watch_source_required')
        result=await self.service.configure_watch(INSTANCE['id'],True,'http://mempool.local/de/')
        self.assertTrue(result['watch']['enabled'])
        self.assertEqual(result['watch']['source'],'http://mempool.local/')
        await self.service.configure_watch(INSTANCE['id'],False,None)
        self.assertEqual(self.service.deposits.preferences('mainnet')['source'],'http://mempool.local/')
        client.send_to_address.assert_not_awaited()

    async def test_deposit_watch_mutations_require_auth_and_csrf(self):
        client=self.original_factory(transport=httpx.ASGITransport(app=app_module.app),base_url='http://testserver')
        self.addAsyncCleanup(client.aclose)
        payloads={'explorer':{'backend_id':INSTANCE['id'],'enabled':True,'explorer_url':'http://mempool.local/'},
                  'explorer-certificate':{'backend_id':INSTANCE['id'],'source':'https://node.local/','certificate':'fixture'},
                  'deposit-watch':{'backend_id':INSTANCE['id'],'enabled':True,'explorer_url':'http://mempool.local/'},
                  'receive-addresses':{'backend_id':INSTANCE['id'],'address':ADDRESS},
                  'receive-addresses/live':{'backend_id':INSTANCE['id'],'address':ADDRESS},
                  'receive-addresses/remove':{'backend_id':INSTANCE['id'],'address':ADDRESS}}
        with patch.object(app_module,'_is_pay_ui_configured',return_value=True),patch.object(app_module,'_is_pay_session_valid',return_value=False):
            self.assertEqual((await client.get('/api/wallet/receive-addresses?backend_id='+INSTANCE['id'])).status_code,401)
            for path,payload in payloads.items():
                self.assertEqual((await client.post('/api/wallet/'+path,json=payload)).status_code,401)
        await self.phoenix()
        with patch.object(app_module,'require_pay_auth'):
            for path,payload in payloads.items():
                self.assertEqual((await client.post('/api/wallet/'+path,json=payload)).status_code,403)
            client.cookies.set('csrf_token','fixture-token')
            headers={'X-CSRF-Token':'fixture-token'}
            added=await client.post('/api/wallet/receive-addresses',json=payloads['receive-addresses'],headers=headers)
            self.assertEqual(added.status_code,200,added.text)
            self.assertTrue(added.headers['cache-control'].startswith('no-store'))
            self.assertEqual(added.json()['watch']['addresses'][0]['origin'],'manual')
            removed=await client.post('/api/wallet/receive-addresses/remove',json=payloads['receive-addresses/remove'],headers=headers)
            self.assertEqual(removed.json()['watch']['addresses'],[])

    async def test_one_explorer_setting_starts_tracking_and_survives_restart_and_backend_switch(self):
        client=await self.phoenix('0.9.3')
        result=await self.service.configure_explorer(INSTANCE['id'],True,'http://mempool.local/de/')
        self.assertTrue(result['watch']['enabled'])
        self.assertEqual(result['watch']['source'],'http://mempool.local/')
        self.assertEqual(result['watch']['addresses'][0]['address'],ADDRESS)
        client.get_swapin_address.assert_awaited_once()
        self.cfg['lightning_backend']['active']=backends.LND_ID
        restarted=wallet.WalletService(app_module)
        self.assertEqual((await restarted.overview(backends.LND_ID))['explorer'],result['explorer'])
        # A fresh/stale browser cannot reinitialize an existing server choice.
        unchanged=await restarted.configure_explorer(backends.LND_ID,True,None,initialize=True)
        self.assertEqual(unchanged['explorer'],result['explorer'])
        await restarted.configure_explorer(backends.LND_ID,False,'http://mempool.local/')
        ctx=await restarted.context(INSTANCE['id'],active=False)
        self.assertFalse(restarted.watch_allowed(ctx))
        self.assertFalse(restarted.deposits.snapshot(ctx)['enabled'])
        self.assertFalse((await restarted.configure_explorer(INSTANCE['id'],True,None,initialize=True))['explorer']['enabled'])
        self.assertFalse(restarted.deposits.snapshot(ctx)['enabled'])
        client.send_to_address.assert_not_awaited()

    async def test_explorer_certificate_api_is_scoped_persistent_and_removable(self):
        source='https://node.local:63832/'
        await self.service.configure_explorer(backends.LND_ID,False,source)
        client=self.original_factory(transport=httpx.ASGITransport(app=app_module.app),base_url='http://testserver')
        self.addAsyncCleanup(client.aclose);client.cookies.set('csrf_token','fixture-token')
        payload={'backend_id':backends.LND_ID,'source':source,'certificate':certificates()['ca.crt']}
        headers={'X-CSRF-Token':'fixture-token'}
        with patch.object(app_module,'require_pay_auth'):
            imported=await client.post('/api/wallet/explorer-certificate',json=payload,headers=headers)
            self.assertEqual(imported.status_code,200,imported.text)
            self.assertTrue(imported.headers['cache-control'].startswith('no-store'))
            preferences=imported.json()['explorer']
            self.assertFalse(preferences['enabled'],'trusting a CA cannot undo an opt-out')
            self.assertEqual(len(preferences['ca_fingerprint']),64)
            self.assertNotIn('BEGIN CERTIFICATE',imported.text)
            restarted=wallet.WalletService(app_module)
            self.assertEqual((await restarted.overview(backends.LND_ID))['explorer']['ca_fingerprint'],preferences['ca_fingerprint'])
            other=await client.post('/api/wallet/explorer-certificate',json={**payload,'source':'https://other.local/'},headers=headers)
            self.assertEqual(other.status_code,409)
            bad=await client.post('/api/wallet/explorer-certificate',json={**payload,'certificate':certificates()['leaf.key']},headers=headers)
            self.assertEqual(bad.status_code,400)
            self.assertEqual(bad.json()['detail']['code'],'wallet.ca_invalid')
            oversized=await client.post('/api/wallet/explorer-certificate',json={**payload,'certificate':'x'*32769},headers=headers)
            self.assertEqual(oversized.status_code,422)
            removed=await client.post('/api/wallet/explorer-certificate',json={**payload,'certificate':None},headers=headers)
            self.assertEqual(removed.status_code,200,removed.text)
            self.assertIsNone(removed.json()['explorer']['ca_fingerprint'])
            self.assertFalse(removed.json()['explorer']['enabled'])
        self.assertEqual(self.sent(),[])

    async def test_explorer_selected_under_lnd_seeds_phoenix_without_another_activation(self):
        client=await self.phoenix('0.9.3')
        self.cfg['lightning_backend']['active']=backends.LND_ID
        await self.service.configure_explorer(backends.LND_ID,True,'http://mempool.local/')
        self.assertEqual(self.service.deposits.addresses(await self.service.context(INSTANCE['id'],active=False)),[])
        restarted=wallet.WalletService(app_module)
        ctx=await restarted.context(INSTANCE['id'],active=False)
        await restarted.ensure_explorer(ctx)
        self.assertTrue(restarted.deposits.snapshot(ctx)['enabled'])
        self.assertEqual(restarted.deposits.snapshot(ctx)['source'],'http://mempool.local/')
        self.assertEqual(restarted.deposits.addresses(ctx)[0]['address'],ADDRESS)
        client.send_to_address.assert_not_awaited()

    async def test_fee_api_follows_saved_source_and_opt_out_even_with_stale_browser_payload(self):
        client=self.original_factory(transport=httpx.ASGITransport(app=app_module.app),base_url='http://testserver')
        self.addAsyncCleanup(client.aclose);client.cookies.set('csrf_token','fixture-token')
        payload={'backend_id':backends.LND_ID,'enabled':True,'explorer_url':'http://private.local/'}
        headers={'X-CSRF-Token':'fixture-token'}
        with patch.object(app_module,'require_pay_auth'),patch.object(wallet_fees.FeeCache,'get',new_callable=AsyncMock,return_value={'rates':{}}) as get:
            saved=await client.post('/api/wallet/explorer',json=payload,headers=headers)
            self.assertEqual(saved.status_code,200,saved.text)
            self.assertTrue(saved.headers['cache-control'].startswith('no-store'))
            stale={'backend_id':backends.LND_ID,'explorer_url':'https://mempool.space/'}
            fee=await client.post('/api/wallet/fees',json=stale,headers=headers)
            self.assertEqual(fee.status_code,200,fee.text)
            get.assert_awaited_once_with('mainnet','http://private.local/',refresh=False)
            payload['enabled']=False
            self.assertEqual((await client.post('/api/wallet/explorer',json=payload,headers=headers)).status_code,200)
            get.reset_mock()
            fee=await client.post('/api/wallet/fees',json=stale,headers=headers)
            self.assertEqual(fee.status_code,409)
            self.assertEqual(fee.json()['detail']['code'],'wallet.explorer_disabled')
            get.assert_not_awaited()

    async def test_activity_refresh_query_reaches_the_deposit_watcher(self):
        await self.phoenix('0.9.3')
        with patch.object(self.service.deposits,'sync',return_value={'items':[],'enabled':False}) as sync:
            await self.service.activity(INSTANCE['id'],refresh=True)
            self.assertTrue(sync.await_args.kwargs['refresh'])
        client=self.original_factory(transport=httpx.ASGITransport(app=app_module.app),base_url='http://testserver')
        self.addAsyncCleanup(client.aclose)
        with patch.object(app_module,'require_pay_auth'),patch.object(wallet.WalletService,'activity',new_callable=AsyncMock,return_value={'items':[]}) as activity:
            result=await client.get('/api/wallet/activity',params={'backend_id':INSTANCE['id'],'refresh':'true'})
            self.assertEqual(result.status_code,200,result.text)
            activity.assert_awaited_once_with(INSTANCE['id'],50,refresh=True)
            activity.reset_mock()
            focused='ab'*32
            result=await client.get('/api/wallet/activity',params={
                'backend_id':INSTANCE['id'],'focus_txid':focused,
            })
            self.assertEqual(result.status_code,200,result.text)
            activity.assert_awaited_once_with(
                INSTANCE['id'],50,refresh=False,focus_txid=focused,
            )
            self.assertEqual((await client.get('/api/wallet/activity',params={
                'backend_id':INSTANCE['id'],'focus_txid':'AB'*32,
            })).status_code,422)

    async def test_deposit_background_worker_keeps_the_phoenix_wallet_binding_when_lnd_is_active(self):
        await self.phoenix()
        await self.service.configure_watch(INSTANCE['id'],True,'http://mempool.local/')
        self.cfg['lightning_backend']['active']=backends.LND_ID
        called=asyncio.Event()
        async def synced(ctx, *, refresh=False):
            self.assertEqual(ctx['backend_id'],INSTANCE['id'])
            self.assertIsNotNone(ctx['client'])
            called.set()
            return {'items':[]}
        with patch.object(self.service.deposits,'sync',side_effect=synced):
            task=asyncio.create_task(self.service.watch_loop())
            try:
                await asyncio.wait_for(called.wait(),1)
            finally:
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task

    async def test_phoenix_supported_version_and_full_password(self):
        client=await self.phoenix('0.8.4')
        with self.assertRaises(HTTPException) as error: await self.service.receive(INSTANCE['id'])
        self.assertEqual(error.exception.detail['code'],'wallet.version_unsupported')
        client.get_info.return_value['version']='0.9.0'
        client.probe_onchain_send.side_effect=http_error(401)
        with self.assertRaises(HTTPException) as error: await self.service.prepare(self.request(backend_id=INSTANCE['id'],utxos=None))
        self.assertEqual(error.exception.detail['code'],'wallet.send_permission');client.send_to_address.assert_not_awaited()

    async def test_phoenix_splice_out_exact_fields_and_status(self):
        client=await self.phoenix()
        prepared=await self.service.prepare(self.request(backend_id=INSTANCE['id'],utxos=None))
        self.assertIsNone(prepared['fee_sat']);self.assertFalse(prepared['fee_estimate_available'])
        result=await self.service.confirm(prepared['token'],INSTANCE['id'])
        self.assertEqual(result['txid'],'34'*32)
        client.send_to_address.assert_awaited_once_with(ADDRESS,10000,2)
        client.list_outgoing.return_value=[{'txId':'34'*32,'subType':'splice_out','sent':10000,'fees':2000,'completedAt':1700000000000,'createdAt':1699999000000}]
        result=await self.service.confirm(prepared['token'],INSTANCE['id'])
        # Phoenixd completedAt is lockedAt and can precede the first block.
        self.assertEqual(result['confirmation_status'],'unknown');client.send_to_address.assert_awaited_once()
        self.assertEqual((result['fee_sat'],result['total_sat']),(2,10000))

    async def test_accepted_phoenix_withdrawal_survives_missing_history_and_restart(self):
        client=await self.phoenix()
        prepared=await self.service.prepare(self.request(backend_id=INSTANCE['id'],utxos=None))
        await self.service.confirm(prepared['token'],INSTANCE['id'])
        self.service=wallet.WalletService(app_module)
        result=await self.service.activity(INSTANCE['id'])
        self.assertEqual(len(result['items']),1)
        tx=result['items'][0]
        self.assertEqual((tx['txid'],tx['kind'],tx['amount_sat'],tx['fee_sat']),('34'*32,'splice_out',10000,None))
        self.assertEqual((tx['status'],tx['confirmations'],tx['amount_basis']),('broadcast',None,'recipient'))
        self.assertEqual(tx['outputs'][0]['address'],ADDRESS)
        self.assertIsNone(tx['outputs'][0]['is_ours'])
        client.list_outgoing.side_effect=httpx.ReadTimeout('history unavailable')
        result=await self.service.activity(INSTANCE['id'],refresh=True)
        self.assertTrue(result['native_history_error']);self.assertEqual(len(result['items']),1)
        await self.service.status(prepared['token'],INSTANCE['id'])
        client.send_to_address.assert_awaited_once()

    async def test_native_phoenix_history_enriches_but_does_not_duplicate_submission(self):
        client=await self.phoenix()
        prepared=await self.service.prepare(self.request(backend_id=INSTANCE['id'],utxos=None))
        await self.service.confirm(prepared['token'],INSTANCE['id'])
        client.list_outgoing.return_value=[{'txId':'34'*32,'subType':'splice_out','sent':10143,'fees':143000,
            'completedAt':1700000000000,'createdAt':1699999000000}]
        result=await self.service.activity(INSTANCE['id'])
        self.assertEqual(len(result['items']),1)
        tx=result['items'][0]
        self.assertEqual((tx['amount_sat'],tx['fee_sat'],tx['recipient_amount_sat']),(10143,143,10000))
        self.assertNotIn('amount_basis',tx)
        self.service.deposits.outgoing_status=AsyncMock(return_value={'34'*32:{'status':'confirmed','confirmations':2}})
        result=await self.service.status(prepared['token'],INSTANCE['id'])
        self.assertEqual((result['confirmation_status'],result['confirmations'],result['total_sat']),('confirmed',2,10143))
        client.send_to_address.assert_awaited_once()

    async def test_focused_phoenix_activity_includes_an_older_splice(self):
        client=await self.phoenix()
        rows=[{
            'paymentId':str(number),
            'txId':f'{number + 1:064x}',
            'subType':'splice_out',
            'sent':10000 + number,
            'fees':1000,
            'createdAt':(1000 - number) * 1000,
        } for number in range(201)]
        async def list_outgoing(*,limit,offset,from_ms):
            return rows[offset:offset+limit] if from_ms is None else []
        client.list_outgoing.side_effect=list_outgoing
        old_txid=rows[-1]['txId']
        self.service.deposits.outgoing_status=AsyncMock(return_value={})

        result=await self.service.activity(
            INSTANCE['id'],limit=50,focus_txid=old_txid,
        )

        self.assertEqual(len(result['items']),51)
        self.assertEqual(result['items'][-1]['txid'],old_txid)
        self.assertEqual(len({item['txid'] for item in result['items']}),51)
        status_call=self.service.deposits.outgoing_status.await_args
        self.assertEqual(status_call.kwargs['priority'],old_txid)
        self.assertEqual(status_call.args[1][0],old_txid)
        self.assertEqual(len(status_call.args[1]),200)

        unknown='fe'*32
        result=await self.service.activity(INSTANCE['id'],limit=50,focus_txid=unknown)
        self.assertEqual(len(result['items']),50)
        self.assertIsNone(self.service.deposits.outgoing_status.await_args.kwargs['priority'])

    async def test_phoenix_history_pages_past_old_lightning_payments_and_refreshes_incrementally(self):
        client=await self.phoenix()
        withdrawal={'paymentId':'withdrawal','txId':'56'*32,'subType':'splice_out','sent':10283,'fees':283000,
            'createdAt':int(time.time()*1000),'completedAt':int(time.time()*1000)}
        async def history(*,limit,offset,from_ms):
            self.assertEqual(limit,200)
            if from_ms is not None:
                return []
            return [{'paymentId':str(i),'subType':'lightning','paymentHash':'11'*32,'preimage':'private'} for i in range(200)] if offset==0 else [withdrawal]
        client.list_outgoing.side_effect=history
        result=await self.service.activity(INSTANCE['id'])
        self.assertEqual(len(result['items']),1)
        self.assertEqual((result['items'][0]['txid'],result['items'][0]['amount_sat']),('56'*32,10283))
        self.assertEqual([call.kwargs['offset'] for call in client.list_outgoing.await_args_list],[0,0,200])
        self.assertNotIn('private',str(self.service.phoenix_history_cache))
        client.list_outgoing.reset_mock()
        client.list_outgoing.side_effect=None;client.list_outgoing.return_value=[]
        result=await self.service.activity(INSTANCE['id'],refresh=True)
        self.assertEqual(len(result['items']),1,'historical withdrawals are retained while only recent rows are refreshed')
        client.list_outgoing.assert_awaited_once()
        self.assertIsNotNone(client.list_outgoing.call_args.kwargs['from_ms'])

    async def test_phoenix_local_withdrawals_remain_bound_to_wallet_identity(self):
        client=await self.phoenix()
        prepared=await self.service.prepare(self.request(backend_id=INSTANCE['id'],utxos=None))
        await self.service.confirm(prepared['token'],INSTANCE['id'])
        self.cfg['lightning_backend']['phoenixd']['revision']='different'
        self.assertEqual((await self.service.activity(INSTANCE['id']))['items'],[])

    async def test_phoenix_timeout_does_not_guess_transaction_by_amount(self):
        client=await self.phoenix()
        prepared=await self.service.prepare(self.request(backend_id=INSTANCE['id'],utxos=None))
        client.send_to_address.side_effect=httpx.ReadTimeout('timeout')
        client.list_outgoing.return_value=[{'txId':'56'*32,'subType':'splice_out','sent':10000,'fees':2000,'createdAt':int(time.time()*1000)}]
        result=await self.service.confirm(prepared['token'],INSTANCE['id'])
        self.assertEqual(result['status'],'unknown');self.assertIsNone(result['txid'])
        await self.service.confirm(prepared['token'],INSTANCE['id']);client.send_to_address.assert_awaited_once()

    async def test_notification_details_and_feed_are_authenticated_read_only_and_wallet_bound(self):
        routes_service=app_module.app.state.wallet_service
        ctx=await self.service.context('lnd-default')
        store=routes_service.notifications
        store.observe(ctx,[])
        tx={'txid':'ab'*32,'direction':'incoming','kind':'onchain','amount_sat':1000,'status':'pending','timestamp':int(time.time())}
        store.observe(ctx,[tx]);event=store.feed(0,lambda _:True)['items'][0]
        client=self.original_factory(transport=httpx.ASGITransport(app=app_module.app),base_url='http://testserver')
        self.addAsyncCleanup(client.aclose)
        with patch.object(app_module,'_is_pay_ui_configured',return_value=True),patch.object(app_module,'_is_pay_session_valid',return_value=False):
            for path in ('notifications','notifications/'+event['id']):
                self.assertEqual((await client.get('/api/wallet/'+path)).status_code,401)
        with patch.object(app_module,'require_pay_auth'),patch.object(routes_service,'activity',new_callable=AsyncMock) as activity:
            activity.return_value={'network':'mainnet','items':[tx]}
            baseline=await client.get('/api/wallet/notifications')
            self.assertEqual(baseline.json()['items'],[])
            feed=await client.get('/api/wallet/notifications?after=0')
            self.assertEqual(feed.json()['items'][0]['id'],event['id'])
            self.assertTrue(feed.headers['cache-control'].startswith('no-store'))
            self.assertEqual((await client.get('/api/wallet/notifications?after=-1')).status_code,422)
            snapshot=await client.get(
                '/api/wallet/notifications/'+event['id'],
                params={'snapshot':True}
            )
            self.assertEqual(snapshot.status_code,200)
            self.assertEqual(snapshot.json()['items'][0]['txid'],tx['txid'])
            self.assertTrue(snapshot.json()['items'][0]['status_stale'])
            self.assertTrue(snapshot.headers['cache-control'].startswith('no-store'))
            activity.assert_not_awaited()

            detail=await client.get('/api/wallet/notifications/'+event['id'])
            self.assertEqual(detail.json()['items'][0]['txid'],tx['txid'])
            self.assertTrue(detail.headers['cache-control'].startswith('no-store'))
            self.assertFalse(self.sent())
            self.info['identity_pubkey']='03'+'11'*32
            self.assertEqual((await client.get('/api/wallet/notifications/'+event['id'])).status_code,409)
            invalid_snapshot=await client.get(
                '/api/wallet/notifications/'+event['id'],
                params={'snapshot':True}
            )
            self.assertEqual(invalid_snapshot.status_code,409)
            activity.assert_awaited_once()

    async def test_notification_queue_failure_does_not_change_or_repeat_a_payment(self):
        prepared=await self.service.prepare(self.request())
        with patch.object(wallet.companion_push,'queue_onchain_event',side_effect=OSError('fixture outbox unavailable')):
            result=await self.service.confirm(prepared['token'],'lnd-default')
            self.assertEqual(result['status'],'broadcast')
            self.assertTrue(self.service.notifications.pending_push())
            again=await self.service.confirm(prepared['token'],'lnd-default')
            self.assertEqual(again['txid'],result['txid'])
            self.assertEqual(len(self.sent()),1)
        self.service.flush_notifications()
        self.assertEqual(self.service.notifications.pending_push(),[])

    async def test_onchain_csv_export_is_private_complete_and_wallet_bound(self):
        import csv
        import io

        client = self.original_factory(
            transport=httpx.ASGITransport(app=app_module.app),
            base_url='http://testserver',
        )
        self.addAsyncCleanup(client.aclose)

        path = '/api/wallet/activity/export.csv'
        routes_service = app_module.app.state.wallet_service
        stamp = 1767225600

        items = [{
            'txid': f'{number:064x}',
            'timestamp': stamp + number,
            'direction': 'outgoing',
            'kind': 'onchain',
            'status': 'confirmed',
            'amount_sat': 1000,
            'fee_sat': None,
            'confirmations': 1,
            'source': '  =1+2',
            'outputs': [],
        } for number in range(205)]

        items.append({
            **items[0],
            'txid': 'f' * 64,
            'timestamp': None,
        })

        result = {
            'backend_id': INSTANCE['id'],
            'network': 'mainnet',
            'items': items,
            'incoming_detail_available': False,
            'native_history_error': False,
            'watch': None,
        }

        with patch.object(
            app_module, '_is_pay_ui_configured', return_value=True
        ), patch.object(
            app_module, '_is_pay_session_valid', return_value=False
        ):
            denied = await client.get(
                path, params={'backend_id': INSTANCE['id']}
            )
            self.assertEqual(denied.status_code, 401)

        with patch.object(
            app_module, 'require_pay_auth'
        ), patch.object(
            routes_service, 'activity',
            new_callable=AsyncMock, return_value=result,
        ) as activity, patch.object(
            routes_service.rates, 'get', new_callable=AsyncMock, return_value=None,
        ):
            full = await client.get(
                path, params={'backend_id': INSTANCE['id']}
            )

            filtered = await client.get(path, params={
                'backend_id': INSTANCE['id'],
                'since': stamp + 10,
                'before': stamp + 20,
            })

            invalid = await client.get(path, params={
                'backend_id': INSTANCE['id'],
                'since': stamp + 20,
                'before': stamp + 10,
            })

            wrong_wallet = await client.get(
                path, params={'backend_id': 'lnd-default'}
            )

            self.assertEqual(invalid.status_code, 422)
            self.assertEqual(wrong_wallet.status_code, 409)

            self.assertEqual(
                activity.await_args_list[0].args,
                (INSTANCE['id'],)
            )
            self.assertEqual(
                activity.await_args_list[0].kwargs,
                {'limit': None}
            )

        self.assertEqual(full.status_code, 200, full.text)
        self.assertEqual(filtered.status_code, 200, filtered.text)
        self.assertIn('no-store', full.headers['cache-control'])
        self.assertIn('attachment', full.headers['content-disposition'])
        self.assertEqual(full.headers['X-Wallet-History-Partial'], '1')
        self.assertEqual(
            filtered.headers['X-Wallet-History-Unknown-Dates'], '1'
        )

        def read(response):
            return list(csv.DictReader(io.StringIO(
                response.content.decode('utf-8-sig')
            )))

        rows = read(full)
        self.assertEqual(len(rows), 206)
        self.assertEqual(len(read(filtered)), 10)
        self.assertTrue(all(
            row['backend_id'] == INSTANCE['id'] for row in rows
        ))
        self.assertEqual(rows[0]['fee_sat'], '')
        self.assertEqual(rows[0]['source'], "'  =1+2")
        self.assertEqual(rows[-1]['timestamp_utc'], '')
        self.assertFalse(self.sent())

    async def test_acceleration_fees_do_not_relax_payment_fee_scope(self):
        self.cfg['lightning_backend']['active'] = INSTANCE['id']
        client = self.original_factory(
            transport=httpx.ASGITransport(app=app_module.app),
            base_url='http://testserver',
        )
        self.addAsyncCleanup(client.aclose)

        payload = {
            'backend_id': 'lnd-default',
            'explorer_url': 'http://private.fixture/',
            'refresh': True,
        }

        routes_service = app_module.app.state.wallet_service
        path = '/api/wallet/acceleration/fees'

        with patch.object(
            app_module, '_is_pay_ui_configured', return_value=True
        ), patch.object(
            app_module, '_is_pay_session_valid', return_value=False
        ):
            self.assertEqual(
                (await client.post(path, json=payload)).status_code,
                401
            )

        with patch.object(
            app_module, 'require_pay_auth'
        ), patch.object(
            routes_service.fees, 'get',
            new_callable=AsyncMock, return_value={'rates': {}},
        ) as fees:
            denied = await client.post(path, json=payload)
            self.assertEqual(denied.status_code, 403)

            client.cookies.set('csrf_token', 'fixture')
            headers = {'X-CSRF-Token': 'fixture'}

            ordinary = await client.post(
                '/api/wallet/fees', json=payload, headers=headers
            )
            self.assertEqual(ordinary.status_code, 409)
            fees.assert_not_awaited()

            acceleration = await client.post(
                path, json=payload, headers=headers
            )
            self.assertEqual(
                acceleration.status_code, 200, acceleration.text
            )
            self.assertEqual(
                acceleration.json()['backend_id'], 'lnd-default'
            )
            self.assertEqual(acceleration.json()['network'], 'mainnet')
            fees.assert_awaited_once()

        self.assertEqual(
            self.cfg['lightning_backend']['active'], INSTANCE['id']
        )
        self.assertFalse(self.sent())

    async def test_api_auth_csrf_no_store_and_forbidden_override(self):
        client=self.original_factory(transport=httpx.ASGITransport(app=app_module.app),base_url='http://testserver')
        self.addAsyncCleanup(client.aclose)
        with patch.object(app_module,'_is_pay_ui_configured',return_value=True), patch.object(app_module,'_is_pay_session_valid',return_value=False):
            for path in ('overview?backend_id=lnd-default','utxos?backend_id=lnd-default','activity?backend_id=lnd-default','intents?backend_id=lnd-default','rate?currency=eur','fiat-history?currency=eur','currencies'):
                self.assertEqual((await client.get('/api/wallet/'+path)).status_code,401,path)
            self.assertEqual((await client.post('/api/wallet/receive',json={'backend_id':'lnd-default'})).status_code,401)
            self.assertEqual((await client.post('/api/wallet/fees',json={'backend_id':'lnd-default'})).status_code,401)
        with patch.object(app_module,'require_pay_auth'):
            overview=await client.get('/api/wallet/overview?backend_id=lnd-default')
            self.assertEqual(overview.status_code,200)
            self.assertTrue(overview.headers['cache-control'].startswith('no-store'))
            self.assertEqual((await client.post('/api/wallet/receive',json={'backend_id':'lnd-default'})).status_code,403)
            self.assertEqual((await client.post('/api/wallet/fees',json={'backend_id':'lnd-default'})).status_code,403)
            client.cookies.set('csrf_token','fixture-token')
            headers={'X-CSRF-Token':'fixture-token'}
            prepared=await client.post('/api/wallet/prepare',json=self.request().model_dump(),headers=headers)
            self.assertEqual(prepared.status_code,200,prepared.text)
            result=prepared.json()
            tampered=await client.post('/api/wallet/confirm',json={'backend_id':'lnd-default','token':result['token'],'amount_sat':1},headers=headers)
            self.assertEqual(tampered.status_code,422)
            confirmed=await client.post('/api/wallet/confirm',json={'backend_id':'lnd-default','token':result['token']},headers=headers)
            self.assertEqual(confirmed.status_code,200,confirmed.text)
            self.assertEqual(confirmed.json()['amount_sat'],10000)
            self.assertTrue(confirmed.headers['cache-control'].startswith('no-store'))
            self.assertEqual(len(self.sent()),1)

    async def test_fee_api_uses_authenticated_network_and_private_source(self):
        client=self.original_factory(transport=httpx.ASGITransport(app=app_module.app),base_url='http://testserver')
        self.addAsyncCleanup(client.aclose);client.cookies.set('csrf_token','fixture-token')
        payload={'backend_id':'lnd-default','explorer_url':'http://mempool.local/de/','refresh':True}
        headers={'X-CSRF-Token':'fixture-token'}
        quote={'source':'http://mempool.local/api/v1/fees/recommended','fetched_at':1000,'rates':{'medium':{'rate':'3','fee_rate':3}}}
        with patch.object(app_module,'require_pay_auth'),patch.object(wallet_fees.FeeCache,'get',AsyncMock(return_value=quote)) as get:
            result=await client.post('/api/wallet/fees',json=payload,headers=headers)
            self.assertEqual(result.status_code,200,result.text)
            self.assertEqual(result.json()['network'],'mainnet');self.assertEqual(result.json()['backend_id'],'lnd-default')
            self.assertEqual(result.json()['source'],quote['source']);self.assertTrue(result.headers['cache-control'].startswith('no-store'))
            get.assert_awaited_once_with('mainnet','http://mempool.local/de/',refresh=True)
            get.side_effect=ValueError('bad source')
            bad=await client.post('/api/wallet/fees',json=payload,headers=headers)
            self.assertEqual(bad.status_code,400);self.assertEqual(bad.json()['detail']['code'],'wallet.fee_source_invalid')
            get.side_effect=httpx.ConnectError('offline')
            failed=await client.post('/api/wallet/fees',json=payload,headers=headers)
            self.assertEqual(failed.status_code,502);self.assertEqual(failed.json()['detail']['code'],'wallet.fee_suggestions_unavailable')

    async def test_utxo_permission_failure_has_specific_feedback(self):
        client=self.original_factory(transport=httpx.ASGITransport(app=app_module.app),base_url='http://testserver')
        self.addAsyncCleanup(client.aclose)
        with patch.object(app_module,'require_pay_auth'),patch.object(wallet.WalletService,'utxos',AsyncMock(side_effect=http_error(403))):
            result=await client.get('/api/wallet/utxos?backend_id=lnd-default')
            self.assertEqual(result.status_code,502)
            self.assertEqual(result.json()['detail']['code'],'wallet.utxo_permission')

    async def test_rate_api_validates_selection_and_keeps_actual_source(self):
        client=self.original_factory(transport=httpx.ASGITransport(app=app_module.app),base_url='http://testserver')
        self.addAsyncCleanup(client.aclose)
        quote={'currency':'eur','day':'current','rate':'52000','source':'Coinbase','provider':'coinbase','requested_provider':'kraken','fallback':True}
        with patch.object(app_module,'require_pay_auth'), patch.object(wallet_rates.RateCache,'get',AsyncMock(return_value=quote)) as get:
            result=await client.get('/api/wallet/rate?currency=eur&provider=kraken')
            self.assertEqual(result.status_code,200)
            self.assertEqual(result.json()['source'],'Coinbase')
            self.assertTrue(result.headers['cache-control'].startswith('no-store'))
            get.assert_awaited_once_with('eur',provider='kraken',fallback=True)
            self.assertEqual((await client.get('/api/wallet/rate?currency=eur&provider=https://other.example')).status_code,422)


class WalletRateTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temp=self.enterContext(tempfile.TemporaryDirectory());self.path=Path(temp)/'rates.db'
        def conn():
            result=sqlite3.connect(self.path);result.row_factory=sqlite3.Row;return result
        self.conn=conn
        with conn() as connection: wallet_rates.init_db(connection)
        self.cache=wallet_rates.RateCache(conn)
        # These contracts exercise legacy daily/spot providers. Intraday response
        # parsing, selection and real request budgets have their own WP1 suite.
        self.enterContext(patch('backend.wallet_fiat_history.HistoricalRates.window', new_callable=AsyncMock))

    async def test_current_and_historical_prices_are_separate_and_cache_by_currency_day(self):
        fetch=AsyncMock(side_effect=lambda path,params: {'bitcoin':{'eur':60000}} if path=='simple/price' else {'market_data':{'current_price':{'eur':30000,'usd':40000}}})
        self.enterContext(patch.object(self.cache,'fetch',fetch))
        self.assertEqual((await self.cache.get('eur'))['rate'],'60000')
        items=await self.cache.annotate([{'amount_sat':100000000,'status':'settled','created_at':'2024-01-01T23:45:00-02:00'}],'eur')
        self.assertEqual(items[0]['fiat']['day'],'2024-01-02');self.assertEqual(items[0]['fiat']['value'],'30000.00000000')
        self.assertEqual((await self.cache.get('usd','2024-01-02'))['rate'],'40000')
        await self.cache.get('eur','2024-01-02');self.assertEqual(fetch.await_count,2)

    async def test_missing_history_never_uses_current_rate_and_retains_sats(self):
        self.enterContext(patch.object(self.cache,'fetch',AsyncMock(return_value={})))
        items=await self.cache.annotate([{'amount_sat':21,'status':'settled','created_at':'1700000000'}],'eur')
        self.assertEqual(items[0]['amount_sat'],21);self.assertIsNone(items[0]['fiat']['value'])
        self.assertIsNone(await self.cache.get('eur','2023-11-14'))

    async def test_failed_or_pending_payment_has_no_historical_valuation(self):
        fetch=AsyncMock();self.enterContext(patch.object(self.cache,'fetch',fetch))
        items=await self.cache.annotate([{'amount_sat':21,'status':'failed','created_at':'1700000000'}],'eur')
        self.assertIsNone(items[0]['fiat']['value']);fetch.assert_not_awaited()

    async def test_currencies_provider_intersection_excludes_crypto(self):
        fetch=AsyncMock(return_value=['eur','usd','chf','btc','sats','xau','pln']);self.enterContext(patch.object(self.cache,'fetch',fetch))
        self.assertEqual(await self.cache.currencies(),['chf','eur','pln','usd'])
        await self.cache.currencies();fetch.assert_awaited_once()

    async def test_rate_failure_is_negative_cached_and_shared_backoff(self):
        fetch=AsyncMock(side_effect=httpx.ReadTimeout('rate provider offline'));self.enterContext(patch.object(self.cache,'fetch',fetch))
        self.assertIsNone(await self.cache.get('eur','2024-01-01'))
        self.assertIsNone(await self.cache.get('eur','2024-01-01'))
        self.assertIsNone(await self.cache.get('usd','2024-01-02'));fetch.assert_awaited_once()

    async def test_provider_quotes_have_separate_caches_and_survive_restart(self):
        async def prices(provider,currency,day):
            return {currency:{'kraken':'51000','coinbase':'52000','coingecko':'53000'}[provider]},'spot'
        fetch=AsyncMock(side_effect=prices)
        self.enterContext(patch.object(self.cache,'prices',fetch))
        for provider,expected in [('kraken','51000'),('coinbase','52000'),('coingecko','53000')]:
            quote=await self.cache.get('eur',provider=provider)
            self.assertEqual(quote['rate'],expected);self.assertEqual(quote['provider'],provider)
        restarted=wallet_rates.RateCache(self.conn)
        self.assertEqual((await restarted.get('eur',provider='kraken'))['rate'],'51000')
        self.assertEqual(fetch.await_count,3)

    async def test_kraken_outage_falls_back_and_recovers_without_mixing_sources(self):
        calls=[]
        healthy=False
        def respond(request):
            calls.append(request)
            self.assertNotIn('authorization',request.headers)
            if request.url.host=='api.kraken.com':
                self.assertEqual(request.url.params['pair'],'XBTEUR')
                return httpx.Response(200,json={'error':[],'result':{'XXBTZEUR':{'c':['51000','1']}}} if healthy else {'error':['EAPI:Rate limit exceeded']})
            self.assertEqual(request.url.host,'api.exchange.coinbase.com')
            self.assertEqual(request.url.path,'/products/BTC-EUR/ticker')
            return httpx.Response(200,json={'price':'52000'})
        factory=httpx.AsyncClient
        self.enterContext(patch('backend.wallet_rates.httpx.AsyncClient',side_effect=lambda **kw:factory(transport=httpx.MockTransport(respond),**kw)))
        quote=await self.cache.get('eur',provider='kraken',fallback=True)
        self.assertEqual((quote['source'],quote['requested_provider'],quote['fallback']),('Coinbase','kraken',True))
        self.assertEqual((await self.cache.get('eur',provider='kraken',fallback=True))['source'],'Coinbase')
        self.assertEqual(len(calls),2,'failure and fallback are cached independently')
        healthy=True
        now=time.time()
        with patch('backend.wallet_rates.time.time',return_value=now+61):
            quote=await self.cache.get('eur',provider='kraken',fallback=True)
        self.assertEqual(quote['source'],'Kraken');self.assertFalse(quote['fallback'])
        self.assertEqual(len(calls),3)

    async def test_kraken_history_outside_window_uses_exact_coinbase_day(self):
        day='2024-01-01';stamp=1704067200;calls=[]
        def respond(request):
            calls.append(request)
            if request.url.host=='api.kraken.com':
                self.assertEqual(request.url.path,'/0/public/OHLC')
                self.assertEqual(request.url.params['interval'],'1440')
                return httpx.Response(200,json={'error':[],'result':{'XXBTZEUR':[[stamp+86400,'99000','99999','98000','99500','0','0',1]],'last':stamp+86400}})
            self.assertEqual(request.url.path,'/products/BTC-EUR/candles')
            self.assertEqual(request.url.params['granularity'],'86400')
            return httpx.Response(200,json=[[stamp+86400,1,2,99999,3,1],[stamp,29000,31000,30000,30500,1]])
        factory=httpx.AsyncClient
        self.enterContext(patch('backend.wallet_rates.httpx.AsyncClient',side_effect=lambda **kw:factory(transport=httpx.MockTransport(respond),**kw)))
        quote=await self.cache.get('eur',day,provider='kraken',fallback=True)
        self.assertEqual((quote['rate'],quote['day'],quote['source'],quote['basis']),('30000',day,'Coinbase','daily_open'))
        self.assertTrue(quote['fallback']);self.assertEqual(len(calls),2)

    async def test_kraken_daily_open_is_not_the_unfinished_daily_close(self):
        fetch=AsyncMock(return_value={'error':[],'result':{'XXBTZEUR':[
            [1704067200,'30000','32000','29000','31000','0','0',1]],'last':1704153600}})
        self.enterContext(patch.object(self.cache,'fetch_provider',fetch))
        quote=await self.cache.get('eur','2024-01-01',provider='kraken')
        self.assertEqual(quote['rate'],'30000');self.assertEqual(quote['basis'],'daily_open')

    async def test_all_providers_missing_preserves_exact_sats_and_no_current_substitute(self):
        fetch=AsyncMock(side_effect=httpx.ReadTimeout('all sources unavailable'))
        self.enterContext(patch.object(self.cache,'prices',fetch))
        items=await self.cache.annotate([{'amount_sat':38914,'status':'settled','created_at':'1704067200'}],
            'eur',provider='kraken',fallback=True)
        self.assertEqual(items[0]['amount_sat'],38914);self.assertIsNone(items[0]['fiat']['value'])
        self.assertEqual(fetch.await_count,3)
        self.assertTrue(all(call.args[2]=='2024-01-01' for call in fetch.await_args_list))

    async def test_legacy_cache_is_migrated_as_coingecko_without_relabelling(self):
        with self.conn() as conn:
            conn.execute('INSERT INTO wallet_rates VALUES (?,?,?,?)',('eur','current','47000',int(time.time())))
            wallet_rates.init_db(conn)
        fetch=AsyncMock(return_value=({'eur':'51000'},'spot'))
        self.enterContext(patch.object(self.cache,'prices',fetch))
        old=await self.cache.get('eur',provider='coingecko')
        self.assertEqual((old['source'],old['rate']),('CoinGecko','47000'));fetch.assert_not_awaited()
        new=await self.cache.get('eur',provider='kraken')
        self.assertEqual((new['source'],new['rate']),('Kraken','51000'));fetch.assert_awaited_once()

    async def test_invalid_rate_falls_back_to_valid_provider(self):
        for invalid in ('NaN','Infinity','-1','0'):
            with self.subTest(rate=invalid):
                with self.conn() as conn: conn.execute('DELETE FROM wallet_provider_rates')
                async def prices(provider,currency,day):
                    return {currency:invalid if provider=='kraken' else '52000'},'spot'
                with patch.object(self.cache,'prices',side_effect=prices):
                    quote=await self.cache.get('eur',provider='kraken',fallback=True)
                self.assertEqual(quote['provider'],'coinbase');self.assertEqual(quote['rate'],'52000')

    async def test_annotation_preserves_historical_provider_and_basis(self):
        with patch.object(self.cache,'prices',AsyncMock(return_value=({'eur':'35000'},'daily_open'))):
            items=await self.cache.annotate([{'amount_sat':38914,'status':'settled','created_at':'1704067200'}],
                'eur',provider='kraken',fallback=True)
        fiat=items[0]['fiat']
        self.assertEqual((fiat['value'],fiat['source'],fiat['basis']),('13.61990000','Kraken','daily_open'))

    async def test_unsupported_market_does_not_disable_other_currencies(self):
        async def fetch(provider,path,params=None):
            if params['pair']=='XBTPLN': return {'error':['EQuery:Unknown asset pair']}
            return {'error':[],'result':{'XXBTZEUR':{'c':['51000','1']}}}
        with patch.object(self.cache,'fetch_provider',side_effect=fetch):
            self.assertIsNone(await self.cache.get('pln',provider='kraken'))
            self.assertEqual((await self.cache.get('eur',provider='kraken'))['source'],'Kraken')


class BitcoinTargetTests(unittest.TestCase):
    def test_bip350_published_segwit_and_taproot_vectors(self):
        # bitcoin/bips bip-0350.mediawiki; expected scripts are independent vectors.
        vectors=[('bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0','mainnet',
                  '512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'),
                 ('tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7','testnet',
                  '00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262')]
        for address,network,script in vectors:
            self.assertEqual(bitcoin.address_script(address,network).hex(),script)
            self.assertEqual(bitcoin.address_script(address.upper(),network).hex(),script)
        for address in ('bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd',
                        'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh',
                        'bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v07qwwzcrf'):
            with self.assertRaises(ValueError): bitcoin.address_script(address,'mainnet')

    def test_bip21_exact_amount_network_and_required_parameters(self):
        self.assertEqual(bitcoin.payment_target('bitcoin:'+ADDRESS+'?amount=0.00000021&label=Test',None,'mainnet')[1],21)
        for uri,amount,network in [('bitcoin:'+ADDRESS+'?amount=0.000000211',None,'mainnet'),
            ('bitcoin:'+ADDRESS+'?amount=1e-8',None,'mainnet'),('bitcoin:'+ADDRESS+'?amount=0.1',21,'mainnet'),
            ('bitcoin:'+ADDRESS+'?req-unknown=1',21,'mainnet'),('bitcoin:'+ADDRESS+'?amount=1&amount=2',None,'mainnet'),
            (ADDRESS,21,'testnet'),(ADDRESS[:-1]+'X',21,'mainnet')]:
            with self.subTest(uri=uri):
                with self.assertRaises(ValueError): bitcoin.payment_target(uri,amount,network)

    def test_psbt_decoder_and_exact_fee(self):
        encoded,raw=funded_psbt([A],[20000],[(10000,bitcoin.address_script(ADDRESS,'mainnet')),(9750,b'\x00\x14'+b'\x23'*20)])
        tx=bitcoin.psbt(encoded)
        self.assertEqual(tx['fee_sat'],250);self.assertEqual(tx['inputs'][0]['outpoint'],A)
        self.assertEqual(tx['txid'],bitcoin.transaction(raw)['txid'])
        with self.assertRaises(ValueError): bitcoin.transaction(raw+b'\x00')


class PhoenixWalletTransportTests(unittest.IsolatedAsyncioTestCase):
    async def test_full_access_probe_and_plain_text_txid_form_encoding(self):
        from backend.phoenixd import PhoenixdClient
        seen=[]
        def respond(request):
            seen.append(request)
            return httpx.Response(200,text='Missing amountSat' if len(seen)==1 else '78'*32)
        factory=httpx.AsyncClient
        with patch('backend.phoenixd.httpx.AsyncClient',side_effect=lambda **kw: factory(transport=httpx.MockTransport(respond),**kw)):
            client=PhoenixdClient('http://phoenixd.fixture:9740','fixture-password')
            self.assertEqual(await client.probe_onchain_send(),'Missing amountSat')
            self.assertEqual(await client.send_to_address(ADDRESS,10000,3),'78'*32)
        self.assertEqual(seen[0].headers['content-type'],'application/x-www-form-urlencoded')
        self.assertEqual(seen[0].content,b'')
        from urllib.parse import parse_qs
        self.assertEqual(parse_qs(seen[1].content.decode()),{'address':[ADDRESS],'amountSat':['10000'],'feerateSatByte':['3']})
