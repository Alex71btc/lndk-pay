"""Deposit discovery is read-only, provider-bound and independent of balances."""
import asyncio
import copy
import json
import sqlite3
import ssl
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import Mock, patch

import httpx

from backend import bitcoin_wallet as bitcoin, wallet_explorer as explorer
from tests.certificate_fixtures import certificates

ADDRESS = '1BoatSLRHtKNngkdXEeobR76b53LETtpyT'
OTHER = '1BitcoinEaterAddressDontSendf59kuE'
TXID = 'ab'*32
CTX = {'backend_id':'phoenix-fixture','network':'mainnet','info':{'nodeId':'02'+'42'*32}}


def transaction(identifier=TXID, confirmed=False):
    status = {'confirmed':confirmed}
    if confirmed:
        status.update(block_height=100,block_hash='cd'*32,block_time=900)
    return {'txid':identifier,'fee':330,'status':status,'vin':[{'prevout':None}],
            'vout':[{'scriptpubkey':bitcoin.address_script(ADDRESS,'mainnet').hex(),'scriptpubkey_address':ADDRESS,'value':10000},
                    {'scriptpubkey':bitcoin.address_script(OTHER,'mainnet').hex(),'scriptpubkey_address':OTHER,'value':27372}]}


class ExplorerTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.clock = 1000
        self.enterContext(patch.object(explorer.time,'time',side_effect=lambda:self.clock))
        self.watch = explorer.DepositWatch(self.db)
        self.addAsyncCleanup(self.watch.close_live)
        with self.db() as conn:
            explorer.init_db(conn)
        self.requests = []
        self.feed = {ADDRESS:[transaction()],OTHER:[]}
        self.mempool_feed = {}
        self.utxos = {}
        self.pages = {}
        self.statuses = {TXID:transaction()['status']}
        self.spends = {}
        self.funding_transactions = {}
        self.tip = 100
        self.genesis = explorer.GENESIS['mainnet']
        self.genesis_peer = ('192.0.2.15',3006)
        self.provider_fail = False
        self.redirect = False
        factory = httpx.AsyncClient
        self.http_factory=self.enterContext(patch.object(explorer.httpx,'AsyncClient',side_effect=lambda **kw:
            factory(transport=httpx.MockTransport(self.respond),**kw)))

    @contextmanager
    def db(self):
        conn = sqlite3.connect(self.root/'watch.db')
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def respond(self, request):
        self.requests.append(request)
        if self.provider_fail:
            return httpx.Response(503)
        if self.redirect:
            return httpx.Response(302,headers={'Location':'https://mempool.space/api/address/'+ADDRESS+'/txs'})
        path = request.url.path.removeprefix('/mempool/api/')
        if path=='block-height/0':
            stream = Mock()
            stream.get_extra_info.return_value = self.genesis_peer
            return httpx.Response(200,text=self.genesis,extensions={'network_stream':stream})
        if path=='blocks/tip/height':
            return httpx.Response(200,text=str(self.tip))
        if path in self.pages:
            return httpx.Response(200,json=self.pages[path])
        if path.startswith('address/') and path.endswith('/txs/mempool'):
            value = self.mempool_feed.get(path.split('/')[1])
            return httpx.Response(200,json=value) if value is not None else httpx.Response(404)
        if path.startswith('address/') and path.endswith('/utxo'):
            value = self.utxos.get(path.split('/')[1])
            return httpx.Response(200,json=value) if value is not None else httpx.Response(404)
        if path.startswith('address/'):
            return httpx.Response(200,json=self.feed[path.split('/')[1]])
        if path.startswith('tx/'):
            if path.endswith('/outspends'):
                identifier = path.split('/')[1]
                count = max([index+1 for parent,index in self.spends if parent==identifier]+[2])
                return httpx.Response(200,json=[self.spends.get((identifier,index),{'spent':False}) for index in range(count)])
            if '/outspend/' in path:
                return httpx.Response(404)  # Mempool supports the plural transaction endpoint.
            if not path.endswith('/status'):
                value = self.funding_transactions.get(path.split('/')[1])
                return httpx.Response(200,json=value) if value else httpx.Response(404)
            value = self.statuses.get(path.split('/')[1])
            return httpx.Response(200,json=value) if value else httpx.Response(404)
        raise AssertionError(path)

    def enable(self):
        self.watch.remember(CTX,ADDRESS,index=1)
        return self.watch.configure(CTX,True,'http://mempool.local:3006/mempool/de/')

    async def test_withdrawal_status_uses_selected_source_cache_and_real_block_evidence(self):
        self.watch.set_preferences('mainnet',True,'http://private.local/mempool/')
        first=await self.watch.outgoing_status(CTX,[TXID])
        self.assertEqual(first[TXID],{'status':'pending','confirmations':0})
        self.assertEqual([r.url.path for r in self.requests],[
            '/mempool/api/block-height/0','/mempool/api/blocks/tip/height','/mempool/api/tx/'+TXID+'/status'])
        self.requests.clear()
        self.statuses[TXID]=transaction(confirmed=True)['status'];self.tip=102
        self.assertEqual((await self.watch.outgoing_status(CTX,[TXID]))[TXID]['status'],'pending')
        self.assertEqual(self.requests,[])
        checked=await self.watch.outgoing_status(CTX,[TXID],refresh=True)
        self.assertEqual(checked[TXID],{'status':'confirmed','confirmations':3,'block_time':900})
        self.watch.set_preferences('mainnet',False,'http://private.local/mempool/')
        self.requests.clear()
        self.assertEqual(await self.watch.outgoing_status(CTX,[TXID]),{})
        self.assertEqual(self.requests,[],'opting out also stops withdrawal status lookups')

    async def test_withdrawal_status_never_uses_another_provider_or_sends_ids_before_genesis(self):
        self.watch.set_preferences('mainnet',True,'http://private.local/mempool/')
        self.genesis='0'*64
        self.assertEqual(await self.watch.outgoing_status(CTX,[TXID]),{})
        self.assertEqual(len(self.requests),1)
        self.genesis=explorer.GENESIS['mainnet'];self.provider_fail=True;self.requests.clear()
        self.assertEqual(await self.watch.outgoing_status(CTX,[TXID]),{})
        self.assertTrue(all(r.url.host=='private.local' for r in self.requests))

    async def test_withdrawal_status_retains_known_older_results_with_a_stale_marker(self):
        self.watch.set_preferences('mainnet',True,'http://private.local/mempool/')
        identifiers=[f'{value:064x}' for value in range(1,7)]
        self.statuses.update({identifier:transaction(confirmed=True)['status'] for identifier in identifiers})
        self.assertEqual(len(await self.watch.outgoing_status(CTX,identifiers)),5)
        result=await self.watch.outgoing_status(CTX,identifiers)
        self.assertEqual(len(result),6,'the next bounded check finds the remaining transaction without hiding the first five')
        self.clock+=121;self.provider_fail=True
        result=await self.watch.outgoing_status(CTX,identifiers)
        self.assertEqual(len(result),6)
        self.assertTrue(all(item['status']=='confirmed' and item['status_stale'] for item in result.values()))

    async def test_selected_withdrawal_has_priority_in_a_bounded_forced_refresh(self):
        self.watch.set_preferences('mainnet',True,'http://private.local/mempool/')
        identifiers=[f'{value:064x}' for value in range(1,7)]
        self.statuses.update({identifier:{'confirmed':False} for identifier in identifiers})
        await self.watch.outgoing_status(CTX,identifiers)
        await self.watch.outgoing_status(CTX,identifiers)
        self.clock+=121;self.requests.clear()
        result=await self.watch.outgoing_status(CTX,identifiers,refresh=True,priority=identifiers[-1])
        checks=[request.url.path for request in self.requests if request.url.path.endswith('/status')]
        self.assertEqual(checks[0],'/mempool/api/tx/'+identifiers[-1]+'/status')
        self.assertLessEqual(len(checks),5,'the selected transaction stays inside the request budget')
        self.assertEqual(result[identifiers[-1]],{'status':'pending','confirmations':0})
        self.assertTrue(result[identifiers[-2]].get('status_stale'),'untouched history remains explicitly stale')

    async def test_preferences_initialize_from_private_legacy_source_and_preserve_opt_out(self):
        self.enable()
        self.watch.configure(CTX,False)
        preferences=self.watch.set_preferences('mainnet',True,None,initialize=True)
        self.assertFalse(preferences['enabled'])
        self.assertEqual(preferences['source'],'http://mempool.local:3006/mempool/')
        self.assertEqual(self.watch.set_preferences('mainnet',True,'https://mempool.space/',initialize=True),preferences)
        self.assertEqual(explorer.DepositWatch(self.db).preferences('mainnet'),preferences)
        self.assertEqual(self.requests,[])

    async def test_preferences_are_network_scoped_and_default_has_no_regtest_fallback(self):
        main=self.watch.set_preferences('mainnet',True,None,initialize=True)
        self.assertEqual(main['source'],'https://mempool.space/')
        self.assertTrue(main['enabled'])
        test=self.watch.set_preferences('testnet',True,'http://testnet.local/')
        self.assertEqual(test['source'],'http://testnet.local/')
        self.assertEqual(self.watch.preferences('mainnet'),main)
        self.assertFalse(self.watch.preferences('regtest')['enabled'])
        self.assertIsNone(self.watch.set_preferences('regtest',False,None)['source'])
        with self.assertRaises(ValueError):self.watch.set_preferences('regtest',True,None)
        with self.assertRaises(ValueError):self.watch.set_preferences('mainnet',False,'https://user:secret@example.com/')
        self.assertEqual(self.requests,[])

    async def test_global_source_change_invalidates_running_scan_and_disabling_keeps_history(self):
        self.enable()
        self.watch.set_preferences('mainnet',True,'http://mempool.local:3006/mempool/')
        generation=self.watch.settings(CTX)['generation']
        await self.watch.sync(CTX)
        self.assertEqual(len(self.watch.snapshot(CTX)['items']),1)
        self.watch.set_preferences('mainnet',False,'http://mempool.local:3006/mempool/')
        before=len(self.requests)
        await self.watch.sync(CTX,refresh=True)
        self.assertEqual(len(self.requests),before)
        self.assertEqual(len(self.watch.snapshot(CTX)['items']),1)
        self.assertTrue(self.watch.snapshot(CTX)['items'][0]['stale'])
        self.watch.set_preferences('mainnet',True,'http://different.local/')
        self.assertNotEqual(self.watch.settings(CTX)['generation'],generation)
        self.assertEqual(self.watch.snapshot(CTX)['items'],[],'a new provider never inherits old-provider history')

    async def live_socket(self):
        class Socket:
            def __init__(self):
                self.sent, self.closed, self.queue = [], False, asyncio.Queue()
            async def __aenter__(self): return self
            async def __aexit__(self,*args): self.closed = True
            async def send(self,value):
                data=json.loads(value)
                self.sent.append(data)
                if len(data.get('track-addresses',[]))>1:
                    await self.queue.put(json.dumps({'track-addresses-error':'too many addresses requested, maximum 1'}))
            async def recv(self): return await self.queue.get()
        socket = Socket()
        self.connect = self.enterContext(patch.object(explorer,'DirectConnect',return_value=socket))
        await self.watch.ensure_live(CTX,wait=True)
        return socket

    async def test_live_mempool_transaction_has_details_before_the_first_block(self):
        self.enable()
        self.feed[ADDRESS] = []  # Legacy HTTP history hasn't indexed the deposit.
        socket = await self.live_socket()
        self.assertEqual(socket.sent,[{'track-address':ADDRESS}])
        self.assertTrue(self.watch.snapshot(CTX)['live_connected'])
        self.assertEqual(self.connect.call_args.args[0],'ws://mempool.local:3006/mempool/api/v1/ws')
        await socket.queue.put(json.dumps({'multi-address-transactions':{ADDRESS:{'mempool':[transaction()],'confirmed':[],'removed':[]}}}))
        for _ in range(100):
            if self.watch.snapshot(CTX)['items']: break
            await asyncio.sleep(0)
        item = self.watch.snapshot(CTX)['items'][0]
        self.assertEqual((item['txid'],item['status'],item['confirmations']),(TXID,'pending',0))
        self.assertEqual((item['amount_sat'],item['sender_fee_sat']),(10000,330))
        self.assertEqual(item['outputs'][0]['address'],ADDRESS)
        self.assertTrue(self.requests[0].url.path.endswith('/block-height/0'))
        self.assertNotIn('authorization',self.requests[0].headers)

    async def test_live_tracking_requires_opt_in_and_correct_network(self):
        self.watch.remember(CTX,ADDRESS)
        with patch.object(explorer,'DirectConnect') as connect:
            await self.watch.ensure_live(CTX,wait=True)
            connect.assert_not_called()
            self.assertEqual(self.requests,[])
        self.enable()
        self.genesis = explorer.GENESIS['testnet']
        with patch.object(explorer,'DirectConnect') as connect:
            await self.watch.ensure_live(CTX,wait=True)
            connect.assert_not_called()
        self.assertEqual(len(self.requests),1)
        self.assertNotIn(ADDRESS,str(self.requests[0].url))

    async def test_live_tracking_stays_off_without_a_verified_http_peer(self):
        self.enable()
        self.genesis_peer = None
        with patch.object(explorer,'DirectConnect') as connect:
            await self.watch.ensure_live(CTX,wait=True)
            connect.assert_not_called()
        self.assertFalse(self.watch.snapshot(CTX)['live_connected'])

    async def test_live_subscription_includes_new_addresses_before_receive_returns(self):
        self.enable()
        socket = await self.live_socket()
        self.watch.remember(CTX,OTHER,index=2)
        await self.watch.ensure_live(CTX,wait=True,address=OTHER)
        self.assertEqual(socket.sent[-1],{'track-address':OTHER})
        self.assertEqual(self.watch.snapshot(CTX)['live_address'],OTHER)
        self.assertEqual(self.connect.call_count,1,'rotation updates the existing connection')

    async def test_mempool_default_one_address_limit_keeps_latest_native_address_live(self):
        self.enable()
        self.watch.remember(CTX,OTHER,index=2)
        socket=await self.live_socket()
        self.assertEqual(socket.sent,[{'track-address':OTHER}])
        self.assertTrue(self.watch.snapshot(CTX)['live_connected'])
        self.assertEqual(self.watch.snapshot(CTX)['live_address'],OTHER)
        self.assertIsNone(self.watch.snapshot(CTX)['live_error'])
        # Real Mempool serializes this field as JSON; the HTTP index can be empty.
        self.feed={ADDRESS:[],OTHER:[]}
        await socket.queue.put(json.dumps({'address-transactions':json.dumps([transaction()])}))
        for _ in range(100):
            if self.watch.snapshot(CTX)['items']:break
            await asyncio.sleep(0)
        self.assertEqual(self.watch.snapshot(CTX)['items'][0]['txid'],TXID)
        self.assertEqual(self.watch.snapshot(CTX)['items'][0]['confirmations'],0)
        self.assertEqual(self.connect.call_count,1,'saved addresses do not create a socket per address')

    async def test_receive_can_select_an_older_saved_address_on_the_same_live_connection(self):
        self.enable()
        self.watch.remember(CTX,OTHER,index=2)
        socket=await self.live_socket()
        await self.watch.ensure_live(CTX,wait=True,address=ADDRESS)
        await self.watch.ensure_live(CTX)
        self.assertEqual(socket.sent[-1],{'track-address':ADDRESS})
        self.assertEqual(self.watch.snapshot(CTX)['live_address'],ADDRESS)
        self.assertEqual(self.connect.call_count,1)

    async def test_live_failure_is_visible_without_switching_or_stopping_http(self):
        self.enable()
        with patch.object(explorer,'DirectConnect',side_effect=OSError('fixture unavailable')):
            await self.watch.ensure_live(CTX,wait=True)
        self.assertFalse(self.watch.snapshot(CTX)['live_connected'])
        self.assertEqual(self.watch.snapshot(CTX)['live_error'],'unavailable')
        self.watch.remember(CTX,OTHER,index=2)
        await self.watch.ensure_live(CTX,address=OTHER,wait=True)
        self.clock+=30
        socket=await self.live_socket()
        self.assertEqual(socket.sent,[{'track-address':OTHER}],'a receive-address change during reconnect cooldown must not be lost')
        await self.watch.sync(CTX)
        self.assertEqual(self.watch.snapshot(CTX)['items'][0]['txid'],TXID)
        self.assertTrue(all(request.url.host=='mempool.local' for request in self.requests))

    async def test_untrusted_https_certificate_is_identified_without_disabling_verification(self):
        self.enable()
        certificate=ssl.SSLCertVerificationError(1,'fixture certificate verification failed')
        error=httpx.ConnectError('fixture connection failed')
        error.__cause__=certificate
        with patch.object(self.watch,'get',side_effect=error):
            await self.watch.sync(CTX)
            self.assertEqual(self.watch.snapshot(CTX)['error'],'certificate')
            await self.watch.ensure_live(CTX,wait=True)
            self.assertEqual(self.watch.snapshot(CTX)['live_error'],'certificate')
        self.assertEqual(explorer.failure_code(httpx.ConnectError('unreachable')),'unavailable')
        self.assertEqual(self.requests,[])

    async def test_pending_txid_from_previous_provider_is_reverified_on_selected_private_source(self):
        self.enable()
        await self.watch.sync(CTX)
        self.watch.configure(CTX,True,'http://private.local/mempool/')
        self.feed[ADDRESS]=[]
        self.funding_transactions[TXID]=transaction()
        before=len(self.requests)
        self.assertEqual(self.watch.snapshot(CTX)['items'],[])
        await self.watch.sync(CTX)
        item=self.watch.snapshot(CTX)['items'][0]
        self.assertEqual((item['txid'],item['status'],item['confirmations']),(TXID,'pending',0))
        self.assertTrue(any(request.url.path=='/mempool/api/tx/'+TXID for request in self.requests[before:]))
        self.assertTrue(all(request.url.host=='private.local' for request in self.requests[before:]))

    async def test_cross_provider_hint_cannot_import_cached_status_or_a_foreign_output(self):
        self.enable()
        await self.watch.sync(CTX)
        self.watch.configure(CTX,True,'http://private.local/mempool/')
        self.feed[ADDRESS]=[]
        raw=transaction()
        raw['vout']=[raw['vout'][1]]
        self.funding_transactions[TXID]=raw
        await self.watch.sync(CTX)
        self.assertEqual(self.watch.snapshot(CTX)['items'],[])
        raw['vout']=[transaction()['vout'][0]]
        raw['txid']='ef'*32
        self.clock+=explorer.IDLE_TTL
        await self.watch.sync(CTX)
        self.assertEqual(self.watch.snapshot(CTX)['items'],[])

    async def test_live_pause_or_node_change_discards_late_messages(self):
        self.enable()
        socket = await self.live_socket()
        source = self.watch.settings(CTX)['source']
        message = json.dumps({'address-transactions':[transaction()]})
        self.watch.allowed = lambda ctx:False
        await self.watch.apply_live(CTX,source,message)
        self.assertEqual(self.watch.snapshot(CTX)['items'],[])
        await self.watch.ensure_live(CTX)
        self.assertTrue(socket.closed)
        self.assertEqual(self.watch.live,{})

    async def test_live_message_cannot_follow_a_changed_provider(self):
        self.enable()
        source = self.watch.settings(CTX)['source']
        self.watch.configure(CTX,True,'http://another.local/')
        await self.watch.apply_live(CTX,source,json.dumps({'address-transactions':[transaction()]}))
        self.assertEqual(self.watch.snapshot(CTX)['items'],[])
        self.assertEqual(self.requests,[])

    async def test_live_stream_validates_scripts_and_does_not_undo_confirmation(self):
        self.enable()
        source = self.watch.settings(CTX)['source']
        foreign = transaction()
        foreign['vout'][0]['scriptpubkey'] = '6a'
        await self.watch.apply_live(CTX,source,json.dumps({'address-transactions':[foreign]}))
        self.assertEqual(self.watch.snapshot(CTX)['items'],[])
        self.feed[ADDRESS] = [transaction(confirmed=True)]
        await self.watch.sync(CTX)
        await self.watch.apply_live(CTX,source,json.dumps({'address-transactions':[transaction()]}))
        self.assertEqual(self.watch.snapshot(CTX)['items'][0]['status'],'confirmed')

    async def test_live_confirmation_only_requests_a_blockchain_recheck(self):
        self.enable()
        await self.watch.sync(CTX)
        source = self.watch.settings(CTX)['source']
        await self.watch.apply_live(CTX,source,json.dumps({'multi-address-transactions':{
            ADDRESS:{'mempool':[],'confirmed':[transaction(confirmed=True)],'removed':[]}}}))
        self.assertEqual(self.watch.snapshot(CTX)['items'][0]['status'],'pending')
        self.assertEqual(self.watch.settings(CTX)['attempted_at'],0)
        self.assertEqual(self.watch.events(CTX),[])

    async def test_live_transport_does_not_follow_redirects(self):
        connect = explorer.DirectConnect('wss://mempool.local/api/v1/ws')
        with self.assertRaisesRegex(ValueError,'redirect'):
            connect.handle_redirect('wss://mempool.space/api/v1/ws')

    async def test_https_history_genesis_and_wss_share_the_scoped_verified_ca_context(self):
        self.enable()
        source='https://mempool.local:3006/mempool/'
        self.watch.configure(CTX,True,source)
        self.watch.tls.set('mainnet',source,certificates()['ca.crt'])
        context=self.watch.tls.context('mainnet',source)
        await self.watch.sync(CTX)
        self.assertIs(self.http_factory.call_args.kwargs['verify'],context)
        await self.live_socket()
        self.assertIs(self.http_factory.call_args.kwargs['verify'],context)
        self.assertIs(self.connect.call_args.kwargs['ssl'],context)
        self.assertEqual(self.connect.call_args.args[0],'wss://mempool.local:3006/mempool/api/v1/ws')
        self.assertEqual(self.connect.call_args.kwargs['host'],self.genesis_peer[0])
        self.assertEqual(self.connect.call_args.kwargs['server_hostname'],'mempool.local')
        self.assertEqual(context.verify_mode,ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        self.assertTrue(all(request.url.host=='mempool.local' for request in self.requests))

    async def test_no_wallet_data_is_sent_until_explicitly_enabled(self):
        self.watch.remember(CTX,ADDRESS,index=1)
        self.assertFalse((await self.watch.sync(CTX))['enabled'])
        self.assertEqual(self.requests,[])
        with self.assertRaises(ValueError):
            self.watch.configure(CTX,True,None)
        self.assertEqual(self.requests,[])

    async def test_deposit_checks_scripts_and_counts_only_watched_outputs(self):
        self.enable()
        result = await self.watch.sync(CTX)
        self.assertIsNone(result['error'])
        item = result['items'][0]
        self.assertEqual((item['amount_sat'],item['confirmations'],item['status']),(10000,0,'pending'))
        self.assertIsNone(item['fee_sat'])
        self.assertEqual(item['sender_fee_sat'],330)
        self.assertEqual(item['outputs'][0]['address'],ADDRESS)
        self.assertNotIn(OTHER,json.dumps(item))
        self.assertEqual(item['kind'],'swapin_deposit')
        self.assertEqual(item['source'],'explorer')
        for request in self.requests:
            self.assertEqual(request.method,'GET')
            self.assertEqual(request.url.host,'mempool.local')
            self.assertFalse(request.content)
            self.assertNotIn('authorization',request.headers)
            self.assertNotIn('cookie',request.headers)
        self.assertTrue(self.requests[0].url.path.endswith('/block-height/0'))

    async def test_mempool_only_deposit_appears_before_the_first_confirmation(self):
        self.enable()
        self.feed[ADDRESS] = []
        self.mempool_feed[ADDRESS] = [transaction()]
        result = await self.watch.sync(CTX)
        self.assertIsNone(result['error'])
        self.assertEqual(len(result['items']),1)
        item = result['items'][0]
        self.assertEqual((item['txid'],item['status'],item['confirmations']),(TXID,'pending',0))
        self.assertEqual(result['poll_interval'],explorer.ACTIVE_TTL)
        self.clock += explorer.ACTIVE_TTL
        self.mempool_feed[ADDRESS] = []
        self.feed[ADDRESS] = [transaction(confirmed=True)]
        result = await self.watch.sync(CTX)
        self.assertEqual(len(result['items']),1)
        self.assertEqual((result['items'][0]['status'],result['items'][0]['confirmations']),('confirmed',1))
        self.assertEqual(result['items'][0]['timestamp'],item['timestamp'])

    async def test_combined_history_and_mempool_feed_do_not_double_count_a_deposit(self):
        self.enable()
        self.mempool_feed[ADDRESS] = [transaction()]
        result = await self.watch.sync(CTX)
        self.assertEqual(len(result['items']),1)
        self.assertEqual(result['items'][0]['amount_sat'],10000)

    async def test_unconfirmed_utxo_can_discover_a_deposit_when_mempool_history_is_unsupported(self):
        self.enable()
        self.feed[ADDRESS] = []
        self.utxos[ADDRESS] = [{'txid':TXID,'vout':0,'value':10000,'status':{'confirmed':False}}]
        self.funding_transactions[TXID] = transaction()
        result = await self.watch.sync(CTX)
        self.assertIsNone(result['error'])
        self.assertEqual(result['items'][0]['txid'],TXID)
        self.assertEqual(result['items'][0]['confirmations'],0)
        self.assertTrue(all(request.url.host=='mempool.local' for request in self.requests))

    async def test_pending_balance_hint_accelerates_an_otherwise_idle_watch(self):
        self.enable()
        self.feed[ADDRESS] = []
        await self.watch.sync(CTX)
        count = len(self.requests)
        self.assertEqual(self.watch.interval(CTX),explorer.IDLE_TTL)
        self.clock += explorer.ACTIVE_TTL
        await self.watch.sync(CTX)
        self.assertEqual(len(self.requests),count)
        self.watch.note_pending(CTX,10000)
        self.assertEqual(self.watch.interval(CTX),explorer.ACTIVE_TTL)
        await self.watch.sync(CTX)
        self.assertGreater(len(self.requests),count)
        self.clock += 121
        self.assertEqual(self.watch.interval(CTX),explorer.IDLE_TTL)

    async def test_fast_checks_continue_past_three_confirmations_until_the_splice_is_confirmed(self):
        self.enable()
        ctx, raw = self.splice(confirmed=False)
        self.tip = 102
        result = await self.watch.sync(ctx)
        self.assertEqual(result['items'][0]['confirmations'],3)
        self.assertEqual(result['poll_interval'],explorer.ACTIVE_TTL)
        self.clock += explorer.ACTIVE_TTL
        raw['status'] = transaction(confirmed=True)['status']
        result = await self.watch.sync(ctx)
        self.assertEqual(result['items'][0]['splice']['stage'],'confirmed')
        self.assertEqual(result['poll_interval'],explorer.IDLE_TTL)

    async def test_confirmations_restart_and_password_changes_preserve_first_seen(self):
        self.enable()
        await self.watch.sync(CTX)
        self.clock = 1100
        self.feed[ADDRESS] = [transaction(confirmed=True)]
        self.tip = 102
        self.watch = explorer.DepositWatch(self.db)
        changed = {**CTX,'fingerprint':'new-password-revision'}
        result = await self.watch.sync(changed)
        item = result['items'][0]
        self.assertEqual((item['timestamp'],item['confirmations'],item['status']),(1000,3,'confirmed'))
        self.assertEqual(result['addresses'][0]['address'],ADDRESS)
        self.assertEqual(result['addresses'][0]['address_index'],1)

    async def test_import_rotation_and_multiple_outputs_are_deduplicated(self):
        self.enable()
        self.watch.remember(CTX,OTHER,origin='manual')
        self.feed[OTHER] = [transaction()]
        result = await self.watch.sync(CTX)
        self.assertEqual(len(result['addresses']),2)
        self.assertEqual(len(result['items']),1)
        self.assertEqual(result['items'][0]['amount_sat'],37372)
        imported = next(x for x in result['items'][0]['outputs'] if x['address']==OTHER)
        self.assertIsNone(imported['is_ours'])
        self.assertTrue(imported['is_watched'])
        self.watch.remember(CTX,OTHER,index=2)
        self.assertEqual(next(x for x in self.watch.addresses(CTX) if x['address']==OTHER)['origin'],'phoenixd')

    async def test_splice_spend_does_not_remove_or_duplicate_the_deposit(self):
        self.enable()
        await self.watch.sync(CTX)
        splice = transaction('ef'*32)
        splice['vin'] = [{'prevout':{'scriptpubkey':bitcoin.address_script(ADDRESS,'mainnet').hex()}}]
        splice['vout'] = [{'scriptpubkey':'6a','value':0}]
        self.feed[ADDRESS] = [splice,transaction(confirmed=True)]
        self.clock += 60
        result = await self.watch.sync(CTX)
        self.assertEqual([x['txid'] for x in result['items']],[TXID])
        self.assertEqual(result['items'][0]['status'],'confirmed')

    async def test_self_transfer_is_not_claimed_as_a_deposit(self):
        self.enable()
        self.feed[ADDRESS][0]['vin'] = [{'prevout':{'scriptpubkey':bitcoin.address_script(ADDRESS,'mainnet').hex()}}]
        self.assertEqual((await self.watch.sync(CTX))['items'],[])

    async def test_network_is_checked_before_any_address_is_disclosed(self):
        self.enable()
        self.genesis = explorer.GENESIS['testnet']
        result = await self.watch.sync(CTX)
        self.assertEqual(result['error'],'unavailable')
        self.assertEqual(len(self.requests),1)
        self.assertNotIn(ADDRESS,str(self.requests[0].url))

    async def test_provider_failure_keeps_last_known_data_and_never_falls_back(self):
        self.enable()
        await self.watch.sync(CTX)
        self.clock += 60
        self.provider_fail = True
        result = await self.watch.sync(CTX)
        self.assertEqual(result['error'],'unavailable')
        self.assertEqual(result['items'][0]['amount_sat'],10000)
        self.assertTrue(result['items'][0]['stale'])

    async def test_one_failing_saved_address_does_not_hide_a_new_deposit(self):
        self.enable()
        await self.watch.sync(CTX)
        self.clock += 1
        self.watch.remember(CTX,OTHER,origin='manual')
        path = 'address/'+OTHER+'/txs'
        original = self.watch.get
        async def get(client,url):
            if url.endswith(path):
                raise httpx.ReadTimeout('Old address unavailable')
            return await original(client,url)
        self.feed[ADDRESS].append(transaction('ef'*32))
        with patch.object(self.watch,'get',side_effect=get):
            result = await self.watch.sync(CTX)
        self.assertIsNone(result['error'])
        self.assertTrue(result['partial'])
        self.assertEqual({item['txid'] for item in result['items']},{TXID,'ef'*32})

    async def test_explicit_refresh_discovers_a_deposit_without_waiting_for_the_poll_interval(self):
        self.enable()
        self.feed[ADDRESS] = []
        self.assertEqual((await self.watch.sync(CTX))['items'],[])
        self.clock += 1
        self.feed[ADDRESS] = [transaction()]
        self.assertEqual((await self.watch.sync(CTX))['items'],[])
        self.assertEqual((await self.watch.sync(CTX,refresh=True))['items'][0]['txid'],TXID)
        self.assertEqual({request.url.host for request in self.requests},{'mempool.local'})
        count = len(self.requests)
        await self.watch.sync(CTX)
        self.assertEqual(len(self.requests),count,'Errors have a retry cooldown too')

    async def test_redirects_do_not_disclose_addresses_to_another_host(self):
        self.enable()
        self.redirect = True
        self.assertEqual((await self.watch.sync(CTX))['error'],'unavailable')
        self.assertEqual({request.url.host for request in self.requests},{'mempool.local'})

    async def test_missing_pending_transaction_is_not_falsely_confirmed(self):
        self.enable()
        await self.watch.sync(CTX)
        self.feed[ADDRESS] = []
        self.statuses.clear()
        self.clock += 60
        item = (await self.watch.sync(CTX))['items'][0]
        self.assertEqual(item['status'],'missing')
        self.assertIsNone(item['confirmations'])
        self.statuses[TXID] = transaction(confirmed=True)['status']
        self.clock += 60
        self.assertEqual((await self.watch.sync(CTX,refresh=True))['items'][0]['status'],'confirmed')

    async def test_reorg_updates_confirmation_count_and_recovers_pending_state(self):
        self.enable()
        self.feed[ADDRESS] = [transaction(confirmed=True)]
        await self.watch.sync(CTX)
        self.feed[ADDRESS] = [transaction()]
        self.clock += 60
        item = (await self.watch.sync(CTX))['items'][0]
        self.assertEqual((item['status'],item['confirmations']),('pending',0))
        self.assertEqual(item['timestamp'],900)

    async def test_other_node_or_network_cannot_see_this_wallet_history(self):
        self.enable()
        await self.watch.sync(CTX)
        count = len(self.requests)
        for changed in ({**CTX,'network':'testnet'},{**CTX,'info':{'nodeId':'03'+'11'*32}},{**CTX,'backend_id':'other'}):
            result = await self.watch.sync(changed)
            self.assertFalse(result['enabled'])
            self.assertEqual(result['items'],[])
            self.assertEqual(result['addresses'],[])
        self.assertEqual(len(self.requests),count)

    async def test_source_change_does_not_relabel_cached_data_as_a_new_source(self):
        self.enable()
        await self.watch.sync(CTX)
        self.watch.configure(CTX,True,'https://different.local/')
        self.provider_fail = True
        result = await self.watch.sync(CTX)
        self.assertEqual(result['items'],[])
        self.assertEqual(result['source'],'https://different.local/')

    async def test_forgetting_an_address_removes_its_cached_contribution(self):
        self.enable()
        await self.watch.sync(CTX)
        self.watch.forget(CTX,ADDRESS)
        self.assertEqual(self.watch.snapshot(CTX)['items'],[])
        self.assertEqual(self.watch.addresses(CTX),[])

    async def test_malformed_values_are_rejected_without_overwriting_good_data(self):
        self.enable()
        await self.watch.sync(CTX)
        self.feed[ADDRESS][0]['vout'][0]['value'] = True
        self.clock += 60
        result = await self.watch.sync(CTX)
        self.assertEqual(result['error'],'unavailable')
        self.assertEqual(result['items'][0]['amount_sat'],10000)
        self.assertTrue(result['items'][0]['stale'])

    async def test_invalid_transaction_shapes_are_reported_without_crashing_polling(self):
        self.enable()
        for raw in (None,{'txid':TXID,'vout':[None]}, {'txid':TXID,'vout':[],'vin':None}):
            self.feed[ADDRESS] = [raw]
            self.assertEqual((await self.watch.sync(CTX,refresh=True))['error'],'unavailable')

    async def test_a_full_mempool_page_is_marked_as_partial(self):
        self.enable()
        self.feed[ADDRESS] = [transaction(f'{i:064x}') for i in range(1,51)]
        self.assertTrue((await self.watch.sync(CTX))['partial'])

    async def test_confirmation_tip_cannot_be_below_the_block_height(self):
        self.enable()
        self.tip = 99
        self.feed[ADDRESS] = [transaction(confirmed=True)]
        self.assertEqual((await self.watch.sync(CTX))['error'],'unavailable')

    async def test_pagination_imports_older_deposits_and_bounds_requests(self):
        self.enable()
        first = [transaction(f'{i:064x}',True) for i in range(1,26)]
        self.feed[ADDRESS] = first
        path = 'address/'+ADDRESS+'/txs/chain/'+first[-1]['txid']
        self.pages[path] = [transaction('fe'*32,True)]
        result = await self.watch.sync(CTX)
        self.assertEqual(len(result['items']),26)
        self.assertFalse(result['partial'])
        self.assertLessEqual(len(self.requests),explorer.MAX_REQUESTS)

    async def test_long_history_resumes_older_pages_after_a_restart(self):
        self.enable()
        first = [transaction(f'{i:064x}',True) for i in range(1,26)]
        second = [transaction(f'{i:064x}',True) for i in range(26,51)]
        self.feed[ADDRESS] = first
        self.pages['address/'+ADDRESS+'/txs/chain/'+first[-1]['txid']] = second
        self.pages['address/'+ADDRESS+'/txs/chain/'+second[-1]['txid']] = [transaction('fe'*32,True)]
        self.statuses.update({tx['txid']:tx['status'] for tx in first+second})
        with patch.object(explorer,'MAX_PAGES',2):
            result = await self.watch.sync(CTX)
            self.assertTrue(result['partial'])
            self.assertEqual(len(result['items']),50)
            self.clock += 60
            self.watch = explorer.DepositWatch(self.db)
            result = await self.watch.sync(CTX)
        self.assertEqual(len(result['items']),51)
        self.assertTrue(result['partial'],'Remaining outspend/status checks continue in bounded passes')

    def splice(self, *, confirmed=True):
        identifier = '12'*32
        raw = transaction(identifier,confirmed)
        raw['fee'] = 170
        raw['vin'] = [{'txid':TXID,'vout':0,'prevout':{
            'scriptpubkey':bitcoin.address_script(ADDRESS,'mainnet').hex(),'value':10000}}]
        raw['vout'] = [{'scriptpubkey':'5120'+'42'*32,'value':6009830}]
        self.spends[TXID,0] = {'spent':True,'txid':identifier,'vin':0}
        self.funding_transactions[identifier] = raw
        for deposit in self.feed[ADDRESS]:
            deposit['status'] = transaction(confirmed=True)['status']
        ctx = {**CTX,'info':{**CTX['info'],'channels':[{'state':'Normal','channelId':'34'*32,'fundingTxId':identifier}]}}
        return ctx, raw

    async def test_inconsistent_deposit_confirmation_does_not_generate_a_splice_notice(self):
        self.enable()
        ctx, _ = self.splice()
        self.feed[ADDRESS][0]['status'] = {'confirmed':False}
        result = await self.watch.sync(ctx)
        self.assertEqual(result['items'][0]['splice']['stage'],'unavailable')
        self.assertEqual(self.watch.events(ctx),[])

    async def test_splice_links_exact_deposit_input_and_daemon_channel_funding(self):
        self.enable()
        ctx, raw = self.splice()
        result = await self.watch.sync(ctx)
        splice = result['items'][0]['splice']
        self.assertEqual(splice['stage'],'confirmed')
        self.assertEqual(splice['transactions'][0]['txid'],raw['txid'])
        self.assertEqual(splice['transactions'][0]['network_fee_sat'],170)
        self.assertEqual(sum(request.url.path.endswith('/tx/'+TXID+'/outspends') for request in self.requests),1)
        self.assertFalse(any('/outspend/' in request.url.path for request in self.requests))
        self.assertEqual(result['items'][0]['sender_fee_sat'],330)
        events = self.watch.events(ctx)
        self.assertEqual(len(events),1)
        self.assertEqual(events[0]['status'],'confirmed')
        self.assertNotIn('credited_sat',events[0],'A transaction fee is not an inferred wallet credit')
        self.watch = explorer.DepositWatch(self.db)
        self.assertEqual(self.watch.events(ctx)[0]['id'],events[0]['id'])

    async def test_incomplete_or_malformed_outspends_cannot_confirm_a_splice(self):
        self.enable()
        ctx, _ = self.splice()
        path = 'tx/'+TXID+'/outspends'
        for value in ({},[],[None],[{'spent':1}]):
            with self.subTest(value=value):
                self.pages[path] = value
                result = await self.watch.sync(ctx,refresh=True)
                self.assertEqual(result['items'][0]['splice']['stage'],'unavailable')
                self.assertEqual(self.watch.events(ctx),[])

    async def test_mempool_spent_flag_without_txid_is_matched_to_native_funding(self):
        self.enable()
        ctx, raw = self.splice()
        # Real Mempool/Core shape: the second output is spent, with no txid
        # or vin. The deposit is also not the funding transaction's first input.
        self.feed[ADDRESS][0]['vout'].reverse()
        raw['vin'][0]['vout'] = 1
        raw['vin'].insert(0,{'txid':'ef'*32,'vout':0,'prevout':None})
        self.spends = {(TXID,1):{'spent':True}}
        result = await self.watch.sync(ctx)
        self.assertEqual(result['items'][0]['splice']['stage'],'confirmed')
        self.assertEqual(self.watch.events(ctx)[0]['txid'],raw['txid'])

    async def test_mempool_minimal_outspends_still_require_matching_script_and_amount(self):
        self.enable()
        ctx, raw = self.splice()
        self.spends[TXID,0] = {'spent':True}
        raw['vin'][0]['prevout']['value'] = 9999
        result = await self.watch.sync(ctx)
        self.assertEqual(result['items'][0]['splice']['stage'],'unavailable')
        self.assertEqual(self.watch.events(ctx),[])

    async def test_mempool_spent_flag_cannot_link_an_unrelated_native_funding(self):
        self.enable()
        ctx, raw = self.splice()
        self.spends[TXID,0] = {'spent':True}
        raw['vin'][0]['txid'] = 'ef'*32
        result = await self.watch.sync(ctx)
        self.assertEqual(result['items'][0]['splice']['stage'],'unlinked')
        self.assertEqual(self.watch.events(ctx),[])

    async def test_outspend_txid_without_input_index_requires_an_exact_native_funding_input(self):
        self.enable()
        ctx, raw = self.splice()
        self.spends[TXID,0] = {'spent':True,'txid':raw['txid']}
        result = await self.watch.sync(ctx)
        self.assertEqual(result['items'][0]['splice']['stage'],'confirmed')
        self.assertEqual(self.watch.events(ctx)[0]['txid'],raw['txid'])

    async def test_arbitrary_spend_and_balance_increase_are_not_a_splice_proof(self):
        self.enable()
        _, raw = self.splice()
        ctx = {**CTX,'info':{**CTX['info'],'balanceSat':999999,'channels':[]}}
        result = await self.watch.sync(ctx)
        self.assertEqual(result['items'][0]['splice']['stage'],'unlinked')
        self.assertEqual(self.watch.events(ctx),[])
        self.assertFalse(any(request.url.path.endswith('/tx/'+raw['txid']) for request in self.requests))

    async def test_splice_requires_matching_input_index_and_previous_output(self):
        self.enable()
        ctx, raw = self.splice()
        for wrong in ('vout','txid','value','script'):
            with self.subTest(wrong=wrong):
                broken = copy.deepcopy(raw)
                if wrong=='vout': broken['vin'][0]['vout'] = 1
                elif wrong=='txid': broken['vin'][0]['txid'] = '56'*32
                elif wrong=='value': broken['vin'][0]['prevout']['value'] = 9999
                else: broken['vin'][0]['prevout']['scriptpubkey'] = '6a'
                self.funding_transactions[raw['txid']] = broken
                result = await self.watch.sync(ctx,refresh=True)
                self.assertEqual(result['items'][0]['splice']['stage'],'unavailable')
                self.assertEqual(self.watch.events(ctx),[])

    async def test_pending_splice_notifies_only_after_confirmation_and_keeps_the_event_id(self):
        self.enable()
        ctx, raw = self.splice(confirmed=False)
        first = await self.watch.sync(ctx)
        self.assertEqual(first['items'][0]['splice']['stage'],'pending')
        self.assertEqual(self.watch.events(ctx),[])
        self.clock += 60
        raw['status'] = transaction(confirmed=True)['status']
        await self.watch.sync(ctx)
        event = self.watch.events(ctx)[0]
        self.assertEqual(event['completed_at'],1060)
        # A temporary reorg does not create a second event identity on recovery.
        self.clock += 60
        raw['status'] = {'confirmed':False}
        await self.watch.sync(ctx,refresh=True)
        self.assertEqual(self.watch.events(ctx),[])
        self.clock += 60
        raw['status'] = transaction(confirmed=True)['status']
        await self.watch.sync(ctx)
        again = self.watch.events(ctx)[0]
        self.assertEqual((again['id'],again['completed_at']),(event['id'],event['completed_at']))

    async def test_partial_deposit_spend_does_not_complete_all_outputs(self):
        self.enable()
        self.watch.remember(CTX,OTHER,origin='manual')
        ctx, _ = self.splice()
        result = await self.watch.sync(ctx)
        self.assertEqual(result['items'][0]['splice']['stage'],'partial')
        self.assertEqual(result['items'][0]['amount_sat'],37372)

    async def test_multiple_deposits_in_the_same_splice_produce_one_event(self):
        self.enable()
        second = transaction('ef'*32)
        self.feed[ADDRESS].append(second)
        ctx, raw = self.splice()
        raw['vin'].append({'txid':second['txid'],'vout':0,'prevout':{
            'scriptpubkey':bitcoin.address_script(ADDRESS,'mainnet').hex(),'value':10000}})
        self.spends[second['txid'],0] = {'spent':True,'txid':raw['txid'],'vin':1}
        result = await self.watch.sync(ctx)
        self.assertTrue(all(item['splice']['stage']=='confirmed' for item in result['items']))
        events = self.watch.events(ctx)
        self.assertEqual(len(events),1)
        self.assertEqual(len(events[0]['outpoints']),2)
        self.assertEqual(sum(request.url.path.endswith('/tx/'+raw['txid']) for request in self.requests),1)

    async def test_historic_splice_proof_survives_a_later_funding_transaction(self):
        self.enable()
        ctx, _ = self.splice()
        await self.watch.sync(ctx)
        event = self.watch.events(ctx)[0]
        self.spends[TXID,0] = {'spent':True}
        ctx['info']['channels'][0]['fundingTxId'] = '99'*32
        self.clock += 60
        result = await self.watch.sync(ctx)
        self.assertEqual(result['items'][0]['splice']['stage'],'confirmed')
        self.assertEqual(self.watch.events(ctx)[0]['id'],event['id'])
        self.watch.forget(ctx,ADDRESS)
        self.assertEqual(self.watch.events(ctx),[])

    async def test_splice_events_are_suppressed_when_the_source_fails_or_tracking_stops(self):
        self.enable()
        ctx, _ = self.splice()
        await self.watch.sync(ctx)
        self.assertEqual(len(self.watch.events(ctx)),1)
        self.clock += 60
        self.provider_fail = True
        await self.watch.sync(ctx,refresh=True)
        self.assertEqual(self.watch.events(ctx),[])
        self.watch.configure(ctx,False)
        self.assertEqual(self.watch.events(ctx),[])

    async def test_address_labels_cannot_replace_output_script_validation(self):
        self.enable()
        self.feed[ADDRESS][0]['vout'][0]['scriptpubkey'] = '6a'
        result = await self.watch.sync(CTX)
        self.assertEqual(result['items'],[])

    async def test_watch_cannot_follow_more_than_the_address_limit(self):
        self.enable()
        with patch.object(explorer,'MAX_ADDRESSES',1):
            with self.assertRaisesRegex(ValueError,'watch_limit'):
                self.watch.remember(CTX,OTHER,origin='manual')
        self.watch.configure(CTX,False)
        self.assertEqual(self.watch.enabled_backends(),[])

    async def test_disable_during_fetch_prevents_late_history_commit(self):
        self.enable()
        original = self.watch.get
        async def disable(client,url):
            raw = await original(client,url)
            if '/address/' in url:
                self.watch.configure(CTX,False)
            return raw
        with patch.object(self.watch,'get',side_effect=disable):
            result = await self.watch.sync(CTX)
        self.assertFalse(result['enabled'])
        self.assertEqual(result['items'],[])
        count = len(self.requests)
        await self.watch.sync(CTX)
        self.assertEqual(len(self.requests),count)

    async def test_detaching_or_pausing_the_wallet_stops_in_flight_tracking(self):
        self.enable()
        allowed = True
        self.watch.allowed = lambda ctx:allowed
        original = self.watch.get
        async def pause(client,url):
            nonlocal allowed
            raw = await original(client,url)
            if '/address/' in url:
                allowed = False
            return raw
        with patch.object(self.watch,'get',side_effect=pause):
            result = await self.watch.sync(CTX)
        self.assertEqual(result['items'],[])
