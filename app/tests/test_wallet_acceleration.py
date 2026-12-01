"""Isolated fee-bump lifecycle. All daemon calls use MockTransport."""
import json,time,unittest
from unittest.mock import AsyncMock,patch
import httpx
from fastapi import HTTPException
import backend.app as app_module
from backend import wallet,bitcoin_wallet as bitcoin,wallet_explorer
from tests import test_wallet as fixtures
ADDRESS,A,NODE,INSTANCE,wire=(fixtures.ADDRESS,fixtures.A,fixtures.NODE,fixtures.INSTANCE,fixtures.wire)

class AccelerationTests(unittest.IsolatedAsyncioTestCase):
    setUp=fixtures.WalletTests.setUp
    phoenix=fixtures.WalletTests.phoenix
    request=fixtures.WalletTests.request
    sent=fixtures.WalletTests.sent

    def seed(self):
        raw=wire([A],[(1000,bitcoin.address_script(ADDRESS,'mainnet')),(18857,b'\x00\x14'+b'\x23'*20)])
        self.parent=bitcoin.transaction(raw)['txid'];self.point=self.parent+':1'
        self.transactions=[{'tx_hash':self.parent,'amount':'-1143','num_confirmations':0,'time_stamp':str(int(time.time())),'total_fees':'143','raw_tx_hex':raw.hex()}]
        self.values={self.point:18857};self.bump_calls=[];self.pending=[];self.timeout=False

    def respond(self,req):
        if req.url.host=='priority.fixture':
            path=req.url.path
            if path=='/api/block-height/0':return httpx.Response(200,text=wallet_explorer.GENESIS['mainnet'])
            if path=='/api/blocks/tip/height':return httpx.Response(200,text='100')
            if path.startswith('/api/tx/') and path.endswith('/status'):
                identifier=path.split('/')[3];self.explorer_checks.append(identifier)
                state={'confirmed':identifier in self.explorer_confirmed}
                if state['confirmed']:state.update(block_height=100,block_hash='cd'*32)
                return httpx.Response(200,json=state)
            raise AssertionError(path)
        if req.url.path=='/v2/wallet/sweeps/pending':return httpx.Response(200,json={'pending_sweeps':getattr(self,'pending',[])})
        if req.url.path=='/v2/wallet/bumpfee':
            self.bump_calls.append(json.loads(req.content))
            if self.timeout:raise httpx.ReadTimeout('lost response')
            return httpx.Response(200,json={'status':'registered'})
        result=fixtures.WalletTests.respond(self,req)
        if req.url.path=='/v2/wallet/utxos' and hasattr(self,'point'):
            body=json.loads(result.content)
            for row in body['utxos']:row['confirmations']=0
            return httpx.Response(200,json=body)
        return result

    def bump_request(self,**changes):
        return wallet.AccelerationPrepareRequest(**{'backend_id':'lnd-default','request_id':'bump-fixture-0001','txid':self.parent,'fee_rate':5,'budget_sat':1000,'outpoint':self.point,**changes})

    def confirm_request(self,quote,**changes):
        return wallet.AccelerationConfirmRequest(**{'backend_id':quote['backend_id'],'token':quote['token'],**changes})

    async def test_read_only_quote_confirm_once_restart_and_history(self):
        self.seed();quote=await self.service.accelerations.prepare(self.bump_request())
        self.assertEqual((quote['method'],quote['original_fee_sat'],quote['budget_sat']),('cpfp',143,1000));self.assertEqual(self.bump_calls,[])
        self.assertEqual((await self.service.accelerations.confirm(self.confirm_request(quote)))['status'],'submitted')
        self.assertEqual(self.bump_calls,[{'outpoint':{'txid_str':self.parent,'output_index':1},'sat_per_vbyte':'5','budget':'1000','immediate':True,'deadline_delta':6}])
        self.service=wallet.WalletService(app_module)
        await self.service.accelerations.confirm(self.confirm_request(quote));self.assertEqual(len(self.bump_calls),1)
        history=await self.service.activity('lnd-default');self.assertEqual(history['items'][0]['acceleration']['token'],quote['token'])
        self.transactions[0]['num_confirmations']=1
        self.assertEqual((await self.service.accelerations.status('lnd-default',quote['token']))['status'],'confirmed')

    async def test_confirmed_spent_expired_and_changed_wallet_cannot_be_bumped(self):
        self.seed();quote=await self.service.accelerations.prepare(self.bump_request())
        self.transactions[0]['num_confirmations']=1
        with self.assertRaises(HTTPException):await self.service.accelerations.confirm(self.confirm_request(quote))
        self.transactions[0]['num_confirmations']=0;self.values={}
        with self.assertRaises(HTTPException):await self.service.accelerations.confirm(self.confirm_request(quote))
        self.values={self.point:18857};self.info['identity_pubkey']='03'+'11'*32
        with self.assertRaises(HTTPException):await self.service.accelerations.confirm(self.confirm_request(quote))
        self.info['identity_pubkey']=NODE
        with app_module._db_conn() as conn:conn.execute('UPDATE wallet_accelerations SET expires_at=1')
        with self.assertRaises(HTTPException):await self.service.accelerations.confirm(self.confirm_request(quote))
        self.assertEqual(self.bump_calls,[])

    async def test_budget_ownership_rate_and_request_id_are_frozen(self):
        self.seed()
        for changes in [{'budget_sat':18800},{'outpoint':self.parent+':0'},{'fee_rate':1}]:
            with self.assertRaises(HTTPException):await self.service.accelerations.prepare(self.bump_request(**changes))
        quote=await self.service.accelerations.prepare(self.bump_request())
        same=await self.service.accelerations.prepare(self.bump_request(fee_rate=99))
        self.assertEqual((same['token'],same['fee_rate']),(quote['token'],5));self.assertEqual(self.bump_calls,[])

    async def test_timeout_never_resends_and_native_sweep_resolves_uncertainty(self):
        self.seed();quote=await self.service.accelerations.prepare(self.bump_request());self.timeout=True
        self.assertEqual((await self.service.accelerations.confirm(self.confirm_request(quote)))['status'],'unknown')
        await self.service.accelerations.confirm(self.confirm_request(quote));self.assertEqual(len(self.bump_calls),1)
        with self.assertRaises(HTTPException):await self.service.accelerations.prepare(self.bump_request(request_id='different-request-01'))
        with self.assertRaises(HTTPException):await self.service.prepare(self.request())
        self.pending=[{'outpoint':wallet.rpc_outpoint(self.point),'amount_sat':'18857','sat_per_vbyte':'5'}]
        self.assertEqual((await self.service.accelerations.status('lnd-default',quote['token']))['status'],'submitted')
        self.assertEqual(len(self.bump_calls),1)

    async def test_existing_child_is_rbf_and_changed_rate_invalidates_quote(self):
        self.seed();self.values={};self.pending=[{'outpoint':wallet.rpc_outpoint(self.point),'amount_sat':'18857','sat_per_vbyte':'3'}]
        quote=await self.service.accelerations.prepare(self.bump_request());self.assertEqual(quote['method'],'rbf')
        self.pending[0]['sat_per_vbyte']='6'
        with self.assertRaises(HTTPException):await self.service.accelerations.confirm(self.confirm_request(quote))
        self.assertEqual(self.bump_calls,[])

    async def test_phoenix_channel_scope_ack_and_text_failure(self):
        self.seed();client=await self.phoenix();txid='34'*32
        client.get_info.return_value['channels']=[{'state':'Normal','channelId':'ab'*32,'fundingTxId':txid}]
        self.enterContext(patch.object(self.service,'activity',AsyncMock(return_value={'network':'mainnet','items':[{'txid':txid,'kind':'splice_out','status':'pending','fee_sat':143}]})))
        quote=await self.service.accelerations.prepare(self.bump_request(backend_id=INSTANCE['id'],txid=txid,budget_sat=None,outpoint=None))
        with self.assertRaises(HTTPException):await self.service.accelerations.confirm(self.confirm_request(quote))
        client.bump_fee.assert_not_awaited();client.bump_fee.return_value='either the tx is already confirmed or has a higher feerate'
        result=await self.service.accelerations.confirm(self.confirm_request(quote,accept_unknown_fee=True))
        self.assertEqual(result['status'],'failed');self.assertIsNone(result['child_txid']);client.bump_fee.assert_awaited_once_with(5)
        client.get_info.return_value['channels'][0]['fundingTxId']='56'*32
        with self.assertRaises(HTTPException):await self.service.accelerations.prepare(self.bump_request(backend_id=INSTANCE['id'],txid=txid,budget_sat=None,outpoint=None,request_id='different-request-01'))

    async def test_phoenix_success_returns_one_child_and_not_another_recipient_payment(self):
        self.seed();client=await self.phoenix();txid='34'*32
        client.get_info.return_value['channels']=[{'state':'Normal','channelId':'ab'*32,'fundingTxId':txid}]
        history={'network':'mainnet','items':[{'txid':txid,'kind':'splice_out','status':'pending','fee_sat':143}]}
        self.enterContext(patch.object(self.service,'activity',AsyncMock(return_value=history)))
        quote=await self.service.accelerations.prepare(self.bump_request(backend_id=INSTANCE['id'],txid=txid,budget_sat=None,outpoint=None))
        client.bump_fee.return_value='12'*32
        result=await self.service.accelerations.confirm(self.confirm_request(quote,accept_unknown_fee=True))
        self.assertEqual((result['status'],result['child_txid']),('submitted','12'*32))
        await self.service.accelerations.confirm(self.confirm_request(quote,accept_unknown_fee=True));client.bump_fee.assert_awaited_once()
        ctx=await self.service.context(INSTANCE['id'])
        child={'txid':'12'*32,'status':'pending','kind':'splice_cpfp','direction':'outgoing','amount_sat':100,'fee_sat':100}
        self.service.accelerations.annotate(ctx,[child]);self.assertEqual(child['kind'],'fee_bump')
        self.service.notifications.observe(ctx,[],now=100)
        self.service.notifications.observe(ctx,[child],now=101)
        self.assertEqual(self.service.notifications.feed(0,lambda _:True)['items'],[])

    async def test_selected_phoenix_splice_is_checked_even_with_five_older_withdrawals(self):
        self.seed();client=await self.phoenix();target='34'*32;now=int(time.time())
        self.explorer_checks=[];self.explorer_confirmed=set()
        client.get_info.return_value['channels']=[{'state':'Normal','channelId':'ab'*32,'fundingTxId':target}]
        identifiers=[f'{value:064x}' for value in range(1,6)]+[target]
        client.list_outgoing.return_value=[{'txId':identifier,'subType':'splice_out','sent':1143,'fees':143000,
            'createdAt':(now if identifier==target else now-60)*1000} for identifier in identifiers]
        self.enterContext(patch.object(self.service.deposits,'sync',AsyncMock(return_value={'items':[]})))
        preferences=self.service.deposits.set_preferences('mainnet',True,'http://priority.fixture/')
        ctx=await self.service.context(INSTANCE['id'])
        identity=(wallet_explorer.wallet_id(ctx),preferences['revision'],preferences['source'])
        for identifier in identifiers:
            self.service.deposits.outgoing_cache[(*identity,identifier)]=(now if identifier==target else now-60,{'status':'pending','confirmations':0})
        quote=await self.service.accelerations.prepare(self.bump_request(backend_id=INSTANCE['id'],txid=target,budget_sat=None,outpoint=None))
        self.assertEqual((quote['method'],quote['scope']),('cpfp','channel'))
        self.assertEqual(self.explorer_checks[0],target);self.assertLessEqual(len(self.explorer_checks),5)
        client.bump_fee.assert_not_awaited()
        self.explorer_confirmed.add(target);self.explorer_checks.clear()
        with self.assertRaises(HTTPException) as error:
            await self.service.accelerations.confirm(self.confirm_request(quote,accept_unknown_fee=True))
        self.assertEqual(error.exception.detail['code'],'wallet.bump_not_pending')
        self.assertEqual(self.explorer_checks[0],target);client.bump_fee.assert_not_awaited()

    async def test_phoenix_transport_uses_form_and_preserves_numeric_txid_text(self):
        from backend.phoenixd import PhoenixdClient
        def native(req):
            self.assertEqual((req.method,req.url.path,req.content),('POST','/bumpfee',b'feerateSatByte=5'))
            return httpx.Response(200,text='1'*64)
        with patch('backend.phoenixd.httpx.AsyncClient',side_effect=lambda **kw:self.original_factory(transport=httpx.MockTransport(native),**kw)):
            self.assertEqual(await PhoenixdClient('http://phoenix.fixture','fixture-only').bump_fee(5),'1'*64)

    async def test_lnd_cpfp_while_phoenix_is_active(self):
        self.seed()
        self.cfg['lightning_backend']['active'] = INSTANCE['id']

        # Ordinary wallet operations still require the active wallet.
        with self.assertRaises(HTTPException):
            await self.service.utxos('lnd-default')

        quote = await self.service.accelerations.prepare(
            self.bump_request()
        )
        self.assertEqual(quote['backend_id'], 'lnd-default')
        self.assertEqual(quote['method'], 'cpfp')
        self.assertEqual(self.bump_calls, [])

        result = await self.service.accelerations.confirm(
            self.confirm_request(quote)
        )
        self.assertEqual(result['status'], 'submitted')

        await self.service.accelerations.confirm(
            self.confirm_request(quote)
        )
        self.assertEqual(len(self.bump_calls), 1)
        self.assertEqual(
            self.cfg['lightning_backend']['active'], INSTANCE['id']
        )

    async def test_phoenix_cpfp_while_lnd_is_active(self):
        self.seed()
        client = await self.phoenix()
        self.cfg['lightning_backend']['active'] = 'lnd-default'

        txid = '34' * 32
        client.get_info.return_value['channels'] = [{
            'state': 'Normal',
            'channelId': 'ab' * 32,
            'fundingTxId': txid,
        }]

        self.enterContext(patch.object(
            self.service, 'activity',
            AsyncMock(return_value={
                'network': 'mainnet',
                'items': [{
                    'txid': txid,
                    'kind': 'splice_out',
                    'status': 'pending',
                    'fee_sat': 143,
                }],
            })
        ))

        quote = await self.service.accelerations.prepare(
            self.bump_request(
                backend_id=INSTANCE['id'],
                txid=txid,
                budget_sat=None,
                outpoint=None,
            )
        )

        self.assertEqual(quote['backend_id'], INSTANCE['id'])
        self.assertEqual(quote['scope'], 'channel')

        # A token cannot be confirmed against the other wallet.
        with self.assertRaises(HTTPException):
            await self.service.accelerations.confirm(
                self.confirm_request(
                    quote, backend_id='lnd-default',
                    accept_unknown_fee=True
                )
            )

        # Explicit acceptance of unknown Phoenixd fees remains mandatory.
        with self.assertRaises(HTTPException):
            await self.service.accelerations.confirm(
                self.confirm_request(quote)
            )

        client.bump_fee.assert_not_awaited()
        client.bump_fee.return_value = '12' * 32

        result = await self.service.accelerations.confirm(
            self.confirm_request(quote, accept_unknown_fee=True)
        )
        self.assertEqual(result['status'], 'submitted')

        await self.service.accelerations.confirm(
            self.confirm_request(quote, accept_unknown_fee=True)
        )
        client.bump_fee.assert_awaited_once_with(5)

        self.assertEqual(
            self.cfg['lightning_backend']['active'], 'lnd-default'
        )

    async def test_api_auth_csrf_and_no_overrides(self):
        self.seed();client=self.original_factory(transport=httpx.ASGITransport(app=app_module.app),base_url='http://testserver');self.addAsyncCleanup(client.aclose)
        with patch.object(app_module,'_is_pay_ui_configured',return_value=True),patch.object(app_module,'_is_pay_session_valid',return_value=False):
            self.assertEqual((await client.get('/api/wallet/acceleration/options',params={'backend_id':'lnd-default','txid':self.parent})).status_code,401)
            self.assertEqual((await client.post('/api/wallet/acceleration/prepare',json=self.bump_request().model_dump())).status_code,401)
        with patch.object(app_module,'require_pay_auth'):
            self.assertEqual((await client.post('/api/wallet/acceleration/prepare',json=self.bump_request().model_dump())).status_code,403)
            client.cookies.set('csrf_token','fixture');headers={'X-CSRF-Token':'fixture'}
            quote=await client.post('/api/wallet/acceleration/prepare',json=self.bump_request().model_dump(),headers=headers)
            self.assertEqual(quote.status_code,200,quote.text);self.assertTrue(quote.headers['cache-control'].startswith('no-store'))
            payload={'backend_id':'lnd-default','token':quote.json()['token'],'fee_rate':1000}
            self.assertEqual((await client.post('/api/wallet/acceleration/confirm',json=payload,headers=headers)).status_code,422);self.assertEqual(self.bump_calls,[])
