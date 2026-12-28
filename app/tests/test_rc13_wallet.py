"""RC13 uses isolated wallets, DNS and exchange fixtures; never real funds."""
import copy
import csv
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
from fastapi import HTTPException
import backend.app as owner
from backend import bitcoin_wallet as bitcoin, wallet_rates
from tests.test_lightning_backends import invoice

ADDRESS = '1BoatSLRHtKNngkdXEeobR76b53LETtpyT'
TESTNET = 'mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn'
PHOENIX = 'phoenixd-rc13'
TXID = 'ab' * 32


class PaymentTargetDecoderTests(unittest.TestCase):
    def test_optional_amount_and_exact_bip21_use_the_same_send_parser(self):
        self.assertIsNone(bitcoin.decode_payment_target(ADDRESS, 'mainnet')['amount_sat'])
        for amount, sats in [('0.00000001', 1), ('0.00123456', 123456), ('21000000', bitcoin.MAX_MONEY)]:
            value = bitcoin.decode_payment_target(f'bitcoin:{ADDRESS}?amount={amount}&label=Test', 'mainnet')
            self.assertEqual(value['amount_sat'], sats)
            self.assertEqual(bitcoin.payment_target(f'bitcoin:{ADDRESS}?amount={amount}', None, 'mainnet'),
                             (value['address'], sats, value['script']))

    def test_combined_uri_preserves_both_choices_and_checks_invoice_network(self):
        value = bitcoin.decode_payment_target(f'bitcoin:{ADDRESS}?amount=0.01&lightning=lightning%3Alnbc1fixture', 'mainnet')
        self.assertEqual(value['lightning'], 'lnbc1fixture')
        self.assertEqual(value['amount_sat'], 1000000)
        self.assertEqual(bitcoin.decode_payment_target(f'bitcoin:{ADDRESS}?lno=lno1fixture', 'mainnet')['lightning'], 'lno1fixture')
        for network, invoice in [('mainnet', 'lntb1fixture'), ('mainnet', 'lnbcrt1fixture'), ('testnet', 'lnbc1fixture')]:
            address = ADDRESS if network == 'mainnet' else TESTNET
            with self.subTest(network=network, invoice=invoice), self.assertRaises(ValueError):
                bitcoin.decode_payment_target(f'bitcoin:{address}?lightning={invoice}', network)

    def test_malformed_amounts_addresses_and_uris_fail_closed(self):
        queries = ['amount=1&amount=2', 'req-extra=1', 'amount=0', 'amount=-1', 'amount=1e-8',
                   'amount=0.000000001', 'amount=21000000.00000001', 'amount=%zz',
                   'lightning=javascript%3Aalert', 'lightning=lnbc1foo&lno=lno1bar']
        targets = [f'bitcoin:{ADDRESS}?{q}' for q in queries] + [
            'bitcoin://' + ADDRESS, 'bitcoin:' + ADDRESS + '#fragment', ADDRESS[:-1] + 'U', TESTNET, 'bitcoin:?amount=1']
        for target in targets:
            with self.subTest(target=target), self.assertRaises(ValueError):
                bitcoin.decode_payment_target(target, 'mainnet')
        for network in ('testnet', 'testnet4', 'signet', 'regtest'):
            self.assertEqual(bitcoin.decode_payment_target(TESTNET, network)['address'], TESTNET)
            with self.assertRaises(ValueError):
                bitcoin.decode_payment_target(ADDRESS, network)
        with self.assertRaises(ValueError):
            bitcoin.payment_target(f'bitcoin:{ADDRESS}?amount=0.01', 2, 'mainnet')


class Rc13WalletApiTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(owner, 'DB_PATH', root / 'wallet.db'))
        self.enterContext(patch.object(owner, 'APP_DATA_DIR', root))
        owner.init_db()
        self.cfg = {'lightning_backend': {'active': 'lnd-default', 'phoenixd': {
            'id': PHOENIX, 'node_id': '02' + '42' * 32, 'revision': 'one', 'paused': False}},
            'public_receiving_backend_id': PHOENIX}
        self.enterContext(patch.object(owner, 'load_config', side_effect=lambda: copy.deepcopy(self.cfg)))
        self.enterContext(patch.object(owner, 'LND_REST_URL', 'https://lnd.fixture'))
        self.enterContext(patch.object(owner, 'require_pay_auth'))
        self.enterContext(patch.object(owner, '_require_csrf'))
        self.service = owner.app.state.wallet_service
        self.context = self.enterContext(patch.object(self.service, 'context', new_callable=AsyncMock,
            return_value={'backend_id': 'lnd-default', 'network': 'mainnet'}))
        self.info = owner.PublicInfoResponse(version='test', address='bolt12@example.com',
            fallback_address='lnurl@example.com', offer='lno1standard', offer_backend='LND')
        self.cfg['public_bolt12_address'] = self.info.address
        self.enterContext(patch.object(owner, 'public_info', return_value=self.info))
        self.enterContext(patch.object(owner, 'get_lnurl_base_domain', return_value='example.com'))
        self.enterContext(patch.object(owner, 'privacy_mode_enabled', return_value=False))
        original = httpx.AsyncClient
        self.enterContext(patch.object(owner, '_lnd_getinfo', AsyncMock(return_value={
            'identity_pubkey': '02'+'22'*32, 'chains':[{'network':'mainnet'}],
            'version':'0.21.8-beta','features':{'31':{'name':'amp','is_known':True}}})))
        def no_network(request):
            raise AssertionError('Unexpected external request: ' + request.url.host)
        self.client = original(transport=httpx.ASGITransport(app=owner.app), base_url='http://testserver')
        self.addAsyncCleanup(self.client.aclose)
        self.enterContext(patch('httpx.AsyncClient', side_effect=lambda **kw: original(transport=httpx.MockTransport(no_network), **kw)))
        self.enterContext(patch('backend.wallet_fiat_history.HistoricalRates.window', new_callable=AsyncMock))
        self.prices = self.enterContext(patch.object(wallet_rates.RateCache, 'prices', new_callable=AsyncMock,
            side_effect=lambda provider, currency, day: ({currency: '50000' if day == 'current' else '40000'},
                                                        'spot' if day == 'current' else 'daily_open')))

    async def test_target_api_parses_without_preparing_and_rejects_stale_backend(self):
        prepare = self.enterContext(patch.object(self.service, 'prepare', new_callable=AsyncMock))
        for backend in ('lnd-default', PHOENIX):
            self.cfg['lightning_backend']['active'] = backend
            response = await self.client.post('/api/wallet/parse-target', json={
                'backend_id': backend, 'target': f'bitcoin:{ADDRESS}?amount=0.00001234&lightning={invoice(21000)}'})
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json()['amount_sat'], 1234)
            self.assertEqual(response.json()['backend_id'], backend)
            self.assertEqual(response.json()['lightning_amount_sat'], '21')
        stale = await self.client.post('/api/wallet/parse-target', json={'backend_id': 'lnd-default', 'target': ADDRESS})
        self.assertEqual(stale.status_code, 409)
        prepare.assert_not_awaited()

    async def test_target_api_rejects_conflicting_or_noninteger_amounts(self):
        for target, amount in [(TESTNET, None), (f'bitcoin:{ADDRESS}?amount=0.001', 5), (ADDRESS, True), (ADDRESS, 1.5)]:
            response = await self.client.post('/api/wallet/parse-target', json={
                'backend_id': 'lnd-default', 'target': target, 'amount_sat': amount})
            self.assertEqual(response.status_code, 422, response.text)
        response = await self.client.post('/api/wallet/parse-target', json={'backend_id': 'lnd-default', 'target': ADDRESS, 'amount_sat': 123})
        self.assertEqual(response.json()['amount_sat'], 123)

    async def test_receive_options_keep_independent_offer_and_lnurl_owners(self):
        with owner._db_conn() as db:
            db.execute('INSERT INTO backend_objects VALUES (?,?,?)', ('offer', 'lno1standard', 'lnd-default'))
        response = await self.client.get('/api/wallet/receive-options', params={'backend_id': 'lnd-default'})
        self.assertEqual(response.status_code, 200, response.text)
        data = response.json()
        self.assertEqual(data['standard']['backend_id'], 'lnd-default')
        self.assertEqual(data['lnurl']['backend_id'], PHOENIX)
        self.assertTrue(data['standard']['available'])
        self.assertTrue(data['amp_available'])
        self.assertTrue(data['lnurl']['available'])
        self.cfg['lightning_backend']['phoenixd']['paused'] = True
        response = await self.client.get('/api/wallet/receive-options', params={'backend_id': 'lnd-default'})
        self.assertFalse(response.json()['lnurl']['available'])
        self.assertTrue(response.json()['standard']['available'])
        self.cfg['lightning_backend']['phoenixd']['paused'] = False
        self.cfg['lightning_backend']['active'] = PHOENIX
        response = await self.client.get('/api/wallet/receive-options', params={'backend_id': PHOENIX})
        self.assertEqual(response.json()['standard']['address'], '')
        self.assertEqual(response.json()['standard']['offer'], '')

    async def test_unknown_conflicting_and_external_receiving_owners_are_not_guessed(self):
        response = await self.client.get('/api/wallet/receive-options', params={'backend_id': 'lnd-default'})
        self.assertEqual(response.json()['standard']['backend_id'], 'lnd-default')
        self.assertFalse(response.json()['standard']['available'])
        self.cfg['aliases'] = {'alias': {'last_offer': 'lno1standard', 'backend_id': PHOENIX}}
        with owner._db_conn() as db:
            db.execute('INSERT INTO backend_objects VALUES (?,?,?)', ('offer', 'lno1standard', 'lnd-default'))
        self.info.fallback_address = 'somebody@external.example'
        response = await self.client.get('/api/wallet/receive-options', params={'backend_id': 'lnd-default'})
        self.assertEqual(response.json()['standard']['backend_id'], 'lnd-default')
        self.assertFalse(response.json()['standard']['available'])
        self.assertIsNone(response.json()['lnurl']['backend_id'])
        self.assertFalse(response.json()['lnurl']['available'])

    async def test_legacy_standard_offer_requires_explicit_backend_assignment(self):
        self.cfg['public_bolt12_address'] = self.info.address
        self.cfg['public_receiving_backend_id'] = 'lnd-default'

        for backend in ('lnd-default', PHOENIX):
            self.cfg['lightning_backend']['active'] = backend
            response = await self.client.get(
                '/api/wallet/receive-options',
                params={'backend_id': backend})
            self.assertEqual(response.status_code, 200, response.text)
            data = response.json()
            standard = data['standard']
            self.assertEqual(standard['backend_id'], backend)
            self.assertFalse(standard['available'])
            self.assertEqual(standard['offer'], '')
            self.assertEqual(standard['address'], '')
            self.assertTrue(data['standard_assignment']['required'])
            self.assertEqual(data['standard_assignment']['address'], self.info.address)
            self.assertEqual(
                [item['id'] for item in data['standard_assignment']['backends']],
                ['lnd-default', PHOENIX],
            )
            self.assertFalse(data['standard_assignment']['can_republish'])

    async def test_legacy_display_rejects_mismatched_address(self):
        self.cfg['public_bolt12_address'] = 'different@example.com'
        self.cfg['public_receiving_backend_id'] = 'lnd-default'
        response = await self.client.get(
            '/api/wallet/receive-options',
            params={'backend_id': 'lnd-default'})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertFalse(response.json()['standard_assignment']['required'])

    async def test_legacy_display_rejects_conflicting_provenance(self):
        self.cfg['public_bolt12_address'] = self.info.address
        self.cfg['public_receiving_backend_id'] = 'lnd-default'
        self.cfg['aliases'] = {
            'conflict': {
                'last_offer': self.info.offer,
                'backend_id': PHOENIX
            }
        }
        with owner._db_conn() as db:
            db.execute(
                'INSERT INTO backend_objects VALUES (?,?,?)',
                ('offer', self.info.offer, 'lnd-default'))
        response = await self.client.get(
            '/api/wallet/receive-options',
            params={'backend_id': 'lnd-default'})
        self.assertEqual(response.status_code, 200, response.text)
        data = response.json()
        self.assertFalse(data['standard']['available'])
        self.assertFalse(data['standard_assignment']['required'])

    async def test_unknown_standard_can_be_assigned_to_an_available_backend(self):
        self.cfg['public_bolt12_address'] = self.info.address
        self.cfg['public_receiving_backend_id'] = PHOENIX
        self.cfg['lightning_backend']['phoenixd']['paused'] = True
        response = await self.client.get(
            '/api/wallet/receive-options',
            params={'backend_id': 'lnd-default'})
        self.assertEqual(response.status_code, 200, response.text)
        assignment = response.json()['standard_assignment']
        self.assertTrue(assignment['required'])
        self.assertEqual(assignment['backends'], [{'id': 'lnd-default', 'name': 'LND'}])

    async def test_receive_options_respect_alias_provenance_and_privacy_mode(self):
        self.cfg['aliases'] = {'lnurl': {'backend_id': 'lnd-default'}}
        response = await self.client.get('/api/wallet/receive-options', params={'backend_id': 'lnd-default'})
        self.assertEqual(response.json()['lnurl']['backend_id'], 'lnd-default')
        with patch.object(owner, 'privacy_mode_enabled', return_value=True):
            response = await self.client.get('/api/wallet/receive-options', params={'backend_id': 'lnd-default'})
        self.assertEqual(response.json()['lnurl']['address'], '')

    async def test_missing_standard_dns_keeps_receive_options_available(self):
        with patch.object(owner, 'public_info', side_effect=HTTPException(404)):
            response = await self.client.get('/api/wallet/receive-options', params={'backend_id': 'lnd-default'})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertFalse(response.json()['standard']['available'])
        self.assertTrue(response.json()['standard_assignment']['required'])
        self.assertFalse(response.json()['bip353_alias_creation_available'])

    def transaction(self, **changes):
        return {'txid': TXID, 'timestamp': 1767225600, 'amount_sat': 100000,
                'status': 'confirmed', 'direction': 'outgoing', 'fee_sat': 200, **changes}

    async def test_both_backends_and_csv_share_historical_and_current_rate_cache(self):
        activity = self.enterContext(patch.object(self.service, 'activity', new_callable=AsyncMock))
        for backend in ('lnd-default', PHOENIX):
            activity.return_value = {'backend_id': backend, 'network': 'mainnet', 'items': [self.transaction()]}
            response = await self.client.get('/api/wallet/activity/fiat-history', params={
                'backend_id': backend, 'txid': TXID, 'currency': 'eur', 'provider': 'coinbase'})
            self.assertEqual(response.status_code, 200, response.text)
            quote = response.json()['items'][0]['fiat']
            self.assertEqual((quote['value'], quote['current_value'], quote['difference'], quote['difference_percent']),
                             ('40.00000000', '50.00000000', '10.00000000', '25.0000'))
            self.assertEqual(quote['source'], 'Coinbase')
            export = await self.client.get('/api/wallet/activity/export.csv', params={
                'backend_id': backend, 'currency': 'eur', 'provider': 'coinbase'})
            self.assertEqual(export.status_code, 200, export.text)
            row = list(csv.DictReader(io.StringIO(export.content.decode('utf-8-sig'))))[0]
            self.assertEqual(row['fiat_historical_value'], quote['value'])
            self.assertEqual(row['fiat_current_value'], quote['current_value'])
            self.assertEqual(row['fiat_difference_percent'], quote['difference_percent'])
            self.assertEqual(row['fiat_historical_status'], 'available')
            self.assertEqual(row['backend_id'], backend)
            self.assertIn('no-store', export.headers['cache-control'])
        self.assertEqual(self.prices.await_count, 2)

    async def test_missing_history_never_uses_current_quote_or_invents_a_difference(self):
        self.prices.side_effect = lambda provider, currency, day: ({currency: '50000'} if day == 'current' else {}, 'daily_open')
        items = [self.transaction(), self.transaction(timestamp=None), self.transaction(status='conflicted')]
        await self.service.rates.annotate_onchain(items, 'eur')
        for item in items:
            self.assertIsNone(item['fiat']['value'])
            self.assertIsNone(item['fiat']['difference'])
            self.assertIsNone(item['fiat']['difference_percent'])
            self.assertEqual(item['fiat']['current_value'], '50.00000000')

    async def test_negative_comparison_and_zero_amount_have_defined_results(self):
        self.prices.side_effect = lambda provider, currency, day: ({currency: '30000' if day == 'current' else '40000'}, 'daily_open')
        items = [self.transaction(amount_sat=0), self.transaction()]
        await self.service.rates.annotate_onchain(items, 'eur')
        self.assertEqual(float(items[0]['fiat']['value']), 0)
        self.assertIsNone(items[0]['fiat']['difference_percent'])
        self.assertEqual(items[1]['fiat']['difference'], '-10.00000000')
        self.assertEqual(items[1]['fiat']['difference_percent'], '-25.0000')

    async def test_fiat_history_focus_currency_and_wallet_guards(self):
        activity = self.enterContext(patch.object(self.service, 'activity', new_callable=AsyncMock,
            return_value={'backend_id': PHOENIX, 'network': 'mainnet', 'items': [self.transaction(txid='cd' * 32)]}))
        response = await self.client.get('/api/wallet/activity/fiat-history', params={'backend_id': PHOENIX, 'txid': TXID})
        self.assertEqual(response.json()['items'], [])
        activity.assert_awaited_once_with(PHOENIX, limit=1, focus_txid=TXID)
        invalid = await self.client.get('/api/wallet/activity/fiat-history', params={'backend_id': PHOENIX, 'txid': TXID, 'currency': 'btc'})
        self.assertEqual(invalid.status_code, 400)
        self.cfg['lightning_backend']['phoenixd']['paused'] = True
        response = await self.client.get('/api/wallet/activity/fiat-history', params={'backend_id': PHOENIX, 'txid': TXID})
        self.assertNotEqual(response.status_code, 200)

    async def test_new_endpoints_require_authentication_and_target_post_requires_csrf(self):
        for path, method in [('/api/wallet/receive-options?backend_id=lnd-default', 'get'),
                             ('/api/wallet/activity/fiat-history?backend_id=lnd-default&txid=' + TXID, 'get'),
                             ('/api/wallet/parse-target', 'post')]:
            with patch.object(owner, 'require_pay_auth', side_effect=HTTPException(401)):
                response = await getattr(self.client, method)(path, **({'json': {'backend_id': 'lnd-default', 'target': ADDRESS}} if method == 'post' else {}))
            self.assertEqual(response.status_code, 401)
        with patch.object(owner, '_require_csrf', side_effect=HTTPException(403)):
            response = await self.client.post('/api/wallet/parse-target', json={'backend_id': 'lnd-default', 'target': ADDRESS})
        self.assertEqual(response.status_code, 403)
