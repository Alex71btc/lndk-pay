"""Receive refinements reuse existing offer and alias stores with no live network."""
import asyncio
import copy
import unittest
from unittest.mock import AsyncMock, patch

from backend import app as owner, lightning_backends as backends
from tests import test_rc13_wallet as fixtures


class ReceiveBackendTests(unittest.IsolatedAsyncioTestCase):
    setUp = fixtures.Rc13WalletApiTests.setUp

    def prepare_config(self):
        self.enterContext(patch.object(backends, 'CONFIG_LOCK', asyncio.Lock()))
        self.enterContext(patch.object(owner, 'get_bip353_base_domain', return_value='example.com'))
        def save(cfg):
            self.cfg.clear()
            self.cfg.update(copy.deepcopy(cfg))
        self.save = self.enterContext(patch.object(owner, 'save_config', side_effect=save))
        self.dns = self.enterContext(patch.object(owner, '_cloudflare_upsert_txt_record', new_callable=AsyncMock))

    async def test_alias_options_filter_exact_wallet_and_keep_legacy_lnd_assignment(self):
        self.prepare_config()
        self.cfg['aliases'] = {'legacy': {'description': 'legacy'},
            'phoenix': {'backend_id': fixtures.PHOENIX, 'description': 'Phoenix'},
            'old': {'backend_id': 'phoenixd-old', 'description': 'Old'}}
        for backend, expected in [('lnd-default', ['legacy']), (fixtures.PHOENIX, ['phoenix'])]:
            self.cfg['lightning_backend']['active'] = backend
            response = await self.client.get('/api/wallet/receive-options', params={'backend_id': backend})
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual([item['name'] for item in response.json()['aliases']], expected)
            self.assertTrue(response.json()['alias_creation_available'])
        with patch.object(owner, 'privacy_mode_enabled', return_value=True):
            response = await self.client.get('/api/wallet/receive-options', params={'backend_id': fixtures.PHOENIX})
        self.assertEqual(response.json()['aliases'], [])
        self.assertFalse(response.json()['alias_creation_available'])
        self.dns.assert_not_awaited()

    async def test_creating_alias_uses_existing_store_without_dns_or_reassigning_defaults(self):
        self.prepare_config()
        self.cfg['lightning_backend']['active'] = fixtures.PHOENIX
        self.cfg['public_bolt12_address'] = 'default@example.com'
        self.cfg['aliases'] = {'original': {'backend_id': 'lnd-default', 'description': 'Original'}}
        before = copy.deepcopy(self.cfg)
        response = await self.client.post('/api/alias', json={'backend_id': fixtures.PHOENIX,
            'name': 'new', 'description': 'New address', 'amount_sat': None, 'publish_dns': False})
        self.assertEqual(response.status_code, 200, response.text)
        alias = response.json()
        self.assertEqual(alias['backend_id'], fixtures.PHOENIX)
        self.assertEqual(alias['lnurl_address'], 'new@example.com')
        self.assertFalse(alias['published'])
        self.assertIsNone(alias['last_offer'])
        self.assertEqual(owner._resolve_lnurl_alias('new')['backend_id'], fixtures.PHOENIX)
        self.assertEqual(self.cfg['aliases']['original'], before['aliases']['original'])
        self.assertEqual(self.cfg['public_bolt12_address'], before['public_bolt12_address'])
        self.assertEqual(self.cfg['public_receiving_backend_id'], before['public_receiving_backend_id'])
        self.dns.assert_not_awaited()

    async def test_conflicts_and_stale_wallet_never_rebind_an_alias(self):
        self.prepare_config()
        self.cfg['aliases'] = {'original': {'backend_id': fixtures.PHOENIX, 'description': 'Keep'}}
        before = copy.deepcopy(self.cfg)
        for name, backend in [('original', 'lnd-default'), ('new', fixtures.PHOENIX)]:
            response = await self.client.post('/api/alias', json={'backend_id': backend, 'name': name})
            self.assertEqual(response.status_code, 409, response.text)
        self.assertEqual(self.cfg, before)
        self.save.assert_not_called()
        self.dns.assert_not_awaited()

    async def test_alias_creation_waits_for_configuration_lock_and_rechecks_selected_wallet(self):
        self.prepare_config()
        async with backends.CONFIG_LOCK:
            request = asyncio.create_task(self.client.post('/api/alias', json={'backend_id': 'lnd-default', 'name': 'new'}))
            await asyncio.sleep(.01)
            self.assertFalse(request.done())
            self.save.assert_not_called()
            self.cfg['lightning_backend']['active'] = fixtures.PHOENIX
        response = await request
        self.assertEqual(response.status_code, 409, response.text)
        self.save.assert_not_called()

    async def test_explicit_offer_creation_saves_generated_history_with_original_wallet(self):
        self.prepare_config()
        before = copy.deepcopy(self.cfg)
        async def create(payload, backend_id, cfg):
            with owner._db_conn() as db:
                db.execute('INSERT INTO backend_objects VALUES (?,?,?)', ('offer', 'lno1receive', backend_id))
            return owner.OfferResponse(offer='lno1receive', raw_output='fixture')
        with patch.object(owner, '_create_bound_offer', side_effect=create) as created:
            response = await self.client.post('/api/create-offer', json={'backend_id': 'lnd-default',
                'description': 'Receive offer', 'amount': 1234, 'save_history': True})
        self.assertEqual(response.status_code, 200, response.text)
        created.assert_awaited_once()
        self.cfg['lightning_backend']['active'] = fixtures.PHOENIX
        history = owner.list_offer_history()
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]['backend_id'], 'lnd-default')
        self.assertEqual(history[0]['label'], 'Receive offer')
        self.assertEqual(history[0]['amount_text'], '1234 sats min')
        self.cfg['lightning_backend']['active'] = 'lnd-default'
        self.assertEqual(self.cfg, before)
        self.dns.assert_not_awaited()
        self.save.assert_not_called()

    async def test_offer_history_is_saved_before_waiting_backend_switch_can_proceed(self):
        self.prepare_config()
        entered, finish = asyncio.Event(), asyncio.Event()
        async def create(payload, backend_id, cfg):
            entered.set()
            await finish.wait()
            with owner._db_conn() as db:
                db.execute('INSERT INTO backend_objects VALUES (?,?,?)', ('offer', 'lno1slow', backend_id))
            return owner.OfferResponse(offer='lno1slow', raw_output='fixture')
        async def switch():
            async with backends.CONFIG_LOCK:
                self.assertEqual(len(owner.list_offer_history()), 1)
                self.cfg['lightning_backend']['active'] = fixtures.PHOENIX
        with patch.object(owner, '_create_bound_offer', side_effect=create):
            pending = asyncio.create_task(self.client.post('/api/create-offer', json={
                'backend_id': 'lnd-default', 'description': 'Slow offer', 'save_history': True}))
            await entered.wait()
            switched = asyncio.create_task(switch())
            await asyncio.sleep(0)
            self.assertFalse(switched.done())
            finish.set()
            response = await pending
            await switched
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(owner.list_offer_history()[0]['backend_id'], 'lnd-default')
        self.dns.assert_not_awaited()

    async def test_separate_offer_area_keeps_opt_in_history_contract_and_strict_flag(self):
        self.prepare_config()
        with patch.object(owner, '_create_bound_offer', new_callable=AsyncMock,
                          return_value=owner.OfferResponse(offer='lno1existing', raw_output='fixture')) as created:
            response = await self.client.post('/api/create-offer', json={'backend_id': 'lnd-default', 'description': 'Existing area'})
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(owner.list_offer_history(), [])
            response = await self.client.post('/api/create-offer', json={'backend_id': 'lnd-default', 'save_history': 'yes'})
            self.assertEqual(response.status_code, 422)
            self.assertEqual(created.await_count, 1)


class ReceiveFrontendTests(unittest.TestCase):
    def test_browser_pairing_requires_https_and_builds_the_existing_secure_link(self):
        import subprocess
        from pathlib import Path
        html = (Path(__file__).resolve().parents[1] / 'frontend/admin/index.html').read_text()
        start = html.index('      async function createCompanionPairing()')
        stop = html.index('      async function completeCompanionBrowserPairing()', start)
        script = r'''
const assert=require('node:assert/strict');
const messages=[],requests=[],codes=[];
const window={location:{protocol:'http:',origin:'http://local'},__t:key=>key};
const createCompanionPairingBtn={},openCompanionPairingLink={dataset:{}},companionPairingQr={},companionPushStatus={dataset:{}};
let companionPairingExpiryTimer=null;
const setStatus=(...message)=>messages.push(message),getCookie=()=> 'fixture',errorToMessage=error=>error.message;
const fetch=async(path,options)=>{requests.push({path,options});return {ok:true};};
const readJsonOrThrow=async()=>({pairing_token:'fixture-token',vapid_public_key:'fixture-vapid',expires_at:Date.now()/1000+600});
class QRCode {static CorrectLevel={M:1};constructor(target,options){codes.push(options.text);}}
const setTimeout=()=>1,clearTimeout=()=>{};
''' + html[start:stop] + r'''
(async()=>{
 await createCompanionPairing();assert.equal(requests.length,0);assert.equal(codes.length,0);
 assert.equal(messages[0][0],'companion.https_hint');
 window.location={protocol:'https:',origin:'https://pay.example.com'};
 await createCompanionPairing();assert.equal(requests.length,1);assert.equal(codes.length,1);
 const link=new URL(codes[0]);assert.equal(link.searchParams.get('server'),'https://pay.example.com');
 assert.equal(link.searchParams.get('mode'),'browser');assert.equal(link.searchParams.get('token'),'fixture-token');
 assert.equal(createCompanionPairingBtn.disabled,false);
})().catch(error=>{console.error(error);process.exitCode=1;});
'''
        result = subprocess.run(['node', '-'], input=script, text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
