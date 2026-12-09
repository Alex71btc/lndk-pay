"""Receive refinements reuse existing offer and alias stores with no live network."""
import asyncio
import copy
import unittest
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException

from backend import app as owner, config, lightning_backends as backends
from tests import test_rc13_wallet as fixtures


class ReceiveBackendTests(unittest.IsolatedAsyncioTestCase):
    setUp = fixtures.Rc13WalletApiTests.setUp

    def prepare_config(self):
        self.enterContext(patch.object(backends, 'CONFIG_LOCK', asyncio.Lock()))
        self.enterContext(patch.object(owner, '_CLOUDFLARE_RATE_LIMITS', {}))
        self.enterContext(patch.object(owner, 'get_bip353_base_domain', return_value='example.com'))
        self.enterContext(patch.object(owner, 'get_lnurl_base_url', return_value='https://example.com'))
        def save(cfg, *, expected_config=None):
            if expected_config is not None:
                cfg = config._merge_setup_changes(self.cfg, cfg, expected_config)
            self.cfg.clear()
            self.cfg.update(copy.deepcopy(cfg))
        self.save = self.enterContext(patch.object(owner, 'save_config', side_effect=save))
        self.dns = self.enterContext(patch.object(owner, '_cloudflare_upsert_txt_record', new_callable=AsyncMock))

    def enable_cloudflare(self):
        self.cfg['dns_mode'] = 'cloudflare'
        self.cfg['cloudflare'] = {
            'enabled': True,
            'zone_name': 'example.com',
            'zone_id': 'zone-fixture',
            'api_token': 'token-fixture',
        }

    def fake_offer(self, offer):
        async def create(payload, backend_id, cfg):
            with owner._db_conn() as db:
                db.execute('INSERT OR IGNORE INTO backend_objects VALUES (?,?,?)', ('offer', offer, backend_id))
            return owner.OfferResponse(offer=offer, raw_output='fixture')
        return self.enterContext(patch.object(owner, '_create_bound_offer', side_effect=create))

    def current_record(self):
        return {'id': 'record-fixture', 'type': 'TXT',
                'name': 'bolt12.user._bitcoin-payment.example.com',
                'content': 'bitcoin:?lno=' + self.info.offer}

    def setup_payload(self, address):
        return {
            'public_bolt12_address': address, 'bip353_base_domain': 'example.com',
            'public_lnurl_address': 'lnurl@fallback.example.com',
            'lnurl_base_domain': 'fallback.example.com',
            'lnurl_base_url': 'https://fallback.example.com',
            'dns_mode': 'cloudflare', 'cloudflare': self.cfg['cloudflare'],
        }

    def standard_dns_fixture(self):
        records = {}
        self.enterContext(patch.object(owner, '_cloudflare_lookup_txt_records', new_callable=AsyncMock,
                                       side_effect=lambda *, name, **_: copy.deepcopy(records.get(name, []))))

        async def publish(*, name, content, existing_records, **_):
            self.assertEqual(existing_records, records.get(name, []))
            records[name] = [{'id': 'record-fixture', 'type': 'TXT', 'name': name, 'content': content}]
        self.dns.side_effect = publish
        self.enterContext(patch.object(owner, '_request_lnd_info', new_callable=AsyncMock,
                                       return_value={'identity_pubkey': '02' + '99' * 32}))
        lnd = self.enterContext(patch.object(owner, '_create_offer_internal', side_effect=lambda payload:
            owner.OfferResponse(offer='lno1lnd' + payload.description.split('@')[0], raw_output='fixture')))
        phoenix = AsyncMock()
        phoenix.create_offer.side_effect = lambda _, description: 'lno1phx' + description.split('@')[0]
        self.enterContext(patch.object(backends, 'checked_client', new_callable=AsyncMock,
                                       return_value=(phoenix, '02' + '42' * 32)))
        return records, lnd, phoenix.create_offer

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

    async def test_bip353_options_include_only_unambiguous_active_wallet_aliases(self):
        self.prepare_config()
        self.enable_cloudflare()
        self.standard_dns_fixture()
        self.cfg['lightning_backend']['active'] = fixtures.PHOENIX
        self.cfg['aliases'] = {
            'phoenix': {'backend_id': fixtures.PHOENIX, 'published': True,
                        'dns_name': 'phoenix.user._bitcoin-payment.example.com',
                        'last_offer': 'lno1phoenix'},
            'lnd': {'backend_id': 'lnd-default', 'published': True,
                    'dns_name': 'lnd.user._bitcoin-payment.example.com',
                    'last_offer': 'lno1lnd'},
            'conflict': {'backend_id': fixtures.PHOENIX, 'published': True,
                         'dns_name': 'conflict.user._bitcoin-payment.example.com',
                         'last_offer': 'lno1conflict'},
            'stale': {'backend_id': fixtures.PHOENIX, 'published': True,
                      'dns_name': 'stale.user._bitcoin-payment.old.example.com',
                      'last_offer': 'lno1stale'},
        }
        with owner._db_conn() as db:
            db.execute('INSERT INTO backend_objects VALUES (?,?,?)',
                       ('offer', 'lno1phoenix', fixtures.PHOENIX))
            db.execute('INSERT INTO backend_objects VALUES (?,?,?)',
                       ('offer', 'lno1lnd', 'lnd-default'))
            db.execute('INSERT INTO backend_objects VALUES (?,?,?)',
                       ('offer', 'lno1conflict', 'lnd-default'))
            db.execute('INSERT INTO backend_objects VALUES (?,?,?)',
                       ('offer', 'lno1historyphoenix', fixtures.PHOENIX))
        owner.save_offer_history_item({'id': 'history-phoenix', 'offer': 'lno1historyphoenix'})
        owner.save_history_bip353('history-phoenix', 'history', 'history@example.com',
                                  'history.user._bitcoin-payment.example.com')

        response = await self.client.get(
            '/api/wallet/receive-options',
            params={'backend_id': fixtures.PHOENIX},
        )
        self.assertEqual(response.status_code, 200, response.text)
        data = response.json()
        self.assertEqual(data['standard']['offer'], '')
        self.assertFalse(data['standard']['available'])
        self.assertEqual(data['bip353_aliases'], [
            {'name': 'phoenix', 'address': 'phoenix@example.com', 'offer': 'lno1phoenix',
             'backend_id': fixtures.PHOENIX},
            {'name': 'history', 'address': 'history@example.com', 'offer': 'lno1historyphoenix',
             'backend_id': fixtures.PHOENIX},
        ])
        self.assertTrue(data['bip353_alias_creation_available'])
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

    async def test_published_alias_preserves_standard_and_leaves_no_alias_on_dns_error(self):
        self.prepare_config()
        self.enable_cloudflare()
        self.cfg['lightning_backend']['active'] = fixtures.PHOENIX
        before = copy.deepcopy(self.cfg)
        self.enterContext(patch.object(owner, '_cloudflare_lookup_txt_records', new_callable=AsyncMock, return_value=[]))
        payload = {'backend_id': fixtures.PHOENIX, 'name': 'phoenix', 'publish_dns': True}
        self.dns.side_effect = HTTPException(502, 'fixture failure')
        self.fake_offer('lno1receivealias')
        response = await self.client.post('/api/alias', json=payload)
        self.assertEqual(response.status_code, 502, response.text)
        self.assertEqual(self.cfg, before)
        self.save.assert_not_called()
        self.dns.side_effect = None
        response = await self.client.post('/api/alias', json=payload)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()['bip353_address'], 'phoenix@example.com')
        self.assertEqual(response.json()['backend_id'], fixtures.PHOENIX)
        self.assertTrue(response.json()['published'])
        self.assertEqual({key: value for key, value in self.cfg.items() if key != 'aliases'}, before)
        # A colliding alias cannot overwrite the standard record.
        response = await self.client.post('/api/alias', json={**payload, 'name': 'bolt12'})
        self.assertEqual(response.status_code, 409, response.text)
        self.assertEqual(self.dns.await_count, 2)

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

    async def test_explicit_standard_republication_saves_owner_after_dns_without_switching(self):
        self.prepare_config()
        self.enable_cloudflare()
        self.cfg['public_bolt12_address'] = self.info.address
        self.cfg['public_receiving_backend_id'] = 'lnd-default'
        owner.save_offer_history_item({
            'id': 'old-offer', 'offer': 'lno1oldkeep',
            'label': 'Keep old', 'created_at': '2026-01-01T00:00:00+00:00',
        })
        lookup = self.enterContext(patch.object(
            owner, '_cloudflare_lookup_txt_records', new_callable=AsyncMock,
            return_value=[self.current_record()],
        ))
        self.enterContext(patch.object(
            backends, 'checked_client', new_callable=AsyncMock,
            return_value=(object(), '02' + '42' * 32),
        ))
        created = self.fake_offer('lno1phoenixstandard')

        async def published(**_kwargs):
            self.assertEqual(self.cfg['public_receiving_backend_id'], 'lnd-default')
            self.assertEqual(self.cfg['lightning_backend']['active'], 'lnd-default')
            return {'id': 'record-fixture'}
        self.dns.side_effect = published

        response = await self.client.post('/api/receive/standard/republish', json={
            'backend_id': fixtures.PHOENIX,
            'expected_backend_id': 'lnd-default',
            'address': self.info.address,
        })
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()['standard']['offer'], 'lno1phoenixstandard')
        created.assert_awaited_once()
        self.assertEqual(lookup.await_count, 2)
        self.dns.assert_awaited_once()
        self.assertEqual(self.cfg['public_receiving_backend_id'], 'lnd-default')
        self.assertEqual(self.cfg['lightning_backend']['active'], 'lnd-default')
        self.assertEqual(self.cfg['bip353_publications'][-1]['backend_id'], fixtures.PHOENIX)
        self.assertEqual(owner.get_offer_history_item('old-offer')['offer'], 'lno1oldkeep')

    async def test_phoenix_active_can_publish_for_lnd_and_reload_the_persisted_binding(self):
        self.prepare_config()
        self.enable_cloudflare()
        node_id = '02' + '99' * 32
        self.cfg['lightning_backend'].update(active=fixtures.PHOENIX, lnd={
            'enabled': True, 'removed': False, 'access_requested': True,
            'node_id': node_id, 'revision': 'lnd-fixture',
        })
        self.enterContext(patch.object(config, 'CONFIG_PATH', str(owner.APP_DATA_DIR / 'receive-config.json')))
        config.save_config(self.cfg)
        self.enterContext(patch.object(owner, 'load_config', wraps=config.load_config))
        self.enterContext(patch.object(owner, 'save_config', wraps=config.save_config))
        self.enterContext(patch.object(owner, '_request_lnd_info', new_callable=AsyncMock,
                                       return_value={'identity_pubkey': node_id}))
        active_backends = copy.deepcopy(config.load_config()['lightning_backend'])

        def create(payload):
            self.assertEqual(config.load_config()['lightning_backend'], active_backends)
            self.assertEqual(payload.description, self.info.address)
            return owner.OfferResponse(offer='lno1newlnd', raw_output='fixture')
        lnd_offer = self.enterContext(patch.object(owner, '_create_offer_internal', side_effect=create))
        record = self.current_record()
        lookup = self.enterContext(patch.object(owner, '_cloudflare_lookup_txt_records', new_callable=AsyncMock,
                                                return_value=[record]))

        async def publish(**kwargs):
            self.assertEqual(config.load_config()['lightning_backend'], active_backends)
            self.assertNotIn('bip353_publications', config.load_config())
            lookup.return_value = [{**record, 'content': kwargs['content']}]
        self.dns.side_effect = publish

        response = await self.client.post('/api/receive/standard/republish', json={
            'backend_id': 'lnd-default', 'expected_backend_id': fixtures.PHOENIX,
            'address': self.info.address,
        })
        self.assertEqual(response.status_code, 200, response.text)
        lnd_offer.assert_called_once()
        saved = config.load_config()
        self.assertEqual(saved['lightning_backend'], active_backends)
        self.assertEqual(saved['bip353_publications'][-1], {
            'dns_name': record['name'], 'zone_id': 'zone-fixture',
            'offer': 'lno1newlnd', 'backend_id': 'lnd-default',
        })
        self.assertEqual(owner._offer_backend_candidates('lno1newlnd', saved), {'lnd-default'})

        async def receive(active):
            result = await self.client.get('/api/wallet/receive-options', params={'backend_id': active})
            self.assertEqual(result.status_code, 200, result.text)
            return result.json()

        # A fresh Receive request sees the old offer in recursive DNS. The
        # managed record is still bound, even though Phoenixd is active.
        phoenix = await receive(fixtures.PHOENIX)
        self.assertFalse(phoenix['standard_assignment']['required'])
        self.assertEqual(phoenix['standard']['offer'], '')
        switched = await self.client.post('/api/setup/lightning-backend', json={
            'active': 'lnd-default', 'expected_backend_id': fixtures.PHOENIX,
        })
        self.assertEqual(switched.status_code, 200, switched.text)
        lnd = await receive('lnd-default')
        self.assertFalse(lnd['standard_assignment']['required'])
        self.assertEqual(lnd['standard']['offer'], 'lno1newlnd')
        self.assertEqual(lnd['standard']['address'], self.info.address)

        # Conflicting or unavailable Cloudflare evidence is never displayed as
        # a verified offer, and reading cannot erase the stored binding.
        lookup.side_effect = HTTPException(502)
        unavailable = await receive('lnd-default')
        self.assertFalse(unavailable['standard']['available'])
        self.assertFalse(unavailable['standard_assignment']['required'])
        self.assertEqual(config.load_config()['bip353_publications'], saved['bip353_publications'])
        self.dns.assert_awaited_once()

    async def test_failed_standard_republication_keeps_owner_and_active_backend(self):
        self.prepare_config()
        self.enable_cloudflare()
        self.cfg['public_bolt12_address'] = self.info.address
        self.cfg['public_receiving_backend_id'] = 'lnd-default'
        before = copy.deepcopy(self.cfg)
        self.enterContext(patch.object(
            owner, '_cloudflare_lookup_txt_records', new_callable=AsyncMock,
            return_value=[self.current_record()],
        ))
        self.enterContext(patch.object(
            backends, 'checked_client', new_callable=AsyncMock,
            return_value=(object(), '02' + '42' * 32),
        ))
        self.fake_offer('lno1notpublished')
        self.dns.side_effect = HTTPException(502, 'Cloudflare fixture failed')

        response = await self.client.post('/api/receive/standard/republish', json={
            'backend_id': fixtures.PHOENIX,
            'expected_backend_id': 'lnd-default',
            'address': self.info.address,
        })
        self.assertEqual(response.status_code, 502, response.text)
        self.assertEqual(self.cfg, before)
        self.save.assert_not_called()

    async def test_standard_republication_does_not_replace_a_foreign_or_changed_record(self):
        self.prepare_config()
        self.enable_cloudflare()
        payload = {'backend_id': fixtures.PHOENIX, 'expected_backend_id': 'lnd-default',
                   'address': self.info.address}
        record = self.current_record()
        lookup = self.enterContext(patch.object(owner, '_cloudflare_lookup_txt_records', new_callable=AsyncMock))
        created = self.fake_offer('lno1phoenixstandard')
        lookup.return_value = [{**record, 'content': 'unrelated TXT'}]
        response = await self.client.post('/api/receive/standard/republish', json=payload)
        self.assertEqual(response.status_code, 409, response.text)
        created.assert_not_awaited()

        lookup.side_effect = [[record], [{**record, 'content': 'bitcoin:?lno=lno1changed'}]]
        response = await self.client.post('/api/receive/standard/republish', json=payload)
        self.assertEqual(response.status_code, 409, response.text)
        created.assert_awaited_once()
        self.dns.assert_not_awaited()
        self.save.assert_not_called()

    async def test_reuses_an_offer_only_with_exact_wallet_and_publication_evidence(self):
        self.prepare_config()
        self.enable_cloudflare()
        name = self.current_record()['name']
        self.cfg['bip353_publications'] = [
            {'dns_name': name, 'zone_id': 'zone-fixture', 'offer': 'lno1reuse',
             'backend_id': fixtures.PHOENIX}
        ]
        self.enterContext(patch.object(owner, '_cloudflare_lookup_txt_records', new_callable=AsyncMock,
                                       return_value=[self.current_record()]))
        self.enterContext(patch.object(backends, 'checked_client', new_callable=AsyncMock))
        created = self.fake_offer('lno1unused')
        response = await self.client.post('/api/receive/standard/republish', json={
            'backend_id': fixtures.PHOENIX, 'expected_backend_id': 'lnd-default',
            'address': self.info.address})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()['standard']['offer'], 'lno1reuse')
        self.assertIn('lno1reuse', self.dns.await_args.kwargs['content'])
        self.assertEqual(owner._public_bip353_backend_id(
            self.cfg, name, owner._saved_cloudflare_config(self.cfg)), fixtures.PHOENIX)
        created.assert_not_awaited()

    async def test_setup_address_changes_keep_the_verified_wallet_in_all_four_combinations(self):
        self.prepare_config()
        self.enable_cloudflare()
        records, lnd_create, phoenix_create = self.standard_dns_fixture()
        backends_ids = ('lnd-default', fixtures.PHOENIX)
        original = copy.deepcopy(self.cfg)
        for i, active in enumerate(backends_ids):
            for j, target in enumerate(backends_ids):
                with self.subTest(active=active, target=target):
                    self.cfg.clear()
                    self.cfg.update(copy.deepcopy(original))
                    self.cfg['lightning_backend']['active'] = active
                    # The unrelated LNURL pin deliberately disagrees with BOLT12.
                    self.cfg['public_receiving_backend_id'] = backends_ids[1-j]
                    self.cfg['aliases'] = {'keep': {'description': 'Keep this alias', 'backend_id': backends_ids[1-j]}}
                    old = 'bolt12.user._bitcoin-payment.example.com'
                    owner._remember_public_bip353(self.cfg, old, 'lno1prior' + str(j), target, self.cfg['cloudflare'])
                    saved_wallets = copy.deepcopy(self.cfg['lightning_backend'])

                    for turn in range(2):
                        name = f'merchant{i}{j}{turn}'
                        address = f'{name}@example.com'
                        self.info.address = address
                        self.info.offer = 'lno1stalepublicdns'
                        response = await self.client.post('/api/setup/config', json=self.setup_payload(address))
                        self.assertEqual(response.status_code, 200, response.text)
                        outcome = response.json()['public_bip353']
                        self.assertTrue(outcome['published'])
                        self.assertEqual(outcome['backend_id'], target)
                        self.assertFalse(outcome['assignment_required'])
                        self.assertEqual(self.cfg['lightning_backend'], saved_wallets)
                        self.assertEqual(self.cfg['public_receiving_backend_id'], backends_ids[1-j])
                        self.assertEqual(self.cfg['aliases']['keep']['description'], 'Keep this alias')
                        self.assertEqual(self.cfg['lnurl_base_domain'], 'fallback.example.com')
                        evidence = self.cfg['bip353_publications'][-1]
                        self.assertEqual(evidence['backend_id'], target)
                        expected_offer = ('lno1lnd' if j == 0 else 'lno1phx') + name
                        self.assertEqual(evidence['offer'], expected_offer)
                        self.assertEqual(records[evidence['dns_name']][0]['content'],
                                         owner.build_bip353_txt_value(expected_offer))
                        received = await self.client.get('/api/wallet/receive-options', params={'backend_id': active})
                        self.assertEqual(received.status_code, 200, received.text)
                        self.assertFalse(received.json()['standard_assignment']['required'])
                        self.assertEqual(received.json()['standard']['offer'], expected_offer if active == target else '')
                    self.assertEqual(len(self.cfg['bip353_publications']), 3)
                    self.assertIn(f'merchant{i}{j}0.user._bitcoin-payment.example.com', records)
                    before_reuse = self.dns.await_count
                    returned = await self.client.post(
                        '/api/setup/config', json=self.setup_payload(f'merchant{i}{j}0@example.com'),
                    )
                    self.assertEqual(returned.status_code, 200, returned.text)
                    outcome = returned.json()['public_bip353']
                    self.assertTrue(outcome['reused_existing'])
                    self.assertEqual(outcome['backend_id'], target)
                    self.assertEqual(self.dns.await_count, before_reuse)
                    self.assertEqual(len(self.cfg['bip353_publications']), 3)
        self.assertEqual(lnd_create.call_count, 4)
        self.assertEqual(phoenix_create.await_count, 4)

    async def test_setup_existing_unknown_dns_can_be_explicitly_assigned_in_all_four_combinations(self):
        self.prepare_config()
        self.enable_cloudflare()
        records, lnd_create, phoenix_create = self.standard_dns_fixture()
        backends_ids = ('lnd-default', fixtures.PHOENIX)
        for i, active in enumerate(backends_ids):
            for j, target in enumerate(backends_ids):
                with self.subTest(active=active, target=target):
                    self.cfg['lightning_backend']['active'] = active
                    name = f'legacy{i}{j}'
                    address = f'{name}@example.com'
                    dns_name = f'{name}.user._bitcoin-payment.example.com'
                    records[dns_name] = [{'id': 'legacy', 'name': dns_name, 'type': 'TXT',
                                          'content': '"BITCOIN:lno1unknownlegacy"'}]
                    expected = self.dns.await_count
                    reply = await self.client.post('/api/setup/config', json=self.setup_payload(address))
                    self.assertEqual(reply.status_code, 200, reply.text)
                    self.assertTrue(reply.json()['public_bip353']['assignment_required'])
                    self.assertEqual(self.dns.await_count, expected)
                    self.info.address = address
                    self.info.offer = 'lno1stalepublicdns'
                    before = await self.client.get('/api/wallet/receive-options', params={'backend_id': active})
                    self.assertTrue(before.json()['standard_assignment']['required'])
                    assigned = await self.client.post('/api/receive/standard/republish', json={
                        'address': address, 'backend_id': target, 'expected_backend_id': active,
                    })
                    self.assertEqual(assigned.status_code, 200, assigned.text)
                    self.assertEqual(self.cfg['lightning_backend']['active'], active)
                    self.assertEqual(self.cfg['bip353_publications'][-1]['backend_id'], target)
                    after = await self.client.get('/api/wallet/receive-options', params={'backend_id': active})
                    self.assertFalse(after.json()['standard_assignment']['required'])
                    self.assertEqual(after.json()['standard']['available'], active == target)
        self.assertEqual(lnd_create.call_count, 2)
        self.assertEqual(phoenix_create.await_count, 2)

    async def test_setup_adopts_known_txt_but_keeps_conflicting_or_unpublished_names_out(self):
        self.prepare_config()
        self.enable_cloudflare()
        records, lnd_create, phoenix_create = self.standard_dns_fixture()
        name = 'existing.user._bitcoin-payment.example.com'
        record = {'id': 'existing', 'type': 'TXT', 'name': name}
        before = copy.deepcopy(self.cfg)
        records[name] = [{**record, 'content': '"unrelated TXT"'}]
        setup = self.setup_payload('existing@example.com')
        conflict = await self.client.post('/api/setup/config', json=setup)
        self.assertEqual(conflict.status_code, 409, conflict.text)
        self.assertEqual(conflict.json()['detail']['code'], 'receive.standard_dns_conflict')
        self.assertEqual(self.cfg, before)
        records[name].append({**record, 'id': 'second', 'content': '"bitcoin:?lno=lno1second"'})
        multiple = await self.client.post('/api/setup/config', json=setup)
        self.assertEqual(multiple.json()['detail']['code'], 'receive.standard_dns_conflict')
        self.assertEqual(self.cfg, before)

        records[name] = [{**record, 'content': '"bitcoin:?lno=lno1known"'}]
        with owner._db_conn() as db:
            db.execute('INSERT INTO backend_objects VALUES (?,?,?)', ('offer', 'lno1known', fixtures.PHOENIX))
        adopted = await self.client.post('/api/setup/config', json=setup)
        self.assertEqual(adopted.status_code, 200, adopted.text)
        self.assertEqual(self.cfg['bip353_publications'][-1]['backend_id'], fixtures.PHOENIX)
        self.assertEqual(self.cfg['lightning_backend']['active'], 'lnd-default')
        wrong_backend = await self.client.post('/api/receive/standard/republish', json={
            'address': setup['public_bolt12_address'], 'backend_id': 'lnd-default', 'expected_backend_id': 'lnd-default',
        })
        self.assertEqual(wrong_backend.json()['detail']['code'], 'receive.standard_offer_conflict')
        self.dns.assert_not_awaited()

        before = copy.deepcopy(self.cfg)
        self.dns.side_effect = HTTPException(502)
        failed = await self.client.post('/api/setup/config', json=self.setup_payload('new@example.com'))
        self.assertEqual(failed.status_code, 502, failed.text)
        self.assertEqual(failed.json()['detail']['code'], 'receive.dns_publication_failed')
        self.assertEqual(self.cfg, before)
        self.assertNotIn('new.user._bitcoin-payment.example.com', records)
        lnd_create.assert_not_called()
        phoenix_create.assert_awaited_once()


class ReceiveFrontendTests(unittest.TestCase):
    def test_browser_pairing_requires_https_and_builds_the_existing_secure_link(self):
        import subprocess
        from pathlib import Path
        html = (Path(__file__).resolve().parents[1] / 'assets/shared-tools.js').read_text()
        start = html.index('    async function createCompanionPairing()')
        stop = html.index('    async function completeCompanionBrowserPairing()', start)
        script = r'''
const assert=require('node:assert/strict');
const messages=[],requests=[],codes=[];
const window={location:{protocol:'http:',origin:'http://local'}};
const t=key=>key;
const createCompanionPairingBtn={},openCompanionPairingLink={dataset:{}},companionPairingQr={},companionPushStatus={dataset:{}};
let companionPairingExpiryTimer=null;
const setStatus=(...message)=>messages.push(message),getCookie=()=> 'fixture',errorToMessage=error=>error.message;
const fetch=async(path,options)=>{requests.push({path,options});return {ok:true};};
const readJsonOrThrow=async()=>({pairing_token:'fixture-token',vapid_public_key:'fixture-vapid',expires_at:Date.now()/1000+600});
class QRCode {static CorrectLevel={M:1};constructor(target,options){codes.push(options.text);}}
const loadQrLibrary=async()=>QRCode;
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
