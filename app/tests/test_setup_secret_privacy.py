"""Synthetic credentials only; never contact nodes, relays or DNS providers."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
from backend import app as backend, config, lightning_backends


class SetupSecretPrivacyTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(config, 'CONFIG_PATH', str(self.root / 'config.json')))
        self.enterContext(patch.multiple(backend, APP_DATA_DIR=self.root,
            DB_PATH=self.root/'wallet.db', PAY_UI_PASSWORD='', PAY_SESSIONS={}, NWC_SESSIONS={},
            LOGIN_FAILURE_DELAY_MS=0, LND_REST_URL='https://lnd.invalid'))
        backend.init_db()
        self.secrets = {key: 'synthetic-only-' + key for key in (
            'cloudflare', 'phoenixd', 'nostr', 'nwc', 'macaroon', 'other')}
        self.phoenix = {'id': 'phoenixd-fixture', 'node_id': '02' + '11'*32,
                        'revision': 'p1', 'url': 'https://phoenix.invalid',
                        'password': self.secrets['phoenixd'], 'api_token': self.secrets['other']}
        config.save_config({'public_bolt12_address': 'test@example.com',
            'public_lnurl_address': 'test@ln.example.com', 'public_receiving_backend_id': 'lnd-default',
            'cloudflare': {'zone_name': 'example.com', 'zone_id': 'ab'*16, 'api_token': self.secrets['cloudflare']},
            'nostr_server_privkey': self.secrets['nostr'], 'nwc_secret': self.secrets['nwc'],
            'lnd_macaroon': self.secrets['macaroon'], 'future_credential': self.secrets['other'],
            'aliases': {}, 'lightning_backend': {'active': 'lnd-default',
                'future_credential': self.secrets['other'], 'phoenixd': self.phoenix,
                'lnd': {'enabled': True, 'removed': False, 'access_requested': True,
                        'revision': 'l1', 'macaroon': self.secrets['macaroon']}}})
        config.initialize_ui_password('synthetic-app-login')
        self.client = await self.enterAsyncContext(httpx.AsyncClient(
            transport=httpx.ASGITransport(app=backend.app), base_url='https://fixture'))

    async def login(self):
        response = await self.client.post('/api/auth/login', json={'password': 'synthetic-app-login'})
        self.assertEqual(response.status_code, 200)
        return {'X-CSRF-Token': self.client.cookies.get('csrf_token')}

    def assert_private(self, response):
        self.assertEqual(response.status_code, 200)
        # Report only the category if a regression exposes a fixture marker.
        for category, secret in self.secrets.items():
            self.assertFalse(secret in response.text, category)

    async def test_config_and_switch_responses_never_export_saved_secrets(self):
        self.assertEqual((await self.client.get('/api/setup/config')).status_code, 401)
        headers = await self.login()
        before = copy.deepcopy(config.load_config())
        self.assertEqual((await self.client.post('/api/setup/lightning-backend', json={'active':'phoenixd'})).status_code, 403)
        with (patch.object(backend, '_lnd_getinfo', AsyncMock(return_value={'identity_pubkey':'03'+'22'*32})),
              patch.object(lightning_backends, 'checked_client', AsyncMock(return_value=(None, self.phoenix['node_id'])))):
            for selection in ('phoenixd', 'lnd-default'):
                response = await self.client.post('/api/setup/lightning-backend', json={'active':selection}, headers=headers)
                self.assert_private(response)
                self.assertTrue(response.json()['phoenixd']['password_set'])
                self.assert_private(await self.client.get('/api/lightning-backend?probe=false'))
                response = await self.client.get('/api/setup/config')
                self.assert_private(response)
                self.assertTrue(response.json()['cloudflare']['api_token_set'])
                self.assertNotIn('api_token', response.json()['cloudflare'])
                self.assertNotIn('password', response.json()['lightning_backend']['phoenixd'])
                self.assertIn('no-store', response.headers['cache-control'])
                for page in ('/pay', '/app'):
                    self.assert_private(await self.client.get(page))
        after = config.load_config()
        for key in ('cloudflare', 'nostr_server_privkey', 'nwc_secret', 'lnd_macaroon', 'future_credential', 'public_receiving_backend_id'):
            self.assertEqual(after[key], before[key], key)
        self.assertEqual(after['lightning_backend']['phoenixd'], before['lightning_backend']['phoenixd'])

    async def test_unsigned_bip353_policy_defaults_strict_and_persists_only_explicit_booleans(self):
        headers = await self.login()
        base = {'public_bolt12_address':'test@example.com', 'bip353_base_domain':'example.com',
                'public_lnurl_address':'test@ln.example.com', 'dns_mode':'none'}
        self.assertIs((await self.client.get('/api/setup/config')).json()['allow_unsigned_bip353'], False)
        for supplied, expected in (({'allow_unsigned_bip353':True}, True), ({}, True),
                                   ({'allow_unsigned_bip353':False}, False)):
            response = await self.client.post('/api/setup/config', json={**base, **supplied}, headers=headers)
            self.assertEqual(response.status_code, 200, response.text)
            self.assertIs(config.load_config()['allow_unsigned_bip353'], expected)
            self.assertIs((await self.client.get('/api/setup/config')).json()['allow_unsigned_bip353'], expected)
        for malformed in ('true', 'false', 1, None):
            response = await self.client.post('/api/setup/config', json={**base, 'allow_unsigned_bip353':malformed}, headers=headers)
            self.assertEqual(response.status_code, 422)
            self.assertIs(config.load_config()['allow_unsigned_bip353'], False)

    async def test_blank_or_missing_token_keeps_saved_token_and_explicit_replacement_works(self):
        headers = await self.login()
        payload = {'public_bolt12_address':'test@example.com', 'bip353_base_domain':'example.com',
                   'public_lnurl_address':'test@ln.example.com', 'dns_mode':'none'}
        with (patch.object(backend, '_cloudflare_upsert_txt_record', side_effect=AssertionError('DNS write')),
              patch.object(backend, '_cloudflare_delete_txt_record', side_effect=AssertionError('DNS write'))):
            for cf in ({'zone_name':'example.com','zone_id':'ab'*16},
                       {'zone_name':'example.com','zone_id':'ab'*16,'api_token':''},
                       {'zone_name':'example.com','zone_id':'ab'*16,'api_token':'synthetic-replacement'}):
                response = await self.client.post('/api/setup/config', json={**payload,'cloudflare':cf}, headers=headers)
                self.assert_private(response)
                expected = cf.get('api_token') or self.secrets['cloudflare']
                self.assertEqual(config.load_config()['cloudflare']['api_token'], expected)
        self.assertEqual((await self.client.post('/api/auth/login', json={'password':'synthetic-app-login'})).status_code, 200)

    async def test_password_reset_during_setup_dns_await_blocks_stale_commit(self):
        headers = await self.login()
        reset_hash = config.hash_ui_password('synthetic-external-reset')
        async def reset_during_lookup(*args, **kwargs):
            latest = config.load_config()
            latest['ui_password_hash'] = reset_hash
            config.save_config(latest)
            return [], 'lno1fixture'
        payload = {'public_bolt12_address': 'test@example.com', 'bip353_base_domain': 'example.com',
                   'public_lnurl_address': 'test@ln.example.com', 'dns_mode': 'cloudflare',
                   'cloudflare': {'zone_name': 'example.com', 'zone_id': 'ab'*16},
                   'password': 'synthetic-stale-replacement', 'current_password': 'synthetic-app-login'}
        with (patch.object(backend, '_assert_no_pending_privacy_cleanup'),
              patch.object(backend, '_load_standard_txt', AsyncMock(side_effect=reset_during_lookup)) as lookup,
              patch.object(backend, '_offer_backend_candidates', return_value={'lnd-default'}),
              patch.object(backend, '_publish_standard_txt', AsyncMock()) as publish):
            response = await self.client.post('/api/setup/config', json=payload, headers=headers)
            self.assertEqual(response.status_code, 409, response.text)
            lookup.assert_awaited_once()
            publish.assert_not_awaited()
        self.assertEqual(config.load_config()['ui_password_hash'], reset_hash)
        self.assertNotIn('bip353_publications', config.load_config())
        self.assertEqual((await self.client.get('/api/setup/config')).status_code, 401)
        self.assertEqual((await self.client.post('/api/auth/login', json={'password':'synthetic-external-reset'})).status_code, 200)
