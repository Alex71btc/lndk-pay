"""First real NWC setup must work without a personal nsec or an LND signer."""
import asyncio
import base64
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException
from bolt11 import Bolt11, decode, encode
from bolt11.models.tags import Tags
from starlette.requests import Request

from backend import app as backend, config, nwc, nwc_runtime


class NwcKeyBootstrapTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.secret_path = self.root / 'config/secrets.json'
        self.instance = {'id': 'phoenixd-test', 'node_id': '02' + '11' * 32}
        for target, name, value in (
            (backend, 'CONFIG_DIR', self.root / 'config'),
            (backend, 'APP_DATA_DIR', self.root),
            (backend, 'DB_PATH', self.root / 'wallet.db'),
            (backend, 'CONFIG_JSON_PATH', self.root / 'config.json'),
            (backend, 'SECRETS_JSON_PATH', self.secret_path),
            (backend, 'LND_REST_URL', ''),
            (backend, 'NOSTR_SECRET_STORE_KEY', None),
            (backend, 'NOSTR_SECRET_STORE_STATUS', {'state': 'starting', 'encrypted': False}),
            (config, 'CONFIG_PATH', str(self.root / 'config.json')),
            (nwc, 'NWC_CONNECTIONS_PATH', self.root / 'config/nwc_connections.json'),
        ):
            p = patch.object(target, name, value)
            p.start(); self.addCleanup(p.stop)
        p = patch.dict('os.environ', {'NOSTR_SERVER_PRIVKEY': '', 'NOSTR_NOTIFY_NSEC': ''})
        p.start(); self.addCleanup(p.stop)
        config.save_config({'lightning_backend': {'active': self.instance['id'], 'phoenixd': self.instance}})
        self.request = Request({'type': 'http', 'headers': []})

    async def create(self):
        with (patch.object(backend, 'require_pay_auth'), patch.object(backend, 'require_nwc_auth'),
              patch.object(backend, 'reload_nwc_runtime', AsyncMock())):
            return await self.create_connection()

    async def create_connection(self):
        return await backend.api_admin_nwc_connections_create(
            backend.NwcConnectionCreateRequest(backend_id=self.instance['id'], name='Phoenix test',
                max_payment_sat=100, budget_amount_sat=50), self.request)

    async def test_first_connection_creates_encrypted_signer_without_profile_nsec_or_lnd(self):
        with patch.object(backend, '_request_lnd_nostr_shared_key', side_effect=AssertionError('LND accessed')):
            response = await self.create()
        connection = response['connection']
        self.assertTrue(response['ok'])
        self.assertEqual(connection['backend_id'], self.instance['id'])
        self.assertTrue(connection['uri'].startswith('nostr+walletconnect://'))
        values = backend.load_secrets()
        self.assertTrue(values['nostr_server_privkey'])
        self.assertNotIn('nostr_notify_nsec', values)
        raw = json.loads(self.secret_path.read_text())
        self.assertEqual(raw['_encryption']['provider'], 'local-file-v1')
        self.assertNotIn(values['nostr_server_privkey'], self.secret_path.read_text())
        self.assertEqual((self.root / 'config/nostr-master.key').stat().st_mode & 0o777, 0o600)
        self.assertEqual(backend._get_nostr_admin_status()['secret_store']['provider'], 'local-file-v1')

    async def test_restart_and_second_connection_reuse_same_signer(self):
        first = await self.create()
        backend.NOSTR_SECRET_STORE_KEY = None
        second = await self.create()
        self.assertEqual(first['connection']['wallet_service_pubkey'], second['connection']['wallet_service_pubkey'])
        self.assertEqual(len(nwc.list_nwc_connections()), 2)

    async def test_existing_connection_signer_mismatch_is_reported_read_only(self):
        backend.init_db()
        await self.create()
        before = nwc.NWC_CONNECTIONS_PATH.read_bytes()
        current = backend._nostr_server_pubkey_hex()

        with (patch.object(backend, 'require_pay_auth'),
              patch.object(backend, 'require_nwc_auth')):
            response = await backend.api_admin_nwc_connections(self.request)
            self.assertFalse(response['connections'][0]['signer_mismatch'])

            other = 'ab' * 32 if current != 'ab' * 32 else 'cd' * 32
            with patch.object(backend, '_nostr_server_pubkey_hex', return_value=other):
                response = await backend.api_admin_nwc_connections(self.request)
                self.assertTrue(response['connections'][0]['signer_mismatch'])

            with patch.object(backend, '_nostr_server_pubkey_hex', return_value=''):
                response = await backend.api_admin_nwc_connections(self.request)
                self.assertFalse(response['connections'][0]['signer_mismatch'])

        self.assertEqual(nwc.NWC_CONNECTIONS_PATH.read_bytes(), before)

    async def test_simultaneous_first_connections_share_one_signer(self):
        # Install shared patches once so both tasks restore the real functions together.
        with (patch.object(backend, 'require_pay_auth'), patch.object(backend, 'require_nwc_auth'),
              patch.object(backend, 'reload_nwc_runtime', AsyncMock())):
            first, second = await asyncio.gather(self.create_connection(), self.create_connection())
        self.assertEqual(first['connection']['wallet_service_pubkey'], second['connection']['wallet_service_pubkey'])

    async def initialize_lnd_store(self, values=None):
        with (patch.object(backend, 'LND_REST_URL', 'http://lnd-test'),
              patch.object(backend, '_request_lnd_nostr_shared_key', AsyncMock(return_value=b'x' * 32))):
            await backend._unlock_nostr_secret_store_once()
            if values:
                backend.save_secrets(values)
        backend.NOSTR_SECRET_STORE_KEY = None

    async def test_empty_old_lnd_envelope_does_not_block_standalone_setup(self):
        await self.initialize_lnd_store()
        with patch.object(backend, '_request_lnd_nostr_shared_key', side_effect=AssertionError('LND accessed')):
            await self.create()
        self.assertEqual(json.loads(self.secret_path.read_text())['_encryption']['provider'], 'local-file-v1')

    async def test_nonempty_lnd_store_is_preserved_and_explained(self):
        for field in backend.NOSTR_SECRET_FIELDS:
            with self.subTest(field=field):
                self.secret_path.unlink(missing_ok=True)
                backend.NOSTR_SECRET_STORE_KEY = None
                await self.initialize_lnd_store({field: '01' * 32})
                before = self.secret_path.read_bytes()
                with self.assertRaises(HTTPException) as error:
                    await self.create()
                self.assertEqual(error.exception.status_code, 503)
                self.assertIn('original LND', error.exception.detail)
                self.assertEqual(self.secret_path.read_bytes(), before)
                self.assertFalse((self.root / 'config/nostr-master.key').exists())
                self.assertEqual(nwc.list_nwc_connections(), [])

    async def test_existing_local_key_missing_fails_without_reset(self):
        await self.create()
        before = self.secret_path.read_bytes()
        (self.root / 'config/nostr-master.key').unlink()
        backend.NOSTR_SECRET_STORE_KEY = None
        with self.assertRaises(HTTPException) as error:
            await self.create()
        self.assertEqual(error.exception.status_code, 503)
        self.assertEqual(self.secret_path.read_bytes(), before)
        self.assertEqual(len(nwc.load_connection_metadata()), 1)
        with self.assertRaisesRegex(RuntimeError, "key is missing"):
            nwc.list_nwc_connections()

    async def test_authentication_and_stale_backend_precede_key_generation(self):
        payload = backend.NwcConnectionCreateRequest(backend_id='lnd-default', budget_amount_sat=50)
        with patch.object(backend, 'require_pay_auth', side_effect=HTTPException(401)):
            with self.assertRaises(HTTPException) as error:
                await backend.api_admin_nwc_connections_create(payload, self.request)
            self.assertEqual(error.exception.status_code, 401)
        with (patch.object(backend, 'require_pay_auth'), patch.object(backend, 'require_nwc_auth')):
            with self.assertRaises(HTTPException) as error:
                await backend.api_admin_nwc_connections_create(payload, self.request)
            self.assertEqual(error.exception.status_code, 409)
        self.assertFalse(self.secret_path.exists())

    async def test_existing_environment_signer_is_kept(self):
        with patch.dict('os.environ', {'NOSTR_SERVER_PRIVKEY': '01' * 32}):
            expected = backend._nostr_server_pubkey_hex()
            response = await self.create()
        self.assertEqual(response['connection']['wallet_service_pubkey'], expected)
        self.assertFalse(self.secret_path.exists())

    async def test_existing_lnd_signer_is_reused_after_unlock(self):
        await self.initialize_lnd_store({'nostr_server_privkey': '01' * 32,
                                         'nostr_notify_nsec': 'existing-profile-secret'})
        with (patch.object(backend, 'LND_REST_URL', 'http://lnd-test'),
              patch.object(backend, '_request_lnd_nostr_shared_key', AsyncMock(return_value=b'x' * 32)),
              patch.object(backend, '_generate_nostr_private_key_hex', side_effect=AssertionError('Key replaced'))):
            await self.create()
        self.assertEqual(backend.load_secrets()['nostr_server_privkey'], '01' * 32)
        self.assertEqual(backend.load_secrets()['nostr_notify_nsec'], 'existing-profile-secret')
        self.assertEqual(json.loads(self.secret_path.read_text())['_encryption']['provider'], 'lnd-ecdh-v1')

    def configure_lifecycle(self):
        from contextlib import ExitStack
        import httpx

        stack = self.enterContext(ExitStack())
        backend.init_db()
        self.lnd_node = '03' + '22' * 32
        self.phoenix_online = True
        self.lnd_online = True
        self.payments = []
        self.channels = []
        self.leases = []
        self.track_reply = (404, {'code': 5, 'message': "payment isn't initiated"})
        self.invoice_reply = (404, {})
        self.lnd_calls = []
        self.pending_channels = {}
        self.onchain_transactions = []
        original_client = httpx.AsyncClient

        def response(request):
            if request.url.host == 'phoenix.test':
                if self.phoenix_online:
                    return httpx.Response(200, json={'nodeId': self.instance['node_id']})
                return httpx.Response(503)
            if request.url.host != 'lnd.test':
                raise AssertionError(f'Unexpected request: {request.url}')
            self.lnd_calls.append(request.url.path)
            if not self.lnd_online:
                return httpx.Response(503)
            if request.url.path == '/v1/getinfo':
                return httpx.Response(200, json={'identity_pubkey': self.lnd_node,
                                                 'chains': [{'network': 'mainnet'}]})
            if request.url.path == '/v1/payments':
                self.assertEqual(request.url.params['include_incomplete'], 'true')
                return httpx.Response(200, json={'payments': self.payments})
            if request.url.path == '/v1/channels':
                return httpx.Response(200, json={'channels': self.channels})
            if request.url.path == '/v1/channels/pending':
                return httpx.Response(200, json=self.pending_channels)
            if request.url.path == '/v1/transactions':
                return httpx.Response(200, json={'transactions': self.onchain_transactions})
            if request.url.path.startswith('/v2/router/track/'):
                self.assertEqual(request.url.params['no_inflight_updates'], 'false')
                self.assertEqual(len(base64.urlsafe_b64decode(request.url.path.rsplit('/', 1)[-1])), 32)
                status, body = self.track_reply
                return httpx.Response(status, json=body)
            if request.url.path.startswith('/v1/invoice/'):
                status, body = self.invoice_reply
                return httpx.Response(status, json=body)
            if request.url.path == '/v2/wallet/utxos/leases':
                return httpx.Response(200, json={'locked_utxos': self.leases})
            raise AssertionError(request.url.path)

        stack.enter_context(patch('backend.app.httpx.AsyncClient', side_effect=lambda **kwargs:
                                  original_client(transport=httpx.MockTransport(response), **kwargs)))
        for name, value in (
            ('LND_REST_URL', 'https://lnd.test'), ('LND_REST_INSECURE', True),
            ('require_pay_auth', None), ('_require_csrf', None),
            ('_start_wallet_workers', None), ('reload_nwc_runtime', AsyncMock()),
        ):
            stack.enter_context(patch.object(backend, name, value) if value is not None
                                else patch.object(backend, name))
        self.shared_key = stack.enter_context(patch.object(
            backend, '_request_lnd_nostr_shared_key', AsyncMock(return_value=b'x' * 32)))
        self.macaroon = stack.enter_context(patch.object(backend, '_read_macaroon_hex', return_value='abcd'))
        config.save_config({'lightning_backend': {'active': 'lnd-default', 'phoenixd': None}})

    async def attach_phoenix(self):
        result = await backend.save_lightning_backend(
            {'url': 'https://phoenix.test', 'password': 'fixture-only', 'active': 'phoenixd',
             'expected_backend_id': 'lnd-default'}, self.request)
        return json.loads(result.body)

    def lifecycle_payload(self, action='pause', **overrides):
        cfg = config.load_config()
        settings = backend.lightning_backends.state(cfg)
        return backend.LndConnectionAction(**{
            'action': action, 'revision': settings['lnd'].get('revision'),
            'expected_backend_id': settings['active'],
            'phoenixd_revision': (settings['phoenixd'] or {}).get('revision'),
            'bindings': backend._lnd_binding_summary(cfg) if action != 'resume' else None,
            **overrides,
        })

    async def test_lnd_only_to_dual_to_phoenix_only_and_back_preserves_identities_and_owners(self):
        self.configure_lifecycle()
        await backend._unlock_nostr_secret_store_once()
        keys = {'nostr_server_privkey': '01' * 32, 'nostr_notify_nsec': '02' * 32,
                backend.companion_push.VAPID_PRIVATE_KEY_FIELD: 'simulated-vapid-key'}
        backend.save_secrets(keys)
        signer = backend._nostr_server_pubkey_hex()
        client_key = '03' * 32
        legacy = {'id': 'legacy', 'name': 'Legacy wallet', 'client_secret': client_key,
                  'client_pubkey': backend._derive_pubkey_from_privkey_hex(client_key),
                  'wallet_service_pubkey': signer, 'enabled': True}
        nwc.NWC_CONNECTIONS_PATH.write_text(json.dumps([legacy]))
        cfg = config.load_config()
        cfg['aliases'] = {'donate': {'last_offer': 'lno1original'}}
        config.save_config(cfg)
        backend.save_offer_history_item({'id': 'offer', 'offer': 'lno1original'})
        backend.save_tx_history_item({'payment_hash': 'ab' * 32, 'direction': 'incoming',
                                      'type': 'invoice', 'amount_sat': 21, 'status': 'settled'})
        self.assertEqual(json.loads((await backend.get_lightning_backend(self.request)).body)['active'], 'lnd-default')

        dual = await self.attach_phoenix()
        self.assertTrue(dual['lnd_enabled'])
        phoenix_id = dual['active']
        with patch.object(backend, 'LND_REST_URL', ''):
            self.assertEqual(backend._public_receiving_backend_id(config.load_config()), 'lnd-default')
        preview = json.loads((await backend.lnd_deactivation_preview(self.request)).body)
        self.assertEqual((preview['offers'], preview['aliases'], preview['nwc']), (1, ['donate'], ['Legacy wallet']))
        self.assertNotIn(client_key, json.dumps(preview))
        payload = self.lifecycle_payload(bindings=preview)
        paused = json.loads((await backend.manage_lnd_connection(payload, self.request)).body)
        self.assertFalse(paused['lnd_enabled'])
        self.assertEqual(paused['active'], phoenix_id)
        self.assertEqual(paused['lnd']['node_id'], self.lnd_node)
        with self.assertRaisesRegex(HTTPException, 'LND settings changed'):
            config.save_config(cfg)
        self.assertEqual(config.load_config()['public_receiving_backend_id'], 'lnd-default')
        self.assertEqual([row['backend_id'] for row in backend.list_tx_history()], ['lnd-default'])
        self.assertEqual(config.load_config()['aliases'], cfg['aliases'])
        self.assertEqual(nwc.list_nwc_connections(), [legacy])
        self.assertNotIn(client_key, nwc.NWC_CONNECTIONS_PATH.read_text())
        self.assertTrue(all(path.stat().st_mode & 0o777 == 0o600 for path in
                            (self.secret_path, nwc.NWC_CONNECTIONS_PATH, self.root/'config/nostr-master.key')))

        self.lnd_calls.clear()
        self.shared_key.reset_mock()
        self.macaroon.reset_mock()
        backend.NOSTR_SECRET_STORE_KEY = None
        with patch.object(backend, 'LND_REST_URL', ''):
            await backend._unlock_nostr_secret_store_once()
            self.assertEqual(backend.load_secrets(), keys)
            self.assertEqual(backend._nostr_server_pubkey_hex(), signer)
            self.assertEqual(nwc_runtime._get_enabled_connections(), [])
            self.assertFalse(backend._companion_delivery_allowed('ab' * 32))
            self.assertTrue(backend.lightning_backends.alias_page_hidden(config.load_config(), {}))
            with self.assertRaises(HTTPException):
                await backend._create_bound_invoice('lnd-default', amount_sat=21)
            with self.assertRaises(HTTPException):
                await backend.sync_lnd_tx_history()
            status = json.loads((await backend.get_lightning_backend(self.request)).body)
            self.assertFalse(status['lnd_configured'])
            self.assertTrue(status['lnd_installed'])
            self.assertTrue(status['phoenixd_reachable'])
        with (patch.object(backend, '_phoenix_backend', return_value=type('Phoenix', (), {'sync': AsyncMock(return_value=0)})()),
              patch.object(backend, '_sync_lnd_tx_history_once', AsyncMock()) as lnd_sync):
            await backend._sync_tx_history_once()
            lnd_sync.assert_not_awaited()
        with self.assertRaises(HTTPException):
            await backend.app.state.wallet_service.lnd('GET', '/v1/getinfo')
        self.shared_key.assert_not_awaited()
        self.macaroon.assert_not_called()
        self.assertEqual(self.lnd_calls, [])

        original = self.lnd_node
        self.lnd_node = '02' + '44' * 32
        with self.assertRaisesRegex(HTTPException, 'identity changed'):
            await backend.manage_lnd_connection(self.lifecycle_payload('resume'), self.request)
        self.lnd_node = original
        resumed = json.loads((await backend.manage_lnd_connection(self.lifecycle_payload('resume'), self.request)).body)
        self.assertTrue(resumed['lnd_enabled'])
        self.assertEqual(resumed['active'], phoenix_id)
        self.assertEqual(nwc_runtime._get_enabled_connections(), [legacy])
        with (patch.object(nwc_runtime, '_claim_nwc_request', return_value=True),
              patch.object(nwc_runtime, '_send_nwc_error', AsyncMock()) as reject,
              patch.object(nwc_runtime, '_handle_request_event_once', AsyncMock()) as dispatch):
            event = {'id': 'cd' * 32, 'created_at': resumed['lnd']['resumed_at'] - 1,
                     'pubkey': legacy['client_pubkey'], 'tags': [['p', legacy['wallet_service_pubkey']]]}
            await nwc_runtime._handle_request_event(None, legacy, event)
            reject.assert_awaited_once()
            dispatch.assert_not_awaited()
            await nwc_runtime._handle_request_event(None, legacy, {**event, 'created_at': event['created_at'] + 2})
            dispatch.assert_awaited_once()
        with self.assertRaises(HTTPException):
            await backend.manage_lnd_connection(payload, self.request)
        await backend.save_lightning_backend({'active': 'lnd-default', 'expected_backend_id': phoenix_id}, self.request)
        await backend.manage_phoenix_connection(
            backend.PhoenixConnectionAction(action='pause', backend_id=phoenix_id, revision=dual['phoenixd']['revision']),
            self.request)
        self.assertEqual(config.load_config()['lightning_backend']['active'], 'lnd-default')
        self.assertEqual(backend._nostr_server_pubkey_hex(), signer)

    async def test_remove_after_pause_offline_preserves_original_node_and_public_owner(self):
        self.configure_lifecycle()
        await backend._unlock_nostr_secret_store_once()
        backend.save_secrets({'nostr_server_privkey': '01' * 32})
        signer = backend._nostr_server_pubkey_hex()
        dual = await self.attach_phoenix()
        await backend.manage_lnd_connection(self.lifecycle_payload(), self.request)
        self.lnd_calls.clear()
        with patch.object(backend, 'LND_REST_URL', ''):
            removed = json.loads((await backend.manage_lnd_connection(
                self.lifecycle_payload('remove'), self.request)).body)
            self.assertEqual(self.lnd_calls, [])
            self.assertTrue(removed['lnd']['removed'])
            self.assertNotIn('node_id', removed['lnd'])
            self.assertFalse(removed['lnd']['access_requested'])
            self.assertEqual(removed['active'], dual['active'])
            backend.NOSTR_SECRET_STORE_KEY = None
            await backend._unlock_nostr_secret_store_once()
            self.assertEqual(backend._nostr_server_pubkey_hex(), signer)
            with patch.object(backend, 'LND_ACCESS_MANAGED', True):
                pending = await backend.manage_lnd_connection(self.lifecycle_payload('add'), self.request)
            self.assertEqual(pending.status_code, 202)
            self.assertEqual(self.lnd_calls, [])
        with self.assertRaisesRegex(HTTPException, 'LND state changed'):
            await backend.manage_lnd_connection(self.lifecycle_payload('resume'), self.request)
        original = self.lnd_node
        self.lnd_node = '02' + '44' * 32
        with self.assertRaisesRegex(HTTPException, 'identity changed'):
            await backend.manage_lnd_connection(self.lifecycle_payload('add'), self.request)
        self.lnd_node = original
        added = json.loads((await backend.manage_lnd_connection(
            self.lifecycle_payload('add'), self.request)).body)
        self.assertTrue(added['lnd_enabled'])
        self.assertEqual(added['active'], dual['active'])
        self.assertEqual(config.load_config()['public_receiving_backend_id'], 'lnd-default')

    async def test_fresh_phoenixd_with_available_lnd_uses_local_keys_and_public_owner(self):
        self.configure_lifecycle()
        Path(config.CONFIG_PATH).unlink()
        config.initialize_backend_lifecycle(str(self.root / 'unused-defaults.json'))
        info = json.loads((await backend.get_lightning_backend(self.request)).body)
        self.assertTrue(info['lnd_configured'])
        self.assertFalse(info['lnd_enabled'])
        self.assertFalse((await backend.setup_status(self.request))['lnd_enabled'])
        cfg = config.load_config()
        cfg['public_receiving_backend_id'] = None
        config.save_config(cfg)
        result = json.loads((await backend.save_lightning_backend(
            {'url': 'https://phoenix.test', 'password': 'fixture-only', 'active': 'phoenixd',
             'expected_backend_id': None}, self.request)).body)
        self.assertEqual(config.load_config()['public_receiving_backend_id'], result['active'])
        await backend._unlock_nostr_secret_store_once()
        self.assertEqual(json.loads(self.secret_path.read_text())['_encryption']['provider'], 'local-file-v1')
        self.assertEqual(self.lnd_calls, [])
        self.macaroon.assert_not_called()
        self.shared_key.assert_not_awaited()
        with patch.object(backend, '_run_lndk_command') as command:
            with self.assertRaises(HTTPException):
                backend._run_command(['lndk-cli'])
            command.assert_not_called()

    async def test_fresh_lnd_grant_requires_confirmation_after_provisioning(self):
        self.configure_lifecycle()
        Path(config.CONFIG_PATH).unlink()
        config.initialize_backend_lifecycle(str(self.root / 'unused-defaults.json'))
        with (patch.object(backend, 'LND_REST_URL', ''),
              patch.object(backend, 'LND_ACCESS_MANAGED', True)):
            pending = await backend.manage_lnd_connection(self.lifecycle_payload('add'), self.request)
        self.assertEqual(pending.status_code, 202)
        provisioned = json.loads((await backend.get_lightning_backend(self.request)).body)
        self.assertTrue(provisioned['lnd_add_pending'])
        self.assertFalse(provisioned['lnd_enabled'])
        self.assertEqual(self.lnd_calls, [])

        added = json.loads((await backend.manage_lnd_connection(
            self.lifecycle_payload('add'), self.request)).body)
        self.assertTrue(added['lnd_enabled'])
        self.assertEqual(added['active'], 'lnd-default')
        self.assertEqual(config.load_config()['public_receiving_backend_id'], 'lnd-default')
        await backend._unlock_nostr_secret_store_once()
        self.assertEqual(json.loads(self.secret_path.read_text())['_encryption']['provider'], 'local-file-v1')
        self.shared_key.assert_not_awaited()

    def test_incoming_lnd_invoice_terminal_status(self):
        for state, settled, expected in (
            ("OPEN", False, "pending"),
            ("ACCEPTED", False, "pending"),
            ("CANCELED", False, "failed"),
            ("SETTLED", True, "settled"),
        ):
            with self.subTest(state=state):
                row = backend._invoice_to_tx_history({
                    "r_hash": "ab" * 32,
                    "state": state,
                    "settled": settled,
                    "value": "21000",
                    "settle_date": "1795860711" if settled else "0",
                })
                self.assertEqual(row["direction"], "incoming")
                self.assertEqual(row["status"], expected)
                self.assertEqual(row["amount_sat"], 21000)
                if not settled:
                    self.assertIsNone(row["settled_at"])

    async def test_pause_phoenix_then_last_lnd_backend(self):
        self.configure_lifecycle()
        await self.attach_phoenix()

        instance = backend.lightning_backends.state(
            config.load_config())["phoenixd"]

        await backend.manage_phoenix_connection(
            backend.PhoenixConnectionAction(
                action="pause",
                backend_id=instance["id"],
                revision=instance.get("revision")),
            self.request)

        self.assertEqual(backend.lightning_backends.state(
            config.load_config())["active"], "lnd-default")

        result = await backend.manage_lnd_connection(
            self.lifecycle_payload(), self.request)

        self.assertIsNone(json.loads(result.body)["active"])
        self.assertFalse(backend._lnd_is_enabled())
        self.assertIsNone(backend.lightning_backends.state(
            config.load_config())["active"])

        result = await backend.manage_lnd_connection(
            self.lifecycle_payload("resume"), self.request)

        self.assertEqual(json.loads(result.body)["active"], "lnd-default")

    async def test_pause_standalone_lnd_without_phoenix(self):
        self.configure_lifecycle()

        result = await backend.manage_lnd_connection(
            self.lifecycle_payload(), self.request)

        self.assertIsNone(json.loads(result.body)["active"])
        self.assertFalse(backend._lnd_is_enabled())

        result = await backend.manage_lnd_connection(
            self.lifecycle_payload("resume"), self.request)

        self.assertEqual(json.loads(result.body)["active"], "lnd-default")

    async def test_resume_lnd_from_no_active_backend(self):
        self.configure_lifecycle()
        await self.attach_phoenix()
        await backend.manage_lnd_connection(
            self.lifecycle_payload(), self.request)

        async def phoenix_action(action):
            instance = backend.lightning_backends.state(
                config.load_config())["phoenixd"]
            payload = backend.PhoenixConnectionAction(
                action=action, backend_id=instance["id"],
                revision=instance.get("revision"))
            return await backend.manage_phoenix_connection(
                payload, self.request)

        await phoenix_action("pause")
        self.assertIsNone(backend.lightning_backends.state(
            config.load_config())["active"])

        result = await backend.manage_lnd_connection(
            self.lifecycle_payload("resume"), self.request)
        self.assertEqual(json.loads(result.body)["active"], "lnd-default")
        self.assertEqual(backend.lightning_backends.state(
            config.load_config())["active"], "lnd-default")

        result = await phoenix_action("resume")
        self.assertEqual(json.loads(result.body)["active"], "lnd-default")

    async def test_resume_phoenix_from_no_active_backend(self):
        self.configure_lifecycle()
        dual = await self.attach_phoenix()
        phoenix_id = dual["active"]

        await backend.manage_lnd_connection(
            self.lifecycle_payload(), self.request)

        async def phoenix_action(action):
            instance = backend.lightning_backends.state(
                config.load_config())["phoenixd"]
            payload = backend.PhoenixConnectionAction(
                action=action, backend_id=instance["id"],
                revision=instance.get("revision"))
            return await backend.manage_phoenix_connection(
                payload, self.request)

        await phoenix_action("pause")
        self.assertIsNone(backend.lightning_backends.state(
            config.load_config())["active"])

        result = await phoenix_action("resume")
        self.assertEqual(json.loads(result.body)["active"], phoenix_id)
        self.assertEqual(backend.lightning_backends.state(
            config.load_config())["active"], phoenix_id)

        result = await backend.manage_lnd_connection(
            self.lifecycle_payload("resume"), self.request)
        self.assertEqual(json.loads(result.body)["active"], phoenix_id)

    async def test_resume_and_second_deactivate_reconcile_canceled_self_invoice(self):
        self.configure_lifecycle()
        payment_hash = 'fa'*32
        invoice = encode(Bolt11(currency='bc', date=1795860000, amount_msat=21_000_000, tags=Tags.from_dict({
            'p': payment_hash, 's': '33'*32, 'd': 'Legacy self-payment',
        })), private_key='01'*32)
        self.lnd_node = decode(invoice).payee
        await self.attach_phoenix()
        cfg = config.load_config()
        cfg['aliases'] = {'lnd-alias': {'last_offer': 'lno1kept', 'dns_name': 'lnd.fixture.example'}}
        config.save_config(cfg)
        await backend.manage_lnd_connection(self.lifecycle_payload(hide_alias_pages=False), self.request)
        self.assertFalse(backend.lightning_backends.alias_page_hidden(config.load_config(), {}))
        self.assertFalse(backend.lightning_backends.can_issue_public_invoice(config.load_config(), 'lnd-default'))
        await backend.manage_lnd_connection(self.lifecycle_payload('resume'), self.request)
        backend._log_tx(payment_hash=payment_hash, direction='outgoing', tx_type='invoice',
                        method='lightning_address', counterparty='self@example.com', amount_sat=21_000,
                        status='pending', created_at='1795860711', identifier=invoice)
        proof = {'r_hash': base64.b64encode(bytes.fromhex(payment_hash)).decode(),
                 'state': 'CANCELED', 'settled': False, 'payment_request': invoice}
        payload = backend.LndPaymentCheck(payment_hash=payment_hash)
        for wrong_proof in [
            {**proof, 'r_hash': 'ae'*32},
            {**proof, 'state': 'OPEN'},
            {**proof, 'state': 'SETTLED', 'settled': True},
            {**proof, 'settled': True},
            {**proof, 'payment_request': 'unrelated'},
        ]:
            self.invoice_reply = (200, wrong_proof)
            result = await backend.reconcile_lnd_payment(payload, self.request)
            self.assertEqual(json.loads(result.body)['code'], 'lnd_reconcile_absent')
            self.assertEqual(backend.list_tx_history()[0]['status'], 'pending')
        self.invoice_reply = (200, proof)
        await backend.manage_lnd_connection(self.lifecycle_payload(hide_alias_pages=True), self.request)
        row, = backend.list_tx_history()
        self.assertEqual((row['status'], row['amount_sat'], row['created_at'], row['method']),
                         ('failed', 21_000, '1795860711', 'lightning_address'))
        self.assertEqual(row['raw_json']['lnd_reconciliation'], 'canceled_self_invoice')
        self.assertTrue(backend.lightning_backends.alias_page_hidden(config.load_config(), {}))
        self.assertEqual(config.load_config()['aliases'], cfg['aliases'])
        await backend.manage_lnd_connection(self.lifecycle_payload('resume'), self.request)
        self.assertFalse(backend.lightning_backends.alias_page_hidden(config.load_config(), {}))
        self.assertTrue(backend.lightning_backends.can_issue_public_invoice(config.load_config(), 'lnd-default'))

    async def test_status_check_requires_original_node_and_leaves_uncertain_payments_pending(self):
        self.configure_lifecycle()
        await self.attach_phoenix()
        payment_hash = 'e1'*32
        attempt = {'payment_hash': payment_hash, 'direction': 'outgoing', 'tx_type': 'payment',
                   'method': 'keysend', 'counterparty': '', 'amount_sat': 21,
                   'memo': 'keep', 'identifier': ''}
        backend._record_lnd_submission(attempt, node_id=self.lnd_node, network='mainnet')
        payload = backend.LndPaymentCheck(payment_hash=payment_hash)
        original = self.lnd_node
        self.lnd_node = '02' + '44'*32
        result = await backend.reconcile_lnd_payment(payload, self.request)
        self.assertEqual(json.loads(result.body)['code'], 'lnd_reconcile_identity')
        self.assertFalse(any('/track/' in path for path in self.lnd_calls))
        self.lnd_node = original
        for self.track_reply, code in [
            ((404, {'code': 5, 'message': 'Not Found'}), 'lnd_reconcile_unknown'),
            ((404, {'code': 5, 'message': "payment isn't initiated"}), 'lnd_reconcile_absent'),
            ((200, {'result': {'status': 'SUCCEEDED', 'payment_hash': 'ab'*32}}), 'lnd_reconcile_unknown'),
            ((200, {'result': {'status': 'IN_FLIGHT', 'payment_hash': payment_hash}}), 'lnd_reconcile_inflight'),
        ]:
            result = await backend.reconcile_lnd_payment(payload, self.request)
            self.assertEqual(json.loads(result.body)['code'], code)
            self.assertEqual(backend.list_tx_history()[0]['status'], 'pending')
            with self.assertRaisesRegex(HTTPException, 'pending or unconfirmed'):
                await backend.manage_lnd_connection(self.lifecycle_payload(), self.request)
        self.track_reply = (200, {'result': {'status': 2, 'payment_hash': payment_hash, 'fee_sat': '1'}})
        result = await backend.reconcile_lnd_payment(payload, self.request)
        self.assertEqual(json.loads(result.body)['code'], 'lnd_reconcile_settled')
        row, = backend.list_tx_history()
        self.assertEqual((row['status'], row['fee_sat'], row['memo']), ('settled', 1, 'keep'))
        with backend.lightning_backends.lnd_operation():
            with self.assertRaisesRegex(HTTPException, 'LND is busy'):
                await backend.reconcile_lnd_payment(payload, self.request)
        await backend.manage_lnd_connection(self.lifecycle_payload(), self.request)
        self.assertFalse(backend._lnd_is_enabled())

    async def test_fresh_process_unlocks_migrated_store_without_lnd_parameters(self):
        self.configure_lifecycle()
        await backend._unlock_nostr_secret_store_once()
        backend.save_secrets({'nostr_server_privkey': '01' * 32})
        signer = backend._nostr_server_pubkey_hex()
        await self.attach_phoenix()
        await backend.manage_lnd_connection(self.lifecycle_payload(), self.request)
        self.assertEqual(json.loads(self.secret_path.read_text())['_encryption']['provider'], 'local-file-v1')
        code = """
import asyncio
from unittest.mock import patch
from backend import app as backend

async def check():
    assert not backend.LND_REST_URL and not backend.LNDK_GRPC_HOST
    assert not backend._lnd_is_enabled()
    assert backend.NOSTR_SECRET_STORE_KEY is None
    with patch.object(backend, '_request_lnd_nostr_shared_key', side_effect=AssertionError('LND accessed')):
        await backend._unlock_nostr_secret_store_once()
    assert backend._get_nostr_admin_status()['secret_store']['provider'] == 'local-file-v1'
    print(backend._nostr_server_pubkey_hex())

asyncio.run(check())
"""
        env = {'PATH': os.environ.get('PATH', ''), 'APP_DATA_DIR': str(self.root),
               'APP_CONFIG_PATH': str(self.root / 'config.json'), 'PYTHONDONTWRITEBYTECODE': '1'}
        result = await asyncio.to_thread(subprocess.run, [sys.executable, '-c', code], env=env,
                                         capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip().splitlines()[-1], signer)

    async def test_offline_is_not_disabled_and_pause_requires_verified_phoenix(self):
        self.configure_lifecycle()
        self.lnd_online = False
        state = json.loads((await backend.get_lightning_backend(self.request)).body)
        self.assertTrue(state['lnd_enabled'])
        self.assertFalse(state['lnd_reachable'])
        self.assertEqual(state['active'], 'lnd-default')
        with self.assertRaises(HTTPException):
            await backend.manage_lnd_connection(self.lifecycle_payload(), self.request)
        self.assertTrue(backend._lnd_is_enabled())
        self.assertEqual(backend.lightning_backends.state(
            config.load_config())["active"], "lnd-default")
        self.assertFalse(self.secret_path.exists())
        await self.attach_phoenix()
        self.lnd_online = True
        self.phoenix_online = False
        with self.assertRaises(HTTPException):
            await backend.manage_lnd_connection(self.lifecycle_payload(), self.request)
        self.assertTrue(backend._lnd_is_enabled())
        self.assertFalse(self.secret_path.exists())

    async def test_rewrap_failure_blocks_deactivation_and_is_retryable_after_restart(self):
        self.configure_lifecycle()
        await backend._unlock_nostr_secret_store_once()
        backend.save_secrets({'nostr_server_privkey': '01' * 32})
        signer = backend._nostr_server_pubkey_hex()
        await self.attach_phoenix()
        before = self.secret_path.read_bytes()
        self.shared_key.return_value = b'y' * 32
        with self.assertRaisesRegex(HTTPException, 'keys could not be verified'):
            await backend.manage_lnd_connection(self.lifecycle_payload(), self.request)
        self.assertEqual(self.secret_path.read_bytes(), before)
        self.assertTrue(backend._lnd_is_enabled())
        self.shared_key.return_value = b'x' * 32
        with patch.object(backend, '_write_secret_store_raw', side_effect=OSError('interrupted before replace')):
            with self.assertRaises(HTTPException):
                await backend.manage_lnd_connection(self.lifecycle_payload(), self.request)
        self.assertEqual(self.secret_path.read_bytes(), before)
        with patch.object(backend, 'save_config', side_effect=OSError('interrupted before config commit')):
            with self.assertRaises(HTTPException):
                await backend.manage_lnd_connection(self.lifecycle_payload(), self.request)
        self.assertTrue(backend._lnd_is_enabled())
        self.assertEqual(json.loads(self.secret_path.read_text())['_encryption']['provider'], 'local-file-v1')
        self.shared_key.reset_mock()
        backend.NOSTR_SECRET_STORE_KEY = None
        with patch.object(backend, 'LND_REST_URL', ''):
            await backend._unlock_nostr_secret_store_once()
        self.assertEqual(backend._nostr_server_pubkey_hex(), signer)
        await backend.manage_lnd_connection(self.lifecycle_payload(), self.request)
        self.shared_key.assert_not_awaited()
        self.assertFalse(backend._lnd_is_enabled())

    async def test_missing_migrated_secret_store_is_never_bootstrapped_again(self):
        self.configure_lifecycle()
        await backend._unlock_nostr_secret_store_once()
        backend.save_secrets({'nostr_server_privkey': '01' * 32})
        await self.attach_phoenix()
        await backend.manage_lnd_connection(self.lifecycle_payload(), self.request)
        self.secret_path.unlink()
        backend.NOSTR_SECRET_STORE_KEY = None
        self.shared_key.reset_mock()
        with self.assertRaisesRegex(backend.NostrSecretStoreKeyError, 'Restore the app backup'):
            await backend._unlock_nostr_secret_store_once()
        await backend.manage_lnd_connection(self.lifecycle_payload('resume'), self.request)
        with self.assertRaisesRegex(backend.NostrSecretStoreKeyError, 'Restore the app backup'):
            await backend._unlock_nostr_secret_store_once()
        self.assertFalse(self.secret_path.exists())
        self.shared_key.assert_not_awaited()

    async def test_in_flight_payment_intent_and_connection_races_block_deactivation(self):
        self.configure_lifecycle()
        await self.attach_phoenix()
        payload = self.lifecycle_payload()
        with backend.lightning_backends.lnd_operation():
            with self.assertRaisesRegex(HTTPException, 'LND is busy'):
                await backend.manage_lnd_connection(payload, self.request)
        self.payments = [{'status': 'IN_FLIGHT'}]
        with self.assertRaisesRegex(HTTPException, 'in-flight'):
            await backend.manage_lnd_connection(payload, self.request)
        self.payments = []
        self.channels = [{'pending_htlcs': [{'incoming': True}]}]
        with self.assertRaisesRegex(HTTPException, 'pending incoming or outgoing HTLCs'):
            await backend.manage_lnd_connection(payload, self.request)
        self.channels = []
        self.leases = [{'expiration': '3900000000'}]
        with self.assertRaisesRegex(HTTPException, 'locked coins'):
            await backend.manage_lnd_connection(payload, self.request)
        self.leases = []
        with backend._db_conn() as conn:
            conn.execute("""INSERT INTO wallet_intents VALUES (
                'token','request','lnd-default','fingerprint','unknown',0,0,'{}',NULL,NULL)""")
        with self.assertRaisesRegex(HTTPException, 'on-chain'):
            await backend.manage_lnd_connection(payload, self.request)
        with backend._db_conn() as conn:
            conn.execute("UPDATE wallet_intents SET status='broadcast'")
        backend._log_tx(payment_hash='unknown-submission', direction='outgoing', tx_type='offer',
                        amount_sat=21, status='pending')
        with self.assertRaisesRegex(HTTPException, 'pending or unconfirmed'):
            await backend.manage_lnd_connection(payload, self.request)
        with backend._db_conn() as conn:
            conn.execute("UPDATE tx_history SET status='settled'")
        with self.assertRaisesRegex(HTTPException, 'connection changed'):
            await backend.manage_lnd_connection(self.lifecycle_payload(phoenixd_revision='stale'), self.request)
        cfg = config.load_config()
        cfg['aliases']['later'] = {}
        config.save_config(cfg)
        with self.assertRaisesRegex(HTTPException, 'bindings changed'):
            await backend.manage_lnd_connection(payload, self.request)
        self.assertTrue(backend._lnd_is_enabled())
        self.assertFalse(self.secret_path.exists())

    async def test_node_managed_channels_and_accepted_onchain_operations_allow_pause(self):
        self.configure_lifecycle()
        await self.attach_phoenix()
        self.channels = [{'active': False, 'pending_htlcs': []}]
        # These are LND status snapshots, not BOLT12 Pay submissions awaiting
        # an acceptance result. Setup must not wait for block confirmations.
        self.pending_channels = {
            'pending_open_channels': [{'channel': {'local_balance': '100000'}}],
            'pending_closing_channels': [{'closing_txid': '11' * 32}],
            'pending_force_closing_channels': [{'blocks_til_maturity': 144}],
            'waiting_close_channels': [{'limbo_balance': '20000'}],
        }
        self.onchain_transactions = [{'tx_hash': '22' * 32, 'num_confirmations': 0}]
        with backend._db_conn() as db:
            db.execute("""INSERT INTO wallet_intents VALUES (
                'accepted','accepted-request','lnd-default','fingerprint','broadcast',0,0,'{}',?,NULL)""",
                ('22' * 32,))
            db.execute("""INSERT INTO wallet_accelerations VALUES (
                'sweep','sweep-request','lnd-default','fingerprint',?,'submitted',0,0,'{}',NULL,NULL)""",
                ('33' * 32,))
        cfg_before = config.load_config()
        with patch.object(backend, '_cloudflare_upsert_txt_record', side_effect=AssertionError('DNS write')):
            response = await backend.manage_lnd_connection(self.lifecycle_payload(), self.request)
        self.assertFalse(json.loads(response.body)['lnd_enabled'])
        self.assertNotIn('/v1/channels/pending', self.lnd_calls)
        self.assertNotIn('/v1/transactions', self.lnd_calls)
        self.assertEqual(config.load_config()['aliases'], cfg_before['aliases'])
        with backend._db_conn() as db:
            self.assertEqual(db.execute('SELECT status FROM wallet_intents').fetchone()[0], 'broadcast')
            self.assertEqual(db.execute('SELECT status FROM wallet_accelerations').fetchone()[0], 'submitted')

    async def test_liquidity_lnd_only_dual_paused_removed_and_resumed(self):
        self.configure_lifecycle()
        self.channels = [{'active': True, 'chan_id': '42', 'local_balance': '123',
                          'remote_balance': '456', 'capacity': '1000'}]
        response = await backend.api_liquidity(self.request)
        self.assertEqual(json.loads(response.body)['channels'][0]['outgoing_sat'], 123)
        phoenix_id = (await self.attach_phoenix())['phoenixd']['id']
        self.assertEqual(config.load_config()['lightning_backend']['active'], phoenix_id)
        response = await backend.api_liquidity(self.request)
        self.assertEqual(json.loads(response.body)['channels'][0]['channel_id'], '42')

        # A temporary outage is unavailable; persisted enablement is untouched.
        self.lnd_online = False
        with self.assertRaises(HTTPException) as error:
            await backend.api_liquidity(self.request)
        self.assertEqual((error.exception.status_code, error.exception.detail['code']), (503, 'lnd_unavailable'))
        self.assertTrue(backend._lnd_is_enabled())
        self.lnd_online = True
        await backend.manage_lnd_connection(self.lifecycle_payload(), self.request)
        self.lnd_calls.clear()
        with self.assertRaises(HTTPException) as error:
            await backend.api_liquidity(self.request)
        self.assertEqual((error.exception.status_code, error.exception.detail['code']), (409, 'lnd_disabled'))
        self.assertEqual(self.lnd_calls, [])
        await backend.manage_lnd_connection(self.lifecycle_payload('remove'), self.request)
        with self.assertRaises(HTTPException):
            await backend.api_liquidity(self.request)
        self.assertEqual(self.lnd_calls, [])
        await backend.manage_lnd_connection(self.lifecycle_payload('add'), self.request)
        response = await backend.api_liquidity(self.request)
        self.assertEqual(len(json.loads(response.body)['channels']), 1)
        self.assertEqual(config.load_config()['lightning_backend']['active'], phoenix_id)

    async def test_config_only_backend_status_never_probes_either_node(self):
        self.configure_lifecycle()
        await self.attach_phoenix()
        with (patch.object(backend, '_lnd_getinfo', side_effect=AssertionError('LND probe')),
              patch.object(backend.lightning_backends, 'checked_client', side_effect=AssertionError('Phoenix probe'))):
            for enabled in (True, False):
                cfg = config.load_config()
                cfg['lightning_backend']['lnd']['enabled'] = enabled
                config.save_config(cfg)
                response = await backend.get_lightning_backend(self.request, probe=False)
                data = json.loads(response.body)
                self.assertEqual(data['lnd_enabled'], enabled)
                self.assertNotIn('lnd_reachable', data)
                self.assertNotIn('phoenixd_reachable', data)
                self.assertNotIn('password', data['phoenixd'])
                self.assertIn('no-store', response.headers['cache-control'])

    async def test_recovery_probe_contacts_only_its_enabled_target(self):
        self.configure_lifecycle()
        phoenix_id = (await self.attach_phoenix())['phoenixd']['id']
        with patch.object(backend.lightning_backends, 'checked_client', side_effect=AssertionError('Phoenix probe')):
            response = await backend.get_lightning_backend(self.request, probe_backend='lnd-default')
            data = json.loads(response.body)
            self.assertTrue(data['lnd_reachable'])
            self.assertNotIn('phoenixd_reachable', data)
        with patch.object(backend, '_lnd_getinfo', side_effect=AssertionError('LND probe')):
            response = await backend.get_lightning_backend(self.request, probe_backend=phoenix_id)
            data = json.loads(response.body)
            self.assertTrue(data['phoenixd_reachable'])
            self.assertNotIn('lnd_reachable', data)
            cfg = config.load_config()
            cfg['lightning_backend']['lnd']['enabled'] = False
            config.save_config(cfg)
            response = await backend.get_lightning_backend(self.request, probe_backend='lnd-default')
            self.assertFalse(json.loads(response.body)['lnd_reachable'])
            with self.assertRaises(HTTPException) as error:
                await backend.get_lightning_backend(self.request, probe_backend='unknown-wallet')
            self.assertEqual(error.exception.status_code, 400)
