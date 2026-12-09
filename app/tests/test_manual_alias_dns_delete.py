"""Manual alias deletion must preserve ownership and be retryable."""
import asyncio
import copy
import unittest
from unittest.mock import AsyncMock, patch

import httpx
from fastapi import HTTPException
from backend import app as owner, config, lightning_backends

NAME = 'tip.user._bitcoin-payment.wallet.example'
OFFER = 'lno1owned'
CF = {'enabled': True, 'zone_id': 'zone', 'zone_name': 'example', 'api_token': 'fixture'}


class ManualAliasDnsDeleteTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.cfg = {
            'dns_mode': 'cloudflare', 'cloudflare': copy.deepcopy(CF),
            'aliases': {'tip': {'published': True, 'last_offer': OFFER,
                                'dns_name': NAME, 'dns_zone_id': CF['zone_id'],
                                'dns_content': owner.build_bip353_txt_value(OFFER)}},
        }
        def save(value, *, expected_config):
            self.cfg = config._merge_setup_changes(self.cfg, value, expected_config)
        for name, value in {
            'require_pay_auth': lambda request: None,
            '_require_csrf': lambda request: None,
            '_assert_no_pending_privacy_cleanup': lambda: None,
            'load_config': lambda: copy.deepcopy(self.cfg),
            'save_config': save,
            '_build_alias_response': lambda name, alias: {'name': name},
            'list_all_history_bip353': lambda: [],
            'PUBLIC_BIP353_ADDRESS': '',
        }.items():
            self.enterContext(patch.object(owner, name, value))
        self.enterContext(patch.object(lightning_backends, 'CONFIG_LOCK', asyncio.Lock()))
        self.delete_dns = self.enterContext(patch.object(owner, '_cloudflare_delete_txt_record',
            AsyncMock(return_value={'deleted_record_ids': ['mine'], 'retained_bolt12': False})))

    async def delete(self, dns=True):
        return await owner.delete_alias('tip', None, delete_dns=dns)

    async def test_exact_recorded_scope_and_retirement_after_success(self):
        async def remote(**kwargs):
            self.assertIn('tip', self.cfg['aliases'])
            self.cfg['pending_zaps'] = {'new': {}}
            return {'deleted_record_ids': ['mine'], 'retained_bolt12': False}
        self.delete_dns.side_effect = remote
        self.assertTrue((await self.delete())['ok'])
        self.delete_dns.assert_awaited_once_with(name=NAME, cloudflare_config=CF,
                                                expected_offers={OFFER}, recheck=True)
        self.assertEqual(self.cfg['aliases'], {})
        self.assertEqual(self.cfg['retired_payment_aliases'], ['tip'])
        self.assertEqual(self.cfg['pending_zaps'], {'new': {}})

    async def test_timeout_keeps_evidence_and_retry_succeeds(self):
        before = copy.deepcopy(self.cfg)
        self.delete_dns.side_effect = httpx.ReadTimeout('fixture-secret')
        with self.assertRaises(HTTPException) as error:
            await self.delete()
        self.assertEqual(error.exception.status_code, 502)
        self.assertNotIn('fixture-secret', str(error.exception.detail))
        self.assertEqual(self.cfg, before)
        self.delete_dns.side_effect = None
        self.delete_dns.return_value = {'deleted_record_ids': [], 'retained_bolt12': False}
        self.assertTrue((await self.delete())['ok'])
        self.assertEqual(self.cfg['aliases'], {})

    async def test_provider_http_error_is_sanitized_and_preserves_ownership(self):
        before = copy.deepcopy(self.cfg)
        self.delete_dns.side_effect = HTTPException(502, 'provider-body-fixture')
        with self.assertRaises(HTTPException) as error:
            await self.delete()
        self.assertEqual(error.exception.status_code, 502)
        self.assertNotIn('provider-body-fixture', str(error.exception.detail))
        self.assertEqual(self.cfg, before)

    async def test_foreign_payment_record_conflict_retains_alias(self):
        before = copy.deepcopy(self.cfg)
        self.delete_dns.return_value = {'deleted_record_ids': ['mine'], 'retained_bolt12': True}
        with self.assertRaises(HTTPException) as error:
            await self.delete()
        self.assertEqual(error.exception.status_code, 409)
        self.assertEqual(self.cfg, before)

    async def test_wrong_zone_name_content_or_missing_legacy_binding_never_deletes(self):
        original = copy.deepcopy(self.cfg)
        for changes in ({'dns_zone_id': 'different-zone'}, {'dns_zone_id': None},
                        {'dns_name': 'tip.user._bitcoin-payment.other.test'},
                        {'dns_name': 'another.user._bitcoin-payment.wallet.example'},
                        {'dns_content': 'bitcoin:?lno=lno1foreign'}, {'dns_content': None},
                        {'last_offer': None}):
            with self.subTest(changes=changes):
                self.cfg = copy.deepcopy(original)
                self.cfg['aliases']['tip'].update(changes)
                before = copy.deepcopy(self.cfg)
                with self.assertRaises(HTTPException) as error:
                    await self.delete()
                self.assertEqual(error.exception.status_code, 409)
                self.assertEqual(self.cfg, before)
        self.delete_dns.assert_not_awaited()

    async def test_local_only_deletion_remains_available_for_legacy_alias(self):
        self.cfg['aliases']['tip'].pop('dns_zone_id')
        self.assertIsNone((await self.delete(False))['dns_deleted'])
        self.delete_dns.assert_not_awaited()
        self.assertEqual(self.cfg['aliases'], {})
        self.assertEqual(self.cfg['retired_payment_aliases'], ['tip'])

    async def test_shared_dns_names_are_not_deleted(self):
        original = copy.deepcopy(self.cfg)
        for changes in ({'public_bolt12_address': 'tip@wallet.example'},
                        {'bip353_publications': [{'dns_name': NAME}]},
                        {'aliases': {**original['aliases'], 'other': {'dns_name': NAME}}}):
            with self.subTest(changes=changes):
                self.cfg = copy.deepcopy(original)
                self.cfg.update(changes)
                with self.assertRaises(HTTPException) as error:
                    await self.delete()
                self.assertEqual(error.exception.status_code, 409)
        self.cfg = original
        with patch.object(owner, 'list_all_history_bip353', return_value=[{'dns_name': NAME}]):
            with self.assertRaises(HTTPException) as error:
                await self.delete()
            self.assertEqual(error.exception.status_code, 409)
        self.delete_dns.assert_not_awaited()

    async def test_concurrent_alias_change_is_not_removed_after_provider_call(self):
        async def remote(**kwargs):
            self.cfg['aliases']['tip']['description'] = 'updated'
            return {'deleted_record_ids': ['mine'], 'retained_bolt12': False}
        self.delete_dns.side_effect = remote
        with self.assertRaises(HTTPException) as error:
            await self.delete()
        self.assertEqual(error.exception.status_code, 409)
        self.assertEqual(self.cfg['aliases']['tip']['description'], 'updated')
        self.assertNotIn('retired_payment_aliases', self.cfg)


class ManualAliasProviderTests(unittest.IsolatedAsyncioTestCase):
    async def test_recheck_keeps_foreign_txt_changed_record_and_retry_404(self):
        def record(ident, content):
            return {'id': ident, 'name': NAME, 'type': 'TXT', 'content': content}
        expected = owner.build_bip353_txt_value(OFFER)
        listed = [record('mine', expected), record('foreign', 'other TXT'),
                  record('changed', expected), record('gone', expected),
                  record('gone-at-delete', expected)]
        calls = []
        def respond(request):
            ident = request.url.path.rsplit('/', 1)[-1]
            calls.append((request.method, ident))
            if ident == 'dns_records':
                self.assertEqual(request.url.params['name'], NAME)
                return httpx.Response(200, json={'success': True, 'result': listed})
            if request.method == 'GET':
                if ident == 'gone':
                    return httpx.Response(404)
                value = next(r for r in listed if r['id'] == ident)
                if ident == 'changed':
                    value = record(ident, 'bitcoin:?lno=lno1foreign')
                return httpx.Response(200, json={'success': True, 'result': value})
            self.assertEqual(request.method, 'DELETE')
            self.assertIn(ident, {'mine', 'gone-at-delete'})
            return httpx.Response(404) if ident == 'gone-at-delete' else httpx.Response(200, json={'success': True})
        original_client = httpx.AsyncClient
        with patch.object(owner.httpx, 'AsyncClient', side_effect=lambda **kwargs:
                original_client(transport=httpx.MockTransport(respond), **kwargs)):
            result = await owner._cloudflare_delete_txt_record(name=NAME, cloudflare_config=CF,
                                                              expected_offers={OFFER}, recheck=True)
        self.assertEqual(result['deleted_record_ids'], ['mine'])
        self.assertTrue(result['retained_bolt12'])
        self.assertEqual([ident for method, ident in calls if method == 'DELETE'], ['mine', 'gone-at-delete'])


if __name__ == '__main__':
    unittest.main()
