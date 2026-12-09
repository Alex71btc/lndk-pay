"""RC12 cleanup with real SQLite and simulated Cloudflare HTTP only."""
from contextlib import closing
import json
import sqlite3
import unittest
from unittest.mock import patch

import httpx

from backend import app, privacy_cleanup as cleanup
from tests import test_privacy_cleanup as fixtures

LND, PHOENIX = fixtures.LND, fixtures.PHOENIX
PUBLIC = 'old.user._bitcoin-payment.pay.example'
ALIAS = 'old-alias.user._bitcoin-payment.pay.example'
HISTORY = 'saved.user._bitcoin-payment.pay.example'


class PrivacyDnsTests(unittest.IsolatedAsyncioTestCase):
    setUp = fixtures.OfflineCleanupTests.setUp
    read = fixtures.OfflineCleanupTests.read

    def configure(self):
        cfg = self.read(self.cfg)
        cfg.update(dns_mode='cloudflare', cloudflare={
            'enabled':True, 'zone_id':'zone', 'zone_name':'example', 'api_token':'test-only-token'})
        cfg['aliases']['old-alias'].update(last_offer='lno1lnd', dns_name=ALIAS)
        cfg['aliases']['other-alias']['last_offer'] = 'lno1phoenix'
        self.cfg.write_text(json.dumps(cfg))
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute("UPDATE offer_history SET offer='lno1lnd' WHERE id='lnd'")
            conn.execute("UPDATE offer_history SET offer='lno1phoenix' WHERE id='phoenix'")
            conn.execute("UPDATE backend_objects SET identifier='lno1phoenix' WHERE backend_id=?",(PHOENIX,))
            conn.execute("UPDATE history_bip353 SET dns_name=?, alias='saved' WHERE history_id='lnd'",(HISTORY,))
            conn.commit()
        self.remote = {}
        for ident, name, offer in [('default',PUBLIC,'lno1lnd'), ('alias',ALIAS,'lno1lnd'),
                                  ('saved',HISTORY,'lno1lnd'), ('foreign',PUBLIC,'lno1foreign')]:
            self.remote[ident] = {'id':ident,'name':name,'type':'TXT','content':f'"bitcoin:?lno={offer}"'}
        self.calls = []
        self.fail_id = None
        self.on_get = None
        self.client = httpx.AsyncClient

    def respond(self, request):
        self.calls.append((request.method,request.url.path,request.url.params))
        self.assertEqual(request.url.host,'api.cloudflare.com')
        ident = request.url.path.rsplit('/',1)[-1]
        if ident == 'dns_records':
            self.assertEqual(request.method,'GET')
            result = [dict(r) for r in self.remote.values() if r['name'] == request.url.params['name']]
            return httpx.Response(200,json={'success':True,'result':result})
        if request.method == 'GET':
            if self.on_get:
                self.on_get(ident)
            record = self.remote.get(ident)
            return httpx.Response(200,json={'success':True,'result':record}) if record else httpx.Response(404)
        self.assertEqual(request.method,'DELETE')
        if self.fail_id == ident:
            raise httpx.ReadTimeout('simulated timeout; test-only-token must never be logged')
        self.remote.pop(ident,None)
        return httpx.Response(200,json={'success':True})

    async def apply(self):
        with (patch.object(app,'_privacy_store',return_value=self.store),
              patch.object(app.httpx,'AsyncClient',side_effect=lambda **kwargs:
                           self.client(transport=httpx.MockTransport(self.respond),**kwargs))):
            await app._apply_privacy_cleanup_at_startup()

    def test_plan_includes_default_history_alias_and_legacy_zone_root(self):
        self.configure()
        with closing(sqlite3.connect(self.db)) as conn:
            records = cleanup.dns_cleanup_records(conn,self.read(self.cfg),LND)
        self.assertEqual(records,{PUBLIC:{'lno1lnd'}, ALIAS:{'lno1lnd'}, HISTORY:{'lno1lnd'},
                                 'old-alias.user._bitcoin-payment.example':{'lno1lnd'}})

    def test_recorded_alias_zone_mismatch_is_not_authorized_in_current_zone(self):
        self.configure()
        cfg = self.read(self.cfg)
        cfg['aliases']['old-alias'].update(dns_zone_id='previous-zone',
                                          dns_content=app.build_bip353_txt_value('lno1lnd'))
        with closing(sqlite3.connect(self.db)) as conn:
            records = cleanup.dns_cleanup_records(conn,cfg,LND)
        self.assertEqual(records[ALIAS], set())
        self.assertNotIn('old-alias.user._bitcoin-payment.example', records)

    def test_recorded_history_zone_or_offer_mismatch_is_not_authorized(self):
        self.configure()
        cfg = self.read(self.cfg)
        with closing(sqlite3.connect(self.db)) as conn:
            for zone, offer in [('previous-zone','lno1lnd'), ('zone','lno1external')]:
                conn.execute("UPDATE history_bip353 SET dns_zone_id=?, published_offer=? WHERE history_id='lnd'",
                             (zone, offer))
                self.assertEqual(cleanup.dns_cleanup_records(conn,cfg,LND)[HISTORY], set())
            conn.execute("UPDATE history_bip353 SET dns_zone_id='zone', published_offer='lno1lnd' WHERE history_id='lnd'")
            self.assertEqual(cleanup.dns_cleanup_records(conn,cfg,LND)[HISTORY], {'lno1lnd'})

    def test_conflicting_offer_ownership_never_authorizes_dns_deletion(self):
        self.configure()
        cfg = self.read(self.cfg)
        cfg['aliases']['other-alias']['last_offer'] = 'lno1lnd'
        with closing(sqlite3.connect(self.db)) as conn:
            self.assertTrue(all(not offers for offers in cleanup.dns_cleanup_records(conn,cfg,LND).values()))

    def test_schedule_is_offline_and_rejects_missing_cloudflare_credentials(self):
        self.configure()
        cfg = self.read(self.cfg); cfg['cloudflare']['api_token'] = ''
        self.cfg.write_text(json.dumps(cfg))
        before = self.cfg.read_bytes(), self.db.read_bytes()
        with self.assertRaises(cleanup.CleanupBlocked):
            self.store.schedule(LND)
        self.assertEqual(self.store.status(),'idle')
        self.assertEqual(before,(self.cfg.read_bytes(),self.db.read_bytes()))

    def test_local_purge_cannot_bypass_cloudflare_phase(self):
        self.configure(); self.store.schedule(LND)
        before = self.cfg.read_bytes(), self.db.read_bytes()
        with self.assertRaises(cleanup.CleanupBlocked):
            self.store.apply_at_startup()
        self.assertEqual(before,(self.cfg.read_bytes(),self.db.read_bytes()))

    def test_offer_history_and_public_info_use_original_provenance(self):
        self.configure()
        with patch.object(app,'DB_PATH',self.db):
            history = {item['id']:item['backend_id'] for item in app.list_offer_history()}
            self.assertEqual(history,{'lnd':LND,'phoenix':PHOENIX})
            cfg = self.read(self.cfg)
            self.assertEqual(app._known_offer_backend_name('lno1lnd',cfg),'LND')
            self.assertEqual(app._known_offer_backend_name('lno1phoenix',cfg),'Phoenixd')
            self.assertIsNone(app._known_offer_backend_name('lno1foreign',cfg))

    async def test_default_and_aliases_deleted_foreign_records_and_other_wallet_preserved(self):
        self.configure(); self.store.schedule(LND)
        await self.apply()
        self.assertEqual(set(self.remote),{'foreign'})
        self.assertEqual(self.store.status(),'complete')
        self.assertEqual(self.store.read_job()['manual_dns_count'],1)
        self.assertEqual(set(self.read(self.cfg)['aliases']),{'other-alias'})
        with closing(sqlite3.connect(self.db)) as conn:
            self.assertEqual(cleanup.inspect_database(conn,PHOENIX)['offer_history'],1)
        self.assertNotIn('backend_id',self.store.read_job())
        self.assertNotIn('pay.example',self.store.job.read_text())
        calls = len(self.calls)
        await self.apply()
        self.assertEqual(len(self.calls),calls)

    async def test_partial_remote_failure_keeps_all_local_evidence_and_retries(self):
        self.configure(); self.store.schedule(LND)
        before = self.cfg.read_bytes(), self.nwc.read_bytes(), self.db.read_bytes()
        self.fail_id = 'saved'
        with self.assertRaisesRegex(cleanup.CleanupBlocked,'Restart the app') as error:
            await self.apply()
        self.assertNotIn('test-only-token',str(error.exception))
        self.assertNotIn('pay.example',str(error.exception))
        self.assertEqual(self.store.status(),'applying')
        self.assertEqual(before,(self.cfg.read_bytes(),self.nwc.read_bytes(),self.db.read_bytes()))
        self.assertNotIn('alias',self.remote)
        self.fail_id = None
        await self.apply()
        self.assertEqual(set(self.remote),{'foreign'})
        self.assertEqual(self.store.status(),'complete')

    async def test_record_changed_since_listing_is_preserved(self):
        self.configure(); self.store.schedule(LND)
        def change(ident):
            if ident == 'default': self.remote[ident]['content'] = '"bitcoin:?lno=lno1newowner"'
        self.on_get = change
        await self.apply()
        self.assertIn('default',self.remote)
        self.assertFalse(any(method == 'DELETE' and path.endswith('/default') for method,path,_ in self.calls))

    async def test_disappeared_record_is_idempotent(self):
        self.configure(); self.store.schedule(LND)
        self.on_get = lambda ident: self.remote.pop(ident,None)
        await self.apply()
        self.assertEqual(self.store.status(),'complete')
        self.assertFalse(any(method == 'DELETE' for method,_,_ in self.calls))

    async def test_outside_zone_and_unproven_legacy_default_are_preserved(self):
        self.configure()
        cfg = self.read(self.cfg)
        cfg['public_bolt12_address'] = 'unknown@outside.example.org'
        self.cfg.write_text(json.dumps(cfg))
        self.store.schedule(LND)
        await self.apply()
        self.assertTrue(all('outside.example.org' not in str(params) for _,_,params in self.calls))
        self.assertGreater(self.store.read_job()['manual_dns_count'],0)

    async def test_unknown_offer_at_default_address_is_never_claimed(self):
        self.configure()
        self.remote['default']['content'] = '"bitcoin:?lno=lno1untracked"'
        self.store.schedule(LND)
        await self.apply()
        self.assertIn('default',self.remote)
        self.assertEqual(self.store.read_job()['manual_dns_count'],1)

    async def test_new_default_publication_without_generated_history_is_cleaned(self):
        self.configure()
        cfg = self.read(self.cfg)
        app._remember_public_bip353(cfg,PUBLIC,'lno1default',LND,cfg['cloudflare'])
        self.cfg.write_text(json.dumps(cfg))
        self.remote['default']['content'] = '"bitcoin:?lno=lno1default"'
        self.store.schedule(LND)
        await self.apply()
        self.assertNotIn('default',self.remote)
        self.assertEqual(self.read(self.cfg)['bip353_publications'],[])

    async def test_phoenix_cleanup_also_withdraws_its_standard_address(self):
        self.configure()
        cfg = self.read(self.cfg)
        cfg['lightning_backend'].update(active=LND,phoenixd=None,detached_phoenixd={'othernode':PHOENIX})
        cfg['lightning_backend']['lnd'].update(enabled=True,removed=False,access_requested=True)
        cfg['public_receiving_backend_id'] = PHOENIX
        self.cfg.write_text(json.dumps(cfg))
        self.remote['default']['content'] = '"bitcoin:?lno=lno1phoenix"'
        self.store.schedule(PHOENIX)
        await self.apply()
        self.assertNotIn('default',self.remote)
        self.assertIn('alias',self.remote)
        self.assertIn('saved',self.remote)
        self.assertIn('old-alias',self.read(self.cfg)['aliases'])

    async def test_manual_dns_never_makes_http_requests(self):
        self.configure()
        cfg = self.read(self.cfg); cfg['dns_mode'] = 'manual'; self.cfg.write_text(json.dumps(cfg))
        self.store.schedule(LND)
        await self.apply()
        self.assertEqual(self.calls,[])
        self.assertEqual(self.store.read_job()['manual_dns_count'],4)

    async def test_local_write_failure_after_dns_does_not_repeat_remote_calls(self):
        self.configure(); self.store.schedule(LND)
        original = cleanup._write_json
        def interrupted(path,value):
            if path == self.nwc: raise OSError('interrupted local write')
            return original(path,value)
        with patch.object(cleanup,'_write_json',side_effect=interrupted):
            with self.assertRaises(OSError): await self.apply()
        calls = len(self.calls)
        self.assertTrue(self.store.read_job()['dns_complete'])
        await self.apply()
        self.assertEqual(len(self.calls),calls)
        self.assertEqual(self.store.status(),'complete')

    async def test_pagination_reads_all_pages_before_deleting(self):
        self.configure()
        def respond(request):
            page = request.url.params['page']
            return httpx.Response(200,json={'success':True,'result':[{'id':page}],
                                           'result_info':{'total_pages':2}})
        with patch.object(app.httpx,'AsyncClient',side_effect=lambda **kwargs:
                          self.client(transport=httpx.MockTransport(respond),**kwargs)):
            records = await app._cloudflare_lookup_txt_records(name=PUBLIC,
                        cloudflare_config=app._saved_cloudflare_config(self.read(self.cfg)))
        self.assertEqual(records,[{'id':'1'},{'id':'2'}])

    async def test_malformed_or_denied_lookup_does_not_allow_local_deletion(self):
        self.configure(); self.store.schedule(LND)
        before = self.cfg.read_bytes(), self.db.read_bytes()
        for payload in ({'success':False,'result':[]}, {'success':True,'result':'invalid'}, []):
            with self.subTest(payload=payload):
                with patch.object(self,'respond',return_value=httpx.Response(200,json=payload)):
                    with self.assertRaises(cleanup.CleanupBlocked): await self.apply()
                self.assertEqual(before,(self.cfg.read_bytes(),self.db.read_bytes()))
