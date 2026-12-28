"""Exercise the offline SQL primitive against the actual application DDL."""
import ast
from contextlib import closing
import json
from tempfile import TemporaryDirectory
from unittest.mock import patch
from pathlib import Path
import sqlite3
import unittest

from backend import privacy_cleanup as cleanup

LND = 'lnd-default'
PHOENIX = 'phoenixd-' + 'a' * 32
APP = Path(__file__).resolve().parents[1]


def database():
    conn = sqlite3.connect(':memory:')
    # Read the exact CREATE TABLE statements from current production sources.
    # This keeps the scope audit effective even when optional dependencies are absent.
    for name in ('app', 'wallet', 'wallet_acceleration', 'wallet_explorer',
                 'wallet_notifications', 'wallet_tls', 'wallet_rates', 'wallet_fiat_history',
                 'companion_push', 'nwc_budget', 'amp_payments', 'amp_incoming'):
        source = ast.parse((APP / 'backend' / (name + '.py')).read_text())
        for node in ast.walk(source):
            if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
                continue
            if 'CREATE TABLE IF NOT EXISTS' not in node.value or 'tx_history_backend_migration' in node.value:
                continue
            if node.value.lstrip().startswith('CREATE TABLE IF NOT EXISTS'):
                conn.executescript(node.value)
    migration = next(node for node in ast.parse((APP / "backend/lightning_backends.py").read_text()).body
                     if isinstance(node, ast.FunctionDef) and node.name == "migrate_history")
    namespace = {}
    exec(compile(ast.Module(body=[migration], type_ignores=[]), "migration", "exec"), namespace)
    namespace["migrate_history"](conn)
    evidence = next(node for node in ast.parse((APP / "backend/app.py").read_text()).body
                    if isinstance(node, ast.FunctionDef) and node.name == "_ensure_history_dns_evidence_columns")
    exec(compile(ast.Module(body=[evidence], type_ignores=[]), "history-evidence", "exec"), namespace)
    namespace["_ensure_history_dns_evidence_columns"](conn)
    conn.commit()
    return conn


def fill(conn, backend_id, suffix):
    conn.execute('''INSERT OR IGNORE INTO wallet_historical_quotes
        (id,provider,currency,reference_at,interval_seconds,rate,basis,fetched_at)
        VALUES (1,'kraken','eur',1000,60,'45000','minute_close',1000)''')
    conn.execute('''INSERT INTO wallet_fiat_references
        (reference_key,quote_id,previous_quote_id,backend_id)
        VALUES (?,1,NULL,?)''', ('fiat-' + suffix, backend_id))
    w = 'wallet-' + suffix
    conn.execute('INSERT INTO tx_history(payment_hash,direction,type,amount_sat,status,backend_id) VALUES (?,?,?,?,?,?)',
                 (suffix, 'outgoing', 'payment', 21, 'settled', backend_id))
    conn.execute('INSERT INTO offer_history(id,offer) VALUES (?,?)', (suffix, 'offer-' + suffix))
    if backend_id != LND:
        conn.execute('INSERT INTO backend_objects VALUES (?,?,?)', ('offer', 'offer-' + suffix, backend_id))
    conn.execute('INSERT INTO history_bip353(history_id,alias,address,dns_name,created_at) VALUES (?,?,?,?,?)', (suffix, suffix, suffix, suffix, 'now'))
    conn.execute('INSERT INTO wallet_notification_wallets(wallet_id,backend_id,node_id,network,started_at) VALUES (?,?,?,?,?)', (w,backend_id,'node-'+suffix,'mainnet',1))
    conn.execute('INSERT INTO wallet_notification_transactions VALUES (?,?,?)', (w,'tx-'+suffix,'{}'))
    conn.execute('INSERT INTO wallet_notification_events(id,wallet_id,backend_id,network,txid,stage,amount_sat,direction,created_at) VALUES (?,?,?,?,?,?,?,?,?)', (suffix,w,backend_id,'mainnet',suffix,'received',21,'incoming',1))
    conn.execute('INSERT INTO wallet_explorer_deposits VALUES (?,?,?,?,?,?)', (w,'source',suffix,'{}',1,1))
    conn.execute('INSERT INTO wallet_receive_addresses(wallet_id,backend_id,network,address,origin,created_at) VALUES (?,?,?,?,?,?)', (w,backend_id,'mainnet',suffix,'test',1))
    conn.execute('INSERT INTO wallet_explorer_settings(wallet_id,backend_id,network,source,enabled,generation) VALUES (?,?,?,?,?,?)', (w,backend_id,'mainnet','source',1,'gen'))
    conn.execute('INSERT INTO wallet_explorer_cursors VALUES (?,?,?,?)', (w,'source',suffix,'cursor'))
    conn.execute('INSERT INTO wallet_splice_events VALUES (?,?,?,?,?)', (w,suffix,'{}',1,1))
    conn.execute('INSERT INTO wallet_activity_times VALUES (?,?,?,?,?)', (backend_id,w,suffix,1,'test'))
    conn.execute('INSERT INTO wallet_intents(token,request_id,backend_id,fingerprint,status,created_at,expires_at,data) VALUES (?,?,?,?,?,?,?,?)', (suffix,suffix,backend_id,w,'submitted',1,1,'{}'))
    conn.execute('INSERT INTO wallet_accelerations(token,request_id,backend_id,fingerprint,parent_txid,status,created_at,expires_at,data) VALUES (?,?,?,?,?,?,?,?,?)', (suffix,suffix,backend_id,w,suffix,'submitted',1,1,'{}'))
    if backend_id != LND:
        conn.execute('INSERT INTO companion_phoenixd_push_start VALUES (?,?)', (backend_id,1))
    for key in ((suffix if backend_id == LND else backend_id+':'+suffix), backend_id+':onchain:'+suffix):
        conn.execute('INSERT INTO companion_push_events VALUES (?,?,?,?)', (key,key,'{}',1))
        conn.execute('INSERT INTO companion_push_deliveries(event_id,device_id,next_attempt_at) VALUES (?,?,?)', (key,'shared-device',1))
    conn.commit()


class PrivacyCleanupTests(unittest.TestCase):
    def setUp(self):
        self.conn = database()
        self.addCleanup(self.conn.close)
        self.conn.execute('INSERT INTO companion_devices(id,name,token_hash,endpoint,p256dh,auth,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)', ('shared-device','phone','hash','endpoint','pub','auth',1,1))
        fill(self.conn,LND,'lnd')
        fill(self.conn,PHOENIX,'phoenix')
        self.conn.execute('INSERT INTO contacts(alias,created_at,updated_at) VALUES (?,?,?)', ('shared',1,1))
        self.conn.commit()

    def snapshot(self):
        return tuple(self.conn.iterdump())

    def test_read_only_preview(self):
        before = self.snapshot()
        counts = cleanup.inspect_database(self.conn,LND)
        self.assertEqual(counts['offer_history'],1)
        self.assertEqual(counts['companion_push_events'],2)
        self.assertEqual(before,self.snapshot())

    def scoped_snapshot(self, backend_id):
        return {table: tuple(self.conn.execute(f'SELECT * FROM {table} WHERE {where} ORDER BY rowid', args))
                for table, where, args in cleanup._scoped_predicates(backend_id)}

    def test_lnd_removal_preserves_phoenix(self):
        before = self.scoped_snapshot(PHOENIX)
        cleanup.purge_database(self.conn,LND)
        self.assertFalse(any(cleanup.inspect_database(self.conn,LND).values()))
        self.assertEqual(before,self.scoped_snapshot(PHOENIX))
        self.assertEqual(self.conn.execute('SELECT id FROM companion_devices').fetchall(), [('shared-device',)])
        self.assertEqual(self.conn.execute('SELECT alias FROM contacts').fetchall(),[('shared',)])
        self.assertEqual(cleanup.purge_database(self.conn,LND)['tx_history'],0)

    def test_phoenix_removal_preserves_legacy_lnd(self):
        before = self.scoped_snapshot(LND)
        cleanup.purge_database(self.conn,PHOENIX)
        self.assertFalse(any(cleanup.inspect_database(self.conn,PHOENIX).values()))
        self.assertEqual(before,self.scoped_snapshot(LND))

    def test_historical_fiat_cleanup_preserves_shared_quotes(self):
        for removed, retained in ((LND, PHOENIX), (PHOENIX, LND)):
            with self.subTest(removed=removed):
                with closing(database()) as conn:
                    fill(conn, LND, 'lnd')
                    fill(conn, PHOENIX, 'phoenix')
                    counts = cleanup.purge_database(conn, removed)
                    self.assertEqual(counts['wallet_fiat_references'], 1)
                    self.assertEqual(conn.execute(
                        'SELECT backend_id FROM wallet_fiat_references'
                    ).fetchall(), [(retained,)])
                    self.assertEqual(conn.execute(
                        'SELECT count(*) FROM wallet_historical_quotes'
                    ).fetchone()[0], 1)

    def test_unknown_fiat_ownership_blocks_cleanup(self):
        self.conn.execute(
            "UPDATE wallet_fiat_references SET backend_id='unclassified'")
        self.conn.commit()
        before = self.snapshot()
        with self.assertRaises(cleanup.CleanupBlocked):
            cleanup.purge_database(self.conn, LND)
        self.assertEqual(before, self.snapshot())

    def test_pending_payment_blocks_all_deletion(self):
        self.conn.execute("UPDATE tx_history SET status='pending' WHERE backend_id=?",(LND,))
        self.conn.commit()
        before = self.snapshot()
        with self.assertRaises(cleanup.CleanupBlocked):
            cleanup.purge_database(self.conn,LND)
        self.assertEqual(before,self.snapshot())

    def test_future_schema_blocks_deletion(self):
        self.conn.execute('CREATE TABLE unclassified_data (backend_id TEXT)')
        self.conn.commit()
        before = self.snapshot()
        with self.assertRaises(cleanup.CleanupBlocked):
            cleanup.purge_database(self.conn,LND)
        self.assertEqual(before,self.snapshot())

    def test_sql_failure_rolls_back(self):
        self.conn.execute("CREATE TRIGGER fail_delete BEFORE DELETE ON tx_history BEGIN SELECT RAISE(ABORT,'test'); END")
        self.conn.commit()
        before = self.snapshot()
        with self.assertRaises(sqlite3.IntegrityError):
            cleanup.purge_database(self.conn,LND)
        self.assertEqual(before,self.snapshot())

    def test_pending_onchain_blocks_all_deletion(self):
        self.conn.execute("UPDATE wallet_intents SET status='unknown' WHERE backend_id=?", (PHOENIX,))
        self.conn.commit()
        before = self.snapshot()
        with self.assertRaises(cleanup.CleanupBlocked):
            cleanup.purge_database(self.conn,PHOENIX)
        self.assertEqual(before,self.snapshot())

    def test_cross_backend_wallet_id_blocks_deletion(self):
        self.conn.execute("UPDATE wallet_explorer_settings SET backend_id=? WHERE wallet_id='wallet-lnd'", (PHOENIX,))
        self.conn.commit()
        before = self.snapshot()
        with self.assertRaises(cleanup.CleanupBlocked):
            cleanup.purge_database(self.conn,LND)
        self.assertEqual(before,self.snapshot())

    def test_orphan_wallet_data_blocks_deletion(self):
        self.conn.execute("INSERT INTO wallet_notification_transactions VALUES ('orphan','tx','{}')")
        self.conn.commit()
        before = self.snapshot()
        with self.assertRaises(cleanup.CleanupBlocked):
            cleanup.purge_database(self.conn,LND)
        self.assertEqual(before,self.snapshot())


class OfflineCleanupTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name); self.cfg=self.root/'config.json'
        self.db=self.root/'bolt12pay.db'; self.nwc=self.root/'config/nwc_connections.json'
        self.nwc.parent.mkdir()
        source=database()
        self.addCleanup(source.close)
        source.execute('INSERT INTO companion_devices(id,name,token_hash,endpoint,p256dh,auth,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)', ('shared-device','phone','hash','endpoint','pub','auth',1,1))
        fill(source,LND,'lnd'); fill(source,PHOENIX,'phoenix')
        with closing(sqlite3.connect(self.db)) as target: source.backup(target)
        self.cfg.write_text(json.dumps({
          'lightning_backend':{'active':PHOENIX,'lnd':{'removed':True,'enabled':False,'access_requested':False,'node_id':'oldnode','network':'mainnet','revision':'r1','local_key_required':True},
                               'phoenixd':{'id':PHOENIX,'node_id':'othernode','password':'other-secret'},'lifecycle_version':1},
          'public_receiving_backend_id':LND,'public_bolt12_address':'old@pay.example','public_lnurl_address':'old-lnurl@pay.example',
          'aliases':{'old-alias':{'description':'old data'},'other-alias':{'backend_id':PHOENIX,'description':'preserved'}},
          'pending_zaps':{'old-zap':{'comment':'old'},'other-zap':{'backend_id':PHOENIX,'comment':'preserved'}},
          'nostr':{'name_map':{'shared':'shared-npub'}}}))
        self.nwc.write_text(json.dumps([{'id':'old-nwc','client_secret_encrypted':'old-secret'},
                                        {'id':'other-nwc','backend_id':PHOENIX,'client_secret_encrypted':'other-secret'}]))
        self.store=cleanup.CleanupStore(self.root,self.cfg,self.db,self.nwc)

    def read(self,path): return json.loads(path.read_text())

    def test_schedule_is_nondestructive_and_startup_purges_lnd(self):
        direct_cfg = self.read(self.cfg)
        direct_cfg['public_standard_offer'] = {'offer': 'lno1qqqqq', 'backend_id': LND}
        self.cfg.write_text(json.dumps(direct_cfg))
        before=(self.cfg.read_bytes(),self.nwc.read_bytes(),self.db.read_bytes())
        self.store.schedule(LND)
        self.assertEqual(before,(self.cfg.read_bytes(),self.nwc.read_bytes(),self.db.read_bytes()))
        self.assertEqual(self.store.status(),'pending')
        self.store.apply_at_startup()
        cfg=self.read(self.cfg)
        self.assertEqual(self.store.status(),'complete')
        self.assertNotIn('node_id',cfg['lightning_backend']['lnd'])
        self.assertTrue(cfg['lightning_backend']['lnd']['local_key_required'])
        self.assertEqual(cfg['lightning_backend']['phoenixd']['password'],'other-secret')
        self.assertEqual(cfg['public_receiving_backend_id'],cleanup.UNASSIGNED)
        self.assertEqual(cfg['public_bolt12_address'],'')
        self.assertIsNone(cfg['public_standard_offer'])
        self.assertEqual(cfg['bip353_base_domain'],'pay.example')
        self.assertEqual(set(cfg['aliases']),{'other-alias'})
        self.assertEqual(set(cfg['pending_zaps']),{'other-zap'})
        self.assertEqual(cfg['nostr'],{'name_map':{'shared':'shared-npub'}})
        self.assertEqual([item['id'] for item in self.read(self.nwc)],['other-nwc'])
        self.assertTrue(cleanup.purged_alias(cfg,'old-alias',self.store.alias_key))
        self.assertTrue(cleanup.purged_alias(cfg,'old-lnurl',self.store.alias_key))
        self.assertFalse(cleanup.purged_alias(cfg,'other-alias',self.store.alias_key))
        self.assertEqual(cleanup.retained_backends(cfg),[])
        with closing(sqlite3.connect(self.db)) as conn:
            self.assertFalse(any(cleanup.inspect_database(conn,LND).values()))
            self.assertEqual(cleanup.inspect_database(conn,PHOENIX)['tx_history'],1)
        self.store.apply_at_startup()

    def test_phoenix_detached_cleanup_preserves_lnd_public_addresses(self):
        cfg=self.read(self.cfg); cfg['lightning_backend']['active']=LND
        cfg['lightning_backend']['lnd'].update(removed=False, enabled=True, access_requested=True)
        cfg['lightning_backend']['phoenixd']=None
        cfg['lightning_backend']['detached_phoenixd']={'othernode':PHOENIX}
        cfg['public_standard_offer']={'offer':'lno1qqqqq','backend_id':LND}
        self.cfg.write_text(json.dumps(cfg))
        self.store.schedule(PHOENIX); self.store.apply_at_startup()
        after=self.read(self.cfg)
        self.assertEqual(after['public_bolt12_address'],'old@pay.example')
        self.assertEqual(after['public_standard_offer'],cfg['public_standard_offer'])
        self.assertEqual(after['lightning_backend']['lnd'],cfg['lightning_backend']['lnd'])
        self.assertEqual(set(after['aliases']),{'old-alias'})
        self.assertEqual(after['lightning_backend']['detached_phoenixd'],{})
        self.assertEqual([item['id'] for item in self.read(self.nwc)],['old-nwc'])

    def test_backup_blocks_without_any_mutation(self):
        (self.root/'backups').mkdir(); (self.root/'backups/snapshot').write_text('backup')
        before=self.cfg.read_bytes()
        with self.assertRaises(cleanup.CleanupBlocked): self.store.schedule(LND)
        self.assertEqual(self.cfg.read_bytes(),before)
        self.assertEqual(self.store.status(),'idle')

    def test_changed_backend_blocks_before_any_deletion(self):
        self.store.schedule(LND)
        cfg=self.read(self.cfg); cfg['lightning_backend']['lnd']['revision']='r2'
        self.cfg.write_text(json.dumps(cfg)); before=self.cfg.read_bytes()
        self.store.apply_at_startup()
        self.assertEqual(self.store.status(),'blocked')
        self.assertEqual(self.cfg.read_bytes(),before)

    def test_cancel_keeps_data(self):
        self.store.schedule(LND); self.store.cancel(); self.store.apply_at_startup()
        self.assertEqual(self.store.status(),'idle')
        self.assertIn('old-alias',self.read(self.cfg)['aliases'])

    def test_retry_after_configuration_write(self):
        self.store.schedule(LND)
        original=cleanup._write_json
        def interrupted(path,value):
            if path==self.nwc: raise OSError('simulated interrupted NWC write')
            return original(path,value)
        with patch.object(cleanup,'_write_json',side_effect=interrupted):
            with self.assertRaises(OSError): self.store.apply_at_startup()
        self.assertEqual(self.store.status(),'applying')
        self.store.apply_at_startup()
        self.assertEqual(self.store.status(),'complete')
        self.assertTrue(cleanup.purged_alias(self.read(self.cfg),'old-alias',self.store.alias_key))

    def test_cleanup_config_write_holds_shared_lock_and_preserves_reset(self):
        import fcntl
        from backend import config
        self.store.schedule(LND)
        with config.config_write_transaction(self.cfg):
            current = self.read(self.cfg)
            current['ui_password_hash'] = 'synthetic-new-hash'
            cleanup._write_json(self.cfg, current)
        original = cleanup._write_json
        observed = []
        def check_locked(path, value):
            if path == self.cfg:
                with (self.root / '.config.json.lock').open('rb') as peer:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(peer, fcntl.LOCK_EX | fcntl.LOCK_NB)
                observed.append(True)
            return original(path, value)
        with patch.object(cleanup, '_write_json', side_effect=check_locked):
            self.store.apply_at_startup()
        self.assertEqual(observed, [True])
        self.assertEqual(self.read(self.cfg)['ui_password_hash'], 'synthetic-new-hash')
        self.assertEqual(self.store.status(), 'complete')

    def test_cleanup_busy_config_lock_leaves_pending_job_untouched(self):
        import fcntl
        from fastapi import HTTPException
        self.store.schedule(LND)
        before = (self.cfg.read_bytes(), self.nwc.read_bytes(), self.db.read_bytes(),
                  self.store.job.read_bytes())
        with (self.root / '.config.json.lock').open('a+b') as external:
            fcntl.flock(external, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(HTTPException) as busy:
                self.store.apply_at_startup()
            self.assertEqual(busy.exception.status_code, 503)
        self.assertEqual(before, (self.cfg.read_bytes(), self.nwc.read_bytes(),
                                  self.db.read_bytes(), self.store.job.read_bytes()))
        self.store.apply_at_startup()
        self.assertEqual(self.store.status(), 'complete')
