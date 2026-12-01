#!/usr/bin/env python3
"""Offline upgrade rehearsal from the published v0.3.32 schema and stores.

Run with the application's Python dependencies installed. Uses only synthetic
data and temporary directories; never loads the operator's app data or keys.
"""
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]

SEED = r"""
import asyncio, json, os, time
from unittest.mock import AsyncMock, patch
from pathlib import Path
from backend import app, config, companion_push, nwc

root = Path(os.environ['APP_DATA_DIR'])
root.mkdir(parents=True, exist_ok=True)
phoenix = {'id': 'phoenixd-' + 'a' * 32, 'node_id': '02' + '42' * 32,
           'url': 'https://phoenix.fixture', 'password': 'fixture-api-password',
           'revision': 'fixture-revision'}
cfg = {'ui_password_hash': config.hash_ui_password('fixture-admin-password'),
       'public_bolt12_address': 'keep@fixture.example',
       'public_receiving_backend_id': 'lnd-default',
       'aliases': {'keep': {'description': 'Keep alias', 'last_offer': 'lno1fixture',
                            'backend_id': 'lnd-default'}},
       'payment_mode': 'privacy', 'dns_mode': 'manual',
       'cloudflare': {'api_token': 'fixture-dns-token', 'zone_id': 'fixture-zone'},
       'unknown_setting': {'preserve': True}}
mode = os.environ['AUDIT_FIXTURE_MODE']
if mode != 'legacy-lnd':
    cfg['lightning_backend'] = {'active': phoenix['id'] if mode == 'dual-phoenix' else 'lnd-default',
                                'phoenixd': phoenix}
config.save_config(cfg)
app.init_db()
with app._db_conn() as db:
    db.execute('INSERT INTO offer_history VALUES (?,?,?,?,?)',
               ('offer-fixture', 'lno1fixture', 'Keep offer', '1000', '1764547200'))
    db.execute('INSERT INTO history_bip353 VALUES (?,?,?,?,?)',
               ('offer-fixture', 'keep', 'keep@fixture.example',
                'keep.user._bitcoin-payment.fixture.example', '1764547200'))
    db.execute('INSERT INTO backend_objects VALUES (?,?,?)', ('offer', 'lno1fixture', 'lnd-default'))
    for backend in ('lnd-default', phoenix['id']):
        db.execute('''INSERT INTO tx_history
            (backend_id,payment_hash,direction,type,amount_sat,status,memo,payer_note)
            VALUES (?,?,?,?,?,?,?,?)''',
            (backend, 'ab' * 32, 'incoming', 'invoice', 1000, 'settled', 'Keep memo', 'Keep note'))
    db.execute('''INSERT INTO companion_devices
        (id,name,token_hash,endpoint,p256dh,auth,created_at,updated_at)
        VALUES (?,?,?,?,?,?,?,?)''',
        ('device-fixture','Keep device',companion_push._hash_token('fixture-device-token'),
         'https://push.fixture/keep','fixture-key','fixture-auth',1,1))
    db.execute('INSERT INTO companion_pairing_tokens VALUES (?,?,?)',
               (companion_push._hash_token('fixture-pairing-token'),1,int(time.time())+600))
with patch.object(app, 'LND_REST_URL', 'https://lnd.fixture'), patch.object(
        app, '_request_lnd_nostr_shared_key', AsyncMock(return_value=b'x' * 32)):
    asyncio.run(app._unlock_nostr_secret_store_once())
    app.save_secrets({'nostr_server_privkey': '01' * 32, 'nostr_notify_nsec': '02' * 32,
                     'companion_vapid_private_key': companion_push.generate_vapid_private_key()})
signer = app._derive_pubkey_from_privkey_hex('01' * 32)
for index, backend in enumerate(('lnd-default', phoenix['id'])):
    connection = nwc.create_nwc_connection(name='Keep ' + backend, relay_url='wss://relay.fixture',
        wallet_service_pubkey=signer, allow_get_info=True, allow_get_balance=True,
        allow_pay_invoice=True, max_payment_sat=1000, budget_period='day',
        budget_amount_sat=10000, backend_id=backend)
    from datetime import datetime, timezone
    key = datetime.now(timezone.utc).strftime('%Y-%m-%d')
    nwc.update_nwc_connection_usage(connection['id'], key, 1700 + 600 * index)
    with app._db_conn() as db:
        db.execute('''INSERT INTO tx_history
            (backend_id,payment_hash,direction,type,method,counterparty,origin,amount_sat,status,raw_json)
            VALUES (?,?,?,?,?,?,?,?,?,?)''',
            (backend, ('22' if index == 0 else '33') * 32, 'outgoing', 'invoice', 'nwc', connection['name'],
             'nwc', 1100, 'pending', json.dumps({'lnd_node_id': '02' + '24' * 32, 'lnd_network': 'mainnet'})))
(root / 'expected-secrets.json').write_text(json.dumps(app.load_secrets()))
(root / 'expected-nwc.json').write_text(json.dumps(nwc.list_nwc_connections()))
"""

VERIFY = r'''
import asyncio, json, os
from pathlib import Path
from unittest.mock import AsyncMock, patch
from backend import app, config, companion_push, lightning_backends as backends, nwc, nwc_budget

root = Path(os.environ['APP_DATA_DIR'])
before_config = Path(config.CONFIG_PATH).read_bytes()
expected_secrets = json.loads((root / 'expected-secrets.json').read_text())
expected_nwc = json.loads((root / 'expected-nwc.json').read_text())
config.initialize_backend_lifecycle(str(app.PROJECT_ROOT / 'defaults/config.default.json'))
app.init_db()
app.init_db()  # A restart must also preserve the existing stores.
assert Path(config.CONFIG_PATH).read_bytes() == before_config
cfg = config.load_config()
assert not config.initial_backend_setup_required(cfg)
assert backends.lnd_enabled(cfg)
assert nwc.list_nwc_connections() == expected_nwc
store = nwc_budget.BudgetStore(app._db_conn)
store.ensure()
store.recover_at_startup()
for item in expected_nwc:
    summary = store.summary(item)
    assert summary['spent_sat'] == item['usage']['spent_sat'] + 1100
    assert summary['reserved_sat'] == 1100
assert len(store.pending()) == 2
first = expected_nwc[0]
event = 'dd' * 32
store.reserve(first, event, '44' * 32, 200, '02' + '24' * 32, 'mainnet', '')
store.resolve(event, 'settled')
store.resolve(event, 'settled')
store = nwc_budget.BudgetStore(app._db_conn)
store.ensure()
assert store.summary(first)['spent_sat'] == first['usage']['spent_sat'] + 1300
assert len(store.pending()) == 2
assert nwc.list_nwc_connections() == expected_nwc
assert [nwc.build_nwc_uri(x) for x in expected_nwc] == [nwc.build_nwc_uri(x) for x in nwc.list_nwc_connections()]
assert companion_push.device_subscription(app.DB_PATH, 'fixture-device-token')['endpoint'] == 'https://push.fixture/keep'
with patch.object(app, 'LND_REST_URL', 'https://lnd.fixture'), patch.object(
        app, '_request_lnd_nostr_shared_key', AsyncMock(return_value=b'x' * 32)):
    asyncio.run(app._unlock_nostr_secret_store_once())
assert app.load_secrets() == expected_secrets
assert not (root / 'config/nostr-master.key').exists()  # Normal upgrade keeps the LND envelope.
assert Path(config.CONFIG_PATH).read_bytes() == before_config
print(os.environ['AUDIT_FIXTURE_MODE'] + ': identities, NWC URIs, legacy usage and unknown debits preserved; new debit exactly once')
'''


def snapshot(path):
    with sqlite3.connect(path) as db:
        result = {}
        for (table,) in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"):
            columns = [row[1] for row in db.execute(f'PRAGMA table_info("{table}")')]
            result[table] = (columns, db.execute(f'SELECT * FROM "{table}" ORDER BY rowid').fetchall())
        return result


def main():
    archive = subprocess.check_output(['git', 'archive', 'v0.3.32', 'app'], cwd=ROOT)
    with tempfile.TemporaryDirectory(prefix='bolt12-migration-audit-') as temporary:
        base = Path(temporary)
        source = base / 'published'
        source.mkdir()
        with tarfile.open(fileobj=io.BytesIO(archive)) as bundle:
            bundle.extractall(source, filter='data')
        for mode in ('legacy-lnd', 'dual-lnd', 'dual-phoenix'):
            data = base / mode
            env = {key: value for key, value in os.environ.items()
                   if not key.startswith(('LND', 'NOSTR', 'PAY_UI', 'COMPANION', 'PUBLIC_', 'LNURL_', 'BOLT12_PAY_', 'APP_', 'CONFIG_', 'SECRETS_'))}
            env.update(APP_DATA_DIR=str(data), APP_CONFIG_PATH=str(data / 'config.json'),
                       CONFIG_JSON_PATH=str(data / 'config.json'), SECRETS_JSON_PATH=str(data / 'config/secrets.json'),
                       AUDIT_FIXTURE_MODE=mode, PYTHONDONTWRITEBYTECODE='1')
            subprocess.run([sys.executable, '-c', SEED], cwd=source / 'app', env=env, check=True)
            before = snapshot(data / 'bolt12pay.db')
            subprocess.run([sys.executable, '-c', VERIFY], cwd=ROOT / 'app', env=env, check=True)
            with sqlite3.connect(data / 'bolt12pay.db') as db:
                assert db.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
                for table, (columns, rows) in before.items():
                    names = ','.join('"' + column + '"' for column in columns)
                    assert db.execute(f'SELECT {names} FROM "{table}" ORDER BY rowid').fetchall() == rows, table
            print(mode + ': all original table rows preserved; SQLite integrity OK')


if __name__ == '__main__':
    main()
