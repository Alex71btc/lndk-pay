"""Authenticated wallet overview and durable, wallet-bound on-chain intents.

Quotes are unsigned. Only confirmation can sign/broadcast. Once a submission
starts its token can only query status, including after timeout or restart.
"""
import asyncio
import base64
import hashlib
import json
import sqlite3
import re
import secrets
import time
from decimal import Decimal
from urllib.parse import parse_qsl, urlsplit

import httpx
from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from starlette.requests import Request

from backend import bitcoin_wallet as bitcoin, lightning_backends as backends, wallet_rates, wallet_fees, wallet_explorer, wallet_notifications, companion_push, wallet_acceleration
from backend.payment_outcomes import phoenix_onchain_rejected

SEND_LOCK = asyncio.Lock()
QUOTE_TTL = 300


def fail(code, status=409):
    raise HTTPException(status, {'code': 'wallet.' + code})


def init_db(conn):
    wallet_rates.init_db(conn)
    wallet_explorer.init_db(conn)
    wallet_notifications.init_db(conn)
    conn.execute('''CREATE TABLE IF NOT EXISTS wallet_intents (
        token TEXT PRIMARY KEY, request_id TEXT NOT NULL UNIQUE, backend_id TEXT NOT NULL,
        fingerprint TEXT NOT NULL, status TEXT NOT NULL, created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL, data TEXT NOT NULL, txid TEXT, error TEXT)''')
    conn.execute('''CREATE UNIQUE INDEX IF NOT EXISTS wallet_one_uncertain_send
        ON wallet_intents(backend_id) WHERE status IN ('sending','unknown')''')
    wallet_acceleration.init_db(conn)
    conn.execute('''CREATE TABLE IF NOT EXISTS wallet_activity_times (
        backend_id TEXT NOT NULL, fingerprint TEXT NOT NULL, txid TEXT NOT NULL,
        timestamp INTEGER NOT NULL, source TEXT NOT NULL,
        PRIMARY KEY (backend_id, fingerprint, txid))''')


def network(raw):
    result = {'bitcoin': 'mainnet', 'testnet3': 'testnet'}.get(str(raw).lower(), str(raw).lower())
    if result not in {'mainnet', 'testnet', 'testnet4', 'signet', 'regtest'}:
        fail('network_unknown', 502)
    return result


def outpoint(raw):
    value = raw.get('txid_str')
    if not value and raw.get('txid_bytes'):
        value = base64.b64decode(raw['txid_bytes'], validate=True)[::-1].hex()
    value = str(value).lower()
    index = int(raw.get('output_index', 0))
    if not re.fullmatch('[a-f0-9]{64}', value) or not 0 <= index < 2**32:
        raise ValueError('Invalid outpoint')
    return f'{value}:{index}'


def rpc_outpoint(value):
    txid, index = value.split(':')
    if not re.fullmatch('[a-f0-9]{64}', txid) or not index.isdigit() or not 0 <= int(index) < 2**32:
        fail('utxo_unavailable')
    return {'txid_str': txid, 'output_index': int(index)}


class WalletService:
    def __init__(self, owner):
        self.owner = owner
        self.rates = wallet_rates.RateCache(owner._db_conn)
        self.deposits = wallet_explorer.DepositWatch(owner._db_conn,self.watch_allowed)
        self.fees = wallet_fees.FeeCache(tls=self.deposits.tls)
        self.phoenix_history_cache = {}
        self.phoenix_history_lock = asyncio.Lock()
        # The combined Lightning activity view polls frequently. Keep its
        # complete splice snapshot separate from the native-history cache so
        # page refreshes can reuse the whole, identity-bound result without
        # probing Phoenixd again every five seconds.
        self.combined_activity_cache = {}
        self.notifications = wallet_notifications.Notifications(owner._db_conn)
        self.accelerations = wallet_acceleration.Accelerations(self)

    def notification_allowed(self,event_id):
        return self.notifications.allowed(event_id,self.owner.load_config(),self.owner.LND_REST_URL)

    def flush_notifications(self):
        for event in self.notifications.pending_push():
            if not self.notification_allowed(event['id']):
                # Removed/paused wallets must not build a backlog that later
                # blocks notifications from another wallet or replays on resume.
                self.notifications.pushed(event['id'])
                continue
            companion_push.queue_onchain_event(self.owner.DB_PATH,event)
            self.notifications.pushed(event['id'])
            self.owner.COMPANION_PUSH_WAKE_EVENT.set()

    def record_notifications(self,ctx,items,*,submitted=False):
        try:
            self.notifications.observe(ctx,items,submitted=submitted)
            self.flush_notifications()
        except Exception as error:
            # A notification failure must never change a payment's outcome.
            # The durable outbox is retried by the next observer pass.
            print(f'[On-chain notifications] deferred: {type(error).__name__}',flush=True)

    async def notification_detail(self,event_id,*,snapshot=False):
        event=self.notifications.event(event_id)
        if not event or not self.notification_allowed(event_id):
            fail('identity_changed',404)
        confirmed=event['stage'] in {'confirmed','sent_confirmed','lightning_available'}
        item={'txid':event['txid'],'direction':event['direction'],'amount_sat':event['amount_sat'],
            'fee_sat':None,'confirmations':None,'status':'confirmed' if confirmed else 'pending',
            'status_stale':True,'timestamp':event['created_at'],'kind':'onchain','outputs':[]}
        if event['direction']=='outgoing': item['amount_basis']='recipient'
        try:
            ctx=await self.context(event['backend_id'],active=False)
            if (wallet_explorer.wallet_id(ctx)!=event['wallet_id']
                    or ctx['network']!=event['network']):
                fail('identity_changed',409)

            if not self.notification_allowed(event_id):
                fail('identity_changed',409)

            if snapshot:
                return {
                    'backend_id':event['backend_id'],
                    'network':event['network'],
                    'items':[item],
                }

            result=await self.activity(
                event['backend_id'],
                limit=None,
                refresh=True,
                focus_txid=self.accelerations.canonical_txid(
                    event['txid'],event['network']
                ),
            )
            if result['network']!=event['network'] or not self.notification_allowed(event_id):
                fail('identity_changed',409)
            canonical=self.accelerations.canonical_txid(event['txid'],event['network'])
            item=next((row for row in result['items'] if row['txid']==canonical),item)
        except (httpx.HTTPError,ValueError,KeyError):
            pass  # Show the event's explicitly stale details if the node is offline.
        except HTTPException as error:
            if error.status_code<500: raise
        if not self.notification_allowed(event_id):
            fail('identity_changed',409)

        return {'backend_id':event['backend_id'],'network':event['network'],'items':[item]}

    def watch_allowed(self, ctx):
        preferences = self.deposits.preferences(ctx['network'])
        if preferences['configured'] and not preferences['enabled']:
            return False
        instance = backends.connected_phoenixd(self.owner.load_config())
        return bool(instance and instance.get('id')==ctx['backend_id'] and instance.get('node_id')==ctx['info'].get('nodeId'))

    async def watch_loop(self):
        while True:
            ids = set(self.deposits.enabled_backends())
            if self.owner._lnd_is_enabled():
                ids.add(backends.LND_ID)
            else:
                ids.discard(backends.LND_ID)
            instance = backends.connected_phoenixd(self.owner.load_config())
            if instance:
                ids.add(instance['id'])
            for backend_id in ids:
                try:
                    ctx = await self.context(backend_id, active=False)
                    if ctx['client']:
                        await self.ensure_explorer(ctx)
                        await self.deposits.ensure_live(ctx)
                    await self.activity(backend_id)
                except (HTTPException,httpx.HTTPError,ValueError,KeyError,OSError):
                    pass  # No alternate provider and no guessed wallet identity.
            await asyncio.sleep(wallet_explorer.ACTIVE_TTL)

    async def ensure_explorer(self, ctx):
        preferences = self.deposits.preferences(ctx['network'])
        if not ctx['client'] or not preferences['configured']:
            return preferences
        setting = self.deposits.settings(ctx)
        source = wallet_explorer.source_url(ctx['network'],preferences['source']) if preferences['source'] else ''
        if not setting or setting['source']!=source or bool(setting['enabled'])!=preferences['enabled']:
            self.deposits.configure(ctx,preferences['enabled'],preferences['source'])
        if preferences['enabled'] and not self.deposits.addresses(ctx):
            raw = await ctx['client'].get_swapin_address()
            self.deposits.remember(ctx,raw['address'],index=raw.get('index'))
        return preferences

    async def configure_explorer(self, backend_id, enabled, explorer_url, *, initialize=False):
        ctx = await self.context(backend_id,active=False)
        try:
            preferences = self.deposits.set_preferences(ctx['network'],enabled,explorer_url,initialize=initialize)
        except ValueError:
            fail('explorer_invalid',400)
        source = wallet_explorer.source_url(ctx['network'],preferences['source']) if preferences['source'] else ''
        for key,record in list(self.deposits.live.items()):
            if record['network']==ctx['network'] and (not preferences['enabled'] or record['source']!=source):
                await self.deposits.close_live(key)
        await self.ensure_explorer(ctx)
        if ctx['client']:
            await self.deposits.ensure_live(ctx,wait=preferences['enabled'])
        return {'backend_id':backend_id,'network':ctx['network'],'explorer':preferences,
                'watch':self.deposits.snapshot(ctx) if ctx['client'] else None}

    async def configure_explorer_certificate(self, backend_id, source, certificate):
        ctx = await self.context(backend_id,active=False)
        preferences = self.deposits.preferences(ctx['network'])
        if not preferences['configured'] or source!=preferences['source']:
            fail('explorer_changed',409)
        try:
            self.deposits.tls.set(ctx['network'],source,certificate)
        except ValueError:
            fail('ca_invalid',400)
        revision = secrets.token_hex(16)
        api_source = wallet_explorer.source_url(ctx['network'],source)
        with self.owner._db_conn() as conn:
            conn.execute('UPDATE wallet_explorer_preferences SET revision=? WHERE network=?',(revision,ctx['network']))
            conn.execute('''UPDATE wallet_explorer_settings SET generation=?,attempted_at=0,
                checked_at=NULL,error=NULL WHERE network=? AND source=?''',(revision,ctx['network'],api_source))
        self.fees.cache.clear()
        for key,record in list(self.deposits.live.items()):
            if record['network']==ctx['network'] and record['source']==api_source:
                await self.deposits.close_live(key)
        await self.ensure_explorer(ctx)
        if ctx['client']:
            await self.deposits.ensure_live(ctx,wait=preferences['enabled'])
        return {'backend_id':backend_id,'network':ctx['network'],'explorer':self.deposits.preferences(ctx['network']),
                'watch':self.deposits.snapshot(ctx) if ctx['client'] else None}

    async def receive_addresses(self, backend_id):
        ctx = await self.context(backend_id, active=False)
        if not ctx['client']:
            fail('watch_phoenix_only',400)
        return {'backend_id':backend_id,'network':ctx['network'],'watch':self.deposits.snapshot(ctx)}

    async def follow_receive_address(self, backend_id, address):
        ctx = await self.context(backend_id,active=False)
        if not ctx['client']:
            fail('watch_phoenix_only',400)
        saved = next((row['address'] for row in self.deposits.addresses(ctx) if row['address']==address),None)
        if saved is None:
            fail('watch_address_invalid',400)
        await self.deposits.ensure_live(ctx,wait=True,address=saved)
        return {'backend_id':backend_id,'network':ctx['network'],'watch':self.deposits.snapshot(ctx),
                'qr_data':self.receive_qr(saved)}

    async def add_receive_address(self, backend_id, address, *, remove=False):
        ctx = await self.context(backend_id, active=False)
        if not ctx['client']:
            fail('watch_phoenix_only',400)
        try:
            if remove:
                self.deposits.forget(ctx,address.strip())
            else:
                self.deposits.remember(ctx,address.strip(),origin='manual')
        except ValueError as exc:
            fail('watch_limit' if str(exc)=='watch_limit' else 'watch_address_invalid',400)
        await self.deposits.ensure_live(ctx,wait=not remove)
        return {'backend_id':backend_id,'network':ctx['network'],'watch':self.deposits.snapshot(ctx)}

    async def configure_watch(self, backend_id, enabled, explorer_url):
        ctx = await self.context(backend_id, active=False)
        if not ctx['client']:
            fail('watch_phoenix_only',400)
        if enabled:
            # Validate consent/source before making even a daemon address call.
            try:
                wallet_explorer.source_url(ctx['network'],explorer_url)
            except ValueError:
                fail('watch_source_required',400)
        elif explorer_url is None:
            explorer_url = self.deposits.preferences(ctx['network'])['source']
        return await self.configure_explorer(backend_id,enabled,explorer_url)

    async def lnd(self, method, path, payload=None, params=None):
        async with self.owner._lnd_access():
            return await self._request_lnd(method, path, payload, params)

    async def _request_lnd(self, method, path, payload=None, params=None):
        app = self.owner
        if not app.LND_REST_URL:
            fail('unavailable', 503)
        async with httpx.AsyncClient(timeout=30, verify=app._lnd_rest_verify_setting(), trust_env=False) as client:
            result = await client.request(method, app.LND_REST_URL + path,
                headers={'Grpc-Metadata-macaroon': app._read_macaroon_hex(app.LND_MACAROON_PATH)}, json=payload, params=params)
            result.raise_for_status()
            return result.json()

    async def context(self, backend_id, *, active=True):
        cfg = self.owner.load_config()
        instance = backends.selected(cfg, backend_id) if active else backends.bound(cfg, backend_id)
        if instance:
            client, _ = await backends.checked_client(instance)
            info = await client.get_info()
            identity = info.get('nodeId')
            if identity != instance.get('node_id'):
                fail('identity_changed')
            chain = network(info.get('chain'))
            revision = instance.get('revision', '')
        else:
            client = None
            info = await self.lnd('GET', '/v1/getinfo')
            identity = info.get('identity_pubkey')
            chains = info.get('chains') or []
            chain = network(chains[0].get('network') if chains else None)
            revision = ''
        if not re.fullmatch('0[23][a-fA-F0-9]{64}', str(identity)):
            fail('identity_changed')
        fingerprint = hashlib.sha256(f'{backend_id}:{identity}:{chain}:{revision}'.encode()).hexdigest()
        return {'backend_id': backend_id, 'network': chain, 'fingerprint': fingerprint,
                'client': client, 'info': info, 'version': info.get('version', ''),
                'revision': revision}

    async def overview(self, backend_id):
        ctx = await self.context(backend_id)
        if ctx['client']:
            raw = await ctx['client'].get_balance()
            swap = raw.get('swapIn')
            result = {'lightning_sat': int(raw['balanceSat']), 'fee_credit_sat': int(raw['feeCreditSat']),
                'swapin': ({'unconfirmed_sat': int(swap['unconfirmedBalanceSat']),
                            'confirming_sat': int(swap['weaklyConfirmedBalanceSat']),
                            'ready_sat': int(swap['deeplyConfirmedBalanceSat'])} if swap is not None else None)}
            result['onchain_sat'] = sum(result['swapin'].values()) if result['swapin'] is not None else None
            self.deposits.note_pending(ctx,result['onchain_sat'] or 0)
        else:
            ln, chain = await asyncio.gather(self.lnd('GET', '/v1/balance/channels'), self.lnd('GET', '/v1/balance/blockchain'))
            local = ln.get('local_balance')
            result = {'lightning_sat': int(local['sat']) if local is not None else int(ln['balance']),
                'lightning_msat': int(local['msat']) if local and 'msat' in local else None,
                'unsettled_sat': int((ln.get('unsettled_local_balance') or {}).get('sat', 0)),
                'pending_open_sat': int((ln.get('pending_open_local_balance') or {}).get('sat', ln.get('pending_open_balance') or 0)),
                'onchain_sat': int(chain['total_balance']), 'confirmed_sat': int(chain['confirmed_balance']),
                'unconfirmed_sat': int(chain['unconfirmed_balance']),
                'locked_sat': int(chain['locked_balance']) if 'locked_balance' in chain else None,
                'reserved_sat': int(chain['reserved_balance_anchor_chan']) if 'reserved_balance_anchor_chan' in chain else None}
        info = ctx['info']
        alias = info.get('alias')
        alias = ' '.join(alias.split())[:128] if isinstance(alias, str) else ''
        color = info.get('color')
        color = color if isinstance(color, str) and re.fullmatch(r'#[0-9a-fA-F]{6}', color) else None
        return {**result, 'backend_id': backend_id, 'network': ctx['network'], 'version': ctx['version'],
                'explorer':self.deposits.preferences(ctx['network']),
                'node_id': info.get('identity_pubkey') or info.get('nodeId'),
                'splice_events':self.deposits.events(ctx) if ctx['client'] else [],
                'node_alias': alias or None, 'node_color': color, 'as_of': int(time.time())}

    async def phoenix_capabilities(self, ctx):
        match = re.match(r'v?(\d+)\.(\d+)\.(\d+)', ctx['version'])
        if not match or tuple(map(int, match.groups())) < (0, 9, 0):
            fail('version_unsupported', 400)
        try:
            result = await ctx['client'].probe_onchain_send()
            if not isinstance(result, str) or 'amountSat' not in result:
                fail('unavailable', 400)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code in (401, 403):
                fail('send_permission', 403)
            if exc.response.status_code in (404, 405):
                fail('version_unsupported', 400)
            # Some versions return 400 for missing form parameters.
            if exc.response.status_code != 400 or 'amountSat' not in exc.response.text:
                raise

    def receive_qr(self, address):
        try:
            return self.owner.qr_data('bitcoin:' + address)
        except (OSError, ValueError):
            return None  # A rendering failure must leave the address usable.

    async def receive(self, backend_id):
        ctx = await self.context(backend_id)
        if ctx['client']:
            match = re.match(r'v?(\d+)\.(\d+)\.(\d+)', ctx['version'])
            if not match or tuple(map(int, match.groups())) < (0, 9, 0):
                fail('version_unsupported', 400)
            try:
                raw = await ctx['client'].get_swapin_address()
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code in (404, 405):
                    fail('version_unsupported', 400)
                raise
        else:
            raw = await self.lnd('GET', '/v1/newaddress', params={'type': 0})
        address = raw['address']
        bitcoin.address_script(address, ctx['network'])
        address_saved = None
        if ctx['client']:
            try:
                self.deposits.remember(ctx,address,index=raw.get('index'))
                address_saved = True
            except ValueError as exc:
                if str(exc)!='watch_limit':
                    raise
                address_saved = False
            await self.ensure_explorer(ctx)
            await self.deposits.ensure_live(ctx,wait=True,address=address)
        return {'backend_id': backend_id, 'network': ctx['network'], 'address': address,
                'uri': 'bitcoin:' + address, 'kind': 'swapin' if ctx['client'] else 'receive',
                'address_saved': address_saved, 'qr_data': self.receive_qr(address)}

    async def sign_message(self,backend_id,message):
        ctx=await self.context(backend_id)
        if ctx['client']:fail('sign_unavailable',400)
        if not message or len(message.encode('utf-8'))>16384:fail('sign_message_invalid',400)
        try:
            signed=await self.lnd('POST','/v1/signmessage',{
                'msg':base64.b64encode(message.encode('utf-8')).decode(),'single_hash':False})
        except httpx.HTTPStatusError as error:
            if error.response.status_code in (401,403):fail('sign_permission',403)
            raise
        signature=signed.get('signature')
        if not isinstance(signature,str) or not re.fullmatch('[a-z0-9]{104}',signature):fail('sign_failed',502)
        return {'backend_id':backend_id,'network':ctx['network'],'node_id':ctx['info']['identity_pubkey'],
                'message':message,'signature':signature,'format':'lightning-zbase32'}

    async def utxos(self, backend_id, *, active=True):
        ctx = await self.context(backend_id, active=active)
        if ctx['client']:
            fail('coin_control_unavailable', 400)
        raw, leases = await asyncio.gather(self.lnd('POST', '/v2/wallet/utxos', {'min_confs': 0, 'max_confs': 2147483647}),
                                         self.lnd('POST', '/v2/wallet/utxos/leases', {}))
        locked = {outpoint(item['outpoint']) for item in leases.get('locked_utxos', []) if int(item.get('expiration', 0)) > time.time()}
        items = [{'outpoint': outpoint(item['outpoint']), 'amount_sat': int(item['amount_sat']),
                  'confirmations': int(item['confirmations']), 'locked': outpoint(item['outpoint']) in locked}
                 for item in raw.get('utxos', [])]
        return {'backend_id': backend_id, 'network': ctx['network'], 'items': items}

    def remember_submission(self, ctx, txid):
        with self.owner._db_conn() as conn:
            conn.execute('''INSERT INTO wallet_activity_times
                (backend_id,fingerprint,txid,timestamp,source) VALUES (?,?,?,?,?)
                ON CONFLICT(backend_id,fingerprint,txid) DO UPDATE SET
                timestamp=excluded.timestamp,source=excluded.source''',
                (ctx['backend_id'],ctx['fingerprint'],txid,int(time.time()),'submitted'))

    def stabilize_activity_times(self, ctx, items):
        """Keep first-known transaction dates when LND switches to block time."""
        with self.owner._db_conn() as conn:
            saved = {row['txid']: (row['timestamp'],row['source']) for row in conn.execute(
                'SELECT txid,timestamp,source FROM wallet_activity_times WHERE backend_id=? AND fingerprint=?',
                (ctx['backend_id'],ctx['fingerprint']))}
            # Older app sends already have a durable preparation time even if
            # this version first encounters them after they were confirmed.
            legacy = {row['txid']: row['created_at'] for row in conn.execute('''
                SELECT txid,MIN(created_at) AS created_at FROM wallet_intents
                WHERE backend_id=? AND fingerprint=? AND txid IS NOT NULL GROUP BY txid''',
                (ctx['backend_id'],ctx['fingerprint']))}
            for item in items:
                txid = item['txid']
                if not isinstance(txid,str) or not re.fullmatch('[a-fA-F0-9]{64}',txid):
                    continue
                previous = saved.get(txid)
                if previous:
                    stamp, source = previous
                elif item['status'] == 'pending' and item['timestamp'] and item['timestamp'] > 0:
                    stamp, source = item['timestamp'], 'observed'
                elif legacy.get(txid,0) > 0:
                    stamp, source = legacy[txid], 'prepared'
                else:
                    stamp, source = item['timestamp'], 'backend'
                if not stamp or stamp <= 0:
                    continue  # An unknown date must not become today's date.
                if previous != (stamp,source):
                    conn.execute('''INSERT INTO wallet_activity_times
                        (backend_id,fingerprint,txid,timestamp,source) VALUES (?,?,?,?,?)
                        ON CONFLICT(backend_id,fingerprint,txid) DO UPDATE SET
                        timestamp=excluded.timestamp,source=excluded.source''',
                        (ctx['backend_id'],ctx['fingerprint'],txid,stamp,source))
                    saved[txid] = (stamp,source)
                item['timestamp'] = stamp
                item['timestamp_source'] = source
                item['backend_id'] = ctx['backend_id']
                item['fingerprint'] = ctx['fingerprint']
                item['network'] = ctx.get('network')
                from backend.wallet_fiat_history import capture_current
                try:
                    capture_current(conn, item, onchain=True)
                except sqlite3.Error:
                    pass

    async def activity(self, backend_id, limit=50, *, refresh=False, focus_txid=None):
        ctx = await self.context(backend_id, active=False)
        lnd_revision = backends.lnd_state(self.owner.load_config()).get('revision') if not ctx['client'] else None
        native_history_error = False
        if ctx['client']:
            try:
                # Phoenixd does not sort these queries newest first. The first
                # page may consist entirely of years-old Lightning payments.
                # Read recent payments first, then page the complete history;
                # filtering to on-chain rows happens only after retrieval.
                raw,native_history_error = await self.phoenix_history(ctx,refresh=refresh)
            except (httpx.HTTPError,ValueError):
                raw = []
                native_history_error = True
            items = []
            for tx in raw:
                if not isinstance(tx,dict) or not re.fullmatch('[a-fA-F0-9]{64}',str(tx.get('txId',''))):
                    continue
                items.append({'txid': tx['txId'].lower(), 'direction': 'outgoing', 'amount_sat': int(tx.get('sent', 0)),
                    'fee_sat': int(tx.get('fees', 0)) // 1000, 'kind': tx.get('subType', 'onchain'),
                    # Phoenixd completedAt is the channel's lockedAt, which can
                    # precede a block confirmation. Only the explorer proves it.
                    'status': 'broadcast',
                    'timestamp': (int(tx['createdAt']) // 1000) if tx.get('createdAt') else None,
                    'confirmations': None, 'outputs': []})
            # An accepted send is already durable in our own database. Never
            # hide it just because the daemon's history is delayed/unavailable.
            # These rows prove acceptance, not broadcast propagation or a block.
            with self.owner._db_conn() as conn:
                submissions = conn.execute('''SELECT * FROM wallet_intents
                    WHERE backend_id=? AND fingerprint=? AND txid IS NOT NULL
                    AND status IN ('broadcast','sending','unknown') ORDER BY created_at DESC LIMIT 1000''',
                    (backend_id,ctx['fingerprint'])).fetchall()
            known = {tx['txid']:tx for tx in items}
            for row in submissions:
                identifier = row['txid']
                if not re.fullmatch('[a-f0-9]{64}',identifier):
                    continue
                data = json.loads(row['data'])
                output = {'address':data['address'],'amount_sat':data['amount_sat'],
                          'output_index':None,'is_ours':None,'is_destination':True}
                if identifier in known:
                    known[identifier]['outputs'] = [output]
                    known[identifier]['recipient_amount_sat'] = data['amount_sat']
                else:
                    item = {'txid':identifier,'direction':'outgoing','amount_sat':data['amount_sat'],
                        'recipient_amount_sat':data['amount_sat'],'amount_basis':'recipient','fee_sat':None,
                        'kind':'splice_out','status':'broadcast','timestamp':row['created_at'],
                        'confirmations':None,'outputs':[output],'source':'submission'}
                    items.append(item);known[identifier] = item
            items.sort(key=lambda item:item['timestamp'] or 0,reverse=True)
            identifiers=[item['txid'] for item in items]
            # A user-selected withdrawal must not lose its fresh status check
            # to the five-request background history budget. Keep the target
            # inside the bounded list only if this wallet actually knows it.
            priority=focus_txid if focus_txid in identifiers else None
            if priority:identifiers=[priority]+[identifier for identifier in identifiers if identifier!=priority]
            statuses = await self.deposits.outgoing_status(ctx,identifiers[:200],refresh=refresh,priority=priority)
            for item in items:
                if item['txid'] in statuses:
                    item.update(statuses[item['txid']])
            self.stabilize_activity_times(ctx,items)
            watched = await self.deposits.sync(ctx,refresh=refresh)
            items.extend(item for item in watched['items'] if item['txid'] not in {tx['txid'] for tx in items})
        else:
            raw = await self.lnd('GET', '/v1/transactions', params={'start_height': 0, 'end_height': -1})
            close_ids = set()
            try:
                closed = await self.lnd('GET', '/v1/channels/closed')
                for channel in closed.get('channels', []):
                    if channel.get('closing_tx_hash'):
                        close_ids.add(channel['closing_tx_hash'])
                    for resolution in channel.get('resolutions', []):
                        if resolution.get('sweep_txid'):
                            close_ids.add(resolution['sweep_txid'])
            except httpx.HTTPStatusError:
                pass  # No attribution without explicit evidence from LND.
            items = []
            for tx in raw.get('transactions', []):
                amount, confirmations = int(tx['amount']), int(tx['num_confirmations'])
                outputs = []
                for detail in tx.get('output_details') or []:
                    address = detail.get('address')
                    if not isinstance(address, str) or not address:
                        continue
                    try:
                        bitcoin.address_script(address, ctx['network'])
                        output_amount = int(detail['amount'])
                        index = int(detail.get('output_index', 0))
                        if not 0 <= output_amount <= bitcoin.MAX_MONEY or not 0 <= index < 2**32:
                            continue
                    except (ValueError, KeyError, TypeError):
                        continue
                    outputs.append({'address': address, 'amount_sat': output_amount,
                        'output_index': index, 'is_ours': detail.get('is_our_address')
                        if isinstance(detail.get('is_our_address'), bool) else None})
                # Older LND responses do not identify which destinations belong
                # to this wallet. Never label those as verified receipts/change.
                if not tx.get('output_details'):
                    for address in dict.fromkeys(a for a in tx.get('dest_addresses') or [] if isinstance(a, str)):
                        try:
                            bitcoin.address_script(address, ctx['network'])
                        except (ValueError, TypeError):
                            continue
                        outputs.append({'address': address, 'amount_sat': None,
                            'output_index': None, 'is_ours': None})
                items.append({'txid': tx['tx_hash'], 'direction': 'incoming' if amount >= 0 else 'outgoing',
                    'amount_sat': abs(amount), 'fee_sat': int(tx.get('total_fees') or 0),
                    'status': 'conflicted' if confirmations < 0 else 'confirmed' if confirmations else 'pending',
                    'confirmations': confirmations, 'timestamp': int(tx.get('time_stamp') or 0),
                    'kind': 'channel_close' if amount > 0 and tx['tx_hash'] in close_ids else 'onchain',
                    'outputs': outputs})
            self.stabilize_activity_times(ctx, items)
        items.sort(key=lambda item: item['timestamp'] or 0, reverse=True)
        self.accelerations.annotate(ctx,items)
        items.sort(key=lambda item:item['timestamp'] or 0,reverse=True)
        cfg = self.owner.load_config()
        if ctx['client']:
            current = backends.bound(cfg, backend_id)
            if (current.get('node_id') != ctx['info'].get('nodeId')
                    or current.get('revision', '') != ctx['revision']):
                fail('identity_changed')
        else:
            backends.bound(cfg, backend_id)
            if backends.lnd_state(cfg).get('revision') != lnd_revision:
                fail('identity_changed')
        self.record_notifications(ctx,items)
        visible_items = items if limit is None else items[:limit]
        if focus_txid and limit is not None and not any(
                item['txid'] == focus_txid for item in visible_items):
            focused = next(
                (item for item in items if item['txid'] == focus_txid),
                None,
            )
            if focused:
                # Detail navigation may target a splice older than the normal
                # first page. Preserve that page and append only the explicitly
                # requested, wallet-verified transaction.
                visible_items = [*visible_items, focused]
        return {'backend_id': backend_id, 'network': ctx['network'], 'items': visible_items,
                'explorer': self.deposits.preferences(ctx['network']),
                'incoming_detail_available': ctx['client'] is None,
                'native_history_error': native_history_error,
                'splice_events': self.deposits.events(ctx) if ctx['client'] else [],
                'watch':{key:value for key,value in watched.items() if key!='items'} if ctx['client'] else None}

    async def phoenix_history(self,ctx,*,refresh=False):
        async with self.phoenix_history_lock:
            key = ctx['fingerprint']
            state = self.phoenix_history_cache.setdefault(key,{'rows':{},'offset':0,'complete':False,'checked':0})
            if not refresh and 0<=time.time()-state.get('attempted_at',0)<15:
                return list(state['rows'].values()),state.get('partial',False)
            now = int(time.time()*1000)
            start = max(0,state['checked']-60000 if state['checked'] else now-7*86400000)
            async def scan():
                for recent in (True,False):
                    if not recent and state['complete']:
                        continue
                    for _ in range(50):
                        offset = 0 if recent else state['offset']
                        if recent:
                            offset = recent_offset[0]
                        page = await ctx['client'].list_outgoing(limit=200,offset=offset,from_ms=start if recent else None)
                        if not isinstance(page,list):
                            raise ValueError('Invalid Phoenixd history')
                        for row in page:
                            if not isinstance(row,dict):
                                raise ValueError('Invalid Phoenixd payment')
                            identifier = row.get('txId')
                            if isinstance(identifier,str):
                                state['rows'][identifier] = {field:row[field] for field in
                                    ('txId','subType','paymentId','sent','fees','createdAt','completedAt') if field in row}
                        if recent:
                            recent_offset[0] += len(page)
                        else:
                            state['offset'] += len(page)
                        if len(page)<200:
                            if recent:
                                state['checked'] = now
                            else:
                                state['complete'] = True
                            break
                    else:
                        raise ValueError('Phoenixd history page limit exceeded')
            recent_offset = [0]
            partial = False
            try:
                await asyncio.wait_for(scan(),timeout=20)
            except (httpx.HTTPError,ValueError,asyncio.TimeoutError):
                # Keep known withdrawals and continue an interrupted old-history
                # scan at its cursor next time. Never fetch every old invoice on
                # each browser refresh or retain Lightning secrets in this cache.
                partial = True
            if len(state['rows'])>2000:
                state['rows']=dict(sorted(state['rows'].items(),key=lambda item:item[1].get('createdAt',0),reverse=True)[:2000])
                state['truncated'] = True
            partial = partial or state.get('truncated', False)
            state.update(attempted_at=time.time(),partial=partial)
            while len(self.phoenix_history_cache)>8:
                self.phoenix_history_cache.pop(next(iter(self.phoenix_history_cache)))
            return list(state['rows'].values()),partial

    def read(self, token):
        with self.owner._db_conn() as conn:
            row = conn.execute('SELECT * FROM wallet_intents WHERE token=?', (token,)).fetchone()
        if not row:
            fail('intent_missing', 404)
        item = dict(row)
        item['data'] = json.loads(item['data'])
        return item

    def update(self, token, **values):
        if 'data' in values:
            values['data'] = json.dumps(values['data'])
        with self.owner._db_conn() as conn:
            conn.execute('UPDATE wallet_intents SET ' + ','.join(k + '=?' for k in values) + ' WHERE token=?', (*values.values(), token))

    @staticmethod
    def public(item):
        data = item['data']
        return {key: item[key] for key in ('token', 'backend_id', 'status', 'expires_at', 'txid', 'error')} | {
            key: data.get(key) for key in ('network', 'address', 'amount_sat', 'requested_amount_sat', 'subtract_fee',
                                         'fee_rate', 'fee_sat', 'total_sat', 'inputs', 'fee_estimate_available')}

    async def release(self, data):
        for lease in data.get('leases', []):
            await self.lnd('POST', '/v2/wallet/utxos/release', {'id': lease['id'], 'outpoint': lease['outpoint']})

    async def fund(self, data):
        raw = {'outputs': {data['address']: str(data['amount_sat'])}}
        if data.get('inputs'):
            raw['inputs'] = [rpc_outpoint(value) for value in data['inputs']]
        funded = await self.lnd('POST', '/v2/wallet/psbt/fund', {
            'raw': raw, 'sat_per_vbyte': str(data['fee_rate']), 'min_confs': 0, 'spend_unconfirmed': True,
            'custom_lock_id': data['lock_id'], 'lock_expiration_seconds': str(QUOTE_TTL + 60),
        })
        leases = funded.get('locked_utxos', [])
        try:
            tx = bitcoin.psbt(funded['funded_psbt'])
            inputs = [inp['outpoint'] for inp in tx['inputs']]
            if data.get('inputs') and (set(inputs) != set(data['inputs']) or len(inputs) != len(data['inputs'])):
                fail('utxo_unavailable')
            change = int(funded.get('change_output_index', -1))
            destinations = [o for i, o in enumerate(tx['outputs']) if i != change]
            if destinations != [{'amount_sat': data['amount_sat'], 'script': data['script']}]:
                fail('invalid_transaction', 502)
            if {outpoint(lease['outpoint']) for lease in leases} != set(inputs):
                fail('utxo_unavailable')
            if any(lease['id'] != data['lock_id'] for lease in leases):
                fail('utxo_unavailable')
            return {**data, 'psbt': funded['funded_psbt'], 'leases': leases, 'inputs': inputs,
                    'fee_sat': tx['fee_sat'], 'total_sat': data['amount_sat'] + tx['fee_sat'], 'unsigned': tx}
        except Exception:
            await self.release({'leases': leases})
            raise

    async def fund_budget(self, data):
        """Ask LND for unsigned quotes until recipient + actual fee equals budget.

        Starting with a non-dust output also permits spending an input whose
        entire value is the budget. Coin selection stays in LND on every pass;
        automatic probe inputs are not frozen until an exact quote is found.
        Every discarded PSBT is unlocked before another quote is requested.
        """
        budget = data['requested_amount_sat']
        minimum = bitcoin.dust_limit(data['script'])
        amount = minimum
        attempted = set()
        for _ in range(8):
            if amount < minimum or budget <= minimum:
                fail('fee_subtraction_too_small', 400)
            if amount in attempted:
                break
            attempted.add(amount)
            funded = await self.fund({**data, 'amount_sat': amount})
            if funded['total_sat'] == budget:
                return funded
            await self.release(funded)
            amount = budget - funded['fee_sat']
        fail('fee_budget_unavailable', 400)

    async def prepare(self, payload):
        self.accelerations.assert_certain(payload.backend_id)
        ctx = await self.context(payload.backend_id)
        with self.owner._db_conn() as conn:
            previous = conn.execute('SELECT token FROM wallet_intents WHERE request_id=?', (payload.request_id,)).fetchone()
            uncertain = conn.execute("SELECT token FROM wallet_intents WHERE backend_id=? AND status IN ('sending','unknown')", (payload.backend_id,)).fetchone()
        if previous:
            item = self.read(previous['token'])
            if item['backend_id'] != payload.backend_id or item['fingerprint'] != ctx['fingerprint']:
                fail('identity_changed')
            return self.public(item)
        if uncertain:
            fail('uncertain_send')
        try:
            address, amount, script = bitcoin.payment_target(payload.target, payload.amount_sat, ctx['network'])
        except (ValueError, ArithmeticError):
            fail('invalid_target', 400)
        if payload.subtract_fee:
            if ctx['client']:
                fail('fee_subtraction_unavailable', 400)
            if payload.target.strip().lower().startswith('bitcoin:') and any(
                key == 'amount' for key, _ in parse_qsl(urlsplit(payload.target.strip()).query, keep_blank_values=True)
            ):
                fail('fee_subtraction_bip21', 400)
        inputs = payload.utxos
        if inputs is not None:
            if not inputs or len(set(inputs)) != len(inputs):
                fail('utxo_unavailable', 400)
            for value in inputs:
                rpc_outpoint(value)
        data = {'network': ctx['network'], 'address': address, 'amount_sat': amount, 'script': script,
                'requested_amount_sat': amount, 'subtract_fee': payload.subtract_fee,
                'fee_rate': payload.fee_rate, 'fee_sat': None, 'total_sat': None, 'inputs': inputs,
                'lock_id': base64.b64encode(secrets.token_bytes(32)).decode(),
                'fee_estimate_available': not bool(ctx['client'])}
        if ctx['client']:
            if inputs is not None:
                fail('coin_control_unavailable', 400)
            await self.phoenix_capabilities(ctx)
            balance = await ctx['client'].get_balance()
            if amount >= int(balance['balanceSat']):
                fail('insufficient_funds', 400)
        else:
            if inputs:
                available = await self.utxos(payload.backend_id)
                usable = {item['outpoint'] for item in available['items'] if not item['locked']}
                if not set(inputs) <= usable:
                    fail('utxo_unavailable')
            try:
                data = await self.fund_budget(data) if payload.subtract_fee else await self.fund(data)
            except httpx.HTTPStatusError:
                fail('utxo_unavailable' if inputs else 'fund_failed', 400)
        now = int(time.time())
        token = secrets.token_urlsafe(32)
        try:
            with self.owner._db_conn() as conn:
                conn.execute('''INSERT INTO wallet_intents
                    (token,request_id,backend_id,fingerprint,status,created_at,expires_at,data) VALUES (?,?,?,?,?,?,?,?)''',
                    (token, payload.request_id, payload.backend_id, ctx['fingerprint'], 'prepared', now, now+QUOTE_TTL, json.dumps(data)))
        except Exception:
            if not ctx['client']:
                await self.release(data)
            raise
        return self.public(self.read(token))

    async def status(self, token, backend_id):
        item = self.read(token)
        if item['backend_id'] != backend_id:
            fail('identity_changed')
        ctx = await self.context(backend_id, active=False)
        if item['fingerprint'] != ctx['fingerprint']:
            fail('identity_changed')
        if item['status'] == 'prepared' and time.time() >= item['expires_at']:
            self.update(token, status='expired', error='wallet.expired')
            if not ctx['client']:
                await self.release(item['data'])
            item = self.read(token)
        # Never resend here. Known txids can be reconciled after a lost response.
        result = self.public(item)
        if item['status'] in {'sending', 'unknown', 'broadcast'}:
            result['confirmation_status'] = 'unknown'
            activity = await self.activity(backend_id, limit=200 if ctx['client'] else None,refresh=True)
            canonical=self.accelerations.canonical_txid(item['txid'],ctx['network']) if item['txid'] else None
            match = next((tx for tx in activity['items'] if canonical and tx['txid']==canonical), None)
            if match:
                self.update(token, status='broadcast', error=None)
                result.update(status='broadcast', error=None, confirmation_status='unknown' if match['status']=='broadcast' else match['status'],
                    txid=match['txid'],confirmations=match['confirmations'],status_stale=match.get('status_stale',False))
                if match.get('fee_sat') is not None:
                    result.update(fee_sat=match['fee_sat'],total_sat=match['amount_sat'])
            elif not item['txid'] and ctx['client']:
                # Phoenixd has no idempotency key or destination in its history.
                # Matching only amount/time is not proof of the confirmed target.
                result['confirmation_status'] = 'unknown'
        return result

    async def confirm(self, token, backend_id):
        item = self.read(token)
        if item['backend_id'] != backend_id:
            fail('identity_changed')
        ctx = await self.context(backend_id)
        if item['fingerprint'] != ctx['fingerprint']:
            fail('identity_changed')
        if item['status'] != 'prepared':
            return await self.status(token, backend_id)
        self.accelerations.assert_certain(backend_id)
        if time.time() >= item['expires_at']:
            self.update(token, status='expired', error='wallet.expired')
            if not ctx['client']:
                await self.release(item['data'])
            fail('expired')
        with self.owner._db_conn() as conn:
            uncertain = conn.execute("SELECT token FROM wallet_intents WHERE backend_id=? AND status IN ('sending','unknown')", (backend_id,)).fetchone()
            if uncertain:
                fail('uncertain_send')
            updated = conn.execute("UPDATE wallet_intents SET status='sending' WHERE token=? AND status='prepared'", (token,)).rowcount
        if not updated:
            return await self.status(token, backend_id)
        data = item['data']
        broadcasting = False
        try:
            if ctx['client']:
                await self.phoenix_capabilities(ctx)
                broadcasting = True
                result = await ctx['client'].send_to_address(data['address'], data['amount_sat'], data['fee_rate'])
                if not isinstance(result, str) or not re.fullmatch('[a-fA-F0-9]{64}', result.strip()):
                    rejected = phoenix_onchain_rejected(result)
                    self.update(token, status='failed' if rejected else 'unknown',
                                error='wallet.splice_failed' if rejected else 'wallet.uncertain_send')
                    return self.public(self.read(token))
                txid = result.strip().lower()
            else:
                # Re-fund with the frozen complete input set. LND atomically checks
                # unspent/lock state; raw.inputs can never add substitute UTXOs.
                await self.release(data)
                refreshed = await self.fund(data)
                if refreshed['fee_sat'] != data['fee_sat']:
                    await self.release(refreshed)
                    fail('fee_changed')
                data = refreshed
                self.update(token, data=data)
                signed = await self.lnd('POST', '/v2/wallet/psbt/finalize', {'funded_psbt': data['psbt']})
                raw = base64.b64decode(signed['raw_final_tx'], validate=True)
                final = bitcoin.transaction(raw)
                unsigned = data['unsigned']
                if (final['outputs'] != unsigned['outputs'] or [i['outpoint'] for i in final['inputs']] != data['inputs']
                    or final['version'] != unsigned['version'] or final['locktime'] != unsigned['locktime']
                    or [i['sequence'] for i in final['inputs']] != [i['sequence'] for i in unsigned['inputs']]):
                    fail('invalid_transaction', 502)
                txid = final['txid']
                data['raw_tx'] = signed['raw_final_tx']
                self.update(token, data=data, txid=txid)
                self.remember_submission(ctx, txid)
                broadcasting = True
                published = await self.lnd('POST', '/v2/wallet/tx', {'tx_hex': data['raw_tx'], 'label': 'BOLT12 Pay ' + token[:12]})
                if published.get('publish_error'):
                    # Treat even an error as uncertain until GetTransactions is checked.
                    self.update(token, status='unknown', error='wallet.uncertain_send')
                    return await self.status(token, backend_id)
            self.update(token, txid=txid, status='broadcast', error=None)
            if ctx['client']:
                self.remember_submission(ctx,txid)
            self.record_notifications(ctx,[{'txid':txid,'kind':'splice_out' if ctx['client'] else 'onchain',
                'direction':'outgoing','amount_sat':data['amount_sat'],'recipient_amount_sat':data['amount_sat'],
                'status':'broadcast','timestamp':int(time.time())}],submitted=True)
            return self.public(self.read(token))
        except asyncio.CancelledError:
            if broadcasting:
                self.update(token, status='unknown', error='wallet.uncertain_send')
            raise
        except Exception as exc:
            if broadcasting:
                self.update(token, status='unknown', error='wallet.uncertain_send')
                try:
                    return await self.status(token, backend_id)
                except (httpx.HTTPError, HTTPException):
                    return self.public(self.read(token))
            error = exc.detail.get('code') if isinstance(exc, HTTPException) and isinstance(exc.detail, dict) else None
            self.update(token, status='failed', error=error or ('wallet.utxo_unavailable' if not ctx['client'] else 'wallet.unavailable'))
            if not ctx['client']:
                try:
                    await self.release(data)
                except httpx.HTTPError:
                    pass
            if isinstance(exc, HTTPException):
                raise
            fail('utxo_unavailable' if not ctx['client'] else 'unavailable', 400)


class BackendRequest(BaseModel):
    model_config = {'extra': 'forbid'}
    backend_id: str = Field(min_length=1, max_length=100)


class TargetRequest(BackendRequest):
    target: str = Field(min_length=1, max_length=2000)
    amount_sat: int | None = Field(default=None, strict=True, ge=1, le=bitcoin.MAX_MONEY)


class AccelerationPrepareRequest(BackendRequest):
    request_id: str = Field(pattern=r'^[A-Za-z0-9_-]{16,100}$')
    txid: str = Field(pattern=r'^[a-f0-9]{64}$')
    fee_rate: int = Field(strict=True,ge=1,le=10000)
    budget_sat: int | None = Field(default=None,strict=True,ge=1,le=bitcoin.MAX_MONEY)
    outpoint: str | None = Field(default=None,pattern=r'^[a-f0-9]{64}:[0-9]{1,10}$')


class SignMessageRequest(BackendRequest):
    message: str = Field(min_length=1,max_length=16384,strict=True)


class AccelerationConfirmRequest(BackendRequest):
    token: str = Field(min_length=20,max_length=100)
    accept_unknown_fee: bool = Field(default=False,strict=True)


class PrepareRequest(BackendRequest):
    request_id: str = Field(pattern=r'^[A-Za-z0-9_-]{16,100}$')
    target: str = Field(min_length=14, max_length=2000)
    amount_sat: int | None = Field(default=None, strict=True, ge=1, le=bitcoin.MAX_MONEY)
    fee_rate: int = Field(strict=True, ge=1, le=10000)
    subtract_fee: bool = Field(default=False, strict=True)
    utxos: list[str] | None = Field(default=None, max_length=100)


class IntentRequest(BackendRequest):
    token: str = Field(min_length=20, max_length=100)


class FeeRequest(BackendRequest):
    explorer_url: str | None = Field(default=None, max_length=2048)
    refresh: bool = False


class WatchRequest(BackendRequest):
    enabled: bool = Field(strict=True)
    explorer_url: str | None = Field(default=None,max_length=2048)


class ExplorerRequest(WatchRequest):
    initialize: bool = Field(default=False,strict=True)


class ExplorerCertificateRequest(BackendRequest):
    source: str = Field(min_length=1,max_length=2048)
    certificate: str | None = Field(default=None,max_length=32768)


class WatchAddressRequest(BackendRequest):
    address: str = Field(min_length=14,max_length=100)


def router(owner):
    service = WalletService(owner)
    owner.app.state.wallet_service = service
    routes = APIRouter(prefix='/api/wallet')
    def auth(request, write=False):
        owner.require_pay_auth(request)
        if write:
            owner._require_csrf(request)
    def response(data):
        return JSONResponse(data, headers=owner._no_store_headers())

    @routes.get('/notifications')
    async def notifications(request: Request, after: int | None = Query(default=None,ge=0,le=2**63-1)):
        auth(request)
        return response(service.notifications.feed(after,service.notification_allowed))

    @routes.post('/sign-message')
    async def sign_message(payload: SignMessageRequest,request: Request):
        auth(request,True)
        async with backends.CONFIG_LOCK:
            try:return response(await service.sign_message(payload.backend_id,payload.message))
            except (httpx.HTTPError,ValueError,KeyError):fail('sign_failed',502)

    @routes.get('/notifications/{event_id}')
    async def notification_detail(request: Request,event_id: str,snapshot: bool=False):
        auth(request)
        if not re.fullmatch('[a-f0-9]{64}',event_id):
            fail('intent_missing',404)
        if snapshot:
            return response(await service.notification_detail(event_id,snapshot=True))
        return response(await service.notification_detail(event_id))

    task = None

    @routes.on_event('startup')
    async def start_deposit_watch():
        nonlocal task
        task = asyncio.create_task(service.watch_loop())

    @routes.on_event('shutdown')
    async def stop_deposit_watch():
        if task:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
        await service.deposits.close_live()

    @routes.get('/receive-addresses')
    async def receive_addresses(request: Request,backend_id: str = Query(max_length=100)):
        auth(request)
        try:
            return response(await service.receive_addresses(backend_id))
        except (httpx.HTTPError,ValueError,KeyError):
            fail('unavailable',502)

    @routes.post('/receive-addresses')
    async def add_receive_address(payload: WatchAddressRequest,request: Request):
        auth(request,True)
        try:
            async with backends.CONFIG_LOCK:
                return response(await service.add_receive_address(payload.backend_id,payload.address))
        except (httpx.HTTPError,ValueError,KeyError):
            fail('unavailable',502)

    @routes.post('/deposit-watch')
    async def configure_deposit_watch(payload: WatchRequest,request: Request):
        auth(request,True)
        try:
            async with backends.CONFIG_LOCK:
                return response(await service.configure_watch(payload.backend_id,payload.enabled,payload.explorer_url))
        except (httpx.HTTPError,ValueError,KeyError):
            fail('unavailable',502)

    @routes.post('/explorer')
    async def configure_explorer(payload: ExplorerRequest,request: Request):
        auth(request,True)
        try:
            async with backends.CONFIG_LOCK:
                return response(await service.configure_explorer(payload.backend_id,payload.enabled,payload.explorer_url,initialize=payload.initialize))
        except (httpx.HTTPError,ValueError,KeyError):
            fail('unavailable',502)

    @routes.post('/explorer-certificate')
    async def configure_explorer_certificate(payload: ExplorerCertificateRequest,request: Request):
        auth(request,True)
        try:
            async with backends.CONFIG_LOCK:
                return response(await service.configure_explorer_certificate(payload.backend_id,payload.source,payload.certificate))
        except (httpx.HTTPError,ValueError,KeyError):
            fail('unavailable',502)

    @routes.post('/receive-addresses/remove')
    async def remove_receive_address(payload: WatchAddressRequest,request: Request):
        auth(request,True)
        try:
            async with backends.CONFIG_LOCK:
                return response(await service.add_receive_address(payload.backend_id,payload.address,remove=True))
        except (httpx.HTTPError,ValueError,KeyError):
            fail('unavailable',502)

    @routes.post('/receive-addresses/live')
    async def follow_receive_address(payload: WatchAddressRequest,request: Request):
        auth(request,True)
        try:
            async with backends.CONFIG_LOCK:
                return response(await service.follow_receive_address(payload.backend_id,payload.address))
        except (httpx.HTTPError,ValueError,KeyError):
            fail('unavailable',502)

    @routes.get('/overview')
    async def overview(request: Request, backend_id: str = Query(max_length=100)):
        auth(request)
        try:
            return response(await service.overview(backend_id))
        except (httpx.HTTPError, ValueError, KeyError, OSError):
            fail('unavailable', 502)

    @routes.get('/currencies')
    async def currencies(request: Request):
        auth(request)
        return response({'currencies': await service.rates.currencies(), 'source': 'CoinGecko'})

    @routes.get('/rate')
    async def rate(request: Request, currency: str = Query(pattern='^[a-z]{3}$'), provider: str = Query(default='kraken', pattern='^(kraken|coinbase|coingecko|auto)$')):
        auth(request)
        try:
            result = await service.rates.get(currency, provider=provider, fallback=True)
        except ValueError:
            fail('currency_invalid', 400)
        return response({'quote': result, 'source': result['source'] if result else None})

    @routes.get('/fiat-history')
    async def fiat_history(request: Request, currency: str = Query(pattern='^[a-z]{3}$'),
                           provider: str = Query(default='kraken', pattern='^(kraken|coinbase|coingecko|auto)$'),
                           limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0),
                           q: str = Query(default='', max_length=300), wallet: str | None = None,
                           activity_order: bool = False):
        auth(request)
        if currency not in wallet_rates.FIAT or wallet not in {None, 'lnd', 'phoenixd'}:
            fail('currency_invalid', 400)
        if activity_order:
            items = await asyncio.to_thread(
                owner.list_activity_payments, limit, offset, search=q, wallet=wallet
            )
        else:
            items = owner.list_tx_history(
                limit=limit, offset=offset, search=q, wallet=wallet
            )
        enriched = await service.rates.annotate(items, currency, provider, fallback=True)
        return response({'items': [{key: item.get(key) for key in ('backend_id','direction','payment_hash','fiat')}
                                   for item in enriched]})

    @routes.post('/parse-target')
    async def parse_target(payload: TargetRequest, request: Request):
        auth(request, True)
        try:
            ctx = await service.context(payload.backend_id)
            result = bitcoin.decode_payment_target(payload.target, ctx['network'])
            if result['lightning'] and not result['lightning'].lower().startswith('lno1'):
                # Decode locally using the same library as the payment flow. This
                # must also work in Phoenixd-only installations without calling LND.
                from bolt11 import decode
                try:
                    invoice = decode(result['lightning'])
                except Exception:
                    raise ValueError('Invalid Lightning invoice') from None
                expected = 'bc' if ctx['network'] == 'mainnet' else 'bcrt' if ctx['network'] == 'regtest' else 'tb'
                if invoice.currency != expected:
                    raise ValueError('Lightning invoice belongs to a different network')
                msat = invoice.amount_msat
                if msat is not None and not 0 < msat <= bitcoin.MAX_MONEY * 1000:
                    raise ValueError('Invalid Lightning amount')
                result['lightning_amount_sat'] = str(Decimal(msat) / 1000) if msat is not None else None
            if payload.amount_sat is not None:
                # The send preview uses this exact same parser and mismatch rule.
                bitcoin.payment_target(payload.target, payload.amount_sat, ctx['network'])
                result['amount_sat'] = payload.amount_sat
            backends.selected(owner.load_config(), payload.backend_id)
            return response({**result, 'backend_id': payload.backend_id, 'network': ctx['network']})
        except ValueError:
            fail('invalid_target', 422)
        except (httpx.HTTPError, KeyError):
            fail('unavailable', 502)

    @routes.get('/receive-options')
    async def receive_options(request: Request, backend_id: str = Query(max_length=100)):
        auth(request)
        backends.selected(owner.load_config(), backend_id)
        # Resolve only the configured default; never create an offer or publish DNS.
        try:
            info = await asyncio.to_thread(owner.public_info)
        except HTTPException as error:
            if error.status_code not in (400, 404, 422, 502, 504):
                raise
            info = owner.PublicInfoResponse(
                version=owner.APP_VERSION, address=owner.get_public_bolt12_address(),
                fallback_address=owner.get_public_lnurl_address(), offer='')
        cfg = owner.load_config()
        backends.selected(cfg, backend_id)
        configured_address = owner.get_public_bolt12_address().strip().lower()
        standard_offer = None
        standard_error = None
        if configured_address == info.address.strip().lower():
            try:
                standard_offer = await owner._standard_receive_offer(cfg, configured_address, info.offer)
            except HTTPException as error:
                if not isinstance(error.detail, dict) or not error.detail.get("code"):
                    raise
                standard_error = error.detail["code"]
            cfg = owner.load_config()
            backends.selected(cfg, backend_id)
            if configured_address != owner.get_public_bolt12_address().strip().lower():
                standard_offer = None
        candidates = owner._offer_backend_candidates(standard_offer, cfg)
        origin = next(iter(candidates)) if len(candidates) == 1 else None
        if len(candidates) > 1:
            standard_error = 'receive.standard_offer_conflict'
        address = info.fallback_address
        local_address = address.lower().endswith('@' + owner.get_lnurl_base_domain().lower()) if address and owner.get_lnurl_base_domain() else False
        lnurl_origin = None
        if local_address:
            try:
                alias = owner._resolve_lnurl_alias(address.split('@')[0], cfg)
                lnurl_origin = alias.get('backend_id', owner._public_receiving_backend_id(cfg))
            except HTTPException:
                pass  # Retired, deleted or unavailable aliases are not receiving targets.
        available = lambda identifier: bool(identifier and backends.can_issue_public_invoice(cfg, identifier))
        lnurl_enabled = bool(owner.get_lnurl_base_domain() and not owner.privacy_mode_enabled())
        aliases = [owner._build_alias_response(name, alias)
                   for name, alias in sorted((cfg.get('aliases') or {}).items())
                   if alias.get('backend_id', backends.LND_ID) == backend_id] if lnurl_enabled and available(backend_id) else []
        choices = owner._available_receiving_backends(cfg)
        assignment_required = bool(
            standard_offer is not None
            and not candidates
            and owner.HRN_RE.fullmatch(configured_address)
            and configured_address != 'bolt12@pay.local'
            and configured_address == info.address.strip().lower()
            and choices
        )
        standard_available = bool((standard_offer or '').startswith('lno1')
                                  and origin == backend_id and available(origin))
        amp_available = await owner._amp_receive_available(backend_id)
        backends.selected(owner.load_config(), backend_id)
        return response({'backend_id': backend_id, 'amp_available': amp_available,
            'standard': {'offer': standard_offer if standard_available else '',
                         'address': info.address if standard_available else '',
                         'backend_id': backend_id, 'available': standard_available,
                         'error': standard_error},
            'standard_assignment': {
                'required': assignment_required,
                'address': info.address if assignment_required else '',
                'backends': choices if assignment_required else [],
                'can_republish': assignment_required and owner._cloudflare_publication_available(cfg, configured_address),
            },
            'bip353_aliases': owner._receiving_bip353_aliases(
                cfg, backend_id, configured_address) if not standard_available else [],
            'bip353_alias_creation_available': (
                not standard_available and available(backend_id)
                and owner._cloudflare_publication_available(cfg, 'alias@' + owner.get_bip353_base_domain())),
            'lnurl': {'address': '' if owner.privacy_mode_enabled() else address,
                      'backend_id': lnurl_origin, 'available': available(lnurl_origin)},
            'aliases': [alias for alias in aliases if alias.get('lnurl_address')],
            'alias_creation_available': (
                lnurl_enabled and owner._lnurl_registration_configured() and available(backend_id)
                and (backend_id != backends.LND_ID or owner._lnd_is_configured())
            )})

    @routes.post('/receive')
    async def receive(payload: BackendRequest, request: Request):
        auth(request, True)
        try:
            async with backends.CONFIG_LOCK:
                return response(await service.receive(payload.backend_id))
        except httpx.HTTPStatusError as exc:
            fail('send_permission' if exc.response.status_code in (401, 403) else 'unavailable', 400)
        except (httpx.HTTPError, ValueError, KeyError):
            fail('unavailable', 502)

    @routes.get('/utxos')
    async def utxos(request: Request, backend_id: str = Query(max_length=100)):
        auth(request)
        try:
            return response(await service.utxos(backend_id))
        except httpx.HTTPStatusError as exc:
            fail('utxo_permission' if exc.response.status_code in (401, 403) else 'unavailable', 502)
        except (httpx.HTTPError, ValueError, KeyError):
            fail('unavailable', 502)

    @routes.post('/fees')
    async def fees(payload: FeeRequest, request: Request):
        auth(request, True)
        try:
            ctx = await service.context(payload.backend_id)
            preferences = service.deposits.preferences(ctx['network'])
            if preferences['configured'] and not preferences['enabled']:
                fail('explorer_disabled',409)
            quote = await service.fees.get(ctx['network'], preferences['source'] if preferences['configured'] else payload.explorer_url, refresh=payload.refresh)
        except ValueError:
            fail('fee_source_invalid', 400)
        except (httpx.HTTPError, KeyError, ArithmeticError):
            fail('fee_suggestions_unavailable', 502)
        return response({**quote, 'backend_id': payload.backend_id, 'network': ctx['network']})

    @routes.get('/activity')
    async def activity(
        request: Request,
        backend_id: str = Query(max_length=100),
        limit: int = Query(default=50, ge=1, le=200),
        refresh: bool = False,
        focus_txid: str | None = Query(default=None, pattern='^[a-f0-9]{64}$'),
    ):
        auth(request)
        try:
            options = {'refresh': refresh}
            if focus_txid is not None:
                options['focus_txid'] = focus_txid
            return response(await service.activity(backend_id, limit, **options))
        except (httpx.HTTPError, ValueError, KeyError):
            fail('unavailable', 502)

    @routes.get('/activity/fiat-history')
    async def onchain_fiat_history(request: Request, backend_id: str = Query(max_length=100),
                                   txid: str = Query(pattern='^[a-f0-9]{64}$'),
                                   currency: str = Query(default='eur', pattern='^[a-z]{3}$'),
                                   provider: str = Query(default='kraken', pattern='^(kraken|coinbase|coingecko|auto)$')):
        auth(request)
        if currency not in wallet_rates.FIAT:
            fail('currency_invalid', 400)
        try:
            result = await service.activity(backend_id, limit=1, focus_txid=txid)
            if result.get('backend_id') != backend_id:
                fail('identity_changed', 409)
            items = [item for item in result['items'] if item['txid'] == txid]
            for item in items:
                item.setdefault('backend_id', backend_id)
                item.setdefault('network', result['network'])
            await service.rates.annotate_onchain(items, currency, provider)
            backends.bound(owner.load_config(), backend_id)
            return response({'backend_id': backend_id, 'network': result['network'], 'items': items})
        except (httpx.HTTPError, ValueError, KeyError):
            fail('unavailable', 502)

    @routes.get('/activity/export.csv')
    async def export_activity(
        request: Request,
        backend_id: str = Query(max_length=100),
        since: int | None = Query(default=None, ge=0, le=253402300799),
        before: int | None = Query(default=None, ge=0, le=253402300799),
        currency: str = Query(default='eur', pattern='^[a-z]{3}$'),
        provider: str = Query(default='kraken', pattern='^(kraken|coinbase|coingecko|auto)$'),
    ):
        import csv
        import io
        from datetime import datetime, timezone
        from fastapi.responses import Response

        auth(request)

        if currency not in wallet_rates.FIAT:
            fail('currency_invalid', 400)

        if since is not None and before is not None and since >= before:
            fail('invalid_target', 422)

        try:
            result = await service.activity(backend_id, limit=None)
        except (httpx.HTTPError, ValueError, KeyError, OSError):
            fail('unavailable', 502)

        if result.get('backend_id') != backend_id:
            fail('identity_changed', 409)

        watch = result.get('watch') or {}
        partial = bool(
            result.get('native_history_error')
            or result.get('incoming_detail_available') is False
            or watch.get('partial')
            or watch.get('error')
        )

        output = io.StringIO(newline='')
        fields = [
            'backend_id', 'network', 'txid', 'timestamp_utc',
            'direction', 'kind', 'status', 'amount_sat',
            'amount_basis', 'fee_sat', 'sender_fee_sat',
            'recipient_amount_sat', 'confirmations',
            'source', 'stale', 'status_stale', 'splice_stage',
            'replaced_by', 'replaces_txid',
            'outputs_json', 'history_partial',
            'fiat_currency', 'fiat_day_utc', 'fiat_historical_value',
            'fiat_historical_rate', 'fiat_historical_source', 'fiat_rate_basis',
            'fiat_historical_status', 'fiat_current_value', 'fiat_current_rate',
            'fiat_current_source', 'fiat_current_fetched_at',
            'fiat_difference', 'fiat_difference_percent',
            'fiat_reference_at_utc', 'fiat_interval_seconds', 'fiat_time_basis',
            'fiat_upgraded_from_json', 'fiat_transaction_at_utc',
        ]

        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()

        omitted = 0

        selected = []
        for item in result['items']:
            timestamp = item.get('timestamp')
            stamp = ''
            if isinstance(timestamp, (int, float)) and timestamp > 0:
                try:
                    stamp = datetime.fromtimestamp(
                        timestamp, timezone.utc
                    ).isoformat()
                except (ValueError, OverflowError, OSError):
                    pass

            if since is not None or before is not None:
                if not stamp:
                    omitted += 1
                    continue
                if since is not None and timestamp < since:
                    continue
                if before is not None and timestamp >= before:
                    continue

            selected.append((item, stamp))

        for item, _ in selected:
            item.setdefault('backend_id', backend_id)
            item.setdefault('network', result['network'])
        # Exports reuse displayed references without upgrading them or making
        # historical provider calls. Missing references remain explicit.
        await service.rates.annotate_onchain([item for item, _ in selected], currency, provider, cached_only=True)
        backends.bound(owner.load_config(), backend_id)

        for item, stamp in selected:

            row = {
                key: item.get(key)
                for key in fields
            }

            row.update({
                'backend_id': backend_id,
                'network': result['network'],
                'timestamp_utc': stamp,
                'splice_stage': (item.get('splice') or {}).get('stage'),
                'outputs_json': json.dumps(
                    item.get('outputs') or [],
                    ensure_ascii=False,
                    separators=(',', ':'),
                ),
                'history_partial': partial,
            })
            quote = item['fiat']
            row.update(dict(zip((
                'fiat_currency', 'fiat_day_utc', 'fiat_historical_value',
                'fiat_historical_rate', 'fiat_historical_source', 'fiat_rate_basis',
                'fiat_current_value', 'fiat_current_rate', 'fiat_current_source',
                'fiat_current_fetched_at', 'fiat_difference', 'fiat_difference_percent'),
                (quote.get(key) for key in ('currency','day','value','rate','source','basis',
                 'current_value','current_rate','current_source','current_fetched_at','difference','difference_percent')))))
            row['fiat_reference_at_utc'] = (datetime.fromtimestamp(quote['reference_at'], timezone.utc).isoformat()
                if quote.get('reference_at') else '')
            row['fiat_transaction_at_utc'] = (datetime.fromtimestamp(quote['transaction_at'], timezone.utc).isoformat()
                if quote.get('transaction_at') else '')
            row['fiat_interval_seconds'] = quote.get('interval_seconds')
            row['fiat_time_basis'] = quote.get('time_basis')
            row['fiat_upgraded_from_json'] = json.dumps(quote['upgraded_from'], separators=(',', ':')) if quote.get('upgraded_from') else ''
            row['fiat_historical_status'] = ('available' if quote['value'] is not None
                                             else 'pending' if quote['pending'] else 'unavailable')

            # Prevent spreadsheet formula injection.
            for key, value in row.items():
                if key.startswith('fiat_') and key in {'fiat_historical_value','fiat_historical_rate',
                        'fiat_current_value','fiat_current_rate','fiat_difference','fiat_difference_percent'} and value is not None:
                    # These decimals are computed locally, not spreadsheet text.
                    row[key] = format(Decimal(value), 'f')
                elif isinstance(value, str):
                    row[key] = owner._csv_text(value)
                elif value is None:
                    row[key] = ''

            writer.writerow(row)

        name = 'lnd' if backend_id == backends.LND_ID else 'phoenixd'

        return Response(
            output.getvalue().encode('utf-8-sig'),
            media_type='text/csv; charset=utf-8',
            headers=owner._no_store_headers({
                'Content-Disposition':
                    f'attachment; filename="bolt12-pay-onchain-{name}.csv"',
                'X-Wallet-History-Partial': '1' if partial else '0',
                'X-Wallet-History-Unknown-Dates': str(omitted),
                'X-Content-Type-Options': 'nosniff',
            }),
        )

    @routes.post('/acceleration/fees')
    async def acceleration_fees(payload: FeeRequest, request: Request):
        auth(request, True)
        try:
            ctx = await service.context(payload.backend_id, active=False)
            preferences = service.deposits.preferences(ctx['network'])
            if preferences['configured'] and not preferences['enabled']:
                fail('explorer_disabled',409)
            quote = await service.fees.get(ctx['network'], preferences['source'] if preferences['configured'] else payload.explorer_url, refresh=payload.refresh)
        except ValueError:
            fail('fee_source_invalid', 400)
        except (httpx.HTTPError, KeyError, ArithmeticError):
            fail('fee_suggestions_unavailable', 502)
        return response({**quote, 'backend_id': payload.backend_id, 'network': ctx['network']})

    @routes.get('/acceleration/options')
    async def acceleration_options(request: Request,backend_id: str = Query(max_length=100),txid: str = Query(pattern='^[a-f0-9]{64}$')):
        auth(request)
        try:
            _,result=await service.accelerations.options(backend_id,txid)
            return response(result)
        except (httpx.HTTPError,ValueError,KeyError):
            wallet_acceleration.fail('unavailable',502)

    @routes.post('/acceleration/prepare')
    async def acceleration_prepare(payload: AccelerationPrepareRequest,request: Request):
        auth(request,True)
        async with SEND_LOCK,backends.CONFIG_LOCK:
            try:return response(await service.accelerations.prepare(payload))
            except (httpx.HTTPError,ValueError,KeyError):wallet_acceleration.fail('unavailable',502)

    @routes.post('/acceleration/confirm')
    async def acceleration_confirm(payload: AccelerationConfirmRequest,request: Request):
        auth(request,True)
        async with SEND_LOCK,backends.CONFIG_LOCK:
            try:return response(await service.accelerations.confirm(payload))
            except (httpx.HTTPError,ValueError,KeyError):wallet_acceleration.fail('unavailable',502)

    @routes.get('/acceleration/{token}')
    async def acceleration_status(token: str,request: Request,backend_id: str = Query(max_length=100)):
        auth(request)
        # Status may expire a prepared quote and release its inputs. Serialize
        # it with confirmation so a stale read cannot overwrite an active send.
        try:
            async with SEND_LOCK, backends.CONFIG_LOCK:
                return response(await service.accelerations.status(backend_id,token))
        except (httpx.HTTPError,ValueError,KeyError):wallet_acceleration.fail('unavailable',502)

    @routes.post('/acceleration/cancel')
    async def acceleration_cancel(payload: AccelerationConfirmRequest,request: Request):
        auth(request,True)
        async with SEND_LOCK,backends.CONFIG_LOCK:
            return response(await service.accelerations.cancel(payload.backend_id,payload.token))

    @routes.post('/prepare')
    async def prepare(payload: PrepareRequest, request: Request):
        auth(request, True)
        try:
            async with SEND_LOCK, backends.CONFIG_LOCK:
                return response(await service.prepare(payload))
        except (httpx.HTTPError, ValueError, KeyError):
            fail('unavailable', 502)

    @routes.post('/confirm')
    async def confirm(payload: IntentRequest, request: Request):
        auth(request, True)
        async with SEND_LOCK, backends.CONFIG_LOCK:
            return response(await service.confirm(payload.token, payload.backend_id))

    @routes.get('/intent/{token}')
    async def intent(token: str, request: Request, backend_id: str = Query(max_length=100)):
        auth(request)
        try:
            async with SEND_LOCK, backends.CONFIG_LOCK:
                return response(await service.status(token, backend_id))
        except (httpx.HTTPError, ValueError, KeyError):
            fail('unavailable', 502)

    @routes.get('/intents')
    async def intents(request: Request, backend_id: str = Query(max_length=100)):
        auth(request)
        ctx = await service.context(backend_id)
        with owner._db_conn() as conn:
            rows = conn.execute('''SELECT token FROM wallet_intents WHERE backend_id=? AND fingerprint=?
                AND (status IN ('sending','unknown') OR (status='prepared' AND expires_at>?))
                ORDER BY CASE WHEN status='prepared' THEN 1 ELSE 0 END, created_at DESC LIMIT 20''',
                (backend_id, ctx['fingerprint'], int(time.time()))).fetchall()
        return response({'items': [service.public(service.read(row['token'])) for row in rows]})

    @routes.post('/cancel')
    async def cancel(payload: IntentRequest, request: Request):
        auth(request, True)
        async with SEND_LOCK, backends.CONFIG_LOCK:
            item = service.read(payload.token)
            if item['backend_id'] != payload.backend_id:
                fail('identity_changed')
            ctx = await service.context(payload.backend_id, active=False)
            if ctx['fingerprint'] != item['fingerprint']:
                fail('identity_changed')
            if item['status'] == 'prepared':
                service.update(payload.token, status='cancelled')
                if not ctx['client']:
                    await service.release(item['data'])
            return response(service.public(service.read(payload.token)))

    return routes
