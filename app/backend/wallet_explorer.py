"""Phoenixd deposit history from the selected Esplora-compatible explorer.

Wallet balances remain authoritative at Phoenixd. Explorer deposits never imply
a Lightning credit. No wallet credentials or public fallback are used here.
"""
import asyncio
import hashlib
import ipaddress
import json
import re
import secrets
import ssl
import time
from urllib.parse import quote, urlsplit, urlunsplit

import httpx
from websockets.exceptions import WebSocketException
from websockets.legacy.client import Connect
from websockets.uri import parse_uri

from backend import bitcoin_wallet as bitcoin, wallet_fees, wallet_tls

TTL = 30
ACTIVE_TTL = 15
IDLE_TTL = 120
MAX_ADDRESSES = 50
MAX_REQUESTS = 40
MAX_PAGES = 4
GENESIS = {
    'mainnet': '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f',
    'testnet': '000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943',
    'testnet4': '00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043',
    'signet': '00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6',
    'regtest': '0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206',
}


class DirectConnect(Connect):
    def handle_redirect(self, uri):
        raise ValueError('Explorer WebSocket redirects are not allowed')


def init_db(conn):
    wallet_tls.init_db(conn)
    conn.execute('''CREATE TABLE IF NOT EXISTS wallet_explorer_preferences (
        network TEXT PRIMARY KEY, source TEXT NOT NULL, enabled INTEGER NOT NULL,
        revision TEXT NOT NULL)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS wallet_receive_addresses (
        wallet_id TEXT NOT NULL, backend_id TEXT NOT NULL, network TEXT NOT NULL,
        address TEXT NOT NULL, origin TEXT NOT NULL, address_index INTEGER,
        created_at INTEGER NOT NULL, polled_at INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (wallet_id,address))''')
    conn.execute('''CREATE TABLE IF NOT EXISTS wallet_explorer_settings (
        wallet_id TEXT PRIMARY KEY, backend_id TEXT NOT NULL, network TEXT NOT NULL,
        source TEXT NOT NULL, enabled INTEGER NOT NULL, generation TEXT NOT NULL,
        attempted_at INTEGER NOT NULL DEFAULT 0, checked_at INTEGER,
        error TEXT, partial INTEGER NOT NULL DEFAULT 0)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS wallet_explorer_deposits (
        wallet_id TEXT NOT NULL, source TEXT NOT NULL, txid TEXT NOT NULL,
        data TEXT NOT NULL, first_seen INTEGER NOT NULL, checked_at INTEGER NOT NULL,
        PRIMARY KEY (wallet_id,source,txid))''')
    conn.execute('''CREATE TABLE IF NOT EXISTS wallet_explorer_cursors (
        wallet_id TEXT NOT NULL,source TEXT NOT NULL,address TEXT NOT NULL,cursor TEXT,
        PRIMARY KEY (wallet_id,source,address))''')
    conn.execute('''CREATE TABLE IF NOT EXISTS wallet_splice_events (
        wallet_id TEXT NOT NULL,txid TEXT NOT NULL,data TEXT NOT NULL,
        completed_at INTEGER,checked_at INTEGER NOT NULL,
        PRIMARY KEY (wallet_id,txid))''')


def wallet_id(ctx):
    # Password/connection revisions must not erase the history of the same node.
    identity = ctx['info'].get('nodeId') or ctx['info'].get('identity_pubkey')
    return hashlib.sha256(f"{ctx['backend_id']}:{identity}:{ctx['network']}".encode()).hexdigest()


def source_url(network, value):
    if not value or not value.strip():
        raise ValueError('watch_source_required')
    return wallet_fees.fee_source(network, value).removesuffix('v1/fees/recommended')


def number(value, maximum=bitcoin.MAX_MONEY):
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError('Invalid integer')
    return value


def txid(value):
    if not isinstance(value, str) or not re.fullmatch('[a-f0-9]{64}', value):
        raise ValueError('Invalid transaction id')
    return value


def confirmation(status, tip):
    if not isinstance(status, dict) or type(status.get('confirmed')) is not bool:
        raise ValueError('Invalid confirmation status')
    if not status['confirmed']:
        return 'pending', 0
    height = number(status.get('block_height'), 2**31 - 1)
    txid(status.get('block_hash'))
    if height > tip:
        raise ValueError('Explorer tip behind transaction')
    return 'confirmed', tip - height + 1


def failure_code(error):
    current = error
    for _ in range(8):
        if isinstance(current,ssl.SSLCertVerificationError):
            return 'certificate'
        if current is None:
            break
        current = current.__cause__ or current.__context__
    if isinstance(error,httpx.ConnectError) and 'CERTIFICATE_VERIFY_FAILED' in str(error):
        return 'certificate'
    return 'unavailable'


class DepositWatch:
    def __init__(self, db, allowed=None):
        self.db = db
        self.lock = asyncio.Lock()
        self.allowed = allowed or (lambda ctx:True)
        self.active_until = {}
        self.capabilities = {}
        self.live = {}
        self.outgoing_cache = {}
        self.outgoing_lock = asyncio.Lock()
        self.tls = wallet_tls.ExplorerTrust(db)

    async def outgoing_status(self, ctx, identifiers, *, refresh=False, priority=None):
        """Check known withdrawals only at the explicitly configured explorer.

        Phoenixd completedAt is the channel's lock time, not proof of a block.
        Keep acceptance visible separately when the explorer has no result.
        """
        preferences = self.preferences(ctx['network'])
        if not preferences['configured'] or not preferences['enabled'] or not preferences['source'] or not self.allowed(ctx):
            return {}
        async with self.outgoing_lock:
            now = time.time()
            identity = (wallet_id(ctx),preferences['revision'],preferences['source'])
            identifiers = list(dict.fromkeys(txid(value) for value in identifiers))[:200]
            result, missing = {}, []
            for identifier in identifiers:
                cached = self.outgoing_cache.get((*identity,identifier))
                if not refresh and cached and now-cached[0] < (120 if cached[1]['status']=='confirmed' else ACTIVE_TTL):
                    result[identifier] = cached[1]
                else:
                    missing.append(identifier)
                    if cached:
                        result[identifier] = {**cached[1],'status_stale':True}
            if not missing:
                return result
            source = source_url(ctx['network'],preferences['source'])
            verify = self.tls.context(ctx['network'],preferences['source'])
            deadline = time.monotonic()+12
            async with httpx.AsyncClient(timeout=3,trust_env=False,follow_redirects=False,verify=verify) as client:
                async def read(path):
                    if not self.allowed(ctx) or self.preferences(ctx['network'])!=preferences:
                        raise ValueError('Explorer settings changed')
                    available = deadline-time.monotonic()
                    if available <= 0:
                        raise ValueError('Explorer request budget exhausted')
                    return await asyncio.wait_for(self.get(client,source+path),min(3,available))
                try:
                    if (await read('block-height/0')).strip()!=GENESIS[ctx['network']]:
                        return result
                    tip = number(int((await read('blocks/tip/height')).strip()),2**31-1)
                    # Check newly discovered IDs first; keep older verified
                    # states explicitly stale until their next bounded check.
                    missing.sort(key=lambda value:(
                        value!=priority,
                        (*identity,value) in self.outgoing_cache,
                        self.outgoing_cache.get((*identity,value),(0,))[0]))
                    for identifier in missing[:5]:
                        try:
                            status = json.loads(await read('tx/'+identifier+'/status'))
                            state,count = confirmation(status,tip)
                            if not self.allowed(ctx) or self.preferences(ctx['network'])!=preferences:
                                return {}
                            value = {'status':state,'confirmations':count}
                            if state == 'confirmed':
                                value['block_time'] = status.get('block_time')
                            self.outgoing_cache[(*identity,identifier)] = (now,value)
                            result[identifier] = value
                        except (httpx.HTTPError,ValueError,KeyError,TypeError,UnicodeError,asyncio.TimeoutError):
                            continue
                except (httpx.HTTPError,ValueError,KeyError,TypeError,UnicodeError,asyncio.TimeoutError):
                    pass  # No alternate provider or inferred confirmation.
            while len(self.outgoing_cache)>256:
                self.outgoing_cache.pop(next(iter(self.outgoing_cache)))
            return result if self.allowed(ctx) and self.preferences(ctx['network'])==preferences else {}

    def live_addresses(self, ctx, preferred=None):
        addresses = self.addresses(ctx)
        if not addresses:
            return []
        if preferred and any(row['address']==preferred for row in addresses):
            return [preferred]
        # Mempool defaults MAX_TRACKED_ADDRESSES to one. Use the same single
        # address subscription as its own receive-address page, with one socket.
        # Older receiving addresses continue through the bounded HTTP scanner.
        row = max(addresses,key=lambda item:(item['origin']=='phoenixd',
            item['address_index'] if item['address_index'] is not None else -1,
            item['created_at'],item['address']))
        return [row['address']]

    async def close_live(self, key=None):
        keys = [key] if key is not None else list(self.live)
        for identifier in keys:
            record = self.live.pop(identifier,None)
            if record:
                record['task'].cancel()
                try:
                    await record['task']
                except asyncio.CancelledError:
                    pass

    async def ensure_live(self, ctx, *, wait=False, address=None):
        key = wallet_id(ctx)
        setting = self.settings(ctx)
        record = self.live.get(key)
        preferred = address or (record or {}).get('preferred')
        addresses = self.live_addresses(ctx,preferred)
        if not setting or not setting['enabled'] or not addresses or not self.allowed(ctx):
            await self.close_live(key)
            return
        if record and record['source']!=setting['source']:
            await self.close_live(key)
            record = None
        if record:
            record['preferred'] = addresses[0]
        if record and record['task'].done():
            if time.time()<record['retry_at']:
                return
            await self.close_live(key)
            record = None
        if record is None:
            record = {'source':setting['source'],'network':ctx['network'],'ready':asyncio.Event(),'ws':None,
                      'addresses':[], 'preferred':addresses[0],'retry_at':0,'error':None}
            record['task'] = asyncio.create_task(self.live_loop(ctx,record))
            self.live[key] = record
        record['preferred'] = addresses[0]
        if record['ws'] is not None and addresses!=record['addresses']:
            try:
                await asyncio.wait_for(record['ws'].send(json.dumps({'track-address':addresses[0]})),2)
                record['addresses'] = addresses
            except (OSError,WebSocketException,asyncio.TimeoutError):
                await self.close_live(key)
                return
        if wait:
            try:
                await asyncio.wait_for(record['ready'].wait(),4.5)
            except asyncio.TimeoutError:
                pass  # Optional transport must not prevent receiving an address.

    async def live_loop(self, ctx, record):
        source = record['source']
        parsed = urlsplit(source)
        uri = urlunsplit(('wss' if parsed.scheme=='https' else 'ws',parsed.netloc,parsed.path+'v1/ws','',''))
        try:
            # Verify the network before sending any saved receiving address.
            verify = self.tls.context(ctx['network'],source.removesuffix('api/'))
            async with httpx.AsyncClient(timeout=2,trust_env=False,follow_redirects=False,verify=verify) as client:
                genesis, peer = await asyncio.wait_for(self.get(client,source+'block-height/0',with_peer=True),2)
                if genesis.strip()!=GENESIS[ctx['network']]:
                    record['error'] = 'unavailable'
                    return
            # Couple the live subscription to the HTTP peer just verified.
            # The original URI still supplies Host and the TLS identity.
            tls_options = {'ssl':verify,'server_hostname':parse_uri(uri).host} if parsed.scheme=='https' else {}
            async with DirectConnect(uri,host=peer,open_timeout=2,close_timeout=1,ping_interval=30,ping_timeout=10,
                                     max_size=2_000_000,max_queue=2,compression=None,**tls_options) as ws:
                while True:
                    setting = self.settings(ctx)
                    if not self.allowed(ctx) or not setting or not setting['enabled'] or setting['source']!=source:
                        return
                    addresses = self.live_addresses(ctx,record['preferred'])
                    if not addresses:
                        return
                    if addresses!=record['addresses']:
                        await ws.send(json.dumps({'track-address':addresses[0]}))
                        record['addresses'] = addresses
                        record['preferred'] = addresses[0]
                    record['ws'] = ws
                    record['error'] = None
                    record['ready'].set()
                    try:
                        message = await asyncio.wait_for(ws.recv(),1)
                    except asyncio.TimeoutError:
                        continue
                    await self.apply_live(ctx,source,message)
        except (httpx.HTTPError,OSError,WebSocketException,ValueError,KeyError,TypeError,UnicodeError,asyncio.TimeoutError) as exc:
            record['error'] = failure_code(exc)  # HTTP remains available; never change provider.
        finally:
            record['ws'] = None
            record['retry_at'] = time.time()+30
            record['ready'].set()

    async def apply_live(self, ctx, source, message):
        if not isinstance(message,str) or len(message.encode('utf-8'))>2_000_000:
            raise ValueError('Invalid explorer message')
        data = json.loads(message)
        if not isinstance(data,dict):
            raise ValueError('Invalid explorer message')
        if data.get('track-addresses-error'):
            raise ValueError('Explorer address subscription rejected')
        async with self.lock:
            setting = self.settings(ctx)
            if not self.allowed(ctx) or not setting or not setting['enabled'] or setting['source']!=source:
                return
            addresses = self.addresses(ctx)
            scripts = {}
            for row in sorted(addresses,key=lambda row:row['origin']=='phoenixd'):
                scripts[bitcoin.address_script(row['address'],ctx['network']).hex()] = (row['address'],row['origin'])
            batches = []
            multi = data.get('multi-address-transactions')
            if isinstance(multi,str):
                multi = json.loads(multi)
            changed = bool(data.get('address-removed-transactions') or data.get('block-transactions'))
            if multi is not None:
                if not isinstance(multi,dict) or len(multi)>MAX_ADDRESSES:
                    raise ValueError('Invalid address event')
                for address,value in multi.items():
                    if address not in {row['address'] for row in addresses}:
                        continue
                    if not isinstance(value,dict) or not isinstance(value.get('mempool',[]),list):
                        raise ValueError('Invalid pending transaction event')
                    batches.extend(value.get('mempool',[]))
                    changed = changed or bool(value.get('confirmed') or value.get('removed'))
            single = data.get('address-transactions')
            if isinstance(single,str):
                single = json.loads(single)
            if single is not None:
                if not isinstance(single,list):
                    raise ValueError('Invalid pending transaction event')
                batches.extend(single)
            if len(batches)>MAX_ADDRESSES*50:
                raise ValueError('Too many pending transactions')
            now, key = int(time.time()), wallet_id(ctx)
            with self.db() as conn:
                for raw in batches:
                    if not isinstance(raw,dict) or not isinstance(raw.get('vin'),list) or not raw['vin']:
                        raise ValueError('Incomplete pending transaction')
                    if not isinstance(raw.get('status'),dict) or type(raw['status'].get('confirmed')) is not bool:
                        raise ValueError('Invalid pending status')
                    if raw['status']['confirmed']:
                        changed = True
                        continue  # HTTP verifies block height and confirmation count.
                    identifier = txid(raw.get('txid'))
                    old = conn.execute('SELECT data FROM wallet_explorer_deposits WHERE wallet_id=? AND source=? AND txid=?',
                                       (key,source,identifier)).fetchone()
                    previous = json.loads(old['data']) if old else None
                    if previous and previous['status']=='confirmed':
                        continue  # A delayed stream message cannot undo a block proof.
                    item = self.deposit(raw,scripts,ctx['network'],0,now,previous)
                    if item:
                        item['splice'] = {'stage':'waiting','transactions':[],'checked_at':now}
                        conn.execute('''INSERT INTO wallet_explorer_deposits (wallet_id,source,txid,data,first_seen,checked_at)
                            VALUES (?,?,?,?,?,?) ON CONFLICT(wallet_id,source,txid) DO UPDATE SET data=excluded.data,checked_at=excluded.checked_at''',
                            (key,source,identifier,json.dumps(item),item['timestamp'],now))
                        self.note_pending(ctx,item['amount_sat'])
                if changed:
                    conn.execute('UPDATE wallet_explorer_settings SET attempted_at=0 WHERE wallet_id=? AND source=?',(key,source))

    def note_pending(self, ctx, amount):
        if amount>0:
            self.active_until[wallet_id(ctx)] = time.time()+120

    def interval(self, ctx):
        key = wallet_id(ctx)
        if self.active_until.get(key,0)>time.time():
            return ACTIVE_TTL
        setting = self.settings(ctx)
        if setting and setting['enabled']:
            with self.db() as conn:
                for row in conn.execute('SELECT data FROM wallet_explorer_deposits WHERE wallet_id=? AND source=?',(key,setting['source'])):
                    item = json.loads(row['data'])
                    if item['status']=='pending' or (item['status']=='confirmed' and
                            (item.get('splice') or {}).get('stage') in {'waiting','pending','partial'}):
                        return ACTIVE_TTL
        return IDLE_TTL

    def remember(self, ctx, address, *, origin='phoenixd', index=None):
        bitcoin.address_script(address, ctx['network'])
        if address.lower().startswith(('bc1','tb1','bcrt1')):
            address = address.lower()
        if origin not in {'phoenixd', 'manual'}:
            raise ValueError('Invalid address origin')
        if index is not None:
            number(index, 2**31 - 1)
        key = wallet_id(ctx)
        with self.db() as conn:
            existing = conn.execute('SELECT origin FROM wallet_receive_addresses WHERE wallet_id=? AND address=?', (key,address)).fetchone()
            if not existing and conn.execute('SELECT COUNT(*) FROM wallet_receive_addresses WHERE wallet_id=?', (key,)).fetchone()[0] >= MAX_ADDRESSES:
                raise ValueError('watch_limit')
            conn.execute('''INSERT INTO wallet_receive_addresses
                (wallet_id,backend_id,network,address,origin,address_index,created_at) VALUES (?,?,?,?,?,?,?)
                ON CONFLICT(wallet_id,address) DO UPDATE SET
                origin=CASE WHEN excluded.origin='phoenixd' THEN excluded.origin ELSE origin END,
                address_index=COALESCE(excluded.address_index,address_index)''',
                (key,ctx['backend_id'],ctx['network'],address,origin,index,int(time.time())))
            if not existing or (existing['origin']=='manual' and origin=='phoenixd'):
                conn.execute('UPDATE wallet_explorer_settings SET attempted_at=0,generation=? WHERE wallet_id=?', (secrets.token_hex(16),key))

    def forget(self, ctx, address):
        key = wallet_id(ctx)
        with self.db() as conn:
            conn.execute('DELETE FROM wallet_receive_addresses WHERE wallet_id=? AND address=?', (key,address))
            # Rebuild sums from the remaining watched outputs; cached aggregate
            # amounts must not continue counting the removed address.
            conn.execute('DELETE FROM wallet_explorer_deposits WHERE wallet_id=?', (key,))
            conn.execute('DELETE FROM wallet_explorer_cursors WHERE wallet_id=? AND address=?', (key,address))
            for row in conn.execute('SELECT txid,data FROM wallet_splice_events WHERE wallet_id=?',(key,)).fetchall():
                event = json.loads(row['data'])
                event['outpoints'] = [value for value in event.get('outpoints',[]) if value['address']!=address]
                if event['outpoints']:
                    conn.execute('UPDATE wallet_splice_events SET data=? WHERE wallet_id=? AND txid=?',(json.dumps(event),key,row['txid']))
                else:
                    conn.execute('DELETE FROM wallet_splice_events WHERE wallet_id=? AND txid=?',(key,row['txid']))
            conn.execute('UPDATE wallet_explorer_settings SET attempted_at=0,generation=? WHERE wallet_id=?', (secrets.token_hex(16),key))

    def addresses(self, ctx):
        with self.db() as conn:
            return [dict(row) for row in conn.execute('''SELECT address,origin,address_index,created_at
                FROM wallet_receive_addresses WHERE wallet_id=? ORDER BY created_at DESC,address''', (wallet_id(ctx),))]

    def settings(self, ctx):
        with self.db() as conn:
            row = conn.execute('SELECT * FROM wallet_explorer_settings WHERE wallet_id=?', (wallet_id(ctx),)).fetchone()
        return dict(row) if row else None

    def preferences(self, network):
        with self.db() as conn:
            row = conn.execute('SELECT * FROM wallet_explorer_preferences WHERE network=?',(network,)).fetchone()
            if row:
                return {'enabled':bool(row['enabled']),'source':row['source'] or None,
                        'revision':row['revision'],'configured':True,
                        'ca_fingerprint':self.tls.fingerprint(network,row['source'])}
            # Existing server choices take precedence over a fresh browser's
            # public default, including a previously disabled watch.
            legacy = conn.execute('SELECT source,enabled FROM wallet_explorer_settings WHERE network=? ORDER BY enabled ASC,checked_at DESC LIMIT 1',(network,)).fetchone()
        if legacy:
            return {'enabled':bool(legacy['enabled']),'source':legacy['source'].removesuffix('api/') or None,
                    'revision':None,'configured':False,'legacy':True}
        try:
            source = wallet_fees.fee_source(network).removesuffix('api/v1/fees/recommended')
        except ValueError:
            source = None
        return {'enabled':source is not None,'source':source,'revision':None,'configured':False}

    def set_preferences(self, network, enabled, explorer_url=None, *, initialize=False):
        previous = self.preferences(network)
        if initialize and previous['configured']:
            return previous
        if initialize and previous.get('legacy'):
            enabled, explorer_url = previous['enabled'], previous['source']
        try:
            source = wallet_fees.fee_source(network,explorer_url).removesuffix('api/v1/fees/recommended')
        except ValueError:
            if enabled or explorer_url:
                raise
            source = previous['source'] or ''
        if previous['configured'] and previous['enabled']==enabled and previous['source']==(source or None):
            return previous
        revision = secrets.token_hex(16)
        api_source = source_url(network,source) if source else ''
        with self.db() as conn:
            conn.execute('''INSERT INTO wallet_explorer_preferences (network,source,enabled,revision) VALUES (?,?,?,?)
                ON CONFLICT(network) DO UPDATE SET source=excluded.source,enabled=excluded.enabled,revision=excluded.revision''',
                (network,source,int(enabled),revision))
            # All wallets on this network follow the same saved explorer.
            # The generation change invalidates every in-flight old-source scan.
            conn.execute('''UPDATE wallet_explorer_settings SET source=?,enabled=?,generation=?,
                attempted_at=0,checked_at=NULL,error=NULL,partial=0 WHERE network=?''',
                (api_source,int(enabled),revision,network))
        self.capabilities.pop(api_source,None)
        return self.preferences(network)

    def configure(self, ctx, enabled, explorer_url=None):
        old = self.settings(ctx)
        source = source_url(ctx['network'],explorer_url) if enabled else old['source'] if old else ''
        self.capabilities.pop(source,None)
        with self.db() as conn:
            conn.execute('''INSERT INTO wallet_explorer_settings
                (wallet_id,backend_id,network,source,enabled,generation) VALUES (?,?,?,?,?,?)
                ON CONFLICT(wallet_id) DO UPDATE SET source=excluded.source,enabled=excluded.enabled,
                generation=excluded.generation,attempted_at=0,checked_at=NULL,error=NULL,partial=0''',
                (wallet_id(ctx),ctx['backend_id'],ctx['network'],source,int(enabled),secrets.token_hex(16)))
        return self.snapshot(ctx)

    def snapshot(self, ctx):
        setting = self.settings(ctx)
        stale_after = max(TTL*2,self.interval(ctx)*2)
        record = self.live.get(wallet_id(ctx))
        connected = bool(setting and setting['enabled'] and record and record['source']==setting['source'] and
                         record['ws'] is not None and not record['ws'].closed and self.allowed(ctx))
        items = []
        if setting:
            with self.db() as conn:
                for row in conn.execute('''SELECT data,checked_at FROM wallet_explorer_deposits
                    WHERE wallet_id=? AND source=? ORDER BY first_seen DESC LIMIT 500''', (wallet_id(ctx),setting['source'])):
                    item = json.loads(row['data'])
                    item['checked_at'] = row['checked_at']
                    item['stale'] = not setting['enabled'] or bool(setting['error']) or time.time() - row['checked_at'] >= stale_after
                    if item.get('splice'):
                        item['splice']['stale'] = item['stale'] or time.time()-item['splice']['checked_at']>=stale_after
                    items.append(item)
        return {'enabled': bool(setting and setting['enabled']),
                'source': setting['source'].removesuffix('api/') if setting else None,
                'checked_at': setting['checked_at'] if setting else None,
                'error': setting['error'] if setting else None,
                'partial': bool(setting and setting['partial']), 'poll_interval':self.interval(ctx), 'live_connected':connected,
                'live_address':record['preferred'] if connected else None,
                'live_error':record.get('error') if setting and setting['enabled'] and record and record['source']==setting['source'] and self.allowed(ctx) else None,
                'addresses': self.addresses(ctx), 'items': items}

    def events(self, ctx):
        setting = self.settings(ctx)
        if not setting or not setting['enabled'] or setting['error'] or not setting['checked_at']:
            return []
        with self.db() as conn:
            rows = conn.execute('''SELECT data FROM wallet_splice_events
                WHERE wallet_id=? AND completed_at IS NOT NULL AND checked_at>=?
                ORDER BY completed_at DESC LIMIT 20''',
                (wallet_id(ctx),max(setting['checked_at'],int(time.time())-max(TTL*2,self.interval(ctx)*2))))
            events = [json.loads(row['data']) for row in rows]
            return [event for event in events if event['status']=='confirmed']

    async def link_splices(self, ctx, items, proofs, read, budget, tip, now):
        """Join exact deposit outpoints to a funding TX attested by this node.

        A spent deposit, an arbitrary spending TX, or a changed balance are not
        sufficient. Historic attestations survive subsequent channel splices.
        Transaction-wide mining fees never become a guessed Lightning credit.
        """
        funding = {}
        for channel in ctx['info'].get('channels',[]):
            if not isinstance(channel,dict) or channel.get('state')!='Normal':
                continue
            try:
                identifier = txid(channel.get('fundingTxId'))
                channel_id = txid(channel.get('channelId'))
            except ValueError:
                continue
            funding[identifier] = channel_id
        transactions, outspends, updates, partial = {}, {}, {}, False
        async def transaction(identifier):
            if identifier not in transactions:
                raw = await read('tx/'+identifier)
                if not isinstance(raw,dict) or raw.get('txid')!=identifier or not isinstance(raw.get('vin'),list):
                    raise ValueError('Invalid funding transaction')
                transactions[identifier] = raw
            return transactions[identifier]

        def matching_inputs(raw, identifier, index):
            return [position for position,value in enumerate(raw['vin'])
                    if isinstance(value,dict) and value.get('txid')==identifier
                    and type(value.get('vout')) is int and value['vout']==index]

        for item in sorted(items.values(),key=lambda item:(item.get('splice') or {}).get('checked_at',0)):
            matches, confirmed_outputs, pending_outputs, unlinked = {}, set(), set(), False
            item_updates = {}
            outputs = item['outputs']
            if budget() < len(outputs)+1:
                partial = True
                continue
            try:
                if item['txid'] not in outspends:
                    spent_outputs = await read('tx/'+item['txid']+'/outspends')
                    if not isinstance(spent_outputs,list):
                        raise ValueError('Invalid transaction outspends')
                    outspends[item['txid']] = spent_outputs
                for output in outputs:
                    index = number(output['output_index'],2**32-1)
                    if index>=len(outspends[item['txid']]):
                        raise ValueError('Missing transaction outspend')
                    spent = outspends[item['txid']][index]
                    if not isinstance(spent,dict) or type(spent.get('spent')) is not bool:
                        raise ValueError('Invalid outspend')
                    if not spent['spent']:
                        continue
                    identifier = spent.get('txid')
                    if identifier is None:
                        # Mempool's Bitcoin Core/Electrum backends may return
                        # only {spent:true}. Resolve it from this node's own
                        # attested funding transactions, never from a balance.
                        historic = [key for key,proof in proofs.items() if any(
                            value['txid']==item['txid'] and value['index']==index
                            for value in proof.get('outpoints',[]))]
                        for candidate in dict.fromkeys(historic+list(funding)):
                            raw = await transaction(candidate)
                            indices = matching_inputs(raw,item['txid'],index)
                            if len(indices)>1:
                                raise ValueError('Duplicate funding input')
                            if indices:
                                identifier = candidate
                                break
                        if identifier is None:
                            unlinked = True
                            continue
                    identifier = txid(identifier)
                    proof = proofs.get(identifier)
                    channel_id = funding.get(identifier) or (proof or {}).get('channel_id')
                    if not channel_id:
                        unlinked = True
                        continue
                    txid(channel_id)
                    raw = await transaction(identifier)
                    vin = spent.get('vin')
                    if vin is None:
                        indices = matching_inputs(raw,item['txid'],index)
                        if len(indices)!=1:
                            raise ValueError('Missing or duplicate funding input')
                        vin = indices[0]
                    vin = number(vin,2**32-1)
                    if vin>=len(raw['vin']) or not isinstance(raw['vin'][vin],dict):
                        raise ValueError('Missing funding input')
                    source_input = raw['vin'][vin]
                    prevout = source_input.get('prevout')
                    if (source_input.get('txid')!=item['txid'] or type(source_input.get('vout')) is not int
                            or source_input['vout']!=index or not isinstance(prevout,dict)
                            or prevout.get('scriptpubkey')!=bitcoin.address_script(output['address'],ctx['network']).hex()
                            or number(prevout.get('value'))!=output['amount_sat']):
                        raise ValueError('Funding input does not spend this deposit')
                    state, count = confirmation(raw.get('status'),tip)
                    if state=='confirmed' and item['status']!='confirmed':
                        raise ValueError('Deposit and splice confirmation statuses disagree')
                    entry = {'txid':identifier,'channel_id':channel_id,'status':state,'confirmations':count,
                             'network_fee_sat':number(raw['fee']) if raw.get('fee') is not None else None}
                    matches[identifier] = entry
                    (confirmed_outputs if state=='confirmed' else pending_outputs).add(index)
                    previous_event = item_updates.get(identifier) or updates.get(identifier) or proofs.get(identifier) or {}
                    completed = previous_event.get('completed_at') or (now if state=='confirmed' else None)
                    outpoints = {value['txid']+':'+str(value['index']):value for value in previous_event.get('outpoints',[])}
                    outpoints[item['txid']+':'+str(index)] = {'txid':item['txid'],'index':index,'address':output['address']}
                    item_updates[identifier] = {**entry,'id':hashlib.sha256((wallet_id(ctx)+':'+identifier).encode()).hexdigest(),
                                           'completed_at':completed,'checked_at':now,'outpoints':list(outpoints.values())}
                if len(confirmed_outputs)==len(outputs):
                    stage = 'confirmed'
                elif confirmed_outputs:
                    stage = 'partial'
                elif pending_outputs:
                    stage = 'pending'
                else:
                    stage = 'unlinked' if unlinked else 'waiting'
                item['splice'] = {'stage':stage,'transactions':list(matches.values()),'checked_at':now}
                updates.update(item_updates)
            except (httpx.HTTPError,ValueError,KeyError,TypeError,IndexError):
                item['splice'] = {'stage':'unavailable','transactions':[],'checked_at':now}
                partial = True
        return updates, partial

    def enabled_backends(self):
        with self.db() as conn:
            return list(dict.fromkeys(row[0] for row in conn.execute('SELECT backend_id FROM wallet_explorer_settings WHERE enabled=1')))

    async def get(self, client, url, *, with_peer=False):
        # Fixed GET paths only, bounded responses, strict TLS, no redirects or
        # inherited proxies/cookies/node credentials.
        async with client.stream('GET',url,headers={'Accept':'application/json'}) as response:
            response.raise_for_status()
            if with_peer:
                stream = response.extensions.get('network_stream')
                address = stream.get_extra_info('server_addr') if stream is not None else None
                if not isinstance(address,tuple) or not address:
                    raise ValueError('Explorer peer address unavailable')
                peer = str(ipaddress.ip_address(address[0]))
            body = bytearray()
            async for part in response.aiter_bytes():
                body.extend(part)
                if len(body) > 2_000_000:
                    raise ValueError('Explorer response too large')
        result = body.decode('utf-8')
        return (result, peer) if with_peer else result

    def deposit(self, raw, scripts, network, tip, now, previous=None):
        if not isinstance(raw,dict) or not isinstance(raw.get('vout'),list) or not isinstance(raw.get('vin',[]),list):
            raise ValueError('Invalid explorer transaction')
        identifier = txid(raw.get('txid'))
        outputs = []
        for index, output in enumerate(raw['vout']):
            if not isinstance(output,dict):
                raise ValueError('Invalid explorer output')
            saved = scripts.get(output.get('scriptpubkey'))
            if saved:
                address, origin = saved
                outputs.append({'address':address,'amount_sat':number(output['value']),
                    'output_index':index,'is_ours':True if origin=='phoenixd' else None,'is_watched':True})
        if not outputs:
            return None  # A splice spending deposits isn't a second deposit.
        for vin in raw.get('vin',[]):
            if not isinstance(vin,dict) or not isinstance(vin.get('prevout') or {},dict):
                raise ValueError('Invalid explorer input')
            if (vin.get('prevout') or {}).get('scriptpubkey') in scripts:
                return None  # A watched-address self-transfer isn't income.
        amount = number(sum(output['amount_sat'] for output in outputs))
        if amount <= 0:
            return None
        status, count = confirmation(raw['status'], tip)
        timestamp = previous['timestamp'] if previous else number(raw['status'].get('block_time'),2**40) if status=='confirmed' else now
        return {'txid':identifier,'direction':'incoming','amount_sat':amount,'fee_sat':None,
                'sender_fee_sat':number(raw['fee']) if raw.get('fee') is not None else None,
                'kind':'swapin_deposit','source':'explorer','status':status,
                'timestamp':timestamp,'confirmations':count,'outputs':outputs,
                'block_time':raw['status'].get('block_time') if status=='confirmed' else None}

    async def sync(self, ctx, *, refresh=False):
        async with self.lock:
            setting = self.settings(ctx)
            if not setting or not setting['enabled'] or (not refresh and 0 <= time.time()-setting['attempted_at'] < self.interval(ctx)):
                return self.snapshot(ctx)
            try:
                await asyncio.wait_for(self.poll(ctx,setting), timeout=25)
            except (httpx.HTTPError, ValueError, KeyError, TypeError, UnicodeError, asyncio.TimeoutError) as exc:
                with self.db() as conn:
                    conn.execute('''UPDATE wallet_explorer_settings SET attempted_at=?,error=?
                        WHERE wallet_id=? AND generation=?''', (int(time.time()),failure_code(exc),wallet_id(ctx),setting['generation']))
            return self.snapshot(ctx)

    async def poll(self, ctx, setting):
        key, source, now = wallet_id(ctx), setting['source'], int(time.time())
        with self.db() as conn:
            addresses = [dict(row) for row in conn.execute('SELECT * FROM wallet_receive_addresses WHERE wallet_id=? ORDER BY polled_at,address', (key,))]
            previous = {row['txid']:json.loads(row['data']) for row in conn.execute(
                'SELECT txid,data FROM wallet_explorer_deposits WHERE wallet_id=? AND source=? ORDER BY checked_at,txid', (key,source))}
            cursors = {row['address']:row['cursor'] for row in conn.execute(
                'SELECT address,cursor FROM wallet_explorer_cursors WHERE wallet_id=? AND source=?',(key,source))}
            proofs = {row['txid']:json.loads(row['data']) for row in conn.execute(
                'SELECT txid,data FROM wallet_splice_events WHERE wallet_id=?',(key,))}
            # A TXID learned earlier from another explicitly selected provider
            # is only a discovery hint. Re-fetch the full TX from this source
            # and verify its outputs before adding it to this source's history.
            hints = list(dict.fromkeys(row['txid'] for row in conn.execute(
                '''SELECT txid,data FROM wallet_explorer_deposits WHERE wallet_id=? AND source<>?
                   ORDER BY checked_at DESC LIMIT 100''',(key,source))
                if json.loads(row['data']).get('status')=='pending'))
        if not addresses:
            return
        scripts = {}
        for row in sorted(addresses,key=lambda row:row['origin']=='phoenixd'):
            scripts[bitcoin.address_script(row['address'],ctx['network']).hex()] = (row['address'],row['origin'])
        remaining, partial, polled, found, seen = MAX_REQUESTS, False, [], {}, set()
        deadline = time.monotonic()+20
        verify = self.tls.context(ctx['network'],source.removesuffix('api/'))
        async with httpx.AsyncClient(timeout=5,trust_env=False,follow_redirects=False,verify=verify) as client:
            async def read(path, *, as_json=True):
                nonlocal remaining
                current = self.settings(ctx)
                if not self.allowed(ctx) or not current or not current['enabled'] or current['generation'] != setting['generation']:
                    raise ValueError('Watch settings changed')
                available = deadline-time.monotonic()
                if remaining <= 0 or available<=0:
                    raise ValueError('Explorer request budget exhausted')
                remaining -= 1
                try:
                    raw = await asyncio.wait_for(self.get(client,source+path),timeout=min(5,available))
                except asyncio.TimeoutError as exc:
                    raise ValueError('Explorer request timed out') from exc
                return json.loads(raw) if as_json else raw.strip()
            # Verify the network before disclosing any address.
            if await read('block-height/0',as_json=False) != GENESIS[ctx['network']]:
                raise ValueError('Explorer network mismatch')
            tip = int(await read('blocks/tip/height',as_json=False))
            number(tip,2**31-1)
            def ingest(raw):
                if not isinstance(raw,dict):
                    raise ValueError('Invalid explorer transaction')
                identifier = txid(raw.get('txid'))
                old = previous.get(identifier) or found.get(identifier)
                item = self.deposit(raw,scripts,ctx['network'],tip,now,old)
                seen.add(identifier)
                if item:
                    if (old or {}).get('splice'):
                        item['splice'] = old['splice']
                    found[identifier] = item
                return identifier

            async def optional(kind, path):
                capabilities = self.capabilities.setdefault(source,{})
                if capabilities.get(kind) is False:
                    return None
                try:
                    result = await read(path)
                except httpx.HTTPStatusError as exc:
                    if exc.response.status_code not in {404,405,501}:
                        raise
                    capabilities[kind] = False
                    return None
                capabilities[kind] = True
                return result

            for row in addresses:
                if remaining <= 12:
                    partial = True
                    break
                path = 'address/'+quote(row['address'],safe='')+'/txs'
                checked = False
                # Explicitly read the mempool feed instead of relying on every
                # provider's combined history to include zero-confirmation TXs.
                # Older Core/Electrum-backed Mempool instances may not expose
                # these optional Esplora routes; their normal history still runs.
                try:
                    pending = await optional('mempool',path+'/mempool')
                    if pending is not None:
                        if not isinstance(pending,list) or len(pending)>50:
                            raise ValueError('Invalid mempool history')
                        for raw in pending:
                            ingest(raw)
                        if len(pending)==50:
                            partial = True
                    else:
                        unspent = await optional('utxo','address/'+quote(row['address'],safe='')+'/utxo')
                        if unspent is not None:
                            if not isinstance(unspent,list):
                                raise ValueError('Invalid address UTXOs')
                            if len(unspent)>50:
                                partial = True
                            for output in unspent[:50]:
                                if not isinstance(output,dict):
                                    raise ValueError('Invalid address UTXO')
                                status = output.get('status')
                                if not isinstance(status,dict) or type(status.get('confirmed')) is not bool:
                                    raise ValueError('Invalid UTXO status')
                                identifier = txid(output.get('txid'))
                                if status['confirmed'] or identifier in seen:
                                    continue
                                if remaining<=12:
                                    partial = True
                                    break
                                raw = await read('tx/'+identifier)
                                if not isinstance(raw,dict) or raw.get('txid')!=identifier:
                                    raise ValueError('Invalid pending transaction')
                                ingest(raw)
                except (httpx.HTTPError,ValueError,KeyError,TypeError,UnicodeError):
                    partial = True
                for page in range(MAX_PAGES):
                    if remaining <= 10:
                        partial = True
                        break
                    try:
                        batch = await read(path)
                        if not isinstance(batch,list) or len(batch)>75:
                            raise ValueError('Invalid explorer history')
                        confirmed = []
                        for raw in batch:
                            identifier = ingest(raw)
                            if raw['status']['confirmed']:
                                confirmed.append(identifier)
                    except httpx.HTTPStatusError as exc:
                        if page>0 and exc.response.status_code in {400,404}:
                            cursors[row['address']] = None
                        partial = True
                        break
                    except (httpx.HTTPError,ValueError,KeyError,TypeError,UnicodeError):
                        partial = True
                        break
                    checked = True
                    if len(batch)-len(confirmed)>=50:
                        partial = True
                    if len(confirmed)<25:
                        cursors[row['address']] = None
                        break
                    cursor = cursors.get(row['address']) if page==0 else None
                    cursor = cursor or confirmed[-1]
                    cursors[row['address']] = cursor
                    if page == MAX_PAGES-1:
                        partial = True
                    path = 'address/'+quote(row['address'],safe='')+'/txs/chain/'+cursor
                if checked:
                    polled.append(row['address'])
            for identifier in [value for value in hints if value not in seen and value not in previous][:5]:
                if remaining<=8:
                    partial = True
                    break
                try:
                    raw = await read('tx/'+identifier)
                    if not isinstance(raw,dict) or raw.get('txid')!=identifier:
                        raise ValueError('Invalid hinted transaction')
                    ingest(raw)
                except (httpx.HTTPError,ValueError,KeyError,TypeError,UnicodeError):
                    partial = True
            if not polled and not found:
                raise ValueError('No receiving address could be checked')
            # Deposits stay in history after being spent in the splice. Refresh
            # older cached transactions too; absence from a page isn't failure.
            for identifier, item in previous.items():
                if identifier in seen:
                    continue
                if remaining <= 8:
                    partial = True
                    break
                try:
                    status = await read('tx/'+identifier+'/status')
                except httpx.HTTPStatusError as exc:
                    if exc.response.status_code == 404:
                        item = {**item,'status':'missing','confirmations':None}
                    else:
                        partial = True
                        continue
                except (httpx.HTTPError,ValueError,KeyError,TypeError,UnicodeError):
                    partial = True
                    continue
                else:
                    state, count = confirmation(status,tip)
                    item = {**item,'status':state,'confirmations':count,
                            'block_time':status.get('block_time') if state=='confirmed' else None}
                found[identifier] = item
            events, splice_partial = await self.link_splices(ctx,found,proofs,read,lambda:remaining,tip,now)
            partial = partial or splice_partial
        with self.db() as conn:
            current = conn.execute('SELECT generation,enabled FROM wallet_explorer_settings WHERE wallet_id=?', (key,)).fetchone()
            if not self.allowed(ctx) or not current or not current['enabled'] or current['generation'] != setting['generation']:
                return
            for identifier, item in found.items():
                conn.execute('''INSERT INTO wallet_explorer_deposits
                    (wallet_id,source,txid,data,first_seen,checked_at) VALUES (?,?,?,?,?,?)
                    ON CONFLICT(wallet_id,source,txid) DO UPDATE SET data=excluded.data,checked_at=excluded.checked_at''',
                    (key,source,identifier,json.dumps(item),item['timestamp'],now))
            for address in polled:
                conn.execute('UPDATE wallet_receive_addresses SET polled_at=? WHERE wallet_id=? AND address=?', (now,key,address))
                conn.execute('''INSERT INTO wallet_explorer_cursors (wallet_id,source,address,cursor) VALUES (?,?,?,?)
                    ON CONFLICT(wallet_id,source,address) DO UPDATE SET cursor=excluded.cursor''',
                    (key,source,address,cursors.get(address)))
            for identifier,event in events.items():
                conn.execute('''INSERT INTO wallet_splice_events (wallet_id,txid,data,completed_at,checked_at)
                    VALUES (?,?,?,?,?) ON CONFLICT(wallet_id,txid) DO UPDATE SET
                    data=excluded.data,completed_at=excluded.completed_at,checked_at=excluded.checked_at''',
                    (key,identifier,json.dumps(event),event['completed_at'],now))
            conn.execute('''UPDATE wallet_explorer_settings SET attempted_at=?,checked_at=?,error=NULL,partial=?
                WHERE wallet_id=? AND generation=?''', (now,now,int(partial),key,setting['generation']))
