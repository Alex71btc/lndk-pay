"""Durable on-chain events shared by browser notices and encrypted push.

This ledger records observations, never sends funds and never infers a deposit
from a balance. Imported history establishes a baseline instead of new receipts.
"""
import hashlib
import json
import math
import re
import time

from backend.wallet_explorer import wallet_id


STAGES = {'received','confirmed','lightning_available','sent','sent_confirmed'}


def timestamp_seconds(value):
    try:
        stamp = float(value)
        if not math.isfinite(stamp) or stamp <= 0:
            return None
        # The wallet normalizes LND and Phoenixd timestamps at ingestion.
        # Older persisted rows may still carry Phoenixd's milliseconds.
        return int(stamp / 1000 if stamp >= 100_000_000_000 else stamp)
    except (ValueError, TypeError, OverflowError):
        return None


def init_db(conn):
    conn.execute('''CREATE TABLE IF NOT EXISTS wallet_notification_wallets (
        wallet_id TEXT PRIMARY KEY,backend_id TEXT NOT NULL,node_id TEXT NOT NULL,
        network TEXT NOT NULL,started_at INTEGER NOT NULL,active INTEGER NOT NULL DEFAULT 1)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS wallet_notification_transactions (
        wallet_id TEXT NOT NULL,txid TEXT NOT NULL,data TEXT NOT NULL,
        PRIMARY KEY(wallet_id,txid))''')
    conn.execute('''CREATE TABLE IF NOT EXISTS wallet_notification_events (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT NOT NULL UNIQUE,
        wallet_id TEXT NOT NULL,backend_id TEXT NOT NULL,network TEXT NOT NULL,
        txid TEXT NOT NULL,stage TEXT NOT NULL,amount_sat INTEGER NOT NULL,
        direction TEXT NOT NULL,created_at INTEGER NOT NULL,push_queued INTEGER NOT NULL DEFAULT 0)''')


class Notifications:
    def __init__(self,db):
        self.db=db

    def observe(self,ctx,items,*,now=None,submitted=False):
        now=int(time.time()) if now is None else int(now)
        key=wallet_id(ctx)
        node=ctx['info'].get('nodeId') or ctx['info'].get('identity_pubkey')
        created=[]
        with self.db() as conn:
            conn.execute('BEGIN IMMEDIATE')
            wallet=conn.execute('SELECT * FROM wallet_notification_wallets WHERE wallet_id=?',(key,)).fetchone()
            initial=wallet is None
            since=wallet['started_at'] if wallet else now
            conn.execute('UPDATE wallet_notification_wallets SET active=0 WHERE backend_id=? AND wallet_id<>?',(ctx['backend_id'],key))
            conn.execute('''INSERT INTO wallet_notification_wallets VALUES (?,?,?,?,?,1)
                ON CONFLICT(wallet_id) DO UPDATE SET active=1''',(key,ctx['backend_id'],node,ctx['network'],since))
            for item in items:
                identifier=item.get('txid')
                if not isinstance(identifier,str) or not re.fullmatch('[a-f0-9]{64}',identifier):
                    continue
                if item.get('stale') or item.get('status_stale') or item.get('status') not in {'pending','confirmed','broadcast'}:
                    continue
                if item.get('direction') not in {'incoming','outgoing'}: continue
                incoming=item.get('direction')=='incoming'
                if incoming and item.get('kind') not in {'onchain','swapin_deposit'}:
                    continue  # Channel-close funds are a transfer, not a receipt.
                if incoming and ctx.get('client') and not any(output.get('is_ours') is True for output in item.get('outputs',[])):
                    continue  # Manually watched addresses have no wallet proof.
                if not incoming and item.get('kind') not in {'onchain','splice_out'}:
                    continue
                amount=item.get('recipient_amount_sat',item.get('amount_sat'))
                if not incoming and 'recipient_amount_sat' not in item and type(amount) is int and type(item.get('fee_sat')) is int:
                    amount-=item['fee_sat']
                if type(amount) is not int or not 0<amount<=2100000000000000:
                    continue
                saved=conn.execute('SELECT data FROM wallet_notification_transactions WHERE wallet_id=? AND txid=?',(key,identifier)).fetchone()
                previous=json.loads(saved['data']) if saved else None
                seen=set(previous['stages']) if previous else set()
                confirmed=item.get('status')=='confirmed'
                splice=item.get('splice') or {}
                available=incoming and splice.get('stage')=='confirmed' and not splice.get('stale')
                timestamp = timestamp_seconds(item.get('timestamp'))
                block_time = timestamp_seconds(item.get('block_time'))
                recent = timestamp is not None and since-5 <= timestamp <= now+5
                fresh=not initial and recent
                # Phoenixd labels imported withdrawals as broadcast before an
                # explorer supplies block proof. That's not mempool evidence.
                confirmation_pending = item.get('status')=='pending' or (
                    not incoming and item.get('status')=='broadcast' and (recent or submitted)
                )
                lightning_pending = incoming and (
                    splice.get('stage') in {'pending', 'partial'}
                    or splice.get('stage') == 'waiting' and (recent or confirmation_pending)
                ) and not splice.get('stale')
                if previous:
                    legacy_pending = bool(previous.get('progress') and recent)
                    was_confirmation_pending = previous.get('confirmation_pending', legacy_pending)
                    was_lightning_pending = previous.get('lightning_pending', legacy_pending)
                else:
                    was_confirmation_pending = was_lightning_pending = False
                stages={('received' if incoming else 'sent')}
                if confirmed: stages.add('confirmed' if incoming else 'sent_confirmed')
                if available: stages.add('lightning_available')
                for stage in ('received','sent','confirmed','sent_confirmed','lightning_available'):
                    if stage not in stages or stage in seen:
                        continue
                    allow=submitted and stage=='sent'
                    if previous:
                        if stage in {'confirmed','sent_confirmed'}:
                            allow = was_confirmation_pending and (block_time is None or block_time >= since-5)
                        elif stage == 'lightning_available':
                            allow = was_lightning_pending
                    elif fresh:
                        # A first-seen confirmed receipt needs one receipt alert,
                        # not a simultaneous receipt + confirmation pair.
                        allow = allow or (
                            (block_time is None or block_time >= since-5)
                            and stage in ({'received','lightning_available'} if incoming else {'sent_confirmed' if confirmed else 'sent'})
                        )
                    if allow:
                        event_id=hashlib.sha256(f'onchain:{key}:{identifier}:{stage}'.encode()).hexdigest()
                        cursor=conn.execute('''INSERT OR IGNORE INTO wallet_notification_events
                            (id,wallet_id,backend_id,network,txid,stage,amount_sat,direction,created_at)
                            VALUES (?,?,?,?,?,?,?,?,?)''',(event_id,key,ctx['backend_id'],ctx['network'],identifier,stage,amount,
                            'incoming' if incoming else 'outgoing',now))
                        if cursor.rowcount: created.append(event_id)
                seen.update(stages)
                state = {
                    'stages': sorted(seen),
                    'confirmation_pending': (confirmation_pending or was_confirmation_pending) and not confirmed,
                    'lightning_pending': (lightning_pending or was_lightning_pending) and not available,
                }
                data=json.dumps(state)
                if not saved or saved['data']!=data:
                    conn.execute('''INSERT INTO wallet_notification_transactions VALUES (?,?,?)
                        ON CONFLICT(wallet_id,txid) DO UPDATE SET data=excluded.data''',(key,identifier,data))
        return created

    def pending_push(self):
        with self.db() as conn:
            return [dict(row) for row in conn.execute('SELECT * FROM wallet_notification_events WHERE push_queued=0 ORDER BY seq LIMIT 100')]

    def inherit(self,old_txid,new_txid,network):
        """An RBF replacement is the same payment, including at our receiver.

        Copy only observed stages, leaving old notification links intact.
        A later native confirmation of the new TXID still creates its own
        confirmation event, but never another accepted-payment alert.
        """
        with self.db() as conn:
            conn.execute('''INSERT OR IGNORE INTO wallet_notification_transactions
                (wallet_id,txid,data) SELECT t.wallet_id,?,t.data
                FROM wallet_notification_transactions t JOIN wallet_notification_wallets w
                ON w.wallet_id=t.wallet_id WHERE t.txid=? AND w.network=?''',(new_txid,old_txid,network))

    def pushed(self,event_id):
        with self.db() as conn:
            conn.execute('UPDATE wallet_notification_events SET push_queued=1 WHERE id=?',(event_id,))

    def event(self,event_id):
        with self.db() as conn:
            row=conn.execute('SELECT * FROM wallet_notification_events WHERE id=?',(event_id,)).fetchone()
        return dict(row) if row else None

    def allowed(self,event_id,config,lnd_configured):
        from backend.lightning_backends import connected_phoenixd, lnd_enabled, lnd_state
        with self.db() as conn:
            row=conn.execute('''SELECT w.* FROM wallet_notification_events e
                JOIN wallet_notification_wallets w ON w.wallet_id=e.wallet_id WHERE e.id=?''',(event_id,)).fetchone()
        if not row or not row['active']: return False
        if row['backend_id']=='lnd-default':
            return bool(lnd_configured and lnd_enabled(config)
                        and lnd_state(config).get('node_id',row['node_id']) == row['node_id'])
        instance=connected_phoenixd(config)
        return bool(instance and instance['id']==row['backend_id'] and instance.get('node_id')==row['node_id'])

    def feed(self,after,allowed):
        with self.db() as conn:
            head=conn.execute('SELECT COALESCE(MAX(seq),0) FROM wallet_notification_events').fetchone()[0]
            rows=[] if after is None else conn.execute('SELECT * FROM wallet_notification_events WHERE seq>? ORDER BY seq LIMIT 100',(after,)).fetchall()
        fields=('id','seq','backend_id','network','txid','stage','amount_sat','direction','created_at')
        return {'cursor':rows[-1]['seq'] if rows else head,
                'items':[{field:row[field] for field in fields} for row in rows if allowed(row['id'])]}
