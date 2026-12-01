"""Durable, explicitly confirmed fee-bump requests. Never resend after uncertainty.

LND delegates a verified own output to WalletKit with an explicit sweep budget,
or replaces a verified app payment without change using an extra confirmed input.
Phoenixd's CPFP call targets its current channel, not an arbitrary wallet TXID.
"""
import asyncio
import json
import re
import secrets
import time

import httpx
from fastapi import HTTPException
from backend import bitcoin_wallet as bitcoin, wallet_rbf
from backend.payment_outcomes import phoenix_onchain_rejected

TTL=300


def fail(code,status=409):
    raise HTTPException(status,{'code':'wallet.bump_'+code})


def init_db(conn):
    conn.execute('''CREATE TABLE IF NOT EXISTS wallet_accelerations (
        token TEXT PRIMARY KEY,request_id TEXT NOT NULL UNIQUE,backend_id TEXT NOT NULL,
        fingerprint TEXT NOT NULL,parent_txid TEXT NOT NULL,status TEXT NOT NULL,
        created_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,data TEXT NOT NULL,
        child_txid TEXT,error TEXT)''')
    conn.execute('''CREATE UNIQUE INDEX IF NOT EXISTS wallet_one_uncertain_bump
        ON wallet_accelerations(backend_id) WHERE status IN ('sending','unknown')''')


class Accelerations:
    def __init__(self,service):
        self.service=service
        self.db=service.owner._db_conn
        self.replacements=wallet_rbf.Replacements(self)

    def read(self,token):
        with self.db() as conn:
            row=conn.execute('SELECT * FROM wallet_accelerations WHERE token=?',(token,)).fetchone()
        if not row: fail('missing',404)
        result=dict(row);result['data']=json.loads(result['data']);return result

    def update(self,token,**changes):
        if not set(changes)<={'status','child_txid','error','data'}:raise ValueError('Invalid update')
        if 'data' in changes:changes['data']=json.dumps(changes['data'])
        with self.db() as conn:
            conn.execute('UPDATE wallet_accelerations SET '+','.join(key+'=?' for key in changes)+' WHERE token=?',(*changes.values(),token))

    def public(self,row):
        return {key:row.get(key) for key in ('token','backend_id','parent_txid','status','created_at','expires_at','child_txid','error')}|{
            key:value for key,value in row['data'].items() if not key.startswith('_')}

    def assert_certain(self,backend_id):
        with self.db() as conn:
            uncertain=conn.execute("SELECT 1 FROM wallet_accelerations WHERE backend_id=? AND status IN ('sending','unknown')",(backend_id,)).fetchone()
        if uncertain: fail('uncertain')

    @staticmethod
    def version(ctx):
        parsed=re.match(r'v?(\d+)\.(\d+)\.(\d+)',ctx['version'])
        if not parsed or tuple(map(int,parsed.groups()))<((0,9,0) if ctx['client'] else (0,18,0)):
            fail('unsupported',400)

    async def sweeps(self):
        from backend.wallet import outpoint
        result=await self.service.lnd('GET','/v2/wallet/sweeps/pending')
        found={}
        for row in result.get('pending_sweeps',[]):
            try:
                point=outpoint(row['outpoint']);amount=int(row['amount_sat'])
                rate=max(int(row.get('sat_per_vbyte') or 0),int(row.get('requested_sat_per_vbyte') or 0))
                if 0<amount<=bitcoin.MAX_MONEY:found[point]={'outpoint':point,'amount_sat':amount,'method':'rbf','current_rate':rate}
            except (ValueError,KeyError,TypeError):continue
        return found

    async def options(self,backend_id,txid):
        ctx=await self.service.context(backend_id, active=False)
        self.version(ctx)
        history=await self.service.activity(backend_id,limit=None,refresh=True,focus_txid=txid)
        item=next((row for row in history['items'] if row['txid']==txid),None)
        if item and item.get('status_stale'):
            fail('status_unavailable')
        if not item or item['status'] not in {'pending','broadcast'}:
            fail('not_pending')
        result={'backend_id':backend_id,'network':ctx['network'],'parent_txid':txid,
                'original_fee_sat':item.get('fee_sat'),'fee_estimate_available':False}
        if ctx['client']:
            if item.get('kind')!='splice_out':fail('not_available')
            channel=next((row for row in ctx['info'].get('channels',[]) if row.get('state')=='Normal'),None)
            if not channel or channel.get('fundingTxId')!=txid:fail('channel_scope')
            channel_id=channel.get('channelId')
            if not isinstance(channel_id,str) or not re.fullmatch('[a-fA-F0-9]{64}',channel_id):fail('not_available')
            return ctx,result|{'method':'cpfp','scope':'channel','channel_id':channel_id,'outputs':[], 'budget_supported':False}
        if item.get('kind')!='onchain':fail('not_available')
        usable=await self.service.utxos(backend_id, active=False)
        pending=await self.sweeps()
        candidates={row['outpoint']:row|{'method':'cpfp','current_rate':0} for row in usable['items']
                    if row['outpoint'].startswith(txid+':') and row['confirmations']==0 and not row['locked']}
        # Registered inputs allow replacing the existing child sweep; the user
        # sees RBF explicitly instead of being promised replacement of any TX.
        candidates.update({point:row for point,row in pending.items() if point.startswith(txid+':')})
        outputs=sorted(candidates.values(),key=lambda row:row['amount_sat'],reverse=True)
        if not outputs:
            return ctx,result|await self.replacements.options(ctx,txid)
        # Native raw transaction, if provided, gives the parent's actual rate.
        raw=await self.service.lnd('GET','/v1/transactions',params={'start_height':0,'end_height':-1})
        parent=next((row for row in raw.get('transactions',[]) if row.get('tx_hash')==txid),None)
        original_rate=None
        if parent and parent.get('raw_tx_hex') and item.get('fee_sat') is not None:
            tx=bitcoin.transaction(bytes.fromhex(parent['raw_tx_hex']))
            if tx['txid']!=txid:fail('not_available')
            # Rates entered here are integer sat/vB. Greater than the floor
            # permits 2 sat/vB for a 1.01 sat/vB parent without requiring 3.
            original_rate=item['fee_sat']//tx['vsize']
        return ctx,result|{'scope':'output','outputs':outputs,'budget_supported':True,'original_rate':original_rate}

    async def prepare(self,payload):
        ctx=await self.service.context(payload.backend_id, active=False)
        with self.db() as conn:
            previous=conn.execute('SELECT token FROM wallet_accelerations WHERE request_id=?',(payload.request_id,)).fetchone()
        if previous:
            row=self.read(previous['token'])
            if row['backend_id']!=payload.backend_id or row['fingerprint']!=ctx['fingerprint']:fail('identity_changed')
            return self.public(row)
        self.assert_certain(payload.backend_id)
        with self.db() as conn:
            uncertain=conn.execute("SELECT 1 FROM wallet_intents WHERE backend_id=? AND status IN ('sending','unknown')",(payload.backend_id,)).fetchone()
        if uncertain:fail('uncertain')
        fresh,options=await self.options(payload.backend_id,payload.txid)
        if ctx['fingerprint']!=fresh['fingerprint']:fail('identity_changed')
        data={key:value for key,value in options.items() if key not in {'outputs','backend_id','parent_txid'}}
        data['fee_rate']=payload.fee_rate
        if ctx['client']:
            if payload.outpoint is not None or payload.budget_sat is not None:fail('not_available',400)
        elif options['scope']=='transaction':
            if payload.outpoint is not None:fail('no_output')
            data.update(await self.replacements.prepare(ctx,payload.txid,payload.fee_rate,payload.budget_sat))
        else:
            chosen=next((row for row in options['outputs'] if row['outpoint']==payload.outpoint),None)
            if not chosen:fail('no_output')
            if payload.budget_sat is None or not 0<payload.budget_sat<chosen['amount_sat']-330:fail('budget_invalid',400)
            minimum=max(chosen['current_rate'],options.get('original_rate') or 0)
            if payload.fee_rate<=minimum:fail('rate',400)
            data.update(outpoint=chosen['outpoint'],method=chosen['method'],budget_sat=payload.budget_sat,
                        output_amount_sat=chosen['amount_sat'],deadline_delta=6)
        try:
            with self.db() as conn:
                latest=conn.execute("SELECT data FROM wallet_accelerations WHERE backend_id=? AND fingerprint=? AND parent_txid=? AND status='submitted' ORDER BY created_at DESC,rowid DESC LIMIT 1",
                    (payload.backend_id,ctx['fingerprint'],payload.txid)).fetchone()
                if latest and json.loads(latest['data'])['fee_rate']>=payload.fee_rate:fail('rate',400)
                token=secrets.token_urlsafe(32);now=int(time.time())
                conn.execute('INSERT INTO wallet_accelerations VALUES (?,?,?,?,?,?,?,?,?,NULL,NULL)',
                    (token,payload.request_id,payload.backend_id,ctx['fingerprint'],payload.txid,'prepared',now,now+TTL,json.dumps(data)))
        except Exception:
            if data.get('scope')=='transaction':await self.replacements.release(data)
            raise
        return self.public(self.read(token))

    async def confirm(self,payload):
        row=self.read(payload.token)
        ctx=await self.service.context(payload.backend_id, active=False)
        if row['backend_id']!=payload.backend_id or row['fingerprint']!=ctx['fingerprint']:fail('identity_changed')
        if row['status']!='prepared':return await self.status(payload.backend_id,payload.token)
        if row['expires_at']<=time.time():
            self.update(payload.token,status='expired')
            if row['data'].get('scope')=='transaction':await self.replacements.release(row['data'])
            fail('expired')
        self.assert_certain(payload.backend_id)
        data=row['data']
        direct=data.get('scope')=='transaction'
        if direct:
            try:await self.replacements.validate(ctx,row['parent_txid'],data)
            except Exception:
                self.update(payload.token,status='failed',error='wallet.bump_rbf_changed')
                await self.replacements.release(data)
                raise
        else:
            fresh,options=await self.options(payload.backend_id,row['parent_txid'])
            if fresh['fingerprint']!=row['fingerprint']:fail('identity_changed')
        if ctx['client']:
            if options['channel_id']!=data['channel_id']:fail('channel_scope')
            if not payload.accept_unknown_fee:fail('accept_fee',400)
        elif not direct:
            match=next((item for item in options['outputs'] if item['outpoint']==data['outpoint']),None)
            if not match or match['method']!=data['method'] or match['amount_sat']!=data['output_amount_sat']:fail('no_output')
            if match['current_rate']>=data['fee_rate']:fail('rate')
        with self.db() as conn:
            uncertain=conn.execute("SELECT 1 FROM wallet_intents WHERE backend_id=? AND status IN ('sending','unknown')",(payload.backend_id,)).fetchone()
            if uncertain:fail('uncertain')
            newer=conn.execute("SELECT data FROM wallet_accelerations WHERE backend_id=? AND fingerprint=? AND parent_txid=? AND status='submitted'",
                (payload.backend_id,ctx['fingerprint'],row['parent_txid'])).fetchall()
            if any(json.loads(other['data'])['fee_rate']>=data['fee_rate'] for other in newer):fail('rate')
            changed=conn.execute("UPDATE wallet_accelerations SET status='sending' WHERE token=? AND status='prepared'",(payload.token,)).rowcount
        if not changed:return await self.status(payload.backend_id,payload.token)
        publishing=False
        try:
            if ctx['client']:
                child=await ctx['client'].bump_fee(data['fee_rate'])
                if not isinstance(child,str) or not re.fullmatch('[a-fA-F0-9]{64}',child.strip()):
                    rejected=phoenix_onchain_rejected(child,acceleration=True)
                    self.update(payload.token,status='failed' if rejected else 'unknown',
                                error='wallet.bump_rejected' if rejected else 'wallet.bump_uncertain')
                else:self.update(payload.token,status='submitted',child_txid=child.strip().lower())
            elif direct:
                raw,txid=await self.replacements.sign(data)
                # Check again after signing, persist the exact replacement
                # before publishing, and never re-publish from status calls.
                await self.replacements.validate(ctx,row['parent_txid'],data)
                data['_raw_tx']=raw
                self.update(payload.token,data=data,child_txid=txid)
                self.service.notifications.inherit(row['parent_txid'],txid,ctx['network'])
                publishing=True
                result=await self.service.lnd('POST','/v2/wallet/tx',{'tx_hex':raw,'label':'BOLT12 Pay RBF '+payload.token[:12]})
                self.update(payload.token,status='unknown' if result.get('publish_error') else 'submitted',
                    error='wallet.bump_uncertain' if result.get('publish_error') else None)
            else:
                from backend.wallet import rpc_outpoint
                await self.service.lnd('POST','/v2/wallet/bumpfee',{'outpoint':rpc_outpoint(data['outpoint']),
                    'sat_per_vbyte':str(data['fee_rate']),'budget':str(data['budget_sat']),
                    'immediate':True,'deadline_delta':data['deadline_delta']})
                self.update(payload.token,status='submitted')
        except asyncio.CancelledError:
            if ctx['client'] or publishing:
                self.update(payload.token,status='unknown',error='wallet.bump_uncertain')
            raise
        except httpx.HTTPStatusError as error:
            # Intermediary 4xx responses do not prove that Phoenixd did not act.
            definitive=not ctx['client'] and not publishing and 400<=error.response.status_code<500
            self.update(payload.token,status='failed' if definitive else 'unknown',
                        error='wallet.bump_rejected' if definitive else 'wallet.bump_uncertain')
            if direct and definitive:await self.replacements.release(data)
        except Exception as error:
            if direct and not publishing:
                code=error.detail.get('code') if isinstance(error,HTTPException) and isinstance(error.detail,dict) else None
                self.update(payload.token,status='failed',error=code or 'wallet.bump_rejected')
                await self.replacements.release(data)
            else:self.update(payload.token,status='unknown',error='wallet.bump_uncertain')
        return self.public(self.read(payload.token))

    async def cancel(self,backend_id,token):
        ctx=await self.service.context(backend_id,active=False)
        row=self.read(token)
        if row['backend_id']!=backend_id or row['fingerprint']!=ctx['fingerprint']:fail('identity_changed')
        if row['status']=='prepared':
            self.update(token,status='cancelled')
            if row['data'].get('scope')=='transaction':await self.replacements.release(row['data'])
        return self.public(self.read(token))

    async def status(self,backend_id,token):
        row=self.read(token);ctx=await self.service.context(backend_id,active=False)
        if row['backend_id']!=backend_id or row['fingerprint']!=ctx['fingerprint']:fail('identity_changed')
        if row['status']=='prepared' and row['expires_at']<=time.time():
            self.update(token,status='expired')
            if row['data'].get('scope')=='transaction':await self.replacements.release(row['data'])
        if row['status'] in {'sending','unknown','submitted'}:
            result=await self.service.activity(backend_id,limit=None,refresh=True,focus_txid=row['parent_txid'])
            parent=next((item for item in result['items'] if item['txid']==row['parent_txid']),None)
            child=next((item for item in result['items'] if item['txid']==row['child_txid']),None)
            if not ctx['client'] and parent and parent['status']=='confirmed' and not parent.get('status_stale'):
                self.update(token,status='confirmed',error=None)
            elif child and child['status']=='confirmed' and not child.get('status_stale'):
                self.update(token,status='confirmed',error=None)
            elif row['data'].get('scope')=='transaction' and child and child['status'] in {'pending','broadcast'}:
                self.update(token,status='submitted',error=None)
            elif not ctx['client'] and row['data'].get('scope')!='transaction' and row['status'] in {'sending','unknown'}:
                pending=await self.sweeps();entry=pending.get(row['data']['outpoint'])
                if entry and entry['current_rate']>=row['data']['fee_rate']:
                    self.update(token,status='submitted',error=None)
        return self.public(self.read(token))

    def canonical_txid(self,txid,network):
        with self.db() as conn:
            rows=conn.execute("SELECT parent_txid,child_txid,data FROM wallet_accelerations WHERE status IN ('submitted','confirmed') AND child_txid IS NOT NULL ORDER BY created_at,rowid").fetchall()
        for row in rows:
            data=json.loads(row['data'])
            if row['parent_txid']==txid and data.get('scope')=='transaction' and data.get('network')==network:txid=row['child_txid']
        return txid

    def annotate(self,ctx,items):
        with self.db() as conn:
            rows=conn.execute('''SELECT * FROM wallet_accelerations WHERE backend_id=? AND fingerprint=?
                AND status IN ('sending','unknown','submitted','confirmed') ORDER BY created_at DESC,rowid DESC LIMIT 1000''',
                (ctx['backend_id'],ctx['fingerprint'])).fetchall()
        confirmed={item['txid'] for item in items if item['status']=='confirmed' and not item.get('status_stale')}
        latest={}
        for row in reversed(rows):
            record=dict(row)
            if ((not ctx['client'] and row['parent_txid'] in confirmed) or row['child_txid'] in confirmed) and row['status']!='confirmed':
                self.update(row['token'],status='confirmed',error=None);record.update(status='confirmed',error=None)
            latest[row['parent_txid']]=self.public(record|{'data':json.loads(row['data'])})
        direct=[row for row in rows if row['child_txid'] and json.loads(row['data']).get('scope')=='transaction']
        children={row['child_txid'] for row in rows if row['child_txid'] and row not in direct}
        for item in items:
            if item['txid'] in latest:item['acceleration']=latest[item['txid']]
            if item['txid'] in children:item['kind']='fee_bump'
        by_id={item['txid']:item for item in items}
        for row in direct:
            child=by_id.get(row['child_txid'])
            if not child or child['status'] not in {'pending','confirmed','broadcast'}:continue
            data=json.loads(row['data']);child['replaces_txid']=row['parent_txid']
            child['recipient_amount_sat']=data['recipient_amount_sat']
            self.service.notifications.inherit(row['parent_txid'],row['child_txid'],ctx['network'])
            if row['status'] in {'sending','unknown'}:self.update(row['token'],status='confirmed' if child['status']=='confirmed' else 'submitted',error=None)
            parent=by_id.get(row['parent_txid'])
            if not parent:
                parent={'txid':row['parent_txid'],'kind':'onchain','direction':'outgoing',
                    'amount_sat':data['recipient_amount_sat']+data['original_fee_sat'],'fee_sat':data['original_fee_sat'],
                    'timestamp':data.get('_original_timestamp',row['created_at']),'confirmations':0,
                    'outputs':[{'address':data['_recipient_address'],'amount_sat':data['recipient_amount_sat'],
                                'is_destination':True,'is_ours':False}],
                    'acceleration':latest.get(row['parent_txid'])}
                items.append(parent)
            if parent.get('status')!='confirmed':parent.update(status='replaced',replaced_by=row['child_txid'])
