"""Replace an app-created LND payment without change using native PSBT funding.

The original inputs and recipient are immutable. WalletKit's coin_select adds
confirmed fee inputs and change; only explicit confirmation signs and publishes.
No transaction is removed from the wallet to make its spent inputs available.
"""
import base64
import json
import secrets
import time

from backend import bitcoin_wallet as bitcoin


class Replacements:
    def __init__(self,accelerations):
        self.accelerations=accelerations
        self.service=accelerations.service
        self.db=accelerations.db

    @staticmethod
    def fail(code,status=409):
        from backend.wallet_acceleration import fail
        fail(code,status)

    async def source(self,ctx,txid):
        with self.db() as conn:
            row=conn.execute('''SELECT * FROM wallet_intents WHERE backend_id=?
                AND fingerprint=? AND txid=? AND status IN ('broadcast','sending','unknown')''',
                (ctx['backend_id'],ctx['fingerprint'],txid)).fetchone()
        if not row:self.fail('rbf_source')
        data=json.loads(row['data'])
        try:
            original=bitcoin.transaction(base64.b64decode(data['raw_tx'],validate=True))
            unsigned=bitcoin.psbt(data['psbt'])
            recipient={'amount_sat':data['amount_sat'],'script':data['script']}
            if (original['txid']!=txid or original['outputs']!=[recipient] or
                unsigned['outputs']!=original['outputs'] or
                self.shape(unsigned)!=self.shape(original)):
                self.fail('rbf_source')
        except (KeyError,ValueError,TypeError):self.fail('rbf_source')
        native=await self.service.lnd('GET','/v1/transactions',params={'start_height':0,'end_height':-1})
        parent=next((item for item in native.get('transactions',[]) if item.get('tx_hash')==txid),None)
        if not parent or int(parent.get('num_confirmations',-1))!=0:self.fail('not_pending')
        if parent.get('raw_tx_hex') and bitcoin.transaction(bytes.fromhex(parent['raw_tx_hex']))['txid']!=txid:
            self.fail('rbf_source')
        if int(parent.get('total_fees',-1))!=unsigned['fee_sat']:self.fail('rbf_source')
        # Refuse replacing a transaction with a known wallet descendant or
        # competing spend. Their fees/outputs were not part of this review.
        own_inputs={item['outpoint'] for item in original['inputs']}
        for item in native.get('transactions',[]):
            if item.get('tx_hash')==txid or int(item.get('num_confirmations',-1))<0 or not item.get('raw_tx_hex'):continue
            tx=bitcoin.transaction(bytes.fromhex(item['raw_tx_hex']))
            if any(inp['outpoint'].startswith(txid+':') or inp['outpoint'] in own_inputs for inp in tx['inputs']):
                self.fail('rbf_descendants')
        return dict(row),data,original,unsigned

    @staticmethod
    def shape(tx):
        return (tx['version'],tx['locktime'],[(item['outpoint'],item['sequence']) for item in tx['inputs']])

    async def options(self,ctx,txid):
        _,data,original,unsigned=await self.source(ctx,txid)
        available=await self.service.utxos(ctx['backend_id'], active=False)
        if not any(item['confirmations']>0 and not item['locked'] for item in available['items']):
            self.fail('no_fee_utxo')
        return {'scope':'transaction','method':'rbf','outputs':[],'budget_supported':True,
                'original_rate':unsigned['fee_sat']//original['vsize'],
                'original_fee_sat':unsigned['fee_sat'],'recipient_amount_sat':data['amount_sat']}

    async def prepare(self,ctx,txid,fee_rate,budget):
        row,source,original,previous=await self.source(ctx,txid)
        available=await self.service.utxos(ctx['backend_id'], active=False)
        usable={item['outpoint']:item for item in available['items'] if item['confirmations']>0 and not item['locked']}
        if not usable:self.fail('no_fee_utxo')
        if budget is None or budget<=0:self.fail('budget_invalid',400)
        if fee_rate<=previous['fee_sat']//original['vsize']:self.fail('rate',400)
        lock_id=base64.b64encode(secrets.token_bytes(32)).decode()
        leases=[]
        try:
            funded=await self.service.lnd('POST','/v2/wallet/psbt/fund',{
                'coin_select':{'psbt':source['psbt'],'add':True},
                'sat_per_vbyte':str(fee_rate),'min_confs':1,'spend_unconfirmed':False,
                'custom_lock_id':lock_id,'lock_expiration_seconds':'360'})
            leases=funded.get('locked_utxos',[])
            tx=bitcoin.psbt(funded['funded_psbt'])
            count=len(previous['inputs'])
            original_points=[item['outpoint'] for item in previous['inputs']]
            points=[item['outpoint'] for item in tx['inputs']]
            added=points[count:]
            change=int(funded.get('change_output_index',-1))
            from backend.wallet import outpoint
            locked={outpoint(item['outpoint']):item for item in leases}
            if (points[:count]!=original_points or len(points)!=len(set(points)) or not added or
                not set(added)<=usable.keys() or set(locked)!=set(added) or
                any(item['id']!=lock_id for item in leases) or
                self.shape({**tx,'inputs':tx['inputs'][:count]})!=self.shape(previous) or
                tx['input_values'][:count]!=previous['input_values'] or
                tx['input_values'][count:]!=[usable[point]['amount_sat'] for point in added] or
                change!=len(original['outputs']) or len(tx['outputs'])!=len(original['outputs'])+1 or
                tx['outputs'][:change]!=original['outputs']):
                self.fail('rbf_invalid',502)
            returned=tx['outputs'][change]
            if returned['amount_sat']<bitcoin.dust_limit(returned['script']):self.fail('rbf_invalid',502)
            extra=tx['fee_sat']-previous['fee_sat']
            if extra<=0 or extra>budget:self.fail('budget_invalid',400)
            # Exact signed size is checked before publication as well. This
            # lower bound already rejects obviously insufficient relay fees.
            if extra<tx['vsize'] or tx['fee_sat']<fee_rate*tx['vsize']:self.fail('rate',400)
            return {'scope':'transaction','method':'rbf','fee_estimate_available':True,
                'fee_rate':fee_rate,'budget_sat':budget,'original_fee_sat':previous['fee_sat'],
                'fee_sat':tx['fee_sat'],'additional_fee_sat':extra,
                'recipient_amount_sat':source['amount_sat'],'added_inputs':added,
                'change_sat':returned['amount_sat'],
                '_psbt':funded['funded_psbt'],'_leases':leases,'_lock_id':lock_id,
                '_unsigned':tx,'_original_raw':source['raw_tx'],
                '_original_timestamp':row['created_at'],'_recipient_address':source['address']}
        except Exception:
            if leases:await self.service.release({'leases':leases})
            else:
                # Funding can succeed but its response can be lost. Only
                # release this request's leases; native expiry is the fallback.
                try:
                    current=await self.service.lnd('POST','/v2/wallet/utxos/leases',{})
                    await self.service.release({'leases':[item for item in current.get('locked_utxos',[]) if item['id']==lock_id]})
                except Exception:pass
            raise

    async def validate(self,ctx,txid,data):
        _,source,_,_=await self.source(ctx,txid)
        if source['raw_tx']!=data['_original_raw']:self.fail('rbf_source')
        from backend.wallet import outpoint
        raw=await self.service.lnd('POST','/v2/wallet/utxos/leases',{})
        locked={outpoint(item['outpoint']):item for item in raw.get('locked_utxos',[])}
        for lease in data['_leases']:
            match=locked.get(outpoint(lease['outpoint']))
            if not match or match['id']!=data['_lock_id'] or int(match['expiration'])<=time.time():
                self.fail('no_fee_utxo')

    async def sign(self,data):
        signed=await self.service.lnd('POST','/v2/wallet/psbt/finalize',{'funded_psbt':data['_psbt']})
        tx=bitcoin.transaction(base64.b64decode(signed['raw_final_tx'],validate=True))
        unsigned=data['_unsigned']
        if tx['outputs']!=unsigned['outputs'] or self.shape(tx)!=self.shape(unsigned):self.fail('rbf_invalid',502)
        # Preserve the exact reviewed absolute fee, minimum target rate and a
        # conservative 1 sat/vB incremental relay allowance for replacement.
        if data['fee_sat']<data['fee_rate']*tx['vsize'] or data['additional_fee_sat']<tx['vsize']:
            self.fail('rate',400)
        return signed['raw_final_tx'],tx['txid']

    async def release(self,data):
        await self.service.release({'leases':data.get('_leases',[])})
