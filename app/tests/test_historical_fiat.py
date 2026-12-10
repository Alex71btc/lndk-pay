"""WP1 deterministic exchange fixtures: no network or wallet payments."""
import asyncio
import copy
import csv
import io
import sqlite3
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
from backend import wallet_rates
from backend.wallet_fiat_history import HistoricalRates, LookupBudget, capture_current, store_quote, timestamp

DAY = int(datetime(2026, 12, 10, tzinfo=timezone.utc).timestamp())
NOW = DAY + 12 * 3600


class HistoricalFiatTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = root / 'fiat.db'
        def conn():
            c = sqlite3.connect(self.path)
            c.row_factory = sqlite3.Row
            return c
        self.conn = conn
        with conn() as c:
            wallet_rates.init_db(c)
        self.cache = wallet_rates.RateCache(conn)
        self.history = HistoricalRates(self.cache)
        self.enterContext(patch('backend.wallet_rates.LOCK', asyncio.Lock()))
        self.enterContext(patch('backend.wallet_fiat_history.time.time', return_value=NOW))
        self.fetch = self.enterContext(patch.object(self.cache, 'fetch_provider', AsyncMock(return_value={'error': [], 'result': {'XXBTZEUR': [], 'last': NOW}})))
        self.cg = self.enterContext(patch.object(self.cache, 'fetch', AsyncMock(return_value={'prices': []})))
        self.daily = self.enterContext(patch.object(self.cache, 'prices', AsyncMock(return_value=({}, 'daily_open'))))

    def payment(self, stamp=NOW-125, **changes):
        return {'payment_hash': 'hash', 'backend_id': 'lnd-default', 'direction': 'incoming',
                'status': 'settled', 'amount_sat': 21000, 'created_at': stamp-60, 'settled_at': stamp, **changes}

    def candle(self, opened, close, *, opening='43540.30'):
        return [opened, opening, '99999', '1', close, '0', '1', 2]

    def kraken(self, rows):
        return {'error': [], 'result': {'XXBTZEUR': rows, 'last': NOW}}

    async def annotate(self, items, provider='kraken', fallback=False, **kw):
        return await self.cache.annotate(items, 'eur', provider, fallback=fallback, **kw)

    def sample(self, ref, rate='45761.90', currency='eur', provider='kraken', interval=300, basis='cached_spot'):
        with self.conn() as c:
            return store_quote(c, provider, currency, ref, interval, rate, basis, NOW)

    def spot(self, ref, rate='45761.90', currency='eur', provider='kraken'):
        with self.conn() as c:
            c.execute('INSERT OR REPLACE INTO wallet_provider_rates VALUES (?,?,?,?,?,?)',
                      (provider, currency, 'current', rate, ref, 'spot'))

    async def test_recent_settlement_captures_fresh_cache_and_survives_restart(self):
        self.spot(NOW-180)
        item = self.payment()
        with self.conn() as c:
            capture_current(c, item)
            c.execute("DELETE FROM wallet_provider_rates WHERE day='current'")
        cache = wallet_rates.RateCache(self.conn)
        await cache.annotate([item], 'eur', 'kraken')
        self.assertEqual(item['fiat']['basis'], 'cached_spot')
        self.assertEqual(item['fiat']['reference_at'], NOW-180)
        self.assertEqual(item['fiat']['value'], '9.60999900')
        self.assertEqual(item['fiat']['time_basis'], 'settled')
        self.fetch.assert_not_awaited(); self.daily.assert_not_awaited()

    async def test_five_minute_freshness_boundary_is_explicit(self):
        self.spot(NOW-125-300)
        item=self.payment()
        await self.annotate([item])
        self.assertEqual(item['fiat']['basis'],'cached_spot')

    async def test_csv_keeps_displayed_daily_reference_until_view_upgrades(self):
        self.daily.return_value=({'eur':'43540.30'},'daily_open')
        item=self.payment()
        await self.cache.annotate([item],'eur','kraken',fallback=True)
        self.sample((NOW-125)//60*60,'45761.90',interval=60,basis='minute_close')
        exported=self.history.annotate_cached(self.payment(),'eur')['fiat']
        self.assertEqual(exported['rate'],'43540.30')
        with self.conn() as c:
            self.assertEqual(c.execute('SELECT COUNT(*) FROM wallet_fiat_references').fetchone()[0],1)

    async def test_future_and_stale_spot_quotes_are_never_historical(self):
        for ref in (NOW-124, NOW-600, NOW+1):
            self.spot(ref, '99999')
            item = self.payment()
            await self.annotate([item], budget=0)
            self.assertIsNone(item['fiat']['value'])
        self.fetch.assert_not_awaited(); self.daily.assert_not_awaited()

    async def test_completed_minute_close_tracks_intraday_move_not_day_open(self):
        stamp = NOW-125
        boundary = stamp // 60 * 60
        self.fetch.return_value = self.kraken([
            self.candle(boundary-60, '45761.90'), self.candle(boundary, '99999'),
            self.candle(NOW, '999999')])
        item = self.payment(stamp)
        await self.annotate([item])
        q = item['fiat']
        self.assertEqual((q['rate'], q['basis'], q['reference_at']), ('45761.90', 'minute_close', boundary))
        self.assertEqual(q['value'], '9.60999900')
        self.assertLessEqual(q['reference_at'], stamp)
        self.daily.assert_not_awaited()

    async def test_two_payments_on_same_day_use_different_minutes(self):
        first = NOW-600; second = NOW-120
        self.fetch.return_value = self.kraken([self.candle(first-60, '43000'), self.candle(second-60, '48000')])
        items = [self.payment(first, payment_hash='a'), self.payment(second, payment_hash='b')]
        await self.annotate(items)
        self.assertEqual([x['fiat']['rate'] for x in items], ['43000', '48000'])
        self.assertEqual(self.fetch.await_count, 1)

    async def test_utc_midnight_uses_previous_completed_minute(self):
        self.fetch.return_value = self.kraken([self.candle(DAY-60, '46000'), self.candle(DAY, '99999')])
        item = self.payment(DAY+10)
        await self.annotate([item], provider='coinbase')
        # Coinbase fixture exercises its actual [time,low,high,open,close,volume] schema.
        self.assertIsNone(item['fiat']['value'])
        self.fetch.side_effect = lambda provider, path, params: [[DAY-60, 1, 99999, 43540, 46000, 1], [DAY, 1, 99999, 43540, 99999, 1]]
        with self.conn() as c: c.execute('DELETE FROM wallet_rate_meta')
        await self.annotate([item], provider='coinbase')
        self.assertEqual((item['fiat']['day'], item['fiat']['reference_at'], item['fiat']['rate']), ('2026-12-10', DAY, '46000'))

    async def test_kraken_retention_limit_skips_unavailable_minutes(self):
        stamp = NOW-2*86400+30
        boundary = stamp // 3600 * 3600
        self.fetch.return_value = self.kraken([self.candle(boundary-3600, '45000')])
        item = self.payment(stamp)
        await self.annotate([item])
        self.assertEqual(item['fiat']['basis'], 'hourly_close')
        self.assertEqual(self.fetch.await_args.args[2]['interval'], 60)
        self.assertEqual(self.fetch.await_count, 1)

    async def test_missing_minutes_fall_back_to_completed_hour(self):
        boundary = (NOW-125)//3600*3600
        async def fetch(provider, path, params):
            return self.kraken([] if params['interval'] == 1 else [self.candle(boundary-3600, '45000')])
        self.fetch.side_effect = fetch
        item = self.payment()
        await self.annotate([item])
        self.assertEqual((item['fiat']['basis'], item['fiat']['interval_seconds']), ('hourly_close', 3600))
        self.assertEqual(self.fetch.await_count, 2)

    async def test_lnd_successful_htlc_resolution_takes_precedence_over_creation_time(self):
        self.sample(NOW-150)
        raw={'creation_time_ns':str((NOW-7200)*10**9),'htlcs':[
            {'status':'FAILED','resolve_time_ns':str((NOW-20)*10**9)},
            {'status':'SUCCEEDED','resolve_time_ns':str((NOW-200)*10**9)},
            {'status':'SUCCEEDED','resolve_time_ns':str((NOW-125)*10**9)}]}
        item=self.payment(NOW-7200,direction='outgoing',created_at=NOW-7200,raw_json=raw)
        await self.annotate([item])
        self.assertEqual(item['fiat']['transaction_at'],NOW-125)
        self.assertEqual(item['fiat']['time_basis'],'settled')
        self.assertEqual(item['settled_at'],NOW-7200,'historical display does not rewrite payment records')
        self.assertEqual(item['raw_json'],raw)

    async def test_legacy_lnd_creation_fallback_is_not_labelled_as_settlement(self):
        self.sample(NOW-150)
        item=self.payment(direction='outgoing',created_at=NOW-125,
            raw_json={'creation_time_ns':str((NOW-125)*10**9)})
        await self.annotate([item])
        self.assertEqual(item['fiat']['time_basis'],'created')

    async def test_saved_day_reference_upgrades_once_and_keeps_original_provenance(self):
        self.daily.return_value=({'eur':'43540.30'},'daily_open')
        item=self.payment()
        await self.annotate([item])
        self.assertEqual(item['fiat']['accuracy'],'day')
        self.sample((NOW-125)//60*60,'45761.90',interval=60,basis='minute_close')
        await self.annotate([item])
        self.assertEqual(item['fiat']['basis'],'minute_close')
        self.assertEqual(item['fiat']['upgraded_from']['rate'],'43540.30')
        before=self.fetch.await_count
        await self.annotate([item])
        self.assertEqual(self.fetch.await_count,before)

    async def test_daily_fallback_is_explicit_when_intraday_is_missing(self):
        self.daily.return_value = ({'eur':'43540.30'}, 'daily_open')
        item = self.payment()
        await self.annotate([item])
        self.assertEqual((item['fiat']['accuracy'], item['fiat']['basis']), ('day', 'daily_open'))
        self.assertEqual(item['fiat']['reference_at'], DAY)
        self.assertEqual(item['fiat']['value'], '9.14346300')

    async def test_no_reliable_data_preserves_sats_without_current_substitute(self):
        item = self.payment()
        await self.annotate([item])
        self.assertEqual(item['amount_sat'], 21000)
        self.assertIsNone(item['fiat']['value'])
        self.assertNotIn('rate', item['fiat'])

    async def test_legacy_migration_is_idempotent_and_upgrade_retains_old_reference(self):
        with self.conn() as c:
            c.execute("INSERT INTO wallet_rates VALUES ('eur','2026-12-10','43540.30',?)", (NOW-3600,))
            wallet_rates.init_db(c); wallet_rates.init_db(c)
        boundary = (NOW-125)//60*60
        self.fetch.return_value = self.kraken([self.candle(boundary-60, '45761.90')])
        item = self.payment()
        await self.annotate([item], provider='auto', fallback=True)
        self.assertEqual(item['fiat']['upgraded_from']['rate'], '43540.30')
        self.assertEqual(item['fiat']['upgraded_from']['provider'], 'coingecko')
        with self.conn() as c:
            self.assertEqual(c.execute("SELECT rate FROM wallet_rates WHERE day='2026-12-10'").fetchone()[0], '43540.30')
            self.assertEqual(c.execute('SELECT COUNT(*) FROM wallet_fiat_references').fetchone()[0], 1)

    async def test_pinned_precise_reference_is_immutable_across_views_and_restart(self):
        self.sample(NOW-150)
        item = self.payment()
        await self.annotate([item])
        original = copy.deepcopy(item['fiat'])
        self.sample(NOW-130, '99999')
        await wallet_rates.RateCache(self.conn).annotate([item], 'eur', 'kraken')
        self.assertEqual(item['fiat'], original)
        self.fetch.assert_not_awaited()

    async def test_currencies_use_independent_historical_btc_rates(self):
        for code, rate in [('eur','45761.90'), ('usd','49904.76'), ('dkk','341000')]:
            self.sample(NOW-150, rate, currency=code)
        item = self.payment()
        values = []
        for code in ('eur','usd','dkk','eur'):
            await self.cache.annotate([item], code, 'kraken')
            values.append((item['fiat']['currency'], item['fiat']['rate']))
        self.assertEqual(values, [('EUR','45761.90'), ('USD','49904.76'), ('DKK','341000'), ('EUR','45761.90')])
        self.fetch.assert_not_awaited(); self.cg.assert_not_awaited()

    async def test_coingecko_historical_dkk_sample_never_uses_future_point(self):
        self.cg.return_value = {'prices': [[(NOW-150)*1000, 341000], [(NOW-100)*1000, 999999]]}
        item = self.payment()
        await self.cache.annotate([item], 'dkk', 'coingecko')
        self.assertEqual((item['fiat']['rate'], item['fiat']['basis']), ('341000', 'hourly_sample'))
        path, params = self.cg.await_args.args
        self.assertEqual(path, 'coins/bitcoin/market_chart/range')
        self.assertEqual(set(params), {'vs_currency','from','to'})

    async def test_coingecko_demo_outside_retention_has_no_intraday_request(self):
        item = self.payment(NOW-366*86400)
        await self.annotate([item], provider='coingecko')
        self.cg.assert_not_awaited()
        self.daily.assert_awaited_once()

    async def test_onchain_pending_confirmed_and_unknown_time_keep_semantics(self):
        self.sample(NOW-150)
        items = [{'txid': 'a'*64, 'backend_id':'phoenixd-test','timestamp':NOW-125,'status':status,
                  'amount_sat':21000,'timestamp_source':'observed'} for status in ('pending','confirmed','conflicted')]
        items.append({'txid':'b'*64,'timestamp':None,'status':'confirmed','amount_sat':21000})
        await self.cache.annotate(items, 'eur', 'kraken', onchain=True)
        self.assertEqual(items[0]['fiat']['value'], items[1]['fiat']['value'])
        self.assertEqual(items[0]['fiat']['time_basis'], 'observed')
        self.assertIsNone(items[2]['fiat']['value']); self.assertIsNone(items[3]['fiat']['value'])
        self.assertIsNone(items[3]['timestamp'])

    async def test_backend_identity_and_direction_do_not_share_pins(self):
        self.sample(NOW-150)
        items = [self.payment(backend_id=backend, direction=direction) for backend in ('lnd-default','phoenixd-test') for direction in ('incoming','outgoing')]
        await self.annotate(items)
        with self.conn() as c:
            self.assertEqual(c.execute('SELECT COUNT(*) FROM wallet_fiat_references').fetchone()[0], 4)
            self.assertEqual(c.execute('SELECT COUNT(*) FROM wallet_historical_quotes').fetchone()[0], 1)

    async def test_unpublished_reference_migration_preserves_valuation(self):
        self.sample(NOW-150)
        item = self.payment()
        await self.annotate([item])
        original = dict(item['fiat'])
        with self.conn() as c:
            c.execute('ALTER TABLE wallet_fiat_references DROP COLUMN backend_id')
            wallet_rates.init_db(c)
            wallet_rates.init_db(c)
            self.assertIsNone(c.execute(
                'SELECT backend_id FROM wallet_fiat_references').fetchone()[0])
        await self.annotate([item])
        self.assertEqual(item['fiat'], original)
        with self.conn() as c:
            self.assertEqual(c.execute(
                'SELECT backend_id FROM wallet_fiat_references'
            ).fetchone()[0], 'lnd-default')

    async def test_dense_history_shares_one_window_and_quotes(self):
        stamp = NOW-125; boundary = stamp//60*60
        self.fetch.return_value = self.kraken([self.candle(boundary-60,'46000')])
        items = [self.payment(payment_hash=f'hash-{i}') for i in range(200)]
        await self.annotate(items)
        self.assertEqual(self.fetch.await_count, 1)
        self.assertTrue(all(i['fiat']['value']=='9.66000000' for i in items))
        with self.conn() as c: self.assertEqual(c.execute('SELECT COUNT(*) FROM wallet_historical_quotes').fetchone()[0], 1)

    async def test_sparse_history_total_network_budget_includes_all_fallbacks(self):
        self.fetch.return_value = []
        items = [self.payment(NOW-i*86400, payment_hash=str(i)) for i in range(1,80)]
        await self.annotate(items, provider='auto', fallback=True)
        self.assertLessEqual(self.fetch.await_count+self.cg.await_count+self.daily.await_count, 4)
        self.assertTrue(any(i['fiat']['pending'] for i in items))

    async def test_same_window_coalesces_concurrent_history_requests(self):
        boundary = (NOW-125)//60*60
        async def fetch(*args):
            await asyncio.sleep(.01)
            return self.kraken([self.candle(boundary-60, '46000')])
        self.fetch.side_effect = fetch
        await asyncio.gather(*(self.annotate([self.payment(payment_hash=str(i))]) for i in range(10)))
        self.assertEqual(self.fetch.await_count, 1)

    async def test_rate_limit_has_shared_cooldown_and_negative_window_cache(self):
        self.fetch.side_effect = httpx.HTTPStatusError('limit', request=httpx.Request('GET','https://api.kraken.com/0/public/OHLC'), response=httpx.Response(429))
        await self.annotate([self.payment()])
        await self.annotate([self.payment(NOW-7200, payment_hash='other')])
        self.assertEqual(self.fetch.await_count, 1)
        self.daily.assert_not_awaited()

    async def test_deadline_and_offline_do_not_hold_history_open(self):
        async def slow(*args): await asyncio.sleep(.2)
        self.fetch.side_effect = slow
        budget = LookupBudget(4, seconds=.015)
        item = self.payment()
        await asyncio.wait_for(self.cache.annotate([item], 'eur', 'kraken', budget=budget), .15)
        self.assertIsNone(item['fiat']['value']); self.assertTrue(item['fiat']['pending'])

    async def test_invalid_fiat_and_failed_or_future_events_do_no_io(self):
        with self.assertRaises(ValueError): await self.cache.annotate([], 'btc', 'kraken')
        items = [self.payment(status='failed'), self.payment(NOW+1), self.payment(settled_at='bad',created_at='bad')]
        await self.annotate(items)
        self.assertTrue(all(i['fiat']['value'] is None for i in items))
        self.fetch.assert_not_awaited(); self.daily.assert_not_awaited()

    async def test_zero_and_negative_onchain_amounts_remain_exact(self):
        self.sample(NOW-150)
        items=[{'txid':str(i),'timestamp':NOW-125,'status':'confirmed','amount_sat':amount} for i,amount in enumerate((0,-21000))]
        await self.cache.annotate(items, 'eur', 'kraken', onchain=True)
        self.assertEqual([i['fiat']['value'] for i in items], ['0E-8','-9.60999900'])

    async def test_unrelated_or_unfinished_kraken_candles_are_rejected(self):
        self.fetch.return_value = self.kraken([self.candle(NOW,'99999'), self.candle(DAY-86400,'99999')])
        item=self.payment()
        await self.annotate([item])
        self.assertIsNone(item['fiat']['value'])

    async def test_invalid_exchange_rates_are_rejected_without_overwriting_legacy(self):
        for rate in ('NaN','Infinity','0','-1','1e100'):
            self.fetch.return_value = self.kraken([self.candle((NOW-125)//60*60-60,rate)])
            with self.conn() as c: c.execute('DELETE FROM wallet_rate_meta')
            item=self.payment()
            await self.annotate([item])
            self.assertIsNone(item['fiat']['value'])
        with self.conn() as c: self.assertEqual(c.execute('SELECT COUNT(*) FROM wallet_historical_quotes').fetchone()[0],0)

    async def test_streaming_export_cached_selection_matches_display_without_io(self):
        self.sample(NOW-150)
        item=self.payment()
        await self.cache.annotate([item], 'eur', 'kraken', fallback=True)
        exported=self.history.annotate_cached(self.payment(), 'eur')['fiat']
        self.assertEqual(exported,item['fiat'])
        self.fetch.assert_not_awaited(); self.daily.assert_not_awaited()

    def test_numeric_timestamp_units_and_offsets(self):
        for raw in (str(DAY),str(DAY*1000),str(DAY*1000000),str(DAY*1000000000),'2026-12-10T01:00:00+01:00'):
            self.assertEqual(timestamp(raw),DAY)
        for raw in ('bad',0,True,None,-1): self.assertIsNone(timestamp(raw))


class HistoricalFiatApiTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        import backend.app as owner
        self.owner = owner
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(owner, 'DB_PATH', root/'history.db'))
        self.enterContext(patch.object(owner, 'APP_DATA_DIR', root))
        self.enterContext(patch.object(owner, 'require_pay_auth'))
        self.enterContext(patch.object(owner, 'load_config', return_value={}))
        self.enterContext(patch('backend.wallet_fiat_history.time.time', return_value=NOW))
        self.enterContext(patch('backend.wallet_rates.LOCK', asyncio.Lock()))
        owner.init_db()
        self.cache=owner.app.state.wallet_service.rates
        self.fetch=self.enterContext(patch.object(self.cache, 'fetch_provider', AsyncMock(side_effect=AssertionError('Unexpected exchange I/O'))))
        self.enterContext(patch.object(self.cache, 'fetch', AsyncMock(side_effect=AssertionError('Unexpected exchange I/O'))))
        with owner._db_conn() as c:
            c.execute("INSERT INTO wallet_provider_rates VALUES ('kraken','eur','current','45761.90',?,'spot')", (NOW-180,))
        self.client=httpx.AsyncClient(transport=httpx.ASGITransport(app=owner.app), base_url='http://testserver')
        self.addAsyncCleanup(self.client.aclose)

    def save(self):
        self.owner.save_tx_history_item({'payment_hash':'test-hash','direction':'incoming','type':'invoice','method':'bolt11',
            'amount_sat':21000,'status':'settled','created_at':str(NOW-500),'settled_at':str(NOW-125)})

    async def test_real_history_write_retains_local_quote_before_cache_changes(self):
        self.save()
        with self.owner._db_conn() as c:
            c.execute("DELETE FROM wallet_provider_rates WHERE day='current'")
            self.assertEqual(c.execute('SELECT COUNT(*) FROM wallet_historical_quotes').fetchone()[0],1)
        response=await self.client.get('/api/wallet/fiat-history?currency=eur&provider=kraken')
        self.assertEqual(response.status_code,200,response.text)
        self.assertEqual(response.json()['items'][0]['fiat']['value'],'9.60999900')
        self.fetch.assert_not_awaited()

    def test_existing_lnd_completion_observer_captures_fiat_without_changing_lifecycle(self):
        self.owner.save_tx_history_item({'payment_hash':'pending-hash','direction':'outgoing','type':'payment',
            'amount_sat':21000,'status':'pending','created_at':str(NOW-500)})
        evidence={'status':'SUCCEEDED','htlcs':[{'status':'SUCCEEDED','resolve_time_ns':str((NOW-125)*10**9)}]}
        self.assertEqual(self.owner._finish_lnd_submission('pending-hash','settled',evidence),1)
        self.assertEqual(self.owner._finish_lnd_submission('pending-hash','settled',evidence),0)
        with self.owner._db_conn() as c:
            self.assertEqual(c.execute('SELECT COUNT(*) FROM wallet_historical_quotes').fetchone()[0],1)
            row=c.execute("SELECT status,settled_at,raw_json FROM tx_history WHERE payment_hash='pending-hash'").fetchone()
        self.assertEqual(row['status'],'settled')
        self.assertEqual(row['settled_at'],str(NOW))

    async def test_lightning_csv_matches_history_provenance_and_keeps_legacy_schema(self):
        self.save()
        shown=(await self.client.get('/api/wallet/fiat-history?currency=eur&provider=kraken')).json()['items'][0]['fiat']
        result=await self.client.get('/api/tx-history/export.csv?currency=eur&provider=kraken')
        self.assertEqual(result.status_code,200,result.text)
        rows=list(csv.DictReader(io.StringIO(result.content.decode('utf-8-sig'))))
        self.assertEqual(rows[0]['fiat_historical_value'],shown['value'])
        self.assertEqual(rows[0]['fiat_historical_rate'],shown['rate'])
        self.assertEqual(rows[0]['fiat_reference_at_utc'],datetime.fromtimestamp(NOW-180,timezone.utc).isoformat())
        self.assertEqual(rows[0]['fiat_interval_seconds'],'300')
        self.assertEqual(rows[0]['fiat_currency'],'EUR')
        legacy=await self.client.get('/api/tx-history/export.csv')
        self.assertNotIn('fiat_currency',legacy.text.splitlines()[0])
        self.assertEqual((await self.client.get('/api/tx-history/export.csv?currency=btc')).status_code,400)
        self.fetch.assert_not_awaited()

    async def test_onchain_csv_matches_selected_backend_reference(self):
        item={'txid':'a'*64,'timestamp':NOW-125,'timestamp_source':'observed','status':'confirmed','direction':'outgoing','amount_sat':21000}
        activity=self.enterContext(patch.object(self.owner.app.state.wallet_service,'activity',AsyncMock(return_value={
            'backend_id':'phoenixd-test','network':'mainnet','items':[item]})))
        self.enterContext(patch.object(self.owner.lightning_backends,'bound'))
        shown=await self.client.get('/api/wallet/activity/fiat-history?backend_id=phoenixd-test&txid='+item['txid'])
        self.assertEqual(shown.status_code,200,shown.text)
        quote=shown.json()['items'][0]['fiat']
        result=await self.client.get('/api/wallet/activity/export.csv?backend_id=phoenixd-test')
        self.assertEqual(result.status_code,200,result.text)
        row=list(csv.DictReader(io.StringIO(result.content.decode('utf-8-sig'))))[0]
        self.assertEqual(row['fiat_historical_value'],quote['value'])
        self.assertEqual(row['fiat_interval_seconds'],'300')
        self.assertEqual(row['fiat_time_basis'],'observed')
        self.assertEqual(row['backend_id'],'phoenixd-test')

    def test_onchain_first_seen_time_is_preserved_through_confirmation(self):
        service=self.owner.app.state.wallet_service
        ctx={'backend_id':'lnd-default','fingerprint':'test-wallet','network':'mainnet'}
        first={'txid':'a'*64,'timestamp':NOW-125,'status':'pending','amount_sat':21000}
        service.stabilize_activity_times(ctx,[first])
        confirmed={**first,'timestamp':NOW-30,'status':'confirmed'}
        service.stabilize_activity_times(ctx,[confirmed])
        self.assertEqual(confirmed['timestamp'],NOW-125)
        self.assertEqual(confirmed['timestamp_source'],'observed')
        imported={'txid':'b'*64,'timestamp':NOW-50000,'status':'confirmed','amount_sat':21000}
        service.stabilize_activity_times(ctx,[imported])
        self.assertEqual(imported['timestamp_source'],'backend')
        unknown={'txid':'c'*64,'timestamp':None,'status':'confirmed','amount_sat':21000}
        service.stabilize_activity_times(ctx,[unknown])
        self.assertIsNone(unknown['timestamp'])


if __name__ == "__main__":
    unittest.main()
