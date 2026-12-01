"""Server-side BTC/fiat quotes. Missing history never falls back to today's price."""
import asyncio
import json
import os
import time
from datetime import date, datetime, timezone, timedelta
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP

import httpx

# ISO fiat codes only: CoinGecko also returns crypto, metals and units.
FIAT = set('aed ars aud bdt bhd bmd brl cad chf clp cny czk dkk eur gbp gel hkd huf idr ils inr jpy krw kwd lkr mmk mxn myr ngn nok nzd php pkr pln rub sar sek sgd thb try twd uah usd vef ves vnd zar'.split())
LOCK = asyncio.Lock()
PROVIDERS = {'kraken': 'Kraken', 'coinbase': 'Coinbase', 'coingecko': 'CoinGecko'}


class ProviderUnavailable(ValueError):
    """A provider-wide temporary failure, rather than an unsupported market."""


def provider_order(preferred, fallback):
    if preferred not in {*PROVIDERS, 'auto'}:
        raise ValueError('Unsupported rate provider')
    order = list(PROVIDERS)
    if preferred != 'auto':
        order.remove(preferred)
        order.insert(0, preferred)
    return order if fallback or preferred == 'auto' else order[:1]


def init_db(conn):
    conn.execute('''CREATE TABLE IF NOT EXISTS wallet_rates (
        currency TEXT NOT NULL, day TEXT NOT NULL, rate TEXT, fetched_at INTEGER NOT NULL,
        PRIMARY KEY(currency, day))''')
    conn.execute('''CREATE TABLE IF NOT EXISTS wallet_rate_meta (
        name TEXT PRIMARY KEY, value TEXT NOT NULL, fetched_at INTEGER NOT NULL)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS wallet_provider_rates (
        provider TEXT NOT NULL, currency TEXT NOT NULL, day TEXT NOT NULL,
        rate TEXT, fetched_at INTEGER NOT NULL, basis TEXT NOT NULL,
        PRIMARY KEY(provider, currency, day))''')
    # Attribute old quotes to their actual source; never relabel them as Kraken.
    conn.execute('''INSERT OR IGNORE INTO wallet_provider_rates
        SELECT 'coingecko',currency,day,rate,fetched_at,
        CASE WHEN day='current' THEN 'spot' ELSE 'daily_snapshot' END FROM wallet_rates''')


def utc_day(value):
    if not value:
        return None
    try:
        raw = str(value)
        if raw.replace('.', '', 1).isdigit():
            seconds = Decimal(raw)
            for threshold, divisor in ((10**17, 10**9), (10**14, 10**6), (10**11, 10**3)):
                if seconds >= threshold:
                    seconds /= divisor
                    break
            moment = datetime.fromtimestamp(float(seconds), timezone.utc)
        else:
            moment = datetime.fromisoformat(raw)
            moment = moment.replace(tzinfo=timezone.utc) if moment.tzinfo is None else moment.astimezone(timezone.utc)
        return moment.date().isoformat()
    except (ValueError, InvalidOperation, OverflowError, OSError):
        return None


class RateCache:
    def __init__(self, db_conn):
        self.db_conn = db_conn

    async def fetch(self, path, params=None):
        key = os.environ.get('COINGECKO_API_KEY', '').strip()
        headers = {'x-cg-demo-api-key': key} if key else {}
        async with httpx.AsyncClient(timeout=6, trust_env=False, follow_redirects=False) as client:
            response = await client.get('https://api.coingecko.com/api/v3/' + path, params=params, headers=headers)
            response.raise_for_status()
            return response.json()

    async def fetch_provider(self, provider, path, params=None):
        if provider == 'coingecko':
            return await self.fetch(path, params)
        root = {'kraken': 'https://api.kraken.com/0/public/',
                'coinbase': 'https://api.exchange.coinbase.com/'}[provider]
        async with httpx.AsyncClient(timeout=5, trust_env=False, follow_redirects=False) as client:
            response = await client.get(root + path, params=params)
            response.raise_for_status()
            return response.json()

    async def prices(self, provider, currency, day):
        """Return prices with provenance. Candle opens are fixed daily references."""
        if provider == 'coingecko':
            if day == 'current':
                raw = await self.fetch('simple/price', {'ids': 'bitcoin', 'vs_currencies': currency})
                return raw['bitcoin'], 'spot'
            raw = await self.fetch('coins/bitcoin/history', {
                'date': date.fromisoformat(day).strftime('%d-%m-%Y'), 'localization': 'false'})
            return raw.get('market_data', {}).get('current_price', {}), 'daily_snapshot'
        if day == 'current':
            if provider == 'kraken':
                raw = await self.fetch_provider(provider, 'Ticker', {'pair': 'XBT' + currency.upper()})
                if raw.get('error'):
                    if any('rate limit' in str(e).lower() or 'service' in str(e).lower() for e in raw['error']):
                        raise ProviderUnavailable('Kraken temporarily unavailable')
                    raise ValueError('Kraken market unavailable')
                entries = list(raw['result'].values())
                if len(entries) != 1:
                    raise ValueError('Ambiguous market response')
                return {currency: entries[0]['c'][0]}, 'spot'
            raw = await self.fetch_provider(provider, f'products/BTC-{currency.upper()}/ticker')
            return {currency: raw['price']}, 'spot'
        start = datetime.combine(date.fromisoformat(day), datetime.min.time(), tzinfo=timezone.utc)
        stamp = int(start.timestamp())
        if provider == 'kraken':
            raw = await self.fetch_provider(provider, 'OHLC', {
                'pair': 'XBT' + currency.upper(), 'interval': 1440, 'since': stamp})
            if raw.get('error'):
                if any('rate limit' in str(e).lower() or 'service' in str(e).lower() for e in raw['error']):
                    raise ProviderUnavailable('Kraken temporarily unavailable')
                raise ValueError('Kraken history unavailable')
            series = [v for k, v in raw['result'].items() if k != 'last']
            if len(series) != 1:
                raise ValueError('Ambiguous history response')
            # Kraken returns recent candles even when since predates its window.
            candle = next((v for v in series[0] if int(v[0]) == stamp), None)
            return ({currency: candle[1]} if candle else {}), 'daily_open'
        end = start + timedelta(days=1)
        raw = await self.fetch_provider(provider, f'products/BTC-{currency.upper()}/candles', {
            'granularity': 86400, 'start': start.isoformat(), 'end': end.isoformat()})
        if not isinstance(raw, list):
            raise ValueError('Invalid Coinbase candle response')
        candle = next((v for v in raw if int(v[0]) == stamp), None)
        return ({currency: candle[3]} if candle else {}), 'daily_open'

    async def currencies(self):
        with self.db_conn() as conn:
            row = conn.execute("SELECT * FROM wallet_rate_meta WHERE name='currencies'").fetchone()
        if row and time.time() - row['fetched_at'] < 86400:
            return json.loads(row['value'])
        try:
            raw = await self.fetch('simple/supported_vs_currencies')
            currencies = sorted(FIAT.intersection(raw))
            if not {'eur', 'usd'} <= set(currencies):
                raise ValueError('Invalid currency response')
            with self.db_conn() as conn:
                conn.execute('INSERT OR REPLACE INTO wallet_rate_meta VALUES (?,?,?)',
                             ('currencies', json.dumps(currencies), int(time.time())))
            return currencies
        except (httpx.HTTPError, ValueError, TypeError):
            # Keep the selector usable offline. Actual quotes remain unavailable.
            return json.loads(row['value']) if row else ['eur', 'usd']

    async def get(self, currency, day='current', provider='coingecko', *, fallback=False):
        currency = currency.lower()
        if currency not in FIAT:
            raise ValueError('Unsupported fiat currency')
        order = provider_order(provider, fallback)
        if day != 'current':
            parsed = date.fromisoformat(day)
            if parsed > datetime.now(timezone.utc).date():
                return None
        for source in order:
            result = await self.get_from(source, currency, day)
            if result:
                return {**result, 'requested_provider': provider, 'fallback': source != order[0]}
        return None

    async def get_from(self, provider, currency, day):
        async with LOCK:
            with self.db_conn() as conn:
                row = conn.execute('SELECT * FROM wallet_provider_rates WHERE provider=? AND currency=? AND day=?', (provider, currency, day)).fetchone()
                cooldown = conn.execute('SELECT * FROM wallet_rate_meta WHERE name=?', ('retry_after:' + provider,)).fetchone()
            ttl = 300 if day == 'current' else (3600 if day == utc_day(time.time()) else 86400 * 365)
            if row and time.time() - row['fetched_at'] < (ttl if row['rate'] else 60 if day == 'current' else 3600):
                return self.public(row)
            if cooldown and int(cooldown['value']) > time.time():
                return None
            try:
                prices, basis = await self.prices(provider, currency, day)
                now = int(time.time())
                # Historical responses contain all currencies: store them together.
                values = []
                for code in FIAT.intersection(prices):
                    rate = Decimal(str(prices[code]))
                    if rate.is_finite() and rate > 0:
                        values.append((provider, code, day, str(rate), now, basis))
                if currency not in {v[1] for v in values}:
                    values.append((provider, currency, day, None, now, basis))
                with self.db_conn() as conn:
                    conn.executemany('INSERT OR REPLACE INTO wallet_provider_rates VALUES (?,?,?,?,?,?)', values)
                    row = conn.execute('SELECT * FROM wallet_provider_rates WHERE provider=? AND currency=? AND day=?', (provider, currency, day)).fetchone()
                return self.public(row)
            except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError, InvalidOperation) as exc:
                with self.db_conn() as conn:
                    conn.execute('INSERT OR REPLACE INTO wallet_provider_rates VALUES (?,?,?,NULL,?,?)', (provider, currency, day, int(time.time()), 'unavailable'))
                    transient = isinstance(exc, (httpx.HTTPError, ProviderUnavailable))
                    if isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code in (400, 404):
                        transient = False
                    if transient:
                        conn.execute('INSERT OR REPLACE INTO wallet_rate_meta VALUES (?,?,?)',
                                     ('retry_after:' + provider, str(int(time.time()) + 60), int(time.time())))
                return None

    @staticmethod
    def public(row):
        return {**dict(row), 'source': PROVIDERS[row['provider']]} if row and row['rate'] is not None else None

    async def annotate(self, items, currency, provider='coingecko', *, fallback=False, onchain=False, budget=4):
        order = provider_order(provider, fallback)
        timestamp = lambda item: item.get('timestamp') if onchain else item.get('settled_at') or item.get('created_at')
        eligible = lambda item: item.get('status') not in {'failed','conflicted','cancelled','replaced'} if onchain else item.get('status') == 'settled'
        days = {utc_day(timestamp(item)) for item in items if eligible(item)} - {None}
        rates, pending = {}, set()
        for day in sorted(days, reverse=True):
            with self.db_conn() as conn:
                marks = ','.join('?' for _ in order)
                cached = conn.execute('SELECT * FROM wallet_provider_rates WHERE provider IN (' + marks + ') AND currency=? AND day=?', (*order, currency, day)).fetchone()
            if not cached and budget <= 0:
                pending.add(day)
                continue
            if not cached:
                budget -= 1
            rates[day] = await self.get(currency, day, provider, fallback=fallback)
        for item in items:
            day = utc_day(timestamp(item))
            rate = rates.get(day) if eligible(item) else None
            item['fiat'] = {'currency': currency.upper(), 'day': day, 'value': None, 'pending': day in pending}
            if rate:
                value = Decimal(int(item.get('amount_sat') or 0)) * Decimal(rate['rate']) / Decimal(100_000_000)
                item['fiat'].update(value=str(value.quantize(Decimal('.00000001'), rounding=ROUND_HALF_UP)),
                    rate=rate['rate'], source=rate['source'], provider=rate['provider'], basis=rate['basis'], fallback=rate['fallback'])
        return items

    async def annotate_onchain(self, items, currency, provider='kraken', *, budget=4):
        """Same daily references as Lightning; compare the unchanged reported sat amount.

        LND reports net wallet change; Phoenixd may report recipient value. Keep
        those bases and fees explicit rather than inventing comparable gross values.
        """
        await self.annotate(items, currency, provider, fallback=True, onchain=True, budget=budget)
        current = await self.get(currency, provider=provider, fallback=True)
        for item in items:
            value = item['fiat']
            value.update(current_value=None, difference=None, difference_percent=None,
                         current_rate=None, current_source=None, current_fetched_at=None)
            if current:
                now = Decimal(int(item.get('amount_sat') or 0)) * Decimal(current['rate']) / Decimal(100_000_000)
                value.update(current_value=str(now.quantize(Decimal('.00000001'), rounding=ROUND_HALF_UP)),
                             current_rate=current['rate'], current_source=current['source'],
                             current_fetched_at=current['fetched_at'])
                if value['value'] is not None:
                    historical = Decimal(int(item.get('amount_sat') or 0)) * Decimal(value['rate']) / Decimal(100_000_000)
                    value['difference'] = str((now - historical).quantize(Decimal('.00000001'), rounding=ROUND_HALF_UP))
                    if historical:
                        value['difference_percent'] = str(((now / historical - 1) * 100).quantize(Decimal('.0001'), rounding=ROUND_HALF_UP))
        return items
