"""Persistent time references shared by Lightning, on-chain history and CSV.

Only completed candles ending before the event are used. A reference is an
estimate at the stated resolution, never an exchange execution price.
"""
import asyncio
import hashlib
import json
import sqlite3
import time
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP

import httpx

from backend import wallet_rates as rates

FRESH_SECONDS = 300
ERRORS = (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError, InvalidOperation)


def init_db(conn):
    conn.execute('''CREATE TABLE IF NOT EXISTS wallet_historical_quotes (
        id INTEGER PRIMARY KEY, provider TEXT NOT NULL, currency TEXT NOT NULL,
        reference_at INTEGER NOT NULL, interval_seconds INTEGER NOT NULL,
        rate TEXT NOT NULL, basis TEXT NOT NULL, fetched_at INTEGER NOT NULL,
        UNIQUE(provider,currency,reference_at,interval_seconds,basis))''')
    conn.execute('''CREATE TABLE IF NOT EXISTS wallet_fiat_references (
        reference_key TEXT PRIMARY KEY, quote_id INTEGER NOT NULL,
        previous_quote_id INTEGER, backend_id TEXT NOT NULL,
        FOREIGN KEY(quote_id) REFERENCES wallet_historical_quotes(id))''')
    # Preserve references created by unpublished acceptance candidates.
    columns = {row[1] for row in conn.execute(
        'PRAGMA table_info(wallet_fiat_references)')}
    if 'backend_id' not in columns:
        conn.execute('ALTER TABLE wallet_fiat_references ADD COLUMN backend_id TEXT')


def timestamp(value):
    if value is None or isinstance(value, bool):
        return None
    try:
        raw = str(value)
        if raw.replace('.', '', 1).isdigit():
            seconds = Decimal(raw)
            for threshold, divisor in ((10**17, 10**9), (10**14, 10**6), (10**11, 10**3)):
                if seconds >= threshold:
                    seconds /= divisor
                    break
        else:
            moment = datetime.fromisoformat(raw)
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=timezone.utc)
            seconds = Decimal(str(moment.timestamp()))
        return int(seconds) if 0 < seconds <= 253402300799 else None
    except (ValueError, InvalidOperation, OverflowError, OSError):
        return None


def event_reference(item, onchain=False):
    if onchain:
        return timestamp(item.get('timestamp')), item.get('timestamp_source') or 'backend'
    raw = item.get('raw_json') or {}
    # LND's legacy normalized settled_at can equal creation time. Successful
    # HTLC resolve times are the actual completion evidence, including MPP.
    if item.get('direction') == 'outgoing' and item.get('backend_id', 'lnd-default') == 'lnd-default' and isinstance(raw, dict):
        attempts = raw.get('htlcs') or []
        if not isinstance(attempts, list):
            attempts = []
        resolved = [stamp for htlc in attempts if isinstance(htlc, dict)
                    and str(htlc.get('status', '')).upper() == 'SUCCEEDED'
                    and (stamp := timestamp(htlc.get('resolve_time_ns'))) is not None]
        if resolved:
            return max(resolved), 'settled'
        if ('creation_time_ns' in raw or 'creation_date' in raw) and timestamp(item.get('settled_at')) == timestamp(item.get('created_at')):
            return timestamp(item.get('created_at')), 'created'
    settled = timestamp(item.get('settled_at'))
    return (settled, 'settled') if settled else (timestamp(item.get('created_at')), 'created')


def event_time(item, onchain=False):
    return event_reference(item, onchain)[0]


def eligible(item, onchain=False):
    return (item.get('status') in {'pending', 'broadcast', 'confirmed'} if onchain
            else item.get('status') == 'settled')


def valid_rate(value):
    number = Decimal(str(value))
    if not number.is_finite() or not 0 < number <= Decimal('1e15'):
        raise ValueError('Invalid historical rate')
    return str(number)


def store_quote(conn, provider, currency, reference_at, interval, rate, basis, fetched_at):
    conn.execute('''INSERT OR IGNORE INTO wallet_historical_quotes
        (provider,currency,reference_at,interval_seconds,rate,basis,fetched_at)
        VALUES (?,?,?,?,?,?,?)''',
        (provider, currency, reference_at, interval, valid_rate(rate), basis, fetched_at))
    return dict(conn.execute('''SELECT * FROM wallet_historical_quotes WHERE
        provider=? AND currency=? AND reference_at=? AND interval_seconds=? AND basis=?''',
        (provider, currency, reference_at, interval, basis)).fetchone())


def capture_current(conn, item, *, onchain=False):
    """Local cache only; safe to call in the same transaction as history writes."""
    stamp = event_time(item, onchain)
    if not eligible(item, onchain) or stamp is None or stamp > time.time():
        return
    # Spot quotes carry their local observation time and are only accepted
    # from before the event. Never use a later/current quote for
    # an older imported payment. Shared samples need no copy of wallet details.
    rows = conn.execute('''SELECT * FROM wallet_provider_rates WHERE day='current'
        AND rate IS NOT NULL AND fetched_at BETWEEN ? AND ?''',
        (stamp - FRESH_SECONDS, stamp)).fetchall()
    for row in rows:
        try:
            store_quote(conn, row['provider'], row['currency'], row['fetched_at'],
                        FRESH_SECONDS, row['rate'], 'cached_spot', row['fetched_at'])
        except (InvalidOperation, ValueError):
            continue


class BudgetExhausted(Exception):
    pass


class LookupBudget:
    def __init__(self, count=4, seconds=8):
        self.remaining = max(0, min(int(count), 4))
        self.deadline = time.monotonic() + seconds
        self.deferred = False

    async def request(self, call):
        left = self.deadline - time.monotonic()
        if self.remaining <= 0 or left <= 0:
            self.deferred = True
            raise BudgetExhausted
        self.remaining -= 1
        try:
            async with asyncio.timeout(left):
                return await call()
        except TimeoutError:
            self.deferred = True
            raise httpx.ReadTimeout('Historical lookup deadline') from None


class HistoricalRates:
    def __init__(self, cache):
        self.cache = cache
        self.db_conn = cache.db_conn

    def cached(self, currency, stamp, order, interval):
        with self.db_conn() as conn:
            for provider in order:
                row = conn.execute('''SELECT * FROM wallet_historical_quotes
                    WHERE provider=? AND currency=? AND interval_seconds=?
                    AND reference_at BETWEEN ? AND ?
                    ORDER BY reference_at DESC LIMIT 1''',
                    (provider, currency, interval, stamp - interval + (0 if interval == FRESH_SECONDS else 1), stamp)).fetchone()
                if row:
                    return dict(row)
        return None

    async def window(self, provider, currency, stamp, interval, budget):
        now = int(time.time())
        # Kraken does not support pagination into older candles.
        if provider == 'kraken' and stamp < now - 719 * interval:
            return
        if provider == 'coingecko' and (interval != 3600 or stamp < now - 364 * 86400):
            return
        width = 4 * 3600 if interval == 60 else 86400
        start = stamp // width * width - interval
        end = start + width + interval
        name = f'history:{provider}:{currency}:{interval}:{start}'
        with self.db_conn() as conn:
            marker = conn.execute('SELECT value FROM wallet_rate_meta WHERE name=?', (name,)).fetchone()
            cooldown = conn.execute('SELECT value FROM wallet_rate_meta WHERE name=?',
                                    ('retry_after:' + provider,)).fetchone()
        if (marker and int(marker['value']) > now) or (cooldown and int(cooldown['value']) > now):
            return
        try:
            async with asyncio.timeout(max(.001, budget.deadline - time.monotonic())):
                async with rates.LOCK:
                    # Concurrent history requests share the same window and marker.
                    with self.db_conn() as conn:
                        marker = conn.execute('SELECT value FROM wallet_rate_meta WHERE name=?', (name,)).fetchone()
                    if marker and int(marker['value']) > time.time():
                        return
                    quotes = await budget.request(lambda: self.fetch_window(provider, currency, start, end, interval))
                    with self.db_conn() as conn:
                        for ref, price, basis in quotes:
                            store_quote(conn, provider, currency, ref, interval, price, basis, now)
                        conn.execute('INSERT OR REPLACE INTO wallet_rate_meta VALUES (?,?,?)',
                                     (name, str(now + (60 if end > now else 3600)), now))
                        # Retry markers are disposable; quote/reference history is not.
                        conn.execute("DELETE FROM wallet_rate_meta WHERE name LIKE 'history:%' AND fetched_at<?", (now - 7 * 86400,))
        except BudgetExhausted:
            return
        except TimeoutError:
            budget.deferred = True
        except ERRORS as exc:
            transient = isinstance(exc, (httpx.HTTPError, rates.ProviderUnavailable))
            if isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code in (400, 404):
                transient = False
            delay = 60 if transient else 3600
            with self.db_conn() as conn:
                conn.execute('INSERT OR REPLACE INTO wallet_rate_meta VALUES (?,?,?)', (name, str(now + delay), now))
                if transient:
                    conn.execute('INSERT OR REPLACE INTO wallet_rate_meta VALUES (?,?,?)',
                                 ('retry_after:' + provider, str(now + delay), now))

    async def fetch_window(self, provider, currency, start, end, interval):
        now = int(time.time())
        if provider == 'coingecko':
            raw = await self.cache.fetch('coins/bitcoin/market_chart/range',
                {'vs_currency': currency, 'from': start, 'to': min(end, now)})
            if not isinstance(raw, dict):
                raise ValueError('Invalid historical sample response')
            series = raw['prices']
            if not isinstance(series, list) or len(series) > 721:
                raise ValueError('Invalid historical sample response')
            result = []
            for entry in series:
                ref = int(entry[0]) // 1000
                if start <= ref <= min(end, now):
                    result.append((ref, valid_rate(entry[1]), 'hourly_sample'))
            return result
        if provider == 'kraken':
            raw = await self.cache.fetch_provider(provider, 'OHLC',
                {'pair': 'XBT' + currency.upper(), 'interval': interval // 60, 'since': start})
            if not isinstance(raw, dict):
                raise ValueError('Invalid Kraken response')
            if raw.get('error'):
                if any('rate limit' in str(e).lower() or 'service' in str(e).lower() for e in raw['error']):
                    raise rates.ProviderUnavailable('Kraken temporarily unavailable')
                raise ValueError('Kraken market unavailable')
            series = [v for k, v in raw['result'].items() if k != 'last']
            if len(series) != 1:
                raise ValueError('Ambiguous historical market response')
            series = series[0]
            close_index = 4
        else:
            iso = lambda value: datetime.fromtimestamp(value, timezone.utc).isoformat()
            series = await self.cache.fetch_provider(provider, f'products/BTC-{currency.upper()}/candles',
                {'granularity': interval, 'start': iso(start), 'end': iso(min(end, now))})
            close_index = 4
        if not isinstance(series, list) or len(series) > 721:
            raise ValueError('Invalid candle response')
        result = []
        for entry in series:
            opened = int(entry[0])
            ref = opened + interval
            # Never the still-open candle or an out-of-window response. Using
            # the preceding close also avoids a first trade after the event.
            if opened % interval == 0 and start <= opened < end and ref <= now:
                result.append((ref, valid_rate(entry[close_index]), 'minute_close' if interval == 60 else 'hourly_close'))
        return result

    def legacy(self, currency, stamp, order, *, persist=True):
        day = rates.utc_day(stamp)
        with self.db_conn() as conn:
            for provider in order:
                row = conn.execute('''SELECT * FROM wallet_provider_rates
                    WHERE provider=? AND currency=? AND day=? AND rate IS NOT NULL''',
                    (provider, currency, day)).fetchone()
                if row:
                    try:
                        reference_at = int(datetime.fromisoformat(day).replace(tzinfo=timezone.utc).timestamp())
                        if not persist:
                            return {**dict(row), 'reference_at': reference_at, 'interval_seconds': 86400}
                        return store_quote(conn, provider, currency, reference_at, 86400,
                                           row['rate'], row['basis'], row['fetched_at'])
                    except (ValueError, InvalidOperation):
                        continue
        return None

    def pinned(self, key):
        if key is None:
            return None
        with self.db_conn() as conn:
            row = conn.execute('''SELECT q.*,r.previous_quote_id,r.backend_id AS reference_backend_id FROM wallet_fiat_references r
                JOIN wallet_historical_quotes q ON q.id=r.quote_id WHERE reference_key=?''', (key,)).fetchone()
        return dict(row) if row else None

    def pin(self, key, quote, previous, backend_id):
        if key is None or not quote:
            return quote
        with self.db_conn() as conn:
            conn.execute('''INSERT OR IGNORE INTO wallet_fiat_references
                (reference_key,quote_id,previous_quote_id,backend_id) VALUES (?,?,?,?)''',
                (key, quote['id'], previous['id'] if previous and previous['id'] != quote['id'] else None, backend_id))
            conn.execute('''UPDATE wallet_fiat_references SET
                previous_quote_id=COALESCE(previous_quote_id,quote_id), quote_id=?
                WHERE reference_key=? AND backend_id=? AND quote_id IN
                (SELECT id FROM wallet_historical_quotes WHERE interval_seconds>=3600)
                AND (SELECT interval_seconds FROM wallet_historical_quotes WHERE id=quote_id)>?''',
                (quote['id'], key, backend_id, quote['interval_seconds']))
        return self.pinned(key)

    async def resolve(self, currency, stamp, order, key, budget, backend_id):
        saved = self.pinned(key)
        if saved and saved['reference_backend_id'] is None:
            # The existing reference key already incorporates backend ownership.
            # Only attribute an old reference when that exact key is matched.
            with self.db_conn() as conn:
                conn.execute('UPDATE wallet_fiat_references SET backend_id=? '
                             'WHERE reference_key=? AND backend_id IS NULL',
                             (backend_id, key))
            saved = self.pinned(key)
        if saved and saved['reference_backend_id'] != backend_id:
            raise ValueError('Historical reference ownership mismatch')
        if saved and saved['interval_seconds'] < 3600:
            return saved
        previous = saved or self.legacy(currency, stamp, order)
        # A local sample at most five minutes old precedes external resolution.
        quote = self.cached(currency, stamp, order, FRESH_SECONDS)
        if not quote:
            for interval in (60, 3600):
                quote = self.cached(currency, stamp, order, interval)
                if not quote:
                    for provider in order:
                        # Leave one request for a daily fallback if none is saved.
                        if budget.remaining <= 1 and previous is None:
                            budget.deferred = True
                            break
                        await self.window(provider, currency, stamp, interval, budget)
                        quote = self.cached(currency, stamp, order, interval)
                        if quote:
                            break
                if quote:
                    break
        if not quote:
            quote = previous
        if not quote:
            day = rates.utc_day(stamp)
            for provider in order:
                try:
                    async with asyncio.timeout(max(.001, budget.deadline - time.monotonic())):
                        await self.cache.get_from(provider, currency, day, _budget=budget)
                except TimeoutError:
                    budget.deferred = True
                quote = self.legacy(currency, stamp, order)
                if quote:
                    break
        return self.pin(key, quote, previous, backend_id)

    @staticmethod
    def reference_key(item, currency, order, onchain):
        identity = item.get('txid') if onchain else item.get('payment_hash')
        if not identity:
            return None
        return hashlib.sha256(json.dumps([onchain, item.get('backend_id', 'lnd-default'),
            item.get('fingerprint'), item.get('network'), identity, item.get('direction'),
            event_time(item, onchain), currency, order], separators=(',', ':')).encode()).hexdigest()

    def enrich(self, item, currency, order, onchain, quote, pending=False):
        stamp = event_time(item, onchain)
        value = {'currency': currency.upper(), 'day': rates.utc_day(stamp), 'value': None, 'pending': pending}
        item['fiat'] = value
        if not quote:
            return item
        value.update(rate=quote['rate'], provider=quote['provider'], source=rates.PROVIDERS[quote['provider']],
            basis=quote['basis'], reference_at=quote['reference_at'], interval_seconds=quote['interval_seconds'],
            fetched_at=quote['fetched_at'], fallback=quote['provider'] != order[0],
            accuracy='day' if quote['interval_seconds'] == 86400 else 'hour' if quote['interval_seconds'] == 3600
                     else 'cached' if quote['basis'] == 'cached_spot' else 'minute',
            time_basis=event_reference(item, onchain)[1], transaction_at=stamp)
        amount = Decimal(int(item.get('amount_sat') or 0))
        if not onchain and item.get('method') == 'amp' and item.get('direction') == 'incoming':
            msat = (item.get('raw_json') or {}).get('amount_msat')
            if type(msat) is int:
                amount = Decimal(msat) / 1000
        value['value'] = str((amount * Decimal(quote['rate'])
            / Decimal(100_000_000)).quantize(Decimal('.00000001'), rounding=ROUND_HALF_UP))
        if quote.get('previous_quote_id'):
            with self.db_conn() as conn:
                old = conn.execute('SELECT provider,rate,basis,reference_at,interval_seconds FROM wallet_historical_quotes WHERE id=?',
                                   (quote['previous_quote_id'],)).fetchone()
            value['upgraded_from'] = dict(old) if old else None
        return item

    def annotate_cached(self, item, currency, provider='kraken', *, onchain=False):
        """Streaming CSV never requests prices; it reuses the same saved references."""
        order = rates.provider_order(provider, True)
        stamp = event_time(item, onchain)
        quote = None
        if eligible(item, onchain) and stamp is not None and stamp <= time.time():
            key = self.reference_key(item, currency, order, onchain)
            saved = self.pinned(key)
            if saved:
                quote = saved
            else:
                quote = next((q for interval in (FRESH_SECONDS, 60, 3600)
                              if (q := self.cached(currency, stamp, order, interval))), None)
                # The export iterator holds a SQLite read snapshot. Never write
                # pins or materialize legacy quotes while streaming that snapshot.
                quote = quote or saved or self.legacy(currency, stamp, order, persist=False)
        return self.enrich(item, currency, order, onchain, quote, pending=quote is None and stamp is not None)

    async def annotate(self, items, currency, provider, fallback, onchain, budget):
        currency = currency.lower()
        if currency not in rates.FIAT:
            raise ValueError('Unsupported fiat currency')
        order = rates.provider_order(provider, fallback)
        work = budget if isinstance(budget, LookupBudget) else LookupBudget(budget)
        # Most recent first. Shared windows make dense pages cheap; the same
        # budget includes every provider, precision tier and daily fallback.
        for item in sorted(items, key=lambda x: event_time(x, onchain) or 0, reverse=True):
            stamp = event_time(item, onchain)
            if not eligible(item, onchain) or stamp is None or stamp > time.time():
                self.enrich(item, currency, order, onchain, None)
                continue
            key = self.reference_key(item, currency, order, onchain)
            with self.db_conn() as conn:
                capture_current(conn, item, onchain=onchain)
            quote = await self.resolve(currency, stamp, order, key, work,
                                       item.get('backend_id', 'lnd-default'))
            self.enrich(item, currency, order, onchain, quote, pending=quote is None and work.deferred)
        return items
