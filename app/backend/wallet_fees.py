"""Authenticated, bounded fee suggestions from the selected mempool instance.

Only a fixed read-only fee endpoint is queried. Wallet credentials, addresses
and transaction data are never forwarded. A private override has no public fallback.
"""
import asyncio
import json
import re
import time
from decimal import Decimal, InvalidOperation, ROUND_CEILING
from urllib.parse import urlsplit, urlunsplit

import httpx

PATHS = {'mainnet': '', 'testnet': 'testnet/', 'testnet4': 'testnet4/', 'signet': 'signet/'}
LOCALES = set('en de es fr pl ar bg ca cs da el et fa fi he hr hu id is it ja ko lt lv ms nl no pt ro ru sk sl sr sv sw ta th tr uk vi zh'.split())
PRIORITIES = {'fast': 'fastestFee', 'medium': 'halfHourFee', 'slow': 'hourFee', 'economy': 'economyFee'}
TTL = 60


def fee_source(network, override=None):
    if network not in {*PATHS, 'regtest'}:
        raise ValueError('Unknown network')
    base = override.strip() if override else 'https://mempool.space/' + PATHS[network] if network in PATHS else None
    if not base or re.search(r'[\s\x00-\x1f\x7f\\]', base):
        raise ValueError('Invalid fee source')
    parsed = urlsplit(base)
    if (parsed.scheme not in {'http', 'https'} or not parsed.hostname or parsed.username
            or parsed.password or parsed.query or parsed.fragment):
        raise ValueError('Invalid fee source')
    parsed.port  # Reject invalid port numbers before issuing a request.
    # Mempool UI links may contain /de/ etc.; its API is outside that locale.
    parts = [part for part in parsed.path.split('/') if part]
    if parts and parts[-1] in LOCALES:
        parts.pop()
    if parts and parts[0] in LOCALES:
        parts.pop(0)
    prefix = '/' + '/'.join(parts) + '/' if parts else '/'
    source = urlunsplit((parsed.scheme, parsed.netloc, prefix + 'api/v1/fees/recommended', '', ''))
    try:
        httpx.URL(source)
    except httpx.InvalidURL as exc:
        raise ValueError('Invalid fee source') from exc
    return source


def rate(raw):
    if isinstance(raw, bool) or not isinstance(raw, (int, float, str)):
        raise ValueError('Invalid fee rate')
    try:
        value = Decimal(str(raw))
        if not value.is_finite() or not 0 < value <= 10000:
            raise ValueError('Invalid fee rate')
    except InvalidOperation as exc:
        raise ValueError('Invalid fee rate') from exc
    return value


class FeeCache:
    def __init__(self, tls=None):
        self.cache = {}
        self.lock = asyncio.Lock()
        self.tls = tls

    async def fetch(self, source, *, verify=True):
        async with httpx.AsyncClient(timeout=6, trust_env=False, follow_redirects=False,verify=verify) as client:
            async with client.stream('GET', source, headers={'Accept': 'application/json'}) as response:
                response.raise_for_status()
                raw = bytearray()
                async for chunk in response.aiter_bytes():
                    raw.extend(chunk)
                    if len(raw) > 32768:
                        raise httpx.DecodingError('Fee response too large')
        try:
            return json.loads(raw)
        except ValueError as exc:
            raise httpx.DecodingError('Invalid fee response') from exc

    async def get(self, network, override=None, *, refresh=False):
        source = fee_source(network, override)
        base = source.removesuffix('api/v1/fees/recommended')
        async with self.lock:
            key = (network, source,self.tls.fingerprint(network,base) if self.tls else None)
            quote = self.cache.get(key)
            if quote and not refresh and 0 <= time.time() - quote['fetched_at'] < TTL:
                return quote
            raw = await self.fetch(source,verify=self.tls.context(network,base)) if self.tls else await self.fetch(source)
            try:
                rates = {}
                for priority, field in PRIORITIES.items():
                    value = rate(raw[field])
                    rates[priority] = {'rate': str(value), 'fee_rate': max(1, int(value.to_integral_value(rounding=ROUND_CEILING)))}
                minimum = str(rate(raw['minimumFee'])) if 'minimumFee' in raw else None
            except (ValueError, KeyError, TypeError) as exc:
                raise httpx.DecodingError('Invalid fee recommendations') from exc
            quote = {'source': source, 'fetched_at': int(time.time()), 'rates': rates, 'minimum_rate': minimum}
            if len(self.cache) >= 64:
                self.cache.clear()
            self.cache[key] = quote
            return quote
