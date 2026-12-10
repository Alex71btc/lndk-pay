"""Bound untrusted LNURL-pay HTTP requests to validated public HTTPS peers.

This policy is not used for operator-configured wallet/explorer connections.
Each hop has a fresh connection pool: never share an IP-keyed TLS connection
between distinct original hostnames.
"""

import asyncio
import ipaddress
import socket
from urllib.parse import urlsplit

import httpx
from fastapi import HTTPException

from backend.public_addresses import is_public_address

MAX_URL_BYTES = 16384
MAX_BODY_BYTES = 1024 * 1024
MAX_REDIRECTS = 3
MAX_SECONDS = 30
_TRANSLATION_PREFIXES = tuple(map(ipaddress.ip_network, ('64:ff9b::/96', '64:ff9b:1::/48')))


def checked_url(value: str) -> httpx.URL:
    if not isinstance(value, str) or not value or len(value) > MAX_URL_BYTES:
        raise HTTPException(400, 'Invalid LNURL HTTPS URL')
    try:
        if (len(value.encode('utf-8')) > MAX_URL_BYTES or '\\' in value or '#' in value
                or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in value)):
            raise ValueError()
        parts = urlsplit(value)
        if (parts.scheme.lower() != 'https' or not parts.hostname or '@' in parts.netloc
                or '%' in parts.netloc or parts.port == 0):
            raise ValueError()
        url = httpx.URL(value)
        if not url.host or url.scheme != 'https' or url.username or url.password:
            raise ValueError()
        return url
    except (ValueError, UnicodeError, httpx.InvalidURL):
        raise HTTPException(400, 'Invalid LNURL HTTPS URL') from None


def _public_peer(value: str) -> bool:
    return is_public_address(value) and not any(
        ipaddress.ip_address(value) in prefix for prefix in _TRANSLATION_PREFIXES
    )


async def _resolve(host: str, port: int) -> list[str]:
    try:
        return [str(ipaddress.ip_address(host))]
    except ValueError:
        records = await asyncio.get_running_loop().getaddrinfo(
            host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP,
        )
        return list(dict.fromkeys(record[4][0] for record in records))


async def _request_hop(url: httpx.URL, *, timeout: float) -> httpx.Response:
    host = url.raw_host.decode('ascii')
    resolved = await _resolve(host, url.port or 443)
    # getaddrinfo may report a public IPv4 peer twice, including ::ffff:a.b.c.d.
    # Validate the actual IPv4 endpoint, never permit a mapped private peer or
    # other transition/NAT64 addresses. The pinned TCP target is canonical IPv4.
    addresses = []
    for value in resolved:
        peer = ipaddress.ip_address(value)
        canonical = str(peer.ipv4_mapped) if peer.version == 6 and peer.ipv4_mapped else str(peer)
        if canonical not in addresses:
            addresses.append(canonical)
    if not addresses or not all(_public_peer(address) for address in addresses):
        raise HTTPException(400, 'LNURL must resolve exclusively to public IP addresses')
    # Prefer IPv4 on installations without IPv6 connectivity. No automatic
    # retry of a callback on a different IP after a possible delivery.
    address = next((a for a in addresses if ':' not in a), addresses[0])
    pinned = url.copy_with(host=address)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False, trust_env=False) as client:
        async with client.stream('GET', pinned, headers={
            'Host': url.netloc.decode('ascii'), 'Accept-Encoding': 'identity',
        }, extensions={'sni_hostname': host}) as response:
            # Preserve the original URL for relative redirects and diagnostics.
            request = httpx.Request('GET', url)
            if response.status_code in (301, 302, 303, 307, 308):
                locations = response.headers.get_list('location')
                if len(locations) != 1 or not locations[0]:
                    raise HTTPException(502, 'Invalid LNURL redirect')
                return httpx.Response(response.status_code, headers={'location': locations[0]}, request=request)
            if response.headers.get('content-encoding', 'identity').strip().lower() != 'identity':
                raise HTTPException(502, 'Unexpected compressed LNURL response')
            length = response.headers.get('content-length')
            if length is not None and (not length.isascii() or not length.isdecimal()
                                      or len(length) > 10 or int(length) > MAX_BODY_BYTES):
                raise HTTPException(502, 'LNURL response exceeds size limit')
            body = bytearray()
            if response.is_stream_consumed:
                # Also handle already buffered responses from test transports.
                body.extend(response.content)
                if len(body) > MAX_BODY_BYTES:
                    raise HTTPException(502, 'LNURL response exceeds size limit')
            else:
                async for chunk in response.aiter_raw():
                    if len(chunk) > MAX_BODY_BYTES - len(body):
                        raise HTTPException(502, 'LNURL response exceeds size limit')
                    body.extend(chunk)
            return httpx.Response(response.status_code, content=bytes(body), request=request)


async def get(value: str, *, timeout: float, params=None) -> httpx.Response:
    url = checked_url(value)
    if params is not None:
        # Preserve provider-specific callback query parameters (e.g. invoice
        # token), but use our amount/comment values for their respective keys.
        url = checked_url(str(url.copy_merge_params(params)))
    budget = min(float(timeout), MAX_SECONDS)
    try:
        async with asyncio.timeout(budget):
            for hop in range(MAX_REDIRECTS + 1):
                response = await _request_hop(url, timeout=budget)
                if response.status_code not in (301, 302, 303, 307, 308):
                    return response
                if hop == MAX_REDIRECTS:
                    raise HTTPException(502, 'Too many LNURL redirects')
                location = response.headers['location']
                if ('\\' in location or '#' in location or
                        any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in location)):
                    raise HTTPException(502, 'Invalid LNURL redirect')
                url = checked_url(str(url.join(location)))
    except HTTPException:
        raise
    except (TimeoutError, httpx.TimeoutException):
        raise HTTPException(504, 'LNURL request timed out') from None
    except (OSError, httpx.HTTPError, ValueError, UnicodeError, httpx.InvalidURL):
        raise HTTPException(502, 'LNURL HTTPS request failed') from None
