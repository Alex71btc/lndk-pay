"""Client identity from an unmodified ASGI transport peer.

The HTTP server must run with proxy-header rewriting disabled. Only explicitly
configured, controlled proxy addresses may extend the trusted XFF suffix.
"""
from __future__ import annotations

import ipaddress

MAX_FORWARDED_BYTES = 2048
MAX_PROXY_HOPS = 16
MAX_TRUSTED_PROXIES = 64


def normalize_ip(value: str | None) -> str | None:
    if not isinstance(value, str) or not value or len(value) > 45 or '%' in value:
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if address.is_unspecified or address.is_multicast:
        return None
    return str(address)


def parse_trusted_proxies(value: str, *, setting: str = "BOLT12_PAY_TRUSTED_PROXIES") -> frozenset[str]:
    if not value.strip():
        return frozenset()
    parts = value.split(',')
    if len(parts) > MAX_TRUSTED_PROXIES:
        raise ValueError(f'Too many {setting} entries')
    proxies = [normalize_ip(part.strip()) for part in parts]
    if any(proxy is None for proxy in proxies):
        raise ValueError(f'{setting} requires exact IP addresses')
    return frozenset(proxies)


def transport_peer(request) -> str | None:
    client = request.client
    return normalize_ip(client.host) if client is not None else None


def client_ip(request, trusted: frozenset[str]) -> str:
    peer = transport_peer(request)
    if peer is None:
        return 'unknown'
    if peer not in trusted:
        return peer

    # ASGI/Starlette exposes duplicate field lines separately. Traverse their
    # combined list in wire order, never trusting a prefix supplied by clients.
    headers = request.headers
    values = headers.getlist('x-forwarded-for') if hasattr(headers, 'getlist') else [headers.get('x-forwarded-for', '')]
    if not values or len(values) > MAX_PROXY_HOPS:
        return peer
    if sum(len(value) for value in values) + len(values) - 1 > MAX_FORWARDED_BYTES:
        return peer
    chain = ','.join(values).split(',')
    if len(chain) > MAX_PROXY_HOPS:
        return peer
    for part in reversed(chain):
        hop = normalize_ip(part.strip())
        if hop is None:
            return peer
        if hop not in trusted:
            return hop
    # All entries were proxies: no independently identified client.
    return peer
