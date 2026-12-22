"""Restrict sender-selected Zap receipt relays to public endpoints."""

import asyncio
from ipaddress import IPv6Address
import socket

from websockets.exceptions import SecurityError
from websockets.legacy.client import Connect
from websockets.uri import parse_uri

from backend.public_addresses import is_public_address as _is_public_address


class _NoRedirectConnect(Connect):
    """Never follow redirects from untrusted receipt relays."""

    def handle_redirect(self, uri):
        raise SecurityError("Zap relay redirects are not allowed")


async def _resolve_relay_addresses(host, port):
    records = await asyncio.get_running_loop().getaddrinfo(
        host,
        port,
        type=socket.SOCK_STREAM,
        proto=socket.IPPROTO_TCP,
    )
    addresses = []
    for family, _, _, _, sockaddr in records:
        address = sockaddr[0]
        if family == socket.AF_INET6:
            ipv6 = IPv6Address(address)
            if ipv6.scope_id is not None or sockaddr[3]:
                raise SecurityError("Zap relay must resolve to public addresses")
            # Docker and other resolvers can supply the same IPv4 endpoint
            # in both families. Normalize before callers validate every IP.
            address = str(ipv6.ipv4_mapped or ipv6)
        addresses.append(address)
    return list(dict.fromkeys(addresses))


async def connect_public_zap_relay(
    relay_url, *, open_timeout, close_timeout
):
    uri = parse_uri(relay_url)

    if uri.user_info is not None or "%" in uri.host:
        raise SecurityError("Invalid Zap relay address")
    if ":" in uri.host and not _is_public_address(uri.host):
        raise SecurityError("Zap relay must resolve to public addresses")

    addresses = await asyncio.wait_for(
        _resolve_relay_addresses(uri.host, uri.port),
        timeout=open_timeout,
    )

    if not addresses or not all(
        _is_public_address(address) for address in addresses
    ):
        raise SecurityError("Zap relay must resolve to public addresses")

    # Prefer IPv4 where available, including on IPv4-only hosts.
    address = next(
        (value for value in addresses if ":" not in value),
        addresses[0],
    )

    # Pin the validated IP while preserving the original HTTP Host
    # and, for WSS, TLS hostname and certificate verification.
    options = {
        "host": address,
        "port": uri.port,
        "open_timeout": open_timeout,
        "close_timeout": close_timeout,
        # Only small ACK/NOTICE frames are required, not subscriptions.
        "max_size": 64 * 1024,
        "max_queue": 4,
    }

    if uri.secure:
        options["server_hostname"] = uri.host

    return _NoRedirectConnect(relay_url, **options)
