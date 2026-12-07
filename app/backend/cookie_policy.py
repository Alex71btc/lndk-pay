"""Cookie transport policy, separate from forwarded client identity."""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from backend.client_identity import normalize_ip, transport_peer


def _authority_host(authority: str) -> str | None:
    # Compare host-only cookie scope, never a suffix, forwarded host, or port.
    if not isinstance(authority, str) or not authority or len(authority) > 300:
        return None
    if not re.fullmatch(r"[A-Za-z0-9.:-]+|\[[A-Fa-f0-9:.]+\](?::[0-9]+)?", authority):
        return None
    if not authority.startswith("[") and authority.count(":") > 1:
        return None
    if authority.endswith(":"):
        return None
    try:
        parsed = urlsplit("//" + authority)
        if parsed.port is not None and parsed.port == 0:
            return None
        host = parsed.hostname
    except ValueError:
        return None
    if not host:
        return None
    ip = normalize_ip(host)
    if ip is not None:
        return ip
    host = host.removesuffix(".")
    if len(host) > 253 or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in host.split(".")
    ):
        return None
    return host


def _configured_https_host(url: str) -> str | None:
    if not isinstance(url, str) or not url or len(url) > 2048:
        return None
    if any(ord(c) <= 32 or ord(c) == 127 for c in url):
        return None
    try:
        parsed = urlsplit(url)
        if parsed.scheme != "https" or parsed.username is not None or parsed.password is not None:
            return None
        return _authority_host(parsed.netloc)
    except ValueError:
        return None


def require_secure_cookie(request, *, force_secure: bool,
                          trusted_scheme_proxies: frozenset[str],
                          configured_https_url: str = "") -> bool:
    """Use native TLS or an explicit, sanitizing last-hop proxy contract.

    A trusted last hop must replace X-Forwarded-Proto with one external scheme
    value. Ambiguous/missing values on that hop fail toward Secure, not HTTP.
    A configured HTTPS host imposes a Secure-only cookie floor, even when
    TLS terminates upstream. Host is not evidence of TLS or proxy trust.
    """
    if force_secure or request.scope.get('scheme') == 'https':
        return True
    configured_host = _configured_https_host(configured_https_url)
    if configured_host is not None:
        hosts = request.headers.getlist('host')
        # An ambiguous Host cannot relax the configured floor. In ordinary
        # browser requests there is exactly one Host, preserved by ingress.
        request_host = _authority_host(hosts[0]) if len(hosts) == 1 else None
        if request_host is None or request_host == configured_host:
            return True
    if transport_peer(request) not in trusted_scheme_proxies:
        return False
    values = request.headers.getlist('x-forwarded-proto')
    return not (len(values) == 1 and values[0] == 'http')


def _attributes(name: str, secure: bool) -> dict:
    csrf = name == 'csrf_token'
    return dict(path='/', secure=secure, httponly=not csrf,
                samesite='strict' if csrf else 'lax')


def set_ui_cookie(response, name: str, value: str, *, secure: bool,
                  max_age: int | None = None) -> None:
    response.set_cookie(key=name, value=value, max_age=max_age,
                        **_attributes(name, secure))


def delete_ui_cookie(response, name: str, *, secure: bool) -> None:
    response.delete_cookie(key=name, **_attributes(name, secure))
