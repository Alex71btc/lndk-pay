"""One-shot, read-only public WSS diagnostics. Never authorizes NWC pairings."""
import asyncio
import ipaddress
import json
import logging
import re
import secrets
import socket
import ssl
import time
from urllib.parse import urlsplit

from websockets.exceptions import ConnectionClosed, InvalidHandshake, SecurityError, WebSocketException

from backend.public_addresses import is_public_address
from backend.zap_relay_security import _NoRedirectConnect, _resolve_relay_addresses

DNS_TIMEOUT = 2.5
OPEN_TIMEOUT = 2.5
TOTAL_TIMEOUT = 7
MAX_ACTIVE = 3
COOLDOWN = 3
MAX_SESSIONS = 128
MAX_MESSAGES = 4
MAX_BYTES = 4096
# Only recognizably public relay paths. Unsupported URLs remain usable in
# their existing configuration; the diagnostic must not use a capability.
PUBLIC_PATH = re.compile(r"/(?:v[0-9]{1,3}|relay|nostr|ws)(?:/(?:v[0-9]{1,3}|relay|nostr|ws)){0,2}/?")
LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home", ".home.arpa", ".onion", ".ts.net")
TRANSLATION_RANGES = tuple(map(ipaddress.ip_network, ("64:ff9b::/96", "64:ff9b:1::/48")))
# Never log user-selected URLs, response frames or remote exception messages.
QUIET = logging.Logger("relay-diagnostic", level=logging.CRITICAL + 1)
QUIET.disabled = True
QUIET.propagate = False


def _public_ip(value):
    if not is_public_address(value):
        return False
    address = ipaddress.ip_address(value)
    return not any(address in network for network in TRANSLATION_RANGES)


def _target(value):
    """Do not resolve local names or dial private, custom-port or opaque URLs."""
    if not isinstance(value, str) or not 1 <= len(value) <= 300 or not value.isascii():
        return None
    if any(ord(c) <= 32 or ord(c) == 127 for c in value) or any(c in value for c in "\\%?#@"):
        return None
    try:
        uri = urlsplit(value)
        host = uri.hostname
        if uri.scheme != "wss" or not host or uri.port not in (None, 443) or uri.netloc.endswith(":"):
            return None
        if uri.path not in ("", "/") and not PUBLIC_PATH.fullmatch(uri.path):
            return None
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            if (len(host) > 253 or "." not in host or host.endswith(".")
                    or host.endswith(LOCAL_SUFFIXES) or host.rsplit(".", 1)[-1].isdigit()
                    or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                               for label in host.split("."))):
                return None
        else:
            if not _public_ip(str(address)):
                return None
        # Reject normalization discrepancies and noncanonical numeric aliases.
        authority = f"[{host}]" if ":" in host else host
        if uri.netloc.lower() not in (authority, authority + ":443"):
            return None
        return host
    except ValueError:
        return None


def _result(status):
    return {"status": status, "scope": "server", "checked_at": int(time.time()),
            "nwc_compatibility": "unknown"}


class RelayDiagnostics:
    """Bound even abandoned resolver threads; no queue, no polling or persistence."""

    def __init__(self):
        self.active = set()
        self.cooldowns = {}

    def _admit(self, session):
        now = time.monotonic()
        self.cooldowns = {key: end for key, end in self.cooldowns.items() if end > now}
        if (not session or session in self.active or session in self.cooldowns
                or len(self.active) >= MAX_ACTIVE or len(self.cooldowns) >= MAX_SESSIONS):
            return False
        self.active.add(session)
        return True

    def _release(self, session, task=None):
        if task is not None and not task.cancelled():
            # Consume an abandoned worker exception without logging the target.
            task.exception()
        self.active.discard(session)
        self.cooldowns[session] = time.monotonic() + COOLDOWN

    async def check(self, session, value):
        host = _target(value)
        if host is None:
            return _result("not_checkable")
        if not self._admit(session):
            return _result("busy")
        dns = None
        try:
            async with asyncio.timeout(TOTAL_TIMEOUT):
                # The OS resolver can outlive a timed-out/cancelled request.
                # Shield it, and retain admission until it REALLY finishes.
                dns = asyncio.create_task(_resolve_relay_addresses(host, 443))
                try:
                    addresses = await asyncio.wait_for(asyncio.shield(dns), DNS_TIMEOUT)
                except TimeoutError:
                    return _result("dns_timeout")
                except socket.gaierror:
                    return _result("dns_failed")
                except (OSError, ValueError, SecurityError):
                    return _result("not_checkable")
                if not addresses:
                    return _result("dns_failed")
                if not all(_public_ip(address) for address in addresses):
                    return _result("not_checkable")
                ip = next((address for address in addresses if ":" not in address), addresses[0])
                # websockets 12 legacy client: numeric pinned TCP destination,
                # original Host/SNI, strict TLS, no proxy or redirect.
                upgraded = False
                try:
                    tls = ssl.create_default_context()
                except OSError:
                    return _result("not_checkable")
                try:
                    async with _NoRedirectConnect(value, host=ip, port=443,
                            server_hostname=host, ssl=tls,
                            open_timeout=OPEN_TIMEOUT, close_timeout=0.2,
                            max_size=MAX_BYTES, max_queue=1, read_limit=MAX_BYTES,
                            write_limit=MAX_BYTES, compression=None, ping_interval=None,
                            logger=QUIET) as ws:
                        upgraded = True
                        return _result(await self._protocol(ws))
                except ssl.SSLCertVerificationError:
                    return _result("certificate")
                except ssl.SSLError:
                    return _result("tls_failed")
                except SecurityError:
                    return _result("upgrade_rejected")
                except InvalidHandshake:
                    return _result("upgrade_rejected")
                except TimeoutError:
                    return _result("timeout")
                except OSError:
                    return _result("network_failed")
                except WebSocketException:
                    return _result("relay_unknown" if upgraded else "upgrade_rejected")
        except TimeoutError:
            return _result("timeout")
        finally:
            if dns is not None and not dns.done():
                dns.add_done_callback(lambda task: self._release(session, task))
            else:
                self._release(session, dns)

    async def _protocol(self, ws):
        subscription = secrets.token_hex(8)
        event_id = secrets.token_hex(32)
        # Independent random event and tag IDs; no real identity or payment.
        await ws.send(json.dumps(["REQ", subscription, {
            "ids": [event_id],
            "#e": [secrets.token_hex(32)],
            "limit": 1,
        }]))
        auth = False
        try:
            async with asyncio.timeout(1.5):
                for _ in range(MAX_MESSAGES):
                    raw = await ws.recv()
                    if not isinstance(raw, str) or len(raw.encode("utf-8")) > MAX_BYTES:
                        return "relay_unknown"
                    try:
                        message = json.loads(raw)
                    except (ValueError, RecursionError):
                        return "relay_unknown"
                    if not isinstance(message, list) or not message:
                        return "relay_unknown"
                    if message == ["EOSE", subscription]:
                        return "relay_reachable"
                    if (len(message) == 3 and message[:2] == ["CLOSED", subscription]
                            and isinstance(message[2], str)):
                        return "relay_restricted"
                    if len(message) == 2 and message[0] == "AUTH" and isinstance(message[1], str) and 0 < len(message[1]) <= 1024:
                        auth = True
                    # NOTICE / unsolicited events are not evidence. Never echo.
        except (TimeoutError, ConnectionClosed):
            pass
        return "relay_restricted" if auth else "relay_unknown"


diagnostics = RelayDiagnostics()
