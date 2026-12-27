"""Supervise the private relay runtime and the separate client listener."""

import asyncio
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import time
from pathlib import Path
from urllib.parse import unquote, urlsplit
from contextlib import ExitStack

import httpx

from .config import RELAY_CLIENT_URL_KEY, RELAY_ENABLED_KEY, RELAY_PUBLIC_URL_KEY, RELAY_USE_PUBLIC_ADDRESS_KEY, RELAY_SHARED_DOMAIN_KEY
from .nwc import PAIR_RELAY_ACCESS
from .nwc_history import trace_runtime
from .shared_relay import SharedRelayBridge


HOST = "127.0.0.1"
DEFAULT_PORT = 18475
MAX_CONNECTIONS_PER_SUBSCRIPTION = 32  # WP2a filter author limit
START_TIMEOUT = 5
STOP_TIMEOUT = 7  # Allow the Go process its five-second shutdown window.
RESTART_DELAY = 2
KHATRU_REVISION = "26892fc52a80fd86b66ae1fdf8976881c51da5db"
PROBE_PATH = "/.well-known/bolt12-pay-relay-check"
PROBE_LIFETIME = 20


def _clean_address(value: str | None) -> str:
    url = (value or "").strip()
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url) or any(ch in url for ch in "?#"):
        raise ValueError("Invalid relay address")
    return url


def local_client_url(value: str | None) -> str | None:
    """Canonicalize a local WS URL for loopback or an explicit private network."""
    url = _clean_address(value)
    if not url:
        return None
    endpoint = urlsplit(url)
    if (
        endpoint.scheme != "ws" or not _private_client_host(endpoint.hostname)
        or endpoint.path not in ("", "/") or endpoint.username is not None
        or endpoint.port is None or endpoint.port < 1
    ):
        raise ValueError("Invalid local client address")
    return f"ws://{endpoint.hostname}:{endpoint.port}/"


def _private_client_host(host: str | None) -> bool:
    if host == "localhost":
        return True
    try:
        ip = ipaddress.IPv4Address(host)
    except ValueError:
        return False
    ranges = ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")
    return any(ip in ipaddress.IPv4Network(network) for network in ranges)


def _is_loopback(host: str | None) -> bool:
    if host == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    mapped = getattr(address, "ipv4_mapped", None)
    return address.is_loopback or bool(mapped and mapped.is_loopback)


def prospective_public_url(value: str | None) -> str | None:
    """Validate saved WSS metadata without using it for transport or advertising."""
    url = _clean_address(value)
    if not url:
        return None
    if "://" not in url and re.fullmatch(r"[^/:]+\.[^/:]+/?", url):
        url = "wss://" + url.rstrip("/") + "/"
    endpoint = urlsplit(url)
    if (endpoint.scheme != "wss" or not endpoint.hostname or endpoint.username is not None
            or "%" in endpoint.hostname or "\\" in url or endpoint.port == 0):
        raise ValueError("Invalid public WebSocket address")
    host = endpoint.hostname.rstrip(".")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not host or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
                               for part in host.split(".")):
            raise ValueError("Invalid relay hostname") from None
    path = unquote(endpoint.path).rstrip("/").split("/")
    if any(segment == "nwc" and len(following) == 64 for segment, following in zip(path, path[1:])):
        raise ValueError("Use the relay base URL without a pairing path")
    return endpoint.geturl()


def _websocket_client_url(value: str | None) -> str:
    url = prospective_public_url(value)
    if not url:
        raise ValueError("Missing WebSocket client address")
    host = urlsplit(url).hostname.rstrip(".")
    try:
        host = socket.inet_ntoa(socket.inet_aton(host))
    except OSError:
        pass
    if not host or _is_loopback(host) or host.endswith(".localhost"):
        raise ValueError("WSS client address must be reachable beyond loopback")
    return url


class LocalNwcRelay:
    def __init__(self, config: dict | None = None, access_pairs=None, receipt_view=None, notification_view=None) -> None:
        legacy_binary = os.getenv("BOLT12_PAY_LOCAL_RELAY_BIN", "").strip()
        self.binary = legacy_binary or "/usr/local/bin/bolt12-pay-nwc-relay"
        self.enabled = (config or {}).get(RELAY_ENABLED_KEY, bool(legacy_binary)) is True
        self.port = None
        self.url = None
        self._state = "disabled" if not self.enabled else "unavailable"
        self.error = None
        self._ready = asyncio.Event()
        self._closing = asyncio.Event()
        self._restart = asyncio.Event()
        self._task = None
        self._process = None
        self._started_at = None
        self.legacy_loopback = os.getenv("BOLT12_PAY_LOCAL_RELAY_LEGACY_LOOPBACK") == "1"
        self.network_test = os.getenv("BOLT12_PAY_RELAY_NETWORK_TEST") == "1"
        self.production_network = os.getenv("BOLT12_PAY_RELAY_NETWORK") == "1"
        self.network_enabled = self.production_network or self.network_test
        self.use_wss = os.getenv("BOLT12_PAY_RELAY_USE_WSS") == "1"
        private_wss = os.getenv("BOLT12_PAY_RELAY_PRIVATE_WSS_URL", "").strip()
        private_wss_valid = not private_wss
        self.private_wss_url = None
        if private_wss and self.network_enabled and not self.legacy_loopback:
            try:
                self.private_wss_url = _websocket_client_url(private_wss)
                private_wss_valid = True
            except ValueError:
                pass
        self.client_bind = os.getenv("BOLT12_PAY_RELAY_CLIENT_BIND", HOST)
        proxy_target = os.getenv("BOLT12_PAY_RELAY_PROXY_TARGET", "")
        self.proxy_target = proxy_target if re.fullmatch(r"[a-zA-Z0-9._-]{1,253}:[0-9]{1,5}", proxy_target) else None
        lan_target = os.getenv("BOLT12_PAY_RELAY_LAN_TARGET", "")
        self.proxy_lan_target = lan_target if re.fullmatch(r"[a-zA-Z0-9._-]{1,253}:[0-9]{1,5}", lan_target) else None
        self.proxy_interface = os.getenv("BOLT12_PAY_RELAY_PROXY_INTERFACE") == "1"
        self.client_port = None
        self._runtime_token = secrets.token_hex(32)
        self._probe_key = secrets.token_bytes(32)
        self._pending_probe = None
        self._pending_private_probe = None
        self._verified_public_url = None
        self._access_pairs = access_pairs or (lambda relay: [])
        self._receipt_view = receipt_view
        self._notification_view = notification_view
        self._policy_lock = asyncio.Lock()
        self._policy_process = None
        self._sent_policy = None
        # Status-only evidence: a cancelled exchange may leave an unread ACK.
        self._policy_status_uncertain_process = None
        self.client_url_override = None
        self.public_wss_url = None
        use_public_address = (config or {}).get(RELAY_USE_PUBLIC_ADDRESS_KEY)
        self.public_address_selection = use_public_address if type(use_public_address) is bool else None
        selection = (config or {}).get(RELAY_SHARED_DOMAIN_KEY)
        self.shared_domain_selection = selection if type(selection) is bool else None
        try:
            self.public_wss_url = prospective_public_url((config or {}).get(RELAY_PUBLIC_URL_KEY))
        except (ValueError, AttributeError):
            pass
        try:
            self.client_url_override = self.validate_client_address(
                (config or {}).get(RELAY_CLIENT_URL_KEY), self.public_wss_url,
            )
        except (ValueError, AttributeError):
            pass
        try:
            port = int(os.getenv("BOLT12_PAY_LOCAL_RELAY_PORT", str(DEFAULT_PORT)))
            if 1024 <= port <= 65535 and Path(self.binary).is_absolute():
                self.port = port
                self.url = f"ws://{HOST}:{port}/"
                if self.legacy_loopback:
                    self.client_bind, self.client_port = HOST, port
                else:
                    client_port = int(os.getenv("BOLT12_PAY_RELAY_CLIENT_PORT", str(port - 1 if port == 65535 else port + 1)))
                    if (
                        1024 <= client_port <= 65535 and client_port != port
                        and (self.client_bind == HOST or (
                            self.network_enabled and self.client_bind != "localhost" and (
                                _private_client_host(self.client_bind)
                                or self.production_network and self.client_bind == "0.0.0.0"
                            )
                        ))
                        and (not self.use_wss or self.network_enabled)
                        and private_wss_valid
                    ):
                        self.client_port = client_port
        except ValueError:
            pass
        self.shared_bridge = SharedRelayBridge(self)

    def status(self) -> dict:
        state = self._state
        if not self.enabled and self.supervising:
            state = "stopping"
        elif state == "ready" and self._process.returncode is not None:
            state = "restarting"
        return {
            "enabled": self.enabled,
            "state": state,
            "scope": ("network" if self.production_network and not self.legacy_loopback else
                      "private-network-test" if self.network_test and not self.legacy_loopback else "loopback"),
            "purpose": "nwc",
            "relay_url": self.url,
            "error": self.error,
        }

    def validate_client_address(self, value: str | None, public_wss_url: str | None) -> str | None:
        url = _clean_address(value)
        if urlsplit(url).scheme != "wss":
            return local_client_url(url)

        url = _websocket_client_url(url)
        configured = {item.rstrip("/") for item in (self.private_wss_url, public_wss_url) if item}
        if not self.network_enabled or self.legacy_loopback or url.rstrip("/") not in configured:
            raise ValueError("Preferred WSS must match a configured relay address")
        return url

    def validate_public_client_address(self, value: str | None) -> str:
        if self.legacy_loopback or not self.client_port:
            raise ValueError("Public WSS requires the secured network relay")
        return _websocket_client_url(value)

    def public_probe_origin(self) -> str | None:
        if not self.public_wss_url:
            return None
        endpoint = urlsplit(self.public_wss_url)
        return f"wss://{endpoint.netloc}"

    def set_public_wss_url(self, url: str | None) -> None:
        if url != self.public_wss_url:
            self.shared_bridge.invalidate()
            self._pending_probe = self._verified_public_url = None
            self._pending_private_probe = None
            self.public_wss_url = url
            self.shared_bridge.update_origin()

    def set_shared_domain_selection(self, value):
        if value is not self.shared_domain_selection:
            self.shared_bridge.invalidate()
            self._pending_probe = self._verified_public_url = None
            self._pending_private_probe = None
            self.shared_domain_selection = value
            self.shared_bridge.update_origin()

    @property
    def public_verified(self) -> bool:
        return bool(self.public_wss_url and self.public_wss_url == self._verified_public_url
                    and self.status()["state"] == "ready"
                    and (self.shared_domain_selection is not True or self.shared_bridge.ready()))

    def begin_public_probe(self, session: str) -> dict:
        url = self.validate_public_client_address(self.public_wss_url)
        if (not session or self.status()["state"] != "ready"
                or (self.shared_domain_selection is True and not self.shared_bridge.ready())):
            raise ValueError("Relay proof is unavailable")
        challenge = secrets.token_hex(32)
        self._pending_probe = (session, url, challenge, time.monotonic() + PROBE_LIFETIME)
        self._verified_public_url = None
        return {"url": url.rstrip("/") + PROBE_PATH, "challenge": challenge}

    def confirm_public_probe(self, session: str, proof: str) -> bool:
        pending = self._pending_probe
        if not session or pending is None or session != pending[0]:
            return False
        self._pending_probe = None
        _, url, challenge, expires = pending
        expected = hmac.new(self._probe_key, challenge.encode("ascii"), hashlib.sha256).hexdigest()
        if self.shared_domain_selection is True:
            expected = self.shared_bridge.route_proof(expected)
        if (time.monotonic() >= expires or url != self.public_wss_url or self.status()["state"] != "ready"
                or (self.shared_domain_selection is True and not self.shared_bridge.ready())
                or not re.fullmatch(r"[0-9a-f]{64}", proof) or not hmac.compare_digest(expected, proof)):
            return False
        self._verified_public_url = url
        return True

    def invalidate_private_probe(self):
        self._pending_private_probe = None

    def private_probe_target(self) -> str | None:
        # Never probe the privileged runtime/legacy listener or the shared
        # public route. The existing private client configuration owns this.
        if self.legacy_loopback or self.use_public_address or not self.client_port:
            return None
        url = self.local_client_address
        if not url or (self.public_wss_url and url.rstrip("/") == self.public_wss_url.rstrip("/")):
            return None
        endpoint = urlsplit(url)
        if _is_loopback(endpoint.hostname) and endpoint.port == self.port:
            return None
        return url

    def begin_private_probe(self, session: str, target: str) -> dict:
        if not session or not target or target != self.private_probe_target() or self.status()["state"] != "ready":
            raise ValueError("Private relay proof unavailable")
        now = time.monotonic()
        pending = self._pending_private_probe
        if pending and pending[3] > now and pending[4] is self._process:
            raise ValueError("Private relay proof busy")
        challenge = secrets.token_hex(32)
        self._pending_private_probe = (session, target, challenge, now + PROBE_LIFETIME, self._process)
        return {"url": target.rstrip("/") + PROBE_PATH, "challenge": challenge}

    def confirm_private_probe(self, session: str, target: str, proof: str) -> bool:
        pending = self._pending_private_probe
        if not session or pending is None or session != pending[0]:
            return False
        self._pending_private_probe = None
        _, url, challenge, expires, process = pending
        expected = hmac.new(self._probe_key, challenge.encode("ascii"), hashlib.sha256).hexdigest()
        return bool(target and target == url == self.private_probe_target()
                    and process is self._process and self.status()["state"] == "ready"
                    and time.monotonic() < expires and re.fullmatch(r"[0-9a-f]{64}", proof)
                    and hmac.compare_digest(expected, proof))

    def receipt_url(self) -> str | None:
        try:
            public = urlsplit(self.validate_public_client_address(self.public_wss_url))
        except ValueError:
            return None
        # A separate fixed path on the public origin; never a pairing path.
        return public._replace(path="/zap-receipts").geturl()

    def notification_url(self) -> str | None:
        if receipt := self.receipt_url():
            public = urlsplit(receipt)
            host = public.netloc
            if public.port == 443:
                host = f"[{public.hostname}]" if ":" in public.hostname else public.hostname
            return public._replace(netloc=host, path="/zap-notifications").geturl()
        return None

    @property
    def use_public_address(self) -> bool:
        if self.public_address_selection is not None:
            return self.public_address_selection
        # Older configurations selected public WSS by repeating its URL.
        override = self.client_url_override
        if override and urlsplit(override).scheme == "wss":
            return bool(self.public_wss_url and override.rstrip("/") == self.public_wss_url.rstrip("/"))
        return not self.private_wss_url and self.use_wss and self.network_test and not self.legacy_loopback

    @property
    def preferred_client_url(self) -> str | None:
        if not self.client_port:
            return None
        if self.use_public_address:
            return self.public_wss_url if self.public_verified else None
        return self.local_client_address

    @property
    def local_client_address(self) -> str | None:
        if not self.client_port:
            return None
        if self.client_url_override and urlsplit(self.client_url_override).scheme == "ws":
            target = urlsplit(self.client_url_override)
            if self.legacy_loopback:
                return self.client_url_override if _is_loopback(target.hostname) else None
            loopback = _is_loopback(target.hostname)
            if (loopback and target.port == self.port) or (not loopback and not self.network_enabled):
                return None
            return self.client_url_override
        if self.client_bind == "0.0.0.0":
            return self.private_wss_url
        return self.private_wss_url or f"ws://{self.client_bind}:{self.client_port}/"

    def advertised_client_url(self, *, local_request: bool) -> str | None:
        url = self.preferred_client_url
        if url and (local_request or not _is_loopback(urlsplit(url).hostname)):
            return url
        return None

    def runtime_headers(self) -> dict | None:
        if not self.legacy_loopback:
            return {"Authorization": f"Bearer {self._runtime_token}"}
        return None

    def owns_connection(self, item: dict) -> bool:
        if not self.url or item.get("relay_source") != "integrated":
            return False
        stored = item.get("relay_runtime_url", item.get("relay_url"))
        if self.legacy_loopback:
            return stored == self.url and item.get("relay_access") != PAIR_RELAY_ACCESS
        if item.get("relay_access") != PAIR_RELAY_ACCESS:
            return False
        # A secured local pair belongs to this instance, not its old port.
        # Never adopt external endpoints or legacy unauthenticated pairs.
        try:
            endpoint = urlsplit(stored or "")
            return (endpoint.scheme == "ws" and endpoint.hostname == HOST
                    and endpoint.port is not None and endpoint.port > 0
                    and endpoint.path == "/" and not endpoint.query
                    and not endpoint.fragment and endpoint.username is None
                    and endpoint.password is None)
        except (ValueError, TypeError):
            return False

    def addresses(self) -> dict:
        return {
            "runtime_url": self.url,
            "local_client_url": self.local_client_address,
            "public_wss_url": self.public_wss_url,
            "public_verified": self.public_verified,
            "client_bind": self.client_bind if self.client_port and not self.legacy_loopback else None,
            "client_port": self.client_port if not self.legacy_loopback else None,
            "proxy_target": self.proxy_target if self.client_port and not self.legacy_loopback else None,
            "proxy_lan_target": self.proxy_lan_target if self.client_port and not self.legacy_loopback else None,
            "proxy_interface": bool(self.proxy_interface and self.client_port and not self.legacy_loopback),
            "preferred_client_url": self.client_url_override,
            "use_public_address": self.use_public_address,
            "effective_client_url": self.preferred_client_url,
        }

    def fail(self, reason: str) -> None:
        self.shared_bridge.invalidate()
        self.error = reason
        self._state = "unavailable"

    def uses_endpoint(self, url: str) -> bool:
        """Avoid taking over an external NWC relay already configured here."""
        try:
            endpoint = urlsplit(url)
            hosts = {HOST, "localhost", self.client_bind}
            reserved = {value for value in (self.port, self.client_port) if value is not None}
            return (endpoint.scheme in ("ws", "wss")
                    and endpoint.hostname in hosts and endpoint.port in reserved)
        except ValueError:
            return False

    def start(self) -> None:
        if not self.enabled or self.supervising:
            return
        if not self.url or not self.client_port:
            self.fail("invalid_configuration")
            return
        self.error = None
        self._closing.clear()
        self._restart.clear()
        self._ready.clear()
        self._state = "starting"
        self._task = asyncio.create_task(self._run())

    def restart(self) -> None:
        if self.supervising:
            self.shared_bridge.invalidate()
            self._state = "restarting"
            self._ready.clear()
            self._restart.set()

    @property
    def supervising(self) -> bool:
        return self._task is not None and not self._task.done()

    async def close(self) -> None:
        withdrawn = self.shared_bridge.invalidate()
        self._closing.set()
        self._ready.set()
        if self._task is not None:
            await self._task
            self._task = None
        await self.shared_bridge.wait_drained(withdrawn)
        self.error = None
        self._state = "stopped" if self.enabled else "disabled"
        self._ready.set()

    async def wait_ready(self) -> bool:
        await self._ready.wait()
        return self.enabled and not self._closing.is_set() and self._state == "ready"

    async def metrics(self) -> dict:
        if self.status()["state"] != "ready":
            return {}
        process, started = self._process, self._started_at
        values = {"uptime_seconds": int(time.monotonic() - started)}
        try:
            # statm reports resident pages for this child only.
            resident = Path(f"/proc/{process.pid}/statm").read_text().split()[1]
            values["rss_bytes"] = int(resident) * os.sysconf("SC_PAGE_SIZE")
        except (OSError, ValueError, IndexError):
            pass
        try:
            async with httpx.AsyncClient(trust_env=False, timeout=0.6) as client:
                response = await client.get(f"http://{HOST}:{self.port}/healthz")
                data = response.raise_for_status().json()
            for key in ("active_connections", "stored_events", "receipt_events", "receipt_connections",
                        "notification_events", "notification_connections"):
                value = data.get(key)
                if type(value) is int and value >= 0:
                    values[key] = value
        except (httpx.HTTPError, ValueError, AttributeError):
            pass  # An older child or an unavailable metric has no numeric value.
        return values if process is self._process and self.status()["state"] == "ready" else {}

    async def _run(self) -> None:
        try:
            # Keep ownership of the endpoint across child restarts so pending
            # NWC frames cannot be delivered to a replacement service.
            with ExitStack() as stack:
                endpoints = [(HOST, self.port)]
                if not self.legacy_loopback:
                    endpoints.append((self.client_bind, self.client_port))
                fds = []
                for endpoint in endpoints:
                    listener = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
                    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    listener.bind(endpoint)
                    listener.listen(32)
                    fds.append(listener.fileno())
                while not self._closing.is_set():
                    await self._serve_once(fds)
                    if self._closing.is_set() or self.error:
                        break
                    self._state = "restarting"
                    if self._restart.is_set():
                        self._restart.clear()
                        continue
                    try:
                        await asyncio.wait_for(self._closing.wait(), RESTART_DELAY)
                    except TimeoutError:
                        pass
        except OSError as exc:
            self.fail("bind_failed")
            print(f"[Local NWC relay] Could not reserve relay endpoint ({type(exc).__name__})", flush=True)
        finally:
            self._ready.set()

    def _access_frame(self, pairs: list[dict[str, str]]) -> bytes:
        frame = {
            "runtime": hashlib.sha256(self._runtime_token.encode("ascii")).hexdigest(),
            "probe_key": self._probe_key.hex(),
            "pairs": sorted(({key: pair[key] for key in ("wallet", "client", "digest")} for pair in pairs),
                            key=lambda pair: (pair["wallet"], pair["client"], pair["digest"])),
        }
        if self._receipt_view and self.receipt_url():
            receipts = self._receipt_view()
            if receipts is not None:
                frame["receipts"] = receipts
        if self._notification_view and (url := self.notification_url()):
            notifications = self._notification_view()
            if notifications is not None:
                frame["notifications"] = {**notifications, "url": url}
        return json.dumps(frame, separators=(",", ":"), sort_keys=True).encode("ascii") + b"\n"

    def confirmed_pair_grants(self):
        """Read-only policy snapshot: None means the evidence is incomplete.

        Never return policy frames or capabilities through the management API.
        A stopped generation with drained ingress has no remaining grants.
        """
        bridge = self.shared_bridge
        if self._policy_lock.locked() or any(
            kind == "pair" and not task.done()
            and (digest not in bridge.digests or
                 ((stop := bridge.stops.get(task)) is not None and stop.is_set()))
            for task, (kind, digest) in bridge.active.items()
        ):
            return None
        process = self._process
        if process is None:
            return () if self._policy_process is None and not bridge.digests else None
        if (self._policy_process is not process or process.returncode is not None
                or self._closing.is_set() or self._restart.is_set()
                or self.status()["state"] != "ready"):
            return None
        if self.legacy_loopback:
            return ()  # no pair capabilities on the legacy loopback listener
        if (bridge.process is not process or not self._sent_policy
                or self._policy_status_uncertain_process is process):
            return None
        try:
            pairs = json.loads(self._sent_policy)["pairs"]
            if not isinstance(pairs, list) or not all(
                isinstance(pair, dict) and all(isinstance(pair.get(key), str)
                for key in ("wallet", "client", "digest")) for pair in pairs
            ):
                return None
            if not bridge.digests.issubset({pair["digest"] for pair in pairs}):
                return None
            return tuple(pairs)
        except (ValueError, KeyError, TypeError):
            return None

    async def refresh_access(self, *, required_client: str | None = None) -> bool:
        if self.legacy_loopback:
            return required_client is None and self.status()["state"] == "ready"
        async with self._policy_lock:
            process = self._process
            if process is None or process is not self._policy_process or process.returncode is not None:
                return False
            if self.status()["state"] != "ready":
                # The previous generation may still be closing its sockets.
                await process.wait()
                return False
            exchange_in_flight = False
            try:
                pairs = self._access_pairs(self)
                frame = self._access_frame(pairs)
                snapshot = self.shared_bridge.snapshot(pairs, frame)
                withdrawn = self.shared_bridge.restrict(snapshot)
                if frame != self._sent_policy:
                    exchange_in_flight = True
                    process.stdin.write(frame)
                    await asyncio.wait_for(process.stdin.drain(), START_TIMEOUT)
                    if await asyncio.wait_for(process.stdout.readline(), START_TIMEOUT) != b"policy-ok\n":
                        raise OSError("relay policy not acknowledged")
                    self._sent_policy = frame
                    exchange_in_flight = False
                    trace_runtime("policy_applied", pairs=len(pairs))
                else:
                    trace_runtime("policy_unchanged", pairs=len(pairs))
                # Go has revoked the grants; finish the affected ASGI sessions
                # before reporting the update or admitting any new grants.
                await self.shared_bridge.wait_drained(withdrawn)
                if (process is not self._policy_process or self.status()["state"] != "ready"
                        or self._closing.is_set() or self._restart.is_set()):
                    return False
                await self.shared_bridge.wait_drained(self.shared_bridge.acknowledge(process, snapshot))
                return (
                    self.status()["state"] == "ready"
                    and (required_client is None or any(pair["client"] == required_client for pair in pairs))
                )
            except asyncio.CancelledError:
                if exchange_in_flight:
                    self._policy_status_uncertain_process = process
                self.shared_bridge.invalidate()
                if self.shared_bridge.origin:
                    # An interrupted policy exchange cannot establish which
                    # ACK belongs to which frame. Stop this generation.
                    self._ready.clear()
                    self._state = "restarting"
                    try:
                        process.kill()
                    except ProcessLookupError:
                        pass
                raise
            except Exception:
                self.shared_bridge.invalidate()
                # Any failed policy construction or acknowledgement can leave
                # stale access installed. Fail closed, including unexpected
                # projection errors; cancellation still propagates.
                self._ready.clear()
                self._state = "restarting"
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
                await process.wait()
                print("[Local NWC relay] Access update failed; child stopped", flush=True)
                trace_runtime("policy_failed")
                return False

    async def _serve_once(self, fds: list[int]) -> None:
        command = [self.binary, f"-listen-fd={fds[0]}"]
        if not self.legacy_loopback:
            command.append(f"-client-fd={fds[1]}")
        try:
            process = await asyncio.create_subprocess_exec(
                *command, pass_fds=tuple(fds), cwd="/",
                env={"GOMEMLIMIT": "64MiB"},
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
        except OSError as exc:
            self.fail("binary_missing" if isinstance(exc, FileNotFoundError) else "start_failed")
            print(f"[Local NWC relay] Could not start ({type(exc).__name__})", flush=True)
            return

        self._process = process
        try:
            async with self._policy_lock:
                expected = b"ready\n"
                if not self.legacy_loopback:
                    expected = b"ready-secured\n"
                    pairs = self._access_pairs(self)
                    self._sent_policy = self._access_frame(pairs)
                    snapshot = self.shared_bridge.snapshot(pairs, self._sent_policy)
                    process.stdin.write(self._sent_policy)
                    await asyncio.wait_for(process.stdin.drain(), START_TIMEOUT)
                line = await asyncio.wait_for(process.stdout.readline(), START_TIMEOUT)
                if line != expected or process.returncode is not None:
                    self.fail("start_failed")
                    print("[Local NWC relay] Child exited before readiness", flush=True)
                    return
                if self._closing.is_set() or self._restart.is_set():
                    return
                self._policy_process = process
                self._started_at = time.monotonic()
                self._state = "ready"
                if not self.legacy_loopback:
                    self.shared_bridge.acknowledge(process, snapshot)
                self._ready.set()
            print("[Local NWC relay] Ready", flush=True)

            exited = asyncio.create_task(process.wait())
            closing = asyncio.create_task(self._closing.wait())
            restarting = asyncio.create_task(self._restart.wait())
            signals = (exited, closing, restarting)
            try:
                await asyncio.wait(signals, return_when=asyncio.FIRST_COMPLETED)
                if exited.done() and not self._closing.is_set():
                    self._state = "restarting"
                    print(f"[Local NWC relay] Child exited ({exited.result()}); restarting", flush=True)
            finally:
                for task in signals:
                    task.cancel()
                await asyncio.gather(*signals, return_exceptions=True)
        except (TimeoutError, ValueError, OSError):
            self.fail("start_failed")
            print("[Local NWC relay] Readiness check failed", flush=True)
        finally:
            withdrawn = self.shared_bridge.invalidate()
            if not self._closing.is_set():
                self._ready.clear()
            if not self.error and self._closing.is_set():
                self._state = "stopping"
            process.stdin.close()
            try:
                await asyncio.wait_for(process.wait(), STOP_TIMEOUT)
            except TimeoutError:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
                await process.wait()
            # No previous-generation forwarding owner may survive into ready.
            await self.shared_bridge.wait_drained(withdrawn)
            self._policy_process = None
            self._policy_status_uncertain_process = None
            self._process = None
