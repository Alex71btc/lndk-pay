"""Opt-in experimental same-HTTP-service ingress; never a general proxy."""

import asyncio
import hashlib
import hmac
import secrets
import json
import logging
import os
import re
import time
from urllib.parse import unquote, urlsplit

import httpx
from fastapi import Request, WebSocket
from fastapi.responses import Response
from websockets.exceptions import ConnectionClosed, WebSocketException

from . import setup_config
from .zap_relay_security import _NoRedirectConnect

BASE = "/relay/ws"
PROBE = BASE + "/.well-known/bolt12-pay-relay-check"
RECEIPTS = "/zap-receipts"
NOTIFICATIONS = "/zap-notifications"
PAIR_MARKER = "shared-domain-v1"
MAX_MESSAGE = 1 << 20
MAX_METADATA = 16384
LIMITS = {"pair": 16, "probe": 1, "receipts": 4, "notifications": 4}
PAIR_PATH = re.compile(re.escape(BASE) + r"/nwc/([0-9a-f]{64})")
_PRIVATE_LOG = logging.Logger("shared-relay-silent")
_PRIVATE_LOG.addHandler(logging.NullHandler())
_PRIVATE_LOG.propagate = False


class _NoCapabilityLogging(logging.Filter):
    def filter(self, record):
        try:
            message = record.getMessage()
            # Uvicorn escapes request paths; suppress protocol records rather
            # than attempting to rewrite the bearer capability in-place.
            for _ in range(3):
                message = unquote(message)
            return not any(path in message.lower() for path in (BASE, RECEIPTS, NOTIFICATIONS))
        except Exception:
            return False


def install_log_filter():
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access", "uvicorn.asgi", "httpx", "httpcore"):
        logger = logging.getLogger(name)
        for target in (logger, *logger.handlers):
            if not any(isinstance(f, _NoCapabilityLogging) for f in target.filters):
                target.addFilter(_NoCapabilityLogging())


def configured_origin(value):
    """Only explicit canonical public HTTPS/WSS origin and fixed prefix."""
    try:
        parts = urlsplit(value)
        if (parts.scheme != "wss" or parts.path != BASE or parts.username is not None
                or parts.query or parts.fragment or parts.port is not None
                or value != f"wss://{parts.hostname}{BASE}"
                or not setup_config.startos_public_domain(f"https://{parts.hostname}")):
            return None
        return value
    except (ValueError, TypeError):
        return None


def route(scope):
    """Reject ambiguous normalization, query strings and all other paths."""
    path = scope.get("path", "")
    try:
        if scope.get("query_string") or scope.get("raw_path") != path.encode("utf-8"):
            return None
    except (UnicodeError, AttributeError):
        return None
    if match := PAIR_PATH.fullmatch(path):
        return "pair", hashlib.sha256(match[1].encode("ascii")).hexdigest(), "/nwc/" + match[1]
    if path == PROBE:
        return "probe", "", "/.well-known/bolt12-pay-relay-check"
    if path == RECEIPTS:
        return "receipts", "", RECEIPTS
    if path == NOTIFICATIONS:
        return "notifications", "", NOTIFICATIONS
    return None


class SharedRelayBridge:
    def __init__(self, relay):
        self.relay = relay
        self._route_proof_key = secrets.token_bytes(32)
        self.prototype_origin = configured_origin(os.getenv("BOLT12_PAY_SHARED_RELAY_PROTOTYPE_URL", ""))
        self.update_origin()
        self.bounded = os.getenv("BOLT12_PAY_SHARED_RELAY_BOUNDED") == "1"
        self.single_worker = os.getenv("WEB_CONCURRENCY", "1") == "1"
        self.receipts_opt_in = os.getenv("BOLT12_PAY_SHARED_RELAY_RECEIPTS") == "1"
        self.notifications_opt_in = os.getenv("BOLT12_PAY_SHARED_RELAY_NOTIFICATIONS") == "1"
        self.digests = frozenset()
        self.views = frozenset()
        self.process = None
        self.active = {}
        self.closing = set()
        self.stops = {}
        self.rate_window = 0
        self.rate_count = 0

    @property
    def persisted(self):
        return getattr(self.relay, "shared_domain_selection", None) is True

    @property
    def origin(self):
        selection = getattr(self.relay, "shared_domain_selection", None)
        if selection is True:
            return self._persisted_origin
        # Preserve the isolated prototype's explicit environment contract only
        # where no persisted selection has been made.
        return self.prototype_origin if selection is None else None

    def update_origin(self):
        self._persisted_origin = configured_origin(self.relay.public_wss_url) if self.persisted else None

    def supported(self):
        relay = self.relay
        return bool(self.bounded and self.single_worker and not relay.legacy_loopback
                    and relay.client_bind in ("127.0.0.1", "0.0.0.0")
                    and relay.client_port and relay.port and relay.client_port != relay.port)

    def configured(self):
        relay = self.relay
        return bool(self.origin and self.supported() and relay.public_wss_url == self.origin
                    and (self.persisted or relay.public_address_selection is True))

    def route_proof(self, proof):
        # Distinguish the shared HTTP ingress from a separately routed Go
        # listener. Keep the existing challenge, proof length and browser API.
        return hmac.new(self._route_proof_key, proof.encode("ascii"), hashlib.sha256).hexdigest()

    def issue_for(self, url):
        return (self.configured() and self.relay.public_address_selection is True and url == self.origin
                and self.relay.public_verified and self.ready())

    def matches_pair(self, item):
        return (self.origin is not None and item.get("shared_relay_ingress") == PAIR_MARKER
                and item.get("relay_url") == self.origin)

    def ready(self):
        relay = self.relay
        return (self.configured() and self.process is not None and self.process is relay._policy_process
                and relay.enabled and not relay._closing.is_set() and not relay._restart.is_set()
                and relay.status()["state"] == "ready")

    def snapshot(self, pairs, frame):
        if not self.configured():
            return frozenset(), frozenset()
        if isinstance(frame, bytes):
            frame = json.loads(frame)
        digests = frozenset(pair["digest"] for pair in pairs if pair.get("shared_ingress") is True)
        views = {"probe"}
        if (self.persisted or self.receipts_opt_in) and "receipts" in frame:
            views.add("receipts")
        if (self.persisted or self.notifications_opt_in) and "notifications" in frame:
            views.add("notifications")
        return digests, frozenset(views)

    def restrict(self, snapshot):
        """Withdraw obsolete grants before awaiting Go's policy ACK."""
        self.digests &= snapshot[0]
        self.views &= snapshot[1]
        return self._disconnect_removed()

    def acknowledge(self, process, snapshot):
        self.process = process
        self.digests, self.views = snapshot if self.configured() else (frozenset(), frozenset())
        return self._disconnect_removed()

    def invalidate(self):
        # A previous generation cannot attest the experimental ingress.
        if self.origin and self.relay.public_wss_url == self.origin:
            self.relay._pending_probe = self.relay._verified_public_url = None
        self.process = None
        self.digests = self.views = frozenset()
        return self._disconnect_removed()

    def _allowed(self, kind, digest):
        return digest in self.digests if kind == "pair" else kind in self.views

    def _disconnect_removed(self):
        withdrawn = set()
        for task, (kind, digest) in list(self.active.items()):
            if not self.configured() or self.process is None or not self._allowed(kind, digest):
                withdrawn.add(task)
                if stop := self.stops.get(task):
                    # Stop forwarding without cancelling Uvicorn's ASGI owner.
                    stop.set()
                elif not task.done() and not task.cancelling() and task not in self.closing:
                    # Bounded HTTP metadata requests have no forwarding worker.
                    task.cancel()
        return withdrawn

    async def wait_drained(self, withdrawn):
        """Completion barrier for only the withdrawn sessions, not other clients."""
        pending = set(withdrawn) - {asyncio.current_task()}
        if pending:
            # Waiting must not cancel their cleanup when a supervisor is cancelled.
            await asyncio.wait(pending)

    def reserve(self, kind, digest):
        if not self.ready() or not self._allowed(kind, digest):
            return False
        if sum(k == kind for k, _ in self.active.values()) >= LIMITS[kind]:
            return False
        now = time.monotonic()
        if now - self.rate_window >= 1:
            self.rate_window, self.rate_count = now, 0
        if self.rate_count >= 40:
            return False
        self.rate_count += 1
        self.active[asyncio.current_task()] = (kind, digest)
        return True

    def release(self):
        task = asyncio.current_task()
        self.active.pop(task, None)
        self.closing.discard(task)
        self.stops.pop(task, None)

    @staticmethod
    async def _close_upstream(upstream):
        """Graceful local close, with an explicit transport abort on stall."""
        close = asyncio.create_task(upstream.close())
        try:
            done, _ = await asyncio.wait({close}, timeout=2)
            if not done:
                upstream.fail_connection()
                upstream.transport.abort()
            await close
        except BaseException:
            upstream.fail_connection()
            upstream.transport.abort()
            close.cancel()
            await asyncio.gather(close, return_exceptions=True)
            raise

    @staticmethod
    async def _close_socket(socket, code):
        # Uvicorn owns the downstream transport. Return the ASGI callable on a
        # stalled handshake so Uvicorn closes it; don't leave an orphan send.
        close = asyncio.create_task(socket.close(code=code))
        try:
            done, _ = await asyncio.wait({close}, timeout=2)
            if done:
                await close
        finally:
            try:
                if not close.done():
                    close.cancel()
                    # websockets 12 may consume cancellation while waiting for its
                    # transfer task, then shield its connection-close task. Cancel
                    # the remaining ASGI send as well, rather than waiting on a peer.
                    await asyncio.wait({close}, timeout=.1)
            finally:
                if not close.done():
                    close.cancel()
                await asyncio.gather(close, return_exceptions=True)

    async def websocket(self, socket, target):
        kind, digest, path = target
        if not self.reserve(kind, digest):
            await socket.close(code=1008)
            return
        owner = asyncio.current_task()
        stop = self.stops[owner] = asyncio.Event()
        accepted = False
        upstream = None
        pumps = []
        close_code = 1001

        def permitted():
            return not stop.is_set() and self.ready() and self._allowed(kind, digest)

        async def forward():
            nonlocal upstream, accepted, pumps
            # No redirects, caller headers, proxy configuration, runtime token,
            # or arbitrary destination. The supervisor owns this listener.
            upstream = await _NoRedirectConnect(
                f"ws://127.0.0.1:{self.relay.client_port}{path}",
                logger=_PRIVATE_LOG, open_timeout=2, close_timeout=1,
                max_size=MAX_MESSAGE, max_queue=1, compression=None,
                ping_interval=20, ping_timeout=20,
            )
            if not permitted():
                return 1008
            await socket.accept()
            accepted = True

            async def to_relay():
                while permitted():
                    message = await socket.receive()
                    if message["type"] == "websocket.disconnect":
                        return 1000
                    # Stop even if a frame arrives concurrently with revocation.
                    if not permitted():
                        return 1001
                    value = message.get("text")
                    if value is None:
                        return 1003
                    if len(value.encode("utf-8")) > MAX_MESSAGE:
                        return 1009
                    await asyncio.wait_for(upstream.send(value), 5)
                return 1001

            async def from_relay():
                while permitted():
                    value = await upstream.recv()
                    if not permitted():
                        return 1001
                    if not isinstance(value, str):
                        return 1003
                    if kind == "probe" and self.persisted:
                        if not re.fullmatch(r"[0-9a-f]{64}", value):
                            return 1003
                        value = self.route_proof(value)
                    await asyncio.wait_for(socket.send_text(value), 5)
                return 1001

            pumps = [asyncio.create_task(to_relay()), asyncio.create_task(from_relay())]
            done, _ = await asyncio.wait(pumps, return_when=asyncio.FIRST_COMPLETED)
            return next(iter(done)).result()

        worker = asyncio.create_task(forward())
        stopping = asyncio.create_task(stop.wait())
        try:
            done, _ = await asyncio.wait((worker, stopping), return_when=asyncio.FIRST_COMPLETED)
            if worker in done and not stop.is_set():
                close_code = worker.result()
        except ConnectionClosed as exc:
            close_code = exc.code if exc.code in (1000, 1001, 1003, 1008, 1009, 1011, 1012, 1013) else 1001
        except Exception:
            # Never log an exception containing a capability URL.
            close_code = 1011
        except asyncio.CancelledError:
            close_code = 1001
        finally:
            self.closing.add(owner)
            stop.set()
            try:
                for task in (worker, stopping, *pumps):
                    if not task.done():
                        task.cancel()
                await asyncio.gather(worker, stopping, *pumps, return_exceptions=True)
                try:
                    if upstream is not None:
                        await self._close_upstream(upstream)
                finally:
                    await self._close_socket(socket, close_code if accepted else 1008)
            except asyncio.CancelledError:
                if upstream is not None:
                    upstream.fail_connection()
                    upstream.transport.abort()
                raise
            except Exception:
                pass
            finally:
                self.release()

    async def metadata(self, request, target):
        kind, digest, path = target
        if (kind not in ("pair", "notifications")
                or request.headers.get("accept") != "application/nostr+json"
                or not self.reserve(kind, digest)):
            return Response(status_code=404)
        try:
            async with httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=2) as client:
                async with client.stream("GET", f"http://127.0.0.1:{self.relay.client_port}{path}",
                                         headers={"Accept": "application/nostr+json", "Accept-Encoding": "identity"}) as result:
                    if result.status_code != 200 or not result.headers.get("content-type", "").startswith("application/nostr+json"):
                        return Response(status_code=404)
                    data = bytearray()
                    async for chunk in result.aiter_raw(chunk_size=4096):
                        data.extend(chunk)
                        if len(data) > MAX_METADATA:
                            return Response(status_code=404)
                    if not self.ready() or not self._allowed(kind, digest):
                        return Response(status_code=404)
                    return Response(bytes(data), media_type="application/nostr+json",
                                    headers={"Cache-Control": "no-store"})
        except (Exception, asyncio.CancelledError):
            return Response(status_code=404)
        finally:
            self.release()


def register(app):
    install_log_filter()

    @app.websocket(BASE + "/nwc/{capability}")
    @app.websocket(PROBE)
    @app.websocket(RECEIPTS)
    @app.websocket(NOTIFICATIONS)
    async def shared_relay_socket(websocket: WebSocket):
        target = route(websocket.scope)
        bridge = getattr(getattr(app.state, "local_nwc_relay", None), "shared_bridge", None)
        if not target or not bridge:
            await websocket.close(code=1008)
            return
        await bridge.websocket(websocket, target)

    @app.get(BASE + "/nwc/{capability}", include_in_schema=False)
    @app.get(BASE + "/nwc/{capability}/", include_in_schema=False)
    @app.get(NOTIFICATIONS, include_in_schema=False)
    @app.get(NOTIFICATIONS + "/", include_in_schema=False)
    async def shared_relay_metadata(request: Request):
        target = route(request.scope)
        bridge = getattr(getattr(app.state, "local_nwc_relay", None), "shared_bridge", None)
        if not target or not bridge:
            return Response(status_code=404)
        return await bridge.metadata(request, target)
