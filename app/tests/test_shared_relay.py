"""Network-free tests of the opt-in ingress; real relay tests are separate."""
import asyncio
import hashlib
import json
import logging
import os
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi import FastAPI

from backend import shared_relay as bridge

ORIGIN = "wss://example.com/relay/ws"
TOKEN = "a" * 64
OLD = "b" * 64


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def scope(path, raw=None, query=b""):
    return {"path": path, "raw_path": path.encode() if raw is None else raw, "query_string": query}


def fixture(**env):
    process = SimpleNamespace(returncode=None)
    relay = SimpleNamespace(legacy_loopback=False, client_bind="127.0.0.1",
                            client_port=18476, port=18475, public_address_selection=True,
                            public_wss_url=ORIGIN, public_verified=True, enabled=True,
                            _policy_process=process, _closing=asyncio.Event(), _restart=asyncio.Event(),
                            status=lambda: {"state": "ready"})
    with patch.dict(os.environ, {"BOLT12_PAY_SHARED_RELAY_PROTOTYPE_URL": ORIGIN,
                                "BOLT12_PAY_SHARED_RELAY_BOUNDED": "1", **env}, clear=True):
        return bridge.SharedRelayBridge(relay), process


def pair(token, marked=False):
    return {"digest": digest(token), "wallet": "1" * 64, "client": "2" * 64,
            **({"shared_ingress": True} if marked else {})}


class SharedRelayTests(unittest.IsolatedAsyncioTestCase):
    def test_strict_route_and_admin_separation(self):
        path = bridge.BASE + "/nwc/" + TOKEN
        self.assertEqual(bridge.route(scope(path)), ("pair", digest(TOKEN), "/nwc/" + TOKEN))
        for bad in ("/relay", "/relay/ws", "/api/admin/relay", "/relay/ws/healthz",
                    path + "/", path + "/../healthz", path.replace("a", "A"),
                    "/nostr-relay/nwc/" + TOKEN, "/relay/ws/nwc/" + "a" * 63):
            self.assertIsNone(bridge.route(scope(bad)))
        self.assertIsNone(bridge.route(scope(path, raw=path.replace("/nwc/", "/%6ewc/").encode())))
        self.assertIsNone(bridge.route(scope(path, query=b"x=y")))
        app = FastAPI()
        @app.get("/relay")
        def manager():
            return {}
        bridge.register(app)
        routes = [r for r in app.routes if r.path == "/relay"]
        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0].methods, {"GET"})
        self.assertFalse(any("{path:path}" in r.path for r in app.routes))

    def test_off_and_invalid_configuration(self):
        for env in (
            {"BOLT12_PAY_SHARED_RELAY_PROTOTYPE_URL": ""},
            {"BOLT12_PAY_SHARED_RELAY_BOUNDED": ""},
            {"WEB_CONCURRENCY": "2"},
            {"BOLT12_PAY_SHARED_RELAY_PROTOTYPE_URL": "wss://example.com/relay"},
            {"BOLT12_PAY_SHARED_RELAY_PROTOTYPE_URL": "wss://127.0.0.1/relay/ws"},
            {"BOLT12_PAY_SHARED_RELAY_PROTOTYPE_URL": "wss://example.local/relay/ws"},
            {"BOLT12_PAY_SHARED_RELAY_PROTOTYPE_URL": "wss://example.com:443/relay/ws"},
        ):
            b, process = fixture(**env)
            b.acknowledge(process, b.snapshot([pair(TOKEN, True)], {}))
            self.assertFalse(b.configured())
            self.assertFalse(b.issue_for(ORIGIN))
        for field, value in (("legacy_loopback", True), ("client_port", 18475),
                             ("client_bind", "192.168.1.5"), ("public_address_selection", None),
                             ("public_wss_url", "wss://other.example.com/relay/ws")):
            b, process = fixture()
            setattr(b.relay, field, value)
            b.acknowledge(process, b.snapshot([pair(TOKEN, True)], {}))
            self.assertFalse(b.configured())

    async def test_old_pairs_never_admitted_and_probe_requires_ack(self):
        b, process = fixture()
        snap = b.snapshot([pair(TOKEN, True), pair(OLD)], {})
        self.assertFalse(b.reserve("pair", digest(TOKEN)))
        b.acknowledge(process, snap)
        self.assertTrue(b.issue_for(ORIGIN))
        self.assertFalse(b.reserve("pair", digest(OLD)))
        self.assertFalse(b.matches_pair({"relay_url": ORIGIN}))
        self.assertFalse(b.matches_pair({"relay_url": "wss://example.net/relay/ws",
                                         "shared_relay_ingress": bridge.PAIR_MARKER}))
        self.assertTrue(b.matches_pair({"relay_url": ORIGIN, "shared_relay_ingress": bridge.PAIR_MARKER}))
        self.assertTrue(b.reserve("pair", digest(TOKEN)))
        b.release()
        self.assertTrue(b.reserve("probe", ""))
        b.release()
        self.assertFalse(b.reserve("notifications", ""))
        b.relay._closing.set()
        self.assertFalse(b.reserve("pair", digest(TOKEN)))
        b.relay._closing.clear()
        b.relay._restart.set()
        self.assertFalse(b.reserve("pair", digest(TOKEN)))
        b.relay._restart.clear()
        b.relay._policy_process = object()
        self.assertFalse(b.reserve("pair", digest(TOKEN)))

    async def test_views_independent_and_revocation_closes_sessions(self):
        b, process = fixture(BOLT12_PAY_SHARED_RELAY_RECEIPTS="1")
        snap = b.snapshot([pair(TOKEN, True)], {"receipts": [], "notifications": {}})
        b.acknowledge(process, snap)
        self.assertIn("receipts", b.views)
        self.assertNotIn("notifications", b.views)
        reserved = asyncio.Event()
        async def hold():
            self.assertTrue(b.reserve("pair", digest(TOKEN)))
            reserved.set()
            try:
                await asyncio.Future()
            finally:
                b.release()
        task = asyncio.create_task(hold())
        await reserved.wait()
        b.restrict(b.snapshot([], {}))
        result = await asyncio.gather(task, return_exceptions=True)
        self.assertIsInstance(result[0], asyncio.CancelledError)
        self.assertFalse(b.active)
        self.assertFalse(b.reserve("pair", digest(TOKEN)))
        b.invalidate()
        self.assertFalse(b.reserve("probe", ""))

    async def test_bounded_admission(self):
        b, process = fixture()
        b.acknowledge(process, b.snapshot([pair(TOKEN, True)], {}))
        release = asyncio.Event()
        async def hold():
            if not b.reserve("pair", digest(TOKEN)):
                return False
            try:
                await release.wait()
                return True
            finally:
                b.release()
        tasks = [asyncio.create_task(hold()) for _ in range(bridge.LIMITS["pair"] + 1)]
        await asyncio.sleep(0)
        self.assertEqual(len(b.active), bridge.LIMITS["pair"])
        self.assertTrue(tasks[-1].done())
        self.assertFalse(tasks[-1].result())
        release.set()
        await asyncio.gather(*tasks)
        self.assertFalse(b.active)

    async def test_forward_disconnect_and_no_untrusted_headers(self):
        b, process = fixture()
        b.acknowledge(process, b.snapshot([pair(TOKEN, True)], {}))
        waiting = asyncio.Event()
        async def upstream_recv():
            await waiting.wait()
            if upstream.recv.await_count == 1:
                return "response"
            await asyncio.Future()
        async def receive():
            if not waiting.is_set():
                return {"type": "websocket.receive", "text": "request"}
            await asyncio.sleep(.01)
            return {"type": "websocket.disconnect"}
        async def sent(value):
            if value == "request":
                waiting.set()
        upstream = SimpleNamespace(send=AsyncMock(side_effect=sent), recv=AsyncMock(side_effect=upstream_recv),
                                   close=AsyncMock(), fail_connection=lambda: None)
        socket = SimpleNamespace(accept=AsyncMock(), receive=AsyncMock(side_effect=receive),
                                 send_text=AsyncMock(), close=AsyncMock())
        with patch.object(bridge, "_NoRedirectConnect", AsyncMock(return_value=upstream)) as dial:
            await asyncio.wait_for(b.websocket(socket, bridge.route(scope(bridge.BASE + "/nwc/" + TOKEN))), 2)
            args, kw = dial.call_args
            self.assertEqual(args[0], "ws://127.0.0.1:18476/nwc/" + TOKEN)
            self.assertNotIn("extra_headers", kw)
            self.assertEqual(kw["max_queue"], 1)
            self.assertFalse(kw["compression"])
        upstream.send.assert_awaited_once_with("request")
        socket.send_text.assert_awaited_once_with("response")
        upstream.close.assert_awaited_once()
        self.assertFalse(b.active)

    async def test_denial_and_oversize(self):
        b, process = fixture()
        b.acknowledge(process, b.snapshot([pair(TOKEN, True)], {}))
        socket = SimpleNamespace(close=AsyncMock(), accept=AsyncMock(), receive=AsyncMock(return_value={
            "type": "websocket.receive", "text": "x" * (bridge.MAX_MESSAGE + 1)}), send_text=AsyncMock())
        async def wait_forever():
            await asyncio.Future()
        upstream = SimpleNamespace(send=AsyncMock(), recv=AsyncMock(side_effect=wait_forever),
                                   close=AsyncMock(), fail_connection=lambda: None)
        with patch.object(bridge, "_NoRedirectConnect", AsyncMock(return_value=upstream)) as dial:
            await b.websocket(socket, bridge.route(scope(bridge.BASE + "/nwc/" + OLD)))
            dial.assert_not_called()
            socket.accept.assert_not_awaited()
            await b.websocket(socket, bridge.route(scope(bridge.BASE + "/nwc/" + TOKEN)))
        upstream.send.assert_not_awaited()
        socket.close.assert_awaited_with(code=1009)
        self.assertFalse(b.active)

    def test_protocol_logs_filtered(self):
        filt = bridge._NoCapabilityLogging()
        for path in (bridge.BASE + "/nwc/" + TOKEN, "/%72elay/ws/nwc/" + TOKEN,
                     bridge.NOTIFICATIONS, bridge.RECEIPTS):
            record = logging.LogRecord("uvicorn.error", 20, "", 0, "WebSocket %s", (path,), None)
            self.assertFalse(filt.filter(record))
        self.assertTrue(filt.filter(logging.LogRecord("uvicorn.access", 20, "", 0, "GET /relay", (), None)))

    def test_persisted_pair_marker_and_unchanged_uris(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from backend import app as backend, config, local_nwc_relay, nwc, nwc_runtime
        from urllib.parse import parse_qs, urlsplit

        with TemporaryDirectory() as directory, patch.dict(os.environ, {
            "BOLT12_PAY_SHARED_RELAY_PROTOTYPE_URL": ORIGIN,
            "BOLT12_PAY_SHARED_RELAY_BOUNDED": "1",
        }, clear=True), patch.object(nwc, "NWC_CONNECTIONS_PATH", Path(directory) / "nwc.json"), patch.object(
            nwc, "_client_key", return_value=b"x" * 32
        ), patch.object(backend, "load_config", return_value={}), patch.object(
            backend, "_nostr_server_pubkey_hex", return_value="11" * 32
        ), patch.object(backend.lightning_backends, "bound", return_value=object()):
            relay = local_nwc_relay.LocalNwcRelay({config.RELAY_ENABLED_KEY: True,
                config.RELAY_PUBLIC_URL_KEY: ORIGIN, config.RELAY_USE_PUBLIC_ADDRESS_KEY: True})
            process = SimpleNamespace(returncode=None)
            relay._process = relay._policy_process = process
            relay._state = "ready"
            relay.shared_bridge.acknowledge(process, relay.shared_bridge.snapshot([], {}))
            args = dict(wallet_service_pubkey="11" * 32, name="synthetic", relay_url=ORIGIN,
                        integrated_relay=True, secured_relay=True, relay_runtime_url=relay.url,
                        allow_get_info=True, allow_get_balance=True, allow_pay_invoice=False,
                        max_payment_sat=5, budget_period="none", budget_amount_sat=0)
            old = nwc.create_nwc_connection(**args)
            old_uri = nwc.build_nwc_uri(old)
            self.assertFalse(relay.shared_bridge.issue_for(ORIGIN))
            relay._verified_public_url = ORIGIN
            new = nwc.create_nwc_connection(**args, shared_relay_ingress=relay.shared_bridge.issue_for(ORIGIN))
            self.assertEqual(nwc.build_nwc_uri(nwc.get_nwc_connection(old["id"])), old_uri)
            self.assertNotIn("shared_relay_ingress", nwc.get_nwc_connection(old["id"]))
            self.assertEqual(nwc.get_nwc_connection(new["id"])["shared_relay_ingress"], bridge.PAIR_MARKER)
            self.assertEqual(parse_qs(urlsplit(nwc.build_nwc_uri(new)).query)["relay"],
                [ORIGIN + "/nwc/" + nwc.relay_access_token(new)])
            pairs = nwc_runtime.relay_access_pairs(relay)
            self.assertEqual(len(pairs), 2)
            self.assertEqual([p["client"] for p in pairs if p.get("shared_ingress")], [new["client_pubkey"]])
            wire = json.loads(relay._access_frame(pairs))
            self.assertTrue(all(set(p) == {"wallet", "client", "digest"} for p in wire["pairs"]))
            relay.shared_bridge.acknowledge(process, relay.shared_bridge.snapshot(pairs, wire))
            self.assertEqual(relay.shared_bridge.digests, {digest(nwc.relay_access_token(new))})
            before = nwc.NWC_CONNECTIONS_PATH.read_bytes()
            relay.shared_bridge.invalidate()
            self.assertFalse(relay.public_verified)
            relay.set_public_wss_url("wss://another.example.com/relay/ws")
            self.assertEqual(nwc.NWC_CONNECTIONS_PATH.read_bytes(), before)

    async def test_worker_stop_drains_only_withdrawn_sessions(self):
        b, process = fixture(BOLT12_PAY_SHARED_RELAY_RECEIPTS="1")
        snap = b.snapshot([pair(TOKEN, True), pair(OLD, True)], {"receipts": []})
        b.acknowledge(process, snap)
        close_started = asyncio.Event()
        close_allowed = asyncio.Event()

        async def idle():
            await asyncio.Future()

        async def delayed_close():
            close_started.set()
            await close_allowed.wait()

        def session(close):
            upstream = SimpleNamespace(send=AsyncMock(), recv=AsyncMock(side_effect=idle),
                                       close=AsyncMock(side_effect=close), fail_connection=lambda: None)
            socket = SimpleNamespace(accept=AsyncMock(), receive=AsyncMock(side_effect=idle),
                                     send_text=AsyncMock(), close=AsyncMock())
            return upstream, socket

        first, a = session(delayed_close)
        second, other = session(lambda: None)
        with patch.object(bridge, "_NoRedirectConnect", AsyncMock(side_effect=[first, second])):
            t1 = asyncio.create_task(b.websocket(a, bridge.route(scope(bridge.BASE + "/nwc/" + TOKEN))))
            t2 = asyncio.create_task(b.websocket(other, bridge.route(scope(bridge.BASE + "/nwc/" + OLD))))
            async with asyncio.timeout(1):
                while not a.accept.await_count or not other.accept.await_count:
                    await asyncio.sleep(0)
            removed = b.restrict(b.snapshot([pair(OLD, True)], {"receipts": []}))
            self.assertEqual(removed, {t1})
            waiter = asyncio.create_task(b.wait_drained(removed))
            await asyncio.wait_for(close_started.wait(), 1)
            self.assertFalse(t1.cancelling())
            self.assertFalse(waiter.done())
            self.assertFalse(t2.done())
            self.assertFalse(b.reserve("pair", digest(TOKEN)))
            close_allowed.set()
            await asyncio.wait_for(waiter, 1)
            self.assertTrue(t1.done())
            self.assertNotIn(t1, b.active)
            self.assertIn(t2, b.active)
            a.close.assert_awaited_once_with(code=1001)
            await asyncio.wait_for(b.wait_drained(b.invalidate()), 1)
            self.assertTrue(t2.done())
            self.assertFalse(b.active or b.closing or b.stops)

    async def test_revocation_during_upstream_handshake(self):
        b, process = fixture()
        b.acknowledge(process, b.snapshot([pair(TOKEN, True)], {}))
        dialing = asyncio.Event()
        dial_cancelled = asyncio.Event()

        async def dial(*args, **kwargs):
            dialing.set()
            try:
                await asyncio.Future()
            finally:
                dial_cancelled.set()

        socket = SimpleNamespace(accept=AsyncMock(), close=AsyncMock())
        with patch.object(bridge, "_NoRedirectConnect", AsyncMock(side_effect=dial)):
            task = asyncio.create_task(b.websocket(socket, bridge.route(scope(bridge.BASE + "/nwc/" + TOKEN))))
            await asyncio.wait_for(dialing.wait(), 1)
            await asyncio.wait_for(b.wait_drained(b.invalidate()), 1)
        self.assertTrue(task.done())
        self.assertTrue(dial_cancelled.is_set())
        socket.accept.assert_not_awaited()
        socket.close.assert_awaited_once_with(code=1008)
        self.assertFalse(b.active or b.closing or b.stops)

    async def test_stalled_close_aborts_transport_and_frees_slot(self):
        from unittest.mock import Mock
        b, process = fixture()
        b.acknowledge(process, b.snapshot([pair(TOKEN, True)], {}))
        aborted = asyncio.Event()
        downstream_ended = asyncio.Event()

        async def stalled_upstream():
            await aborted.wait()

        async def idle():
            await asyncio.Future()

        async def stalled_downstream(**kwargs):
            try:
                try:
                    await asyncio.Future()
                except asyncio.CancelledError:
                    # Emulate websockets 12 swallowing the first cancellation.
                    await asyncio.Future()
            finally:
                downstream_ended.set()

        upstream = SimpleNamespace(send=AsyncMock(), recv=AsyncMock(side_effect=idle),
            close=AsyncMock(side_effect=stalled_upstream), fail_connection=Mock(),
            transport=SimpleNamespace(abort=Mock(side_effect=aborted.set)))
        socket = SimpleNamespace(accept=AsyncMock(), close=AsyncMock(side_effect=stalled_downstream),
            receive=AsyncMock(return_value={"type": "websocket.disconnect"}), send_text=AsyncMock())
        with patch.object(bridge, "_NoRedirectConnect", AsyncMock(return_value=upstream)):
            await asyncio.wait_for(b.websocket(socket, bridge.route(scope(bridge.BASE + "/nwc/" + TOKEN))), 6)
        upstream.fail_connection.assert_called_once()
        upstream.transport.abort.assert_called_once()
        self.assertTrue(downstream_ended.is_set())
        self.assertFalse(b.active or b.closing or b.stops)

    def test_persisted_selection_proof_and_independent_views(self):
        from backend import app as backend, config, local_nwc_relay
        import hmac
        with patch.dict(os.environ, {"BOLT12_PAY_SHARED_RELAY_BOUNDED": "1"}, clear=True):
            cfg = {config.RELAY_SHARED_DOMAIN_KEY: True, config.RELAY_PUBLIC_URL_KEY: ORIGIN,
                   config.RELAY_USE_PUBLIC_ADDRESS_KEY: True, config.RELAY_ENABLED_KEY: True}
            relay = local_nwc_relay.LocalNwcRelay(cfg)
        process = SimpleNamespace(returncode=None)
        relay._process = relay._policy_process = process
        relay._state = "ready"
        b = relay.shared_bridge
        self.assertTrue(b.configured())
        self.assertEqual(b.origin, ORIGIN)
        b.acknowledge(process, b.snapshot([pair(TOKEN, True), pair(OLD)], {}))
        self.assertEqual(b.views, {"probe"})
        self.assertEqual(b.digests, {digest(TOKEN)})
        probe = relay.begin_public_probe("test")
        direct = hmac.new(relay._probe_key, probe["challenge"].encode(), hashlib.sha256).hexdigest()
        self.assertFalse(relay.confirm_public_probe("test", direct))
        probe = relay.begin_public_probe("test")
        direct = hmac.new(relay._probe_key, probe["challenge"].encode(), hashlib.sha256).hexdigest()
        self.assertTrue(relay.confirm_public_probe("test", b.route_proof(direct)))
        self.assertTrue(b.issue_for(ORIGIN))
        relay.public_address_selection = False
        self.assertTrue(b.configured())
        self.assertFalse(b.issue_for(ORIGIN))
        self.assertEqual(b.snapshot([pair(TOKEN, True)], {"receipts": []})[1], {"probe", "receipts"})
        self.assertEqual(b.snapshot([pair(TOKEN, True)], {"notifications": {}})[1], {"probe", "notifications"})
        relay.set_shared_domain_selection(False)
        self.assertFalse(b.configured())
        self.assertFalse(relay.public_verified)
        self.assertIsNone(b.origin)

    def test_public_candidate_rejects_non_https_private_or_path(self):
        from backend import app as backend
        for url in ("http://example.com", "https://127.0.0.1", "https://host.local",
                    "https://example.com/subpath", "https://example.com:8443", "https://example.com?x=1",
                    "https://secret.onion", "https://user@example.com"):
            with self.subTest(url=url):
                self.assertIsNone(backend._shared_relay_candidate({"lnurl_base_url": url}))
        self.assertEqual(backend._shared_relay_candidate({"lnurl_base_url": "https://pay.example.com",
                         "bip353_base_domain": "other.example.net"}), "wss://pay.example.com/relay/ws")
