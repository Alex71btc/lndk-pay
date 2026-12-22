"""Opt-in real release binary + Uvicorn tests; synthetic identities, loopback only."""
import asyncio
import base64
import hashlib
import json
import os
import socket
import time
import unittest
from contextlib import AsyncExitStack
from pathlib import Path
from unittest.mock import patch

import httpx
import uvicorn
import websockets
from coincurve import PrivateKey

from backend import app as backend, config, local_nwc_relay, shared_relay as bridge

ORIGIN = "wss://example.com/relay/ws"
TOKEN = "a" * 64
OLD = "b" * 64


def pub(key):
    return key.public_key_xonly.format().hex()


def event(key, kind, tags, content=""):
    value = {"pubkey": pub(key), "created_at": int(time.time()), "kind": kind, "tags": tags, "content": content}
    raw = json.dumps([0, value["pubkey"], value["created_at"], kind, tags, content], separators=(",", ":"), ensure_ascii=False)
    ident = hashlib.sha256(raw.encode()).digest()
    return {**value, "id": ident.hex(), "sig": key.sign_schnorr(ident).hex()}


async def send(ws, value):
    await ws.send(json.dumps(value, separators=(",", ":")))


async def receive(ws):
    return json.loads(await asyncio.wait_for(ws.recv(), 3))


def ports():
    with socket.socket() as a, socket.socket() as b:
        a.bind(("127.0.0.1", 0))
        b.bind(("127.0.0.1", 0))
        return a.getsockname()[1], b.getsockname()[1]


def usage(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    rss = int(fields[21]) * os.sysconf("SC_PAGE_SIZE")
    cpu = (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
    return rss, cpu


@unittest.skipUnless(os.getenv("BOLT12_PAY_TEST_SHARED_RUNTIME") == "1", "requires isolated release runtime")
class SharedRelayRuntime(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.wallet, self.client, self.old, self.signer = [PrivateKey() for _ in range(4)]
        self.pairs = [
            {"wallet": pub(self.wallet), "client": pub(self.client),
             "digest": hashlib.sha256(TOKEN.encode()).hexdigest(), "shared_ingress": True},
            {"wallet": pub(self.wallet), "client": pub(self.old),
             "digest": hashlib.sha256(OLD.encode()).hexdigest()},
        ]
        self.receipt = event(self.signer, 9735, [["p", pub(self.client)]])
        cipher = base64.b64encode(b"a" * 16).decode() + "?iv=" + base64.b64encode(b"b" * 16).decode()
        self.dm = event(self.signer, 4, [["p", pub(self.client)]], cipher)
        runtime_port, client_port = ports()
        persisted = self._testMethodName == "test_persisted_shared_domain_proof_and_preference"
        self.enterContext(patch.dict(os.environ, {
            "BOLT12_PAY_SHARED_RELAY_PROTOTYPE_URL": "" if persisted else ORIGIN,
            "BOLT12_PAY_SHARED_RELAY_BOUNDED": "1",
            "BOLT12_PAY_SHARED_RELAY_RECEIPTS": "0" if persisted else "1",
            "BOLT12_PAY_SHARED_RELAY_NOTIFICATIONS": "0" if persisted else "1",
            "BOLT12_PAY_LOCAL_RELAY_PORT": str(runtime_port),
            "BOLT12_PAY_RELAY_CLIENT_PORT": str(client_port),
            "BOLT12_PAY_RELAY_CLIENT_BIND": "127.0.0.1",
            "BOLT12_PAY_LOCAL_RELAY_BIN": "/usr/local/bin/bolt12-pay-nwc-relay",
        }))
        self.relay = local_nwc_relay.LocalNwcRelay({
            config.RELAY_ENABLED_KEY: True, config.RELAY_PUBLIC_URL_KEY: ORIGIN,
            config.RELAY_USE_PUBLIC_ADDRESS_KEY: True,
            **({config.RELAY_SHARED_DOMAIN_KEY: True} if persisted else {}),
        }, lambda r: self.pairs, lambda: [self.receipt],
            lambda: {"epoch": "c" * 64, "signer": pub(self.signer),
                     "recipients": [pub(self.client)], "events": [self.dm]})
        self.assertTrue(self.relay.shared_bridge.configured())
        self.enterContext(patch.object(backend.app.state, "local_nwc_relay", self.relay, create=True))
        self.addAsyncCleanup(self.relay.close)
        self.relay.start()
        self.assertTrue(await asyncio.wait_for(self.relay.wait_ready(), 10))
        self.direct = f"ws://127.0.0.1:{client_port}"
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        sock.listen()
        self.addCleanup(sock.close)
        self.web = f"ws://127.0.0.1:{sock.getsockname()[1]}"
        server = uvicorn.Server(uvicorn.Config(backend.app, lifespan="off", ws="websockets",
            ws_max_size=bridge.MAX_MESSAGE, ws_max_queue=1, ws_per_message_deflate=False,
            access_log=False, log_level="info", proxy_headers=False, timeout_graceful_shutdown=3))
        self.server = server
        self.server_task = asyncio.create_task(server.serve(sockets=[sock]))
        self.addAsyncCleanup(self.stop_server)
        async with asyncio.timeout(5):
            while not server.started:
                await asyncio.sleep(.01)
        bridge.install_log_filter()

    async def stop_server(self):
        self.server.should_exit = True
        await asyncio.wait_for(self.server_task, 8)

    def connect(self, url, **kwargs):
        return websockets.connect(url, open_timeout=2, close_timeout=1, compression=None, **kwargs)

    async def denied(self, path):
        with self.assertRaises(websockets.exceptions.InvalidStatusCode):
            async with self.connect(self.web + path):
                self.fail("unexpected upgrade")

    async def test_reassignment_revokes_old_capability_on_both_ingresses(self):
        # Same pair public keys, only its capability digest changes as in WP1f.1.
        # No payment or event publication; the unchanged private pair must live.
        new_token = "d" * 64
        original_views = self.relay.shared_bridge.views
        async with AsyncExitStack() as stack:
            shared = await stack.enter_async_context(self.connect(self.web + bridge.BASE + "/nwc/" + TOKEN))
            direct = await stack.enter_async_context(self.connect(self.direct + "/nwc/" + TOKEN))
            other = await stack.enter_async_context(self.connect(self.direct + "/nwc/" + OLD))
            self.pairs[0]["digest"] = hashlib.sha256(new_token.encode()).hexdigest()
            self.assertTrue(await self.relay.refresh_access(required_client=pub(self.client)))
            await asyncio.wait_for(shared.wait_closed(), 4)
            await asyncio.wait_for(direct.wait_closed(), 4)
            self.assertFalse(other.closed)
            await asyncio.wait_for(await other.ping(), 3)
            await self.denied(bridge.BASE + "/nwc/" + TOKEN)
            with self.assertRaises(websockets.exceptions.InvalidStatusCode):
                async with self.connect(self.direct + "/nwc/" + TOKEN):
                    self.fail("revoked direct capability still admitted")
            async with self.connect(self.web + bridge.BASE + "/nwc/" + new_token):
                pass
            async with self.connect(self.direct + "/nwc/" + new_token):
                pass
            self.assertEqual(self.relay.shared_bridge.views, original_views)

    async def test_real_protocol_isolation_and_resources(self):
        shared = self.web + bridge.BASE + "/nwc/" + TOKEN
        direct = self.direct + "/nwc/" + TOKEN
        await self.denied(bridge.BASE + "/nwc/" + OLD)
        await self.denied(bridge.BASE + "/nwc/" + TOKEN + "?x=y")
        await self.denied("/relay")
        await self.denied(bridge.BASE)
        await self.denied(bridge.BASE + "/healthz")
        async with httpx.AsyncClient(trust_env=False) as http:
            response = await http.get(self.web.replace("ws:", "http:") + "/relay")
            self.assertIn(response.status_code, (307, 200))
            protected = await http.get(self.web.replace("ws:", "http:") + "/api/admin/relay")
            self.assertIn(protected.status_code, (401, 403))
            http_origin = self.web.replace("ws:", "http:")
            headers = {"Accept": "application/nostr+json"}
            metadata = await http.get(http_origin + bridge.BASE + "/nwc/" + TOKEN, headers=headers)
            self.assertEqual(metadata.status_code, 200)
            self.assertIn("no-store", metadata.headers.get("cache-control", ""))
            self.assertEqual((await http.get(http_origin + bridge.BASE + "/nwc/" + OLD, headers=headers)).status_code, 404)
        async with self.connect(self.direct + "/nwc/" + OLD):
            pass
        check = self.relay.begin_public_probe("synthetic-session")
        async with self.connect(self.web + bridge.PROBE) as ws:
            await ws.send(check["challenge"])
            self.assertTrue(self.relay.confirm_public_probe("synthetic-session", await ws.recv()))

        async with self.connect(self.relay.url, extra_headers=self.relay.runtime_headers()) as runtime, self.connect(shared) as client:
            await send(runtime, ["REQ", "requests", {"kinds": [23194]}])
            self.assertEqual((await receive(runtime))[0], "EOSE")
            foreign = event(self.old, 23194, [["p", pub(self.wallet)]], "synthetic unauthorized request")
            await send(client, ["EVENT", foreign])
            self.assertEqual((await receive(client))[:3], ["OK", foreign["id"], False])
            req = event(self.client, 23194, [["p", pub(self.wallet)]], "synthetic request")
            await send(client, ["EVENT", req])
            self.assertEqual((await receive(client))[:3], ["OK", req["id"], True])
            self.assertEqual((await receive(runtime))[2]["id"], req["id"])
            await send(client, ["REQ", "response", {"kinds": [23195]}])
            self.assertEqual((await receive(client))[0], "EOSE")
            reply = event(self.wallet, 23195, [["p", pub(self.client)], ["e", req["id"]]], "synthetic reply")
            await send(runtime, ["EVENT", reply])
            self.assertEqual((await receive(runtime))[:3], ["OK", reply["id"], True])
            self.assertEqual((await receive(client))[2]["id"], reply["id"])

        async with self.connect(self.web + bridge.RECEIPTS) as ws:
            await send(ws, ["REQ", "zaps", {"kinds": [9735], "#p": [pub(self.client)]}])
            self.assertEqual((await receive(ws))[2]["id"], self.receipt["id"])
            self.assertEqual((await receive(ws))[0], "EOSE")
        async with self.connect(self.web + bridge.NOTIFICATIONS) as ws:
            query = ["REQ", "dm", {"kinds": [4], "#p": [pub(self.client)]}]
            await send(ws, ["REQ", "foreign", {"kinds": [4], "#p": [pub(self.old)]}])
            challenge = await receive(ws)
            self.assertEqual(challenge[0], "AUTH")
            self.assertEqual((await receive(ws))[0], "CLOSED")
            wrong = event(self.old, 22242, [["relay", "wss://example.com/zap-notifications"], ["challenge", challenge[1]]])
            await send(ws, ["AUTH", wrong])
            self.assertEqual((await receive(ws))[:3], ["OK", wrong["id"], True])
            await send(ws, query)
            challenge2 = await receive(ws)
            self.assertEqual(challenge2[0], "AUTH")
            self.assertEqual((await receive(ws))[0], "CLOSED")
        async with self.connect(self.web + bridge.NOTIFICATIONS) as ws:
            await send(ws, query)
            challenge = await receive(ws)
            self.assertEqual(challenge[0], "AUTH")
            self.assertEqual((await receive(ws))[0], "CLOSED")
            proof = event(self.client, 22242, [["relay", "wss://example.com/zap-notifications"], ["challenge", challenge[1]]])
            await send(ws, ["AUTH", proof])
            self.assertEqual((await receive(ws))[:3], ["OK", proof["id"], True])
            await send(ws, query)
            self.assertEqual((await receive(ws))[2]["id"], self.dm["id"])
            self.assertEqual((await receive(ws))[0], "EOSE")

        # Compare actual Go + web RSS and CPU under the same bounded load.
        for mode, url in (("direct", direct), ("shared", shared)):
            for count in (1, 5, 10, 16):
                await self.measure(mode, url, count)

        async with self.connect(shared) as ws:
            with self.assertRaises(websockets.exceptions.ConnectionClosed):
                await ws.send("x" * (bridge.MAX_MESSAGE + 1))
                await asyncio.wait_for(ws.recv(), 4)
        async with self.connect(shared) as ws:
            self.pairs[:] = self.pairs[1:]
            self.assertTrue(await self.relay.refresh_access())
            with self.assertRaises(websockets.exceptions.ConnectionClosed):
                await asyncio.wait_for(ws.recv(), 4)
        await self.denied(bridge.BASE + "/nwc/" + TOKEN)
        async with self.connect(self.direct + "/nwc/" + OLD):
            pass
        # Access refresh now includes a completion barrier, not merely a signal.
        self.assertFalse(self.relay.shared_bridge.active)
        self.relay.restart()
        await self.denied(bridge.BASE + "/nwc/" + OLD)
        self.assertTrue(await asyncio.wait_for(self.relay.wait_ready(), 12))
        async with self.connect(self.direct + "/nwc/" + OLD):
            pass
        self.assertFalse(self.relay.shared_bridge.active)
        self.assertFalse(self.relay.public_verified)
        await self.assert_idle()

    async def assert_idle(self, parent_fds=None, go_fds=None):
        # Ordinary client disconnect is asynchronous. Wait for the actual ASGI
        # owners and Go health counters, not a fixed sleep or premature assertion.
        ingress = self.relay.shared_bridge
        await asyncio.wait_for(ingress.wait_drained(tuple(ingress.active)), 5)
        async with asyncio.timeout(5):
            while True:
                metrics = await self.relay.metrics()
                counts = [metrics.get(k) for k in ("active_connections", "receipt_connections", "notification_connections")]
                python_fds = len(os.listdir("/proc/self/fd"))
                child_fds = len(os.listdir(f"/proc/{self.relay._process.pid}/fd"))
                protocol_tasks = [t for t in asyncio.all_tasks() if not t.done() and
                    any(name in getattr(t.get_coro(), "__qualname__", "") for name in (
                        "WebSocketCommonProtocol.transfer_data", "WebSocketCommonProtocol.keepalive_ping",
                        "WebSocketCommonProtocol.close_connection", "SharedRelayBridge.websocket.<locals>"))]
                if (not self.server.server_state.tasks and not self.server.server_state.connections
                        and counts == [0, 0, 0] and not protocol_tasks
                        and (parent_fds is None or python_fds <= parent_fds)
                        and (go_fds is None or child_fds <= go_fds)):
                    break
                await asyncio.sleep(.02)
        self.assertFalse(ingress.active)
        self.assertFalse(ingress.closing)
        self.assertFalse(ingress.stops)
        return python_fds, child_fds

    async def test_repeated_disconnect_revocation_restart_and_disable(self):
        ingress = self.relay.shared_bridge
        shared = self.web + bridge.BASE + "/nwc/" + TOKEN
        marked = self.pairs[0]

        async def open_batch(stack):
            clients = [await stack.enter_async_context(self.connect(shared)) for _ in range(3)]
            clients += [await stack.enter_async_context(self.connect(self.web + path)) for path in
                        (bridge.RECEIPTS, bridge.NOTIFICATIONS)]
            self.assertEqual(len(ingress.active), 5)
            return clients

        async def closed(clients):
            for ws in clients:
                with self.assertRaises(websockets.exceptions.ConnectionClosed):
                    await asyncio.wait_for(ws.recv(), 4)

        # Warm the actual protocol and Go health path before comparing FD counts.
        async with AsyncExitStack() as stack:
            await open_batch(stack)
        baseline = await self.assert_idle()
        print(f"LIFECYCLE baseline python_fds={baseline[0]} go_fds={baseline[1]}", flush=True)
        for cycle in range(3):
            started = time.monotonic()
            async with AsyncExitStack() as stack:
                clients = await open_batch(stack)
                clients[0].transport.abort()
            await self.assert_idle(*baseline)

            async with AsyncExitStack() as stack:
                clients = await open_batch(stack)
                old = await stack.enter_async_context(self.connect(self.direct + "/nwc/" + OLD))
                self.pairs.remove(marked)
                self.assertTrue(await self.relay.refresh_access())
                # Only the three affected pairs close; independent views remain.
                self.assertEqual(sorted(kind for kind, _ in ingress.active.values()), ["notifications", "receipts"])
                await closed(clients[:3])
                await self.denied(bridge.BASE + "/nwc/" + TOKEN)
                await send(old, ["REQ", "still-private", {"kinds": [13194]}])
                self.assertEqual((await receive(old))[0], "EOSE")
                self.pairs.insert(0, marked)
                self.assertTrue(await self.relay.refresh_access())
            await self.assert_idle(*baseline)

            async with AsyncExitStack() as stack:
                clients = await open_batch(stack)
                previous = self.relay._process
                self.relay.restart()
                await closed(clients)
                self.assertTrue(await asyncio.wait_for(self.relay.wait_ready(), 12))
                self.assertIsNot(self.relay._process, previous)
                self.assertIsNotNone(previous.returncode)
                self.assertFalse(ingress.active)
                self.assertFalse(ingress.closing)
                self.assertFalse(ingress.stops)
                await self.denied(bridge.BASE + "/nwc/" + OLD)
            await self.assert_idle(*baseline)

            async with AsyncExitStack() as stack:
                clients = await open_batch(stack)
                previous = self.relay._process
                self.relay.enabled = False
                await self.relay.close()
                self.assertEqual(self.relay.status()["state"], "disabled")
                self.assertIsNotNone(previous.returncode)
                self.assertFalse(ingress.active)
                self.assertFalse(ingress.closing)
                self.assertFalse(ingress.stops)
                await closed(clients)
                await self.denied(bridge.BASE + "/nwc/" + TOKEN)
                self.relay.enabled = True
                self.relay.start()
                self.assertTrue(await asyncio.wait_for(self.relay.wait_ready(), 12))
            fds = await self.assert_idle(*baseline)
            print(f"LIFECYCLE cycle={cycle + 1} python_fds={fds[0]} go_fds={fds[1]} active=0", flush=True)
            # This is lifecycle churn, not a test of the separate admission-rate cap.
            await asyncio.sleep(max(0, 1.05 - (time.monotonic() - started)))

    async def test_persisted_shared_domain_proof_and_preference(self):
        self.assertTrue(self.relay.shared_bridge.persisted)
        self.assertIsNone(self.relay.shared_bridge.prototype_origin)
        first = self.relay.begin_public_probe("setup")
        async with self.connect(self.direct + local_nwc_relay.PROBE_PATH) as ws:
            await ws.send(first["challenge"])
            self.assertFalse(self.relay.confirm_public_probe("setup", await ws.recv()))
        second = self.relay.begin_public_probe("setup")
        async with self.connect(self.web + bridge.PROBE) as ws:
            await ws.send(second["challenge"])
            self.assertTrue(self.relay.confirm_public_probe("setup", await ws.recv()))
        self.assertTrue(self.relay.shared_bridge.issue_for(ORIGIN))
        await self.denied(bridge.BASE + "/nwc/" + OLD)
        async with self.connect(self.web + bridge.BASE + "/nwc/" + TOKEN) as ws:
            self.relay.public_address_selection = False
            self.assertTrue(await self.relay.refresh_access())
            self.assertFalse(self.relay.shared_bridge.issue_for(ORIGIN))
            await send(ws, ["REQ", "still-shared", {"kinds": [13194]}])
            self.assertEqual((await receive(ws))[0], "EOSE")
            self.relay.set_shared_domain_selection(False)
            self.assertTrue(await self.relay.refresh_access())
            with self.assertRaises(websockets.exceptions.ConnectionClosed):
                await asyncio.wait_for(ws.recv(), 4)
        await self.denied(bridge.BASE + "/nwc/" + TOKEN)
        async with self.connect(self.direct + "/nwc/" + OLD):
            pass
        await self.assert_idle()

    async def measure(self, mode, url, count):
        child = self.relay._process.pid
        p0, g0 = usage(os.getpid()), usage(child)
        started = time.monotonic()
        peak_py, peak_go = p0[0], g0[0]
        async with AsyncExitStack() as stack:
            clients = [await stack.enter_async_context(self.connect(url)) for _ in range(count)]
            async def roundtrip(ws, i):
                await send(ws, ["REQ", "load", {"kinds": [13194], "limit": 1}])
                while (await receive(ws))[0] != "EOSE":
                    pass
                await send(ws, ["CLOSE", "load"])
            for i in range(10):
                await asyncio.gather(*(roundtrip(ws, i) for ws in clients))
                peak_py = max(peak_py, usage(os.getpid())[0])
                peak_go = max(peak_go, usage(child)[0])
                await asyncio.sleep(.1)
        p1, g1 = usage(os.getpid()), usage(child)
        elapsed = time.monotonic() - started
        print(f"RESOURCE {mode} clients={count} python_delta_mib={(peak_py-p0[0])/2**20:.2f} "
              f"go_delta_mib={(peak_go-g0[0])/2**20:.2f} peak_total_mib={(peak_py+peak_go)/2**20:.2f} "
              f"cpu_seconds={p1[1]-p0[1]+g1[1]-g0[1]:.3f} elapsed={elapsed:.3f}", flush=True)
