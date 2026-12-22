"""WP1f.1: only synthetic pair identities, no actual relay or payment I/O."""
import asyncio
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import AsyncMock, patch, PropertyMock
from urllib.parse import parse_qs, urlsplit

from backend import nwc, nwc_budget


class StoreTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(patch.object(nwc, "NWC_CONNECTIONS_PATH", root / "connections.json"))
        self.pair = {
            "id": "pair", "created_at": 123, "backend_id": "phoenix-fixture",
            "client_pubkey": "a" * 64, "wallet_service_pubkey": "b" * 64,
            "client_secret_encrypted": {"opaque": "unchanged-envelope"},
            "name": "Fixture", "permissions": {"pay_invoice": True},
            "limits": {"max_payment_sat": 20}, "usage": {"spent_sat": 5},
            "enabled": False, "relay_url": "wss://old.example/v1",
        }
        self.other = {**self.pair, "id": "other"}
        nwc._write_store([self.pair, self.other])

    def change(self, revision=0, **assignment):
        nwc.replace_relay_assignment("pair", revision=revision, assignment=assignment, accept_after=100)

    def test_metadata_only_and_repeated_moves(self):
        assignment = {"relay_url": "wss://new.example/relay/ws", "relay_source": "integrated",
                      "relay_runtime_url": "ws://127.0.0.1:18479/", "relay_access": "pair-v1",
                      "shared_relay_ingress": "shared-domain-v1"}
        self.change(**assignment)
        first, other = nwc._read_store()
        self.assertEqual(other, self.other)
        self.assertEqual(first, {**self.pair, **assignment, "relay_generation": 1,
                                 "relay_accept_after": 100, "settings_revision": 1})
        self.change(revision=1, relay_url="ws://lan.example:1234/")
        first, other = nwc._read_store()
        self.assertEqual(other, self.other)
        self.assertEqual(first, {**self.pair, "relay_url": "ws://lan.example:1234/",
                                 "relay_generation": 2, "relay_accept_after": 100,
                                 "settings_revision": 2})

    def test_noop_conflict_and_atomic_failure(self):
        before = nwc.NWC_CONNECTIONS_PATH.read_bytes()
        self.change(relay_url=self.pair["relay_url"])
        self.assertEqual(nwc.NWC_CONNECTIONS_PATH.read_bytes(), before)
        with self.assertRaises(nwc_budget.BudgetEditConflict):
            self.change(revision=1, relay_url="wss://new.example")
        with patch.object(nwc.os, "replace", side_effect=OSError):
            with self.assertRaises(OSError):
                self.change(relay_url="wss://new.example")
        self.assertEqual(nwc.NWC_CONNECTIONS_PATH.read_bytes(), before)

    def test_generation_revokes_only_changed_capability(self):
        item = {**self.pair, "client_secret": "01" * 32,
                "relay_source": "integrated", "relay_access": "pair-v1"}
        old = nwc.relay_access_token(item)
        self.assertEqual(old, nwc.relay_access_token({**item, "relay_generation": 0}))
        self.assertNotEqual(old, nwc.relay_access_token({**item, "relay_generation": 1}))


class ReassignmentTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        # Keep import local so the storage-only tests can run without web-stack deps.
        import httpx
        from backend import app as backend, config, local_nwc_relay, nwc_runtime as runtime
        self.backend, self.runtime, self.config = backend, runtime, config
        root = Path(self.enterContext(TemporaryDirectory()))
        for module, key, value in (
            (nwc, "NWC_CONNECTIONS_PATH", root / "connections.json"),
            (backend, "DB_PATH", root / "wallet.db"),
            (backend, "APP_DATA_DIR", root),
            (backend, "CONFIG_DIR", root / "config"),
            (backend, "CONFIG_JSON_PATH", root / "config.json"),
            (backend, "SECRETS_JSON_PATH", root / "config/secrets.json"),
            (config, "CONFIG_PATH", root / "config.json"),
            (runtime, "NWC_REQUEST_DEDUP_PATH", root / "claims.json"),
            (runtime, "_nwc_runtime_lock", asyncio.Lock()),
            (runtime, "_nwc_dispatch_lock", asyncio.Lock()),
            (runtime, "_nwc_tasks", {}),
            (runtime, "_nwc_task_bindings", {}),
            (runtime, "_nwc_worker_queued", {}),
            (runtime, "_nwc_pending_responses", {}),
            (runtime, "_nwc_unconfirmed_reassignments", set()),
            (runtime, "_nwc_response_ids_by_request", {}),
            (backend.app.state, "relay_control_lock", asyncio.Lock()),
        ):
            self.enterContext(patch.object(module, key, value, create=True))
        self.enterContext(patch.object(nwc, "_client_key", return_value=b"x" * 32))
        self.enterContext(patch.dict(os.environ, {"BOLT12_PAY_LOCAL_RELAY_BIN": "/fixture/relay",
            "BOLT12_PAY_LOCAL_RELAY_LEGACY_LOOPBACK": "0", "BOLT12_PAY_RELAY_CLIENT_BIND": "127.0.0.1",
            "BOLT12_PAY_SHARED_RELAY_BOUNDED": "1", "WEB_CONCURRENCY": "1",
            "BOLT12_PAY_RELAY_USE_WSS": "0", "BOLT12_PAY_RELAY_PRIVATE_WSS_URL": ""}))
        self.relay = local_nwc_relay.LocalNwcRelay({local_nwc_relay.RELAY_ENABLED_KEY: True})
        self.enterContext(patch.object(backend.app.state, "local_nwc_relay", self.relay, create=True))
        self.enterContext(patch.object(self.relay, "status", return_value={"state": "ready"}))
        self.access = self.enterContext(patch.object(self.relay, "refresh_access", AsyncMock(return_value=True)))
        self.close = self.enterContext(patch.object(self.relay, "close", AsyncMock()))
        self.start = self.enterContext(patch.object(runtime, "_start_nwc_tasks", AsyncMock()))
        self.signer = nwc._derive_nostr_pubkey_from_privkey_hex("01" * 32)
        self.enterContext(patch.object(backend, "_nostr_server_pubkey_hex", return_value=self.signer))
        self.enterContext(patch.object(backend, "_is_pay_ui_configured", return_value=True))
        self.pay = self.enterContext(patch.object(backend, "_is_pay_session_valid", return_value=True))
        self.unlock = self.enterContext(patch.object(backend, "_is_nwc_session_valid", return_value=True))
        self.enterContext(patch.object(backend.lightning_backends, "bound"))
        self.enterContext(patch.object(backend, "load_config", return_value={}))
        backend.init_db()
        self.pair = self.create()
        self.other = self.create()
        self.client = await self.enterAsyncContext(httpx.AsyncClient(
            transport=httpx.ASGITransport(app=backend.app), base_url="http://127.0.0.1",
            cookies={"csrf_token": "fixture", backend.PAY_UI_COOKIE_NAME: "fixture"},
            headers={"X-CSRF-Token": "fixture"}))

    def create(self):
        return nwc.create_nwc_connection(wallet_service_pubkey=self.signer, name="Fixture",
            relay_url="wss://old.example/v1", allow_get_info=True, allow_get_balance=True,
            allow_pay_invoice=True, max_payment_sat=100, budget_period="day",
            budget_amount_sat=1000, backend_id="phoenix-fixture")

    async def move(self, url, source="external", revision=0, **kw):
        return await self.client.post(f"/api/admin/nwc/connections/{self.pair['id']}/relay",
            json={"relay_url": url, "relay_source": source, "revision": revision}, **kw)

    def current(self):
        return nwc.get_nwc_connection(self.pair["id"])

    async def test_four_directions_and_access_rotation(self):
        original, other = nwc._read_store()
        private = self.relay.local_client_address
        self.assertTrue(private)
        first = (await self.move(private, "integrated")).raise_for_status().json()
        token = nwc.relay_access_token(self.current())
        first_grant = self.runtime.relay_access_pairs(self.relay)
        self.assertEqual(len(first_grant), 1)
        self.assertNotIn("shared_ingress", first_grant[0])
        self.access.assert_awaited_with(required_client=self.pair["client_pubkey"])
        public = "wss://pay.example.com/relay/ws"
        self.relay.public_wss_url = public
        self.relay.public_address_selection = True
        self.relay.shared_domain_selection = True
        self.relay.shared_bridge.update_origin()
        with (patch.object(type(self.relay), "public_verified", new_callable=PropertyMock, return_value=True),
              patch.object(self.relay.shared_bridge, "ready", return_value=True)):
            second = (await self.move(public, "integrated", 1)).raise_for_status().json()
        self.assertEqual(self.current()["shared_relay_ingress"], "shared-domain-v1")
        self.assertNotEqual(nwc.relay_access_token(self.current()), token)
        second_grant = self.runtime.relay_access_pairs(self.relay)
        self.assertEqual(len(second_grant), 1)
        self.assertTrue(second_grant[0]["shared_ingress"])
        self.assertNotEqual(first_grant[0]["digest"], second_grant[0]["digest"])
        third = (await self.move("ws://private.lan:4444/", revision=2)).raise_for_status().json()
        self.assertEqual(self.runtime.relay_access_pairs(self.relay), [])
        fourth = (await self.move("wss://different.example/v1", revision=3)).raise_for_status().json()
        for result in (first, second, third, fourth):
            self.assertEqual(parse_qs(urlsplit(result["connection"]["uri"]).query)["secret"],
                             [self.pair["client_secret"]])
            self.assertEqual(urlsplit(result["connection"]["uri"]).hostname, self.signer)
        current, untouched = nwc._read_store()
        fields = {*nwc.RELAY_ASSIGNMENT_FIELDS, "settings_revision", "relay_generation", "relay_accept_after"}
        self.assertEqual({k:v for k,v in current.items() if k not in fields},
                         {k:v for k,v in original.items() if k not in fields})
        self.assertEqual(untouched, other)
        self.assertNotIn("relay_access", current)
        self.assertNotIn("shared_relay_ingress", current)

    async def test_disabled_noop_and_stale(self):
        nwc.toggle_nwc_connection(self.pair["id"])
        before = nwc.NWC_CONNECTIONS_PATH.read_bytes()
        result = await self.move(self.pair["relay_url"], revision=1)
        self.assertEqual(result.json()["status"], "unchanged")
        self.assertEqual(nwc.NWC_CONNECTIONS_PATH.read_bytes(), before)
        self.assertEqual((await self.move("wss://new.example")).status_code, 409)
        self.assertEqual((await self.move("wss://new.example", revision=1)).status_code, 200)
        self.assertFalse(self.current()["enabled"])

    async def test_auth_csrf_and_target_validation(self):
        before = nwc.NWC_CONNECTIONS_PATH.read_bytes()
        self.pay.return_value = False
        self.assertEqual((await self.move("wss://new.example")).status_code, 401)
        self.pay.return_value = True
        self.unlock.return_value = False
        self.assertEqual((await self.move("wss://new.example")).status_code, 401)
        self.unlock.return_value = True
        self.assertEqual((await self.move("wss://new.example", headers={"X-CSRF-Token": "bad"})).status_code, 403)
        for url in ("http://example.com", "wss://user:pass@example.com", "wss://example.com/#fragment"):
            self.assertEqual((await self.move(url)).status_code, 422)
        self.assertEqual((await self.move(self.relay.url)).status_code, 409)
        for host in ("127.1", "localhost.", "[::ffff:127.0.0.1]", "0.0.0.0"):
            self.assertEqual((await self.move(f"ws://{host}:{self.relay.port}/")).status_code, 409)
        self.assertEqual((await self.move("wss://wrong.example", "integrated")).status_code, 409)
        self.assertEqual(nwc.NWC_CONNECTIONS_PATH.read_bytes(), before)

    async def test_public_proof_required(self):
        public = "wss://pay.example.com/relay/ws"
        self.relay.public_wss_url = public
        self.relay.public_address_selection = True
        with patch.object(type(self.relay), "public_verified", new_callable=PropertyMock, return_value=False):
            self.assertEqual((await self.move(public, "integrated")).status_code, 409)
        self.assertEqual(self.current()["relay_url"], self.pair["relay_url"])

    async def test_waits_for_dispatch_and_rejects_competing_revision(self):
        async with self.runtime._nwc_dispatch_lock:
            first = asyncio.create_task(self.move("wss://new.example"))
            await asyncio.sleep(0.01)
            second = asyncio.create_task(self.move("wss://other.example"))
            await asyncio.sleep(0.01)
            self.assertFalse(first.done())
            self.assertFalse(second.done())
            self.assertEqual(self.current()["relay_url"], self.pair["relay_url"])
        result = await asyncio.gather(first, second)
        self.assertEqual(sorted(r.status_code for r in result), [200, 409])

    async def test_inflight_dispatch_can_finish_before_move(self):
        rt = self.runtime
        old = self.current()
        started, finish = asyncio.Event(), asyncio.Event()
        event = {"id": "aa" * 32, "created_at": int(time.time()), "pubkey": old["client_pubkey"],
                 "tags": [["p", self.signer]]}

        async def submit(*args):
            self.assertTrue(rt._claim_nwc_request(event["id"], event["created_at"]))
            started.set()
            await finish.wait()
            rt._register_pending_nwc_response(event, {"id": "completed-reply", "content": "fixture"})

        with patch.object(rt, "_claim_and_dispatch_request", side_effect=submit):
            active = asyncio.create_task(rt._handle_request_event(None, old, event))
            await started.wait()
            move = asyncio.create_task(self.move("wss://new.example"))
            await asyncio.sleep(0.01)
            self.assertFalse(move.done())
            self.assertFalse(active.done())
            finish.set()
            await active
            self.assertEqual((await move).status_code, 200)
        self.assertNotIn("completed-reply", rt._nwc_pending_responses)
        self.assertFalse(rt._claim_nwc_request(event["id"], event["created_at"]))

    async def test_pending_responses_fence_and_durable_claim(self):
        rt = self.runtime
        old = self.current()
        event = {"id": "ab" * 32, "created_at": int(time.time()), "pubkey": old["client_pubkey"],
                 "tags": [["p", self.signer]]}
        self.assertTrue(rt._claim_nwc_request(event["id"], event["created_at"]))
        rt._register_pending_nwc_response(event, {"id": "old-reply", "content": "fixture"})
        other_event = {**event, "id": "cd" * 32, "pubkey": self.other["client_pubkey"]}
        rt._register_pending_nwc_response(other_event, {"id": "other-reply", "content": "fixture"})
        self.assertEqual((await self.move("wss://new.example")).status_code, 200)
        current = self.current()
        self.assertEqual(set(rt._nwc_pending_responses), {"other-reply"})
        self.assertFalse(rt._claim_nwc_request(event["id"], event["created_at"]))
        with patch.object(rt, "_claim_and_dispatch_request", AsyncMock()) as dispatch:
            await rt._handle_request_event(None, old, event)
            await rt._handle_request_event(None, current, event)
            self.assertEqual((await self.move(old["relay_url"], revision=1)).status_code, 200)
            later = {**event, "created_at": self.current()["relay_accept_after"] + 1}
            await rt._handle_request_event(None, old, later)
            dispatch.assert_not_awaited()
            await rt._handle_request_event(None, self.current(), later)
            dispatch.assert_awaited_once()

    async def test_shared_cursor_reconnect_preserves_other_pair_requests(self):
        # Model a relay that respects the actual REQ since filter. Each socket
        # disconnects only after the application has drained its valid events.
        from test_nwc_runtime import FakeConnectionContext, FakeWebSocket

        rt = self.runtime
        now = int(time.time())
        cutoff = now + rt.NWC_REQUEST_CLOCK_SKEW_SECONDS
        initial = now - rt.NWC_INITIAL_LOOKBACK_SECONDS
        with patch.object(rt.time, "time", return_value=now):
            self.assertEqual((await self.move("wss://new.example")).status_code, 200)
            self.assertEqual((await self.move(self.pair["relay_url"], revision=1)).status_code, 200)
            a, b = self.current(), nwc.get_nwc_connection(self.other["id"])
            self.assertEqual(a["relay_accept_after"], cutoff)
            self.assertEqual(b, self.other)

            def signed(pair, timestamp, label):
                return self.backend._sign_nostr_event_with_privkey({
                    "kind": 23194, "created_at": timestamp,
                    "tags": [["p", self.signer]], "content": label,
                }, pair["client_secret"])

            fenced = signed(a, cutoff, "fenced at upper skew boundary")
            too_future = signed(b, cutoff + 1, "outside skew")
            normal = signed(b, now - 10, "first ordinary request")
            future = signed(b, cutoff, "allowed future timestamp")
            late = signed(b, now - 15, "second ordinary request")
            cursors, executed, handed_off = [], [], []

            class RelaySocket(FakeWebSocket):
                def __init__(self, events, stop=False):
                    super().__init__()
                    self.events = events
                    self.stop = stop
                    self.drained = asyncio.Event()
                    self.remaining = 0

                async def send(self, message):
                    await super().send(message)
                    req = self.sent[-1]
                    if req[0] == "REQ":
                        self.assert_filter(req[2])
                        cursors.append(req[2]["since"])
                        self.events = [e for e in self.events if e["created_at"] >= req[2]["since"]]
                        self.remaining = sum(e["created_at"] <= cutoff for e in self.events)
                        if not self.remaining:
                            self.drained.set()

                def assert_filter(self, filt):
                    assert filt["authors"] == sorted([a["client_pubkey"], b["client_pubkey"]])
                    assert filt["#p"] == [a["wallet_service_pubkey"]]
                    assert filt["kinds"] == [23194]

                async def recv(self):
                    if self.events:
                        return json.dumps(["EVENT", "fixture", self.events.pop(0)])
                    await self.drained.wait()
                    if self.stop:
                        raise asyncio.CancelledError()
                    raise ConnectionError("synthetic reconnect")

            sockets = [RelaySocket([too_future, fenced]),
                       RelaySocket([normal, future]),
                       RelaySocket([late, normal, future], stop=True)]
            original_handler = rt._handle_request_event

            async def handle(ws, conn, event):
                await original_handler(ws, conn, event)
                handed_off.append(event["id"])
                ws.remaining -= 1
                if ws.remaining == 0:
                    ws.drained.set()

            async def execute(ws, conn, event):
                self.assertEqual(conn["id"], b["id"])
                executed.append(event["id"])

            with (patch.object(rt.websockets, "connect", side_effect=[FakeConnectionContext(s) for s in sockets]),
                  patch.object(rt, "_publish_nwc_info_event", AsyncMock()),
                  patch.object(rt, "_nwc_reconnect_delay", return_value=0),
                  patch.object(rt, "_handle_request_event", side_effect=handle),
                  patch.object(rt, "_handle_request_event_once", side_effect=execute)):
                with self.assertRaises(asyncio.CancelledError):
                    await asyncio.wait_for(rt.nwc_relay_loop(a["relay_url"], [a, b]), 5)

            self.assertEqual(cursors, [initial] * 3)
            self.assertEqual(executed, [normal["id"], future["id"], late["id"]])
            self.assertIn(fenced["id"], handed_off)  # reached the persisted fence
            self.assertNotIn(too_future["id"], handed_off)  # wire-level freshness check
            self.assertEqual(handed_off.count(future["id"]), 2)
            self.assertEqual(handed_off.count(normal["id"]), 2)
            with self.backend._db_conn() as db:
                claims = {r[0] for r in db.execute("SELECT event_id FROM nwc_request_claims")}
            self.assertEqual(claims, set(executed))

    async def test_budget_reservation_history_and_restart(self):
        backend, rt = self.backend, self.runtime
        store = nwc_budget.BudgetStore(backend._db_conn)
        event_id, payment_hash = "ef" * 32, "de" * 32
        store.reserve(self.current(), event_id, payment_hash, 10, "02" + "ab" * 32, "mainnet")
        # Mark uncertain, as the real runtime does when submission is not final.
        store.uncertain(event_id)
        backend.save_tx_history_item({"backend_id": "phoenix-fixture", "payment_hash": payment_hash,
            "direction": "outgoing", "type": "payment", "amount_sat": 10, "status": "unknown",
            "created_at": str(int(time.time()))})
        def rows():
            with backend._db_conn() as db:
                return {table: [tuple(row) for row in db.execute("SELECT * FROM " + table)]
                        for table in ("nwc_budget_accounts", "nwc_budget_usage",
                                      "nwc_budget_reservations", "tx_history")}
        before = rows()
        self.assertEqual((await self.move("wss://new.example")).status_code, 200)
        # Reconstruct the store from disk, as on restart.
        store = nwc_budget.BudgetStore(backend._db_conn)
        store.recover_at_startup()
        self.assertEqual(rows(), before)
        with self.assertRaises(nwc_budget.BudgetDuplicate):
            store.reserve(self.current(), "ca" * 32, payment_hash, 10, "02" + "ab" * 32, "mainnet")
        self.assertGreater(self.current()["relay_accept_after"], int(time.time()))
        self.assertEqual(self.current()["relay_generation"], 1)

    async def test_stale_worker_cannot_ack_new_response(self):
        rt = self.runtime
        old = self.current()
        self.assertEqual((await self.move("wss://new.example")).status_code, 200)
        current = self.current()
        request = {"id": "ef" * 32, "pubkey": current["client_pubkey"], "tags": [["p", self.signer]]}
        rt._register_pending_nwc_response(request, {"id": "new-response", "content": "fixture"})
        message = '["OK","new-response",true,""]'
        await rt.handle_nwc_relay_message(None, old["relay_url"], [old], message)
        self.assertIn("new-response", rt._nwc_pending_responses)
        await rt.handle_nwc_relay_message(None, current["relay_url"], [current], message)
        self.assertNotIn("new-response", rt._nwc_pending_responses)

    async def test_store_failure_before_and_after_rename(self):
        with patch.object(nwc.os, "replace", side_effect=OSError):
            result = await self.move("wss://new.example")
        self.assertEqual((result.status_code, result.json()["stored_state"]), (503, "previous"))
        with patch("backend.local_secret_key._fsync_directory", side_effect=OSError):
            result = await self.move("wss://new.example")
        self.assertEqual((result.status_code, result.json()["stored_state"]), (503, "target"))
        self.assertEqual(self.current()["relay_url"], "wss://new.example")
        self.assertIn(self.pair["id"], self.runtime._nwc_unconfirmed_reassignments)
        self.assertEqual((await self.move("wss://new.example", revision=1)).status_code, 200)
        self.assertNotIn(self.pair["id"], self.runtime._nwc_unconfirmed_reassignments)

    async def test_policy_failure_returns_saved_state(self):
        self.access.return_value = False
        result = await self.move(self.relay.local_client_address, "integrated")
        self.assertEqual((result.status_code, result.json()["status"]), (503, "runtime_pending"))
        self.assertEqual(result.json()["stored_state"], "target")
        self.assertEqual(self.current()["relay_source"], "integrated")
        self.close.assert_awaited_once()
        self.start.assert_awaited_with(resume_cursors={}, exclude_connection_id=self.pair["id"])

    async def test_child_cancellation_does_not_swallow_worker_cancellation(self):
        started = asyncio.Event()
        child_cleanup = asyncio.Event()

        async def child():
            started.set()
            try:
                await asyncio.Event().wait()
            finally:
                child_cleanup.set()
                await asyncio.Event().wait()

        task = asyncio.create_task(child())
        await started.wait()
        worker = asyncio.create_task(self.runtime._cancel_nwc_task(task))
        await child_cleanup.wait()
        worker.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await asyncio.wait_for(worker, 1)
        self.assertTrue(task.done())

    async def test_disconnect_completes_authorized_reassignment(self):
        async with self.runtime._nwc_dispatch_lock:
            request = asyncio.create_task(self.move("wss://after-disconnect.example"))
            # Wait until the shielded transaction has entered its control lock.
            for _ in range(100):
                if self.backend.app.state.relay_control_lock.locked():
                    break
                await asyncio.sleep(0.001)
            self.assertTrue(self.backend.app.state.relay_control_lock.locked())
            request.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await request
            self.assertEqual(self.current()["relay_url"], self.pair["relay_url"])
        async with asyncio.timeout(2):
            async with self.backend.app.state.relay_control_lock:
                self.assertEqual(self.current()["relay_url"], "wss://after-disconnect.example")

    async def test_private_autoactivation_and_noop(self):
        self.relay.enabled = False
        state = self.relay.status
        state.return_value = {"state": "starting"}

        async def ready():
            state.return_value = {"state": "ready"}
            return True

        with (patch.object(type(self.relay), "supervising", new_callable=PropertyMock, return_value=True),
              patch.object(self.relay, "wait_ready", AsyncMock(side_effect=ready)),
              patch.object(self.backend, "_save_local_relay_fields") as save):
            result = await self.move(self.relay.local_client_address, "integrated")
            self.assertEqual(result.status_code, 200)
            save.assert_called_once_with({self.backend.RELAY_ENABLED_KEY: True})
            self.assertTrue(self.relay.enabled)
            result = await self.move(self.relay.local_client_address, "integrated", 1)
            self.assertEqual(result.json()["status"], "unchanged")
            save.assert_called_once()

    async def test_worker_group_quiescence_and_other_worker_untouched(self):
        rt = self.runtime
        workers = [asyncio.create_task(asyncio.Event().wait()) for _ in range(3)]
        rt._nwc_tasks.update({self.pair["relay_url"]: workers[0],
                              "wss://new.example": workers[1], "wss://untouched.example": workers[2]})
        queued_at = int(time.time()) - 120
        rt._nwc_worker_queued[workers[0]] = {"queued-other": queued_at}
        try:
            self.assertEqual((await self.move("wss://new.example")).status_code, 200)
            self.start.assert_awaited_with(resume_cursors={self.pair["relay_url"]: queued_at - 5})
            self.assertTrue(workers[0].done())
            self.assertTrue(workers[1].done())
            self.assertFalse(workers[2].done())
        finally:
            for worker in workers:
                worker.cancel()
            await asyncio.gather(*workers, return_exceptions=True)


if __name__ == "__main__":
    unittest.main()
