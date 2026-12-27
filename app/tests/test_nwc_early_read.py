"""WP1f.2f: authenticated signed/encrypted events, real stores and runtime gates.

Only transport sockets and backend availability are simulated. No wallet
operations: non-read handlers are mocked at the dispatch boundary.
"""
import asyncio
import json
import time
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, PropertyMock, patch

from fastapi import HTTPException
from backend import nwc, nwc_budget
from test_nwc_relay_activation import RelayActivationTests as _Fixture

_setup, _create, _worker, _stop = _Fixture.asyncSetUp, _Fixture.create, _Fixture.worker, _Fixture.stop_tasks
_current, _move = _Fixture.current, _Fixture.move
_ack, _ack_access, _listing, _assert_state = _Fixture.ack_policy, _Fixture.ack_access, _Fixture.listing, _Fixture.assert_state
del _Fixture


class ResponseSocket:
    def __init__(self):
        self.sent = []

    async def send(self, message):
        self.sent.append(json.loads(message))


def signed_request(owner, pair, timestamp, payload):
    return owner._sign_nostr_event_with_privkey({
        "kind": 23194, "created_at": timestamp, "tags": [["p", pair["wallet_service_pubkey"]]],
        "content": owner._nip04_encrypt(pair["client_secret"], pair["wallet_service_pubkey"], json.dumps(payload)),
    }, pair["client_secret"])


def response_payload(owner, pair, message):
    assert message[0] == "EVENT"
    event = message[1]
    assert event["kind"] == 23195 and event["pubkey"] == pair["wallet_service_pubkey"]
    return json.loads(owner._nip04_decrypt(pair["client_secret"], event["pubkey"], event["content"]))


class EarlyReadTests(unittest.IsolatedAsyncioTestCase):
    create, worker, stop_tasks = _create, _worker, _stop
    current, move = _current, _move
    ack_policy, ack_access, listing, assert_state = _ack, _ack_access, _listing, _assert_state

    async def asyncSetUp(self):
        await _setup(self)
        self.enterContext(patch.object(self.runtime, "_get_server_privkey", return_value="01" * 32))
        self.now = int(time.time())
        self.clock = self.enterContext(patch.object(self.runtime.time, "time", side_effect=lambda: self.now))
        self.socket = ResponseSocket()
        self.blocked = {}
        for method in ("pay_invoice", "make_invoice", "lookup_invoice", "list_transactions"):
            self.blocked[method] = self.enterContext(patch.object(self.runtime, "_handle_" + method + "_request", AsyncMock()))

    async def switched(self, target="wss://new.example", source="external"):
        self.switch_time = self.now
        response = await self.move(target, source, self.current().get("settings_revision", 0))
        self.assertEqual(response.status_code, 200, response.text)
        pair = self.current()
        self.assertEqual(pair["relay_accept_after"], self.now + self.runtime.NWC_REQUEST_CLOCK_SKEW_SECONDS)
        self.now += 1
        await self.assert_state("configured")
        return pair

    def event(self, pair, method="get_info", timestamp=None, *, payload=None):
        return signed_request(self.backend, pair, self.now if timestamp is None else timestamp,
                              {"method": method, "params": {}} if payload is None else payload)

    async def dispatch(self, pair, event, *, socket=None):
        await self.runtime.handle_nwc_relay_message(socket or self.socket, pair["relay_url"], [pair],
                                                   json.dumps(["EVENT", "fixture", event]))

    def claims(self):
        with self.backend._db_conn() as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE name='nwc_request_claims'").fetchone():
                return set()
            return {r[0] for r in db.execute("SELECT event_id FROM nwc_request_claims")}

    def last_result(self, pair):
        return response_payload(self.backend, pair, self.socket.sent[-1])

    async def test_exact_reads_real_budget_and_unchanged_full_fence(self):
        pair = await self.switched()
        ledger = nwc_budget.BudgetStore(self.backend._db_conn)
        ledger.uncertain(ledger.reserve(pair, "a"*64, "b"*64, 30, "02"+"cd"*32, "mainnet"))
        info = self.event(pair)
        balance = self.event(pair, "get_balance")
        with patch.object(self.backend, "_nip04_decrypt", wraps=self.backend._nip04_decrypt) as decrypt:
            await self.dispatch(pair, info)
            self.assertEqual(decrypt.call_count, 1)
        self.assertEqual(self.last_result(pair)["result_type"], "get_info")
        self.assertIn("pay_invoice", self.last_result(pair)["result"]["methods"])
        await self.dispatch(pair, balance)
        self.assertEqual(self.last_result(pair)["result"], {"balance": 970000})
        self.assertEqual(self.claims(), {info["id"], balance["id"]})
        for method in (*self.blocked, "future_method"):
            event = self.event(pair, method, pair["relay_accept_after"])
            await self.dispatch(pair, event)
            self.assertNotIn(event["id"], self.claims())
        self.assertEqual(len(self.socket.sent), 2)
        for handler in self.blocked.values():
            handler.assert_not_awaited()
        # The strict original timestamp fence still applies even after wall
        # time has passed; only a newly eligible timestamp reaches dispatch.
        self.now = pair["relay_accept_after"] + 1
        old_payment = self.event(pair, "pay_invoice", pair["relay_accept_after"])
        await self.dispatch(pair, old_payment)
        self.assertNotIn(old_payment["id"], self.claims())
        for method, handler in self.blocked.items():
            fresh = self.event(pair, method)
            await self.dispatch(pair, fresh)
            handler.assert_awaited_once()
            self.assertIn(fresh["id"], self.claims())
        unknown = self.event(pair, "future_method")
        await self.dispatch(pair, unknown)
        self.assertEqual(self.last_result(pair)["error"]["code"], "NOT_IMPLEMENTED")
        self.assertEqual(ledger.summary(pair)["spent_sat"], 30)

    async def test_timestamp_and_authentication_limits(self):
        allowed = self.event(self.current(), timestamp=self.now + self.runtime.NWC_REQUEST_CLOCK_SKEW_SECONDS)
        pair = await self.switched()
        for timestamp in (self.switch_time - 1, self.switch_time, self.now + 61):
            event = self.event(pair, timestamp=timestamp)
            with patch.object(self.backend, "_nip04_decrypt", wraps=self.backend._nip04_decrypt) as decrypt:
                await self.dispatch(pair, event)
                decrypt.assert_not_called()
            self.assertNotIn(event["id"], self.claims())
        # A correctly signed, future-dated read can satisfy the reduced
        # floor even if it was signed before the switch. Documented tradeoff.
        await self.dispatch(pair, allowed)
        self.assertIn(allowed["id"], self.claims())
        for payload in ({"method": " get_info "}, {"method": "get_balance", "params": None},
                        {"method": "get_info", "params": {"invoice": "fixture"}}, {"method": ["get_info"]},
                        {"method": "get_info", "other": 1}, {"method": "make_invoice", "params": {}}):
            event = self.event(pair, payload=payload)
            await self.dispatch(pair, event)
            self.assertNotIn(event["id"], self.claims())
        event = self.event(pair)
        await self.dispatch(pair, {**event, "sig": "0"*128})
        self.assertNotIn(event["id"], self.claims())
        await self.dispatch(pair, self.event(self.other))
        self.assertEqual(len(self.socket.sent), 1)
        event = self.event(pair, payload={"method": "get_info"})
        await self.dispatch(pair, event)
        self.assertIn(event["id"], self.claims())
        self.assertEqual(len(self.socket.sent), 2)

    async def test_bounded_pre_cutoff_classification(self):
        pair = await self.switched()
        count = self.runtime.NWC_RELAY_INBOX_LIMIT
        old = [self.event(pair, "pay_invoice", self.switch_time) for _ in range(count)]
        candidate = [self.event(pair, "pay_invoice", self.switch_time+1) for _ in range(count)]
        timings = []
        # Measure actual signed/encrypted dispatch without logging or wallet
        # operations. No timing pass threshold: compare local overhead only.
        with (patch.object(self.runtime, "_log"),
              patch.object(self.backend, "_nip04_decrypt", wraps=self.backend._nip04_decrypt) as decrypt):
            for batch, expected in ((old, 0), (candidate, count)):
                started = time.perf_counter()
                for event in batch:
                    await self.dispatch(pair, event)
                timings.append(time.perf_counter() - started)
                self.assertEqual(decrypt.call_count, expected)
        self.assertFalse(self.claims())
        self.blocked["pay_invoice"].assert_not_awaited()
        self.assertEqual(self.socket.sent, [])
        print(f"Early-read gate: {count} signed fenced requests, outside floor {1000*timings[0]:.1f} ms, "
              f"inside floor {1000*timings[1]:.1f} ms (host/runtime fixture, no network)", flush=True)

    async def test_current_permissions_and_response_retry_are_bound(self):
        pair = await self.switched()
        event = self.event(pair, "get_balance")
        await self.dispatch(pair, event)
        pending = self.runtime._pending_nwc_response_for_request(event["id"])
        self.assertIsNotNone(pending["early_read_policy"])
        first = self.socket.sent[-1]
        await self.dispatch(pair, event)
        self.assertEqual(self.socket.sent, [first, first])  # cached response only
        self.assertEqual(self.claims(), {event["id"]})
        # Same generation, changed revision and current permission. Even a
        # retained response must never be published with the old policy.
        result = await self.client.patch(f"/api/admin/nwc/connections/{pair['id']}", json={
            "revision": pair["settings_revision"], "name": pair["name"],
            "max_payment_sat": 100, "budget_period": "day", "budget_amount_sat": 1000,
            "allow_get_info": True, "allow_get_balance": False, "allow_pay_invoice": True})
        self.assertEqual(result.status_code, 200, result.text)
        current = self.current()
        self.assertEqual(current["relay_generation"], pair["relay_generation"])
        await self.runtime._send_pending_nwc_response(self.socket, pending, retry=True)
        self.assertEqual(len(self.socket.sent), 2)
        self.assertIsNone(self.runtime._pending_nwc_response_for_request(event["id"]))
        denied = self.event(current, "get_balance")
        await self.dispatch(current, denied)
        self.assertNotIn(denied["id"], self.claims())
        await self.dispatch(current, event)
        self.assertEqual(len(self.socket.sent), 2)
        await self.dispatch(current, self.event(current))
        self.assertEqual(self.last_result(current)["result_type"], "get_info")

    async def test_runtime_pending_recovery_and_disabled(self):
        pair = await self.switched()
        event = self.event(pair)
        rt = self.runtime
        key = rt._worker_key(pair)
        bindings = rt._nwc_task_bindings.pop(key)
        try:
            await self.dispatch(pair, event)
            self.assertNotIn(event["id"], self.claims())
        finally:
            rt._nwc_task_bindings[key] = bindings
        rt._nwc_unconfirmed_reassignments.add(pair["id"])
        await self.dispatch(pair, event)
        rt._nwc_unconfirmed_reassignments.clear()
        async with rt._nwc_runtime_lock:
            await self.dispatch(pair, event)
        async with self.backend.app.state.relay_control_lock:
            await self.dispatch(pair, event)
        with patch.object(self.backend.lightning_backends, "bound", side_effect=HTTPException(409)):
            await self.dispatch(pair, event)
        self.assertEqual(self.socket.sent, [])
        self.assertNotIn(event["id"], self.claims())
        await self.dispatch(pair, event)
        self.assertEqual(len(self.socket.sent), 1)
        nwc.toggle_nwc_connection(pair["id"])
        denied = self.event(pair)
        await self.dispatch(pair, denied)
        await rt._resend_pending_nwc_responses(self.socket, [pair])
        self.assertNotIn(denied["id"], self.claims())
        self.assertEqual(len(self.socket.sent), 1)

    async def test_shared_ingress_must_match_confirmed_process_policy(self):
        origin = "wss://pay.example.com/relay/ws"
        self.relay.public_wss_url = origin
        self.relay.public_address_selection = True
        self.relay.shared_domain_selection = True
        self.relay.shared_bridge.update_origin()
        with (patch.object(type(self.relay), "public_verified", new_callable=PropertyMock, return_value=True),
              patch.object(self.relay.shared_bridge, "ready", return_value=True)):
            pair = await self.switched(origin, "integrated")
            event = self.event(pair)
            with patch.object(self.relay, "_process", SimpleNamespace(returncode=None)):
                # Actual projection rejects the old process's ACK.
                self.assertIsNone(self.relay.confirmed_pair_grants())
                await self.dispatch(pair, event)
            with patch.object(self.relay.shared_bridge, "ready", return_value=False):
                await self.dispatch(pair, event)
            self.assertEqual(self.socket.sent, [])
            self.assertNotIn(event["id"], self.claims())
            await self.dispatch(pair, event)
            self.assertEqual(len(self.socket.sent), 1)
            pending = self.runtime._pending_nwc_response_for_request(event["id"])
            with patch.object(self.relay, "confirmed_pair_grants", return_value=None):
                await self.runtime._send_pending_nwc_response(self.socket, pending, retry=True)
                self.assertEqual(len(self.socket.sent), 1)
            old_grants = self.relay.confirmed_pair_grants()
            external = await self.switched()
            request = self.event(external)
            with patch.object(self.relay, "confirmed_pair_grants", return_value=old_grants):
                await self.dispatch(external, request)
            self.assertNotIn(request["id"], self.claims())
            await self.dispatch(external, request)
            self.assertEqual(len(self.socket.sent), 2)

    async def test_a_b_a_stale_workers_and_other_pair(self):
        old = self.current()
        first = await self.switched()
        past = self.event(first)
        await self.dispatch(first, past)
        earlier = self.runtime._pending_nwc_response_for_request(past["id"])
        self.now += 1
        current = await self.switched(old["relay_url"])
        self.assertEqual(current["relay_generation"], 2)
        latest = self.event(current)
        await self.dispatch(old, latest)
        await self.dispatch(first, latest)
        await self.dispatch(current, past)
        # Even a retained reference cannot bypass the current revision/binding.
        await self.runtime._send_pending_nwc_response(self.socket, earlier, retry=True)
        self.assertNotIn(latest["id"], self.claims())
        self.assertEqual(len(self.socket.sent), 1)
        await self.dispatch(current, latest)
        other = nwc.get_nwc_connection(self.other["id"])
        self.assertEqual(other, self.other)
        unchanged = self.event(other, "get_balance", self.now - 10)
        await self.dispatch(other, unchanged)
        self.assertEqual(len(self.socket.sent), 3)
        self.assertEqual(self.claims(), {past["id"], latest["id"], unchanged["id"]})

    async def test_lnd_reactivation_fence_and_maintenance(self):
        # Create with the real LND-bound secret envelope (backend binding
        # is authenticated and cannot be changed by editing stored metadata).
        self.pair = nwc.create_nwc_connection(wallet_service_pubkey=self.signer, name="LND fixture",
            relay_url="wss://old.example/v1", allow_get_info=True, allow_get_balance=True,
            allow_pay_invoice=True, max_payment_sat=100, budget_period="day",
            budget_amount_sat=1000, backend_id=self.backend.lightning_backends.LND_ID)
        await self.real_start()
        pair = await self.switched()
        event = self.event(pair)
        with patch.object(self.backend.lightning_backends, "lnd_state", return_value={"resumed_at": self.now}):
            await self.dispatch(pair, event)
        self.assertNotIn(event["id"], self.claims())
        self.assertEqual(self.socket.sent, [])
        with patch.object(self.backend.lightning_backends, "lnd_state", return_value={"resumed_at": self.now-1}):
            await self.dispatch(pair, event)
        self.assertEqual(self.last_result(pair)["result_type"], "get_info")
        pending = self.runtime._pending_nwc_response_for_request(event["id"])
        blocked = self.event(pair)
        with self.backend.lightning_backends.lnd_maintenance():
            await self.dispatch(pair, blocked)
            await self.runtime._send_pending_nwc_response(self.socket, pending, retry=True)
        self.assertNotIn(blocked["id"], self.claims())
        self.assertEqual(len(self.socket.sent), 1)

    async def test_after_claim_policy_change_drops_response(self):
        pair = await self.switched()
        rt = self.runtime
        event = self.event(pair)
        real_claim = rt._claim_nwc_request
        # Simulate a runtime transition while the durable claim is awaited.
        # The gate does not rewrite, release or retry that claim.
        async def claim_then_transition(fn, *args):
            result = real_claim(*args)
            rt._nwc_unconfirmed_reassignments.add(pair["id"])
            return result
        with patch.object(rt.asyncio, "to_thread", side_effect=claim_then_transition):
            await self.dispatch(pair, event)
        self.assertIn(event["id"], self.claims())
        self.assertEqual(self.socket.sent, [])
        rt._nwc_unconfirmed_reassignments.clear()
        await self.dispatch(pair, event)
        self.assertEqual(self.socket.sent, [])
        self.assertEqual(self.claims(), {event["id"]})
