"""WP1f.2a: authorized GET snapshots, synthetic workers/policy evidence only.

Use the original release runtime; no sockets, live credentials or payments.
The accepted reassignment fixture supplies the isolated encrypted store and API.
"""
import asyncio
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, MagicMock, patch, PropertyMock

from backend import nwc, nwc_budget
from test_nwc_reassignment import ReassignmentTests as _ReassignmentFixture

# Do not expose the imported unittest.TestCase class to module discovery.
_fixture_setup = _ReassignmentFixture.asyncSetUp
_fixture_create = _ReassignmentFixture.create
_fixture_move = _ReassignmentFixture.move
_fixture_current = _ReassignmentFixture.current
del _ReassignmentFixture


class RelayActivationTests(unittest.IsolatedAsyncioTestCase):
    create = _fixture_create
    move = _fixture_move
    current = _fixture_current

    async def asyncSetUp(self):
        from backend import nwc_runtime as runtime
        from backend.local_nwc_relay import LocalNwcRelay
        self.real_start = runtime._start_nwc_tasks
        self.real_refresh = LocalNwcRelay.refresh_access
        await _fixture_setup(self)
        self.start.side_effect = self.real_start
        self.enterContext(patch.object(runtime, "_get_server_privkey", return_value="fixture"))
        self.enterContext(patch.object(runtime, "nwc_relay_loop", side_effect=self.worker))
        self.relay._task = asyncio.create_task(self.worker())
        self.relay._process = SimpleNamespace(returncode=None)
        self.relay._policy_process = self.relay._process
        self.access.side_effect = self.ack_access
        self.ack_policy([])
        self.addAsyncCleanup(self.stop_tasks)
        nwc_budget.BudgetStore(self.backend._db_conn).ensure()
        await self.real_start()

    async def worker(self, *args, **kwargs):
        await asyncio.Event().wait()

    async def stop_tasks(self):
        tasks = [*self.runtime._nwc_tasks.values(), self.relay._task, *self.relay.shared_bridge.active]
        for task in tasks:
            if task is not None:
                task.cancel()
        await asyncio.gather(*(task for task in tasks if task is not None), return_exceptions=True)

    def ack_policy(self, pairs):
        # Use the actual frame builder and bridge snapshot, but simulate the
        # child's ACK. No relay network is ever started by this fixture.
        self.relay._sent_policy = self.relay._access_frame(pairs)
        bridge = self.relay.shared_bridge
        bridge.acknowledge(self.relay._process, bridge.snapshot(pairs, self.relay._sent_policy))

    async def ack_access(self, *, required_client=None):
        pairs = self.runtime.relay_access_pairs(self.relay)
        self.ack_policy(pairs)
        return required_client is None or any(pair["client"] == required_client for pair in pairs)

    async def listing(self):
        result = await self.client.get("/api/admin/nwc/connections")
        self.assertEqual(result.status_code, 200, result.text)
        self.assertIn("no-store", result.headers.get("cache-control", ""))
        return {item["id"]: item for item in result.json()["connections"]}

    async def assert_state(self, status, *, item=None):
        ident = (item or self.pair)["id"]
        result = (await self.listing())[ident]
        self.assertEqual(result["relay_activation_status"], status)
        self.assertEqual(bool(result["uri"]), status in ("configured", "disabled"))
        # No policy/credential fields beyond the pre-existing authorized record.
        self.assertFalse({"digest", "runtime", "probe_key", "policy", "_sent_policy"} & result.keys())
        return result

    async def test_successful_move_and_get_use_current_binding(self):
        await self.assert_state("configured")
        result = (await self.move("wss://new.example")).raise_for_status().json()
        self.assertEqual(result["connection"]["relay_activation_status"], "configured")
        record = await self.assert_state("configured")
        self.assertEqual(record["relay_generation"], 1)
        self.assertEqual(record["uri"], result["connection"]["uri"])
        await self.assert_state("configured", item=self.other)

    async def test_unified_save_commits_settings_after_confirmed_pending_relay(self):
        # Former WP1f.2c.1 sequential regression: the one atomic POST now
        # persists both fields even when the worker is not yet attested.
        async def defer_worker(**kwargs):
            pass

        previous = self.current()
        other = nwc.get_nwc_connection(self.other["id"])
        self.start.side_effect = defer_worker
        response = await self.client.post(f"/api/admin/nwc/connections/{self.pair['id']}/relay", json={
            "revision": previous.get("settings_revision", 0), "relay_source": "external",
            "relay_url": "wss://new.example", "settings": {
                "name": "Unified fixture", "max_payment_sat": 75, "budget_period": "week",
                "budget_amount_sat": 900, "allow_get_info": True, "allow_get_balance": False,
                "allow_pay_invoice": True,
            },
        })
        result = response.raise_for_status().json()
        self.assertEqual(result["status"], "changed")
        self.assertEqual(result["stored_state"], "target")
        self.assertEqual(result["connection"]["relay_activation_status"], "pending")
        revision = result["connection"]["revision"]
        self.assertEqual(revision, previous.get("settings_revision", 0) + 1)
        stored = self.current()
        self.assertEqual(stored["settings_revision"], revision)
        self.assertEqual(stored["relay_url"], "wss://new.example")
        self.assertEqual(stored["name"], "Unified fixture")
        self.assertEqual(stored["limits"]["max_payment_sat"], 75)
        self.assertEqual(stored["limits"]["budget_period"], "week")
        self.assertEqual(stored["limits"]["budget_amount_sat"], 900)
        self.assertFalse(stored["permissions"]["get_balance"])
        self.assertEqual(result["connection"]["limits"], stored["limits"])
        self.assertEqual(result["connection"]["permissions"], stored["permissions"])
        for key in ("id", "client_pubkey", "wallet_service_pubkey", "backend_id"):
            self.assertEqual(stored[key], previous[key])
        self.assertEqual(nwc.get_nwc_connection(self.other["id"]), other)
        record = await self.assert_state("pending")
        self.assertEqual(record["settings_revision"], revision)
        self.assertEqual(record["name"], "Unified fixture")
        self.start.side_effect = self.real_start
        await self.real_start()
        record = await self.assert_state("configured")
        self.assertEqual(record["relay_url"], "wss://new.example")
        self.assertEqual(record["name"], "Unified fixture")

    async def test_unconfirmed_rename_get_and_explicit_recovery(self):
        with patch("backend.local_secret_key._fsync_directory", side_effect=OSError):
            result = await self.move("wss://new.example")
        self.assertEqual(result.json()["status"], "store_unconfirmed")
        self.assertEqual(result.json()["connection"]["relay_activation_status"], "recovery_required")
        record = await self.assert_state("recovery_required")
        self.assertEqual(record["relay_generation"], 1)
        result = (await self.move(record["relay_url"], revision=record["settings_revision"])).raise_for_status().json()
        self.assertEqual(result["status"], "unchanged")
        self.assertEqual(result["connection"]["relay_activation_status"], "configured")
        await self.assert_state("configured")

    async def test_recovery_before_first_generation_change(self):
        self.runtime._nwc_unconfirmed_reassignments.add(self.pair["id"])
        record = await self.assert_state("recovery_required")
        self.assertEqual(record.get("relay_generation", 0), 0)
        result = (await self.move(record["relay_url"])).raise_for_status().json()
        self.assertEqual(result["status"], "unchanged")
        self.assertEqual(result["connection"]["relay_generation"], 0)
        await self.assert_state("configured")

    async def test_runtime_failure_and_same_target_recovery(self):
        async def fail_once(**kwargs):
            self.start.side_effect = self.real_start
            raise RuntimeError("synthetic scheduling failure")

        self.start.side_effect = fail_once
        result = await self.move("wss://new.example")
        self.assertEqual(result.json()["status"], "runtime_pending")
        self.assertEqual(result.json()["connection"]["relay_activation_status"], "pending")
        record = await self.assert_state("pending")
        await self.assert_state("configured", item=self.other)
        result = (await self.move(record["relay_url"], revision=record["settings_revision"])).raise_for_status().json()
        self.assertEqual(result["status"], "unchanged")
        await self.assert_state("configured")

    async def test_missing_stale_cancelling_and_duplicate_worker_bindings(self):
        rt = self.runtime
        key = self.pair["relay_url"]
        bindings = rt._nwc_task_bindings.pop(key)
        await self.assert_state("pending")
        bad = nwc.relay_binding({**self.current(), "relay_generation": 1})
        rt._nwc_task_bindings[key] = (bindings[0], frozenset([bad]))
        await self.assert_state("pending")
        rt._nwc_task_bindings[key] = (id(self.relay), bindings[1])
        await self.assert_state("pending")
        rt._nwc_task_bindings[key] = bindings
        stale_key = "wss://stale.example"
        rt._nwc_tasks[stale_key] = asyncio.create_task(self.worker())
        rt._nwc_task_bindings[stale_key] = (id(None), frozenset([bad]))
        await self.assert_state("pending")
        await rt._cancel_nwc_task(rt._nwc_tasks.pop(stale_key))
        rt._nwc_task_bindings.pop(stale_key)
        await self.assert_state("configured")
        rt._nwc_tasks[key].cancel()
        await self.assert_state("pending")

    async def test_integrated_generation_policy_and_old_revocations(self):
        url = self.relay.local_client_address
        result = (await self.move(url, "integrated")).raise_for_status().json()
        self.assertEqual(result["connection"]["relay_activation_status"], "configured")
        await self.assert_state("configured")
        old_pairs = self.runtime.relay_access_pairs(self.relay)
        old_frame = self.relay._sent_policy
        old_process = self.relay._process
        self.relay._process = SimpleNamespace(returncode=None)
        await self.assert_state("pending")
        self.relay._policy_process = self.relay._process
        await self.assert_state("pending")  # old ACK cannot attest new process
        self.ack_policy(old_pairs)
        await self.assert_state("configured")
        self.relay._sent_policy = None
        await self.assert_state("pending")
        self.ack_policy(old_pairs)
        # A current worker + old access digest is not a confirmed binding.
        self.ack_policy([{**old_pairs[0], "digest": "ab" * 32}])
        await self.assert_state("pending")
        self.ack_policy(old_pairs)
        self.assertIsNot(old_process, self.relay._process)
        result = (await self.move("wss://external.example", revision=1)).raise_for_status().json()
        self.assertEqual(result["connection"]["relay_activation_status"], "configured")
        await self.assert_state("configured")
        self.relay._sent_policy = old_frame
        await self.assert_state("pending")  # old grant still in acknowledged frame
        self.ack_policy([])
        bridge = self.relay.shared_bridge
        task = asyncio.create_task(self.worker())
        bridge.active[task] = ("pair", old_pairs[0]["digest"])
        await self.assert_state("pending")  # ASGI revocation has not drained
        await self.runtime._cancel_nwc_task(task)
        bridge.active.pop(task)
        await self.assert_state("configured")

    async def test_shared_domain_requires_current_ingress_grant(self):
        url = "wss://pay.example.com/relay/ws"
        self.relay.public_wss_url = url
        self.relay.public_address_selection = True
        self.relay.shared_domain_selection = True
        self.relay.shared_bridge.update_origin()
        self.ack_policy([])
        with patch.object(type(self.relay), "public_verified", new_callable=PropertyMock, return_value=True):
            result = (await self.move(url, "integrated")).raise_for_status().json()
        self.assertEqual(result["connection"]["relay_activation_status"], "configured")
        await self.assert_state("configured")
        bridge = self.relay.shared_bridge
        digests = bridge.digests
        bridge.digests = frozenset()
        await self.assert_state("pending")
        bridge.digests = digests
        await self.assert_state("configured")
        task = asyncio.create_task(self.worker())
        bridge.active[task] = ("pair", next(iter(digests)))
        bridge.stops[task] = asyncio.Event()
        bridge.stops[task].set()
        await self.assert_state("pending")  # withdrawn, even if digest was regranted
        await self.runtime._cancel_nwc_task(task)
        bridge.active.pop(task)
        bridge.stops.pop(task)
        await self.assert_state("configured")
        bridge.process = None
        await self.assert_state("pending")

    async def test_cancelled_policy_exchange_is_not_attested_by_later_ack(self):
        # No shared origin: cancellation historically invalidates the bridge
        # without necessarily stopping the process. A later ACK could be stale.
        process = self.relay._process
        process.stdin = MagicMock()
        process.stdin.drain = AsyncMock()
        entered = asyncio.Event()

        async def wait_for_ack():
            entered.set()
            await asyncio.Event().wait()

        process.stdout = SimpleNamespace(readline=AsyncMock(side_effect=wait_for_ack))
        pair = {"client": self.pair["client_pubkey"], "wallet": self.signer, "digest": "ab" * 32}
        with patch.object(self.relay, "_access_pairs", return_value=[pair]):
            exchange = asyncio.create_task(self.real_refresh(self.relay))
            await asyncio.wait_for(entered.wait(), 1)
            exchange.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await exchange
        self.assertIs(self.relay._policy_status_uncertain_process, process)
        self.ack_policy([])  # even another apparent ACK is not sufficient
        await self.assert_state("pending")
        self.relay._process = self.relay._policy_process = SimpleNamespace(returncode=None)
        self.ack_policy([])
        await self.assert_state("configured")

    async def test_disabled_connection_backend_and_stale_grant(self):
        nwc.toggle_nwc_connection(self.pair["id"])
        await self.real_start()
        await self.assert_state("disabled")
        nwc.toggle_nwc_connection(self.pair["id"])
        await self.real_start()
        from fastapi import HTTPException
        with patch.object(self.backend.lightning_backends, "bound", side_effect=HTTPException(409)):
            await self.assert_state("disabled")
        self.ack_policy([{"wallet": self.signer, "client": self.pair["client_pubkey"], "digest": "ab" * 32}])
        with patch.object(self.backend.lightning_backends, "bound", side_effect=HTTPException(409)):
            await self.assert_state("pending")  # disabled is not proof of revocation
        self.ack_policy([])
        await self.assert_state("configured")

    async def test_read_during_dispatch_and_control_transitions(self):
        rt = self.runtime
        async with rt._nwc_dispatch_lock:
            await asyncio.wait_for(self.assert_state("configured"), 2)
            async with self.backend.app.state.relay_control_lock:
                await asyncio.wait_for(self.assert_state("pending"), 2)
        async with rt._nwc_runtime_lock:
            await asyncio.wait_for(self.assert_state("pending"), 2)
        async with self.relay._policy_lock:
            await asyncio.wait_for(self.assert_state("pending"), 2)
        await self.assert_state("configured")

    async def test_auth_no_store_no_activation_or_durable_budget_side_effect(self):
        new = self.create()  # deliberately no ledger account yet
        before = nwc.NWC_CONNECTIONS_PATH.read_bytes()
        def db_snapshot():
            from contextlib import closing
            with closing(self.backend._db_conn()) as conn:
                return {table: [tuple(row) for row in conn.execute("SELECT * FROM " + table)]
                        for table in ("nwc_budget_accounts", "nwc_budget_reservations",
                                      "nwc_budget_usage", "nwc_budget_meta", "tx_history")}
        ledger_before = db_snapshot()
        start_calls, access_calls = self.start.await_count, self.access.await_count
        bindings = dict(self.runtime._nwc_task_bindings)
        with patch.object(self.runtime, "confirm_relay_store", side_effect=AssertionError("GET must not confirm storage")), \
             patch.object(nwc_budget.BudgetStore, "_ensure", side_effect=AssertionError("GET must not initialize a ledger")):
            self.pay.return_value = False
            self.assertEqual((await self.client.get("/api/admin/nwc/connections")).status_code, 401)
            self.pay.return_value = True
            self.unlock.return_value = False
            self.assertEqual((await self.client.get("/api/admin/nwc/connections")).status_code, 401)
            self.unlock.return_value = True
            record = await self.assert_state("pending", item=new)
            self.assertEqual(record["budget_spent_sat"], 0)
            await self.assert_state("configured")
        self.assertEqual(nwc.NWC_CONNECTIONS_PATH.read_bytes(), before)
        self.assertEqual(db_snapshot(), ledger_before)
        self.assertEqual(self.start.await_count, start_calls)
        self.assertEqual(self.access.await_count, access_calls)
        self.assertEqual(self.runtime._nwc_task_bindings, bindings)
