"""WP1f.2e: real API, encrypted store, budget SQLite and dispatch gate.

Transport workers and backend availability are isolated fixtures. A synthetic
reservation stands in for wallet handoff: no wallet/network call is allowed.
"""
import asyncio
from contextlib import contextmanager
import sqlite3
import time
import unittest
from unittest.mock import PropertyMock, patch

from backend import nwc, nwc_budget
from test_nwc_relay_activation import RelayActivationTests as _Fixture

# Reuse fixture implementation without discovering the existing test cases.
_setup, _create, _worker, _stop = _Fixture.asyncSetUp, _Fixture.create, _Fixture.worker, _Fixture.stop_tasks
_current, _move = _Fixture.current, _Fixture.move
_ack, _ack_access, _listing, _assert_state = _Fixture.ack_policy, _Fixture.ack_access, _Fixture.listing, _Fixture.assert_state
del _Fixture


class AtomicSaveTests(unittest.IsolatedAsyncioTestCase):
    asyncSetUp, create, worker, stop_tasks = _setup, _create, _worker, _stop
    current, move = _current, _move
    ack_policy, ack_access, listing, assert_state = _ack, _ack_access, _listing, _assert_state

    @staticmethod
    def settings(**overrides):
        return {"name": "Atomic fixture", "max_payment_sat": 50, "budget_period": "day",
                "budget_amount_sat": 200, "allow_get_info": True, "allow_get_balance": False,
                "allow_pay_invoice": True, **overrides}

    async def combined(self, url="wss://new.example", source="external", revision=None, settings=None):
        return await self.client.post(f"/api/admin/nwc/connections/{self.pair['id']}/relay", json={
            "revision": self.current().get("settings_revision", 0) if revision is None else revision,
            "relay_url": url, "relay_source": source,
            "settings": self.settings() if settings is None else settings,
        })

    def budget(self):
        return nwc_budget.BudgetStore(self.backend._db_conn)

    def reserve(self, pair, event, payment, amount):
        return self.budget().reserve(pair, event * 64, payment * 64, amount, "02" + "cd" * 32, "mainnet")

    def reservations(self):
        with self.backend._db_conn() as db:
            return [tuple(row) for row in db.execute("SELECT * FROM nwc_budget_reservations ORDER BY event_id")]

    async def test_sequential_gap_and_atomic_revoke_at_first_dispatch(self):
        # Reproduce the accepted legacy POST behavior without the optional
        # object: a missing PATCH leaves old payment rights on the new relay.
        result = await self.move("wss://legacy-sequential.example")
        self.assertEqual(result.status_code, 200, result.text)
        old = self.current()
        self.reserve(old, "a", "b", 90)
        before = self.reservations()
        other = nwc._read_store()[1]
        real_write = nwc._write_store
        writes = []

        def observe(records):
            writes.append(records[0].copy())
            real_write(records)

        async def first_schedule(**kw):
            saved = self.current()
            self.assertEqual(saved["relay_url"], "wss://new.example")
            self.assertFalse(saved["permissions"]["pay_invoice"])
            with self.assertRaises(nwc_budget.BudgetError):
                self.reserve(saved, "c", "d", 1)
            await self.real_start(**kw)

        self.start.side_effect = first_schedule
        with patch.object(nwc, "_write_store", side_effect=observe):
            response = await self.combined(settings=self.settings(allow_pay_invoice=False, budget_amount_sat=0))
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(len(writes), 1)
        new = self.current()
        self.assertEqual(new["settings_revision"], old["settings_revision"] + 1)
        self.assertEqual(new["relay_generation"], old["relay_generation"] + 1)
        self.assertEqual(self.reservations(), before)
        self.assertEqual(nwc._read_store()[1], other)
        self.assertEqual(self.budget().summary(new)["spent_sat"], 90)

        # Real binding and durable claim gate. Only the wallet handler is
        # replaced with a synthetic reservation; it must see the new policy.
        rt = self.runtime
        event = {"id": "ef" * 32, "pubkey": new["client_pubkey"], "tags": [["p", self.signer]],
                 "created_at": new["relay_accept_after"] + 1}

        async def admit(ws, matched, event):
            with self.assertRaises(nwc_budget.BudgetError):
                self.reserve(matched, "e", "f", 1)

        with patch.object(rt, "_handle_request_event_once", side_effect=admit) as handler,                 patch.object(rt.time, "time", return_value=event["created_at"]):
            await rt._handle_request_event(None, old, event)
            handler.assert_not_awaited()
            await rt._handle_request_event(None, new, event)
            await rt._handle_request_event(None, new, event)
            handler.assert_awaited_once()
        self.assertEqual(self.reservations(), before)

    async def test_combined_four_directions_and_budget_carry(self):
        before = nwc._read_store()
        pair = self.current()
        spent = self.reserve(pair, "a", "b", 70)
        self.budget().resolve(spent, "settled")
        self.reserve(pair, "c", "d", 20)
        held = self.reservations()
        directions = [
            (self.relay.local_client_address, "integrated", self.settings(budget_period="week", budget_amount_sat=100)),
            ("wss://external.example", "external", self.settings(budget_period="month", budget_amount_sat=500, max_payment_sat=150)),
            ("wss://second.example", "external", self.settings(allow_pay_invoice=False, budget_amount_sat=0)),
            (self.relay.local_client_address, "integrated", self.settings(budget_amount_sat=500)),
        ]
        for number, (url, source, settings) in enumerate(directions, 1):
            result = await self.combined(url, source, settings=settings)
            self.assertEqual(result.status_code, 200, result.text)
            current = self.current()
            self.assertEqual(current["settings_revision"], number)
            self.assertEqual(current["relay_generation"], number)
            self.assertEqual(self.budget().summary(current)["spent_sat"], 90)
            self.assertEqual(self.reservations(), held)
            self.assertEqual(nwc._read_store()[0]["client_secret_encrypted"], before[0]["client_secret_encrypted"])
            self.assertEqual(nwc._read_store()[1], before[1])
            if number == 1:
                with self.assertRaises(nwc_budget.BudgetExceeded):
                    self.reserve(current, "e", "f", 11)
            if number == 2:
                # A higher limit is applied only once the new assignment is stored.
                self.assertEqual(current["limits"]["max_payment_sat"], 150)
            if number == 3:
                with self.assertRaises(nwc_budget.BudgetError):
                    self.reserve(current, "e", "f", 1)
        # Fourth supported direction: integrated -> new integrated client URL.
        new_url = "wss://pay.example.com/relay/ws"
        old_token = nwc.relay_access_token(self.current())
        self.relay.public_wss_url = new_url
        self.relay.public_address_selection = True
        self.relay.shared_domain_selection = True
        self.relay.shared_bridge.update_origin()
        with (patch.object(type(self.relay), "public_verified", new_callable=PropertyMock, return_value=True),
              patch.object(self.relay.shared_bridge, "ready", return_value=True)):
            response = await self.combined(new_url, "integrated", settings=self.settings(name="New public address"))
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(self.current()["relay_generation"], 5)
        self.assertEqual(self.current()["shared_relay_ingress"], "shared-domain-v1")
        self.assertNotEqual(nwc.relay_access_token(self.current()), old_token)
        self.assertEqual(self.reservations(), held)

    async def test_expanded_permission_only_on_new_binding(self):
        # Establish a restrictive stored policy first, then grant payment
        # rights simultaneously with the new relay.
        result = await self.client.patch(f"/api/admin/nwc/connections/{self.pair['id']}", json={
            "revision": 0, **self.settings(allow_pay_invoice=False, max_payment_sat=10, budget_amount_sat=0),
        })
        self.assertEqual(result.status_code, 200, result.text)
        old = self.current()
        with self.assertRaises(nwc_budget.BudgetError):
            self.reserve(old, "a", "b", 1)
        real_write = nwc._write_store

        def observe(records):
            self.assertEqual(self.current(), old)
            self.assertTrue(records[0]["permissions"]["pay_invoice"])
            self.assertEqual(records[0]["relay_url"], "wss://new.example")
            real_write(records)

        with patch.object(nwc, "_write_store", side_effect=observe):
            result = await self.combined(settings=self.settings(max_payment_sat=100, budget_amount_sat=200))
        self.assertEqual(result.status_code, 200, result.text)
        new = self.current()
        rt = self.runtime
        event = {"id": "ef" * 32, "pubkey": new["client_pubkey"], "tags": [["p", self.signer]],
                 "created_at": new["relay_accept_after"] + 1}

        async def submit(ws, matched, event):
            self.reserve(matched, "e", "f", 75)

        with patch.object(rt, "_handle_request_event_once", side_effect=submit) as handler, \
                patch.object(rt.time, "time", return_value=event["created_at"]):
            await rt._handle_request_event(None, old, event)
            handler.assert_not_awaited()
            await rt._handle_request_event(None, new, event)
            await rt._handle_request_event(None, new, event)
            handler.assert_awaited_once()
        self.assertEqual(len(self.reservations()), 1)
        self.assertEqual(self.budget().summary(new)["spent_sat"], 75)

    async def test_validation_and_conflict_before_any_write(self):
        raw = nwc.NWC_CONNECTIONS_PATH.read_bytes()
        cases = [
            (self.settings(enabled=True), "wss://new.example", 0, 422),
            (self.settings(allow_pay_invoice="false"), "wss://new.example", 0, 422),
            (self.settings(max_payment_sat=0), "wss://new.example", 0, 422),
            (self.settings(budget_amount_sat=0), "wss://new.example", 0, 422),
            (self.settings(), "https://not-a-websocket.example", 0, 422),
            (self.settings(), "wss://new.example", 7, 409),
        ]
        for settings, url, revision, expected in cases:
            with self.subTest(expected=expected):
                response = await self.combined(url, revision=revision, settings=settings)
                self.assertEqual(response.status_code, expected, response.text)
                self.assertEqual(nwc.NWC_CONNECTIONS_PATH.read_bytes(), raw)

    async def test_combined_auth_and_csrf(self):
        raw = nwc.NWC_CONNECTIONS_PATH.read_bytes()
        self.pay.return_value = False
        self.assertIn((await self.combined()).status_code, (401, 403))
        self.pay.return_value = True
        self.unlock.return_value = False
        self.assertEqual((await self.combined()).status_code, 401)
        self.unlock.return_value = True
        self.client.headers.pop("X-CSRF-Token")
        self.assertEqual((await self.combined()).status_code, 403)
        self.assertEqual(nwc.NWC_CONNECTIONS_PATH.read_bytes(), raw)

    async def test_noop_same_target_settings_and_disabled_pair(self):
        nwc.toggle_nwc_connection(self.pair["id"])
        old = self.current()
        result = await self.combined(settings=self.settings())
        self.assertEqual(result.status_code, 200, result.text)
        moved = self.current()
        self.assertFalse(moved["enabled"])
        self.assertEqual(moved["settings_revision"], old["settings_revision"] + 1)
        self.assertEqual((await self.listing())[moved["id"]]["relay_activation_status"], "disabled")
        result = await self.combined(settings=self.settings())
        self.assertEqual(result.json()["status"], "unchanged")
        self.assertEqual(self.current(), moved)
        result = await self.combined(settings=self.settings(name="Same relay"))
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(self.current()["settings_revision"], moved["settings_revision"] + 1)
        for key in ("relay_generation", "relay_accept_after", "enabled"):
            self.assertEqual(self.current()[key], moved[key])

    async def test_dispatch_drain_and_competing_revision(self):
        rt = self.runtime
        old = self.current()
        started, finish = asyncio.Event(), asyncio.Event()
        event = {"id": "aa" * 32, "pubkey": old["client_pubkey"], "tags": [["p", self.signer]],
                 "created_at": int(time.time())}

        async def submit(*args):
            self.reserve(old, "a", "b", 90)
            started.set()
            await finish.wait()

        with patch.object(rt, "_claim_and_dispatch_request", side_effect=submit):
            active = asyncio.create_task(rt._handle_request_event(None, old, event))
            await asyncio.wait_for(started.wait(), 2)
            move = asyncio.create_task(self.combined(revision=0, settings=self.settings(allow_pay_invoice=False)))
            await asyncio.sleep(.01)
            self.assertFalse(move.done())
            self.assertEqual(self.current(), old)
            competing = asyncio.create_task(self.combined("wss://competing.example", revision=0))
            finish.set()
            await active
            self.assertEqual((await move).status_code, 200)
            self.assertEqual((await competing).status_code, 409)
        self.assertFalse(self.current()["permissions"]["pay_invoice"])
        self.assertEqual(len(self.reservations()), 1)

    async def test_pre_rename_and_post_rename_failure_recovery(self):
        old = self.current()
        settings = self.settings(budget_period="week", allow_pay_invoice=False)
        with patch.object(nwc.os, "replace", side_effect=OSError):
            result = await self.combined(settings=settings)
        self.assertEqual((result.status_code, result.json()["stored_state"]), (503, "previous"))
        self.assertEqual(self.current(), old)
        with patch("backend.local_secret_key._fsync_directory", side_effect=OSError):
            result = await self.combined(settings=settings)
        self.assertEqual((result.status_code, result.json()["status"]), (503, "store_unconfirmed"))
        self.assertEqual(result.json()["stored_state"], "target")
        current = self.current()
        self.assertFalse(current["permissions"]["pay_invoice"])
        await self.assert_state("recovery_required")
        result = await self.move(current["relay_url"], revision=current["settings_revision"])
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(self.current(), current)
        await self.assert_state("configured")

    async def test_lost_ledger_finalization_is_fenced_until_explicit_recovery(self):
        class FailingStore(nwc_budget.BudgetStore):
            calls = 0

            @contextmanager
            def transaction(inner):
                inner.calls += 1
                with super().transaction() as db:
                    yield db
                    if inner.calls == 2:
                        raise sqlite3.OperationalError("synthetic finalization failure")

        store = FailingStore(self.backend._db_conn)
        with patch.object(self.runtime, "_budget_store", return_value=store):
            response = await self.combined(settings=self.settings(budget_period="week", allow_pay_invoice=False))
        self.assertEqual((response.status_code, response.json()["status"]), (503, "store_unconfirmed"))
        self.assertEqual(response.json()["stored_state"], "target")
        current = self.current()
        self.assertEqual(current["limits"]["budget_period"], "week")
        self.assertFalse(current["permissions"]["pay_invoice"])
        await self.assert_state("recovery_required")
        with patch.object(nwc_budget.BudgetStore, "ensure", side_effect=sqlite3.OperationalError):
            failed = await self.move(current["relay_url"], revision=current["settings_revision"])
        self.assertEqual(failed.json()["status"], "store_unconfirmed")
        await self.assert_state("recovery_required")
        response = await self.move(current["relay_url"], revision=current["settings_revision"])
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(self.current(), current)
        await self.assert_state("configured")
        with self.backend._db_conn() as db:
            period = db.execute("SELECT period FROM nwc_budget_accounts WHERE connection_id=?", (current["id"],)).fetchone()[0]
        self.assertEqual(period, "editable-v1:week")

    async def test_runtime_pending_full_record_and_recovery(self):
        async def fail_once(**kwargs):
            self.start.side_effect = self.real_start
            raise RuntimeError("synthetic scheduling failure")

        self.start.side_effect = fail_once
        response = await self.combined(settings=self.settings(allow_pay_invoice=False))
        self.assertEqual((response.status_code, response.json()["status"]), (503, "runtime_pending"))
        self.assertEqual(response.json()["stored_state"], "target")
        self.assertFalse(response.json()["connection"]["permissions"]["pay_invoice"])
        current = self.current()
        await self.assert_state("pending")
        response = await self.move(current["relay_url"], revision=current["settings_revision"])
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(self.current(), current)
        await self.assert_state("configured")
