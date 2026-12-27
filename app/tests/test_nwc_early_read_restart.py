"""Actual abrupt process termination after an admitted early read.

External websocket transport and wallet availability are inert fixtures.
The scheduler, encrypted connection store, request journal and budget
ledger are the real implementations. No live wallet or network.
"""
import asyncio
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

WALLET_KEY = "01" * 32
CRASH_CODE = 85


class EarlyReadRestartTests(unittest.TestCase):
    def test_confirmed_early_read_and_durable_claim_after_restart(self):
        with tempfile.TemporaryDirectory(prefix="nwc-early-restart-") as directory:
            root = Path(directory)
            env = {**os.environ, "APP_DATA_DIR": str(root), "APP_CONFIG_PATH": str(root / "config.json"),
                   "CONFIG_JSON_PATH": str(root / "config.json"), "NWC_REQUEST_DEDUP_PATH": str(root / "claims.json"),
                   "NOSTR_SERVER_PRIVKEY": WALLET_KEY, "PYTHONDONTWRITEBYTECODE": "1",
                   "BOLT12_PAY_TEST_EARLY_RESTART": "1", "WEB_CONCURRENCY": "1"}
            for phase, code in (("crash", CRASH_CODE), ("restart", 0)):
                result = subprocess.run([sys.executable, __file__, "--child", phase],
                                        env=env, text=True, capture_output=True, timeout=30)
                self.assertEqual(result.returncode, code, result.stderr[-4000:])
                if phase == "restart":
                    self.assertIn("early read restart verified", result.stdout)


async def child(phase):
    root = Path(os.environ["APP_DATA_DIR"])
    assert os.getenv("BOLT12_PAY_TEST_EARLY_RESTART") == "1"
    assert root.parent.resolve() == Path(tempfile.gettempdir()).resolve()
    assert root.name.startswith("nwc-early-restart-") and not root.is_symlink()
    assert phase in ("crash", "restart")

    import time
    from backend import app as owner, nwc, nwc_budget, nwc_runtime as rt
    from test_nwc_early_read import ResponseSocket, signed_request, response_payload

    assert owner.DB_PATH.is_relative_to(root) and nwc.NWC_CONNECTIONS_PATH.is_relative_to(root)
    assert Path(owner.CONFIG_JSON_PATH).is_relative_to(root)
    fixture = root / "expected.json"
    assert fixture.exists() == (phase == "restart")
    if phase == "crash":
        assert not owner.DB_PATH.exists() and not nwc.NWC_CONNECTIONS_PATH.exists()
    owner.init_db()
    ledger = nwc_budget.BudgetStore(owner._db_conn)
    ledger.recover_at_startup()
    signer = nwc._derive_nostr_pubkey_from_privkey_hex(WALLET_KEY)
    scheduled = []

    async def inert_worker(url, connections, **kwargs):
        scheduled.extend(connections)
        await asyncio.Event().wait()

    def create():
        return nwc.create_nwc_connection(wallet_service_pubkey=signer, name="Early restart fixture",
            relay_url="wss://old.example", backend_id="phoenix-fixture", allow_get_info=True,
            allow_get_balance=True, allow_pay_invoice=True, max_payment_sat=100,
            budget_period="day", budget_amount_sat=1000)

    def event(pair, timestamp, method):
        return signed_request(owner, pair, timestamp, {"method": method, "params": {}})

    def reservations():
        with owner._db_conn() as db:
            return [list(row) for row in db.execute("SELECT * FROM nwc_budget_reservations ORDER BY event_id")]

    def claims():
        with owner._db_conn() as db:
            return {r[0] for r in db.execute("SELECT event_id FROM nwc_request_claims")}

    async def dispatch(pair, request, socket):
        await rt.handle_nwc_relay_message(socket, pair["relay_url"], [pair], json.dumps(["EVENT", "fixture", request]))

    with (patch.object(owner.app.state, "local_nwc_relay", None, create=True),
          patch.object(rt, "_get_server_privkey", return_value=WALLET_KEY),
          patch.object(owner.lightning_backends, "bound"),
          patch.object(rt, "nwc_relay_loop", inert_worker),
          patch.object(rt, "_handle_pay_invoice_request", AsyncMock()) as pay):
        if phase == "crash":
            old, other = create(), create()
            when = int(time.time())
            known = event(old, when, "pay_invoice")
            assert rt._claim_nwc_request(known["id"], known["created_at"])
            held = ledger.reserve(old, known["id"], "ab"*32, 40, "02"+"cd"*32, "mainnet")
            ledger.uncertain(held)
            first_read = event(old, when + 1, "get_balance")
            old_payment = event(old, when + 60, "pay_invoice")
            await rt.start_nwc_runtime()
            with patch.object(rt.time, "time", return_value=when):
                pair, status = await rt.reassign_nwc_relay(old["id"], 0,
                    lambda: (nwc.get_nwc_connection(old["id"]), {"relay_url": "wss://new.example"}), None)
            assert status == "changed" and pair["relay_accept_after"] == when + 60
            socket = ResponseSocket()
            with patch.object(rt.time, "time", return_value=when+1):
                await dispatch(pair, first_read, socket)
                await dispatch(pair, old_payment, socket)
                assert len(socket.sent) == 1
                assert response_payload(owner, pair, socket.sent[0])["result"] == {"balance": 960000}
                assert claims() == {known["id"], first_read["id"]}
                pay.assert_not_awaited()
            fixture.write_text(json.dumps({"id": pair["id"], "raw": nwc._read_store(), "when": when,
                "known": known, "read": first_read, "payment": old_payment, "reservations": reservations()}))
            os._exit(CRASH_CODE)

        expected = json.loads(fixture.read_text())
        pair = nwc.get_nwc_connection(expected["id"])
        when = expected["when"]
        assert nwc._read_store() == expected["raw"]
        assert pair["relay_generation"] == pair["settings_revision"] == 1
        assert pair["relay_accept_after"] == when + 60
        assert pair["relay_url"] == "wss://new.example"
        assert not rt._nwc_pending_responses
        assert reservations() == expected["reservations"]
        socket = ResponseSocket()
        with patch.object(rt.time, "time", return_value=when+2):
            new_read = event(pair, when+2, "get_info")
            await dispatch(pair, new_read, socket)  # worker not confirmed yet
            assert new_read["id"] not in claims()
            await rt.start_nwc_runtime()
            await asyncio.sleep(0)
            assert nwc.relay_binding(pair) in {nwc.relay_binding(c) for c in scheduled}
            await dispatch(pair, expected["read"], socket)  # persisted claim
            await dispatch(pair, expected["known"], socket)
            await dispatch(pair, expected["payment"], socket)
            await dispatch(pair, event(pair, when, "get_info"), socket)
            assert not socket.sent
            await dispatch(pair, new_read, socket)
            assert response_payload(owner, pair, socket.sent[-1])["result_type"] == "get_info"
            assert len(socket.sent) == 1
            assert claims() == {expected["known"]["id"], expected["read"]["id"], new_read["id"]}
            pay.assert_not_awaited()
        with patch.object(rt.time, "time", return_value=when+61):
            await dispatch(pair, expected["payment"], socket)  # timestamp remains fenced
            pay.assert_not_awaited()
            fresh_payment = event(pair, when+61, "pay_invoice")
            await dispatch(pair, fresh_payment, socket)
            await dispatch(pair, fresh_payment, socket)
            pay.assert_awaited_once()
        assert reservations() == expected["reservations"]
        assert ledger.summary(pair)["spent_sat"] == 40
        await rt._stop_all_nwc_tasks()
        print("early read restart verified", flush=True)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--child":
        asyncio.run(child(sys.argv[2]))
    else:
        unittest.main()
