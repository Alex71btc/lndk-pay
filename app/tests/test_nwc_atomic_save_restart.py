"""Actual abrupt process termination around the combined two-store commit.

Each subprocess opens only a temporary data root. The scheduler and durable
stores are real; external transport is replaced by an inert worker. The
complementary Khatru restart fixture covers actual local policy ACKs.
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

CRASH_CODES = {"before_rename": 81, "after_rename": 82, "before_worker": 83}
WALLET_KEY = "01" * 32
NODE = "02" + "cd" * 32
PAYMENT = "ab" * 32
TARGET = {"relay_url": "wss://new.example"}
SETTINGS = {
    "name": "Atomic restarted fixture",
    "permissions": {"get_info": True, "get_balance": False, "pay_invoice": True},
    "limits": {"max_payment_sat": 50, "budget_period": "week", "budget_amount_sat": 80},
}


class AtomicSaveRestartTests(unittest.TestCase):
    def run_case(self, stage):
        with tempfile.TemporaryDirectory(prefix="nwc-atomic-restart-") as directory:
            root = Path(directory)
            env = {**os.environ, "APP_DATA_DIR": str(root), "APP_CONFIG_PATH": str(root / "config.json"),
                   "CONFIG_JSON_PATH": str(root / "config.json"), "NWC_REQUEST_DEDUP_PATH": str(root / "claims.json"),
                   "NOSTR_SERVER_PRIVKEY": WALLET_KEY, "PYTHONDONTWRITEBYTECODE": "1",
                   "BOLT12_PAY_TEST_ATOMIC_RESTART": "1", "WEB_CONCURRENCY": "1"}
            for phase, code in (("crash", CRASH_CODES[stage]), ("restart", 0)):
                result = subprocess.run([sys.executable, __file__, "--child", phase, stage],
                                        env=env, text=True, capture_output=True, timeout=30)
                self.assertEqual(result.returncode, code, result.stderr[-4000:])
                if phase == "restart":
                    self.assertIn("atomic restart verified", result.stdout)

    def test_before_rename_after_budget_preparation(self):
        self.run_case("before_rename")

    def test_after_rename_before_sqlite_commit(self):
        self.run_case("after_rename")

    def test_after_both_commits_before_worker_activation(self):
        self.run_case("before_worker")


async def child(phase, stage):
    root = Path(os.environ["APP_DATA_DIR"])
    assert os.getenv("BOLT12_PAY_TEST_ATOMIC_RESTART") == "1"
    assert root.parent.resolve() == Path(tempfile.gettempdir()).resolve()
    assert root.name.startswith("nwc-atomic-restart-") and not root.is_symlink()
    assert phase in ("crash", "restart") and stage in CRASH_CODES

    from backend import app as owner, nwc, nwc_budget, nwc_runtime as rt
    assert owner.DB_PATH.is_relative_to(root) and nwc.NWC_CONNECTIONS_PATH.is_relative_to(root)
    assert Path(owner.CONFIG_JSON_PATH).is_relative_to(root)
    if phase == "crash":
        assert not owner.DB_PATH.exists() and not nwc.NWC_CONNECTIONS_PATH.exists()
    else:
        assert (root / "expected.json").is_file()
    owner.init_db()
    ledger = nwc_budget.BudgetStore(owner._db_conn)
    ledger.recover_at_startup()
    fixture_path = root / "expected.json"
    signer = nwc._derive_nostr_pubkey_from_privkey_hex(WALLET_KEY)

    def pair():
        return nwc.create_nwc_connection(wallet_service_pubkey=signer, name="Old fixture",
            relay_url="wss://old.example", backend_id="phoenix-fixture",
            allow_get_info=True, allow_get_balance=True, allow_pay_invoice=True,
            max_payment_sat=100, budget_period="none", budget_amount_sat=0)

    def rows():
        with owner._db_conn() as db:
            return {table: [list(row) for row in db.execute("SELECT * FROM " + table + " ORDER BY rowid")]
                    for table in ("nwc_budget_reservations", "nwc_request_claims", "tx_history")}

    def reserve(record, event, payment, amount):
        return ledger.reserve(record, event, payment, amount, NODE, "mainnet")

    def sign(record, timestamp, label):
        return owner._sign_nostr_event_with_privkey({"kind": 23194, "created_at": timestamp,
            "tags": [["p", signer]], "content": label}, record["client_secret"])

    import time
    if phase == "crash":
        old, other = pair(), pair()
        now = int(time.time())
        known = sign(old, now, "synthetic previously claimed payment")
        assert rt._claim_nwc_request(known["id"], known["created_at"])
        ledger.resolve(reserve(old, "ef" * 32, "de" * 32, 30), "settled")
        ledger.uncertain(reserve(old, known["id"], PAYMENT, 40))
        owner.save_tx_history_item({"backend_id": old["backend_id"], "payment_hash": PAYMENT,
            "direction": "outgoing", "type": "payment", "amount_sat": 40, "status": "unknown",
            "created_at": str(now)})
        expected = {"raw": nwc._read_store(), "rows": rows(), "known": known, "now": now}
        fixture_path.write_text(json.dumps(expected))
    else:
        expected = json.loads(fixture_path.read_text())
        old = nwc.get_nwc_connection(expected["raw"][0]["id"])
        other = nwc.get_nwc_connection(expected["raw"][1]["id"])
        raw, other_raw = nwc._read_store()
        assert other_raw == expected["raw"][1]
        assert rows() == expected["rows"]
        if stage == "before_rename":
            assert raw == expected["raw"][0]
        else:
            assert nwc.relay_assignment(old) == TARGET
            assert rt.nwc_settings_match(old, SETTINGS)
            assert old["relay_generation"] == old["settings_revision"] == 1
            assert old["relay_accept_after"] == expected["now"] + rt.NWC_REQUEST_CLOCK_SKEW_SECONDS
            fields = {*nwc.RELAY_ASSIGNMENT_FIELDS, "name", "permissions", "limits",
                      "relay_generation", "relay_accept_after", "settings_revision", "budget_carry_windows"}
            assert {k:v for k,v in raw.items() if k not in fields} == {
                k:v for k,v in expected["raw"][0].items() if k not in fields}
        with owner._db_conn() as db:
            period = db.execute("SELECT period FROM nwc_budget_accounts WHERE connection_id=?", (old["id"],)).fetchone()[0]
        assert period == "editable-v1:" + ("none" if stage == "before_rename" else "week")
        assert ledger.summary(old)["spent_sat"] == 70

    scheduled = []

    async def inert_worker(url, connections, **kwargs):
        scheduled.extend(connections)
        await asyncio.Event().wait()

    with patch.object(rt, "_get_server_privkey", return_value=WALLET_KEY),             patch.object(owner.lightning_backends, "bound"), patch.object(rt, "nwc_relay_loop", inert_worker):
        await rt.start_nwc_runtime()
        await asyncio.sleep(0)
        assert len(scheduled) == 2
        assert nwc.relay_binding(old) in {nwc.relay_binding(c) for c in scheduled}
        if phase == "crash":
            write = nwc._write_store

            def crash_write(records):
                # Called within second BudgetStore transaction, after
                # marker preparation committed. No real wallet is touched.
                if stage == "after_rename":
                    write(records)
                os._exit(CRASH_CODES[stage])

            async def crash_worker(**kwargs):
                # The JSON and final SQLite commit have both returned.
                os._exit(CRASH_CODES[stage])

            hook = (patch.object(rt, "_start_nwc_tasks", crash_worker) if stage == "before_worker" else
                    patch.object(nwc, "_write_store", crash_write))
            with hook, patch.object(rt.time, "time", return_value=expected["now"]):
                await rt.reassign_nwc_relay(old["id"], 0,
                    lambda: (nwc.get_nwc_connection(old["id"]), TARGET), None, settings=SETTINGS)
            raise AssertionError("Expected process interruption")
        else:
            try:
                now = max(int(time.time()), old.get("relay_accept_after", 0) + 1)
                with patch.object(rt.time, "time", return_value=now),                         patch.object(rt, "_handle_request_event_once", AsyncMock()) as handler:
                    await rt._handle_request_event(None, old, expected["known"])
                    handler.assert_not_awaited()
                    if stage != "before_rename":
                        old_worker = {**old, "relay_url": "wss://old.example", "relay_generation": 0,
                                      "relay_accept_after": 0}
                        await rt._handle_request_event(None, old_worker, sign(old, now, "new event, old binding"))
                        handler.assert_not_awaited()
                try:
                    reserve(old, "12" * 32, PAYMENT, 1)
                except nwc_budget.BudgetDuplicate:
                    pass
                else:
                    raise AssertionError("Uncertain payment could be reserved again")
                if stage != "before_rename":
                    for amount in (11, 51):
                        try:
                            reserve(old, "34" * 32, "56" * 32, amount)
                        except nwc_budget.BudgetExceeded:
                            pass
                        else:
                            raise AssertionError("New budget/maximum bypassed after restart")
                assert rows() == expected["rows"]
                print("atomic restart verified", flush=True)
            finally:
                await rt._stop_all_nwc_tasks()


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--child":
        asyncio.run(child(sys.argv[2], sys.argv[3]))
    else:
        unittest.main()
