"""Crash/restart checks in the isolated release image, with real relay policy.

Each case uses two fresh Python processes, an encrypted synthetic pair store,
SQLite and the existing Khatru binary. No external sockets or payment backend.
Only the wallet transport worker/handler and backend availability are fixtures.
"""
import asyncio
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory, gettempdir
import time
import unittest
from unittest.mock import AsyncMock, patch


ORIGIN = "wss://pay.example.com/relay/ws"
WALLET_KEY = "01" * 32  # exclusively synthetic
PAYMENT_HASH = "ab" * 32
NODE = "02" + "cd" * 32
CRASH_CODES = {"after_store": 71, "after_policy": 72,
               "atomic_after_store": 73, "atomic_after_policy": 74, "early_after_policy": 75}
ATOMIC_SETTINGS = {
    "name": "Atomic Khatru fixture",
    "permissions": {"get_info": True, "get_balance": False, "pay_invoice": True},
    "limits": {"max_payment_sat": 25, "budget_period": "day", "budget_amount_sat": 50},
}


def ports():
    with socket.socket() as a, socket.socket() as b:
        a.bind(("127.0.0.1", 0))
        b.bind(("127.0.0.1", 0))
        return a.getsockname()[1], b.getsockname()[1]


def wait_for_old_relay_exit(pair_ports):
    # The managed child must release its listeners when the crashed parent's
    # stdin pipe closes. Never kill a process by address or inspect host data.
    deadline = time.monotonic() + 8
    while True:
        try:
            with socket.socket() as a, socket.socket() as b:
                for sock, port in zip((a, b), pair_ports):
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    sock.bind(("127.0.0.1", port))
            return
        except OSError:
            if time.monotonic() >= deadline:
                raise AssertionError("Crashed process's relay did not release its ports") from None
            time.sleep(.05)


@unittest.skipUnless(os.getenv("BOLT12_PAY_TEST_SHARED_RUNTIME") == "1",
                     "requires isolated release runtime and Khatru")
class ReassignmentRestartTests(unittest.TestCase):
    def run_case(self, crash_at):
        with TemporaryDirectory(prefix="nwc-restart-") as directory:
            root = Path(directory)
            pair_ports = ports()
            env = {**os.environ, "APP_DATA_DIR": str(root),
                   "APP_CONFIG_PATH": str(root / "config.json"),
                   "CONFIG_JSON_PATH": str(root / "config.json"),
                   "NWC_REQUEST_DEDUP_PATH": str(root / "claims.json"),
                   "NOSTR_SERVER_PRIVKEY": WALLET_KEY,
                   "BOLT12_PAY_LOCAL_RELAY_BIN": "/usr/local/bin/bolt12-pay-nwc-relay",
                   "BOLT12_PAY_LOCAL_RELAY_PORT": str(pair_ports[0]),
                   "BOLT12_PAY_RELAY_CLIENT_PORT": str(pair_ports[1]),
                   "BOLT12_PAY_RELAY_CLIENT_BIND": "127.0.0.1",
                   "BOLT12_PAY_LOCAL_RELAY_LEGACY_LOOPBACK": "0",
                   "BOLT12_PAY_RELAY_NETWORK": "0", "BOLT12_PAY_RELAY_NETWORK_TEST": "0",
                   "BOLT12_PAY_RELAY_USE_WSS": "0", "BOLT12_PAY_RELAY_PRIVATE_WSS_URL": "",
                   "BOLT12_PAY_SHARED_RELAY_PROTOTYPE_URL": "",
                   "BOLT12_PAY_SHARED_RELAY_BOUNDED": "1", "WEB_CONCURRENCY": "1",
                   "PYTHONDONTWRITEBYTECODE": "1"}
            (root / "config.json").write_text(json.dumps({
                "local_nwc_relay_enabled": True, "local_nwc_relay_public_wss_url": ORIGIN,
                "local_nwc_relay_use_public_address": True, "local_nwc_relay_shared_domain": True,
            }))

            def child(phase):
                return subprocess.run([sys.executable, __file__, "--child", phase, crash_at],
                                      env=env, capture_output=True, text=True, timeout=30)

            crashed = child("crash")
            self.assertEqual(crashed.returncode, CRASH_CODES[crash_at], crashed.stderr[-4000:])
            wait_for_old_relay_exit(pair_ports)
            restarted = child("restart")
            self.assertEqual(restarted.returncode, 0, restarted.stderr[-4000:])
            self.assertIn("restart checks passed", restarted.stdout)
            wait_for_old_relay_exit(pair_ports)

    def test_restart_after_atomic_store_before_policy(self):
        self.run_case("after_store")

    def test_restart_after_policy_ack_before_worker_activation(self):
        self.run_case("after_policy")

    def test_atomic_restart_after_combined_store_before_policy(self):
        self.run_case("atomic_after_store")

    def test_atomic_restart_after_policy_ack_before_worker_activation(self):
        self.run_case("atomic_after_policy")

    def test_early_read_restart_after_policy_ack_before_worker_activation(self):
        self.run_case("early_after_policy")


async def child(phase, crash_at):
    # Imports occur only after the parent has supplied isolated data paths.
    root = Path(os.environ["APP_DATA_DIR"])
    assert os.getenv("BOLT12_PAY_TEST_SHARED_RUNTIME") == "1"
    assert root.parent.resolve() == Path(gettempdir()).resolve()
    assert root.name.startswith("nwc-restart-") and not root.is_symlink()
    assert phase in ("crash", "restart") and crash_at in CRASH_CODES
    import uvicorn
    import websockets
    from backend import app as backend, nwc, nwc_budget, nwc_runtime as rt
    from backend import local_nwc_relay, shared_relay

    assert backend.DB_PATH.parent == root and nwc.NWC_CONNECTIONS_PATH.is_relative_to(root)
    assert Path(backend.CONFIG_JSON_PATH).is_relative_to(root)
    if phase == "crash":
        assert not backend.DB_PATH.exists() and not nwc.NWC_CONNECTIONS_PATH.exists()
    else:
        assert (root / "fixture.json").is_file()
    backend.init_db()
    budget = nwc_budget.BudgetStore(backend._db_conn)
    budget.recover_at_startup()
    fixture_path = root / "fixture.json"
    relay = local_nwc_relay.LocalNwcRelay(backend.load_config(), rt.relay_access_pairs)
    backend.app.state.local_nwc_relay = relay
    assert relay.shared_bridge.configured()
    assert relay.local_client_address and relay.url
    signer = backend._nostr_server_pubkey_hex()
    assert signer == nwc._derive_nostr_pubkey_from_privkey_hex(WALLET_KEY)
    combined = crash_at.startswith("atomic_")
    old_shared = crash_at.endswith("after_policy")

    def make_pair(shared):
        return nwc.create_nwc_connection(wallet_service_pubkey=signer, name="Restart fixture",
            relay_url=ORIGIN if shared else relay.local_client_address,
            integrated_relay=True, relay_runtime_url=relay.url, secured_relay=True,
            shared_relay_ingress=shared, backend_id="phoenix-fixture", allow_get_info=True,
            allow_get_balance=True, allow_pay_invoice=True, max_payment_sat=100,
            budget_period="day", budget_amount_sat=1000)

    def sign(pair, timestamp, label):
        return backend._sign_nostr_event_with_privkey({"kind": 23194, "created_at": timestamp,
            "tags": [["p", signer]], "content": label}, pair["client_secret"])

    def rows():
        with backend._db_conn() as db:
            return {table: [list(row) for row in db.execute("SELECT * FROM " + table + " ORDER BY rowid")]
                    for table in ("nwc_budget_accounts", "nwc_budget_usage",
                                  "nwc_budget_reservations", "tx_history", "nwc_request_claims")}

    def assignment(shared):
        return {"relay_source": "integrated", "relay_access": nwc.PAIR_RELAY_ACCESS,
                "relay_runtime_url": relay.url,
                "relay_url": ORIGIN if shared else relay.local_client_address,
                **({"shared_relay_ingress": "shared-domain-v1"} if shared else {})}

    if phase == "crash":
        pair, other = make_pair(old_shared), make_pair(False)
        now = int(time.time())
        known = sign(pair, now, "known payment")
        known_other = sign(other, now, "known other request")
        fenced = sign(pair, now + rt.NWC_REQUEST_CLOCK_SKEW_SECONDS, "old future-skewed request")
        for event in (known, known_other):
            assert rt._claim_nwc_request(event["id"], event["created_at"])
        budget.reserve(pair, known["id"], PAYMENT_HASH, 10, NODE, "mainnet")
        budget.uncertain(known["id"])
        backend.save_tx_history_item({"backend_id": pair["backend_id"], "payment_hash": PAYMENT_HASH,
            "direction": "outgoing", "type": "payment", "amount_sat": 10, "status": "unknown",
            "created_at": str(now)})
        expected = {"records": nwc._read_store(), "rows": rows(), "known": known,
                    "known_other": known_other, "fenced": fenced,
                    "cutoff": now + rt.NWC_REQUEST_CLOCK_SKEW_SECONDS, "target": assignment(not old_shared)}
        fixture_path.write_text(json.dumps(expected))
    else:
        expected = json.loads(fixture_path.read_text())
        pair = nwc.get_nwc_connection(expected["records"][0]["id"])
        other = nwc.get_nwc_connection(expected["records"][1]["id"])
        assert nwc.relay_assignment(pair) == expected["target"]
        assert pair["relay_generation"] == pair["settings_revision"] == 1
        assert pair["relay_accept_after"] == expected["cutoff"]
        old_raw, other_raw = expected["records"]
        current_raw, current_other = nwc._read_store()
        untouched_fields = set(old_raw) - set(nwc.RELAY_ASSIGNMENT_FIELDS)
        if combined:
            assert rt.nwc_settings_match(pair, ATOMIC_SETTINGS)
            untouched_fields -= {"name", "permissions", "limits"}
        assert all(current_raw[k] == old_raw[k] for k in untouched_fields)
        assert current_other == other_raw
        assert rows() == expected["rows"]

    # Real policy projection from disk; wallet transport isn't allowed to open
    # any sockets or send payment requests in either process. Actual runtime
    # scheduling still runs and must hand off exactly the stored bindings.
    scheduled = []

    async def worker(url, connections, **kwargs):
        scheduled.append((url, connections))
        await asyncio.Event().wait()

    async def admission(base, token, allowed):
        try:
            async with websockets.connect(base + "/nwc/" + token, open_timeout=2, close_timeout=1):
                assert allowed, "revoked capability admitted"
        except websockets.exceptions.InvalidStatusCode as exc:
            # Go intentionally hides unknown capabilities with 404, while the
            # shared ASGI route rejects the upgrade with 403.
            assert not allowed and exc.status_code == (403 if base.endswith(shared_relay.BASE) else 404), \
                "unexpected handshake rejection"

    with patch.object(backend.lightning_backends, "bound"), patch.object(rt, "nwc_relay_loop", worker):
        relay.start()
        server = None
        server_task = None
        sock = None
        try:
            assert await asyncio.wait_for(relay.wait_ready(), 10)
            # Use actual shared ingress as well as Go's direct client listener.
            sock = socket.socket()
            sock.bind(("127.0.0.1", 0))
            sock.listen()
            web = f"ws://127.0.0.1:{sock.getsockname()[1]}" + shared_relay.BASE
            direct = relay.local_client_address.rstrip("/")
            shared_relay.install_log_filter()
            server = uvicorn.Server(uvicorn.Config(backend.app, lifespan="off", ws="websockets",
                ws_max_size=shared_relay.MAX_MESSAGE, ws_max_queue=1, ws_per_message_deflate=False,
                access_log=False, proxy_headers=False, timeout_graceful_shutdown=3))
            server_task = asyncio.create_task(server.serve(sockets=[sock]))
            async with asyncio.timeout(5):
                while not server.started:
                    await asyncio.sleep(.01)

            await rt.start_nwc_runtime()
            await asyncio.sleep(0)
            assert len(scheduled) == 1 and scheduled[0][0] == relay.url
            assert {nwc.relay_binding(c) for c in scheduled[0][1]} == {
                nwc.relay_binding(pair), nwc.relay_binding(other)}
            token = nwc.relay_access_token(pair)
            old_token = nwc.relay_access_token({**pair, "relay_generation": 0})
            await admission(direct, nwc.relay_access_token(other), True)
            await admission(web, nwc.relay_access_token(other), False)

            if phase == "crash":
                await admission(direct, old_token, True)
                await admission(web, old_token, old_shared)
                real_store = nwc_budget.BudgetStore.edit_connection if combined else rt.replace_relay_assignment
                real_refresh = relay.refresh_access

                def crash_after_store(*args, **kwargs):
                    real_store(*args, **kwargs)  # includes directory fsync and, for combined, SQLite commit
                    if combined:
                        assert rt.nwc_settings_match(nwc.get_nwc_connection(pair["id"]), ATOMIC_SETTINGS)
                    assert not rt._nwc_tasks  # both pairs shared the retired worker
                    os._exit(CRASH_CODES[crash_at])

                async def crash_after_policy(*args, **kwargs):
                    assert kwargs.get("required_client") == pair["client_pubkey"]
                    if combined:
                        assert rt.nwc_settings_match(nwc.get_nwc_connection(pair["id"]), ATOMIC_SETTINGS)
                    assert await real_refresh(*args, **kwargs)  # real Khatru ACK
                    assert not rt._nwc_tasks  # replacement worker not scheduled yet
                    await admission(direct, old_token, False)
                    await admission(web, old_token, False)
                    new_token = nwc.relay_access_token(nwc.get_nwc_connection(pair["id"]))
                    await admission(direct, new_token, True)
                    await admission(web, new_token, not old_shared)
                    os._exit(CRASH_CODES[crash_at])

                if crash_at.endswith("after_store"):
                    hook = (patch.object(nwc_budget.BudgetStore, "edit_connection", crash_after_store)
                            if combined else patch.object(rt, "replace_relay_assignment", crash_after_store))
                else:
                    hook = patch.object(relay, "refresh_access", crash_after_policy)
                with hook, patch.object(rt.time, "time", return_value=now):
                    await rt.reassign_nwc_relay(pair["id"], 0,
                        lambda: (nwc.get_nwc_connection(pair["id"]), expected["target"]), relay,
                        settings=ATOMIC_SETTINGS if combined else None)
                raise AssertionError("Expected abrupt process exit")

            assert token != old_token
            if combined:
                assert budget.summary(pair)["spent_sat"] == 10
                try:
                    budget.reserve(pair, "ef" * 32, "de" * 32, 26, NODE, "mainnet")
                except nwc_budget.BudgetExceeded:
                    pass
                else:
                    raise AssertionError("Previous maximum survived combined restart")
            await admission(direct, old_token, False)
            await admission(web, old_token, False)
            await admission(direct, token, True)
            await admission(web, token, not old_shared)

            # Restarted dispatch must reject pre-cutover requests and the
            # unchanged pair's already claimed request. After the fence,
            # a new event for the same uncertain payment still cannot
            # reserve funds or enter a payment submission.
            group = scheduled[0][1]
            if crash_at == "early_after_policy":
                # Actual new process + Khatru policy ACK + signed encrypted
                # requests during the original, persisted replay fence.
                from test_nwc_early_read import ResponseSocket, signed_request, response_payload
                timestamp = expected["cutoff"] - rt.NWC_REQUEST_CLOCK_SKEW_SECONDS + 1
                response_socket = ResponseSocket()
                with patch.object(rt.time, "time", return_value=timestamp):
                    events = [signed_request(backend, pair, timestamp, {"method": method, "params": {}})
                              for method in ("get_info", "get_balance", "pay_invoice", "make_invoice",
                                             "lookup_invoice", "list_transactions", "unknown")]
                    async def early_dispatch(event):
                        await rt.handle_nwc_relay_message(response_socket, relay.url, group,
                            json.dumps(["EVENT", "restart", event]))
                    with patch.object(rt, "_handle_request_event_once", AsyncMock()) as blocked:
                        for event in events:
                            await early_dispatch(event)
                        blocked.assert_not_awaited()
                    assert len(response_socket.sent) == 2
                    assert response_payload(backend, pair, response_socket.sent[0])["result_type"] == "get_info"
                    assert response_payload(backend, pair, response_socket.sent[1])["result"] == {"balance": 990000}
                    after_reads = rows()
                    prior = expected["rows"]
                    assert {r[0] for r in after_reads["nwc_request_claims"]} == (
                        {r[0] for r in prior["nwc_request_claims"]} | {e["id"] for e in events[:2]})
                    assert after_reads["nwc_budget_reservations"] == prior["nwc_budget_reservations"]
                    assert after_reads["tx_history"] == prior["tx_history"]
                    expected["rows"] = after_reads
            now = expected["cutoff"] + 1
            with patch.object(rt.time, "time", return_value=now):
                async def dispatch(event):
                    await rt.handle_nwc_relay_message(None, relay.url, group,
                        json.dumps(["EVENT", "restart", event]))

                with patch.object(rt, "_handle_request_event_once", AsyncMock()) as handler:
                    for label in ("known", "known_other", "fenced"):
                        await dispatch(expected[label])
                    handler.assert_not_awaited()
                assert not rt._claim_nwc_request(expected["known"]["id"], expected["known"]["created_at"])
                assert rows() == expected["rows"]
                fresh = sign(pair, now, "same payment hash, new request")

                async def duplicate_payment(ws, matched, event):
                    try:
                        budget.reserve(matched, event["id"], PAYMENT_HASH, 10, NODE, "mainnet")
                    except nwc_budget.BudgetDuplicate:
                        return
                    raise AssertionError("Uncertain payment could be reserved again")

                with patch.object(rt, "_handle_request_event_once", side_effect=duplicate_payment) as handler:
                    await dispatch(fresh)
                    await dispatch(fresh)
                    handler.assert_awaited_once()
                after = rows()
                claims = after.pop("nwc_request_claims")
                before = dict(expected["rows"])
                assert {r[0] for r in claims} == {r[0] for r in before.pop("nwc_request_claims")} | {fresh["id"]}
                assert after == before
            print("restart checks passed", flush=True)
        finally:
            try:
                await rt._stop_all_nwc_tasks()
                if server_task is not None:
                    server.should_exit = True
                    await asyncio.wait_for(server_task, 8)
            finally:
                if sock is not None:
                    sock.close()
                await relay.close()


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--child":
        asyncio.run(child(sys.argv[2], sys.argv[3]))
    else:
        unittest.main()
