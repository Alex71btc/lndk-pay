import asyncio
import hashlib
import json
import sqlite3
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import AsyncMock, Mock, patch

from bolt11 import Bolt11, encode
from bolt11.models.tags import Tags
import backend.nwc_runtime as nwc_runtime
from backend import app as backend


class FakeWebSocket:
    def __init__(self):
        self.sent = []

    async def send(self, message):
        self.sent.append(json.loads(message))


class FakeReceiveWebSocket(FakeWebSocket):
    def __init__(self, messages):
        super().__init__()
        self.messages = list(messages)

    async def recv(self):
        message = self.messages.pop(0)
        if isinstance(message, BaseException):
            raise message
        return json.dumps(message)


class FakeConnectionContext:
    def __init__(self, websocket):
        self.websocket = websocket

    async def __aenter__(self):
        return self.websocket

    async def __aexit__(self, exc_type, exc, traceback):
        return False


class NwcRuntimeTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        directory = Path(self.enterContext(TemporaryDirectory()))
        self.legacy_requests = directory / "nwc_processed_requests.json"
        self.enterContext(patch.object(backend, "DB_PATH", directory / "wallet.db"))
        self.enterContext(patch.object(nwc_runtime, "NWC_REQUEST_DEDUP_PATH", self.legacy_requests))
        nwc_runtime._nwc_pending_responses.clear()
        nwc_runtime._nwc_response_ids_by_request.clear()

    def authorize_retry(self, client):
        secret = "01" * 32
        self.retry_signer = nwc_runtime._derive_nostr_pubkey_from_privkey_hex(secret)
        self.enterContext(patch.object(nwc_runtime, "_get_server_privkey", return_value=secret))
        self.enterContext(patch.object(nwc_runtime, "load_connections",
            return_value=[{"client_pubkey": client, "wallet_service_pubkey": self.retry_signer}]))
        return self.retry_signer

    async def test_shared_subscription_contains_all_wallet_keys_and_cursor(self):
        ws = FakeWebSocket()
        connections = [
            {"wallet_service_pubkey": "bb" * 32, "client_pubkey": "22" * 32},
            {"wallet_service_pubkey": "aa" * 32, "client_pubkey": "11" * 32},
            {"wallet_service_pubkey": "bb" * 32, "client_pubkey": "22" * 32},
        ]

        await nwc_runtime._send_nwc_relay_subscription(
            ws,
            "wss://relay.example",
            connections,
            since=1234,
        )

        request = ws.sent[0]
        self.assertEqual(request[0], "REQ")
        self.assertEqual(request[2]["authors"], ["11" * 32, "22" * 32])
        self.assertEqual(request[2]["#p"], ["aa" * 32, "bb" * 32])
        self.assertEqual(request[2]["since"], 1234)

    def test_log_formatter_drops_relay_credentials_and_pair_path(self):
        token = "ab" * 32
        message = f'wss://user:password@relay.example:443/nwc/{token}?token=fixture /nwc/{token}'
        expected = "wss://relay.example:443 /nwc/[redacted]"
        self.assertEqual(nwc_runtime._redact_relay_log(message), expected)
        self.assertEqual(nwc_runtime._safe_log_text(message), expected)

    def test_info_event_advertises_all_supported_read_methods(self):
        event = nwc_runtime._build_info_event()
        methods = set(event["content"].split())

        self.assertIn("get_balance", methods)
        self.assertIn("lookup_invoice", methods)
        self.assertIn("list_transactions", methods)
        self.assertIn(["extensions", "05 06"], event["tags"])
        self.assertIn(["encryption", "nip04"], event["tags"])

    async def test_relay_only_dispatches_signed_fresh_nip47_requests(self):
        from backend.app import _sign_nostr_event_with_privkey

        now = int(time.time())
        fields = {"kind": 23194, "created_at": now, "tags": [["p", "22" * 32]], "content": "fixture"}
        event = _sign_nostr_event_with_privkey(fields, "01" * 32)
        stale = _sign_nostr_event_with_privkey({**fields, "created_at": now - 90000}, "01" * 32)
        connection = {"client_pubkey": event["pubkey"], "wallet_service_pubkey": "22" * 32}
        dispatch = AsyncMock()
        ws = FakeWebSocket()
        handlers = (
            lambda msg: nwc_runtime.handle_nwc_relay_message(ws, "wss://relay.example", [connection], msg),
            lambda msg: nwc_runtime.handle_nwc_message(ws, connection, msg),
        )
        with patch.object(nwc_runtime, "_handle_request_event", dispatch):
            for handler in handlers:
                for rejected in ({**event, "sig": ""}, {**event, "content": "changed"}, stale):
                    await handler(json.dumps(["EVENT", "test", rejected]))
                dispatch.assert_not_awaited()
                await handler(json.dumps(["EVENT", "test", event]))
                dispatch.assert_awaited_once_with(ws, connection, event)
                dispatch.reset_mock()

    async def test_closed_active_subscription_forces_reconnect(self):
        relay = "wss://relay.example"
        sub_id = nwc_runtime._build_relay_subscription_id(relay)

        with self.assertRaises(nwc_runtime.NwcRelaySubscriptionClosed):
            await nwc_runtime.handle_nwc_relay_message(
                FakeWebSocket(),
                relay,
                [],
                json.dumps(["CLOSED", sub_id, "rate-limited: slow down"]),
            )

    async def test_relay_loop_reconnects_after_closed_subscription(self):
        relay = "wss://relay.example"
        connections = [{
            "name": "test",
            "client_pubkey": "11" * 32,
            "wallet_service_pubkey": "22" * 32,
        }]
        first_ws = FakeReceiveWebSocket([[
            "CLOSED",
            nwc_runtime._build_relay_subscription_id(relay),
            "rate-limited: slow down",
        ]])
        second_ws = FakeReceiveWebSocket([asyncio.CancelledError()])
        connect = Mock(side_effect=[
            FakeConnectionContext(first_ws),
            FakeConnectionContext(second_ws),
        ])
        delay = AsyncMock()
        publish_info = AsyncMock()

        with (
            patch.object(nwc_runtime.websockets, "connect", new=connect),
            patch.object(nwc_runtime, "_publish_nwc_info_event", new=publish_info),
            patch.object(nwc_runtime.asyncio, "sleep", new=delay),
        ):
            with self.assertRaises(asyncio.CancelledError):
                await nwc_runtime.nwc_relay_loop(relay, connections)

        self.assertEqual(connect.call_count, 2)
        publish_info.assert_awaited_once()
        delay.assert_awaited_once()

    async def test_external_relay_republishes_info_without_reconnect(self):
        socket = FakeReceiveWebSocket([TimeoutError(), asyncio.CancelledError()])
        connect = Mock(return_value=FakeConnectionContext(socket))
        publish_info = AsyncMock()
        connection = {"client_pubkey": "11" * 32, "wallet_service_pubkey": "22" * 32}
        with (
            patch.object(nwc_runtime.websockets, "connect", connect),
            patch.object(nwc_runtime, "_publish_nwc_info_event", publish_info),
        ):
            with self.assertRaises(asyncio.CancelledError):
                await nwc_runtime.nwc_relay_loop("wss://relay.example", [connection])
        connect.assert_called_once()
        self.assertEqual(publish_info.await_count, 2)

    async def test_long_lived_group_reconnect_bounds_original_cursor_by_freshness(self):
        now = int(time.time())
        later = now + nwc_runtime.NWC_REQUEST_DEDUP_TTL_SECONDS + 100
        clock = now
        first = FakeReceiveWebSocket([ConnectionError("synthetic reconnect")])
        second = FakeReceiveWebSocket([asyncio.CancelledError()])

        def reconnect_delay(*args):
            nonlocal clock
            clock = later
            return 0

        pair = {"client_pubkey": "11" * 32, "wallet_service_pubkey": "22" * 32}
        with (patch.object(nwc_runtime.time, "time", side_effect=lambda: clock),
              patch.object(nwc_runtime.websockets, "connect", side_effect=[
                  FakeConnectionContext(first), FakeConnectionContext(second)]),
              patch.object(nwc_runtime, "_publish_nwc_info_event", AsyncMock()),
              patch.object(nwc_runtime, "_nwc_reconnect_delay", side_effect=reconnect_delay)):
            with self.assertRaises(asyncio.CancelledError):
                await nwc_runtime.nwc_relay_loop("wss://relay.example", [pair])

        self.assertEqual(first.sent[0][2]["since"], now - nwc_runtime.NWC_INITIAL_LOOKBACK_SECONDS)
        self.assertEqual(second.sent[0][2]["since"], later - nwc_runtime.NWC_REQUEST_DEDUP_TTL_SECONDS)

    async def test_relay_ack_is_read_while_wallet_dispatch_is_waiting(self):
        wallet = self.authorize_retry("11" * 32)
        event = {"id": "request", "created_at": int(time.time()), "pubkey": "11" * 32, "tags": [["p", wallet]]}
        pair = {"client_pubkey": event["pubkey"], "wallet_service_pubkey": wallet}
        begun, acknowledged = asyncio.Event(), asyncio.Event()
        socket = FakeWebSocket()
        socket.recv = AsyncMock()

        async def receive():
            if socket.recv.await_count == 1:
                return json.dumps(["EVENT", "fixture", event])
            if socket.recv.await_count == 2:
                await begun.wait()
                return json.dumps(["OK", "reply", True, ""])
            await asyncio.Event().wait()

        async def dispatch(*args):
            begun.set()
            await asyncio.wait_for(acknowledged.wait(), 1)
            raise asyncio.CancelledError

        socket.recv.side_effect = receive
        ack = Mock(side_effect=lambda *args: acknowledged.set())
        with (
            patch.object(nwc_runtime.websockets, "connect", return_value=FakeConnectionContext(socket)),
            patch.object(nwc_runtime, "_publish_nwc_info_event", new_callable=AsyncMock),
            patch.object(nwc_runtime, "_is_verified_request_event", return_value=True),
            patch.object(nwc_runtime, "_handle_request_event", side_effect=dispatch),
            patch.object(nwc_runtime, "_handle_ok_message", ack),
        ):
            with self.assertRaises(asyncio.CancelledError):
                await asyncio.wait_for(nwc_runtime.nwc_relay_loop("wss://relay.example", [pair]), 2)
        ack.assert_called_once()

    async def test_rejected_response_forces_reconnect_and_stays_pending(self):
        request = {
            "id": "request-id",
            "pubkey": "11" * 32,
            "tags": [["p", "22" * 32]],
        }
        signed_response = {"id": "response-id", "kind": 23195}
        nwc_runtime._register_pending_nwc_response(request, signed_response)

        with self.assertRaises(nwc_runtime.NwcRelayPublishRejected):
            await nwc_runtime.handle_nwc_relay_message(
                FakeWebSocket(),
                "wss://relay.example",
                [{"client_pubkey": request["pubkey"], "wallet_service_pubkey": request["tags"][0][1]}],
                json.dumps(["OK", "response-id", False, "rate-limited: slow down"]),
            )

        self.assertIn("response-id", nwc_runtime._nwc_pending_responses)

    async def test_accepted_response_is_removed_from_retry_queue(self):
        request = {
            "id": "request-id",
            "pubkey": "11" * 32,
            "tags": [["p", "22" * 32]],
        }
        signed_response = {"id": "response-id", "kind": 23195}
        nwc_runtime._register_pending_nwc_response(request, signed_response)

        await nwc_runtime.handle_nwc_relay_message(
            FakeWebSocket(),
            "wss://relay.example",
            [{"client_pubkey": request["pubkey"], "wallet_service_pubkey": request["tags"][0][1]}],
            json.dumps(["OK", "response-id", True, ""]),
        )

        self.assertNotIn("response-id", nwc_runtime._nwc_pending_responses)

    async def test_permanently_rejected_response_is_not_retried(self):
        request = {
            "id": "request-id",
            "pubkey": "11" * 32,
            "tags": [["p", "22" * 32]],
        }
        signed_response = {"id": "response-id", "kind": 23195}
        nwc_runtime._register_pending_nwc_response(request, signed_response)

        await nwc_runtime.handle_nwc_relay_message(
            FakeWebSocket(),
            "wss://relay.example",
            [{"client_pubkey": request["pubkey"], "wallet_service_pubkey": request["tags"][0][1]}],
            json.dumps(["OK", "response-id", False, "invalid: bad event"]),
        )

        self.assertNotIn("response-id", nwc_runtime._nwc_pending_responses)

    async def test_reconnect_retries_only_responses_for_that_relay(self):
        matching_request = {
            "id": "matching-request",
            "pubkey": "11" * 32,
            "tags": [["p", self.authorize_retry("11" * 32)]],
        }
        other_request = {
            "id": "other-request",
            "pubkey": "33" * 32,
            "tags": [["p", "44" * 32]],
        }
        matching_response = {"id": "matching-response", "kind": 23195}
        other_response = {"id": "other-response", "kind": 23195}
        nwc_runtime._register_pending_nwc_response(matching_request, matching_response)
        nwc_runtime._register_pending_nwc_response(other_request, other_response)
        ws = FakeWebSocket()

        await nwc_runtime._resend_pending_nwc_responses(
            ws,
            [{"client_pubkey": "11" * 32, "wallet_service_pubkey": self.retry_signer}],
        )

        self.assertEqual(ws.sent, [["EVENT", matching_response]])

    async def test_relay_loop_retries_rate_limited_response_after_reconnect(self):
        relay = "wss://relay.example"
        request = {
            "id": "request-id",
            "pubkey": "11" * 32,
            "tags": [["p", self.authorize_retry("11" * 32)]],
        }
        response = {"id": "response-id", "kind": 23195}
        connections = [{
            "name": "test",
            "client_pubkey": "11" * 32,
            "wallet_service_pubkey": self.retry_signer,
        }]
        nwc_runtime._register_pending_nwc_response(request, response)

        first_ws = FakeReceiveWebSocket([[
            "OK",
            "response-id",
            False,
            "rate-limited: slow down",
        ]])
        second_ws = FakeReceiveWebSocket([asyncio.CancelledError()])
        connect = Mock(side_effect=[
            FakeConnectionContext(first_ws),
            FakeConnectionContext(second_ws),
        ])
        delay = AsyncMock()

        with (
            patch.object(nwc_runtime.websockets, "connect", new=connect),
            patch.object(nwc_runtime, "_publish_nwc_info_event", new=AsyncMock()),
            patch.object(nwc_runtime, "_send_nwc_relay_subscription", new=AsyncMock()),
            patch.object(nwc_runtime.asyncio, "sleep", new=delay),
        ):
            with self.assertRaises(asyncio.CancelledError):
                await nwc_runtime.nwc_relay_loop(relay, connections)

        self.assertEqual(first_ws.sent, [["EVENT", response]])
        self.assertEqual(second_ws.sent, [["EVENT", response]])
        delay.assert_awaited_once()

    async def test_duplicate_request_retries_response_without_reexecuting(self):
        event = {
            "id": "ab" * 32,
            "created_at": int(time.time()),
            "pubkey": "11" * 32,
            "tags": [["p", self.authorize_retry("11" * 32)]],
        }
        signed_response = {"id": "response-id", "kind": 23195}
        nwc_runtime._register_pending_nwc_response(event, signed_response)
        self.assertTrue(nwc_runtime._claim_nwc_request(event["id"], event["created_at"]))
        execute = AsyncMock()
        ws = FakeWebSocket()

        with patch.object(
            nwc_runtime,
            "_handle_request_event_once",
            new=execute,
        ):
            await nwc_runtime._handle_request_event(ws, {}, event)

        execute.assert_not_awaited()
        self.assertEqual(ws.sent, [["EVENT", signed_response]])

    async def test_duplicate_event_is_executed_only_once(self):
        event = {
            "id": "ab" * 32,
            "created_at": int(time.time()),
        }
        execute = AsyncMock()

        with patch.object(
            nwc_runtime,
            "_handle_request_event_once",
            new=execute,
        ):
            await nwc_runtime._handle_request_event(None, {}, event)
            await nwc_runtime._handle_request_event(None, {}, event)

        execute.assert_awaited_once()

    async def test_concurrent_requests_use_one_durable_claim(self):
        event = {"id": "ab" * 32, "created_at": int(time.time())}
        with patch.object(nwc_runtime, "_handle_request_event_once", new_callable=AsyncMock) as execute:
            await asyncio.gather(
                nwc_runtime._handle_request_event(None, {}, event),
                nwc_runtime._handle_request_event(None, {}, event),
            )
        execute.assert_awaited_once()

    async def test_interrupted_handler_leaves_claim_for_next_process(self):
        event = {"id": "ab" * 32, "created_at": int(time.time())}

        async def interrupted(*_):
            with sqlite3.connect(backend.DB_PATH) as independent_connection:
                claim = independent_connection.execute("SELECT event_id FROM nwc_request_claims").fetchone()
            self.assertEqual(claim, (event["id"],))
            raise asyncio.CancelledError

        with patch.object(nwc_runtime, "_handle_request_event_once", side_effect=interrupted):
            with self.assertRaises(asyncio.CancelledError):
                await nwc_runtime._handle_request_event(None, {}, event)

        with patch.object(nwc_runtime, "_handle_request_event_once", new_callable=AsyncMock) as execute:
            await nwc_runtime._handle_request_event(None, {}, event)
        execute.assert_not_awaited()

    async def test_recent_legacy_claim_blocks_after_upgrade(self):
        event = {"id": "ab" * 32, "created_at": int(time.time())}
        legacy = json.dumps({event["id"]: time.time()})
        self.legacy_requests.write_text(legacy, encoding="utf-8")

        with patch.object(nwc_runtime, "_handle_request_event_once", new_callable=AsyncMock) as execute:
            await nwc_runtime._handle_request_event(None, {}, event)

        execute.assert_not_awaited()
        self.assertEqual(self.legacy_requests.read_text(encoding="utf-8"), legacy)

    async def test_dispatch_is_blocked_when_storage_fails(self):
        event = {"id": "ab" * 32, "created_at": int(time.time())}
        with (
            patch.object(backend, "_db_conn", side_effect=sqlite3.OperationalError("fixture failure")),
            patch.object(nwc_runtime, "_send_nwc_error", new_callable=AsyncMock) as send_error,
            patch.object(nwc_runtime, "_handle_request_event_once", new_callable=AsyncMock) as execute,
        ):
            await nwc_runtime._handle_request_event(None, {}, event)

        execute.assert_not_awaited()
        send_error.assert_awaited_once()

    async def test_full_journal_preserves_live_claims(self):
        event = {"id": "ab" * 32, "created_at": int(time.time())}
        other = {**event, "id": "cd" * 32}
        with (
            patch.object(nwc_runtime, "NWC_REQUEST_DEDUP_MAX_ITEMS", 1),
            patch.object(nwc_runtime, "_send_nwc_error", new_callable=AsyncMock) as send_error,
            patch.object(nwc_runtime, "_handle_request_event_once", new_callable=AsyncMock) as execute,
        ):
            await nwc_runtime._handle_request_event(None, {}, event)
            await nwc_runtime._handle_request_event(None, {}, other)
            await nwc_runtime._handle_request_event(None, {}, event)

        execute.assert_awaited_once_with(None, {}, event)
        send_error.assert_awaited_once()

    def test_reconnect_backoff_is_bounded_and_honors_retry_after(self):
        class RelayError(Exception):
            headers = {"Retry-After": "45"}

        self.assertEqual(
            nwc_runtime._nwc_reconnect_delay(1, RelayError(), jitter=1.0),
            45.0,
        )
        self.assertEqual(
            nwc_runtime._nwc_reconnect_delay(20, RuntimeError(), jitter=1.0),
            nwc_runtime.NWC_RECONNECT_MAX_SECONDS,
        )


class NwcLookupPermissionTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        secret = "01" * 32
        signer = nwc_runtime._derive_nostr_pubkey_from_privkey_hex(secret)
        self.signer = self.enterContext(patch.object(nwc_runtime, "_get_server_privkey", return_value=secret))
        self.event = {"id": "ab" * 32, "pubkey": "11" * 32,
                      "tags": [["p", signer]]}
        self.connection = {"id": "lookup-fixture", "enabled": True,
                           "client_pubkey": self.event["pubkey"],
                           "wallet_service_pubkey": signer,
                           "backend_id": "lnd-default",
                           "permissions": {"get_balance": True}}
        self.params = {"payment_hash": hashlib.sha256(bytes.fromhex("44" * 32)).hexdigest()}
        self.tx = {"payment_hash": self.params["payment_hash"],
                   "amount_sat": 123, "direction": "incoming", "status": "settled",
                   "memo": "synthetic private description", "raw_json": {"r_preimage": "44" * 32}}
        self.connections = self.enterContext(patch.object(nwc_runtime, "load_connections",
                                                          return_value=[self.connection]))
        self.lnd_sync = self.enterContext(patch.object(backend, "sync_lnd_tx_history", new_callable=AsyncMock))
        self.phoenix_sync = AsyncMock()
        self.phoenix = self.enterContext(patch.object(backend, "_phoenix_backend",
                                                     return_value=Mock(sync=self.phoenix_sync)))
        self.bound = self.enterContext(patch.object(backend.lightning_backends, "bound", return_value=Mock()))
        self.enterContext(patch.object(backend, "load_config", return_value={}))
        self.history = self.enterContext(patch.object(nwc_runtime, "_lookup_wallet_transaction", return_value=self.tx))
        self.error = self.enterContext(patch.object(nwc_runtime, "_send_nwc_error", new_callable=AsyncMock))
        self.success = self.enterContext(patch.object(nwc_runtime, "_send_nwc_success", new_callable=AsyncMock))

    async def lookup(self, connection=None, params=None):
        await nwc_runtime._handle_lookup_invoice_request(
            None, self.event, self.connection if connection is None else connection,
            self.params if params is None else params,
        )

    async def test_lookup_denied_before_any_sync_or_history_without_read_permission(self):
        for backend_id in ("lnd-default", "phoenix-fixture"):
            for permissions in (None, {}, *(
                {"get_balance": False, "get_info": info, "pay_invoice": pay}
                for info in (False, True) for pay in (False, True)
            )):
                with self.subTest(backend_id=backend_id, permissions=permissions):
                    self.error.reset_mock()
                    await self.lookup({**self.connection, "backend_id": backend_id,
                                       "permissions": permissions})
                    self.error.assert_awaited_once_with(None, self.event, "RESTRICTED", "lookup_invoice not allowed")
        self.lnd_sync.assert_not_awaited()
        self.phoenix_sync.assert_not_awaited()
        self.bound.assert_not_called()
        self.history.assert_not_called()
        self.success.assert_not_awaited()

    async def test_lookup_allowed_on_bound_wallet_only(self):
        for backend_id in ("lnd-default", "phoenix-fixture"):
            with self.subTest(backend_id=backend_id):
                self.connection["backend_id"] = backend_id
                self.connection["permissions"] = {"get_balance": True, "get_info": False, "pay_invoice": False}
                self.history.reset_mock()
                self.success.reset_mock()
                await self.lookup()
                self.history.assert_called_once_with(backend_id, self.params["payment_hash"])
                self.success.assert_awaited_once()
                args = self.success.await_args.args
                self.assertEqual(args[:3], (None, self.event, "lookup_invoice"))
                self.assertEqual(args[3]["payment_hash"], self.params["payment_hash"])
                self.assertEqual(args[3]["preimage"], "44" * 32)
        self.lnd_sync.assert_awaited_once()
        self.phoenix_sync.assert_awaited_once()
        self.error.assert_not_awaited()

    async def test_lookup_unknown_hash_does_not_read_other_wallets(self):
        self.history.return_value = None
        await self.lookup(params={"payment_hash": "55" * 32})
        self.history.assert_called_once_with("lnd-default", "55" * 32)
        self.error.assert_awaited_once_with(None, self.event, "NOT_FOUND", "Invoice not found")
        self.success.assert_not_awaited()

    async def test_lookup_missing_hash_does_not_sync(self):
        await self.lookup(params={})
        self.error.assert_awaited_once_with(None, self.event, "INVALID_REQUEST", "Missing or invalid payment hash")
        self.lnd_sync.assert_not_awaited()
        self.phoenix_sync.assert_not_awaited()
        self.history.assert_not_called()

    async def test_get_info_lists_methods_of_the_current_pair(self):
        for backend_id in ("lnd-default", "phoenix-fixture"):
            self.connection["backend_id"] = backend_id
            for allow_balance, allow_pay in ((True, True), (True, False), (False, True), (False, False)):
                with self.subTest(backend=backend_id, balance=allow_balance, pay=allow_pay):
                    self.success.reset_mock()
                    self.connection["permissions"] = {
                        "get_info": True, "get_balance": allow_balance, "pay_invoice": allow_pay,
                    }
                    await nwc_runtime._handle_get_info_request(None, self.event, self.connection)
                    methods = set(self.success.await_args.args[-1]["methods"])
                    self.assertEqual(methods, {"get_info", "make_invoice"} |
                        ({"get_balance", "lookup_invoice", "list_transactions"} if allow_balance else set()) |
                        ({"pay_invoice"} if allow_pay else set()))
        self.connection["permissions"]["get_info"] = False
        await nwc_runtime._handle_get_info_request(None, self.event, self.connection)
        self.error.assert_awaited_once_with(None, self.event, "RESTRICTED", "get_info not allowed")
        self.assertIn("pay_invoice", nwc_runtime._build_info_event()["content"].split())

    async def test_dispatch_uses_current_permission_not_stale_relay_snapshot(self):
        current = {**self.connection, "permissions": {"get_balance": False}}
        self.connections.return_value = [current]
        payload = {"method": "lookup_invoice", "params": self.params}
        with patch.object(nwc_runtime, "_parse_request_payload", return_value=(payload, None)):
            await nwc_runtime._handle_request_event_once(None, self.connection, self.event)
        self.error.assert_awaited_once_with(None, self.event, "RESTRICTED", "lookup_invoice not allowed")
        self.lnd_sync.assert_not_awaited()
        self.history.assert_not_called()
        self.success.assert_not_awaited()

    async def test_request_dispatch_requires_current_wallet_signer(self):
        self.signer.return_value = "02" * 32
        with patch.object(nwc_runtime, "_parse_request_payload") as parse:
            await nwc_runtime._handle_request_event_once(None, self.connection, self.event)
        parse.assert_not_called()
        self.success.assert_not_awaited()

    async def test_pending_invoice_does_not_expose_preimage_or_paid_amount(self):
        self.tx["status"] = "pending"
        self.tx["raw_json"].update(value_msat="123111", amt_paid_msat="125937", state="ACCEPTED")
        await self.lookup()
        result = self.success.await_args.args[-1]
        self.assertNotIn("preimage", result)
        self.assertEqual((result["amount"], result["state"], result["settled"]), (123111, "accepted", False))

    async def test_settled_receipt_reports_verified_preimage_and_actual_msat(self):
        self.tx["raw_json"].update(value_msat="123111", amt_paid_msat="125937")
        await self.lookup()
        result = self.success.await_args.args[-1]
        self.assertEqual((result["amount"], result["state"], result["preimage"]), (125937, "settled", "44" * 32))

    async def test_make_invoice_preserves_lnd_amount_and_expiry(self):
        amount, expiry, created = 1001, 60, int(time.time())
        payment_hash = self.params["payment_hash"]
        request = encode(Bolt11(currency="bc", date=created, amount_msat=amount,
            tags=Tags.from_dict({"p": payment_hash, "s": "33" * 32, "d": "fixture", "x": expiry})),
            private_key="01" * 32)
        connection = {**self.connection, "permissions": {"get_info": True}}
        with patch.object(backend, "_create_bolt11_invoice", AsyncMock(
            return_value={"payment_request": request, "payment_hash": payment_hash},
        )) as create:
            await nwc_runtime._handle_make_invoice_request(None, self.event, connection,
                {"amount": amount, "expiry": expiry, "description": "fixture"})
        self.assertEqual(create.await_args.kwargs["amount_msat"], amount)
        self.assertEqual(create.await_args.kwargs["expiry"], expiry)
        self.assertEqual(self.success.await_args.args[-1]["expires_at"], created + expiry)
        self.assertEqual(self.success.await_args.args[-1]["amount"], amount)

    async def test_make_invoice_rejects_unrepresentable_phoenixd_amount(self):
        connection = {**self.connection, "backend_id": "phoenix-fixture", "permissions": {"get_info": True}}
        with patch.object(backend, "_create_bound_invoice", AsyncMock()) as create:
            await nwc_runtime._handle_make_invoice_request(None, self.event, connection, {"amount": 1001})
        create.assert_not_awaited()
        self.error.assert_awaited_once_with(None, self.event, "INVALID_REQUEST", "Phoenixd requires whole-sat invoices")

    async def test_lookup_rechecks_permission_and_binding_after_async_sync(self):
        for changes in ({"permissions": {"get_balance": False}}, {"enabled": False},
                        {"backend_id": "other-wallet"}, {"id": "replacement"}, None):
            with self.subTest(changes=changes):
                self.connections.return_value = [self.connection]
                self.error.reset_mock()

                async def revoke():
                    self.connections.return_value = ([] if changes is None else
                                                     [{**self.connection, **changes}])

                self.lnd_sync.side_effect = revoke
                await self.lookup()
                self.error.assert_awaited_once_with(None, self.event, "RESTRICTED", "lookup_invoice not allowed")
        self.history.assert_not_called()
        self.success.assert_not_awaited()


if __name__ == "__main__":
    unittest.main()
