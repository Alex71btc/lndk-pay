"""Synthetic wallet histories and encrypted NIP-47 client requests."""

from contextlib import closing
import hashlib
import json
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import AsyncMock, Mock, patch

from bolt11 import Bolt11, decode, encode
from bolt11.models.tags import Tags
from fastapi import HTTPException

from backend import app as backend, nwc_history, nwc_runtime


LND = "lnd-default"
PHOENIX = "phoenix-fixture"
RECIPIENT = "26" * 32
CLIENT_KEY = "31" * 32
SERVER_KEY = "32" * 32


def zap(number, date, *, tags=(), amount=21000, raw_formatter=None, payment_hash=None):
    request = backend._sign_nostr_event_with_privkey({
        "kind": 9734, "content": "Synthetischer Zap ⚡", "created_at": date,
        "tags": [["p", RECIPIENT], ["amount", str(amount)],
                 ["relays", "wss://nostr.example"], *tags],
    }, "35" * 32)
    raw = raw_formatter(request) if raw_formatter else json.dumps(request, ensure_ascii=False, separators=(",", ":"))
    payment_hash = payment_hash or f"{number:064x}"
    invoice = encode(Bolt11(currency="bc", date=date, amount_msat=amount, tags=Tags.from_dict({
        "p": payment_hash, "s": "29" * 32, "h": hashlib.sha256(raw.encode()).hexdigest(),
    })), private_key="36" * 32)
    return {"payment_request": invoice, "payment_hash": payment_hash, "amount_msat": amount,
            "recipient_pubkey_hex": RECIPIENT, "zap_request_raw": raw, "zap_request_event": request,
            "comment": "optional comment", "identifier": "zap@example.com"}


class Wire:
    def __init__(self):
        self.sent = []

    async def send(self, message):
        self.sent.append(json.loads(message))


class HistoryTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        directory = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(patch.object(backend, "DB_PATH", directory / "wallet.db"))
        self.enterContext(patch.object(backend, "_retain_history_fiat"))
        backend.init_db()
        self.now = int(time.time()) - 100
        self.server = nwc_runtime._derive_nostr_pubkey_from_privkey_hex(SERVER_KEY)
        self.client = nwc_runtime._derive_nostr_pubkey_from_privkey_hex(CLIENT_KEY)
        self.pair = {"id": "fixture", "enabled": True, "backend_id": LND,
                     "client_pubkey": self.client, "wallet_service_pubkey": self.server,
                     "permissions": {"get_balance": True}, "name": "history-fixture"}
        self.connections = self.enterContext(patch.object(nwc_runtime, "load_connections", return_value=[self.pair]))
        self.bound = self.enterContext(patch.object(backend.lightning_backends, "bound"))
        self.enterContext(patch.object(backend, "load_config", return_value={}))
        self.enterContext(patch.object(nwc_runtime, "_get_server_privkey", return_value=SERVER_KEY))
        self.enterContext(patch.object(nwc_runtime, "_nwc_pending_responses", {}))
        self.enterContext(patch.object(nwc_runtime, "_nwc_response_ids_by_request", {}))

    def record(self, number, *, wallet=LND, direction="incoming", state="settled", date=None, raw=None):
        timestamp = self.now if date is None else date
        item = {"backend_id": wallet, "payment_hash": f"{number:064x}", "direction": direction,
                "type": "invoice" if direction == "incoming" else "payment", "status": state,
                "amount_sat": 21, "fee_sat": 0, "created_at": str(timestamp),
                "settled_at": str(timestamp + 1) if state == "settled" else None,
                "memo": "Ordinary wallet entry", "raw_json": raw or {}}
        backend.save_tx_history_item(item)
        return item

    async def request(self, params, *, integrated=True, method="list_transactions", raw_zap=None):
        body = json.dumps({"method": method, "params": params})
        if raw_zap is not None:
            body = body.replace('"fixture-original-zap"', raw_zap, 1)
        content = backend._nip04_encrypt(CLIENT_KEY, self.server, body)
        event = backend._sign_nostr_event_with_privkey({
            "kind": 23194, "created_at": int(time.time()), "tags": [["p", self.server]], "content": content,
        }, CLIENT_KEY)
        wire = Wire()
        message = json.dumps(["EVENT", "history-fixture", event])
        if integrated:
            await nwc_runtime.handle_nwc_relay_message(wire, "ws://127.0.0.1:18479", [self.pair], message)
        else:
            await nwc_runtime.handle_nwc_message(wire, self.pair, message)
        label, reply = wire.sent[-1]
        self.assertEqual((label, reply["kind"], reply["pubkey"]), ("EVENT", 23195, self.server))
        self.assertIn(["e", event["id"]], reply["tags"])
        return json.loads(backend._nip04_decrypt(CLIENT_KEY, self.server, reply["content"]))

    async def test_real_request_shapes_and_client_zap_selection_on_both_wallets(self):
        for wallet in (LND, PHOENIX):
            self.pair["backend_id"] = wallet
            for number, tags in ((1, []), (2, [["e", "34" * 32]])):
                job = {**zap(number, self.now, tags=tags), "backend_id": wallet}
                raw = {"payment_request": job["payment_request"], "amt_paid_msat": "21000"}
                self.record(number, wallet=wallet, raw=raw)
                nwc_history.remember_incoming_zap(backend._db_conn, job)
                self.record(number, wallet=wallet, raw=raw)  # backend refresh
            self.record(3, wallet=wallet)
            self.record(4, wallet=wallet, direction="outgoing")
            self.record(5, wallet=wallet, state="pending")
            job = zap(6, self.now, tags=[["e", "77" * 32]])
            self.record(6, wallet=wallet, direction="outgoing", raw={"payment_request": job["payment_request"]})
            value = nwc_history.payment_metadata({"nostr": job["zap_request_event"],
                "payer_data": {"secret": "synthetic private data"}}, decode(job["payment_request"]))
            nwc_history.store_metadata(backend._db_conn, wallet, "outgoing", job["payment_hash"], value)

            result = (await self.request({"limit": 20, "offset": 0, "unpaid": False}, integrated=True))["result"]
            self.assertEqual(result["total_count"], 5)
            amethyst_zaps = [row for row in result["transactions"] if row.get("metadata", {}).get("nostr")]
            self.assertEqual(len(amethyst_zaps), 3)
            for row in amethyst_zaps:
                request = row["metadata"]["nostr"]
                other_user = request["pubkey"] if row["type"] == "incoming" else next(t[1] for t in request["tags"] if t[0] == "p")
                self.assertEqual(other_user, job["zap_request_event"]["pubkey"] if row["type"] == "incoming" else RECIPIENT)
                self.assertEqual(request["content"], "Synthetischer Zap ⚡")
                self.assertNotIn("payer_data", row["metadata"])
                self.assertNotIn("preimage", row)
            primal = (await self.request({"until": self.now, "from": self.now, "limit": 50,
                                         "offset": 1, "unpaid": False, "type": "incoming"}, integrated=False))["result"]
            self.assertEqual(primal["total_count"], 3)
            self.assertEqual([row["payment_hash"] for row in primal["transactions"]], [f"{n:064x}" for n in (2, 3)])
            self.assertIn(["e", "34" * 32], primal["transactions"][0]["metadata"]["nostr"]["tags"])
            self.assertNotIn("metadata", primal["transactions"][1])
            self.assertTrue(all("nwc_metadata_json" not in row for row in backend.list_tx_history(50, backend_id=wallet)))

    async def test_filtering_stable_paging_and_backend_isolation_with_large_history(self):
        with closing(backend._db_conn()) as conn, conn:
            conn.executemany("""INSERT INTO tx_history
                (backend_id, payment_hash, direction, type, status, amount_sat, created_at)
                VALUES (?, ?, ?, 'payment', ?, 1, ?)""", [
                    (LND, f"{i:064x}", "incoming" if i % 2 else "outgoing",
                     "pending" if i % 3 == 0 else "settled", str(self.now - i // 100))
                    for i in range(1200)
                ])
        self.record(42, wallet=PHOENIX)
        self.record(2000, wallet=PHOENIX)
        self.record(5000, date=self.now + 200)
        params = {"limit": 50, "unpaid": True, "from": self.now - 4, "until": self.now - 1}
        with closing(backend._db_conn()) as conn:
            reference, total = nwc_history.read_page(conn, LND, {**params, "limit": 200}, self.now)
        observed = []
        for offset in range(0, 400, 50):
            page = (await self.request({**params, "offset": offset}, integrated=bool(offset % 100)))["result"]
            self.assertEqual(page["total_count"], 400)
            observed.extend(row["payment_hash"] for row in page["transactions"])
        self.assertEqual(total, 400)
        self.assertEqual(len(set(observed)), 400)
        self.assertEqual(observed[:200], [row["payment_hash"] for row in reference])
        self.assertNotIn(f"{2000:064x}", observed)
        self.assertFalse((await self.request({**params, "offset": 400}))["result"]["transactions"])
        self.assertEqual((await self.request({"type": "incoming", "limit": 0}))["result"]["total_count"], 400)
        self.assertEqual((await self.request({"limit": -1}))["error"]["code"], "INVALID_REQUEST")
        self.assertEqual((await self.request({"unpaid": "false"}))["error"]["code"], "INVALID_REQUEST")

    async def test_private_and_anonymous_zaps_never_expose_ancillary_metadata(self):
        for index, tag in enumerate((["anon"], ["anon", "synthetic encrypted identity"], ["-"]), 20):
            job = zap(index, self.now, tags=[tag])
            self.record(index, raw={"payment_request": job["payment_request"], "amt_paid_msat": "21000"})
            nwc_history.remember_incoming_zap(backend._db_conn, job)
            self.assertIsNone(nwc_history.payment_metadata({"comment": "private", "nostr": job["zap_request_event"]},
                                                           decode(job["payment_request"])))
        page = (await self.request({}))["result"]
        self.assertEqual(page["total_count"], 3)
        self.assertTrue(all("metadata" not in row for row in page["transactions"]))

    async def test_zero_periodic_budget_allows_authorized_history_reads(self):
        self.pair["limits"] = {"budget_period": "day", "budget_amount_sat": 0}
        self.pair["permissions"]["pay_invoice"] = True
        item = self.record(1)
        with patch.object(backend, "sync_lnd_tx_history", AsyncMock()):
            history = (await self.request({}))["result"]["transactions"]
            lookup = (await self.request({"payment_hash": item["payment_hash"]}, method="lookup_invoice"))["result"]
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["payment_hash"], item["payment_hash"])
        self.assertEqual(lookup["payment_hash"], item["payment_hash"])

    async def test_historical_job_and_integrity_checks(self):
        job = zap(33, self.now, raw_formatter=lambda event: json.dumps(event, ensure_ascii=True))
        raw = {"payment_request": job["payment_request"], "amt_paid_msat": "21000"}
        self.record(33, raw=raw, state="pending")
        nwc_history.backfill_incoming_zaps(backend._db_conn, {"pending_zaps": {"legacy": job}})
        pending = (await self.request({"unpaid": True}))["result"]["transactions"][0]
        self.assertNotIn("metadata", pending)
        self.record(33, raw=raw)
        with patch.object(backend, "sync_lnd_tx_history", new_callable=AsyncMock):
            lookup = (await self.request({"payment_hash": job["payment_hash"]}, method="lookup_invoice"))["result"]
        history = (await self.request({}))["result"]["transactions"][0]
        self.assertEqual(history, lookup)
        self.assertEqual(history["metadata"]["nostr"], job["zap_request_event"])
        self.assertEqual(history["metadata"]["recipient_data"], {"identifier": "zap@example.com"})
        self.assertIsNotNone(nwc_history.payment_metadata({"nostr": job["zap_request_event"]}, decode(job["payment_request"])))
        self.record(33, raw={**raw, "amt_paid_msat": "20999"})
        self.assertNotIn("metadata", (await self.request({}))["result"]["transactions"][0])
        self.assertIsNone(nwc_history.payment_metadata({"nostr": {**job["zap_request_event"], "content": "different"}},
                                                       decode(job["payment_request"])))
        self.assertIsNone(nwc_history.payment_metadata({"nostr": zap(34, self.now - 1)["zap_request_event"]},
                                                       decode(job["payment_request"])))

    async def test_exact_amounts_fees_and_states(self):
        self.record(15, raw={"amt_paid_msat": "21111"})
        self.record(16, direction="outgoing", raw={"value_msat": "20967", "fee_msat": "177",
                    "htlcs": [{"status": "SUCCEEDED", "resolve_time_ns": str((self.now + 3) * 10**9)}]})
        self.record(17, state="pending", raw={"value_msat": "21123", "state": "ACCEPTED"})
        self.record(18, state="failed", raw={"state": "CANCELED"})
        self.record(19, state="failed", direction="outgoing")
        rows = (await self.request({"unpaid": True}))["result"]["transactions"]
        values = {int(row["payment_hash"], 16): row for row in rows}
        self.assertEqual((values[15]["amount"], values[16]["amount"], values[16]["fees_paid"]), (21111, 20967, 177))
        self.assertEqual(values[16]["settled_at"], self.now + 3)
        self.assertEqual([values[key]["state"] for key in (17, 18, 19)], ["accepted", "expired", "failed"])
        self.assertEqual(values[17]["amount"], 21123)
        self.pair["backend_id"] = PHOENIX
        job = zap(22, self.now, amount=21013)
        self.record(22, wallet=PHOENIX, direction="outgoing", raw={"payment_request": job["payment_request"], "fees": 738})
        row = (await self.request({}))["result"]["transactions"][0]
        self.assertEqual((row["amount"], row["fees_paid"]), (21013, 738))

    async def test_outgoing_metadata_is_saved_only_after_verified_payment_and_budget_resolution(self):
        for wallet in (LND, PHOENIX):
            self.pair.update(backend_id=wallet, permissions={"get_balance": True, "pay_invoice": True})
            preimage = "82" * 32
            payment_hash = hashlib.sha256(bytes.fromhex(preimage)).hexdigest()
            job = zap(0, self.now, payment_hash=payment_hash)
            self.record(int(payment_hash, 16), wallet=wallet, direction="outgoing",
                        raw={"payment_request": job["payment_request"]})
            args = {"invoice": job["payment_request"], "amount": 21000,
                    "metadata": {"nostr": job["zap_request_event"]}}
            store = Mock()
            pay = AsyncMock(return_value={"payment_hash": payment_hash, "payment_preimage": "83" * 32})
            with (
                patch.object(nwc_runtime, "_budget_store", return_value=store),
                patch.object(nwc_runtime, "_nwc_payment_identity", new_callable=AsyncMock, return_value=("node", "bc", 0)),
                patch.object(backend, "_pay_bolt11_invoice", pay),
                patch.object(backend, "_phoenix_backend", return_value=Mock(pay=pay)),
            ):
                failed = await self.request(args, method="pay_invoice")
                self.assertEqual(failed["error"]["code"], "PAYMENT_FAILED")
                store.uncertain.assert_called_once_with(store.reserve.return_value)
                store.resolve.assert_not_called()
                before = (await self.request({}))["result"]["transactions"][0]
                self.assertNotIn("metadata", before)

                pay.return_value["payment_preimage"] = preimage
                approved = await self.request(args, method="pay_invoice")
                self.assertIsNone(approved["error"])
                store.resolve.assert_called_once_with(store.reserve.return_value, "settled")
                after = (await self.request({}))["result"]["transactions"][0]
                self.assertEqual(after["metadata"]["nostr"], job["zap_request_event"])
                self.assertNotIn("preimage", after)

    async def test_outgoing_wire_preserves_exact_invoice_description_and_original_invoice_fallback(self):
        for wallet, note_zap in ((LND, False), (LND, True), (PHOENIX, False), (PHOENIX, True)):
            with self.subTest(wallet=wallet, note_zap=note_zap):
                self.pair.update(backend_id=wallet, permissions={"get_balance": True, "pay_invoice": True})
                preimage = ("84" if note_zap else "85") * 32
                payment_hash = hashlib.sha256(bytes.fromhex(preimage)).hexdigest()
                job = zap(0, self.now, payment_hash=payment_hash, tags=[["e", "45" * 32]] if note_zap else [],
                          raw_formatter=lambda event: json.dumps(event, ensure_ascii=False).replace("wss://", r"wss:\/\/"))
                decoded = decode(job["payment_request"])
                self.assertIsNone(nwc_history.payment_metadata({"nostr": job["zap_request_event"]}, decoded))
                item = self.record(int(payment_hash, 16), wallet=wallet, direction="outgoing")
                item.update(origin="nwc", identifier=job["payment_request"], raw_json={"payment_preimage": preimage})
                backend.save_tx_history_item(item)
                pay = AsyncMock(return_value={"payment_hash": payment_hash, "payment_preimage": preimage})
                with (
                    patch.object(nwc_runtime, "_budget_store", return_value=Mock()),
                    patch.object(nwc_runtime, "_nwc_payment_identity", new_callable=AsyncMock, return_value=("node", "bc", 0)),
                    patch.object(backend, "_pay_bolt11_invoice", pay),
                    patch.object(backend, "_phoenix_backend", return_value=Mock(pay=pay)),
                ):
                    result = await self.request({"invoice": job["payment_request"], "metadata": {"nostr": "fixture-original-zap"}},
                                                integrated=wallet == LND, method="pay_invoice", raw_zap=job["zap_request_raw"])
                self.assertIsNone(result["error"])
                for raw in (item["raw_json"], {"payment_request": job["payment_request"]}):
                    backend.save_tx_history_item({**item, "raw_json": raw})
                    rows = (await self.request({"type": "outgoing"}, integrated=wallet == LND))["result"]["transactions"]
                    tx = next(row for row in rows if row["payment_hash"] == payment_hash)
                    self.assertEqual(tx["invoice"], job["payment_request"])
                    self.assertEqual(tx["metadata"]["nostr"], job["zap_request_event"])
                    self.assertNotIn("preimage", tx)

    def test_exact_wire_extraction_ignores_nested_lookalikes_and_rejects_duplicate_members(self):
        raw = r'{ "content" : "brackets } ] \" and escaped \/", "kind": 9734 }'
        body = ('{"unrelated":{"metadata":{"nostr":{"kind":0}}},"params":'
                '{"metadata":{"nostr":' + raw + '}}, "method":"pay_invoice"}')
        self.assertEqual(nwc_history.raw_zap_request(body), raw)
        self.assertIsNone(nwc_history.raw_zap_request(body.replace('"nostr":' + raw, '"nostr":{}, "nostr":' + raw)))
        self.assertIsNone(nwc_history.raw_zap_request(body.replace('"params":', '"params":{}, "params":')))
        self.assertIsNone(nwc_history.raw_zap_request(body.replace('"metadata":{"nostr":' + raw,
                                                                  '"metadata":{"nostr":' + raw + '},"metadata":{"nostr":' + raw)))

    def test_diagnostic_uses_the_authorized_pair_url_and_sanitized_flags(self):
        from backend.nwc import PAIR_RELAY_ACCESS

        script = Path(__file__).resolve().parents[2] / "scripts/wp4a1-diagnose.py"
        diagnostic = runpy.run_path(str(script))
        pair = {**self.pair, "relay_url": "wss://nostr.example", "relay_source": "integrated",
                "relay_access": PAIR_RELAY_ACCESS, "client_secret": CLIENT_KEY}
        self.assertRegex(diagnostic["client_relay_url"](pair), r"^wss://nostr\.example/nwc/[a-f0-9]{64}$")
        job = zap(1, self.now)
        metadata = {"nostr": job["zap_request_event"], "private_input": CLIENT_KEY}
        flags = nwc_history.zap_diagnostic(metadata)
        nwc_history.payment_metadata(metadata, decode(job["payment_request"]),
                                     raw_zap=job["zap_request_raw"], diagnostic=flags)
        self.assertEqual(flags, {"received": True, "kind_9734": True, "signature": True,
                                 "description_hash": True, "reason": "verified"})
        self.assertNotIn(CLIENT_KEY, json.dumps(flags))

    async def test_self_zap_reuses_only_public_request_bound_to_the_same_invoice(self):
        for wallet, receiving in ((LND, PHOENIX), (PHOENIX, LND)):
            self.pair.update(backend_id=wallet, permissions={"get_balance": True, "pay_invoice": True})
            preimage = "86" * 32
            payment_hash = hashlib.sha256(bytes.fromhex(preimage)).hexdigest()
            job = {**zap(0, self.now, payment_hash=payment_hash), "backend_id": receiving, "is_zap": True}
            queue_key = payment_hash if receiving == LND else f"{receiving}:{payment_hash}"
            item = self.record(int(payment_hash, 16), wallet=wallet, direction="outgoing",
                               raw={"payment_request": job["payment_request"]})
            pay = AsyncMock(return_value={"payment_hash": payment_hash, "payment_preimage": preimage})
            with (
                patch.object(backend, "load_config", return_value={"pending_zaps": {queue_key: job}}),
                patch.object(backend.lightning_backends, "connected_phoenixd", return_value={"id": PHOENIX}),
                patch.object(backend.lightning_backends, "lnd_enabled", return_value=True),
                patch.object(nwc_runtime, "_budget_store", return_value=Mock()),
                patch.object(nwc_runtime, "_nwc_payment_identity", new_callable=AsyncMock, return_value=("node", "bc", 0)),
                patch.object(backend, "_pay_bolt11_invoice", pay),
                patch.object(backend, "_phoenix_backend", return_value=Mock(pay=pay)),
            ):
                result = await self.request({"invoice": job["payment_request"]}, method="pay_invoice")
            self.assertIsNone(result["error"])
            row = (await self.request({}))["result"]["transactions"][0]
            self.assertEqual(row["metadata"], {"nostr": job["zap_request_event"]})
            self.assertNotIn("preimage", row)
            self.assertEqual(row["payment_hash"], item["payment_hash"])
            decoded = decode(job["payment_request"])
            different_invoice = zap(2, self.now)["payment_request"]
            self.assertIsNone(nwc_history.same_app_zap({"pending_zaps": {queue_key: job}}, receiving, decoded, different_invoice))
            private = {**zap(0, self.now, payment_hash=payment_hash, tags=[["anon", "cipher"]]),
                       "backend_id": receiving, "is_zap": True}
            self.assertIsNone(nwc_history.same_app_zap({"pending_zaps": {queue_key: private}}, receiving,
                                                       decode(private["payment_request"]), private["payment_request"]))

    async def test_permissions_revocation_and_wallet_status_precede_history_read(self):
        self.record(6)
        pair = dict(self.pair)
        for current, expected in (([], "UNAUTHORIZED"), ([{**pair, "enabled": False}], "UNAUTHORIZED"),
                                  ([{**pair, "permissions": {"get_balance": False}}], "RESTRICTED")):
            self.connections.return_value = current
            with patch.object(nwc_history, "read_page") as read:
                self.assertEqual((await self.request({}))["error"]["code"], expected)
                read.assert_not_called()
        self.connections.return_value = [pair]
        self.bound.side_effect = HTTPException(409, "Wallet disabled")
        with patch.object(nwc_history, "read_page") as read:
            self.assertEqual((await self.request({}))["error"]["code"], "RESTRICTED")
            read.assert_not_called()

    async def test_metadata_and_response_limits(self):
        job = zap(4, self.now)
        invoice = decode(job["payment_request"])
        self.assertIsNone(nwc_history.payment_metadata({"comment": "⚡" * 1800}, invoice))
        self.assertIsNone(nwc_history.payment_metadata({"nostr": job["zap_request_event"], "excess": "x" * 4096}, invoice))
        value = nwc_history.payment_metadata({"comment": "x" * (4096 - len('{"comment":""}'))}, invoice)
        self.assertEqual(len(value), 4096)
        self.record(6)
        self.record(7)
        with patch.object(nwc_history, "MAX_HISTORY_PLAINTEXT", 1):
            self.assertEqual((await self.request({}))["error"]["code"], "OTHER")
        self.assertEqual((await self.request({"limit": 1}))["result"]["total_count"], 2)

    async def test_retry_rechecks_current_permissions_and_bounds_history_memory(self):
        self.record(6)
        await self.request({"limit": 20})
        pending, = nwc_runtime._nwc_pending_responses.values()
        retry = Wire()
        await nwc_runtime._send_pending_nwc_response(retry, pending, retry=True)
        self.assertEqual(len(retry.sent), 1)
        self.connections.return_value = [{**self.pair, "permissions": {"get_balance": False}}]
        await nwc_runtime._send_pending_nwc_response(retry, pending, retry=True)
        self.assertEqual(len(retry.sent), 1)
        self.assertFalse(nwc_runtime._nwc_pending_responses)

        self.connections.return_value = [self.pair]
        await self.request({"limit": 20})
        content = next(iter(nwc_runtime._nwc_pending_responses.values()))["signed_event"]["content"]
        with patch.object(nwc_runtime, "NWC_PENDING_HISTORY_BYTES", len(content)):
            await self.request({"limit": 50})
            self.assertEqual(len(nwc_runtime._nwc_pending_responses), 1)

    async def test_lnd_backfill_imports_one_page_and_preserves_live_window(self):
        self.enterContext(patch.object(backend.app.state, "lnd_history_offsets", {}, create=True))

        async def fetch(*, index_offset=None):
            indices = [5, 6, 7] if index_offset is None else [index_offset + 1, index_offset + 2, index_offset + 3]
            return {"first_index_offset": str(indices[0]), "last_index_offset": str(indices[-1]),
                    "payments": [{"payment_index": str(i)} for i in indices]}

        request = AsyncMock(side_effect=fetch)
        for expected in (([5, 6, 7], [1, 2, 3]), ([5, 6, 7], [4]), ([5, 6, 7],)):
            pages = [(items, live) async for items, live in backend._lnd_history_pages(request, "payments")]
            self.assertEqual(tuple([int(item["payment_index"]) for item in items] for items, _ in pages), expected)
            self.assertEqual([live for _, live in pages], [True] + [False] * (len(expected) - 1))
        self.assertEqual(request.await_count, 5)
