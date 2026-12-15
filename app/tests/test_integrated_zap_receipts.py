import copy
from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import runpy
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import AsyncMock, patch

from bolt11 import Bolt11, encode
from bolt11.models.tags import Tags

from backend import app as backend
from test_lnurl_payment_integrity import high_s


def make_job(backend_id, event_zap):
    now = int(time.time())
    signer = "45" * 32
    recipient = "61" * 32
    tags = [["p", recipient], ["amount", "21000"], ["relays", "wss://requested.example"]]
    if event_zap:
        tags.append(["e", "32" * 32])
    request = backend._sign_nostr_event_with_privkey({
        "kind": 9734, "tags": tags, "content": "synthetic", "created_at": now,
    }, "34" * 32)
    raw = json.dumps(request, ensure_ascii=False)
    preimage = ("56" if backend_id == "lnd-default" else "57") * 32
    payment_hash = hashlib.sha256(bytes.fromhex(preimage)).hexdigest()
    bolt11 = encode(Bolt11(
        currency="bc", date=now, amount_msat=21000,
        tags=Tags.from_dict({"p": payment_hash, "s": "67" * 32,
                             "h": hashlib.sha256(raw.encode()).hexdigest()}),
    ), private_key="89" * 32)
    job = {
        "created_at": now, "recipient_pubkey_hex": recipient, "payer_pubkey_hex": request["pubkey"],
        "amount_msat": 21000, "payment_hash": payment_hash, "payment_request": bolt11,
        "backend_id": backend_id, "relays": ["wss://requested.example"],
        "zap_request_raw": raw, "zap_request_event": request, "notification_published": True,
        "local_receipt_signer": backend.coincurve.PrivateKey(bytes.fromhex(signer)).public_key_xonly.format().hex(),
    }
    settlement = {
        "settled": True, "state": "SETTLED", "payment_request": bolt11,
        "settle_date": now, "r_preimage": preimage,
    }
    if backend_id == "lnd-default":
        settlement.update(r_hash=payment_hash, amt_paid_msat="21000")
    else:
        settlement.update(paymentHash=payment_hash, receivedSat=21)
    return job, settlement, signer


class IntegratedReceiptTests(unittest.IsolatedAsyncioTestCase):
    def test_receipt_and_notification_verify_original_recovered_high_s_invoice(self):
        for wallet in ("lnd-default", "phoenix-test"):
            with self.subTest(wallet=wallet):
                job, settlement, signer = make_job(wallet, False)
                original = high_s(job["payment_request"])
                job.update(payment_request=original, is_zap=True)
                settlement["payment_request"] = original
                with patch.object(backend, "_sign_nostr_event", side_effect=lambda event:
                                  backend._sign_nostr_event_with_privkey(event, signer)):
                    receipt = backend._build_zap_receipt_event(job, settlement)
                self.assertIn(["bolt11", original], receipt["tags"])
                self.assertTrue(backend._verified_local_zap_receipt(job, settlement, receipt))
                self.assertTrue(backend.zap_notifications.verified_settlement(job, settlement))

    def test_readonly_diagnosis_matches_event_roles_without_leaking_payloads(self):
        diag = runpy.run_path(str(Path(__file__).resolve().parents[2] / "scripts/wp432-zap-diagnose.py"))
        job, settlement, signer = make_job("phoenix-test", True)
        job["identity_alias"] = "zap"
        with patch.object(backend, "_sign_nostr_event", side_effect=lambda event:
                          backend._sign_nostr_event_with_privkey(event, signer)):
            job["receipt_event"] = backend._build_zap_receipt_event(job, settlement)
        job["dm_event"] = backend._sign_nostr_event_with_privkey(
            backend._build_dm_event(job["recipient_pubkey_hex"], "fixture-ciphertext"), "18" * 32,
        )
        relay = "wss://nostr.example/nwc/fixture-access-token?secret=fixture-secret"
        job["result"] = [{"relay": relay, "ok": True, "message": "fixture-relay-message"}]
        job["dm_result"] = [{"relay": relay, "error": "fixture-relay-error"}]
        with TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            original = json.dumps({"pending_zaps": {"fixture": job}, "nostr_notify_nsec": "fixture-nsec"})
            path.write_text(original)
            output = io.StringIO()
            main = diag["main"]
            with (
                redirect_stdout(output),
                patch.object(sys, "argv", ["diagnose", "--config", str(path), "--lnurl", "zap@example.com",
                                          "--bell-event", job["dm_event"]["id"],
                                          "--displayed-npub", job["zap_request_event"]["pubkey"]]),
                patch.dict(main.__globals__, {"fetch_lnurl": lambda _: {
                    "allowsNostr": True, "nostrPubkey": job["receipt_event"]["pubkey"],
                }}),
            ):
                main()
            self.assertEqual(path.read_text(), original)
        log = output.getvalue()
        for secret in ("fixture-ciphertext", "fixture-access-token", "fixture-secret", "fixture-relay-message",
                       "fixture-relay-error", "fixture-nsec", job["payment_request"], settlement["r_preimage"]):
            self.assertNotIn(secret, log)
        result = json.loads(log)
        row = result["auftraege"][0]
        self.assertTrue(row["receipt"]["rechnung"]["description_hash"])
        self.assertTrue(row["receipt"]["aktuelles_lnurl_nostrPubkey_stimmt"])
        self.assertTrue(row["notification"]["signatur"])
        self.assertTrue(row["request"]["signatur"])
        self.assertEqual(row["receipt"]["relay_ergebnisse"], [
            {"relay": "wss://requested.example", "status": "nicht versucht / kein gespeichertes Ergebnis"},
            {"relay": "wss://nostr.example", "status": "angenommen (Relay-OK)"},
        ])
        self.assertEqual(result["zuordnungen"][0]["glocken_event_kind"], 4)
        self.assertEqual(result["zuordnungen"][0]["angezeigter_npub_entspricht"], ["Zap-Request"])

    async def test_missing_settlement_date_uses_detection_time_for_both_delivery_paths(self):
        for backend_id, event_zap in (("lnd-default", False), ("phoenix-test", True)):
            for local_enabled in (False, True):
                with self.subTest(backend=backend_id, local_enabled=local_enabled):
                    job, settlement, signer = make_job(backend_id, event_zap)
                    job["created_at"] -= 1800
                    settlement.pop("settle_date")
                    if not local_enabled:
                        job.pop("local_receipt_signer")
                    publish = AsyncMock(return_value=[{"relay": "wss://requested.example", "ok": False}])
                    with (
                        patch.object(backend, "_lookup_invoice", AsyncMock(return_value=settlement)),
                        patch.object(backend, "_upsert_invoice_history"),
                        patch.object(backend, "_sign_nostr_event", side_effect=lambda event:
                                     backend._sign_nostr_event_with_privkey(event, signer)),
                        patch.object(backend, "_publish_nostr_event", publish),
                    ):
                        job = await backend._process_pending_zap_item(job["payment_hash"], job)
                        again = await backend._process_pending_zap_item(job["payment_hash"], job)
                    receipt = job["receipt_event"]
                    self.assertGreater(receipt["created_at"], job["created_at"])
                    self.assertEqual(receipt["created_at"], job["settlement_detected_at"])
                    self.assertEqual(again["receipt_event"], receipt)
                    self.assertEqual(publish.await_args.args, (["wss://requested.example"], receipt))
                    self.assertIs(bool(job.get("local_receipt_verified")), local_enabled)

    async def test_local_rejection_leaves_receipt_and_notification_delivery_intact(self):
        job, settlement, signer = make_job("phoenix-test", True)
        job["notification_published"] = False
        settled_at = settlement["settle_date"]
        notify = "18" * 32

        async def publish(relays, event):
            return [{"relay": relays[0], "ok": True}]

        with (
            patch.object(backend, "_lookup_invoice", AsyncMock(return_value=settlement)),
            patch.object(backend, "_sign_nostr_event", side_effect=lambda event:
                         backend._sign_nostr_event_with_privkey(event, signer)),
            patch.object(backend, "_notification_signing_privkey_hex", return_value=notify),
            patch.object(backend, "_notification_relays_for_pending_zap", return_value=["wss://identity.example"]),
            patch.object(backend, "_verified_local_zap_receipt", return_value=False),
            patch.object(backend, "_nip04_encrypt", return_value="fixture-ciphertext"),
            patch.object(backend, "_publish_nostr_event", AsyncMock(side_effect=publish)) as delivery,
        ):
            result = await backend._process_pending_zap_item(job["payment_hash"], job)
        receipt, dm = result["receipt_event"], result["dm_event"]
        self.assertFalse(result["local_receipt_verified"])
        self.assertEqual(receipt["created_at"], settled_at)
        self.assertIn(["P", job["zap_request_event"]["pubkey"]], receipt["tags"])
        self.assertEqual(dm["tags"], [["p", job["recipient_pubkey_hex"]]])
        self.assertNotEqual(dm["pubkey"], receipt["pubkey"])
        self.assertEqual([call.args for call in delivery.await_args_list],
                         [(["wss://requested.example"], receipt), (["wss://identity.example"], dm)])
        self.assertTrue(result["published"])

    async def test_profile_and_event_zaps_share_the_original_external_delivery(self):
        for backend_id, event_zap in (("lnd-default", False), ("phoenix-test", True)):
            with self.subTest(backend=backend_id):
                job, settlement, signer = make_job(backend_id, event_zap)
                checkpoints = []

                async def publish(relays, event):
                    self.assertEqual(relays, ["wss://requested.example"])
                    self.assertEqual(checkpoints[0]["receipt_event"], event)
                    return [{"relay": relays[0], "ok": False}]

                with (
                    patch.object(backend, "_lookup_invoice", AsyncMock(return_value=settlement)) as lookup,
                    patch.object(backend, "_upsert_invoice_history"),
                    patch.object(backend, "_sign_nostr_event", side_effect=lambda event:
                                 backend._sign_nostr_event_with_privkey(event, signer)) as sign,
                    patch.object(backend, "_publish_nostr_event", side_effect=publish),
                ):
                    result = await backend._process_pending_zap_item(
                        job["payment_hash"], job, checkpoint=lambda item: checkpoints.append(copy.deepcopy(item)),
                    )
                    lookup.assert_awaited_once()
                    self.assertIs(result["local_receipt_verified"], True)
                    retry = await backend._process_pending_zap_item(job["payment_hash"], result)
                    self.assertEqual(result["receipt_event"], retry["receipt_event"])
                    sign.assert_called_once()

                event = result["receipt_event"]
                self.assertEqual(event["pubkey"], job["local_receipt_signer"])
                self.assertIn(["bolt11", job["payment_request"]], event["tags"])
                self.assertEqual(any(tag[0] == "e" for tag in event["tags"]), event_zap)
                cfg = {backend.RELAY_OWN_RECEIPTS_KEY: True, "pending_zaps": {"job": result, "duplicate": retry}}
                with patch.object(backend, "load_config", return_value=cfg):
                    self.assertEqual(backend._own_zap_receipt_view(), [event])
                    cfg["payment_mode"] = "privacy"
                    self.assertIsNone(backend._own_zap_receipt_view())
                    cfg.pop("payment_mode")
                    cfg[backend.RELAY_OWN_RECEIPTS_KEY] = False
                    self.assertIsNone(backend._own_zap_receipt_view())

    async def test_unsettled_and_invalid_settlements_do_not_enter_the_view(self):
        job, settlement, signer = make_job("phoenix-test", True)
        with (
            patch.object(backend, "_lookup_invoice", AsyncMock(return_value={**settlement, "settled": False, "state": "OPEN"})),
            patch.object(backend, "_sign_nostr_event") as sign,
        ):
            self.assertIsNone(await backend._process_pending_zap_item(job["payment_hash"], job))
            sign.assert_not_called()

        with patch.object(backend, "_sign_nostr_event", side_effect=lambda event:
                          backend._sign_nostr_event_with_privkey(event, signer)):
            event = backend._build_zap_receipt_event(job, settlement)
        for key, value in (("paymentHash", "00" * 32), ("receivedSat", 20),
                           ("payment_request", "incorrect"), ("r_preimage", "00" * 32)):
            with self.subTest(key=key):
                self.assertFalse(backend._verified_local_zap_receipt(job, {**settlement, key: value}, event))
        self.assertFalse(backend._verified_local_zap_receipt({**job, "amount_msat": 20000}, settlement, event))
        self.assertFalse(backend._verified_local_zap_receipt(job, settlement, {**event, "pubkey": "aa" * 32}))

    def test_projection_is_bounded_and_excludes_other_kinds_and_unverified_jobs(self):
        now = int(time.time())
        jobs = {str(i): {"local_receipt_verified": True, "receipt_event":
                        {"id": str(i), "kind": 9735, "created_at": now - i}}
                for i in range(60)}
        jobs["dm"] = {"local_receipt_verified": True, "receipt_event": {"id": "dm", "kind": 4, "created_at": now}}
        jobs["unverified"] = {"receipt_event": {"id": "unverified", "kind": 9735, "created_at": now}}
        with patch.object(backend, "load_config", return_value={
            backend.RELAY_OWN_RECEIPTS_KEY: True, "pending_zaps": jobs,
        }):
            self.assertEqual([event["id"] for event in backend._own_zap_receipt_view()],
                             [str(i) for i in range(48)])
