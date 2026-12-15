"""Synthetic settlements, private notification projection and external retries."""

import copy
import hashlib
import json
from unittest import IsolatedAsyncioTestCase
from unittest.mock import AsyncMock, patch

from bolt11 import Bolt11, encode
from bolt11.models.tags import Tags

from backend import app as backend, zap_notifications as notifications
from test_integrated_zap_receipts import make_job


EPOCH = "43" * 32
SENDER = "48" * 32
RECIPIENT = "28" * 32
ANOTHER_RECIPIENT = "29" * 32


def pubkey(key):
    return backend.coincurve.PrivateKey(bytes.fromhex(key)).public_key_xonly.format().hex()


def fixtures(wallet, *, recipient_key=RECIPIENT, mode="both", anonymous=False):
    job, settlement, receipt_key = make_job(wallet, wallet != "lnd-default")
    recipient = pubkey(recipient_key)
    event = job["zap_request_event"]
    tags = [["p", recipient] if tag[0] == "p" else tag for tag in event["tags"]]
    if anonymous:
        tags.append(["anon", "synthetic private zap ciphertext"])
    event = backend._sign_nostr_event_with_privkey({**event, "tags": tags}, "34" * 32)
    original = json.dumps(event, separators=(",", ":"), ensure_ascii=False)
    invoice = encode(Bolt11(currency="bc", date=job["created_at"], amount_msat=21000, tags=Tags.from_dict({
        "p": job["payment_hash"], "s": "67" * 32, "h": hashlib.sha256(original.encode()).hexdigest(),
    })), private_key="89" * 32)
    settlement["payment_request"] = invoice
    job.update(identity_alias="fixture", is_zap=True, notification_published=False,
               zap_request_raw=original, zap_request_event=event, recipient_pubkey_hex=recipient,
               payment_request=invoice, notification_delivery={"mode": mode, "epoch": EPOCH})
    cfg = {notifications.POLICY_KEY: {"mode": mode, "epoch": EPOCH},
           "identity_map": {"fixture": {"nostr_pubkey": recipient, "zap_enabled": True}}}
    return job, settlement, receipt_key, cfg


class NotificationTests(IsolatedAsyncioTestCase):
    async def test_real_kind4_ciphertext_after_lnd_and_phoenix_settlement(self):
        for wallet, recipient_key, notify_key in (("lnd-default", RECIPIENT, SENDER),
                                                   ("phoenix-test", ANOTHER_RECIPIENT, None)):
            with self.subTest(wallet=wallet):
                job, settled, receipt_key, cfg = fixtures(wallet, recipient_key=recipient_key, mode="integrated", anonymous=notify_key is None)
                persisted = []
                get_secret = lambda setting, field, default="": (notify_key or "") if setting == "NOSTR_NOTIFY_NSEC" else receipt_key
                with (
                    patch.object(backend, "load_config", return_value=cfg),
                    patch.object(backend, "_get_secret", side_effect=get_secret),
                    patch.object(backend, "_lookup_invoice", new_callable=AsyncMock, return_value=settled),
                    patch.object(backend, "_upsert_invoice_history"),
                    patch.object(backend, "_sign_nostr_event", side_effect=lambda event:
                                 backend._sign_nostr_event_with_privkey(event, receipt_key)),
                    patch.object(backend, "_publish_nostr_event", new_callable=AsyncMock, return_value=[{"ok": True}]) as external,
                ):
                    result = await backend._process_pending_zap_item(
                        job["payment_hash"], job, checkpoint=lambda item: persisted.append(copy.deepcopy(item)),
                    )
                    expected_signer = pubkey(notify_key or receipt_key)
                    cfg["pending_zaps"] = {result["payment_hash"]: result}
                    projection = backend._own_zap_notification_view()
                dm = result["dm_event"]
                self.assertEqual(dm["tags"], [["p", pubkey(recipient_key)]])
                self.assertEqual(dm["pubkey"], expected_signer)
                self.assertIn("21 sats", backend._nip04_decrypt(recipient_key, expected_signer, dm["content"]))
                self.assertTrue(result["notification_published"])
                self.assertEqual([call.args[-1]["kind"] for call in external.await_args_list], [9735])
                self.assertEqual(projection["events"], [dm])
                self.assertEqual(persisted[-1]["dm_event"], dm)
                self.assertNotIn(notify_key or receipt_key, json.dumps(projection))

    async def test_external_retries_preserve_signed_event_and_local_checkpoint(self):
        job, invoice, _, cfg = fixtures("lnd-default")
        published = AsyncMock(side_effect=[[{"ok": False}], [{"ok": True}]])
        snapshots = []
        with (
            patch.object(backend, "load_config", return_value=cfg),
            patch.object(backend, "_notification_signing_privkey_hex", return_value=SENDER),
            patch.object(backend, "_notification_relays_for_pending_zap", return_value=["wss://identity.example"]),
            patch.object(backend, "_publish_nostr_event", published),
        ):
            await backend._deliver_zap_notification(job, invoice, lambda item: snapshots.append(copy.deepcopy(item)))
            self.assertTrue(job["dm_local_staged"])
            self.assertFalse(job["notification_published"])
            dm = job["dm_event"]
            await backend._deliver_zap_notification(job, invoice, lambda item: snapshots.append(copy.deepcopy(item)))
        self.assertEqual(published.await_count, 2)
        self.assertTrue(job["notification_published"])
        self.assertEqual(published.await_args_list[0].args, (["wss://identity.example"], dm))
        self.assertEqual(published.await_args_list[0].args, published.await_args_list[1].args)
        self.assertEqual(len(snapshots), 1)

    async def test_owned_view_checks_privacy_recipient_epoch_and_signer(self):
        job, invoice, _, cfg = fixtures("phoenix-test", mode="integrated")
        with (patch.object(backend, "load_config", return_value=cfg),
              patch.object(backend, "_notification_signing_privkey_hex", return_value=SENDER)):
            await backend._deliver_zap_notification(job, invoice, None)
        cfg["pending_zaps"] = {"job": job}
        signed = pubkey(SENDER)
        self.assertEqual(notifications.projection(cfg, signed, {})["events"], [job["dm_event"]])
        self.assertIsNone(notifications.projection({**cfg, "payment_mode": "privacy"}, signed, {}))
        self.assertIsNone(notifications.projection({**cfg, notifications.POLICY_KEY: {"mode": "external"}}, signed, {}))
        self.assertEqual(notifications.projection({**cfg, notifications.POLICY_KEY: {"mode": "both", "epoch": "45" * 32}},
                                                  signed, {})["events"], [])
        self.assertEqual(notifications.projection(cfg, pubkey(ANOTHER_RECIPIENT), {})["events"], [])
        self.assertEqual(notifications.projection({**cfg, "identity_map": {}}, signed, {})["events"], [])
        old = copy.deepcopy(job)
        old.pop("notification_delivery")
        self.assertEqual(notifications.projection({**cfg, "pending_zaps": {"job": old}}, signed, {})["events"], [])

    async def test_local_only_never_falls_back_when_disabled_or_invalid(self):
        job, settlement, _, cfg = fixtures("lnd-default", mode="integrated")
        with (
            patch.object(backend, "load_config", return_value=cfg),
            patch.object(backend, "_notification_signing_privkey_hex", return_value=SENDER),
            patch.object(backend, "_publish_nostr_event", new_callable=AsyncMock) as external,
        ):
            with self.assertRaises(ValueError):
                await backend._deliver_zap_notification(job, {**settlement, "r_preimage": "ee" * 32}, None)
            self.assertNotIn("dm_local_staged", job)
            cfg[notifications.POLICY_KEY] = {"mode": "external"}
            await backend._deliver_zap_notification(job, settlement, None)
            self.assertTrue(job["notification_skipped"])
        external.assert_not_awaited()

    async def test_disabled_skips_only_dm_and_still_finishes_receipt(self):
        for wallet in ("lnd-default", "phoenix-test"):
            for queued, current in (("both", "disabled"), ("disabled", "both"),
                                    ("disabled", "external"), ("disabled", "integrated")):
                with self.subTest(wallet=wallet, queued=queued, current=current):
                    job, settlement, receipt_key, cfg = fixtures(wallet, mode=queued)
                    cfg[notifications.POLICY_KEY] = {"mode": current, "epoch": EPOCH}
                    async def publish(relays, event):
                        return [{"relay": relay, "ok": True} for relay in relays]
                    with (
                        patch.object(backend, "load_config", return_value=cfg),
                        patch.object(backend, "_lookup_invoice", AsyncMock(return_value=settlement)),
                        patch.object(backend, "_upsert_invoice_history"),
                        patch.object(backend.nwc_history, "remember_incoming_zap"),
                        patch.object(backend, "_sign_nostr_event", side_effect=lambda event:
                                     backend._sign_nostr_event_with_privkey(event, receipt_key)),
                        patch.object(backend, "_notification_signing_privkey_hex") as signer,
                        patch.object(backend, "_publish_nostr_event", AsyncMock(side_effect=publish)) as delivery,
                    ):
                        result = await backend._process_pending_zap_item(job["payment_hash"], job)
                    signer.assert_not_called()
                    self.assertEqual([call.args[-1]["kind"] for call in delivery.await_args_list], [9735])
                    self.assertTrue(result["receipt_published"])
                    self.assertTrue(result["notification_skipped"])
                    self.assertTrue(result["published"])
                    self.assertNotIn("dm_event", result)
                    self.assertNotIn("dm_local_staged", result)

    async def test_unsettled_invoice_never_creates_notification(self):
        job, settlement, _, cfg = fixtures("lnd-default", mode="integrated")
        with (
            patch.object(backend, "load_config", return_value=cfg),
            patch.object(backend, "_lookup_invoice", new_callable=AsyncMock, return_value={**settlement, "settled": False, "state": "OPEN"}),
            patch.object(backend, "_deliver_zap_notification", new_callable=AsyncMock) as deliver,
        ):
            self.assertIsNone(await backend._process_pending_zap_item(job["payment_hash"], job))
        deliver.assert_not_awaited()
