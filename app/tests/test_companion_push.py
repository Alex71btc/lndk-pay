import base64
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from backend import companion_push


def b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


SUBSCRIPTION = {
    "endpoint": "https://push.example.com/webpush/random-capability",
    "p256dh": b64url(b"\x04" + b"\x11" * 64),
    "auth": b64url(b"\x22" * 16),
}


class CompanionPushTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db_path = Path(temp.name) / "companion.db"
        companion_push.init_db(self.db_path)

    def pair_device(self, *, now=100):
        pairing_token, _ = companion_push.create_pairing_token(
            self.db_path,
            now=now,
        )
        return pairing_token, companion_push.register_device(
            self.db_path,
            pairing_token=pairing_token,
            name="Pixel Test",
            now=now + 1,
            **SUBSCRIPTION,
        )

    def test_legacy_devices_migrate_and_authenticated_version_report_preserves_their_pairing(self):
        _,device=self.pair_device()
        with sqlite3.connect(self.db_path) as conn: conn.execute('ALTER TABLE companion_devices DROP COLUMN client_info')
        companion_push.init_db(self.db_path)
        self.assertEqual(companion_push.list_devices(self.db_path)[0]['onchain_support'],'unknown')
        old={'version_name':'1.1.4','version_code':17,'capabilities':[]}
        companion_push.report_client(self.db_path,device['device_token'],old,now=104)
        self.assertEqual(companion_push.list_devices(self.db_path)[0]['onchain_support'],'update_required')
        current={'version_name':'1.2.0','version_code':19,'capabilities':['onchain_v1']}
        companion_push.report_client(self.db_path,device['device_token'],current,now=105)
        self.assertEqual(companion_push.list_devices(self.db_path)[0]['onchain_support'],'ready')
        self.assertIsNotNone(companion_push.device_subscription(self.db_path,device['device_token']))
        with self.assertRaises(PermissionError): companion_push.report_client(self.db_path,'invalid',current)
        for invalid in ({**current,'version_code':True},{**current,'capabilities':['bad<script>']},{**current,'version_name':'<b>1.2.0</b>'}):
            with self.assertRaises(ValueError): companion_push.report_client(self.db_path,device['device_token'],invalid)

    def test_subscription_rollback_restores_version_and_capabilities(self):
        _,device=self.pair_device()
        old={'version_name':'1.1.4','version_code':17,'capabilities':[]}
        companion_push.report_client(self.db_path,device['device_token'],old)
        changed=companion_push.update_device_subscription(self.db_path,device_token=device['device_token'],
            client={'version_name':'1.2.0','version_code':19,'capabilities':['onchain_v1']},include_rollback=True,**SUBSCRIPTION)
        companion_push.rollback_device_change(self.db_path,current_device_token=device['device_token'],previous=changed['_rollback'])
        self.assertEqual(companion_push.list_devices(self.db_path)[0]['client'],old)

    def test_vapid_key_is_valid_and_stable(self):
        private_key = companion_push.generate_vapid_private_key()
        public_key = companion_push.vapid_public_key(private_key)

        self.assertEqual(len(base64.urlsafe_b64decode(private_key + "=")), 32)
        decoded_public = base64.urlsafe_b64decode(public_key + "=")
        self.assertEqual(len(decoded_public), 65)
        self.assertEqual(decoded_public[0], 4)
        self.assertEqual(public_key, companion_push.vapid_public_key(private_key))

    def test_pairing_token_is_hashed_one_time_and_device_token_is_revocable(self):
        pairing_token, device = self.pair_device()

        with sqlite3.connect(self.db_path) as connection:
            stored = connection.execute(
                "SELECT token_hash FROM companion_devices"
            ).fetchone()[0]
        self.assertNotEqual(stored, pairing_token)
        self.assertNotEqual(stored, device["device_token"])
        with self.assertRaises(PermissionError):
            companion_push.register_device(
                self.db_path,
                pairing_token=pairing_token,
                name="Replay",
                now=102,
                **{
                    **SUBSCRIPTION,
                    "endpoint": "https://push.example.com/webpush/other",
                },
            )
        self.assertTrue(
            companion_push.unregister_device_token(
                self.db_path,
                device["device_token"],
            )
        )
        self.assertEqual(companion_push.list_devices(self.db_path), [])

    def test_expired_invalid_or_used_pairing_codes_cannot_replace_active_device(self):
        used,device=self.pair_device()
        expired,expires_at=companion_push.create_pairing_token(self.db_path,now=200)
        original=companion_push.device_subscription(self.db_path,device['device_token'])
        for token,now in ((used,102),(expired,expires_at+1),('synthetic-invalid-token',102)):
            with self.assertRaises(PermissionError):
                companion_push.register_device(self.db_path,pairing_token=token,name='Replacement',now=now,**SUBSCRIPTION)
            self.assertEqual(companion_push.device_subscription(self.db_path,device['device_token']),original)
            self.assertEqual(len(companion_push.list_devices(self.db_path)),1)

    def test_payload_uses_real_payer_note_without_private_history_fields(self):
        self.pair_device()
        item = {
            "payment_hash": "aa" * 32,
            "direction": "incoming",
            "status": "settled",
            "amount_sat": 2100,
            "method": "bolt12",
            "type": "offer",
            "memo": "technical offer description",
            "payer_note": "  First line\r\nSecond line\x00\u202e  ",
        }

        self.assertTrue(companion_push.queue_settled_payment(self.db_path, item, now=200))
        self.assertFalse(companion_push.queue_settled_payment(self.db_path, item, now=201))
        with sqlite3.connect(self.db_path) as connection:
            payload = json.loads(
                connection.execute("SELECT payload FROM companion_push_events").fetchone()[0]
            )
            delivery_count = connection.execute(
                "SELECT COUNT(*) FROM companion_push_deliveries"
            ).fetchone()[0]

        self.assertEqual(payload["amount_sat"], 2100)
        self.assertEqual(payload["method"], "bolt12")
        self.assertEqual(payload["comment"], "First line Second line")
        self.assertEqual(payload["comment_source"], "payer_note")
        self.assertEqual(payload["payment_hash"], "aa" * 32)
        self.assertNotIn("memo", payload)
        self.assertNotIn("payer_note", payload)
        self.assertEqual(delivery_count, 1)

    def test_payload_deep_link_identifier_is_validated_and_normalized(self):
        item = {"payment_hash": "AB" * 32, "backend_id": "phoenixd-secret"}
        payload = json.loads(companion_push._payment_payload("event", item))
        self.assertEqual(payload["payment_hash"], "ab" * 32)
        self.assertEqual(payload["backend"], "phoenixd")
        self.assertNotIn("phoenixd-secret", json.dumps(payload))
        for invalid in ("short", "x" * 64, "ab" * 33, ""):
            item["payment_hash"] = invalid
            self.assertNotIn("payment_hash", json.loads(companion_push._payment_payload("event", item)))

    def test_payload_backend_is_receiving_family_without_internal_wallet_id(self):
        for backend_id, expected in ((None, "lnd"), ("lnd-default", "lnd"),
                                     ("phoenixd-private-wallet-id", "phoenixd"),
                                     ("unknown-private-wallet-id", None)):
            with self.subTest(backend_id=backend_id):
                item = {"amount_sat": 21, "backend_id": backend_id}
                raw = companion_push._payment_payload("event-test", item)
                payload = json.loads(raw)
                self.assertEqual(payload.get("backend"), expected)
                self.assertNotIn("backend_id", payload)
                self.assertNotIn("private-wallet-id", raw)

    def test_comment_sources_distinguish_sender_text_from_invoice_description(self):
        self.assertEqual(
            companion_push._payment_comment_details(
                {
                    "method": "bolt12",
                    "payer_note": "payer note",
                    "memo": "offer description",
                }
            ),
            ("payer note", "payer_note"),
        )
        for method in ("lightning_address", "lnurl"):
            with self.subTest(method=method):
                self.assertEqual(
                    companion_push._payment_comment_details(
                        {"method": method, "memo": "LNURL comment"}
                    ),
                    ("LNURL comment", "lnurl_comment"),
                )
        self.assertEqual(
            companion_push._payment_comment_details(
                {"method": "keysend", "memo": "Keysend message"}
            ),
            ("Keysend message", "keysend_message"),
        )
        self.assertEqual(
            companion_push._payment_comment_details(
                {
                    "method": "bolt11_alias_fallback",
                    "memo": (
                        "BOLT11 alias fallback: ocean@test.alex71btc.com"
                        " · Coffee beans"
                    ),
                }
            ),
            (
                "ocean@test.alex71btc.com · Coffee beans",
                "invoice_description",
            ),
        )
        for method in ("bolt12", "bolt11", "zap"):
            with self.subTest(method=method):
                self.assertEqual(
                    companion_push._payment_comment_details(
                        {"method": method, "memo": "automatically generated memo"}
                    ),
                    ("", ""),
                )
        self.assertEqual(
            companion_push._payment_comment_details(
                {
                    "method": "bolt11_alias_fallback",
                    "memo": "unverified external invoice description",
                }
            ),
            ("", ""),
        )

    def test_comment_is_sanitized_and_bounded(self):
        raw = "  hello\n\tworld\x00\u202e " + "🚀" * 200
        comment = companion_push._sanitize_payment_comment(raw)

        self.assertTrue(comment.startswith("hello world "))
        self.assertNotIn("\x00", comment)
        self.assertNotIn("\u202e", comment)
        self.assertLessEqual(len(comment), companion_push.MAX_PUSH_COMMENT_CHARS)

    def test_reconcile_only_does_not_create_a_historical_event(self):
        self.assertFalse(
            companion_push.queue_settled_payment(
                self.db_path,
                {
                    "payment_hash": "cc" * 32,
                    "direction": "incoming",
                    "status": "settled",
                    "amount_sat": 1,
                    "method": "bolt12",
                    "type": "offer",
                    "payer_note": "late note",
                },
                now=200,
                allow_create=False,
            )
        )
        with sqlite3.connect(self.db_path) as connection:
            self.assertEqual(
                connection.execute(
                    "SELECT COUNT(*) FROM companion_push_events"
                ).fetchone()[0],
                0,
            )

    def test_subscription_update_cannot_take_another_device_endpoint(self):
        _pairing_token, first_device = self.pair_device()
        second_subscription = {
            **SUBSCRIPTION,
            "endpoint": "https://push.example.com/webpush/second-device",
        }
        second_pairing_token, _ = companion_push.create_pairing_token(
            self.db_path,
            now=110,
        )
        second_device = companion_push.register_device(
            self.db_path,
            pairing_token=second_pairing_token,
            name="Second device",
            now=111,
            **second_subscription,
        )

        with self.assertRaises(ValueError):
            companion_push.update_device_subscription(
                self.db_path,
                device_token=second_device["device_token"],
                now=112,
                **SUBSCRIPTION,
            )

        devices = companion_push.list_devices(self.db_path)
        self.assertEqual(len(devices), 2)
        self.assertIn(first_device["id"], {device["id"] for device in devices})


class CompanionPushDispatchTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db_path = Path(self.temp.name) / "companion.db"
        companion_push.init_db(self.db_path)
        pairing_token, _ = companion_push.create_pairing_token(self.db_path, now=100)
        companion_push.register_device(
            self.db_path,
            pairing_token=pairing_token,
            name="Pixel Test",
            now=101,
            **SUBSCRIPTION,
        )
        companion_push.queue_settled_payment(
            self.db_path,
            {
                "payment_hash": "bb" * 32,
                "direction": "incoming",
                "status": "settled",
                "amount_sat": 21,
                "method": "zap",
                "type": "zap",
            },
            now=102,
        )

    async def test_dispatch_uses_encrypted_webpush_subscription_and_marks_success(self):
        calls = []

        async def sender(**kwargs):
            calls.append(kwargs)
            return object()

        delivered = await companion_push.dispatch_due(
            self.db_path,
            vapid_private_key=companion_push.generate_vapid_private_key(),
            vapid_subject="https://pay.example.com",
            sender=sender,
            now=103,
        )

        self.assertEqual(delivered, 1)
        self.assertEqual(calls[0]["subscription_info"]["endpoint"], SUBSCRIPTION["endpoint"])
        self.assertEqual(calls[0]["headers"]["Urgency"], "high")
        with sqlite3.connect(self.db_path) as connection:
            status = connection.execute(
                "SELECT status FROM companion_push_deliveries"
            ).fetchone()[0]
        self.assertEqual(status, "delivered")

    async def test_gone_endpoint_disables_device_without_leaking_endpoint(self):
        class GoneError(RuntimeError):
            response = type("Response", (), {"status": 410})()

        async def sender(**_kwargs):
            raise GoneError("secret endpoint must not be persisted in errors")

        delivered = await companion_push.dispatch_due(
            self.db_path,
            vapid_private_key=companion_push.generate_vapid_private_key(),
            vapid_subject="https://pay.example.com",
            sender=sender,
            now=103,
        )

        self.assertEqual(delivered, 0)
        device = companion_push.list_devices(self.db_path)[0]
        self.assertFalse(device["enabled"])
        self.assertEqual(device["last_error"], "GoneError")


class CompanionPushEnrichmentTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db_path = Path(self.temp.name) / "companion.db"
        companion_push.init_db(self.db_path)
        pairing_token, _ = companion_push.create_pairing_token(self.db_path, now=100)
        companion_push.register_device(
            self.db_path,
            pairing_token=pairing_token,
            name="Pixel Test",
            now=101,
            **SUBSCRIPTION,
        )

    async def test_immediate_push_without_note_is_not_duplicated(self):
        initial = {
            "payment_hash": "dd" * 32,
            "direction": "incoming",
            "status": "settled",
            "amount_sat": 22,
            "method": "bolt11",
            "type": "invoice",
            "memo": "Public offer description",
        }
        self.assertTrue(
            companion_push.queue_settled_payment(
                self.db_path, initial, now=200
            )
        )

        with sqlite3.connect(self.db_path) as connection:
            due = connection.execute(
                "SELECT next_attempt_at FROM companion_push_deliveries"
            ).fetchone()[0]
        self.assertEqual(due, 200)

        calls = []

        async def sender(**kwargs):
            calls.append(kwargs)
            return object()

        delivered = await companion_push.dispatch_due(
            self.db_path,
            vapid_private_key=companion_push.generate_vapid_private_key(),
            vapid_subject="https://pay.example.com",
            sender=sender,
            now=200,
        )
        self.assertEqual(delivered, 1)
        self.assertEqual(len(calls), 1)
        self.assertNotIn("comment", json.loads(calls[0]["data"]))

        enriched = {
            **initial,
            "method": "bolt12",
            "type": "offer",
            "payer_note": "late payer note",
        }
        self.assertFalse(
            companion_push.queue_settled_payment(
                self.db_path,
                enriched,
                now=201,
                allow_create=False,
            )
        )
        delivered = await companion_push.dispatch_due(
            self.db_path,
            vapid_private_key=companion_push.generate_vapid_private_key(),
            vapid_subject="https://pay.example.com",
            sender=sender,
            now=201,
        )
        self.assertEqual(delivered, 0)
        self.assertEqual(len(calls), 1)

    async def test_immediate_bolt12_push_includes_available_payer_note(self):
        item = {
            "payment_hash": "ee" * 32,
            "direction": "incoming",
            "status": "settled",
            "amount_sat": 22,
            "method": "bolt12",
            "type": "offer",
            "memo": "",
            "payer_note": "Danke für BOLT12 Pay!",
        }
        self.assertTrue(
            companion_push.queue_settled_payment(
                self.db_path, item, now=300
            )
        )

        calls = []

        async def sender(**kwargs):
            calls.append(kwargs)
            return object()

        delivered = await companion_push.dispatch_due(
            self.db_path,
            vapid_private_key=companion_push.generate_vapid_private_key(),
            vapid_subject="https://pay.example.com",
            sender=sender,
            now=300,
        )
        self.assertEqual(delivered, 1)
        self.assertEqual(len(calls), 1)

        payload = json.loads(calls[0]["data"])
        self.assertEqual(payload["comment"], "Danke für BOLT12 Pay!")
        self.assertEqual(payload["comment_source"], "payer_note")



class PublicOnlyResolverTests(unittest.IsolatedAsyncioTestCase):
    class FakeResolver:
        def __init__(self, address):
            self.address = address
            self.closed = False

        async def resolve(self, host, port=0, family=0):
            return [
                {
                    "hostname": host,
                    "host": self.address,
                    "port": port,
                    "family": family,
                    "proto": 0,
                    "flags": 0,
                }
            ]

        async def close(self):
            self.closed = True

    async def test_private_dns_destination_is_rejected(self):
        resolver = companion_push._PublicOnlyResolver(self.FakeResolver("127.0.0.1"))

        with self.assertRaises(companion_push.UnsafePushEndpointError):
            await resolver.resolve("push.example.com", 443)

    async def test_multicast_dns_destination_is_rejected(self):
        resolver = companion_push._PublicOnlyResolver(self.FakeResolver("ff0e::1"))

        with self.assertRaises(companion_push.UnsafePushEndpointError):
            await resolver.resolve("push.example.com", 443)

    async def test_saved_non_public_ip_is_rejected_before_transport_setup(self):
        subscription = {**SUBSCRIPTION, "endpoint": "https://100.64.0.1/push"}
        with self.assertRaises(companion_push.UnsafePushEndpointError):
            companion_push.validate_subscription(**subscription)

        with patch.object(companion_push.aiohttp, "TCPConnector") as connector:
            with self.assertRaises(companion_push.UnsafePushEndpointError):
                await companion_push.secure_webpush_async(subscription_info=subscription)
            connector.assert_not_called()

    async def test_public_dns_destination_is_allowed(self):
        resolver = companion_push._PublicOnlyResolver(self.FakeResolver("93.184.216.34"))

        records = await resolver.resolve("push.example.com", 443)

        self.assertEqual(records[0]["host"], "93.184.216.34")


if __name__ == "__main__":
    unittest.main()
