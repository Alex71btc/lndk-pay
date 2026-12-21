"""Persistent strict public DNS evidence without altering legacy publication data."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException
from backend import app as owner, bip353_dnssec, config

DOMAIN = "wallet.example.com"
OFFER = "lno1qqqq"
OTHER = "lno1pppp"
NAME = f"tip.user._bitcoin-payment.{DOMAIN}"


class PersistentPublicationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root / "config.json"
        self.enterContext(patch.object(config, "CONFIG_PATH", str(self.path)))
        self.initial = {
            "dns_mode": "none", "bip353_base_domain": DOMAIN,
            "lnurl_base_domain": DOMAIN,
            "public_bolt12_address": f"standard@{DOMAIN}",
            "aliases": {
                "tip": {"published": True, "last_offer": OFFER, "dns_name": NAME,
                        "dns_content": owner.build_bip353_txt_value(OFFER),
                        "backend_id": "phoenixd-original"},
                "other": {"published": True, "last_offer": OTHER, "backend_id": "lnd-default"},
            },
            "cloudflare": {"zone_name": "example.com", "zone_id": "fixture",
                           "api_token": "fixture"},
            "identity_map": {"tip": {"ref": "other"}},
            "bip353_publications": [{"offer": "lno1historic", "dns_name": "historic.example.com"}],
        }
        config.save_config(self.initial)
        self.auth = self.enterContext(patch.object(owner, "require_pay_auth"))
        self.csrf = self.enterContext(patch.object(owner, "_require_csrf"))
        self.resolve = self.enterContext(patch.object(bip353_dnssec, "resolve_publication", return_value=OFFER))
        self.write = self.enterContext(patch.object(owner, "_cloudflare_upsert_txt_record", AsyncMock()))
        self.delete = self.enterContext(patch.object(owner, "_cloudflare_delete_txt_record", AsyncMock()))
        self.create = self.enterContext(patch.object(owner, "_create_bound_offer", AsyncMock()))
        async def inline(function, *args):
            return function(*args)
        self.enterContext(patch.object(owner.asyncio, "to_thread", side_effect=inline))

    def tearDown(self):
        self.write.assert_not_awaited()
        self.delete.assert_not_awaited()
        self.create.assert_not_awaited()

    def response(self, name="tip"):
        cfg = config.load_config()
        return owner._build_alias_response(name, cfg["aliases"][name], cfg)

    async def verify(self, alias="tip"):
        response = await owner.verify_and_save_public_alias_dns(None, scope="aliases", source="public", alias=alias)
        return json.loads(response.body)

    def update(self, mutate):
        cfg = config.load_config()
        original = copy.deepcopy(cfg)
        mutate(cfg)
        config.save_config(cfg, expected_config=original)

    async def test_roundtrip_persists_only_evidence_and_preserves_other_data(self):
        before = config.load_config()
        before_disk = json.loads(self.path.read_text())
        self.assertEqual(self.response()["publication_state"], "prepared")
        get = await owner.verify_published_bip353_records(None, scope="aliases", source="public", alias="tip")
        self.assertEqual(get["items"][0]["status"], "present")
        self.assertEqual(config.load_config(), before)  # legacy GET remains read-only
        saved = await self.verify()
        self.auth.assert_called()
        self.csrf.assert_called_once()
        proof = saved["items"][0]["public_dns_verification"]
        self.assertGreater(proof["last_verified_at"], 0)
        self.assertEqual(proof["last_verified_at"], proof["checked_at"])
        disk = json.loads(self.path.read_text())
        checks = disk.pop(config.PUBLIC_ALIAS_DNS_CHECKS)
        self.assertEqual(set(checks), {"tip"})
        self.assertEqual(checks["tip"]["dns_name"], NAME)
        self.assertEqual(disk, before_disk)
        # Re-read real disk via fresh config/response; no runtime cache or DNS call.
        self.resolve.reset_mock()
        self.assertEqual(self.response()["publication_state"], "published")
        self.assertEqual(self.response()["public_dns_verification"], proof)
        self.assertEqual(self.response("other")["publication_state"], "prepared")
        cfg = config.load_config()
        stale_response = owner._build_alias_response("tip", {**cfg["aliases"]["tip"], "last_offer": OTHER}, cfg)
        self.assertEqual(stale_response["publication_state"], "prepared")
        self.assertIsNone(stale_response["public_dns_verification"])
        self.resolve.assert_not_called()
        # A stale but otherwise valid normal writer cannot drop the proof.
        before["payment_mode"] = "privacy"
        config.save_runtime_config(before)
        self.assertEqual(self.response()["public_dns_verification"], proof)

    async def test_negative_rechecks_persist_and_keep_last_success(self):
        proof = (await self.verify())["items"][0]["public_dns_verification"]
        last = proof["last_verified_at"]
        for answer, status in (
            (OTHER, "mismatch"),
            (bip353_dnssec.ResolutionError("missing", ""), "missing"),
            (bip353_dnssec.ResolutionError("ambiguous", ""), "invalid"),
            (bip353_dnssec.ResolutionError("bogus", ""), "error"),
        ):
            with self.subTest(status=status):
                self.resolve.side_effect = answer if isinstance(answer, Exception) else None
                if not isinstance(answer, Exception):
                    self.resolve.return_value = answer
                result = (await self.verify())["items"][0]
                self.assertEqual(result["status"], status)
                self.assertEqual(self.response()["publication_state"], "prepared")
                self.assertEqual(self.response()["public_dns_verification"]["status"], status)
                self.assertEqual(self.response()["public_dns_verification"]["last_verified_at"], last)
        self.resolve.side_effect = None
        self.resolve.return_value = OFFER
        await self.verify()
        self.assertEqual(self.response()["publication_state"], "published")

    async def test_offer_domain_and_deletion_invalidate_not_resurrect(self):
        for field, change, undo in (
            ("offer", lambda c: c["aliases"]["tip"].update(last_offer=OTHER),
             lambda c: c["aliases"]["tip"].update(last_offer=OFFER)),
            ("domain", lambda c: c.update(bip353_base_domain="new.example.com"),
             lambda c: c.update(bip353_base_domain=DOMAIN)),
            ("delete", lambda c: c["aliases"].pop("tip"),
             lambda c: c["aliases"].update(tip=copy.deepcopy(self.initial["aliases"]["tip"]))),
        ):
            with self.subTest(field=field):
                await self.verify()
                stale = config.load_config()
                self.update(change)
                self.assertNotIn(config.PUBLIC_ALIAS_DNS_CHECKS, config.load_config())
                self.update(undo)
                self.assertEqual(self.response()["publication_state"], "prepared")
                # An old runtime snapshot cannot resurrect discarded evidence.
                config.save_runtime_config(stale)
                self.assertIsNone(self.response()["public_dns_verification"])

    async def test_inflight_config_change_cannot_publish_new_offer_or_name(self):
        def changed(_):
            self.update(lambda c: c["aliases"]["tip"].update(last_offer=OTHER))
            return OFFER
        self.resolve.side_effect = changed
        result = (await self.verify())["items"][0]
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["detail"], "configuration_changed")
        self.assertIsNone(self.response()["public_dns_verification"])
        self.assertEqual(self.response()["publication_state"], "prepared")
        self.assertNotIn(config.PUBLIC_ALIAS_DNS_CHECKS, config.load_config())

    async def test_cloudflare_legacy_evidence_and_history_remain_untouched(self):
        def cloudflare(c):
            c["dns_mode"] = "cloudflare"
            c["aliases"]["tip"]["dns_zone_id"] = "fixture"
        self.update(cloudflare)
        before = config.load_config()
        self.assertEqual(self.response()["publication_state"], "published")
        self.assertIsNone(self.response()["public_dns_verification"])
        await self.verify()
        self.resolve.return_value = OTHER
        await self.verify()
        self.assertEqual(self.response()["publication_state"], "prepared")
        after = config.load_config()
        after.pop(config.PUBLIC_ALIAS_DNS_CHECKS)
        self.assertEqual(after, before)
        self.update(lambda c: c.update(dns_mode="none"))
        self.assertEqual(self.response()["public_dns_verification"]["status"], "mismatch")

    async def test_batch_and_protected_write_failures(self):
        self.auth.side_effect = HTTPException(401)
        with self.assertRaises(HTTPException) as exc:
            await self.verify()
        self.assertEqual(exc.exception.status_code, 401)
        self.auth.side_effect = None
        self.csrf.side_effect = HTTPException(403)
        with self.assertRaises(HTTPException) as exc:
            await self.verify()
        self.assertEqual(exc.exception.status_code, 403)
        self.csrf.side_effect = None
        self.resolve.assert_not_called()
        with patch.object(config, "_atomic_write_config", side_effect=OSError("test")):
            with self.assertRaises(HTTPException) as exc:
                await self.verify()
            self.assertEqual(exc.exception.status_code, 503)
        self.assertEqual(self.response()["publication_state"], "prepared")
        self.resolve.side_effect = [OFFER, OTHER]  # alphabetical other, tip: both mismatch
        data = await self.verify(alias=None)
        self.assertEqual(data["summary"]["mismatch"], 2)
        self.assertEqual(set(config.load_config()[config.PUBLIC_ALIAS_DNS_CHECKS]), {"tip", "other"})
        self.assertEqual(self.response()["publication_state"], "prepared")

    async def test_busy_or_unrelated_changes_do_not_discard_success(self):
        await self.verify()
        before = self.response()["public_dns_verification"]
        lock = owner.PUBLIC_BIP353_VERIFY_LOCK
        await lock.acquire()
        try:
            self.resolve.reset_mock()
            with self.assertRaises(HTTPException) as exc:
                await self.verify()
            self.assertEqual(exc.exception.status_code, 503)
            self.resolve.assert_not_called()
        finally:
            lock.release()
        self.assertEqual(self.response()["public_dns_verification"], before)
        # A concurrent routine writer may commit unrelated settings during DNS.
        def unrelated(_):
            config.mutate_runtime_config(lambda c: c.update(pending_zaps={"fixture": {}}) or True)
            return OFFER
        self.resolve.side_effect = unrelated
        self.assertEqual((await self.verify())["items"][0]["status"], "present")
        self.assertEqual(config.load_config()["pending_zaps"], {"fixture": {}})
        self.assertEqual(self.response()["publication_state"], "published")
        # Raw field updates must invalidate binding changes too.
        config.mutate_runtime_config(lambda c: c.update(bip353_base_domain="changed.example.com") or True)
        self.assertNotIn(config.PUBLIC_ALIAS_DNS_CHECKS, config.load_config())
