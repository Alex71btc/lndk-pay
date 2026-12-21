"""Read-only public DNS proof, honest publication state and unified history."""
import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, Mock, patch

from fastapi import HTTPException
from backend import app as owner, bip353_dnssec

DOMAIN = "wallet.example.com"
OFFER = "lno1qqqq"
OTHER = "lno1pppp"
NAME = f"tip.user._bitcoin-payment.{DOMAIN}"


class ManualDnsWorkflowTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.cfg = {
            "dns_mode": "none", "public_bolt12_address": f"standard@{DOMAIN}",
            "bip353_base_domain": DOMAIN, "lnurl_base_domain": DOMAIN,
            "aliases": {"tip": {"published": True, "last_offer": OFFER,
                                "dns_name": NAME, "dns_content": owner.build_bip353_txt_value(OFFER),
                                "backend_id": "phoenixd-original"}},
            "cloudflare": {},
        }
        self.enterContext(patch.object(owner, "load_config", side_effect=lambda: copy.deepcopy(self.cfg)))
        self.enterContext(patch.object(owner, "DB_PATH", self.root / "wallet.db"))
        self.enterContext(patch.object(owner, "require_pay_auth"))
        self.enterContext(patch.object(owner, "_require_csrf"))
        self.enterContext(patch.object(owner, "_assert_no_pending_privacy_cleanup"))
        owner.init_db()
        self.lookup = self.enterContext(patch.object(owner, "_cloudflare_lookup_txt_records", AsyncMock()))
        self.write = self.enterContext(patch.object(owner, "_cloudflare_upsert_txt_record", AsyncMock()))
        self.delete = self.enterContext(patch.object(owner, "_cloudflare_delete_txt_record", AsyncMock()))
        self.save = self.enterContext(patch.object(owner, "save_config", Mock()))
        self.resolve = self.enterContext(patch.object(bip353_dnssec, "resolve_publication", return_value=OFFER))
        # DNS itself and the thread boundary are synthetic here; the existing
        # resolver worker contract is checked separately without real networking.
        async def inline(function, *args):
            return function(*args)
        self.enterContext(patch.object(owner.asyncio, "to_thread", side_effect=inline))

    def test_prepared_and_recorded_provider_publication_distinguished(self):
        alias = self.cfg["aliases"]["tip"]
        prepared = owner._build_alias_response("tip", alias, self.cfg)
        self.assertTrue(prepared["published"])  # legacy local semantics retained
        self.assertEqual(prepared["publication_state"], "prepared")
        self.assertEqual(prepared["dns_txt_name"], NAME)
        self.assertEqual(prepared["dns_txt_content"], owner.build_bip353_txt_value(OFFER))
        self.cfg.update(dns_mode="cloudflare", cloudflare={"zone_id": "zone"})
        alias["dns_zone_id"] = "zone"
        self.assertEqual(owner._build_alias_response("tip", alias, self.cfg)["publication_state"], "published")
        alias["dns_name"] = "tip.user._bitcoin-payment.example.com"
        self.assertEqual(owner._build_alias_response("tip", alias, self.cfg)["publication_state"], "prepared")
        self.save.assert_not_called()

    async def test_manual_prepare_never_writes_dns(self):
        for mode, backend in (("none", "phoenixd-original"), ("manual", "lnd-default")):
            self.cfg["dns_mode"] = mode
            self.cfg["aliases"]["tip"] = {"published": False, "backend_id": backend}
            with patch.object(owner, "_assert_bip353_name_available"), patch.object(
                    owner, "_create_bound_offer", AsyncMock(return_value=owner.OfferResponse(
                        offer=OFFER, raw_output="fixture"))) as create:
                response = await owner._publish_or_refresh_alias("tip", None)
                self.assertEqual(create.call_args.args[1], backend)
            saved = self.save.call_args.args[0]["aliases"]["tip"]
            self.assertTrue(saved["published"])
            self.assertEqual(saved["last_offer"], OFFER)
            self.assertEqual(saved["backend_id"], backend)
            self.assertEqual(response["publication_state"], "prepared")
            self.assertEqual(response["dns_txt_name"], NAME)
            self.assertEqual(response["dns_txt_content"], owner.build_bip353_txt_value(OFFER))
        self.lookup.assert_not_awaited()
        self.write.assert_not_awaited()
        self.delete.assert_not_awaited()

    async def test_public_dns_exact_match_missing_mismatch_invalid_and_unverifiable(self):
        for mode in ("none", "manual", "cloudflare"):
            self.cfg["dns_mode"] = mode
            for result, expected in ((OFFER, "present"), (OTHER, "mismatch"),
                 (bip353_dnssec.ResolutionError("missing", ""), "missing"),
                 (bip353_dnssec.ResolutionError("ambiguous", ""), "invalid"),
                 (bip353_dnssec.ResolutionError("bogus", ""), "error"),
                 (bip353_dnssec.ResolutionError("insecure_unclassified", ""), "error")):
                with self.subTest(mode=mode, expected=expected):
                    self.resolve.side_effect = result if isinstance(result, Exception) else None
                    if not isinstance(result, Exception):
                        self.resolve.return_value = result
                    reply = await owner._verify_public_bip353_records("aliases")
                    entry = reply["items"][0]
                    self.assertEqual(entry["status"], expected)
                    self.assertEqual(entry["expected_offer"], OFFER)
                    self.assertEqual(entry["dns_name"], NAME)
                    self.assertFalse(entry["repairable"])
                    self.assertFalse(entry["replaceable"])
                    self.assertFalse(entry["needs_update"])
        self.lookup.assert_not_awaited()
        self.write.assert_not_awaited()
        self.delete.assert_not_awaited()
        self.save.assert_not_called()

    async def test_single_alias_public_check_only_resolves_selected_saved_address(self):
        self.cfg["aliases"]["second"] = {"last_offer": OTHER, "published": True, "backend_id": "lnd-default"}
        before = copy.deepcopy(self.cfg)
        with patch.object(owner, "_create_bound_offer", AsyncMock()) as create:
            for mode in ("none", "manual", "cloudflare"):
                self.cfg["dns_mode"] = mode
                for resolved, status in ((OFFER, "present"), (OTHER, "mismatch"),
                        (bip353_dnssec.ResolutionError("missing", ""), "missing"),
                        (bip353_dnssec.ResolutionError("bogus", ""), "error")):
                    self.resolve.reset_mock()
                    self.resolve.side_effect = resolved if isinstance(resolved, Exception) else None
                    if not isinstance(resolved, Exception):
                        self.resolve.return_value = resolved
                    data = await owner.verify_published_bip353_records(None, scope="aliases", source="public", alias="tip")
                    self.resolve.assert_called_once_with(f"tip@{DOMAIN}")
                    self.assertEqual(data["summary"]["checked"], 1)
                    self.assertEqual(len(data["items"]), 1)
                    item = data["items"][0]
                    self.assertEqual((item["name"], item["dns_name"], item["expected_offer"], item["status"]),
                                     ("tip", NAME, OFFER, status))
                    self.assertFalse(any(item[k] for k in ("repairable", "replaceable", "needs_update")))
            create.assert_not_awaited()
        self.cfg["dns_mode"] = before["dns_mode"]
        self.assertEqual(self.cfg, before)
        self.lookup.assert_not_awaited()
        self.write.assert_not_awaited()
        self.delete.assert_not_awaited()
        self.save.assert_not_called()

    async def test_single_alias_rejects_unknown_unprepared_wrong_scope_and_unauthenticated(self):
        self.cfg["aliases"]["draft"] = {"published": False}
        self.cfg["aliases"]["legacy"] = {"published": True}
        for alias, scope, source, status in (
            ("absent", "aliases", "public", 404), ("draft", "aliases", "public", 404),
            ("legacy", "aliases", "public", 404),
            ("tip@external.example", "aliases", "public", 400),
            ("tip", "all", "public", 400), ("tip", "aliases", "provider", 400),
        ):
            with self.subTest(alias=alias, scope=scope, source=source):
                with self.assertRaises(HTTPException) as raised:
                    await owner.verify_published_bip353_records(None, scope=scope, source=source, alias=alias)
                self.assertEqual(raised.exception.status_code, status)
        with patch.object(owner, "require_pay_auth", side_effect=HTTPException(401, "Not authenticated")):
            with self.assertRaises(HTTPException) as raised:
                await owner.verify_published_bip353_records(None, scope="aliases", source="public", alias="tip")
            self.assertEqual(raised.exception.status_code, 401)
        self.resolve.assert_not_called()
        self.lookup.assert_not_awaited()
        self.write.assert_not_awaited()
        self.delete.assert_not_awaited()
        self.save.assert_not_called()

    async def test_standard_unknown_local_offer_and_provider_error_detail(self):
        public = (await owner._verify_public_bip353_records("standard"))["items"][0]
        self.assertEqual(public["status"], "present")
        self.assertFalse(public["expected_known"])
        self.cfg["bip353_publications"] = [{"dns_name": f"standard.user._bitcoin-payment.{DOMAIN}",
                                        "offer": OTHER, "backend_id": "lnd-default", "zone_id": "zone"}]
        public = (await owner._verify_public_bip353_records("standard"))["items"][0]
        self.assertEqual(public["status"], "mismatch")
        self.cfg.update(dns_mode="cloudflare", cloudflare={"zone_id": "zone", "zone_name": "example.com", "api_token": "fixture"})
        self.lookup.side_effect = HTTPException(502, "Cloudflare HTTP 403")
        provider = await owner._check_public_bip353_record()
        self.assertEqual(provider["detail"], "Cloudflare HTTP 403")
        self.assertEqual(provider["status"], "error")
        self.write.assert_not_awaited()
        self.save.assert_not_called()

    async def test_unified_history_dedup_and_default_clear_retains_publications(self):
        owner.save_offer_history_item({"id": "duplicated", "offer": OFFER})
        owner.save_offer_history_item({"id": "free", "offer": "lno1rrrr"})
        owner.save_offer_history_item({"id": "published", "offer": OTHER})
        owner.save_history_bip353("published", "other", f"other@{DOMAIN}",
                                  f"other.user._bitcoin-payment.{DOMAIN}")
        self.cfg["aliases"]["second"] = {"last_offer": "lno1ssss", "backend_id": "lnd-default"}
        with owner._db_conn() as db:
            db.execute("INSERT INTO backend_objects VALUES (?,?,?)", ("offer", OFFER, "phoenixd-original"))
        view = owner.list_manager_offer_history()
        self.assertEqual(len(view), 4)
        match = [row for row in view if row["offer"] == OFFER]
        self.assertEqual(len(match), 1)
        self.assertTrue(match[0]["address_managed"])
        self.assertEqual(match[0]["backend_id"], "phoenixd-original")
        self.assertEqual(match[0]["managed_addresses"], [f"tip@{DOMAIN}"])
        self.assertIsNone(next(row for row in view if row["offer"] == "lno1ssss")["id"])
        before = copy.deepcopy(self.cfg)
        result = await owner.api_clear_offer_history(None)
        self.assertEqual(result["cleared"], 1)
        self.assertEqual({row["id"] for row in owner.list_offer_history()}, {"duplicated", "published"})
        self.assertEqual(len(owner.list_all_history_bip353()), 1)
        self.assertEqual(self.cfg, before)
        self.delete.assert_not_awaited()
        self.save.assert_not_called()

    def test_publication_worker_is_canonical_only_and_strict(self):
        with patch.object(bip353_dnssec.subprocess, "run",
                          return_value=Mock(stdout=b'{"status":"secure","offer":"lno1qqqq"}')) as run:
            self.assertEqual(bip353_dnssec.resolve_candidate(f"tip@{DOMAIN}", canonical_only=True).offer, OFFER)
            self.assertEqual(run.call_args.args[0][-1], "canonical-only")
            run.return_value.stdout = b'{"status":"unsigned_delegation","offer":"lno1qqqq"}'
            with self.assertRaises(bip353_dnssec.ResolutionError):
                bip353_dnssec.resolve_candidate(f"tip@{DOMAIN}", canonical_only=True)

        with patch.object(bip353_dnssec, "_resolver_for_deployment", return_value=MagicMock()), patch.object(
                bip353_dnssec, "resolve_candidate_with", return_value=Mock(status="secure", offer=OFFER)) as resolve, patch("builtins.print"):
            bip353_dnssec._worker(f"tip@{DOMAIN}", canonical_only=True)
            self.assertEqual(resolve.call_args.args[1], bip353_dnssec.payment_names(f"tip@{DOMAIN}")[:1])
            self.assertIsNone(resolve.call_args.kwargs["unsigned_domain"])
