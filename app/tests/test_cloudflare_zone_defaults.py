"""WP1d.1b: offline zone selection and atomic setup candidate safety."""
import copy
import unittest
from unittest.mock import patch

from fastapi import HTTPException

from backend import app as backend, cloudflare_zone, config


class CloudflareZoneDefaultsTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.multiple(
            backend, LNURL_BASE_DOMAIN="", LNURL_BASE_URL="",
            PUBLIC_BIP353_ADDRESS="", PUBLIC_LNURL_ADDRESS="",
        ))
        self.enterContext(patch.dict(backend.os.environ, {"BIP353_BASE_DOMAIN": ""}))

    def change(self, previous, **changes):
        candidate = copy.deepcopy(previous)
        backend._apply_setup_changes(candidate, changes, previous)
        return candidate

    def initial(self, host, **changes):
        return self.change(copy.deepcopy(config.DEFAULT_CONFIG),
                           base_domain=host, dns_mode="cloudflare", **changes)

    def test_psl_candidates(self):
        for host, expected in (
            ("zap.alex71btc.com", ["alex71btc.com", "zap.alex71btc.com"]),
            ("pay.shop.example.co.uk", ["example.co.uk", "shop.example.co.uk", "pay.shop.example.co.uk"]),
            ("pay.example.github.io", ["example.github.io", "pay.example.github.io"]),
            ("pay.www.ck", ["www.ck", "pay.www.ck"]),
            ("pay.a.b.ck", ["a.b.ck", "pay.a.b.ck"]),
            ("pay.example.invalid", []), ("co.uk", []),
            ("pay.example.xn--p1ai", ["example.xn--p1ai", "pay.example.xn--p1ai"]),
        ):
            with self.subTest(host=host):
                self.assertEqual(cloudflare_zone.candidates(host), expected)

    def test_fresh_auto_and_unknown_suffix(self):
        for host, zone in (("zap.alex71btc.com", "alex71btc.com"),
                           ("pay.shop.example.co.uk", "example.co.uk")):
            with self.subTest(host=host):
                saved = self.initial(host, cloudflare={"zone_id": "id-new"})
                self.assertEqual(saved["cloudflare"]["zone_name"], zone)
                self.assertEqual(saved["cloudflare"]["zone_id"], "id-new")
                self.assertEqual(saved["setup_domains"]["sources"]["cloudflare_zone_name"], "inherited")
                self.assertEqual(backend._setup_public_fields(saved)["domain_sources"]["cloudflare_zone_name"], "inherited")
        with self.assertRaises(HTTPException) as error:
            self.initial("pay.example.invalid")
        self.assertEqual(error.exception.status_code, 400)
        saved = self.initial("pay.example.invalid",
                             domain_sources={"cloudflare_zone_name": "custom"},
                             cloudflare={"zone_name": "example.invalid"})
        self.assertEqual(saved["cloudflare"]["zone_name"], "example.invalid")

    def test_auto_retains_compatible_zone_and_credentials(self):
        original = self.initial("pay.shop.example.com",
                                cloudflare={"zone_name": "shop.example.com", "zone_id": "delegated-id"})
        original["setup_domains"]["sources"]["cloudflare_zone_name"] = "inherited"
        original["cloudflare"]["api_token"] = "synthetic-token"
        original["bip353_publications"] = [{"zone_id": "delegated-id", "dns_name": "old-record"}]
        moved = self.change(original, base_domain="zap.shop.example.com", confirm_public_address_change=True)
        for key in ("cloudflare", "bip353_publications"):
            self.assertEqual(moved[key], original[key])
        self.assertEqual(moved["public_bolt12_address"], "bolt12@zap.shop.example.com")
        self.assertEqual(moved["nip05_domain"], "zap.shop.example.com")

    def test_auto_zone_move_clears_old_id_but_preserves_token_and_records(self):
        before = self.initial("pay.example.com", cloudflare={"zone_id": "old-id"})
        before["cloudflare"]["api_token"] = "synthetic-token"
        before["bip353_publications"] = [{"zone_id": "old-id", "dns_name": "old-record"}]
        unchanged = self.change(before, base_domain="zap.example.com", confirm_public_address_change=True)
        self.assertEqual(unchanged["cloudflare"], before["cloudflare"])
        for supplied, expected in (({}, ""), ({"zone_id": "old-id"}, ""),
                                   ({"zone_id": "OLD-ID"}, ""), ({"zone_id": "new-id"}, "new-id")):
            with self.subTest(supplied=supplied):
                moved = self.change(before, base_domain="pay.example.net",
                                    confirm_public_address_change=True, cloudflare=supplied)
                self.assertEqual(moved["cloudflare"]["zone_name"], "example.net")
                self.assertEqual(moved["cloudflare"]["zone_id"], expected)
                self.assertEqual(moved["cloudflare"]["api_token"], "synthetic-token")
                self.assertEqual(moved["bip353_publications"], before["bip353_publications"])
        self.assertEqual(before["cloudflare"]["zone_id"], "old-id")
        # Historical inconsistent automatic configuration is not repaired on
        # an unrelated settings save; the operator must intentionally edit it.
        old = copy.deepcopy(before)
        old["cloudflare"]["zone_name"] = "unrelated.example.net"
        self.assertEqual(self.change(old, payment_mode="privacy")["cloudflare"], old["cloudflare"])

    def test_custom_legacy_and_bip353_override(self):
        original = self.initial("pay.shop.example.com",
                                domain_sources={"cloudflare_zone_name": "custom"},
                                cloudflare={"zone_name": "shop.example.com", "zone_id": "old-id"})
        for source in ("custom", "legacy"):
            before = copy.deepcopy(original)
            if source == "legacy":
                before["setup_domains"]["sources"].pop("cloudflare_zone_name")
            moved = self.change(before, base_domain="zap.shop.example.com", confirm_public_address_change=True)
            self.assertEqual(moved["cloudflare"], before["cloudflare"])
            with self.assertRaises(HTTPException):
                self.change(before, base_domain="pay.example.net", confirm_public_address_change=True)
        changed = self.change(original, base_domain="pay.example.net", confirm_public_address_change=True,
                              domain_sources={"cloudflare_zone_name": "custom"},
                              cloudflare={"zone_name": "example.net", "zone_id": "old-id"})
        self.assertEqual(changed["cloudflare"]["zone_id"], "")
        override = self.initial("pay.example.com",
                                domain_sources={"bip353_base_domain": "custom"},
                                bip353_base_domain="pay.shop.example.co.uk",
                                public_bolt12_address="bolt12@pay.shop.example.co.uk")
        self.assertEqual(override["cloudflare"]["zone_name"], "example.co.uk")
