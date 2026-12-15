"""WP1 Lightning addresses stay explicit, wallet-bound and wildcard-safe."""
import asyncio
import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
import dns.rdata
import dns.rdataclass
import dns.rdatatype
from fastapi import HTTPException
from starlette.requests import Request

from backend import app as owner, config, lightning_backends


PHOENIX = "phoenixd-wp1"
REQUIRE_PAY_AUTH = owner.require_pay_auth
REQUIRE_CSRF = owner._require_csrf
HOMEPAGE_DEFAULTS = {"show_standard_offer": True, "show_standard_bip353": True, "show_standard_lnurl": True}


class AddressPrivacyUpgradeTests(unittest.TestCase):
    def test_existing_config_is_not_rewritten_and_new_configs_start_with_privacy_defaults(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = root / "config.json"
        defaults = Path(__file__).resolve().parents[1] / "defaults/config.default.json"
        self.enterContext(patch.object(config, "CONFIG_PATH", str(path)))
        self.enterContext(patch.object(owner, "LNURL_ALIAS_MODE", "open"))
        private_defaults = {"public_listing": False, "lnurl_wildcard": False, "show_standard_receiving_qr": True}
        self.assertEqual(owner._address_privacy(config.load_config()), {**private_defaults, **HOMEPAGE_DEFAULTS})
        config.initialize_backend_lifecycle(str(defaults))
        self.assertEqual(json.loads(path.read_text())["address_privacy"], private_defaults)

        legacy = {"aliases": {"legacy": {"last_offer": "lno1legacy"}},
                  "identity_map": {"legacy": {"nip05_enabled": True}}}
        content = json.dumps(legacy)
        path.write_text(content)
        config.initialize_backend_lifecycle(str(defaults))
        self.assertEqual(path.read_text(), content)
        self.assertEqual(owner._address_privacy(config.load_config()),
                         {"public_listing": True, "lnurl_wildcard": True, "show_standard_receiving_qr": False, **HOMEPAGE_DEFAULTS})

    def test_existing_explicit_hidden_receiving_qr_survives_initialization(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = root / "config.json"
        self.enterContext(patch.object(config, "CONFIG_PATH", str(path)))
        existing = {"address_privacy": {"show_standard_receiving_qr": False}}
        path.write_text(json.dumps(existing))
        before = path.read_bytes()
        config.initialize_backend_lifecycle("")
        self.assertFalse(owner._address_privacy(config.load_config())["show_standard_receiving_qr"])
        self.assertEqual(path.read_bytes(), before)

    def test_direct_start_relay_initialization_keeps_new_privacy_defaults(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = root / "config.json"
        with patch.object(config, "CONFIG_PATH", str(path)), patch.object(owner, "CONFIG_JSON_PATH", path):
            owner._migrate_default_nostr_relays()
            settings = json.loads(path.read_text())
            self.assertTrue(settings["nostr"]["default_relays"])
            self.assertEqual(settings["address_privacy"], config.NEW_ADDRESS_PRIVACY)


    def test_startup_nostr_migrations_preserve_other_configuration(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = root / 'config.json'
        original = {'ui_password_hash': 'synthetic-reset', 'custom': {'preserve': True},
                    'nostr': {'default_relays': owner.OLD_DEFAULT_NOSTR_RELAYS,
                              'zap_poll_interval': 15, 'name_map': {'name': 'npub-fixture'}}}
        path.write_text(json.dumps(original))
        with patch.object(config, 'CONFIG_PATH', str(path)), patch.object(owner, 'CONFIG_JSON_PATH', path), patch.dict('os.environ', {'NOSTR_ZAP_POLL_INTERVAL': ''}):
            owner._migrate_default_nostr_relays()
            owner._migrate_legacy_nostr_zap_poll_interval()
            expected = copy.deepcopy(original)
            expected['nostr'].update(default_relays=owner.TARGET_DEFAULT_NOSTR_RELAYS, zap_poll_interval=1)
            self.assertEqual(json.loads(path.read_text()), expected)
            before = path.read_bytes()
            owner._migrate_default_nostr_relays()
            owner._migrate_legacy_nostr_zap_poll_interval()
            self.assertEqual(path.read_bytes(), before)
            path.write_bytes(b'{broken')
            owner._migrate_default_nostr_relays()
            owner._migrate_legacy_nostr_zap_poll_interval()
            self.assertEqual(path.read_bytes(), b'{broken')

    def test_startup_nostr_migrations_respect_custom_settings_and_env(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = root / 'config.json'
        original = {'nostr': {'default_relays': ['wss://custom.example'], 'zap_poll_interval': 15}}
        path.write_text(json.dumps(original))
        before = path.read_bytes()
        with patch.object(config, 'CONFIG_PATH', str(path)), patch.object(owner, 'CONFIG_JSON_PATH', path), patch.dict('os.environ', {'NOSTR_ZAP_POLL_INTERVAL': '5'}):
            owner._migrate_default_nostr_relays()
            owner._migrate_legacy_nostr_zap_poll_interval()
        self.assertEqual(path.read_bytes(), before)


class LightningAddressManagerTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.enterContext(patch.object(owner, "_PUBLIC_ALIAS_INVOICE_RATE_LIMITS", {}))
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(owner, "APP_DATA_DIR", root))
        self.enterContext(patch.object(owner, "DB_PATH", root / "wp1.db"))
        self.enterContext(patch.object(owner, "CONFIG_DIR", root / "config"))
        owner.init_db()
        self.cfg = {
            "public_bolt12_address": "standard@bip.example",
            "public_lnurl_address": "default@ln.example",
            "public_receiving_backend_id": lightning_backends.LND_ID,
            "lightning_backend": {
                "lifecycle_version": 1,
                "active": lightning_backends.LND_ID,
                "lnd": {"enabled": True, "removed": False, "access_requested": True},
                "phoenixd": {
                    "id": PHOENIX,
                    "node_id": "02" + "42" * 32,
                    "revision": "wp1",
                    "paused": False,
                },
            },
        }

        def save(value, *, expected_config=None, strict_setup=False):
            if expected_config is not None:
                value = config._merge_setup_changes(
                    self.cfg, value, expected_config, strict_setup=strict_setup,
                )
            self.cfg.clear()
            self.cfg.update(copy.deepcopy(value))
            return copy.deepcopy(self.cfg)

        self.enterContext(patch.object(owner, "load_config", side_effect=lambda: copy.deepcopy(self.cfg)))
        self.enterContext(patch.object(owner, "save_config", side_effect=save))
        self.enterContext(patch.object(owner, "require_pay_auth"))
        self.enterContext(patch.object(owner, "_require_csrf"))
        self.enterContext(patch.object(owner, "get_lnurl_base_domain", return_value="ln.example"))
        self.enterContext(patch.object(owner, "get_lnurl_base_url", return_value="https://ln.example"))
        self.enterContext(patch.object(owner, "get_bip353_base_domain", return_value="bip.example"))
        self.enterContext(patch.object(owner, "LND_REST_URL", "https://lnd.example"))
        self.enterContext(patch.object(owner, "privacy_mode_enabled", return_value=False))
        self.enterContext(patch.object(owner, "LNURL_ALIAS_MAP", {}))
        self.enterContext(patch.object(owner, "_nostr_server_pubkey_hex", return_value=""))
        self.enterContext(patch.object(owner, "_get_nostr_pubkey_hex_for_name", return_value=""))
        self.enterContext(patch.object(lightning_backends, "CONFIG_LOCK", asyncio.Lock()))
        self.dns_upsert = self.enterContext(
            patch.object(owner, "_cloudflare_upsert_txt_record", new_callable=AsyncMock)
        )
        self.dns_publish = self.enterContext(
            patch.object(owner, "_publish_receiving_txt", new_callable=AsyncMock)
        )
        self.dns_lookup = self.enterContext(
            patch.object(owner, "_lookup_receiving_txt", new_callable=AsyncMock)
        )
        self.offer = self.enterContext(
            patch.object(owner, "_create_bound_offer", new_callable=AsyncMock)
        )
        self.dns_delete = self.enterContext(
            patch.object(owner, "_cloudflare_delete_txt_record", new_callable=AsyncMock)
        )
        self.client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=owner.app), base_url="http://wp1.test"
        )
        self.addAsyncCleanup(self.client.aclose)

    async def create(self, backend_id, name, **changes):
        payload = {
            "backend_id": backend_id,
            "kind": "lnurl",
            "name": name,
            "description": f"Address {name}",
            "amount_sat": None,
            "publish_dns": False,
            **changes,
        }
        return await self.client.post("/api/alias", json=payload)

    async def test_own_dnssec_status_is_read_only_scoped_cached_and_fail_closed(self):
        endpoint = "/api/bip353/dnssec-status"
        with patch.object(owner, "_own_dnssec_status_cache", None), \
             patch.object(owner, "_own_dnssec_status_busy", False), \
             patch.object(owner.bip353_dnssec, "resolve", return_value="lno1qqqq") as resolver:
            response = await self.client.get(endpoint + "?address=other@example.com")
            self.assertEqual(response.json(), {"status": "secure"})
            self.assertIn("no-store", response.headers["cache-control"])
            self.assertEqual((await self.client.get(endpoint)).json(), {"status": "secure"})
            resolver.assert_called_once_with("standard@bip.example")
            self.cfg["public_bolt12_address"] = "changed@bip.example"
            for status in ("bogus", "insecure_unclassified", "missing", "unavailable"):
                self.cfg["public_bolt12_address"] = status + "@bip.example"
                resolver.side_effect = owner.bip353_dnssec.ResolutionError(status, "synthetic")
                # underscores are allowed in the address user component.
                self.assertEqual((await self.client.get(endpoint)).json(), {"status": status})
            self.cfg["public_bolt12_address"] = "bolt12@pay.local"
            calls = resolver.call_count
            self.assertEqual((await self.client.get(endpoint)).json(), {"status": "not_configured"})
            self.assertEqual(resolver.call_count, calls)
        self.dns_publish.assert_not_awaited()
        self.dns_upsert.assert_not_awaited()
        self.offer.assert_not_awaited()

    async def test_address_privacy_settings_are_independent_of_payment_mode(self):
        for mode in ("compatibility", "privacy"):
            self.cfg["payment_mode"] = mode
            settings = {"lnurl_wildcard": False, "public_listing": False, "show_standard_receiving_qr": True}
            response = await self.client.patch("/api/address-privacy", json=settings)
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json(), {**settings, **HOMEPAGE_DEFAULTS})
            self.assertEqual(self.cfg["payment_mode"], mode)
            self.assertEqual(self.cfg["address_privacy"], settings)

    async def test_homepage_visibility_is_persisted_without_changing_payment_mode_or_dns(self):
        direct = "lno1" + "q" * 80
        self.cfg["public_standard_offer"] = {"offer": direct, "backend_id": lightning_backends.LND_ID}
        with owner._db_conn() as conn:
            conn.execute("INSERT INTO backend_objects VALUES (?, ?, ?)", ("offer", direct, lightning_backends.LND_ID))
        settings = {"public_listing": False, "lnurl_wildcard": False, "show_standard_receiving_qr": True,
                    "show_standard_offer": True, "show_standard_bip353": False, "show_standard_lnurl": False}
        for mode in ("compatibility", "privacy"):
            self.cfg["payment_mode"] = mode
            response = await self.client.patch("/api/address-privacy", json=settings)
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json(), settings)
            self.assertEqual(self.cfg["address_privacy"], settings)
            self.assertEqual(self.cfg["payment_mode"], mode)
            # Older clients omit the three new fields; retain the saved choices.
            legacy = await self.client.patch("/api/address-privacy", json={"public_listing": False, "lnurl_wildcard": False})
            self.assertEqual(legacy.json(), settings)
            self.assertEqual((await self.client.get("/api/alias")).json()["address_privacy"], settings)
            with patch.object(owner, "_resolve_bip353_address") as resolve:
                for path in ("/", "/links"):
                    page = (await self.client.get(path)).text
                    self.assertIn(f'href="lightning:{direct}"', page)
                    self.assertNotIn("standard@bip.example", page)
                    self.assertNotIn("default@ln.example", page)
                    self.assertNotIn("data-receive-protocol=", page)
                resolve.assert_not_called()
            for field in HOMEPAGE_DEFAULTS:
                invalid = await self.client.patch("/api/address-privacy", json={**settings, field: "false"})
                self.assertEqual(invalid.status_code, 422)
                self.assertEqual(self.cfg["address_privacy"], settings)
        self.dns_delete.assert_not_awaited()
        self.dns_upsert.assert_not_awaited()
        self.dns_publish.assert_not_awaited()
        self.offer.assert_not_awaited()

    async def test_lnd_phoenix_and_dual_addresses_keep_their_original_wallet(self):
        self.cfg["dns_mode"] = "cloudflare"
        created = {}
        for backend_id, name in (
            (lightning_backends.LND_ID, "lnd-address"),
            (PHOENIX, "phoenix-address"),
        ):
            self.cfg["lightning_backend"]["active"] = backend_id
            response = await asyncio.wait_for(self.create(backend_id, name), 3)
            self.assertEqual(response.status_code, 200, response.text)
            created[name] = response.json()
            self.assertEqual(created[name]["kind"], "lnurl")
            self.assertEqual(created[name]["backend_id"], backend_id)
            self.assertEqual(created[name]["lnurl_address"], f"{name}@ln.example")
            self.assertIsNone(created[name]["bip353_address"])
            self.assertIsNone(created[name]["last_offer"])
            self.assertFalse(created[name]["published"])
            self.assertFalse(created[name]["listed"])
            self.assertFalse(created[name]["payment_page_enabled"])

        self.cfg["lightning_backend"]["active"] = PHOENIX
        self.assertEqual(owner._receiving_lnurl_alias("lnd-address")["backend_id"], lightning_backends.LND_ID)
        self.cfg["lightning_backend"]["active"] = lightning_backends.LND_ID
        self.assertEqual(owner._receiving_lnurl_alias("phoenix-address")["backend_id"], PHOENIX)

        invoice = AsyncMock(return_value={"payment_request": "lnbc1wp1", "payment_hash": "11" * 32})
        with patch.object(owner, "_create_bound_invoice", invoice):
            for name, backend_id in (("lnd-address", lightning_backends.LND_ID), ("phoenix-address", PHOENIX)):
                metadata = owner.lnurl_pay_metadata(name)
                self.assertIn(["text/identifier", f"{name}@ln.example"], json.loads(metadata.metadata))
                callback = await owner.lnurl_callback(
                    name, amount=21000, comment=None, nostr=None, lnurl=None,
                    request=Request({"type": "http", "headers": [], "client": ("192.0.2.1", 12345)})
                )
                self.assertEqual(callback["pr"], "lnbc1wp1")
                self.assertEqual(invoice.await_args.args[0], backend_id)

        self.assertNotIn("identity_map", self.cfg)
        self.dns_upsert.assert_not_awaited()
        self.dns_publish.assert_not_awaited()
        self.dns_lookup.assert_not_awaited()
        self.offer.assert_not_awaited()

    async def test_registered_unavailable_names_never_fall_back_to_wildcard(self):
        self.cfg["aliases"] = {
            "registered": {
                "backend_id": PHOENIX,
                "description": "Explicit",
                "last_offer": "lno1explicit",
            }
        }
        with patch.object(lightning_backends, "alias_page_hidden", return_value=True):
            page = await owner.public_alias_page("registered")
            self.assertEqual(page.status_code, 404)
            self.assertEqual(owner.lnurl_pay_metadata("registered").tag, "payRequest")
        self.cfg["lightning_backend"]["phoenixd"]["paused"] = True

        with patch.object(owner, "LNURL_ALIAS_MODE", "shared"):
            explicit = owner._resolve_lnurl_alias("registered")
            self.assertEqual(explicit["backend_id"], PHOENIX)
            with self.assertRaises(HTTPException) as unavailable:
                owner._receiving_lnurl_alias("registered")
            self.assertEqual(unavailable.exception.status_code, 404)

            wildcard = owner._receiving_lnurl_alias("unregistered")
            self.assertEqual(wildcard["backend_id"], lightning_backends.LND_ID)

            discovery = owner._payment_target_discovery("registered")
            self.assertEqual([method["type"] for method in discovery["methods"]], ["bolt12_offer"])
            self.assertEqual(discovery["methods"][0]["offer"], "lno1explicit")

            self.cfg["lightning_backend"]["phoenixd"] = None
            with self.assertRaises(HTTPException):
                owner._receiving_lnurl_alias("registered")

            self.cfg["aliases"].clear()
            self.cfg["retired_payment_aliases"] = ["registered"]
            with self.assertRaises(HTTPException):
                owner._resolve_lnurl_alias("registered")
            self.assertEqual(owner._receiving_lnurl_alias("still-wildcard")["backend_id"], lightning_backends.LND_ID)

    async def test_edit_keeps_binding_and_delete_keeps_the_name_out_of_wildcard(self):
        self.cfg["dns_mode"] = "cloudflare"
        self.cfg["lightning_backend"]["active"] = PHOENIX
        self.assertEqual((await self.create(PHOENIX, "tip")).status_code, 200)
        self.cfg["lightning_backend"]["active"] = lightning_backends.LND_ID
        response = await self.client.patch("/api/alias/tip", json={
            "description": "Updated", "amount_sat": 21, "backend_id": lightning_backends.LND_ID,
        })
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["backend_id"], PHOENIX)
        self.assertEqual(owner.lnurl_pay_metadata("tip").minSendable, 21000)

        with patch.object(owner, "LNURL_ALIAS_MODE", "shared"):
            response = await self.client.delete("/api/alias/tip?delete_dns=true")
            self.assertEqual(response.status_code, 200, response.text)
            self.assertIsNone(response.json()["dns_deleted"])
            with self.assertRaises(HTTPException) as unavailable:
                owner.lnurl_pay_metadata("tip")
            self.assertEqual(unavailable.exception.status_code, 404)
            self.assertEqual(owner._receiving_lnurl_alias("other")["backend_id"], lightning_backends.LND_ID)
        self.dns_delete.assert_not_awaited()

    async def test_registration_does_not_require_a_bip353_domain_or_identity(self):
        self.cfg.pop("public_bolt12_address")
        self.cfg["identity_map"] = {"legacy": {
            "nostr_pubkey": "22" * 32, "nip05_enabled": True, "zap_enabled": True,
            "relays": ["wss://relay.example"],
        }}
        legacy_identity = (await owner.nostr_well_known("legacy")).body
        with patch.object(owner, "get_bip353_base_domain", return_value=""):
            result = await self.create(lightning_backends.LND_ID, "lnurl-only")
            self.assertEqual(result.status_code, 200, result.text)
            self.assertEqual(result.json()["lnurl_address"], "lnurl-only@ln.example")
            self.assertEqual(owner.lnurl_pay_metadata("lnurl-only").tag, "payRequest")
            self.assertEqual((await owner.public_alias_page("lnurl-only")).status_code, 404)
            response = await self.client.patch("/api/alias/lnurl-only/privacy", json={
                "payment_page_enabled": True,
            })
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual((await owner.public_alias_page("lnurl-only")).status_code, 200)
        self.assertEqual((await owner.nostr_well_known("legacy")).body, legacy_identity)
        self.assertEqual(json.loads((await owner.nostr_well_known("lnurl-only")).body), {"names": {}})

    async def test_directory_payment_page_and_machine_discovery_respect_their_policies(self):
        self.cfg["aliases"] = {
            "legacy": {"description": "legacy profile", "published": True, "last_offer": "lno1legacy"},
        }
        created = await self.create(lightning_backends.LND_ID, "private-tip", description="private profile")
        self.assertEqual(created.status_code, 200, created.text)
        for listed, page in ((False, False), (False, True), (True, False), (True, True)):
            with self.subTest(listed=listed, page=page):
                self.cfg["aliases"]["private-tip"].update(listed=listed, payment_page_enabled=page)
                public = listed and page
                response = (await self.client.get("/api/alias")).json()
                item = next(item for item in response["items"] if item["name"] == "private-tip")
                self.assertEqual(item["payment_page_enabled"], public)
                self.assertEqual(item["backend_id"], lightning_backends.LND_ID)
                for url in ("/", "/links"):
                    response = await self.client.get(url)
                    self.assertIn("legacy@bip.example", response.text)
                    self.assertEqual("private-tip@ln.example" in response.text, public)
                    self.assertEqual('data-alias-path="/alias/private-tip"' in response.text, public)
                    self.assertIn("no-store", response.headers["cache-control"])
                response = await self.client.get("/alias/private-tip")
                self.assertEqual(response.status_code, 200 if public else 404)
                self.assertEqual("private profile" in response.text, public)
                response = await self.client.get("/private-tip")
                self.assertEqual(response.status_code, 301 if public else 404)
                discovery = await self.client.get("/.well-known/bolt12-pay/private-tip")
                self.assertEqual(discovery.status_code, 200 if public else 404)
                self.assertIn("no-store", discovery.headers["cache-control"])
                metadata = await self.client.get("/.well-known/lnurlp/private-tip")
                self.assertEqual(metadata.status_code, 200)
                self.assertEqual("private profile" in metadata.json()["metadata"], public)
                self.assertEqual(bool(metadata.json()["bolt12PayDiscovery"]), public)

        for public in (False, True, False):
            response = await self.client.patch("/api/alias/private-tip/privacy", json={"payment_page_enabled": public})
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json()["payment_page_enabled"], public)
            self.assertEqual(self.cfg["aliases"]["private-tip"]["listed"], public)
            self.assertEqual((await self.client.get("/alias/private-tip")).status_code, 200 if public else 404)

        global_settings = {"public_listing": False, "lnurl_wildcard": False, "show_standard_receiving_qr": False}
        self.assertEqual((await self.client.patch("/api/address-privacy", json=global_settings)).json(), {**global_settings, **HOMEPAGE_DEFAULTS})
        self.assertNotIn("legacy@bip.example", (await self.client.get("/")).text)
        self.assertEqual((await self.client.get("/alias/legacy")).status_code, 200)
        self.assertIn("lno1legacy", (await self.client.get("/.well-known/bolt12-pay/legacy")).text)
        self.assertEqual((await self.client.get("/api/alias")).json()["address_privacy"], {**global_settings, **HOMEPAGE_DEFAULTS})
        self.dns_delete.assert_not_awaited()
        self.dns_upsert.assert_not_awaited()
        self.dns_publish.assert_not_awaited()

    async def test_wildcard_gate_preserves_standard_and_mapped_names_without_rebinding_deleted_names(self):
        self.cfg["aliases"] = {"legacy": {"published": True, "last_offer": "lno1legacy", "backend_id": PHOENIX}}
        self.enterContext(patch.object(owner, "LNURL_ALIAS_MODE", "open"))
        self.enterContext(patch.object(owner, "LNURL_ALIAS_MAP", {"mapped": {"description": "Configured"}}))
        self.assertEqual((await self.client.get("/.well-known/lnurlp/free")).status_code, 200)
        for enabled in (False, True):
            settings = {"public_listing": False, "lnurl_wildcard": enabled}
            response = await self.client.patch("/api/address-privacy", json=settings)
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual((await self.client.get("/.well-known/lnurlp/free")).status_code, 200 if enabled else 404)
            self.assertEqual((await self.client.get("/.well-known/lnurlp/default")).status_code, 200)
            self.assertEqual((await self.client.get("/.well-known/lnurlp/mapped")).status_code, 200)
            self.assertEqual(owner._receiving_lnurl_alias("legacy")["backend_id"], PHOENIX)
        self.cfg["lightning_backend"]["phoenixd"]["paused"] = True
        self.assertEqual((await self.client.get("/.well-known/lnurlp/legacy")).status_code, 404)
        self.cfg["lightning_backend"]["phoenixd"] = None
        self.assertEqual((await self.client.get("/api/lnurl/callback/legacy?amount=21000")).status_code, 404)
        self.assertEqual((await self.client.delete("/api/alias/legacy")).status_code, 200)
        self.assertEqual((await self.client.get("/.well-known/lnurlp/legacy")).status_code, 404)
        self.assertEqual((await self.client.get("/.well-known/bolt12-pay/legacy")).status_code, 404)

    async def test_homepage_standard_receiving_and_directory_are_independent(self):
        standard_offer = "lno1qqqqqqq"
        private_offer = "lno1zzzzzzz"
        self.cfg["aliases"] = {
            "listed": {"description": "Visible profile", "backend_id": PHOENIX},
            "unlisted": {"description": "Private profile", "backend_id": PHOENIX,
                         "payment_page_enabled": False},
        }
        self.offer.return_value = owner.OfferResponse(offer=private_offer, raw_output="")
        created = await self.client.post("/api/create-offer", json={
            "backend_id": lightning_backends.LND_ID, "description": "Private history",
            "save_history": True,
        })
        self.assertEqual(created.status_code, 200, created.text)
        self.assertEqual((await self.client.get("/api/history")).json()["items"][0]["offer"], private_offer)

        with patch.object(owner, "_resolve_bip353_address", return_value=standard_offer) as resolve:
            for listing in (False, True):
                for standard in (False, True):
                    with self.subTest(listing=listing, standard=standard):
                        resolve.reset_mock()
                        settings = {"public_listing": listing, "lnurl_wildcard": False,
                                    "show_standard_receiving_qr": standard}
                        saved = await self.client.patch("/api/address-privacy", json=settings)
                        self.assertEqual(saved.json(), {**settings, **HOMEPAGE_DEFAULTS})
                        for path in ("/", "/links"):
                            page = await self.client.get(path)
                            self.assertEqual(page.status_code, 200)
                            self.assertIn("no-store", page.headers["cache-control"])
                            self.assertEqual('aria-labelledby="landingReceiveTitle"' in page.text, standard)
                            self.assertEqual('data-receive-address="default@ln.example"' in page.text, standard)
                            self.assertEqual('data-copy-address="standard@bip.example"' in page.text, standard)
                            self.assertEqual('href="lightning:standard@bip.example"' in page.text, standard)
                            self.assertEqual('data-copy-address="listed@ln.example"' in page.text, listing)
                            for private in (private_offer, "Private history", "Private profile", "unlisted@ln.example", PHOENIX):
                                self.assertNotIn(private, page.text)
                        self.assertEqual(resolve.call_count, 2 if standard else 0)
                        if standard:
                            resolve.assert_called_with("standard@bip.example", require_unique=True)
            legacy = await self.client.patch("/api/address-privacy", json={"public_listing": False, "lnurl_wildcard": False})
            self.assertTrue(legacy.json()["show_standard_receiving_qr"])
            invalid = await self.client.patch("/api/address-privacy", json={
                "public_listing": False, "lnurl_wildcard": False, "show_standard_receiving_qr": "true",
            })
            self.assertEqual(invalid.status_code, 422)
        self.offer.assert_awaited_once()
        self.dns_lookup.assert_not_awaited()
        self.dns_upsert.assert_not_awaited()
        self.dns_publish.assert_not_awaited()

    async def test_standalone_public_offer_does_not_require_domain_or_publish_private_history(self):
        offer = "lno1" + "q" * 80
        private_offer = "lno1" + "z" * 80
        self.cfg.update(dns_mode="none", public_bolt12_address="bolt12@pay.local",
                        public_lnurl_address="lnurl@pay.local", public_receiving_backend_id="unassigned",
                        address_privacy={"public_listing": False, "lnurl_wildcard": False,
                                         "show_standard_receiving_qr": False})
        async def create_bound(payload, backend_id, cfg):
            self.assertIsNone(payload.amount)
            with owner._db_conn() as conn:
                conn.execute("INSERT INTO backend_objects VALUES (?, ?, ?)", ("offer", offer, backend_id))
            return owner.OfferResponse(offer=offer, raw_output="")
        self.offer.side_effect = create_bound
        with owner._db_conn() as conn:
            conn.execute("INSERT INTO backend_objects VALUES (?, ?, ?)", ("offer", private_offer, lightning_backends.LND_ID))
        with patch.object(owner, "_resolve_bip353_address", side_effect=AssertionError("Unexpected DNS")):
            result = await self.client.post("/api/receive/standard/direct-offer", json={
                "action": "create", "backend_id": lightning_backends.LND_ID,
            })
            self.assertEqual(result.status_code, 200, result.text)
            self.assertEqual(result.json(), {"configured": True, "available": True, "wallet": "LND"})
            self.assertNotIn(offer, (await self.client.get("/")).text)
            self.cfg["address_privacy"]["show_standard_receiving_qr"] = True
            page = (await self.client.get("/")).text
            self.assertIn(f'href="lightning:{offer}"', page)
            self.assertNotIn(private_offer, page)
            self.assertNotIn('data-receive-protocol=', page)
            # Active wallet selection alone never rebinds the published offer.
            self.cfg["lightning_backend"]["active"] = PHOENIX
            self.assertIn(f'href="lightning:{offer}"', (await self.client.get("/")).text)
            self.cfg["lightning_backend"]["lnd"]["enabled"] = False
            self.assertNotIn(offer, (await self.client.get("/")).text)
            self.cfg["lightning_backend"]["lnd"]["enabled"] = True
            self.assertIn(offer, (await self.client.get("/")).text)
            removed = await self.client.post("/api/receive/standard/direct-offer", json={"action": "remove"})
            self.assertEqual(removed.status_code, 200, removed.text)
            self.assertNotIn(offer, (await self.client.get("/")).text)
            self.assertIsNone(self.cfg["public_standard_offer"])
        self.dns_lookup.assert_not_awaited()
        self.dns_upsert.assert_not_awaited()
        self.dns_publish.assert_not_awaited()

    async def test_standalone_offer_is_first_and_requires_matching_local_owner(self):
        direct, dns_offer = "lno1" + "q" * 80, "lno1" + "z" * 80
        self.cfg["address_privacy"] = {"public_listing": False, "show_standard_receiving_qr": True}
        self.cfg["public_standard_offer"] = {"offer": direct, "backend_id": PHOENIX}
        with owner._db_conn() as conn:
            conn.execute("INSERT INTO backend_objects VALUES (?, ?, ?)", ("offer", direct, PHOENIX))
        with patch.object(owner, "_resolve_bip353_address", return_value=dns_offer):
            page = (await self.client.get("/")).text
            self.assertIn(f'href="lightning:{direct}"', page)
            self.assertIn('data-receive-protocol="BOLT12 Offer"', page)
            self.assertIn('data-receive-address="standard@bip.example"', page)
            self.assertIn('data-receive-address="default@ln.example"', page)
            self.assertNotIn(dns_offer, page)
            self.cfg["public_standard_offer"]["backend_id"] = lightning_backends.LND_ID
            page = (await self.client.get("/")).text
            self.assertNotIn(direct, page)
            self.assertIn('href="lightning:standard@bip.example"', page)

    async def test_existing_managed_public_dns_offer_can_be_first_but_private_or_mismatched_offer_cannot(self):
        offer = "lno1" + "q" * 80
        private_offer = "lno1" + "z" * 80
        self.cfg.update(dns_mode="cloudflare",
                        cloudflare={"enabled": True, "zone_name": "bip.example", "zone_id": "zone", "api_token": "synthetic"},
                        address_privacy={"public_listing": False, "show_standard_receiving_qr": True},
                        bip353_publications=[{"dns_name": "standard.user._bitcoin-payment.bip.example",
                                              "offer": offer, "backend_id": lightning_backends.LND_ID,
                                              "zone_id": "zone"}])
        with owner._db_conn() as conn:
            for item in (offer, private_offer):
                conn.execute("INSERT INTO backend_objects VALUES (?, ?, ?)", ("offer", item, lightning_backends.LND_ID))
        with patch.object(owner, "_resolve_bip353_address", return_value=offer) as resolve:
            page = (await self.client.get("/")).text
            self.assertIn(f'href="lightning:{offer}"', page)
            resolve.return_value = private_offer
            page = (await self.client.get("/")).text
            self.assertNotIn(private_offer, page)
            self.assertNotIn(offer, page)
            resolve.return_value = offer
            self.cfg["public_standard_offer"] = None  # Explicit removal stays in effect.
            page = (await self.client.get("/")).text
            self.assertNotIn(offer, page)
            self.assertIn('href="lightning:standard@bip.example"', page)

    async def test_homepage_lnurl_only_follows_its_available_bound_wallet(self):
        self.cfg["address_privacy"] = {
            "public_listing": False, "lnurl_wildcard": False, "show_standard_receiving_qr": True,
        }
        backends = self.cfg["lightning_backend"]
        phoenix = copy.deepcopy(backends["phoenixd"])
        with patch.object(owner, "_resolve_bip353_address", side_effect=HTTPException(404)):
            for name, backend_id, lnd_enabled, phoenix_live in (
                ("LND", lightning_backends.LND_ID, True, False),
                ("Phoenixd", PHOENIX, False, True),
                ("Dual", PHOENIX, True, True),
                ("Paused owner", PHOENIX, True, False),
                ("Disabled owner", lightning_backends.LND_ID, False, True),
            ):
                with self.subTest(backend=name):
                    backends["lnd"]["enabled"] = lnd_enabled
                    backends["phoenixd"] = {**phoenix, "paused": not phoenix_live} if phoenix_live or name == "Paused owner" else None
                    backends["active"] = lightning_backends.LND_ID if lnd_enabled else PHOENIX
                    self.cfg["public_receiving_backend_id"] = backend_id
                    page = (await self.client.get("/")).text
                    available = name in ("LND", "Phoenixd", "Dual")
                    self.assertEqual('data-copy-address="default@ln.example"' in page, available)
                    self.assertEqual('href="lightning:default@ln.example"' in page, available)
                    self.assertNotIn('data-copy-address="standard@bip.example"', page)

    async def test_only_public_standard_qr_uses_compact_responsive_vector_output(self):
        self.cfg['address_privacy']={'public_listing':False,'lnurl_wildcard':False,'show_standard_receiving_qr':True}
        with patch.object(owner,'_resolve_bip353_address',return_value='lno1'+'q'*700):
            page=(await self.client.get('/')).text
        self.assertRegex(page,r'<img class="landingReceiveQr" id="landingReceiveQr" src="data:image/svg\+xml;base64,[^"]+" width="190" height="190"')
        self.assertRegex(page,r'\.landingReceiveQr\s*\{[^}]*width: 190px;[^}]*max-width: 100%;[^}]*height: auto;[^}]*border-radius: 0;')
        self.assertNotIn('.landingReceiveQr { width: 240px; }',page)
        self.cfg['address_privacy']['show_standard_receiving_qr']=False
        with patch.object(owner,'_public_receiving_qr_data') as generate:
            hidden=(await self.client.get('/')).text
        self.assertNotIn('id="landingReceiveTitle"',hidden)
        generate.assert_not_called()

    async def test_long_dns_offer_only_encodes_the_compact_standard_address(self):
        self.cfg['address_privacy']={'public_listing':False,'lnurl_wildcard':False,'show_standard_receiving_qr':True}
        with patch.object(owner,'_resolve_bip353_address',return_value='lno1'+'q'*5000):
            page=(await self.client.get('/')).text
        self.assertIn('src="data:image/svg+xml;base64,',page)
        self.assertIn('href="lightning:standard@bip.example"',page)
        self.assertIn('data-receive-address="default@ln.example"',page)
        self.assertIn('data-copy-address="standard@bip.example"',page)
        self.assertNotIn('lno1'+'q'*5000,page)

    async def test_homepage_omits_placeholders_unassigned_and_conflicting_aliases(self):
        self.cfg["address_privacy"] = {
            "public_listing": False, "lnurl_wildcard": True, "show_standard_receiving_qr": True,
        }
        with patch.object(owner, "_resolve_bip353_address") as resolve:
            self.cfg["aliases"] = {
                name: {"payment_page_enabled": False} for name in ("standard", "default")
            }
            self.assertNotIn('id="landingReceiveTitle"', (await self.client.get("/")).text)
            self.cfg["aliases"] = {}
            self.cfg["public_receiving_backend_id"] = owner.privacy_cleanup.UNASSIGNED
            self.assertNotIn('id="landingReceiveTitle"', (await self.client.get("/")).text)
            self.cfg.pop("public_receiving_backend_id")
            for key in ("public_bolt12_address", "public_lnurl_address"):
                self.cfg[key] = config.DEFAULT_CONFIG[key]
            self.assertNotIn('id="landingReceiveTitle"', (await self.client.get("/")).text)
            resolve.assert_not_called()

    async def test_homepage_overlapping_bip353_alias_requires_exact_publication_and_owner(self):
        offer = "lno1" + "q" * 80
        name = "standard.user._bitcoin-payment.bip.example"
        alias = {"published": True, "last_offer": offer, "dns_name": name,
                 "dns_content": owner.build_bip353_txt_value(offer), "dns_zone_id": "zone",
                 "backend_id": lightning_backends.LND_ID, "payment_page_enabled": True}
        self.cfg.update(dns_mode="cloudflare",
                        cloudflare={"enabled": True, "zone_name": "bip.example", "zone_id": "zone", "api_token": "synthetic"},
                        address_privacy={"public_listing": False, "show_standard_receiving_qr": True},
                        aliases={"standard": alias})
        with patch.object(owner, "_resolve_bip353_address", return_value=offer) as resolve:
            page = (await self.client.get("/")).text
            self.assertIn('href="lightning:standard@bip.example"', page)
            self.assertNotIn(offer, page)  # No automatic direct-offer publication.
            for change in ({"dns_name": "wrong.user._bitcoin-payment.bip.example"},
                           {"dns_zone_id": "foreign"}, {"dns_content": "wrong"},
                           {"last_offer": "lno1zzzzzzz"}, {"backend_id": PHOENIX},
                           {"payment_page_enabled": False}, {"published": False}):
                with self.subTest(change=change):
                    self.cfg["aliases"]["standard"] = {**alias, **change}
                    page = (await self.client.get("/")).text
                    self.assertNotIn('data-copy-address="standard@bip.example"', page)
                    self.assertNotIn(offer, page)
            self.cfg["aliases"]["standard"] = alias
            resolve.return_value = "lno1zzzzzzz"
            self.assertNotIn('data-copy-address="standard@bip.example"', (await self.client.get("/")).text)
            resolve.return_value = offer
            self.cfg["bip353_publications"] = [{"dns_name": name, "zone_id": "zone", "offer": "lno1zzzzzzz", "backend_id": PHOENIX}]
            self.assertNotIn('data-copy-address="standard@bip.example"', (await self.client.get("/")).text)
            self.cfg["bip353_publications"] = [{"dns_name": name, "zone_id": "zone", "offer": offer, "backend_id": lightning_backends.LND_ID}]
            page = (await self.client.get("/")).text
            self.assertIn(f'href="lightning:{offer}"', page)
            self.cfg["public_standard_offer"] = None
            page = (await self.client.get("/")).text
            self.assertNotIn(offer, page)
            self.assertIn('href="lightning:standard@bip.example"', page)
            self.cfg["lightning_backend"]["lnd"]["enabled"] = False
            self.assertNotIn('data-copy-address="standard@bip.example"', (await self.client.get("/")).text)
        self.dns_upsert.assert_not_awaited()
        self.dns_delete.assert_not_awaited()
        self.offer.assert_not_awaited()

    async def test_homepage_falls_back_to_lnurl_if_the_payment_record_is_ambiguous(self):
        self.cfg["address_privacy"] = {
            "public_listing": False, "lnurl_wildcard": False, "show_standard_receiving_qr": True,
        }
        records = [dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.TXT, value)
                   for value in ('"bitcoin:?lno=lno1qqqqqqq"', '"bitcoin:?lno=lno1zzzzzzz"')]
        with patch.object(owner, "_resolve_bip353_txt", return_value=records):
            page = (await self.client.get("/")).text
            self.assertIn('href="lightning:default@ln.example"', page)
            self.assertNotIn('data-copy-address="standard@bip.example"', page)
            for offer in ("lno1qqqqqqq", "lno1zzzzzzz"):
                self.assertNotIn(offer, page)
            for kwargs in ({}, {"require_unique": False}, {"require_unique": True}):
                with self.assertRaises(HTTPException) as raised:
                    owner._resolve_bip353_address("standard@bip.example", **kwargs)
                self.assertEqual(raised.exception.status_code, 409)

    async def test_homepage_shows_one_address_when_both_protocols_use_it(self):
        self.cfg["address_privacy"] = {
            "public_listing": False, "lnurl_wildcard": False, "show_standard_receiving_qr": True,
        }
        address = self.cfg["public_bolt12_address"] = self.cfg["public_lnurl_address"]
        with patch.object(owner, "_resolve_bip353_address", return_value="lno1qqqqqqq"):
            combined = (await self.client.get("/")).text
            self.assertEqual(combined.count(f'data-copy-address="{address}"'), 2)
            self.assertIn(">BIP353 · LNURL<", combined)
            with patch.object(owner, "privacy_mode_enabled", return_value=True):
                bip_only = (await self.client.get("/")).text
                self.assertIn(f'href="lightning:{address}"', bip_only)
                self.assertIn(">BIP353<", bip_only)
                self.assertNotIn(">BIP353 · LNURL<", bip_only)

    async def test_unlisted_nip05_is_still_addressable_and_lnurl_remains_zap_capable(self):
        address = "nostr-tip"
        pubkey = "22" * 32
        signer = "33" * 32
        self.assertEqual((await self.create(lightning_backends.LND_ID, address)).status_code, 200)
        self.cfg["identity_map"] = {address: {"nostr_pubkey": pubkey, "nip05_enabled": True, "zap_enabled": True}}
        metadata_path = f"/.well-known/lnurlp/{address}"
        with patch.object(owner, "_nostr_server_pubkey_hex", return_value=signer):
            metadata = (await self.client.get(metadata_path)).json()
            self.assertTrue(metadata["allowsNostr"])
            self.assertEqual(metadata["nostrPubkey"], signer)
        self.assertEqual((await self.client.get("/.well-known/nostr.json")).json()["names"], {})
        self.assertEqual((await self.client.get(f"/.well-known/nostr.json?name={address}")).json()["names"],
                         {address: pubkey})

    def test_manager_standard_lnurl_label_reports_the_bound_wallet(self):
        self.cfg["aliases"] = {"default": {"backend_id": PHOENIX}}
        addresses = owner._manager_receiving_addresses(self.cfg)
        self.assertEqual(addresses["bip353_address"], "standard@bip.example")
        self.assertEqual(addresses["lnurl"], {
            "address": "default@ln.example", "wallet": "Phoenixd", "available": True,
        })
        self.cfg["lightning_backend"]["phoenixd"]["paused"] = True
        self.assertEqual(owner._manager_receiving_addresses(self.cfg)["lnurl"], {
            "address": "default@ln.example", "wallet": "Phoenixd", "available": False,
        })
        self.cfg["public_lnurl_address"] = "tip@outside.example"
        self.assertEqual(owner._manager_receiving_addresses(self.cfg)["lnurl"], {
            "address": "tip@outside.example", "wallet": None, "available": None,
        })

    def test_standard_wallets_are_combined_only_when_their_saved_owners_match(self):
        offer = "lno1standard"
        self.cfg["bip353_publications"] = [{"offer": offer, "backend_id": PHOENIX}]
        self.cfg["aliases"] = {"default": {"backend_id": PHOENIX}}
        with patch.object(owner, "_resolve_bip353_address", return_value=offer):
            info = owner.public_info()
            self.assertEqual(info.offer_backend, "Phoenixd")
            self.assertTrue(info.same_receiving_wallet)
            self.cfg["bip353_publications"][0]["backend_id"] = "phoenixd-old"
            self.assertEqual(owner.public_info().offer_backend, "Phoenixd")
            self.assertFalse(owner.public_info().same_receiving_wallet)
            self.cfg["bip353_publications"].clear()
            self.assertIsNone(owner.public_info().offer_backend)
            self.assertFalse(owner.public_info().same_receiving_wallet)

    async def test_first_bip353_publication_rejects_an_occupied_cloudflare_name(self):
        self.cfg.update(dns_mode="cloudflare", cloudflare={
            "zone_name": "bip.example", "zone_id": "test-zone", "api_token": "fixture",
        })
        self.assertEqual((await self.create(lightning_backends.LND_ID, "tip")).status_code, 200)
        self.dns_lookup.return_value = [{"content": "bitcoin:?lno=lno1external"}]
        for action in ("publish", "refresh-offer"):
            response = await self.client.post(f"/api/alias/tip/{action}")
            self.assertEqual(response.status_code, 409, response.text)
        self.assertFalse(self.cfg["aliases"]["tip"]["published"])
        self.dns_lookup.assert_awaited_once()
        self.dns_publish.assert_not_awaited()
        self.dns_upsert.assert_not_awaited()
        self.offer.assert_not_awaited()

    async def test_management_requires_a_session_and_csrf(self):
        self.cfg["ui_password_hash"] = "fixture-hash"
        path = "/api/alias"
        payload = {"name": "protected", "kind": "lnurl", "backend_id": lightning_backends.LND_ID}
        with (
            patch.object(owner, "require_pay_auth", REQUIRE_PAY_AUTH),
            patch.object(owner, "_require_csrf", REQUIRE_CSRF),
            patch.object(owner, "PAY_SESSIONS", {}),
        ):
            denied = await asyncio.wait_for(self.client.post(path, json=payload), 5)
            self.assertEqual(denied.status_code, 401, denied.text)
            session = owner._create_pay_session(self.cfg["ui_password_hash"])
            cookies = {"Cookie": f"{owner.PAY_UI_COOKIE_NAME}={session}; csrf_token=fixture"}
            denied = await asyncio.wait_for(self.client.post(path, json=payload, headers=cookies), 5)
            self.assertEqual(denied.status_code, 403, denied.text)
            csrf = {**cookies, "X-CSRF-Token": "fixture"}
            denied = await asyncio.wait_for(self.client.post(
                path, json=payload, headers={**csrf, "Sec-Fetch-Site": "same-site"},
            ), 5)
            self.assertEqual(denied.status_code, 403, denied.text)
            self.assertNotIn("protected", self.cfg.get("aliases", {}))
            created = await asyncio.wait_for(self.client.post(path, json=payload, headers=csrf), 5)
            self.assertEqual(created.status_code, 200, created.text)
            for path, body in (
                ("/api/address-privacy", {"public_listing": False, "lnurl_wildcard": False, "show_standard_receiving_qr": True}),
                ("/api/alias/protected/privacy", {"payment_page_enabled": False}),
            ):
                with self.subTest(path=path):
                    self.assertEqual((await self.client.patch(path, json=body)).status_code, 401)
                    self.assertEqual((await self.client.patch(path, json=body, headers=cookies)).status_code, 403)
                    self.assertEqual((await self.client.patch(path, json={**body, "backend_id": PHOENIX},
                                                              headers=csrf)).status_code, 422)
                    self.assertEqual((await self.client.patch(path, json=body, headers=csrf)).status_code, 200)

    async def test_only_the_available_wallet_can_be_selected_on_single_wallet_installations(self):
        self.cfg["lightning_backend"]["phoenixd"] = None
        lnd = await self.create(lightning_backends.LND_ID, "lnd-tip")
        self.assertEqual(lnd.status_code, 200, lnd.text)
        self.cfg["lightning_backend"]["lnd"].update(enabled=False, removed=True)
        self.cfg["lightning_backend"]["phoenixd"] = {"id": PHOENIX}
        self.cfg["lightning_backend"]["active"] = PHOENIX
        self.cfg["public_receiving_backend_id"] = PHOENIX
        phoenix = await self.create(PHOENIX, "phoenix-tip")
        self.assertEqual(phoenix.status_code, 200, phoenix.text)
        self.assertEqual(phoenix.json()["backend_id"], PHOENIX)
        with self.assertRaises(HTTPException) as unavailable:
            owner._receiving_lnurl_alias("lnd-tip")
        self.assertEqual(unavailable.exception.status_code, 404)
        self.assertEqual((await self.create(lightning_backends.LND_ID, "stale")).status_code, 409)

    async def test_setup_cannot_claim_a_registered_name_as_the_standard_address(self):
        created = await self.create(lightning_backends.LND_ID, "tip")
        self.assertEqual(created.status_code, 200, created.text)
        before = copy.deepcopy(self.cfg)
        for field, address in (
            ("public_bolt12_address", "tip@bip.example"),
            ("public_lnurl_address", "tip@ln.example"),
        ):
            payload = {
                "public_bolt12_address": before["public_bolt12_address"],
                "public_lnurl_address": before["public_lnurl_address"],
                field: address,
            }
            response = await self.client.post("/api/setup/config", json=payload)
            self.assertEqual(response.status_code, 409, response.text)
            self.assertEqual(self.cfg, before)

    async def test_conflicts_and_invalid_input_fail_before_any_external_action(self):
        self.cfg["aliases"] = {"existing": {"backend_id": lightning_backends.LND_ID}}
        owner.save_history_bip353("history-id", "history", "history@bip.example",
                                  "history.user._bitcoin-payment.bip.example")
        self.cfg["bip353_publications"] = [{
            "dns_name": "published.user._bitcoin-payment.bip.example",
            "offer": "lno1published",
            "backend_id": lightning_backends.LND_ID,
        }]

        with patch.object(owner, "LNURL_ALIAS_MAP", {"mapped": {"description": "Mapped"}}):
            for name in ("existing", "default", "standard", "history", "published", "mapped"):
                with self.subTest(name=name):
                    response = await self.create(lightning_backends.LND_ID, name)
                    self.assertEqual(response.status_code, 409, response.text)

        blank = await self.create(lightning_backends.LND_ID, "blank", description="   ")
        self.assertEqual(blank.status_code, 422, blank.text)
        invalid = await self.create(lightning_backends.LND_ID, "bad/name")
        self.assertEqual(invalid.status_code, 400, invalid.text)
        reserved = await self.create(lightning_backends.LND_ID, "..")
        self.assertEqual(reserved.status_code, 400, reserved.text)
        ambiguous = await self.create(lightning_backends.LND_ID, "ambiguous", publish_dns=True)
        self.assertEqual(ambiguous.status_code, 422, ambiguous.text)
        for amount in (True, 1.5, 0, owner.MAX_MONEY + 1):
            response = await self.create(lightning_backends.LND_ID, "invalid-amount", amount_sat=amount)
            self.assertEqual(response.status_code, 422, response.text)
        with patch.object(owner, "get_lnurl_base_url", return_value="http://ln.example"):
            insecure = await self.create(lightning_backends.LND_ID, "insecure")
        self.assertEqual(insecure.status_code, 409, insecure.text)

        self.dns_upsert.assert_not_awaited()
        self.dns_publish.assert_not_awaited()
        self.dns_lookup.assert_not_awaited()
        self.offer.assert_not_awaited()

    def test_legacy_combined_alias_response_is_unchanged_and_additive(self):
        legacy = {
            "backend_id": PHOENIX,
            "description": "Legacy",
            "amount_sat": 21,
            "dns_name": "legacy.user._bitcoin-payment.bip.example",
            "dns_content": '"bitcoin:?lno=lno1legacy"',
            "last_offer": "lno1legacy",
        }
        response = owner._build_alias_response("legacy", legacy)
        self.assertEqual(response["kind"], "combined")
        self.assertEqual(response["address"], "legacy@ln.example")
        self.assertEqual(response["lnurl_address"], "legacy@ln.example")
        self.assertEqual(response["bip353_address"], "legacy@bip.example")
        self.assertEqual(response["last_offer"], "lno1legacy")
        self.assertEqual(response["backend_id"], PHOENIX)


class LightningAddressManagerLocaleTests(unittest.TestCase):
    def test_manager_name_and_lnurl_wording_exist_in_all_five_languages(self):
        root = Path(__file__).resolve().parents[1] / "i18n"
        expected = {
            "en": "Lightning Address Manager",
            "de": "Lightning Address Manager",
            "es": "Gestor de direcciones Lightning",
            "fr": "Gestionnaire d’adresses Lightning",
            "pl": "Menedżer adresów Lightning",
        }
        for language, title in expected.items():
            with self.subTest(language=language):
                console = json.loads((root / "console" / f"{language}.json").read_text())
                pay = json.loads((root / "pay" / f"{language}.json").read_text())
                alias = json.loads((root / "alias" / f"{language}.json").read_text())
                self.assertEqual(console["alias.title"], title)
                self.assertIn("Lightning", pay["receive.manage_aliases"])
                self.assertTrue(alias["page.lnurl_subline"])


if __name__ == "__main__":
    unittest.main()
