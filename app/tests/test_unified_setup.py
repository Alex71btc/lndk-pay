"""WP4c.2a uses synthetic config only and rejects network side effects."""

import asyncio
import copy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

import httpx
from fastapi import HTTPException

from backend import app as backend, config


class UnifiedSetupTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.file = self.root / "config.json"
        self.enterContext(patch.object(config, "CONFIG_PATH", self.file))
        self.enterContext(patch.multiple(
            backend, APP_DATA_DIR=self.root, DB_PATH=self.root / "wallet.db",
            PAY_UI_PASSWORD="", PAY_SESSIONS={}, NWC_SESSIONS={},
            LNURL_BASE_DOMAIN="", LNURL_BASE_URL="",
            PUBLIC_BIP353_ADDRESS="", PUBLIC_LNURL_ADDRESS="",
        ))
        self.enterContext(patch.dict(backend.os.environ, {"BIP353_BASE_DOMAIN": "", "BOLT12_PAY_STARTOS_PRIMARY_URL": ""}))
        backend.init_db()
        for name in ("_load_standard_txt", "_create_bound_offer", "_publish_standard_txt",
                     "_cloudflare_upsert_txt_record", "_cloudflare_delete_txt_record",
                     "_cloudflare_lookup_txt_records"):
            self.enterContext(patch.object(backend, name, AsyncMock(side_effect=AssertionError(name))))
        self.client = await self.enterAsyncContext(httpx.AsyncClient(
            transport=httpx.ASGITransport(app=backend.app), base_url="https://setup.invalid",
        ))
        self.headers = {}

    async def login(self):
        config.initialize_ui_password("synthetic-setup-password")
        response = await self.client.post("/api/auth/login", json={"password": "synthetic-setup-password"})
        self.assertEqual(response.status_code, 200, response.text)
        self.headers = {"X-CSRF-Token": self.client.cookies["csrf_token"]}

    async def view(self):
        response = await self.client.get("/api/setup/config")
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    async def change(self, **fields):
        if "revision" not in fields:
            fields["revision"] = (await self.view())["revision"]
        return await self.client.patch("/api/setup/config", json=fields, headers=self.headers)

    def startos_env(self, domain="zap.example.com"):
        self.enterContext(patch.multiple(backend, LNURL_BASE_DOMAIN=domain,
            LNURL_BASE_URL=f"https://{domain}", PUBLIC_BIP353_ADDRESS=f"bolt12@{domain}",
            PUBLIC_LNURL_ADDRESS=f"lnurl@{domain}", NOSTR_NAME_MAP={}, LNURL_ALIAS_MAP={},
            load_connection_metadata=lambda: []))
        self.enterContext(patch.dict(backend.os.environ, {
            "BOLT12_PAY_STARTOS_PRIMARY_URL": f"https://{domain}",
        }))

    async def test_startos_fresh_prefill_is_read_only_until_explicit_save(self):
        self.startos_env()
        config.initialize_backend_lifecycle(self.root / "no-default-file.json")
        # No hint at the unauthenticated first-password stage.
        public = await self.view()
        self.assertNotIn("startos_primary_domain", public)
        self.assertNotIn("startos_domain_prefill", public)
        await self.login()
        before = self.file.read_bytes()
        data = await self.view()
        self.assertEqual(data["startos_primary_domain"], "zap.example.com")
        self.assertTrue(data["startos_domain_prefill"])
        self.assertFalse(data["guided_defaults"])  # Existing legacy ENV contract is untouched.
        self.assertIsNone(data["base_domain"])
        self.assertEqual(data["effective_domains"]["lnurl_base_domain"], "zap.example.com")
        self.assertEqual(data["public_lnurl_address"], "lnurl@pay.local")
        self.assertEqual(self.file.read_bytes(), before)
        response = await self.change(base_domain="zap.example.com",
            domain_sources=dict.fromkeys(backend.setup_config.DOMAIN_FIELDS, "inherited"),
            public_bolt12_address="bolt12@zap.example.com",
            public_lnurl_address="lnurl@zap.example.com")
        self.assertEqual(response.status_code, 200, response.text)
        saved = config.load_config()
        self.assertEqual(saved["setup_domains"]["base_domain"], "zap.example.com")
        self.assertEqual(saved["nip05_domain"], "zap.example.com")
        self.assertEqual(saved["lnurl_base_url"], "https://zap.example.com")
        self.assertEqual(saved["dns_mode"], "none")
        self.assertFalse(response.json()["startos_domain_prefill"])
        # Wrapper restart with different or missing Primary URL never changes saved config.
        for value in ("https://other.example.net", "", "https://local.local"):
            with patch.dict(backend.os.environ, {"BOLT12_PAY_STARTOS_PRIMARY_URL": value}), patch.multiple(
                backend, LNURL_BASE_DOMAIN="other.example.net", LNURL_BASE_URL="https://other.example.net",
                PUBLIC_BIP353_ADDRESS="bolt12@other.example.net", PUBLIC_LNURL_ADDRESS="lnurl@other.example.net",
            ):
                view = await self.view()
                self.assertEqual(view["base_domain"], "zap.example.com")
                self.assertEqual(view["effective_domains"]["lnurl_base_domain"], "zap.example.com")
                self.assertFalse(view["startos_domain_prefill"])
                self.assertEqual(config.load_config(), saved)

    async def test_startos_existing_or_ambiguous_configs_never_prefill(self):
        self.startos_env()
        config.initialize_backend_lifecycle(self.root / "no-default-file.json")
        await self.login()
        original = config.load_config()
        for change in (
            {"setup_domains": {"base_domain": "old.example.net", "sources": {}}},
            {"lnurl_base_domain": "old.example.net"}, {"nip05_domain": "id.example.net"},
            {"public_lnurl_address": "custom@pay.local"},
            {"cloudflare": {"zone_name": "example.com", "zone_id": "id"}},
            {"identity_map": {"a": {"nip05_enabled": False}}},
            {"nostr": {"name_map": {"alias": "fixture"}}},
            {"retired_payment_aliases": {"old": {}}},
            {"public_standard_offer": None},
            {"dns_mode": "manual"}, {"lightning_backend": {"active": "lnd-default"}},
        ):
            with self.subTest(change=change):
                config.save_config({**original, **change})
                data = await self.view()
                self.assertEqual(data["startos_primary_domain"], "zap.example.com")
                self.assertFalse(data["startos_domain_prefill"])
        config.save_config(original)
        self.assertTrue((await self.view())["startos_domain_prefill"])
        with patch.object(backend, "load_connection_metadata", return_value=[{"id": "existing"}]):
            self.assertFalse((await self.view())["startos_domain_prefill"])
        with patch.object(backend, "LNURL_BASE_URL", "https://custom.example.net"):
            self.assertFalse((await self.view())["startos_domain_prefill"])
        with backend._db_conn() as db:
            db.execute("INSERT INTO offer_history (id,offer) VALUES (?,?)", ("old", "fixture"))
        self.assertFalse((await self.view())["startos_domain_prefill"])

    async def test_startos_explicit_domain_change_preserves_overrides(self):
        self.startos_env("old.example.com")
        await self.login()
        sources = dict.fromkeys(backend.setup_config.DOMAIN_FIELDS, "inherited")
        sources.update(nip05_domain="custom", cloudflare_zone_name="custom",
                       lnurl_base_domain="custom", lnurl_base_url="custom")
        start = await self.change(base_domain="old.example.com", dns_mode="cloudflare",
            domain_sources=sources, nip05_domain="id.example.net",
            lnurl_base_domain="ln.example.net", lnurl_base_url="https://ln.example.net",
            public_lnurl_address="tips@ln.example.net", public_bolt12_address="bolt12@old.example.com",
            cloudflare={"zone_name": "example.com", "zone_id": "fixed"},
            cloudflare_api_token="fixture-token", confirm_public_address_change=True)
        self.assertEqual(start.status_code, 200, start.text)
        before = config.load_config()
        with patch.dict(backend.os.environ, {"BOLT12_PAY_STARTOS_PRIMARY_URL": "https://new.example.com"}):
            self.assertEqual((await self.view())["startos_primary_domain"], "new.example.com")
            self.assertEqual(config.load_config(), before)
            denied = await self.change(base_domain="new.example.com")
            self.assertEqual(denied.status_code, 409, denied.text)
            self.assertEqual(config.load_config(), before)
            result = await self.change(base_domain="new.example.com", confirm_public_address_change=True)
            self.assertEqual(result.status_code, 200, result.text)
        after = config.load_config()
        self.assertEqual(after["setup_domains"]["base_domain"], "new.example.com")
        self.assertEqual(after["public_bolt12_address"], "bolt12@new.example.com")
        for key in ("nip05_domain", "lnurl_base_domain", "lnurl_base_url", "public_lnurl_address", "cloudflare"):
            self.assertEqual(after[key], before[key])

    async def test_old_fields_and_environment_keep_their_precedence(self):
        config.save_config({
            "public_bolt12_address": "merchant@example.com",
            "public_lnurl_address": "name@old.example.com",
            "lnurl_base_domain": "example.com",
            "cloudflare": {"zone_name": "example.com", "zone_id": "original", "api_token": "fixture-token"},
            "identity_map": {"name": {"pubkey": "fixture"}},
            "public_receiving_backend_id": "lnd-default",
        })
        await self.login()
        with patch.object(backend, "LNURL_BASE_URL", "https://proxy.example.net/legacy"):
            result = await self.change(base_domain="example.com")
            self.assertEqual(result.status_code, 200, result.text)
            self.assertTrue(all(source == "custom" for source in result.json()["domain_sources"].values()))
            self.assertEqual(backend.get_lnurl_base_url(), "https://proxy.example.net/legacy")
        saved = config.load_config()
        self.assertEqual(saved["lnurl_base_url"], "")
        self.assertEqual(saved["public_bolt12_address"], "merchant@example.com")
        self.assertEqual(saved["public_lnurl_address"], "name@old.example.com")
        self.assertEqual(saved["cloudflare"]["api_token"], "fixture-token")
        self.assertEqual(saved["identity_map"], {"name": {"pubkey": "fixture"}})
        self.assertEqual(saved["public_receiving_backend_id"], "lnd-default")

    async def test_guided_defaults_and_overrides_are_saved_together(self):
        await self.login()
        with patch.object(config, "_write_config", wraps=config._write_config) as write:
            result = await self.change(base_domain="Pay.Example.COM.", dns_mode="cloudflare",
                cloudflare={"zone_name": "example.com"}, address_privacy={"lnurl_wildcard": True})
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(write.call_count, 1)
        data = result.json()
        self.assertEqual(data["effective_domains"], {
            "bip353_base_domain": "pay.example.com", "lnurl_base_domain": "pay.example.com",
            "lnurl_base_url": "https://pay.example.com", "cloudflare_zone_name": "example.com",
            "nip05_domain": "pay.example.com",
        })
        self.assertEqual(data["domain_sources"]["cloudflare_zone_name"], "custom")
        self.assertEqual(data["public_bolt12_address"], "bolt12@pay.example.com")
        self.assertEqual(data["public_lnurl_address"], "lnurl@pay.example.com")
        self.assertTrue(data["address_privacy"]["lnurl_wildcard"])

        failure = await self.change(domain_sources={"lnurl_base_domain": "custom"},
                                    lnurl_base_domain="ln.example.net")
        self.assertEqual(failure.status_code, 409)
        updated = await self.change(confirm_public_address_change=True,
            domain_sources={"lnurl_base_domain": "custom"}, lnurl_base_domain="ln.example.net")
        self.assertEqual(updated.json()["effective_domains"]["lnurl_base_url"], "https://ln.example.net")
        result = await self.change(confirm_public_address_change=True,
            domain_sources={"lnurl_base_url": "custom"}, lnurl_base_url="https://other.example.net:8443/path")
        self.assertEqual(result.status_code, 200, result.text)
        result = await self.change(confirm_public_address_change=True, lnurl_base_domain="new.example.net")
        self.assertEqual(result.json()["effective_domains"]["lnurl_base_url"], "https://other.example.net:8443/path")

    async def test_errors_are_atomic_and_revision_sees_other_writers(self):
        await self.login()
        await self.change(base_domain="example.com")
        before = self.file.read_bytes()
        for fields in (
            {"payment_mode": "privacy", "base_domain": "https://bad.example.com"},
            {"dns_mode": "cloudflare", "domain_sources": {"cloudflare_zone_name": "custom"},
             "cloudflare": {"zone_name": "unrelated.example.net"}},
            {"base_domain": None},
            {"public_wss_url": "https://relay.example.com", "payment_mode": "privacy"},
            {"cloudflare": {"api_token": "fixture-must-not-echo"}},
        ):
            result = await self.change(**fields)
            self.assertIn(result.status_code, (400, 422), result.text)
            self.assertEqual(self.file.read_bytes(), before)
            self.assertNotIn("fixture-must-not-echo", result.text)

        snapshot = (await self.view())["revision"]
        backend._save_local_relay_fields({backend.RELAY_PUBLIC_URL_KEY: "wss://old.example.com/"})
        result = await self.change(revision=snapshot, payment_mode="privacy")
        self.assertEqual(result.status_code, 409)
        revision = (await self.view())["revision"]
        original = backend.save_config

        def concurrent(cfg, **kwargs):
            config.mutate_runtime_config(lambda latest: latest.update(
                {backend.RELAY_PUBLIC_URL_KEY: "wss://new.example.com/"}) or True)
            return original(cfg, **kwargs)

        with patch.object(backend, "save_config", side_effect=concurrent):
            result = await self.change(revision=revision, payment_mode="privacy")
        self.assertEqual(result.status_code, 409)
        self.assertEqual(config.load_config()["payment_mode"], "compatibility")
        self.assertEqual(config.load_config()[backend.RELAY_PUBLIC_URL_KEY], "wss://new.example.com/")

    async def test_correct_saved_cloudflare_zone_without_dns_writes(self):
        await self.login()
        empty = await self.change(base_domain="pay.example.com")
        self.assertEqual(empty.status_code, 200, empty.text)
        self.assertEqual(empty.json()["cloudflare"]["zone_name"], "")
        initial = await self.change(dns_mode="cloudflare", cloudflare={"zone_id": "fixture-zone"})
        self.assertEqual(initial.status_code, 200, initial.text)
        self.assertEqual(initial.json()["cloudflare"]["zone_name"], "example.com")
        saved = await self.client.post("/api/setup/cloudflare-token", json={
            "revision": initial.json()["revision"], "api_token": "fixture-token",
        }, headers=self.headers)
        self.assertEqual(saved.status_code, 200, saved.text)
        publication = [{"record_id": "fixture-record", "zone_id": "fixture-zone",
                        "dns_name": "bolt12.user._bitcoin-payment.pay.example.com"}]
        config.mutate_runtime_config(lambda cfg: cfg.update(bip353_publications=publication) or True)

        for source, fields, expected in (
            ("custom", {"cloudflare": {"zone_name": "example.com"}}, "example.com"),
            ("inherited", {}, "example.com"),
        ):
            response = await self.change(domain_sources={"cloudflare_zone_name": source}, **fields)
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json()["cloudflare"]["zone_name"], expected)
            cfg = config.load_config()
            self.assertEqual(cfg["cloudflare"]["zone_id"], "fixture-zone")
            self.assertEqual(cfg["cloudflare"]["api_token"], "fixture-token")
            self.assertEqual(cfg["bip353_publications"], publication)

    async def test_automatic_cloudflare_zone_move_invalidates_old_id_without_dns_writes(self):
        await self.login()
        start = await self.change(base_domain="zap.example.co.uk", dns_mode="cloudflare",
                                  cloudflare={"zone_id": "initial-id"}, cloudflare_api_token="fixture-token")
        self.assertEqual(start.status_code, 200, start.text)
        self.assertEqual(start.json()["cloudflare"]["zone_name"], "example.co.uk")
        self.assertEqual(start.json()["cloudflare"]["zone_id"], "initial-id")
        publication = [{"record_id": "fixture-record", "zone_id": "initial-id"}]
        config.mutate_runtime_config(lambda cfg: cfg.update(bip353_publications=publication) or True)
        before = config.load_config()
        denied = await self.change(base_domain="zap.example.net")
        self.assertEqual(denied.status_code, 409, denied.text)
        self.assertEqual(config.load_config(), before)
        moved = await self.change(base_domain="zap.example.net", confirm_public_address_change=True,
                                  cloudflare={"zone_id": "initial-id"})
        self.assertEqual(moved.status_code, 200, moved.text)
        self.assertEqual(moved.json()["cloudflare"]["zone_name"], "example.net")
        self.assertEqual(moved.json()["cloudflare"]["zone_id"], "")
        after = config.load_config()
        self.assertEqual(after["cloudflare"]["api_token"], "fixture-token")
        self.assertEqual(after["bip353_publications"], publication)
        self.assertEqual(after.get("identity_map"), before.get("identity_map"))
        with self.assertRaises(HTTPException):
            backend._require_cloudflare_config(backend._saved_cloudflare_config(after))
        fixed = await self.change(cloudflare={"zone_id": "new-id"})
        self.assertEqual(fixed.status_code, 200, fixed.text)
        self.assertEqual(fixed.json()["cloudflare"]["zone_id"], "new-id")

    async def test_base_change_preserves_independent_zone_and_global_nip05(self):
        await self.login()
        start = await self.change(base_domain="test.example.com", dns_mode="cloudflare",
                                  cloudflare={"zone_name": "example.com", "zone_id": "zone-fixture"},
                                  cloudflare_api_token="fixture-token")
        self.assertEqual(start.status_code, 200, start.text)
        def populate(cfg):
            # Simulate a historical inherited marker with a compatible
            # saved parent zone. Reads and compatible base edits retain it.
            cfg["setup_domains"]["sources"]["cloudflare_zone_name"] = "inherited"
            cfg["identity_map"] = {
                "alice": {"nostr_pubkey": "11" * 32, "nip05_enabled": True},
                "bob": {"zap_identity_alias": "alice", "nip05_enabled": True},
                "standalone": {"nostr_pubkey": "22" * 32, "nip05_enabled": False},
            }
            cfg["aliases"] = {"alice": {"backend_id": "lnd-default", "last_offer": "fixture-offer",
                                         "dns_name": "alice.user._bitcoin-payment.test.example.com"}}
            cfg["bip353_publications"] = [{"dns_name": "fixture", "offer": "fixture-offer", "zone_id": "zone-fixture"}]
            return True
        config.mutate_runtime_config(populate)
        before = config.load_config()
        view = await self.view()
        self.assertEqual(view["domain_sources"]["cloudflare_zone_name"], "inherited")
        self.assertEqual(view["nip05_associations"], [
            {"alias": "alice", "domain": "test.example.com", "enabled": True},
            {"alias": "bob", "domain": "test.example.com", "enabled": True},
            {"alias": "standalone", "domain": "test.example.com", "enabled": False},
        ])
        self.assertNotIn("nip05_associations", backend._setup_public_fields(before, authenticated=False))
        denied = await self.change(base_domain="new.example.com")
        self.assertEqual(denied.status_code, 409, denied.text)
        self.assertEqual(config.load_config(), before)
        moved = await self.change(base_domain="new.example.com", confirm_public_address_change=True,
                                  domain_sources={"cloudflare_zone_name": "inherited"})
        self.assertEqual(moved.status_code, 200, moved.text)
        after = config.load_config()
        for key in ("cloudflare", "identity_map", "aliases", "bip353_publications", "lightning_backend"):
            self.assertEqual(after[key], before[key])
        self.assertEqual(moved.json()["nip05_associations"][0]["domain"], "new.example.com")
        self.assertEqual(moved.json()["nip05_associations"][1]["domain"], "new.example.com")
        custom = await self.change(domain_sources={"nip05_domain": "custom"}, nip05_domain="identity.example.net",
                                   confirm_public_address_change=True)
        self.assertEqual(custom.status_code, 200, custom.text)
        again = await self.change(base_domain="other.example.com", confirm_public_address_change=True)
        self.assertEqual(again.status_code, 200, again.text)
        self.assertEqual(again.json()["nip05_associations"][0]["domain"], "identity.example.net")
        self.assertEqual(again.json()["nip05_associations"][1]["domain"], "identity.example.net")
        self.assertEqual(config.load_config()["cloudflare"], before["cloudflare"])

    async def test_cloudflare_setup_commits_configuration_and_token_together(self):
        await self.login()
        initial = await self.change(base_domain="pay.example.com")
        self.assertEqual(initial.status_code, 200, initial.text)
        revision = initial.json()["revision"]
        old = config.load_config()
        token = "fixture-new-token"
        with patch.object(config, "_write_config", wraps=config._write_config) as write:
            saved = await self.change(
                revision=revision, dns_mode="cloudflare", cloudflare={"zone_id": "new-zone", "zone_name": "example.com"},
                domain_sources={"cloudflare_zone_name": "custom"}, cloudflare_api_token=token,
            )
        self.assertEqual(saved.status_code, 200, saved.text)
        self.assertEqual(write.call_count, 1)
        self.assertNotIn(token, saved.text)
        self.assertNotIn(token, str(await self.view()))
        self.assertTrue(saved.json()["cloudflare"]["api_token_set"])
        self.assertNotEqual(saved.json()["revision"], revision)
        new = config.load_config()
        self.assertEqual(new["cloudflare"]["api_token"], token)
        self.assertEqual(new["cloudflare"]["zone_id"], "new-zone")
        self.assertEqual(new["cloudflare"]["zone_name"], "example.com")
        self.assertEqual({key for key, value in new.items() if old.get(key) != value},
                         {"dns_mode", "cloudflare", "setup_domains"})

        zone_id_only = await self.change(cloudflare={"zone_id": "another-zone"}, cloudflare_api_token="  ")
        self.assertEqual(zone_id_only.status_code, 200, zone_id_only.text)
        self.assertEqual(zone_id_only.json()["cloudflare"]["zone_id"], "another-zone")
        self.assertEqual(zone_id_only.json()["cloudflare"]["zone_name"], "example.com")
        self.assertEqual(config.load_config()["cloudflare"]["api_token"], token)
        removed = await self.client.post("/api/setup/cloudflare-token", headers=self.headers, json={
            "revision": zone_id_only.json()["revision"], "api_token": None,
        })
        self.assertEqual(removed.status_code, 200, removed.text)
        self.assertFalse(removed.json()["cloudflare"]["api_token_set"])
        self.assertEqual(removed.json()["cloudflare"]["zone_id"], "another-zone")

    async def test_cloudflare_setup_rejects_invalid_or_stale_token_updates_without_writes(self):
        await self.login()
        initial = await self.change(base_domain="pay.example.com", dns_mode="cloudflare",
                                    cloudflare={"zone_name": "example.com"})
        self.assertEqual(initial.status_code, 200, initial.text)
        before = self.file.read_bytes()
        revision = initial.json()["revision"]
        token = "fixture-must-not-echo"
        for expected, fields in (
            (409, {"revision": "0" * 64}),
            (400, {"cloudflare": {"zone_id": "invalid zone"}}),
            (400, {"cloudflare": {"zone_name": "other.example.net"},
                   "domain_sources": {"cloudflare_zone_name": "custom"}}),
            (422, {"dns_mode": "none"}),
            (422, {"cloudflare_api_token": token * 300}),
        ):
            response = await self.change(**({"revision": revision, "cloudflare_api_token": token} | fields))
            self.assertEqual(response.status_code, expected, response.text)
            self.assertNotIn(token, response.text)
            self.assertEqual(self.file.read_bytes(), before)

        response = await self.client.patch("/api/setup/config", json={"revision": revision, "cloudflare_api_token": token})
        self.assertEqual(response.status_code, 403)
        await self.client.post("/api/auth/logout", headers=self.headers)
        response = await self.client.patch("/api/setup/config", json={"revision": revision, "cloudflare_api_token": token})
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.file.read_bytes(), before)

    async def test_missing_lndk_certificate_stops_offer_before_cli(self):
        with patch.object(backend, "LNDK_CERT_PATH", str(self.root / "missing.pem")), \
             patch.object(backend, "_run_command_retry") as run:
            with self.assertRaises(HTTPException) as failure:
                backend._create_offer_internal(backend.OfferRequest(description="fixture"))
        self.assertEqual(failure.exception.status_code, 503)
        self.assertEqual(failure.exception.detail, {"code": backend.LNDK_OFFER_CERT_ERROR})
        run.assert_not_called()

        with patch.object(backend, "_available_receiving_backends", return_value=[{"id": "lnd-default"}]), \
             patch.object(backend.lightning_backends, "bound", return_value=None), \
             patch.object(backend, "_lnd_getinfo", AsyncMock()), \
             patch.object(backend, "_lnd_node_id"), \
             patch.object(backend, "_create_bound_offer", AsyncMock(side_effect=failure.exception)):
            with self.assertRaises(HTTPException) as publication_failure:
                await backend._standard_offer_for_backend({}, "bolt12@example.com", "lnd-default")
        self.assertIs(publication_failure.exception, failure.exception)

    async def test_setup_wss_shares_relay_field_and_preserves_selection(self):
        config.save_config({
            backend.RELAY_ENABLED_KEY: False, backend.RELAY_USE_PUBLIC_ADDRESS_KEY: False,
            backend.RELAY_CLIENT_URL_KEY: "ws://localhost:8787/", "nwc_fixture": {"paired": True},
        })
        await self.login()
        relay = self.enterContext(patch.object(backend.app.state, "local_nwc_relay",
            backend.LocalNwcRelay(config.load_config(), lambda: []), create=True))
        self.enterContext(patch.object(backend.app.state, "relay_control_lock", asyncio.Lock(), create=True))
        relay_revision = backend._setup_revision(config.load_config())
        result = await self.change(public_wss_url="relay.example.com")
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(relay.public_wss_url, "wss://relay.example.com/")
        self.assertFalse(relay.enabled)
        self.assertFalse(relay.use_public_address)
        cfg = config.load_config()
        self.assertEqual(cfg[backend.RELAY_CLIENT_URL_KEY], "ws://localhost:8787/")
        self.assertEqual(cfg["nwc_fixture"], {"paired": True})
        stale = await self.client.put("/api/admin/relay/address", json={
            "public_wss_url": "wss://old.example.com/", "use_public_address": False,
            "revision": relay_revision,
        }, headers=self.headers)
        self.assertEqual(stale.status_code, 409)
        self.assertEqual(relay.public_wss_url, "wss://relay.example.com/")
        result = await self.change(public_wss_url=None)
        self.assertEqual(result.status_code, 200, result.text)
        self.assertIsNone(relay.public_wss_url)

    async def test_disabled_notifications_do_not_require_setup_wss(self):
        config.save_config({backend.RELAY_ENABLED_KEY: False,
                            backend.RELAY_USE_PUBLIC_ADDRESS_KEY: False,
                            backend.zap_notifications.POLICY_KEY: {"mode": "disabled"}})
        await self.login()
        relay = self.enterContext(patch.object(backend.app.state, "local_nwc_relay",
            backend.LocalNwcRelay(config.load_config(), lambda: []), create=True))
        self.enterContext(patch.object(backend.app.state, "relay_control_lock", asyncio.Lock(), create=True))
        result = await self.change(public_wss_url="wss://relay.example.com/")
        self.assertEqual(result.status_code, 200, result.text)
        result = await self.change(public_wss_url=None)
        self.assertEqual(result.status_code, 200, result.text)
        self.assertIsNone(relay.public_wss_url)
        self.assertEqual(config.load_config()[backend.zap_notifications.POLICY_KEY], {"mode": "disabled"})

    async def test_auth_csrf_bootstrap_and_pending_cleanup(self):
        revision = (await self.view())["revision"]
        endpoint = "/api/setup/config"
        result = await self.client.patch(endpoint, json={"revision": revision, "base_domain": "example.com"})
        self.assertEqual(result.status_code, 403)
        result = await self.client.post("/api/setup/password", json={
            "revision": revision, "password": "synthetic-setup-password",
        }, headers={"Sec-Fetch-Site": "cross-site"})
        self.assertEqual(result.status_code, 403)
        self.assertEqual((await self.client.post("/api/setup/password", json={
            "revision": revision, "password": "synthetic-setup-password",
        })).status_code, 200)
        self.assertEqual((await self.client.patch(endpoint, json={"revision": revision})).status_code, 401)
        await self.login()
        revision = (await self.view())["revision"]
        self.assertEqual((await self.client.patch(endpoint, json={"revision": revision})).status_code, 403)
        before = self.file.read_bytes()
        with patch.object(backend, "_privacy_store") as store:
            store.return_value.pending.return_value = True
            response = await self.change(payment_mode="privacy")
        self.assertEqual(response.status_code, 409)
        self.assertEqual(self.file.read_bytes(), before)

    async def test_legacy_post_saves_without_dns_even_with_valid_credentials(self):
        await self.login()
        token_result = await self.client.post("/api/setup/cloudflare-token", json={
            "revision": (await self.view())["revision"], "api_token": "fixture-token",
        }, headers=self.headers)
        self.assertEqual(token_result.status_code, 200, token_result.text)
        response = await self.client.post("/api/setup/config", json={
            "dns_mode": "cloudflare", "public_bolt12_address": "merchant@example.com",
            "cloudflare": {"zone_name": "example.com", "zone_id": "fixture-zone"},
            "revision": token_result.json()["revision"],
        }, headers=self.headers)
        self.assertEqual(response.status_code, 200, response.text)
        cfg = config.load_config()
        self.assertEqual(cfg["cloudflare"]["api_token"], "fixture-token")
        self.assertNotIn("bip353_publications", cfg)
        self.assertNotIn("fixture-token", response.text)
        before = copy.deepcopy(cfg)
        response = await self.client.post("/api/setup/config", json={
            "delete_previous_bip353_record": True, "payment_mode": "privacy",
        }, headers=self.headers)
        self.assertEqual(response.status_code, 422)
        self.assertEqual(config.load_config(), before)


    async def test_previous_dns_removal_requires_confirmed_current_publication(self):
        config.save_config({
            "dns_mode": "cloudflare", "public_bolt12_address": "current@example.com",
            "cloudflare": {"zone_name": "example.com", "zone_id": "test", "api_token": "fixture-token"},
            "bip353_publications": [{
                "dns_name": "old.user._bitcoin-payment.example.com",
                "offer": "lno1old", "backend_id": "lnd-default", "zone_id": "test",
            }],
        })
        await self.login()
        endpoint = "/api/setup/previous-bip353-record/delete"
        action = {"address": "old@example.com", "revision": (await self.view())["revision"]}
        before = await self.client.post(endpoint, json=action, headers=self.headers)
        self.assertEqual(before.status_code, 409)

        cfg = config.load_config()
        cfg["bip353_publications"].append({
            "dns_name": "current.user._bitcoin-payment.example.com",
            "offer": "lno1current", "backend_id": "lnd-default", "zone_id": "test",
        })
        config.save_config(cfg)
        state = await self.view()
        self.assertEqual(state["previous_bip353_address"], "old@example.com")
        action["revision"] = state["revision"]
        with (patch.object(backend, "_known_offer_backend_id", return_value="lnd-default"),
              patch.object(backend, "_load_standard_txt", AsyncMock(return_value=([], "lno1other"))) as lookup,
              patch.object(backend, "_cloudflare_delete_txt_record",
                           AsyncMock(return_value={"deleted_record_ids": ["synthetic"]})) as delete):
            mismatch = await self.client.post(endpoint, json=action, headers=self.headers)
            self.assertEqual(mismatch.status_code, 409)
            delete.assert_not_awaited()
            lookup.return_value = ([], "lno1current")
            removed = await self.client.post(endpoint, json=action, headers=self.headers)
            self.assertEqual(removed.status_code, 200, removed.text)
            self.assertTrue(removed.json()["deleted"])
            self.assertEqual(delete.await_args.kwargs["expected_offers"], {"lno1old"})
            self.assertTrue(delete.await_args.kwargs["recheck"])

    async def test_setup_ui_contract_reports_field_errors_and_requires_an_address_confirmation(self):
        await self.login()
        fresh = await self.view()
        self.assertTrue(fresh["guided_defaults"])
        self.assertTrue(fresh["authenticated_setup"])
        self.assertFalse(fresh["cloudflare"]["api_token_set"])
        first = await self.change(base_domain="wallet.example.com", public_lnurl_address="tips@wallet.example.com",
                                  address_privacy={"lnurl_wildcard": True})
        self.assertEqual(first.status_code, 200, first.text)
        self.assertEqual(first.json()["domain_overrides"]["lnurl_base_url"], "https://wallet.example.com")
        self.assertEqual(first.json()["effective_addresses"]["public_lnurl_address"], "tips@wallet.example.com")

        before = self.file.read_bytes()
        denied = await self.change(base_domain="renamed.example.net", public_wss_url="wss://relay.example.net/")
        self.assertEqual(denied.json()["detail"]["code"], "setup.confirm_public_address_change")
        invalid = await self.change(base_domain="https://invalid.example.com")
        self.assertEqual(invalid.json()["detail"]["field"], "base_domain")
        self.assertEqual(self.file.read_bytes(), before)
        applied = await self.change(base_domain="renamed.example.net", confirm_public_address_change=True)
        self.assertEqual(applied.status_code, 200, applied.text)
        self.assertTrue(applied.json()["address_privacy"]["lnurl_wildcard"])
        stale = await self.change(revision=fresh["revision"], public_wss_url="wss://relay.example.net/")
        self.assertEqual(stale.json()["detail"]["code"], "setup.revision_conflict")

    async def test_individual_lnurl_settings_can_be_configured_before_any_base_domain(self):
        await self.login()
        saved = await self.change(domain_sources={"lnurl_base_domain": "custom", "lnurl_base_url": "custom"},
                                  lnurl_base_domain="receive.example.com", lnurl_base_url="https://proxy.example.net",
                                  public_lnurl_address="tips@receive.example.com")
        self.assertEqual(saved.status_code, 200, saved.text)
        self.assertIsNone(saved.json()["base_domain"])
        self.assertEqual(saved.json()["domain_sources"]["lnurl_base_url"], "custom")
        adopted = await self.change(base_domain="other.example.com")
        self.assertEqual(adopted.status_code, 200, adopted.text)
        self.assertEqual(adopted.json()["effective_domains"]["lnurl_base_url"], "https://proxy.example.net")
        self.assertEqual(adopted.json()["public_lnurl_address"], "tips@receive.example.com")

    async def test_shared_domain_consent_candidate_and_preservation(self):
        with patch.dict(backend.os.environ, {"BOLT12_PAY_SHARED_RELAY_BOUNDED": "1"}):
            config.save_config({"lnurl_base_url": "https://pay.example.com", "lnurl_base_domain": "pay.example.com",
                                backend.RELAY_PUBLIC_URL_KEY: "wss://custom.example.com/relay",
                                backend.RELAY_USE_PUBLIC_ADDRESS_KEY: False, backend.RELAY_ENABLED_KEY: False,
                                "nwc_fixture": {"paired": True}})
            await self.login()
            relay = self.enterContext(patch.object(backend.app.state, "local_nwc_relay",
                backend.LocalNwcRelay(config.load_config(), lambda: []), create=True))
            self.enterContext(patch.object(backend.app.state, "relay_control_lock", asyncio.Lock(), create=True))
            initial = await self.view()
            self.assertEqual(initial["shared_domain_candidate"], "wss://pay.example.com/relay/ws")
            self.assertFalse(initial["shared_domain_enabled"])
            self.assertFalse(initial["relay_public_verified"])
            self.assertEqual(initial["public_wss_url"], "wss://custom.example.com/relay")
            candidate = initial["shared_domain_candidate"]
            request = {"public_wss_url": candidate, "shared_domain_enabled": True, "relay_use_public_address": True}
            rejected = await self.change(**request)
            self.assertEqual(rejected.status_code, 409)
            self.assertFalse(config.load_config().get(backend.RELAY_SHARED_DOMAIN_KEY))
            self.assertEqual(config.load_config()[backend.RELAY_PUBLIC_URL_KEY], initial["public_wss_url"])
            rejected = await self.change(**{**request, "public_wss_url": "wss://wrong.example.com/relay/ws"}, confirm_shared_relay_change=True)
            self.assertEqual(rejected.status_code, 422)
            saved = await self.change(**request, confirm_shared_relay_change=True)
            self.assertEqual(saved.status_code, 200, saved.text)
            self.assertTrue(saved.json()["shared_domain_enabled"])
            self.assertFalse(saved.json()["relay_public_verified"])
            self.assertTrue(relay.shared_bridge.configured())
            self.assertFalse(relay.enabled)
            self.assertIsNone(relay.preferred_client_url)
            # Domain changes never silently adopt another relay URL.
            changed = await self.change(lnurl_base_url="https://new.example.com", confirm_public_address_change=True)
            self.assertEqual(changed.status_code, 200, changed.text)
            self.assertEqual(changed.json()["shared_domain_candidate"], "wss://new.example.com/relay/ws")
            self.assertEqual(relay.public_wss_url, candidate)
            self.assertEqual(config.load_config()["nwc_fixture"], {"paired": True})
            disabled = await self.change(shared_domain_enabled=False, confirm_shared_relay_change=True)
            self.assertEqual(disabled.status_code, 200, disabled.text)
            self.assertFalse(relay.shared_bridge.configured())
            self.assertEqual(relay.public_wss_url, candidate)
            with patch.object(backend, "_start_local_nwc_relay") as start, patch.object(backend, "sync_local_nwc_runtime", AsyncMock()):
                private = await self.change(shared_domain_enabled=False, relay_use_public_address=False,
                    activate_relay=True, confirm_shared_relay_change=True)
                self.assertEqual(private.status_code, 200, private.text)
                self.assertTrue(config.load_config()[backend.RELAY_ENABLED_KEY])
                self.assertFalse(relay.use_public_address)
                self.assertEqual(relay.public_wss_url, candidate)
                start.assert_called_once_with(relay)

    def test_setup_relay_status_projection(self):
        from unittest.mock import Mock
        relay = Mock(enabled=True, public_verified=False, use_public_address=False)
        relay.status.return_value = {"state": "ready"}
        cfg = {"dns_mode": "manual"}
        result = backend._shared_relay_fields(cfg, relay)
        self.assertEqual(result["relay_state"], "ready")
        self.assertFalse(result["relay_public_verified"])
        relay.status.return_value = {"state": "restarting"}
        self.assertEqual(backend._shared_relay_fields(cfg, relay)["relay_state"], "restarting")
        self.assertEqual(backend._shared_relay_fields(cfg, None)["relay_state"], "unavailable")

    async def test_one_click_setup_activation_and_first_setup_guard(self):
        from starlette.requests import Request
        config.initialize_backend_lifecycle(self.root / "no-default-file.json")
        with patch.dict(backend.os.environ, {"BOLT12_PAY_SHARED_RELAY_BOUNDED": "1"}),                 patch.object(backend, "load_connection_metadata", return_value=[]),                 patch.multiple(backend, NOSTR_NAME_MAP={}, LNURL_ALIAS_MAP={}):
            relay = self.enterContext(patch.object(backend.app.state, "local_nwc_relay",
                backend.LocalNwcRelay(config.load_config(), lambda: []), create=True))
            self.enterContext(patch.object(backend.app.state, "relay_control_lock", asyncio.Lock(), create=True))
            fresh = config.load_config()
            self.assertTrue(backend._shared_relay_fields(fresh, relay)["relay_first_setup"])
            self.assertEqual(fresh[config.RELAY_NOTIFICATIONS_KEY], {"mode": "disabled"})
            self.assertTrue(backend._setup_public_fields(fresh)["setup_backend_required"])
            # Password and backend are configured before the first domain save.
            config.initialize_ui_password("synthetic-wp1e1d-password")
            fresh = config.load_config()
            self.assertTrue(backend._shared_relay_fields(fresh, relay)["relay_first_setup"])
            fresh["lightning_backend"].update(active="phoenixd-fixture", phoenixd={"id":"phoenixd-fixture"})
            config.save_config(fresh)
            fresh = config.load_config()
            self.assertFalse(backend._setup_public_fields(fresh)["setup_backend_required"])
            self.assertTrue(backend._shared_relay_fields(fresh, relay)["relay_first_setup"])
            self.assertFalse(backend._shared_relay_fields({**fresh, config.RELAY_ENABLED_KEY:False}, relay)["relay_first_setup"])
            req = Request({"type":"http","scheme":"https","headers":[],"client":("127.0.0.1",1),
                           "server":("localhost",443),"path":"/api/setup/config"})
            fields = dict(revision=backend._setup_revision(fresh), base_domain="pay.example.com",
                domain_sources=dict.fromkeys(backend.setup_config.DOMAIN_FIELDS, "inherited"),
                public_wss_url="wss://pay.example.com/relay/ws", shared_domain_enabled=True,
                relay_use_public_address=True, activate_relay=True, relay_own_receipts=True,
                dns_mode="cloudflare", cloudflare={"zone_id":"fixture-id"}, cloudflare_api_token="synthetic-token")
            with patch.object(backend,"require_pay_auth"), patch.object(backend,"_require_csrf"),                     patch.object(backend,"_assert_no_pending_privacy_cleanup"),                     patch.object(backend,"_start_local_nwc_relay") as start,                     patch.object(backend,"sync_local_nwc_runtime", AsyncMock()):
                with self.assertRaises(HTTPException):
                    await backend.patch_setup_config(backend.setup_config.SetupPatch(**fields),req)
                start.assert_not_called()
                result = await backend.patch_setup_config(backend.setup_config.SetupPatch(
                    **fields, confirm_shared_relay_change=True),req)
                self.assertEqual(result.status_code,200)
                start.assert_called_once_with(relay)
                stored = config.load_config()
                self.assertTrue(stored[config.RELAY_ENABLED_KEY])
                self.assertTrue(stored[config.RELAY_OWN_RECEIPTS_KEY])
                self.assertEqual(stored["cloudflare"]["zone_name"], "example.com")
                self.assertEqual(stored["cloudflare"]["zone_id"], "fixture-id")
                self.assertEqual(stored["cloudflare"]["api_token"], "synthetic-token")
                self.assertNotIn("synthetic-token", result.body.decode())
                self.assertEqual(stored[config.RELAY_NOTIFICATIONS_KEY], {"mode":"disabled"})
                self.assertFalse(relay.public_verified)
                self.assertIsNone(relay.preferred_client_url)
