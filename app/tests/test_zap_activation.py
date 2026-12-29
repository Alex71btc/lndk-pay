"""Address-bound opt-in and its shared LNURL policy, using synthetic wallets."""

import asyncio
import copy
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException
import httpx

from backend import app as owner, config, lightning_backends, zap_notifications
from tests.test_zap_receipt_publisher import signed_zap_request


LND = lightning_backends.LND_ID
PHOENIX = "phoenixd-zap-fixture"
DOMAIN = "pay.example.invalid"
ENDPOINT = "/api/identity-config/zap"
PROFILE = owner.coincurve.PrivateKey(b"\x31" * 32).public_key_xonly.format().hex()
NEW_PROFILE = owner.coincurve.PrivateKey(b"\x32" * 32).public_key_xonly.format().hex()
SIGNER = owner.coincurve.PrivateKey(b"\x33" * 32).public_key_xonly.format().hex()
RELAYS = ["wss://relay.example.invalid/path"]


class ZapActivationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.file = root / "config.json"
        self.enterContext(patch.object(config, "CONFIG_PATH", self.file))
        self.enterContext(patch.multiple(
            owner, APP_DATA_DIR=root, CONFIG_DIR=root, CONFIG_JSON_PATH=self.file, DB_PATH=root / "wallet.db", PAY_UI_PASSWORD="",
            PAY_SESSIONS={}, NWC_SESSIONS={}, LNURL_BASE_DOMAIN="", LNURL_BASE_URL="",
            LNURL_ALIAS_MAP={}, NOSTR_NAME_MAP={"environment": PROFILE},
        ))
        config.save_config({
            "lnurl_base_domain": DOMAIN, "lnurl_base_url": f"https://{DOMAIN}",
            "nip05_domain": "profile.example.invalid", "public_lnurl_address": f"wallet@{DOMAIN}",
            "public_receiving_backend_id": PHOENIX, "address_privacy": {"lnurl_wildcard": False},
            "lightning_backend": {"active": LND, "lnd": {"enabled": True}, "phoenixd": {"id": PHOENIX}},
            "aliases": {"legacy": {"backend_id": LND, "description": "Legacy alias"},
                        "tip": {"backend_id": PHOENIX, "amount_sat": 21}, "environment": {"backend_id": LND}},
            "identity_map": {"legacy": {"nostr_pubkey": PROFILE, "relays": RELAYS,
                                        "nip05_enabled": True, "zap_enabled": False}},
        })
        self.signer = self.enterContext(patch.object(owner, "_nostr_server_pubkey_hex", return_value=SIGNER))
        self.enterContext(patch.object(owner, "_check_public_alias_invoice_rate_limit"))
        self.enterContext(patch.object(owner.nwc_history, "remember_incoming_zap"))
        self.client = await self.enterAsyncContext(httpx.AsyncClient(
            transport=httpx.ASGITransport(app=owner.app), base_url="https://setup.invalid",
        ))
        config.initialize_ui_password("synthetic-zap-password")
        login = await self.client.post("/api/auth/login", json={"password": "synthetic-zap-password"})
        self.assertEqual(login.status_code, 200, login.text)
        self.csrf = {"X-CSRF-Token": self.client.cookies["csrf_token"]}

    async def preview(self, alias):
        response = await self.client.get(ENDPOINT, params={"address": f"{alias}@{DOMAIN}"})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    async def change(self, draft, **fields):
        body = {key: draft[key] for key in ("revision", "address")}
        body.update(action="enable", confirmed=True)
        body.update(fields)
        return await self.client.post(ENDPOINT, headers=self.csrf, json=body)

    async def test_existing_lnd_identity_preserves_profile_visibility_and_wallet(self):
        old = config.load_config()
        draft = await self.preview("legacy")
        self.assertEqual(draft["wallet"], "LND")
        self.assertEqual(draft["identity"]["npub"], owner._hex_pubkey_to_npub(PROFILE))
        self.assertEqual(draft["identity"]["relays"], RELAYS)
        self.assertEqual(draft["nip05_address"], "legacy@profile.example.invalid")
        self.assertTrue((await self.client.get("/.well-known/lnurlp/legacy")).json()["allowsNostr"])
        forbidden = await self.change(draft, nostr_pubkey=NEW_PROFILE)
        self.assertEqual(forbidden.status_code, 409)
        enabled = await self.change(draft)
        self.assertEqual(enabled.status_code, 200, enabled.text)
        self.assertEqual(enabled.json()["status"], "on")
        latest = config.load_config()
        self.assertEqual(latest["identity_map"], {"legacy": {
            **old["identity_map"]["legacy"], "zap_enabled": True, "zap_managed": True,
        }})
        self.assertEqual(latest["aliases"], old["aliases"])
        self.assertEqual(latest["lightning_backend"], old["lightning_backend"])
        nip05 = (await self.client.get("/.well-known/nostr.json", params={"name": "legacy"})).json()
        self.assertEqual(nip05, {"names": {"legacy": PROFILE}, "relays": {PROFILE: RELAYS}})
        await self.assert_zap_invoice("legacy", LND, PROFILE)

    async def test_existing_profile_is_referenced_for_phoenix_without_nip05_or_duplicates(self):
        draft = await self.preview("tip")
        self.assertEqual(draft["wallet"], "Phoenixd")
        duplicate = await self.change(draft, nostr_pubkey=owner._hex_pubkey_to_npub(PROFILE))
        self.assertEqual(duplicate.json()["detail"]["code"], "zap.activation.choose_existing")
        result = await self.change(draft, identity_alias="legacy")
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(result.json()["identity"]["relays"], RELAYS)
        cfg = config.load_config()
        self.assertEqual(cfg["identity_map"]["tip"], {
            "zap_identity_alias": "legacy", "zap_enabled": True, "zap_managed": True, "nip05_enabled": False,
        })
        self.assertEqual(zap_notifications.recipient_map(cfg, owner.NOSTR_NAME_MAP)["tip"], PROFILE)
        self.assertEqual(owner._notification_relays_for_pending_zap({"identity_alias": "tip"}), RELAYS)
        self.assertEqual((await self.client.get("/.well-known/nostr.json", params={"name": "tip"})).json(), {"names": {}})
        await self.assert_zap_invoice("tip", PHOENIX, PROFILE)

    async def assert_zap_invoice(self, alias, backend_id, pubkey):
        metadata = (await self.client.get(f"/.well-known/lnurlp/{alias}")).json()
        self.assertTrue(metadata["allowsNostr"])
        self.assertEqual(metadata["nostrPubkey"], SIGNER)
        raw = json.dumps(signed_zap_request(recipient_pubkey=pubkey))
        with patch.object(owner, "_create_public_bound_invoice", AsyncMock(return_value={
            "payment_request": "fixture-invoice", "payment_hash": "ab" * 32,
        })) as create:
            result = await self.client.get(f"/api/lnurl/callback/{alias}", params={"amount": 21000, "nostr": raw})
            self.assertEqual(result.status_code, 200, result.text)
            self.assertEqual(create.await_args.args, (backend_id,))
            self.assertEqual(create.await_args.kwargs["method"], "zap")
        item, = config.load_config()["pending_zaps"].values()
        self.assertEqual((item["backend_id"], item["recipient_pubkey_hex"]), (backend_id, pubkey))
        self.assertEqual(item["expected_receipt_signer"], SIGNER)
        with patch.object(owner, "_sign_nostr_event", return_value={"pubkey": NEW_PROFILE}):
            with self.assertRaisesRegex(ValueError, "original Zap receipt signer"):
                owner._build_zap_receipt_event(item, {})

    async def test_disabled_mode_is_snapshotted_without_disabling_zap_invoice(self):
        config.save_config({**config.load_config(), zap_notifications.POLICY_KEY: {"mode": "disabled"}})
        draft = await self.preview("tip")
        result = await self.change(draft, identity_alias="legacy")
        self.assertEqual(result.status_code, 200, result.text)
        await self.assert_zap_invoice("tip", PHOENIX, PROFILE)
        item, = config.load_config()["pending_zaps"].values()
        self.assertEqual(item["notification_delivery"], {"mode": "disabled"})

    async def test_new_standard_identity_no_personal_key_and_legacy_editor_can_disable_zaps(self):
        draft = await self.preview("wallet")
        self.assertIsNone(draft["identity"])
        result = await self.change(draft, nostr_pubkey=owner._hex_pubkey_to_npub(NEW_PROFILE))
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(result.json()["wallet"], "Phoenixd")
        self.assertEqual(config.load_config()["identity_map"]["wallet"]["nostr_pubkey"], NEW_PROFILE)
        saved = await self.client.post("/api/identity-config", headers=self.csrf, json={
            "alias": "wallet", "nostr_pubkey": NEW_PROFILE, "nip05_enabled": True, "zap_enabled": False,
        })
        self.assertEqual(saved.status_code, 200, saved.text)
        metadata = (await self.client.get("/.well-known/lnurlp/wallet")).json()
        self.assertFalse(metadata["allowsNostr"])
        self.assertEqual(metadata["nostrPubkey"], "")
        result = await self.client.get("/api/lnurl/callback/wallet", params={"amount": 21000, "nostr": "fixture"})
        self.assertEqual(result.status_code, 403, result.text)
        names = (await self.client.get("/.well-known/nostr.json", params={"name": "wallet"})).json()["names"]
        self.assertEqual(names, {"wallet": NEW_PROFILE})

    async def test_signer_created_only_on_valid_zap_save_and_reused(self):
        self.signer.return_value = ""
        draft = await self.preview("tip")
        self.assertTrue(draft["new_identity"])
        self.assertFalse(draft["signer_ready"])
        before = self.file.read_bytes()

        async def initialize(*, for_zaps):
            self.assertTrue(for_zaps)
            self.signer.return_value = SIGNER
            return SIGNER

        with patch.object(owner, "_ensure_nostr_server_key_for_nwc", AsyncMock(side_effect=initialize)) as key:
            self.assertEqual((await self.change(draft, action="save", zap_enabled=True,
                nostr_pubkey="invalid")).status_code, 422)
            self.assertEqual((await self.change(draft, action="save", zap_enabled=True,
                identity_alias="legacy", confirmed=False)).status_code, 422)
            key.assert_not_called()
            self.assertEqual(self.file.read_bytes(), before)
            result = await self.change(draft, action="save", zap_enabled=True,
                                       nip05_enabled=True, identity_alias="legacy")
            self.assertEqual(result.status_code, 200, result.text)
            self.assertTrue(result.json()["signer_ready"])
            self.assertFalse(result.json()["new_identity"])
            self.assertTrue(result.json()["nip05_enabled"])
            key.assert_awaited_once()
            again = await self.change(result.json(), action="save", zap_enabled=True)
            self.assertEqual(again.status_code, 200, again.text)
            key.assert_awaited_once()
        self.assertNotIn("nostr_pubkey", config.load_config()["identity_map"]["tip"])

    async def test_automatic_signer_failure_leaves_identity_unchanged(self):
        self.signer.return_value = ""
        draft = await self.preview("tip")
        before = self.file.read_bytes()
        with patch.object(owner, "_ensure_nostr_server_key_for_nwc",
                          AsyncMock(side_effect=HTTPException(503, "locked"))):
            result = await self.change(draft, action="save", zap_enabled=True,
                                       nip05_enabled=True, identity_alias="legacy")
        self.assertEqual(result.status_code, 409)
        self.assertEqual(result.json()["detail"]["code"], "zap.activation.signer_unavailable")
        self.assertEqual(self.file.read_bytes(), before)

    async def test_zap_signer_creation_preserves_pending_receipts(self):
        self.signer.return_value = ""
        config.mutate_runtime_config(lambda cfg: cfg.update(pending_zaps={"fixture": {"published": False}}) or True)
        with patch.object(owner, "_unlock_nostr_secret_store_once", AsyncMock()), \
             patch.object(owner, "list_nwc_connections", return_value=[]), patch.object(owner, "save_secrets") as save:
            with self.assertRaises(HTTPException):
                await owner._ensure_nostr_server_key_for_nwc(for_zaps=True)
        save.assert_not_called()

    async def test_auth_csrf_privacy_and_stale_wallet_binding(self):
        draft = await self.preview("tip")
        unauthenticated = await self.client.post(ENDPOINT, json={**draft, "action": "enable", "confirmed": True})
        self.assertEqual(unauthenticated.status_code, 403)
        config.mutate_runtime_config(lambda cfg: cfg["aliases"]["tip"].update(backend_id=LND) or True)
        failed = await self.change(draft, nostr_pubkey=NEW_PROFILE)
        self.assertEqual(failed.json()["detail"]["code"], "zap.activation.conflict")
        config.mutate_runtime_config(lambda cfg: cfg.update(payment_mode="privacy") or True)
        result = await self.client.get(ENDPOINT, params={"address": f"tip@{DOMAIN}"})
        self.assertEqual(result.status_code, 409)
        self.assertEqual((await self.client.get("/.well-known/lnurlp/tip")).status_code, 404)
        self.assertNotIn("tip", config.load_config()["identity_map"])
        await self.client.post("/api/auth/logout", headers=self.csrf)
        self.assertEqual((await self.client.get(ENDPOINT, params={"address": f"tip@{DOMAIN}"})).status_code, 401)

    async def test_combined_save_publishes_referenced_identity_under_receiving_alias(self):
        before = config.load_config()
        draft = await self.preview("tip")
        self.assertFalse(draft["zap_enabled"])
        self.assertFalse(draft["nip05_enabled"])
        no_csrf = await self.client.post(ENDPOINT, json={
            "address": draft["address"], "revision": draft["revision"], "action": "save",
            "confirmed": True, "zap_enabled": True, "nip05_enabled": True, "identity_alias": "legacy",
        })
        self.assertEqual(no_csrf.status_code, 403)
        with patch.object(owner, "save_config", wraps=owner.save_config) as save:
            result = await self.change(draft, action="save", zap_enabled=True, nip05_enabled=True, identity_alias="legacy")
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(save.call_count, 1)
        state = result.json()
        self.assertTrue(state["zap_enabled"] and state["nip05_enabled"])
        self.assertEqual(state["nip05_address"], "tip@profile.example.invalid")
        self.assertNotIn("nip05_verified", state)
        for alias in ("tip", "legacy"):
            public = await self.client.get("/.well-known/nostr.json", params={"name": alias})
            self.assertEqual(public.json(), {"names": {alias: PROFILE}, "relays": {PROFILE: RELAYS}})
        after = config.load_config()
        self.assertEqual(after["identity_map"]["legacy"], before["identity_map"]["legacy"])
        self.assertEqual(after["aliases"], before["aliases"])
        self.assertEqual(after["lightning_backend"], before["lightning_backend"])
        self.assertNotIn("nostr_pubkey", after["identity_map"]["tip"])

        result = await self.change(state, action="save", nip05_enabled=False)
        self.assertEqual(result.status_code, 200, result.text)
        self.assertTrue(result.json()["zap_enabled"])
        public = await self.client.get("/.well-known/nostr.json", params={"name": "tip"})
        self.assertEqual(public.json(), {"names": {}})
        await self.assert_zap_invoice("tip", PHOENIX, PROFILE)

    async def test_nip05_does_not_require_signer_or_enable_zaps(self):
        self.signer.return_value = ""
        draft = await self.preview("tip")
        before = self.file.read_bytes()
        original = config.load_config()

        # Missing signer no longer implies failure: WP1e.1d initializes it
        # on explicit Zap activation. Simulate an actual unavailable store
        # rather than depending on real key files or previous tests.
        with patch.object(owner, "_ensure_nostr_server_key_for_nwc",
                          AsyncMock(side_effect=HTTPException(503, "locked"))) as bootstrap:
            failed = await self.change(draft, action="save", zap_enabled=True,
                                       nip05_enabled=True, nostr_pubkey=NEW_PROFILE)
            self.assertEqual(failed.status_code, 409)
            self.assertEqual(failed.json()["detail"]["code"], "zap.activation.signer_unavailable")
            bootstrap.assert_awaited_once_with(for_zaps=True)
            self.assertEqual(self.file.read_bytes(), before)

            bootstrap.reset_mock()
            result = await self.change(draft, action="save", nip05_enabled=True, nostr_pubkey=NEW_PROFILE)
            self.assertEqual(result.status_code, 200, result.text)
            self.assertFalse(result.json()["zap_enabled"])
            self.assertFalse(result.json()["signer_ready"])
            self.assertTrue(result.json()["nip05_enabled"])
            bootstrap.assert_not_awaited()
            identity = config.load_config()["identity_map"]["tip"]
            self.assertIs(identity["zap_managed"], True)
            self.assertIs(identity["zap_enabled"], False)
            self.assertIs(identity["nip05_enabled"], True)
            self.assertEqual(identity["nostr_pubkey"], NEW_PROFILE)
            names = (await self.client.get("/.well-known/nostr.json", params={"name": "tip"})).json()["names"]
            self.assertEqual(names, {"tip": NEW_PROFILE})
            metadata = (await self.client.get("/.well-known/lnurlp/tip")).json()
            self.assertFalse(metadata["allowsNostr"])
            # Even a signer later becoming available for another feature
            # must not turn a NIP-05-only alias into a Zap recipient.
            self.signer.return_value = SIGNER
            metadata = (await self.client.get("/.well-known/lnurlp/tip")).json()
            self.assertFalse(metadata["allowsNostr"])
            self.signer.return_value = ""

            async def initialize(*, for_zaps):
                self.assertTrue(for_zaps)
                self.signer.return_value = SIGNER
                return SIGNER

            # Explicitly enabling Zaps later bootstraps the signer once and
            # preserves the NIP-05 identity. Disabling Zaps preserves both.
            bootstrap.side_effect = initialize
            result = await self.change(result.json(), action="save", zap_enabled=True)
            self.assertEqual(result.status_code, 200, result.text)
            self.assertTrue(result.json()["signer_ready"])
            self.assertTrue(result.json()["zap_enabled"])
            self.assertTrue(result.json()["nip05_enabled"])
            bootstrap.assert_awaited_once_with(for_zaps=True)
            metadata = (await self.client.get("/.well-known/lnurlp/tip")).json()
            self.assertTrue(metadata["allowsNostr"])
            result = await self.change(result.json(), action="save", zap_enabled=False)
            self.assertEqual(result.status_code, 200, result.text)
            self.assertFalse(result.json()["zap_enabled"])
            self.assertTrue(result.json()["signer_ready"])
            self.assertTrue(result.json()["nip05_enabled"])
            bootstrap.assert_awaited_once_with(for_zaps=True)
            metadata = (await self.client.get("/.well-known/lnurlp/tip")).json()
            self.assertFalse(metadata["allowsNostr"])
            names = (await self.client.get("/.well-known/nostr.json", params={"name": "tip"})).json()["names"]
            self.assertEqual(names, {"tip": NEW_PROFILE})
        after = config.load_config()
        self.assertEqual(after["identity_map"]["tip"], identity)
        self.assertEqual({k: v for k, v in after["identity_map"].items() if k != "tip"},
                         original["identity_map"])
        for key in ("aliases", "lightning_backend", "public_receiving_backend_id"):
            self.assertEqual(after[key], original[key])

    async def test_legacy_requires_configured_recipient_and_enabled_zaps(self):
        entries = (await self.client.get("/api/alias")).json()["items"]
        states = {item["name"]: item["zap_status"] for item in entries}
        self.assertEqual(states, {"tip": "off", "legacy": "off", "environment": "legacy"})
        config.mutate_runtime_config(lambda cfg: cfg["identity_map"].update(tip={"relays": RELAYS}) or True)
        self.assertEqual((await self.preview("tip"))["status"], "off")
        self.assertTrue((await self.preview("legacy"))["nip05_enabled"])

    async def test_nip05_save_keeps_existing_environment_zaps_in_legacy_mode(self):
        draft = await self.preview("environment")
        result = await self.change(draft, action="save", nip05_enabled=True)
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(result.json()["status"], "legacy")
        stored = config.load_config()["identity_map"]["environment"]
        self.assertNotIn("zap_managed", stored)
        self.assertNotIn("nostr_pubkey", stored)
        public = await self.client.get("/.well-known/nostr.json", params={"name": "environment"})
        self.assertEqual(public.json()["names"], {"environment": PROFILE})

    async def test_nip05_stale_or_missing_domain_leaves_configuration_untouched(self):
        draft = await self.preview("tip")
        config.mutate_runtime_config(lambda cfg: cfg.update(nip05_domain="") or True)
        before = self.file.read_bytes()
        stale = await self.change(draft, action="save", nip05_enabled=True, identity_alias="legacy")
        self.assertEqual(stale.json()["detail"]["code"], "zap.activation.conflict")
        current = await self.preview("tip")
        result = await self.change(current, action="save", nip05_enabled=True, identity_alias="legacy")
        self.assertEqual(result.json()["detail"]["code"], "zap.activation.nip05_domain_required")
        self.assertEqual(self.file.read_bytes(), before)

    async def test_external_relay_only_edit_preserves_legacy_and_shared_identity(self):
        # The alias uses a shared profile, whose settings must not be copied.
        created = await self.change(await self.preview("tip"), identity_alias="legacy",
                                    nip05_enabled=True)
        self.assertEqual(created.status_code, 200, created.text)
        config.mutate_runtime_config(lambda cfg: cfg.update(
            pending_zaps={"fixture": {"published": False}},
            **{zap_notifications.POLICY_KEY: {"mode": "disabled"}},
        ) or True)
        before = config.load_config()
        draft = await self.preview("tip")
        self.assertTrue(draft["identity"]["relays_editable"])
        self.assertFalse(draft["identity"]["relays_inherited"])
        relays = ["wss://new.example.invalid/path", "ws://private.example.invalid:8080"]
        result = await self.change(draft, action="save", relays=[*relays, relays[0]])
        self.assertEqual(result.status_code, 200, result.text)
        before["identity_map"]["legacy"]["relays"] = relays
        self.assertEqual(config.load_config(), before)
        self.assertEqual(result.json()["identity"]["relays"], relays)
        self.assertEqual(result.json()["identity"]["npub"], draft["identity"]["npub"])
        self.assertEqual((await self.preview("legacy"))["identity"]["relays"], relays)
        for alias in ("tip", "legacy"):
            public = await self.client.get("/.well-known/nostr.json", params={"name": alias})
            self.assertEqual(public.json(), {"names": {alias: PROFILE}, "relays": {PROFILE: relays}})
            self.assertEqual(owner._notification_relays_for_pending_zap({"identity_alias": alias}), relays)
        self.assertEqual((await self.change(draft, action="save", relays=RELAYS)).status_code, 409)

        with patch.object(owner, "_effective_default_nostr_relays", return_value=RELAYS):
            reset = await self.change(result.json(), action="save", relays=[])
            self.assertEqual(reset.status_code, 200, reset.text)
            self.assertTrue(reset.json()["identity"]["relays_inherited"])
            self.assertEqual(reset.json()["identity"]["relays"], RELAYS)
        before["identity_map"]["legacy"]["relays"] = []
        self.assertEqual(config.load_config(), before)

    async def test_invalid_external_relays_and_legacy_env_edits_fail_closed(self):
        draft = await self.preview("legacy")
        before = self.file.read_bytes()
        for relays in (["https://example.invalid"], ["wss://"], ["wss://user:pass@example.invalid"],
                       ["wss://example.invalid#fragment"], ["ws://example.invalid:99999"],
                       ["wss://example.invalid/path\nws://other.invalid"], ["wss://example.invalid/ " + "x"],
                       ["wss://example.invalid/" + "x" * 256], ["wss://example.invalid"] * 21, [123]):
            with self.subTest(relays=relays):
                self.assertEqual((await self.change(draft, action="save", relays=relays)).status_code, 422)
                self.assertEqual(self.file.read_bytes(), before)
        no_csrf = await self.client.post(ENDPOINT, json={
            "address": draft["address"], "revision": draft["revision"], "action": "save",
            "confirmed": True, "relays": RELAYS,
        })
        self.assertEqual(no_csrf.status_code, 403)
        self.assertEqual((await self.change(draft, action="save", relays=RELAYS, confirmed=False)).status_code, 422)
        self.assertEqual((await self.change(draft, action="initialize_signer", relays=RELAYS)).status_code, 422)
        for alias in ("tip", "environment"):
            candidate = await self.preview(alias)
            self.assertFalse((candidate["identity"] or {}).get("relays_editable", False))
            self.assertEqual((await self.change(candidate, action="save", relays=RELAYS)).status_code, 409)
        self.assertEqual(self.file.read_bytes(), before)

    async def test_combined_relay_and_option_save_does_not_replace_profile(self):
        draft = await self.preview("legacy")
        before = config.load_config()
        relays = ["wss://new.example.invalid"]
        result = await self.change(draft, action="save", relays=relays, nip05_enabled=False)
        self.assertEqual(result.status_code, 200, result.text)
        before["identity_map"]["legacy"].update(relays=relays, nip05_enabled=False)
        self.assertEqual(config.load_config(), before)
        self.assertFalse(result.json()["zap_enabled"])
        self.assertFalse(result.json()["nip05_enabled"])

    async def test_remove_direct_legacy_no_fallback_and_reassociate(self):
        before = config.load_config()
        draft = await self.preview("legacy")
        self.assertTrue(draft["removal"]["allowed"])
        with patch.object(owner, "_ensure_nostr_server_key_for_nwc", AsyncMock()) as signer:
            result = await self.change(draft, action="remove")
            signer.assert_not_awaited()
        self.assertEqual(result.status_code, 200, result.text)
        state = result.json()
        self.assertIsNone(state["identity"])
        self.assertFalse(state["zap_enabled"] or state["nip05_enabled"] or state["removal"]["present"])
        expected = copy.deepcopy(before)
        expected["identity_map"]["legacy"] = owner._REMOVED_IDENTITY
        self.assertEqual(config.load_config(), expected)
        self.assertFalse((await self.client.get("/.well-known/lnurlp/legacy")).json()["allowsNostr"])
        self.assertFalse((await self.client.get("/.well-known/nostr.json", params={"name": "legacy"})).json()["names"])
        with patch.object(owner, "_create_public_bound_invoice", AsyncMock(return_value={
            "payment_request": "fixture-invoice", "payment_hash": "ab" * 32,
        })) as create:
            zap = await self.client.get("/api/lnurl/callback/legacy", params={"amount": 21000, "nostr": "fixture"})
            self.assertEqual(zap.status_code, 403)
            create.assert_not_awaited()
            normal = await self.client.get("/api/lnurl/callback/legacy", params={"amount": 21000})
            self.assertEqual(normal.status_code, 200, normal.text)
            self.assertEqual(create.await_args.args, (LND,))
            self.assertEqual(create.await_args.kwargs["method"], "lightning_address")
        self.assertEqual((await self.change(state, action="remove")).status_code, 409)
        fresh = await self.preview("legacy")
        reassociated = await self.change(fresh, action="save", nip05_enabled=True, nostr_pubkey=NEW_PROFILE)
        self.assertEqual(reassociated.status_code, 200, reassociated.text)
        self.assertTrue(reassociated.json()["nip05_enabled"])
        self.assertFalse(reassociated.json()["zap_enabled"])
        self.assertTrue(reassociated.json()["identity"]["relays_inherited"])

    async def test_remove_reference_preserves_source_even_last_reference_and_shared_block(self):
        result = await self.change(await self.preview("tip"), action="save", identity_alias="legacy",
                                   nip05_enabled=True, zap_enabled=True)
        self.assertEqual(result.status_code, 200, result.text)
        before = config.load_config()
        source = await self.preview("legacy")
        self.assertEqual(source["removal"]["reason"], "remove_shared")
        self.assertEqual(source["removal"]["dependents"], 1)
        self.assertEqual(source["removal"]["references"], [f"tip@{DOMAIN}"])
        self.assertEqual((await self.change(source, action="remove")).status_code, 409)
        self.assertEqual(config.load_config(), before)
        draft = await self.preview("tip")
        self.assertEqual(draft["removal"]["scope"], "reference")
        result = await self.change(draft, action="remove")
        self.assertEqual(result.status_code, 200, result.text)
        before["identity_map"]["tip"] = owner._REMOVED_IDENTITY
        self.assertEqual(config.load_config(), before)
        self.assertEqual((await self.preview("legacy"))["identity"]["relays"], RELAYS)
        self.assertEqual((await self.preview("legacy"))["removal"]["allowed"], True)
        self.assertFalse((await self.client.get("/.well-known/lnurlp/tip")).json()["allowsNostr"])

    async def test_remove_external_and_shadowed_fallback_but_detach_external_reference(self):
        draft = await self.preview("environment")
        self.assertEqual(draft["removal"]["reason"], "remove_external")
        self.assertEqual((await self.change(draft, action="remove")).status_code, 409)
        result = await self.change(await self.preview("tip"), identity_alias="environment")
        self.assertEqual(result.status_code, 200, result.text)
        result = await self.change(await self.preview("tip"), action="remove")
        self.assertEqual(result.status_code, 200, result.text)
        config.mutate_runtime_config(lambda cfg: cfg.update(nostr={"name_map": {"legacy": NEW_PROFILE}}) or True)
        before = self.file.read_bytes()
        draft = await self.preview("legacy")
        self.assertEqual(draft["removal"]["reason"], "remove_external")
        self.assertEqual((await self.change(draft, action="remove")).status_code, 409)
        self.assertEqual(self.file.read_bytes(), before)

    async def test_remove_queue_blocks_pending_and_preserves_terminal_and_unrelated_jobs(self):
        self.signer.return_value = ""
        for job in (
            {"identity_alias": "legacy", "published": False},
            {"identity_alias": "legacy", "receipt_published": True, "dm_event": {"id": "fixture"}},
            {"identifier": f"legacy@{DOMAIN}", "processing_finished": True, "terminal_reason": "invoice expired unpaid"},
            {"published": False},
        ):
            config.mutate_runtime_config(lambda cfg: cfg.update(pending_zaps={"fixture": job}) or True)
            before = self.file.read_bytes()
            draft = await self.preview("legacy")
            self.assertEqual(draft["removal"]["reason"], "remove_pending")
            self.assertEqual((await self.change(draft, action="remove")).status_code, 409)
            self.assertEqual(self.file.read_bytes(), before)
        jobs = {"terminal": {"identity_alias": "legacy", "published": True, "receipt_event": {"id": "receipt"},
                             "dm_event": {"id": "dm"}, "dm_local_staged": True},
                "other": {"identity_alias": "tip", "recipient_pubkey_hex": PROFILE, "published": False}}
        config.mutate_runtime_config(lambda cfg: cfg.update(pending_zaps=jobs) or True)
        result = await self.change(await self.preview("legacy"), action="remove")
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(config.load_config()["pending_zaps"], jobs)

    async def test_remove_rechecks_queue_and_inflight_admission(self):
        result = await self.change(await self.preview("legacy"))
        self.assertEqual(result.status_code, 200, result.text)
        draft = await self.preview("legacy")
        entered, release = asyncio.Event(), asyncio.Event()

        async def create(*args, **kwargs):
            entered.set()
            await release.wait()
            return {"payment_request": "fixture-invoice", "payment_hash": "ac" * 32}

        with patch.object(owner, "_create_public_bound_invoice", side_effect=create):
            payment = asyncio.create_task(self.client.get("/api/lnurl/callback/legacy", params={
                "amount": 21000, "nostr": json.dumps(signed_zap_request(recipient_pubkey=PROFILE))}))
            try:
                await asyncio.wait_for(entered.wait(), 3)
                refused = await self.change(draft, action="remove")
                self.assertEqual(refused.status_code, 409, refused.text)
                self.assertEqual(refused.json()["detail"]["code"], "zap.activation.remove_pending")
            finally:
                release.set()
                response = await payment
            self.assertEqual(response.status_code, 200, response.text)
        refused = await self.change(draft, action="remove")
        self.assertEqual(refused.json()["detail"]["code"], "zap.activation.remove_pending")
        self.assertIn("nostr_pubkey", config.load_config()["identity_map"]["legacy"])

    async def test_remove_revision_auth_and_extra_fields_atomic_failure(self):
        draft = await self.preview("legacy")
        body = {key: draft[key] for key in ("address", "revision")}
        body.update(action="remove", confirmed=True)
        before = self.file.read_bytes()
        self.assertEqual((await self.client.post(ENDPOINT, json=body)).status_code, 403)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=owner.app),
                                     base_url="https://setup.invalid") as anonymous:
            self.assertEqual((await anonymous.post(ENDPOINT, json=body)).status_code, 401)
        self.assertEqual((await self.change(draft, action="remove", confirmed=False)).status_code, 422)
        self.assertEqual((await self.change(draft, action="remove", zap_enabled=None)).status_code, 422)
        with patch.object(config, "_atomic_write_config", side_effect=OSError("test")):
            self.assertEqual((await self.change(draft, action="remove")).status_code, 503)
        self.assertEqual(self.file.read_bytes(), before)
        config.mutate_runtime_config(lambda cfg: cfg["identity_map"].update(tip={
            "zap_identity_alias": "legacy", "zap_enabled": False}) or True)
        self.assertEqual((await self.change(draft, action="remove")).json()["detail"]["code"], "zap.activation.conflict")
        self.assertEqual((await self.preview("legacy"))["removal"]["reason"], "remove_shared")

    async def test_remove_never_overwrites_worker_updates_and_reports_refresh_failure(self):
        from types import SimpleNamespace
        cfg = config.load_config()
        cfg.update({config.RELAY_ENABLED_KEY: True, config.RELAY_NOTIFICATIONS_KEY: {"mode": "both", "epoch": "43" * 32},
                    "pending_zaps": {"fixture": {"identity_alias": "tip", "published": False}},
                    "local_nwc_relay_client_url": "wss://private.example"})
        config.save_config(cfg)
        draft = await self.preview("legacy")
        config.mutate_runtime_config(lambda cfg: cfg["pending_zaps"]["fixture"].update(published=True) or True)
        before = config.load_config()
        relay = SimpleNamespace(enabled=True, refresh_access=AsyncMock(return_value=False))
        with patch.object(owner.app.state, "local_nwc_relay", relay, create=True):
            result = await self.change(draft, action="remove")
        self.assertEqual(result.status_code, 503, result.text)
        self.assertEqual(result.json()["detail"], {"code": "zap.activation.remove_refresh_failed", "committed": True})
        relay.refresh_access.assert_awaited_once()
        before["identity_map"]["legacy"] = owner._REMOVED_IDENTITY
        self.assertEqual(config.load_config(), before)
        self.assertFalse((await self.preview("legacy"))["removal"]["present"])

    async def test_remove_malformed_unknown_and_duplicate_aggregate(self):
        before = config.load_config()
        config.mutate_runtime_config(lambda cfg: cfg["identity_map"]["legacy"].update(extra="retain") or True)
        self.assertEqual((await self.preview("legacy"))["removal"]["reason"], "remove_ambiguous")
        config.save_config(before)
        config.mutate_runtime_config(lambda cfg: cfg["identity_map"].update(tip={
            "nostr_pubkey": PROFILE, "nip05_enabled": True, "relays": ["wss://another.example"]}) or True)
        self.assertTrue((await self.preview("legacy"))["removal"]["allowed"])
        self.assertEqual((await self.preview("tip"))["removal"]["reason"], "remove_ambiguous")


class RemoveIdentityTransactionTests(unittest.IsolatedAsyncioTestCase):
    """Exercise the actual transaction without relying on ASGI test transport."""
    async def asyncSetUp(self):
        from backend import nwc
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.file = root / "config.json"
        self.nwc_file = root / "nwc-connections.fixture"
        self.history_file = root / "wallet.db"
        self.enterContext(patch.object(config, "CONFIG_PATH", self.file))
        self.enterContext(patch.object(nwc, "NWC_CONNECTIONS_PATH", self.nwc_file))
        self.enterContext(patch.multiple(owner, APP_DATA_DIR=root, CONFIG_DIR=root, CONFIG_JSON_PATH=self.file,
                                         DB_PATH=self.history_file, LNURL_BASE_DOMAIN="", LNURL_BASE_URL="",
                                         LNURL_ALIAS_MAP={}, NOSTR_NAME_MAP={}, _ZAP_QUEUE_IN_FLIGHT=0))
        self.enterContext(patch.object(owner, "_nostr_server_pubkey_hex", return_value=SIGNER))
        # Deliberately opaque sentinel contents: removal must not access these
        # storage paths at all, even if they contain unrelated data.
        self.nwc_file.write_bytes(b"synthetic NWC identity URI permissions budget")
        self.history_file.write_bytes(b"synthetic payment history")
        config.save_config({
            "lnurl_base_domain": DOMAIN, "lnurl_base_url": f"https://{DOMAIN}",
            "nip05_domain": "profile.example.invalid", "public_lnurl_address": f"wallet@{DOMAIN}",
            "public_receiving_backend_id": PHOENIX, "address_privacy": {"lnurl_wildcard": False},
            "lightning_backend": {"active": LND, "lnd": {"enabled": True}, "phoenixd": {"id": PHOENIX}},
            "aliases": {"legacy": {"backend_id": LND, "description": "Fixture", "last_offer": "lno1fixture"},
                        "tip": {"backend_id": PHOENIX}, "other": {"backend_id": LND}},
            "identity_map": {
                "legacy": {"nostr_pubkey": PROFILE, "relays": RELAYS, "nip05_enabled": True, "zap_enabled": True},
                "tip": {"zap_identity_alias": "legacy", "zap_managed": True, "zap_enabled": True,
                        "nip05_enabled": True, "nip05_use_zap_identity": True},
                "other": {"nostr_pubkey": NEW_PROFILE, "relays": ["wss://other.invalid"], "zap_managed": True,
                          "zap_enabled": True, "nip05_enabled": True},
            },
        })

    def test_manager_identity_status_independent_and_read_only(self):
        cfg = config.load_config()
        original = self.file.read_bytes()
        cfg["identity_map"]["tip"]["zap_enabled"] = False
        self.assertEqual(owner._manager_identity_status(cfg, "tip", ""), {
            "nostr_published": False, "associated": True, "nip05_configured": True, "zap": "off"})
        cfg["identity_map"]["tip"]["zap_enabled"] = True
        cfg["identity_map"]["tip"]["nip05_enabled"] = False
        self.assertEqual(owner._manager_identity_status(cfg, "tip", SIGNER), {
            "nostr_published": False, "associated": True, "nip05_configured": False, "zap": "on"})
        self.assertEqual(owner._manager_identity_status(cfg, "tip", "")["zap"], "waiting")
        self.assertEqual(owner._manager_identity_status(cfg, "unknown", SIGNER), {
            "nostr_published": False, "associated": False, "nip05_configured": False, "zap": "off"})
        self.assertEqual(self.file.read_bytes(), original)

    def payload(self, alias):
        return owner.ZapActivation(action="remove", confirmed=True, address=f"{alias}@{DOMAIN}",
                                   revision=owner._setup_revision(config.load_config()))

    async def refused(self, payload, expected):
        before = self.file.read_bytes()
        with self.assertRaises(HTTPException) as error:
            await owner._remove_zap_identity(payload)
        self.assertEqual(error.exception.detail["code"], "zap.activation." + expected)
        self.assertEqual(self.file.read_bytes(), before)

    async def test_one_save_signer_and_nip05_only_without_signer(self):
        from starlette.requests import Request
        request = Request({"type":"http","headers":[],"client":("127.0.0.1",1)})
        before = config.load_config()
        public = owner.coincurve.PrivateKey(b"\x34" * 32).public_key_xonly.format().hex()
        def payload(**options):
            return owner.ZapActivation(action="save", confirmed=True, address=f"wallet@{DOMAIN}",
                                       revision=owner._setup_revision(config.load_config()), **options)
        with (patch.object(owner, "require_pay_auth"), patch.object(owner, "_require_csrf"),
              patch.object(owner, "_assert_no_pending_privacy_cleanup"),
              patch.object(owner, "_refresh_nostr_identity_access", AsyncMock()),
              patch.object(owner, "_nostr_server_pubkey_hex", return_value="") as signer,
              patch.object(owner, "_ensure_nostr_server_key_for_nwc", AsyncMock()) as create):
            create.side_effect = HTTPException(503, "locked")
            original = self.file.read_bytes()
            # Same initial request as the release test: both features requested
            # and signer unavailable. No association may be written on failure.
            with self.assertRaises(HTTPException) as error:
                await owner.set_zap_activation(payload(nip05_enabled=True, zap_enabled=True,
                                                       nostr_pubkey=public), request)
            self.assertEqual(error.exception.status_code, 409)
            self.assertEqual(error.exception.detail["code"], "zap.activation.signer_unavailable")
            create.assert_awaited_once_with(for_zaps=True)
            self.assertEqual(self.file.read_bytes(), original)
            create.reset_mock()
            # Omission of zap_enabled must disable legacy fallback on a new
            # NIP-05-only association even while signer bootstrap is unavailable.
            result = await owner.set_zap_activation(payload(nip05_enabled=True, nostr_pubkey=public), request)
            self.assertEqual(result.status_code, 200)
            create.assert_not_awaited()
            state = json.loads(result.body)
            self.assertFalse(state["signer_ready"])
            self.assertFalse(state["zap_enabled"])
            self.assertTrue(state["nip05_enabled"])
            stored = config.load_config()["identity_map"]["wallet"]
            self.assertIs(stored["zap_managed"], True)
            self.assertIs(stored["zap_enabled"], False)
            self.assertEqual(stored["nostr_pubkey"], public)
            # Explicit false also must not invoke signer provisioning.
            result = await owner.set_zap_activation(payload(nip05_enabled=True, zap_enabled=False), request)
            self.assertEqual(result.status_code, 200)
            create.assert_not_awaited()
            saved = self.file.read_bytes()
            create.side_effect = HTTPException(503, "locked")
            with self.assertRaises(HTTPException) as error:
                await owner.set_zap_activation(payload(zap_enabled=True), request)
            self.assertEqual(error.exception.detail["code"], "zap.activation.signer_unavailable")
            self.assertEqual(self.file.read_bytes(), saved)
            async def generate(*, for_zaps):
                self.assertTrue(for_zaps)
                signer.return_value = SIGNER
                return SIGNER
            create.reset_mock()
            create.side_effect = generate
            result = await owner.set_zap_activation(payload(zap_enabled=True), request)
            self.assertTrue(json.loads(result.body)["signer_ready"])
            await owner.set_zap_activation(payload(zap_enabled=True), request)
            create.assert_awaited_once()
        after = config.load_config()
        for key in ("aliases", "lightning_backend", "public_receiving_backend_id"):
            self.assertEqual(after[key], before[key])
        self.assertEqual({k:v for k,v in after["identity_map"].items() if k != "wallet"}, before["identity_map"])
        self.assertEqual(self.nwc_file.read_bytes(), b"synthetic NWC identity URI permissions budget")
        self.assertEqual(self.history_file.read_bytes(), b"synthetic payment history")

    def test_abandoned_alias_domains_are_ignored_and_not_accepted_by_api(self):
        from pydantic import ValidationError
        original = config.load_config()
        public = owner._nostr_well_known_data(original)
        # Simulate the unreleased WP1d.1a test-only field: even malformed values
        # must not influence the global domain or alter public identity data.
        cfg = copy.deepcopy(original)
        cfg["identity_map"]["tip"]["nip05_domain_override"] = "unused.example.net"
        cfg["identity_map"]["legacy"]["nip05_domain_override"] = {"invalid": True}
        for alias, wallet in (("legacy", LND), ("tip", PHOENIX), ("other", LND)):
            state = json.loads(owner._zap_activation_view(cfg, (f"{alias}@{DOMAIN}", alias, wallet)).body)
            self.assertEqual(state["nip05_address"], f"{alias}@profile.example.invalid")
            self.assertNotIn("nip05_domain_override", state)
            self.assertNotIn("nip05_domain_editable", state)
        self.assertEqual(owner._nostr_well_known_data(cfg), public)
        self.assertEqual(owner._setup_nip05_associations(cfg), owner._setup_nip05_associations(original))
        self.assertNotIn("nip05_domain_override", owner._IDENTITY_FIELDS)
        with self.assertRaises(ValidationError):
            owner.ZapActivation(action="save", confirmed=True, address=f"tip@{DOMAIN}",
                revision=owner._setup_revision(cfg), nip05_domain_override="unused.example.net")
        # No production cleanup or relaxation of WP1c's unknown-field guard.
        self.assertEqual(owner._zap_removal_state(cfg, "tip")["reason"], "remove_ambiguous")
        self.assertEqual(config.load_config(), original)

    async def test_nip05_enable_uses_only_global_domain(self):
        from starlette.requests import Request
        config.initialize_ui_password("synthetic-domain-password")
        config.mutate_runtime_config(lambda cfg: cfg.update(
            nip05_domain="", setup_domains={"base_domain": DOMAIN,
                "sources": {"nip05_domain": "inherited"}}) or True)
        with patch.multiple(owner, PAY_UI_PASSWORD="", PAY_SESSIONS={}):
            token = owner._create_pay_session(owner._get_effective_ui_password_hash())
            cookie = (b"cookie", f"{owner.PAY_UI_COOKIE_NAME}={token}; csrf_token=fixture".encode())
            request = Request({"type": "http", "headers": [cookie, (b"x-csrf-token", b"fixture")]})
            def payload():
                return owner.ZapActivation(action="save", confirmed=True, address=f"wallet@{DOMAIN}",
                    revision=owner._setup_revision(config.load_config()), nip05_enabled=True, identity_alias="other")
            # A deliberately empty custom global value is not inherited.
            config.mutate_runtime_config(lambda cfg: cfg["setup_domains"]["sources"].update(nip05_domain="custom") or True)
            before = config.load_config()
            with self.assertRaises(HTTPException) as error:
                await owner.set_zap_activation(payload(), request)
            self.assertEqual(error.exception.detail["code"], "zap.activation.nip05_domain_required")
            self.assertEqual(config.load_config(), before)
            config.mutate_runtime_config(lambda cfg: cfg["setup_domains"]["sources"].update(nip05_domain="inherited") or True)
            with patch.object(owner, "_refresh_nostr_identity_access", AsyncMock()):
                result = await owner.set_zap_activation(payload(), request)
            state = json.loads(result.body)
            self.assertEqual(state["nip05_address"], f"wallet@{DOMAIN}")
            self.assertTrue(state["nip05_enabled"])
            self.assertFalse(state["zap_enabled"])
            self.assertNotIn("nip05_domain_override", config.load_config()["identity_map"]["wallet"])

    def test_global_nip05_change_from_empty_requires_confirmation_for_enabled_names(self):
        before = config.load_config()
        before["nip05_domain"] = ""
        before["identity_map"]["other"]["nip05_enabled"] = False
        config.save_config(before)
        previous = config.load_config()
        edits = {"domain_sources": {"nip05_domain": "custom"}, "nip05_domain": "nostr.example.net"}
        with self.assertRaises(HTTPException) as error:
            owner._apply_setup_changes(copy.deepcopy(previous), edits, previous)
        self.assertEqual(error.exception.detail["code"], "setup.confirm_public_address_change")
        candidate = copy.deepcopy(previous)
        owner._apply_setup_changes(candidate, {**edits, "confirm_public_address_change": True}, previous)
        expected = [{"alias": alias, "domain": "nostr.example.net", "enabled": enabled}
                    for alias, enabled in (("legacy", True), ("other", False), ("tip", True))]
        self.assertEqual(owner._setup_public_fields(candidate)["nip05_associations"], expected)
        self.assertNotIn("nip05_associations", owner._setup_public_fields(candidate, authenticated=False))
        self.assertEqual(candidate["identity_map"], previous["identity_map"])
        self.assertEqual(owner._nostr_well_known_data(candidate), owner._nostr_well_known_data(previous))
        self.assertEqual(config.load_config(), previous)

    def test_domain_inheritance_and_cloudflare_zone_are_independent(self):
        fresh = copy.deepcopy(config.DEFAULT_CONFIG)
        fresh_before = copy.deepcopy(fresh)
        owner._apply_setup_changes(fresh, {"base_domain": DOMAIN}, fresh_before)
        self.assertEqual(fresh["cloudflare"]["zone_name"], "")
        self.assertEqual(fresh["setup_domains"]["sources"]["cloudflare_zone_name"], "inherited")
        before = config.load_config()
        before["setup_domains"] = {"base_domain": DOMAIN,
            "sources": {key: "inherited" for key in owner.setup_config.DOMAIN_FIELDS}}
        before["bip353_base_domain"] = DOMAIN
        before["public_bolt12_address"] = f"bolt12@{DOMAIN}"
        before["nip05_domain"] = DOMAIN
        before["dns_mode"] = "cloudflare"
        before["cloudflare"] = {"zone_name": "example.invalid", "zone_id": "id-fixture", "api_token": "fixture",
                                "enabled": True}
        config.save_config(before)
        cfg = copy.deepcopy(config.load_config())
        previous = copy.deepcopy(cfg)
        with self.assertRaises(HTTPException) as error:
            owner._apply_setup_changes(cfg, {"base_domain": "new.example.invalid"}, previous)
        self.assertEqual(error.exception.status_code, 409)
        cfg = copy.deepcopy(previous)
        owner._apply_setup_changes(cfg, {"base_domain": "new.example.invalid", "confirm_public_address_change": True,
                                         "domain_sources": {"cloudflare_zone_name": "inherited"}}, previous)
        for key in ("cloudflare", "aliases", "identity_map", "lightning_backend"):
            self.assertEqual(cfg[key], previous[key])
        self.assertEqual({item["domain"] for item in owner._setup_nip05_associations(cfg)}, {"new.example.invalid"})
        self.assertEqual(owner._setup_domain_values(cfg)["bip353_base_domain"], "new.example.invalid")
        self.assertEqual(owner._setup_domain_values(cfg)["lnurl_base_url"], "https://new.example.invalid")
        self.assertEqual(owner._nostr_well_known_data(cfg), owner._nostr_well_known_data(previous))
        custom = copy.deepcopy(cfg)
        owner._apply_setup_changes(custom, {"domain_sources": {"nip05_domain": "custom"},
                                            "nip05_domain": "identity.example.net",
                                            "confirm_public_address_change": True}, cfg)
        moved = copy.deepcopy(custom)
        owner._apply_setup_changes(moved, {"base_domain": "again.example.invalid",
                                           "confirm_public_address_change": True}, custom)
        self.assertEqual({item["domain"] for item in owner._setup_nip05_associations(moved)}, {"identity.example.net"})
        self.assertEqual(moved["cloudflare"], previous["cloudflare"])
        self.assertEqual(config.load_config(), previous)
        self.assertNotIn("nip05_associations", owner._setup_public_fields(previous, authenticated=False))

    async def test_detach_then_remove_original_without_touching_wallet_or_history(self):
        before = config.load_config()
        await self.refused(self.payload("legacy"), "remove_shared")
        result = await owner._remove_zap_identity(self.payload("tip"))
        self.assertIsNone(json.loads(result.body)["identity"])
        before["identity_map"]["tip"] = dict(owner._REMOVED_IDENTITY)
        self.assertEqual(config.load_config(), before)
        self.assertEqual(owner._lnurl_zap_keys("tip", config.load_config()), ("", ""))
        self.assertEqual(owner._nostr_well_known_data(config.load_config(), "tip"), {"names": {}})
        result = await owner._remove_zap_identity(self.payload("legacy"))
        self.assertEqual(json.loads(result.body)["status"], "off")
        before["identity_map"]["legacy"] = dict(owner._REMOVED_IDENTITY)
        self.assertEqual(config.load_config(), before)
        self.assertEqual(owner._lnurl_zap_keys("legacy", config.load_config()), ("", ""))
        self.assertEqual(zap_notifications.recipient_map(config.load_config(), {}), {"other": NEW_PROFILE})
        self.assertEqual(self.nwc_file.read_bytes(), b"synthetic NWC identity URI permissions budget")
        self.assertEqual(self.history_file.read_bytes(), b"synthetic payment history")
        await self.refused(self.payload("legacy"), "remove_unavailable")

    async def test_nip39_evidence_retained_for_shared_pubkey_and_removed_with_last_identity(self):
        # Public signed evidence is per key, not per address or backend.
        def signed(pubkey, secret):
            return owner._sign_nostr_event_with_privkey({
                "kind":10011, "created_at":int(time.time())-1, "content":"",
                "tags":[["i","github:fixture","abcdef"]]}, secret)
        first = signed(PROFILE,"31"*32)
        other = signed(NEW_PROFILE,"32"*32)
        self.assertEqual(first["pubkey"],PROFILE)
        self.assertEqual(other["pubkey"],NEW_PROFILE)
        records = {PROFILE:{"head":first,"head_confirmed":True},
                   NEW_PROFILE:{"head":other,"head_confirmed":True}}
        config.mutate_runtime_config(lambda raw: raw.update({owner.nip39.EVIDENCE_KEY:records}) or True)
        with patch.object(owner,"_refresh_nostr_identity_access",AsyncMock(return_value=True)):
            await owner._remove_zap_identity(self.payload("tip"))
            self.assertEqual(config.load_config()[owner.nip39.EVIDENCE_KEY],records)
            await owner._remove_zap_identity(self.payload("legacy"))
        self.assertEqual(config.load_config()[owner.nip39.EVIDENCE_KEY],{NEW_PROFILE:records[NEW_PROFILE]})
        self.assertEqual(self.nwc_file.read_bytes(),b"synthetic NWC identity URI permissions budget")
        self.assertEqual(self.history_file.read_bytes(),b"synthetic payment history")

    async def test_lock_guard_and_new_pending_queue_job_after_preview(self):
        payload = self.payload("tip")
        # No process-local reservation is required for the file guard to
        # protect an admission by another cooperative process.
        with config.zap_identity_admission_guard():
            await self.refused(payload, "remove_pending")
        async with owner._zap_queue_admission(True):
            await self.refused(payload, "remove_pending")
            owner._queue_pending_zap("fixture", {"identity_alias": "tip", "published": False})
        await self.refused(payload, "remove_pending")
        config.mutate_runtime_config(lambda cfg: cfg["pending_zaps"]["fixture"].update(published=True) or True)
        before = copy.deepcopy(config.load_config())
        await owner._remove_zap_identity(payload)  # queue changed, not the setup revision
        before["identity_map"]["tip"] = owner._REMOVED_IDENTITY
        self.assertEqual(config.load_config(), before)

    async def test_stale_reference_external_map_and_uncertain_queue_fail_closed(self):
        payload = self.payload("tip")
        config.mutate_runtime_config(lambda cfg: cfg["identity_map"]["other"].update(zap_identity_alias="tip") or True)
        await self.refused(payload, "conflict")
        await self.refused(self.payload("tip"), "remove_shared")
        config.mutate_runtime_config(lambda cfg: cfg["identity_map"]["other"].pop("zap_identity_alias") or True)
        config.mutate_runtime_config(lambda cfg: cfg.update(nostr={"name_map": {"tip": PROFILE}}) or True)
        await self.refused(self.payload("tip"), "remove_external")
        config.mutate_runtime_config(lambda cfg: cfg.pop("nostr") or True)
        config.mutate_runtime_config(lambda cfg: cfg.update(pending_zaps={"bad": {"identifier": "?"}}) or True)
        await self.refused(self.payload("tip"), "remove_pending")

    async def test_write_failure_and_runtime_refresh_failure_are_distinct(self):
        from types import SimpleNamespace
        payload = self.payload("tip")
        with patch.object(config, "_atomic_write_config", side_effect=OSError("test")):
            await self.refused(payload, "remove_failed")
        config.mutate_runtime_config(lambda cfg: cfg.update({
            config.RELAY_ENABLED_KEY: True, config.RELAY_NOTIFICATIONS_KEY: {"mode": "integrated", "epoch": "43" * 32}
        }) or True)
        before = config.load_config()
        relay = SimpleNamespace(enabled=True, refresh_access=AsyncMock(return_value=False))
        with patch.object(owner.app.state, "local_nwc_relay", relay, create=True):
            with self.assertRaises(HTTPException) as error:
                await owner._remove_zap_identity(self.payload("tip"))
        self.assertEqual(error.exception.detail, {"code": "zap.activation.remove_refresh_failed", "committed": True})
        relay.refresh_access.assert_awaited_once()
        before["identity_map"]["tip"] = dict(owner._REMOVED_IDENTITY)
        self.assertEqual(config.load_config(), before)

    async def test_integrated_projection_revokes_only_detached_alias(self):
        from backend.local_nwc_relay import LocalNwcRelay
        import time

        signer_private = "33" * 32
        signer = owner.coincurve.PrivateKey(bytes.fromhex(signer_private)).public_key_xonly.format().hex()
        epoch = "43" * 32
        jobs = {}
        for alias, recipient in (("tip", PROFILE), ("legacy", PROFILE), ("other", NEW_PROFILE)):
            # Use distinct signed events even when the recipient key is shared.
            event = owner._sign_nostr_event_with_privkey({
                "kind": 4, "created_at": int(time.time()), "tags": [["p", recipient]],
                "content": f"{alias}?iv=synthetic"
            }, signer_private)
            jobs[alias] = {"identity_alias": alias, "recipient_pubkey_hex": recipient, "published": True,
                           "dm_local_staged": True, "dm_event": event,
                           "notification_delivery": {"mode": "integrated", "epoch": epoch}}
        config.mutate_runtime_config(lambda cfg: cfg.update({
            config.RELAY_ENABLED_KEY: True, config.RELAY_NOTIFICATIONS_KEY: {"mode": "integrated", "epoch": epoch},
            config.RELAY_OWN_RECEIPTS_KEY: True, config.RELAY_PUBLIC_URL_KEY: "wss://relay.example.invalid/",
            "pending_zaps": jobs,
        }) or True)
        before = config.load_config()
        pairs = [{"wallet": "11" * 32, "client": "22" * 32, "digest": "ab" * 32},
                 {"wallet": "33" * 32, "client": "44" * 32, "digest": "cd" * 32}]
        receipt_view = [{"id": "fixture-receipt", "kind": 9735}]
        relay = LocalNwcRelay(before, access_pairs=lambda _: pairs, receipt_view=lambda: receipt_view,
                              notification_view=lambda: zap_notifications.projection(config.load_config(), signer, {}))
        pre = json.loads(relay._access_frame(pairs))
        self.assertEqual(len(pre["notifications"]["events"]), 3)
        projections = []

        async def refresh():
            projections.append(json.loads(relay._access_frame(pairs)))
            return True

        with (patch.object(owner.app.state, "local_nwc_relay", relay, create=True),
              patch.object(relay, "refresh_access", AsyncMock(side_effect=refresh)) as refresh_access):
            await owner._remove_zap_identity(self.payload("tip"))
        refresh_access.assert_awaited_once()
        post = projections[0]
        self.assertEqual(post["pairs"], pre["pairs"])
        self.assertEqual(post["receipts"], pre["receipts"])
        self.assertEqual(post["notifications"]["recipients"], pre["notifications"]["recipients"])
        self.assertEqual(post["notifications"]["epoch"], pre["notifications"]["epoch"])
        self.assertEqual({e["id"] for e in post["notifications"]["events"]},
                         {jobs[a]["dm_event"]["id"] for a in ("legacy", "other")})
        self.assertEqual(config.load_config()["pending_zaps"], jobs)
        before["identity_map"]["tip"] = dict(owner._REMOVED_IDENTITY)
        self.assertEqual(config.load_config(), before)

    async def test_standard_nip05_only_removal_and_signer_unavailable(self):
        config.mutate_runtime_config(lambda cfg: cfg["identity_map"].update(wallet={
            "nostr_pubkey": owner.coincurve.PrivateKey(b"\x35" * 32).public_key_xonly.format().hex(),
            "relays": RELAYS, "nip05_enabled": True, "zap_enabled": False, "zap_managed": True
        }) or True)
        before = config.load_config()
        with patch.object(owner, "_nostr_server_pubkey_hex", return_value=""):
            result = await owner._remove_zap_identity(self.payload("wallet"))
        state = json.loads(result.body)
        self.assertEqual(state["wallet"], "Phoenixd")
        self.assertIsNone(state["identity"])
        self.assertFalse(state["zap_enabled"] or state["nip05_enabled"])
        before["identity_map"]["wallet"] = dict(owner._REMOVED_IDENTITY)
        self.assertEqual(config.load_config(), before)

    async def test_callback_revalidates_identity_after_admission_race(self):
        from starlette.requests import Request
        request = Request({"type": "http", "headers": [], "client": ("192.0.2.1", 12345)})
        event = signed_zap_request(recipient_pubkey=PROFILE)

        def simulate_removal(**kwargs):
            # Another cooperative process commits after preliminary validation,
            # before this callback acquires its shared admission guard.
            config.mutate_runtime_config(lambda cfg: cfg["identity_map"].update(tip=dict(owner._REMOVED_IDENTITY)) or True)
            return event

        with (patch.object(owner, "_check_public_alias_invoice_rate_limit"),
              patch.object(owner, "_parse_zap_request", side_effect=simulate_removal),
              patch.object(owner, "_create_public_bound_invoice", AsyncMock()) as create):
            with self.assertRaises(HTTPException) as error:
                await owner.lnurl_callback("tip", 21000, None, json.dumps(event), None, request=request)
            self.assertEqual(error.exception.status_code, 409)
            create.assert_not_awaited()
        self.assertFalse(config.load_config().get("pending_zaps"))
        self.assertEqual(owner._ZAP_QUEUE_IN_FLIGHT, 0)

    async def test_unexpected_policy_projection_error_stops_stale_relay(self):
        from unittest.mock import Mock
        from backend.local_nwc_relay import LocalNwcRelay
        relay = LocalNwcRelay({config.RELAY_ENABLED_KEY: True},
                              access_pairs=Mock(side_effect=TypeError("synthetic projection failure")))
        process = Mock(returncode=None, wait=AsyncMock(), kill=Mock())
        relay.legacy_loopback = False
        relay._process = relay._policy_process = process
        relay._ready.set()
        relay._state = "ready"
        with patch.object(relay, "status", return_value={"state": "ready"}):
            self.assertFalse(await relay.refresh_access())
        process.kill.assert_called_once()
        process.wait.assert_awaited_once()
        self.assertFalse(relay._ready.is_set())
        self.assertEqual(relay._state, "restarting")

    def test_removal_preview_lists_current_referencing_addresses_only_for_auth(self):
        from starlette.requests import Request
        # Include the standard address, a registered receiving alias, and a
        # standalone profile without a Lightning address. Disabled references
        # still count; unrelated identities do not appear in the list.
        config.mutate_runtime_config(lambda cfg: cfg["identity_map"].update({
            "wallet": {"zap_identity_alias": "legacy", "zap_enabled": False},
            "standalone": {"zap_identity_alias": "legacy", "nip05_enabled": True},
        }) or True)
        config.initialize_ui_password("synthetic-preview-password")
        with patch.multiple(owner, PAY_UI_PASSWORD="", PAY_SESSIONS={}):
            anonymous = Request({"type": "http", "headers": []})
            with self.assertRaises(HTTPException) as error:
                owner.get_zap_activation(anonymous, f"legacy@{DOMAIN}")
            self.assertEqual(error.exception.status_code, 401)
            token = owner._create_pay_session(owner._get_effective_ui_password_hash())
            authorized = Request({"type": "http", "headers": [
                (b"cookie", f"{owner.PAY_UI_COOKIE_NAME}={token}".encode("ascii"))
            ]})

            def preview():
                before = self.file.read_bytes()
                response = owner.get_zap_activation(authorized, f"legacy@{DOMAIN}")
                self.assertIn("no-store", response.headers["cache-control"])
                self.assertEqual(self.file.read_bytes(), before)
                return json.loads(response.body)["removal"]

            result = preview()
            self.assertEqual(result["reason"], "remove_shared")
            self.assertFalse(result["allowed"])
            self.assertEqual(result["dependents"], 3)
            self.assertEqual(result["references"], ["standalone", f"tip@{DOMAIN}", f"wallet@{DOMAIN}"])
            # Data are calculated from the latest configuration, not cached.
            config.mutate_runtime_config(lambda cfg: cfg["identity_map"].pop("standalone") or True)
            self.assertEqual(preview()["references"], [f"tip@{DOMAIN}", f"wallet@{DOMAIN}"])
            config.mutate_runtime_config(lambda cfg: cfg["identity_map"].pop("tip") or True)
            config.mutate_runtime_config(lambda cfg: cfg["identity_map"].pop("wallet") or True)
            result = preview()
            self.assertTrue(result["allowed"])
            self.assertEqual(result["references"], [])
