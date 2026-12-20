"""Address-bound opt-in and its shared LNURL policy, using synthetic wallets."""

import json
from pathlib import Path
import tempfile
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
            owner, APP_DATA_DIR=root, CONFIG_DIR=root, DB_PATH=root / "wallet.db", PAY_UI_PASSWORD="",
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

    async def test_signer_initialization_requires_separate_confirmed_action(self):
        self.signer.return_value = ""
        draft = await self.preview("environment")
        self.assertFalse(draft["signer_ready"])
        self.assertEqual(draft["identity"]["npub"], owner._hex_pubkey_to_npub(PROFILE))
        before = self.file.read_bytes()

        async def initialize(*, for_zaps):
            self.assertTrue(for_zaps)
            self.signer.return_value = SIGNER
            return SIGNER

        with patch.object(owner, "_ensure_nostr_server_key_for_nwc", AsyncMock(side_effect=initialize)) as key:
            self.assertEqual((await self.change(draft)).status_code, 409)
            self.assertEqual((await self.change(draft, action="initialize_signer", confirmed=False)).status_code, 422)
            key.assert_not_called()
            initialized = await self.change(draft, action="initialize_signer")
            self.assertEqual(initialized.status_code, 200, initialized.text)
            self.assertTrue(initialized.json()["signer_ready"])
            self.assertEqual(self.file.read_bytes(), before)
            key.assert_awaited_once()
        result = await self.change(initialized.json())
        self.assertEqual(result.status_code, 200, result.text)
        self.assertNotIn("nostr_pubkey", config.load_config()["identity_map"]["environment"])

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
        failed = await self.change(draft, action="save", zap_enabled=True, nip05_enabled=True, nostr_pubkey=NEW_PROFILE)
        self.assertEqual(failed.status_code, 409)
        self.assertEqual(self.file.read_bytes(), before)
        result = await self.change(draft, action="save", nip05_enabled=True, nostr_pubkey=NEW_PROFILE)
        self.assertEqual(result.status_code, 200, result.text)
        self.assertFalse(result.json()["zap_enabled"])
        self.assertTrue(result.json()["nip05_enabled"])
        self.signer.return_value = SIGNER
        metadata = (await self.client.get("/.well-known/lnurlp/tip")).json()
        self.assertFalse(metadata["allowsNostr"])
        result = await self.change(result.json(), action="save", zap_enabled=True)
        self.assertTrue(result.json()["nip05_enabled"])
        result = await self.change(result.json(), action="save", zap_enabled=False)
        self.assertFalse(result.json()["zap_enabled"])
        self.assertTrue(result.json()["nip05_enabled"])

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
