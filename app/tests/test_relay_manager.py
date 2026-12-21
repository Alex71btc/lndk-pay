import asyncio
import hmac
import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch
from urllib.parse import parse_qs, urlsplit

import httpx

from backend import app as backend, config, local_nwc_relay, nwc, nwc_runtime


class RelayManagerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        directory = Path(self.enterContext(TemporaryDirectory()))
        self.config_path = directory / "config.json"
        self.connections_path = directory / "nwc_connections.json"
        self.enterContext(patch.object(config, "CONFIG_PATH", self.config_path))
        self.enterContext(patch.object(nwc, "NWC_CONNECTIONS_PATH", self.connections_path))
        self.enterContext(patch.dict(os.environ, {"BOLT12_PAY_LOCAL_RELAY_BIN": "/fixture/relay"}))
        self.relay = local_nwc_relay.LocalNwcRelay({local_nwc_relay.RELAY_ENABLED_KEY: False})
        self.enterContext(patch.object(backend.app.state, "local_nwc_relay", self.relay, create=True))
        self.enterContext(patch.object(backend.app.state, "relay_control_lock", asyncio.Lock(), create=True))
        self.enterContext(patch.object(backend, "LND_REST_URL", "http://lnd.fixture"))
        self.enterContext(patch.object(backend, "_is_pay_ui_configured", return_value=True))
        self.pay_session = self.enterContext(patch.object(backend, "_is_pay_session_valid", return_value=True))
        self.client = await self.enterAsyncContext(httpx.AsyncClient(
            transport=httpx.ASGITransport(app=backend.app), base_url="http://127.0.0.1",
            cookies={"csrf_token": "fixture", backend.PAY_UI_COOKIE_NAME: "fixture-session"},
            headers={"X-CSRF-Token": "fixture"},
        ))

    async def test_control_endpoints_require_pay_and_csrf(self):
        self.pay_session.return_value = False
        for method, path in (
            ("GET", "/api/admin/relay"),
            ("PUT", "/api/admin/relay/settings"),
            ("PUT", "/api/admin/relay/address"),
            ("POST", "/api/admin/relay/restart"),
            ("POST", "/api/admin/relay/probe"),
            ("POST", "/api/admin/relay/probe/confirm"),
        ):
            self.assertEqual((await self.client.request(method, path, json={})).status_code, 401)
        page = await self.client.get("/relay")
        self.assertEqual(page.headers["location"], "/pay-login?next=/relay")
        self.pay_session.return_value = True
        page = await self.client.get("/relay")
        self.assertIn('id="relayEnable"', page.text)
        self.assertIn("script-src 'nonce-", page.headers["content-security-policy"])
        self.assertEqual(backend._pay_login_target("/relay"), "/relay")
        response = await self.client.put(
            "/api/admin/relay/settings", json={"enabled": True}, headers={"X-CSRF-Token": "mismatch"},
        )
        self.assertEqual(response.status_code, 403)
        response = await self.client.post("/api/admin/relay/probe", headers={"X-CSRF-Token": "mismatch"})
        self.assertEqual(response.status_code, 403)

    def test_public_proof_is_bound_to_session_url_and_lifetime(self):
        relay = self.relay
        relay._state = "ready"
        relay._process = SimpleNamespace(returncode=None)
        relay.set_public_wss_url("wss://relay.example/")
        with patch.object(local_nwc_relay.time, "monotonic", return_value=100) as clock:
            first = relay.begin_public_probe("own-session")
            mac = lambda check: hmac.new(relay._probe_key, check["challenge"].encode(), "sha256").hexdigest()
            self.assertFalse(relay.confirm_public_probe("other-session", mac(first)))
            clock.return_value += local_nwc_relay.PROBE_LIFETIME
            self.assertFalse(relay.confirm_public_probe("own-session", mac(first)))
            second = relay.begin_public_probe("own-session")
            new_url = "wss://new-relay.example/"
            relay.set_public_wss_url(new_url)
            self.assertFalse(relay.confirm_public_probe("own-session", mac(second)))
            self.assertFalse(relay.public_verified)
            third = relay.begin_public_probe("own-session")
            self.assertTrue(relay.confirm_public_probe("own-session", mac(third)))
            self.assertTrue(relay.public_verified)

    async def test_opening_relay_manager_only_reads_status_and_metrics(self):
        baseline = self.relay.status()
        with (
            patch.object(self.relay, "metrics", new_callable=AsyncMock, return_value={}) as metrics,
            patch.object(self.relay, "refresh_access", new_callable=AsyncMock) as refresh,
            patch.object(self.relay, "start") as start,
            patch.object(self.relay, "restart") as restart,
            patch.object(backend, "sync_local_nwc_runtime", new_callable=AsyncMock) as sync,
            patch.object(backend, "reload_nwc_runtime", new_callable=AsyncMock) as reload,
        ):
            for path in ("/relay", "/api/admin/relay/status", "/api/admin/relay"):
                self.assertEqual((await self.client.get(path)).status_code, 200)
            metrics.assert_awaited_once()
            refresh.assert_not_awaited()
            start.assert_not_called()
            restart.assert_not_called()
            sync.assert_not_awaited()
            reload.assert_not_awaited()
            self.assertEqual(self.relay.status(), baseline)

    async def test_edit_requires_unlock_and_preserves_pair_envelope_and_uri(self):
        database = self.config_path.parent / "wallet.db"
        payload = {
            "name": "Renamed pair", "revision": 0, "max_payment_sat": 500,
            "budget_period": "week", "budget_amount_sat": 2500,
            "allow_get_info": True, "allow_get_balance": False, "allow_pay_invoice": False,
        }
        for integrated in (True, False):
            with (
                self.subTest(integrated=integrated),
                patch.object(backend, "DB_PATH", database),
                patch.object(nwc, "_client_key", return_value=b"x" * 32),
                patch.object(backend, "_is_nwc_session_valid", return_value=False) as session,
                patch.object(backend, "reload_nwc_runtime", AsyncMock()) as reload_runtime,
            ):
                backend.init_db()
                pair = nwc.create_nwc_connection(
                    wallet_service_pubkey="ab" * 32, name="Pair fixture", relay_url="wss://private.example/",
                    allow_get_info=False, allow_get_balance=True, allow_pay_invoice=True,
                    max_payment_sat=1000, budget_period="day", budget_amount_sat=2000,
                    backend_id="phoenix-fixture", integrated_relay=integrated, secured_relay=integrated,
                    relay_runtime_url=self.relay.url if integrated else None,
                )
                path = "/api/admin/nwc/connections/" + pair["id"]
                original = {item["id"]: item for item in nwc._read_store()}[pair["id"]]
                self.assertEqual((await self.client.patch(path, json=payload)).status_code, 401)
                session.return_value = True
                self.assertEqual((await self.client.patch(path, json=payload,
                    headers={"X-CSRF-Token": "invalid"})).status_code, 403)
                self.assertEqual((await self.client.patch(path, json={**payload,
                    "relay_url": "wss://changed.example"})).status_code, 422)
                result = await self.client.patch(path, json=payload)
                self.assertEqual(result.status_code, 200)
                self.assertEqual(result.json(), {"ok": True})
                self.assertEqual((await self.client.patch(path, json=payload)).status_code, 409)
                updated = {item["id"]: item for item in nwc._read_store()}[pair["id"]]
                edited_fields = {"name", "permissions", "limits", "settings_revision", "budget_carry_windows"}
                self.assertEqual({key: value for key, value in updated.items() if key not in edited_fields},
                                 {key: value for key, value in original.items() if key not in edited_fields})
                self.assertEqual(updated["name"], "Renamed pair")
                self.assertEqual(updated["limits"], {
                    "max_payment_sat": 500, "budget_period": "week", "budget_amount_sat": 2500,
                })
                self.assertEqual(updated["permissions"], {"get_info": True, "get_balance": False, "pay_invoice": False})
                self.assertEqual(nwc.build_nwc_uri(nwc.get_nwc_connection(pair["id"])), nwc.build_nwc_uri(pair))
                reload_runtime.assert_not_awaited()

    async def test_budget_policy_on_nwc_create_and_edit(self):
        path = "/api/admin/nwc/connections"
        with (
            patch.object(backend, "DB_PATH", self.config_path.parent / "wallet.db"),
            patch.object(backend, "_is_nwc_session_valid", return_value=True),
            patch.object(backend, "_ensure_nostr_server_key_for_nwc", AsyncMock(return_value="ab" * 32)) as signer,
            patch.object(backend, "reload_nwc_runtime", AsyncMock()),
            patch.object(nwc, "_client_key", return_value=b"x" * 32),
        ):
            backend.init_db()
            for payload in ({}, {"budget_period": "week", "budget_amount_sat": 0}):
                result = await self.client.post(path, json=payload)
                self.assertEqual(result.status_code, 422)
            signer.assert_not_awaited()

            read_only = (await self.client.post(path, json={"allow_pay_invoice": False})).raise_for_status().json()
            limited = (await self.client.post(path, json={"budget_amount_sat": 100})).raise_for_status().json()
            unlimited = (await self.client.post(path, json={"budget_period": "none"})).raise_for_status().json()
            listed = {item["id"]: item for item in (await self.client.get(path)).raise_for_status().json()["connections"]}
            self.assertEqual(listed[read_only["connection"]["id"]]["budget_remaining_sat"], 0)
            self.assertEqual(listed[limited["connection"]["id"]]["budget_remaining_sat"], 100)
            self.assertIsNone(listed[unlimited["connection"]["id"]]["budget_remaining_sat"])

            item = limited["connection"]
            original = self.connections_path.read_bytes()
            edit = {
                "name": item["name"], "revision": 0, "max_payment_sat": 80,
                "budget_period": "day", "budget_amount_sat": 0,
                "allow_get_info": True, "allow_get_balance": True, "allow_pay_invoice": True,
            }
            edit_path = f"{path}/{item['id']}"
            self.assertEqual((await self.client.patch(edit_path, json=edit)).status_code, 422)
            self.assertEqual(self.connections_path.read_bytes(), original)
            self.assertEqual((await self.client.patch(
                edit_path, json={**edit, "allow_pay_invoice": False})).status_code, 200)
            self.assertEqual(nwc.get_nwc_connection(item["id"])["limits"]["budget_amount_sat"], 0)
            self.assertEqual((await self.client.patch(
                edit_path, json={**edit, "revision": 1, "budget_period": "none"})).status_code, 200)
            self.assertEqual(nwc.get_nwc_connection(item["id"])["limits"]["budget_period"], "none")

    async def test_independent_backend_creation_persists_owner_and_uris(self):
        path = "/api/admin/nwc/connections"
        phoenix_id = "phoenixd-fixture"
        phoenix = {"id": phoenix_id, "url": "https://phoenix.fixture",
                   "password": "backend-secret-fixture", "node_id": "02" + "11" * 32}
        settings = {"lifecycle_version": 1, "active": phoenix_id,
                    "lnd": {"enabled": True, "removed": False}, "phoenixd": phoenix}
        with (
            patch.object(backend, "DB_PATH", self.config_path.parent / "wallet.db"),
            patch.object(backend, "_is_nwc_session_valid", return_value=True),
            patch.object(backend, "_ensure_nostr_server_key_for_nwc", AsyncMock(return_value="ab" * 32)),
            patch.object(backend, "reload_nwc_runtime", AsyncMock()),
            patch.object(nwc, "_client_key", return_value=b"x" * 32),
        ):
            backend.init_db()
            # Preserve a pre-existing, legacy connection without an owner field.
            legacy = nwc.create_nwc_connection(
                wallet_service_pubkey="ab" * 32, name="Legacy", relay_url="wss://legacy.fixture/",
                allow_get_info=True, allow_get_balance=True, allow_pay_invoice=False,
                max_payment_sat=100, budget_period="none", budget_amount_sat=0,
            )
            previous = nwc._read_store()
            previous[0].pop("backend_id")
            nwc._write_store(previous)
            config.save_config({"lightning_backend": settings})
            pairs = []
            for active, target in ((phoenix_id, "lnd-default"), ("lnd-default", phoenix_id)):
                settings["active"] = active
                config.save_config({"lightning_backend": settings})
                response = await self.client.post(path, json={
                    "backend_id": target, "budget_amount_sat": 500, "allow_get_balance": False,
                    "relay_url": "wss://external.fixture/", "name": target,
                })
                pair = response.raise_for_status().json()["connection"]
                self.assertEqual(pair["backend_id"], target)
                self.assertEqual(pair["limits"]["budget_amount_sat"], 500)
                self.assertFalse(pair["permissions"]["get_balance"])
                self.assertNotIn("backend-secret-fixture", response.text)
                pairs.append(pair)

            saved = self.connections_path.read_bytes()
            for active in (phoenix_id, "lnd-default"):
                settings["active"] = active
                config.save_config({"lightning_backend": settings})
                listed = {item["id"]: item for item in
                          (await self.client.get(path)).raise_for_status().json()["connections"]}
                for pair in pairs:
                    self.assertEqual(listed[pair["id"]]["backend_id"], pair["backend_id"])
                    self.assertEqual(listed[pair["id"]]["uri"], pair["uri"])
                self.assertEqual(listed[legacy["id"]]["uri"], nwc.build_nwc_uri(legacy))
                self.assertEqual(self.connections_path.read_bytes(), saved)
            # Pre-payment identity/duplicate checks must contact the saved owner,
            # even when the interactive selector points to the other wallet.
            lnd_node = "02" + "22" * 32
            decoded = SimpleNamespace(payee="03" + "33" * 32, payment_hash="44" * 32)
            phoenix_client = SimpleNamespace(
                get_info=AsyncMock(return_value={"nodeId": phoenix["node_id"], "chain": "mainnet"}),
                get_outgoing=AsyncMock(return_value={"paymentHash": decoded.payment_hash,
                                                      "isPaid": False, "completedAt": 1}),
            )
            with (
                patch.object(backend, "_lnd_getinfo", AsyncMock(return_value={
                    "identity_pubkey": lnd_node, "chains": [{"network": "mainnet"}],
                })) as lnd_info,
                patch.object(backend, "_track_lnd_payment", AsyncMock(return_value=(True, None))) as lnd_track,
                patch.object(backend.lightning_backends, "checked_client",
                             AsyncMock(return_value=(phoenix_client, phoenix["node_id"]))) as phoenix_check,
            ):
                settings["active"] = phoenix_id
                config.save_config({"lightning_backend": settings})
                self.assertEqual(await nwc_runtime._nwc_payment_identity(
                    nwc.get_nwc_connection(pairs[0]["id"]), decoded), (lnd_node, "mainnet", ""))
                phoenix_check.assert_not_awaited()
                settings["active"] = "lnd-default"
                config.save_config({"lightning_backend": settings})
                result = await nwc_runtime._nwc_payment_identity(nwc.get_nwc_connection(pairs[1]["id"]), decoded)
                self.assertEqual(result[:2], (phoenix["node_id"], "mainnet"))
                self.assertEqual(phoenix_check.await_args.args[0]["id"], phoenix_id)
                lnd_info.assert_awaited_once()
                lnd_track.assert_awaited_once_with(decoded.payment_hash)
                phoenix_client.get_outgoing.assert_awaited_once_with(decoded.payment_hash)

            # Selecting an unavailable or spoofed ID never mutates the store.
            for target in ("wrong", "", phoenix_id):
                settings["phoenixd"]["paused"] = True
                config.save_config({"lightning_backend": settings})
                result = await self.client.post(path, json={"backend_id": target, "budget_amount_sat": 100})
                self.assertEqual(result.status_code, 409)
                self.assertEqual(self.connections_path.read_bytes(), saved)

    async def test_backend_choice_is_pinned_before_signer_wait_and_revalidated(self):
        path = "/api/admin/nwc/connections"
        phoenix_id = "phoenixd-fixture"
        settings = {"active": "lnd-default", "phoenixd": {"id": phoenix_id}}
        config.save_config({"lightning_backend": settings})

        async def change_active():
            settings["active"] = phoenix_id
            config.save_config({"lightning_backend": settings})
            return "ab" * 32

        async def pause_phoenix():
            settings["phoenixd"]["paused"] = True
            settings["active"] = "lnd-default"
            config.save_config({"lightning_backend": settings})
            return "ab" * 32

        with (
            patch.object(backend, "_is_nwc_session_valid", return_value=True),
            patch.object(backend, "_ensure_nostr_server_key_for_nwc", side_effect=change_active) as signer,
            patch.object(backend, "reload_nwc_runtime", AsyncMock()) as reload_runtime,
            patch.object(nwc, "_client_key", return_value=b"x" * 32),
        ):
            response = await self.client.post(path, json={"budget_amount_sat": 100})
            pair = response.raise_for_status().json()["connection"]
            self.assertEqual(pair["backend_id"], "lnd-default")
            saved = self.connections_path.read_bytes()
            signer.side_effect = pause_phoenix
            response = await self.client.post(path, json={"backend_id": phoenix_id, "budget_amount_sat": 100})
            self.assertEqual(response.status_code, 409)
            self.assertEqual(response.json()["detail"], "nwc.backend_unavailable")
            self.assertEqual(self.connections_path.read_bytes(), saved)
            reload_runtime.assert_awaited_once()

    async def test_saved_enabled_value_overrides_legacy_environment(self):
        setting = "/api/admin/relay/settings"
        self.assertTrue(local_nwc_relay.LocalNwcRelay({}).enabled)
        stale = config.load_config()
        with patch.object(self.relay, "start") as start, patch.object(backend, "sync_local_nwc_runtime", AsyncMock()):
            self.assertTrue((await self.client.put(setting, json={"enabled": True})).json()["enabled"])
            start.assert_called_once()
            config.save_runtime_config(stale)
            self.assertTrue(local_nwc_relay.LocalNwcRelay(config.load_config()).enabled)
            self.assertEqual((await self.client.put(setting, json={"enabled": False})).json()["state"], "disabled")
        self.assertFalse(local_nwc_relay.LocalNwcRelay(config.load_config()).enabled)
        self.assertEqual((await self.client.post("/api/admin/relay/restart")).status_code, 409)

    async def test_notification_delivery_opt_in_and_new_epoch_after_disable(self):
        self.relay.network_test = True
        path = "/api/admin/relay/address"
        invalid = await self.client.put(path, json={"notifications": "integrated"})
        self.assertEqual(invalid.status_code, 422)
        settings = {"public_wss_url": "wss://private.example:443/", "use_public_address": False}
        first = (await self.client.put(path, json={**settings, "notifications": "both"})).raise_for_status().json()
        self.assertEqual(first["notification_url"], "wss://private.example/zap-notifications")
        self.assertEqual(first["notifications"], "both")
        key = backend.zap_notifications.POLICY_KEY
        epoch = config.load_config()[key]["epoch"]
        second = (await self.client.put(path, json={**settings, "notifications": "integrated"})).raise_for_status().json()
        self.assertEqual(second["notifications"], "integrated")
        self.assertEqual(config.load_config()[key]["epoch"], epoch)
        disabled = (await self.client.put(path, json={**settings, "notifications": "external"})).raise_for_status().json()
        self.assertNotIn("notification_url", disabled)
        (await self.client.put(path, json={**settings, "notifications": "both"})).raise_for_status()
        self.assertNotEqual(config.load_config()[key]["epoch"], epoch)

    async def test_disabled_notifications_need_no_wss_and_revoke_epoch(self):
        self.relay.network_test = True
        path = "/api/admin/relay/address"
        key = backend.zap_notifications.POLICY_KEY
        settings = {"public_wss_url": "wss://private.example/", "use_public_address": False}
        response = await self.client.put(path, json={**settings, "notifications": "both"})
        response.raise_for_status()
        epoch = config.load_config()[key]["epoch"]
        self.relay.enabled = True
        self.relay._state = "ready"
        self.relay._process = SimpleNamespace(returncode=None)
        with patch.object(self.relay, "refresh_access", AsyncMock()) as refresh:
            response = await self.client.put(path, json={"public_wss_url": "", "use_public_address": False,
                "own_receipts": False, "notifications": "disabled", "revision": response.json()["revision"]})
            response.raise_for_status()
            refresh.assert_awaited_once()
        self.assertEqual(response.json()["notifications"], "disabled")
        self.assertNotIn("notification_url", response.json())
        self.assertEqual(config.load_config()[key], {"mode": "disabled"})
        self.assertIsNone(backend._own_zap_notification_view())
        self.relay.enabled = False
        self.assertEqual((await self.client.put(path, json={"notifications": "integrated", "use_public_address": False})).status_code, 422)
        self.assertEqual((await self.client.put(path, json={"notifications": "disabled", "own_receipts": True,
                                                           "use_public_address": False})).status_code, 422)
        (await self.client.put(path, json={**settings, "notifications": "both"})).raise_for_status()
        self.assertNotEqual(config.load_config()[key]["epoch"], epoch)

    async def test_external_endpoint_blocks_bind_and_is_preserved(self):
        self.connections_path.write_text(json.dumps([{"name": "External", "relay_url": self.relay.url}]))
        previous = self.connections_path.read_bytes()
        with patch.object(self.relay, "start") as start, patch.object(backend, "sync_local_nwc_runtime", AsyncMock()):
            response = await self.client.put("/api/admin/relay/settings", json={"enabled": True})
        self.assertEqual(response.json()["error"], "external_endpoint")
        self.assertEqual(response.json()["state"], "unavailable")
        start.assert_not_called()
        self.assertEqual(self.connections_path.read_bytes(), previous)

    async def test_addresses_only_affect_new_advertised_uris(self):
        setting = "/api/admin/relay/address"
        self.connections_path.write_text(json.dumps([
            {"id": "external-fixture", "name": "Legacy external", "relay_url": "wss://external.example", "client_secret": "fixture-only"},
        ]))
        previous = self.connections_path.read_bytes()
        result = await self.client.put(setting, json={
            "client_url": "ws://localhost:19576", "public_wss_url": "wss://relay.example/nostr",
        })
        result.raise_for_status()
        self.assertEqual(result.json()["runtime_url"], self.relay.url)
        self.assertEqual(result.json()["local_client_url"], "ws://localhost:19576/")
        self.assertEqual(result.json()["public_wss_url"], "wss://relay.example/nostr")
        self.assertEqual(self.connections_path.read_bytes(), previous)
        addresses = result.json()
        self.assertEqual(len(addresses.pop('revision')), 64)
        restored = local_nwc_relay.LocalNwcRelay(config.load_config())
        self.assertEqual({key: addresses[key] for key in restored.addresses()}, restored.addresses())
        self.assertFalse(addresses["shared_domain_enabled"])
        self.assertEqual((await self.client.put(setting, json={"client_url": "ws://example:18475"})).status_code, 422)
        self.assertEqual((await self.client.put(setting, json={"public_wss_url": "ws://example"})).status_code, 422)

        path = "/api/admin/nwc/connections"
        self.relay.enabled = True
        self.relay._state = "ready"
        self.relay._process = SimpleNamespace(returncode=None)
        with (
            patch.object(backend, "_is_nwc_session_valid", return_value=True),
            patch.object(backend, "_ensure_nostr_server_key_for_nwc", AsyncMock(return_value="ab" * 32)),
            patch.object(backend, "reload_nwc_runtime", AsyncMock()),
            patch.object(self.relay, "refresh_access", AsyncMock(return_value=True)),
            patch.object(nwc, "_client_key", return_value=b"x" * 32),
        ):
            external = (await self.client.post(path,
                json={"relay_url": "wss://another.example", "budget_amount_sat": 100})).json()["connection"]
            integrated = (await self.client.post(path,
                json={"relay_source": "integrated", "budget_amount_sat": 100})).json()["connection"]

        self.assertNotIn("relay_source", external)
        self.assertEqual(external["relay_url"], "wss://another.example")
        self.assertEqual(integrated["relay_runtime_url"], self.relay.url)
        self.assertEqual(parse_qs(urlsplit(integrated["uri"]).query)["relay"], [
            "ws://localhost:19576/nwc/" + nwc.relay_access_token(integrated),
        ])
        self.assertNotIn("relay.example", integrated["uri"])
        with patch.object(self.relay, "metrics", AsyncMock(return_value={"rss_bytes": 1000})):
            overview = (await self.client.get("/api/admin/relay")).json()
        self.assertEqual(overview["metrics"], {"rss_bytes": 1000})
        self.assertEqual(overview["connections"], [{
            "name": "NWC Connection", "backend_id": "lnd-default", "enabled": True,
        }])
        self.assertNotIn("client_secret", json.dumps(overview))
        self.assertNotIn("nostr+walletconnect", json.dumps(overview))

        data = self.connections_path.read_bytes()
        self.assertEqual((await self.client.put(setting, json={})).json()["local_client_url"],
                         f"ws://127.0.0.1:{self.relay.client_port}/")
        self.assertEqual(self.connections_path.read_bytes(), data)

    async def test_private_wss_is_used_only_for_new_integrated_connections(self):
        target = "wss://private.example:18482/"
        future = "wss://future.example/relay"
        previous = [
            {"id": "existing", "relay_url": "wss://external.example", "name": "External",
             "client_secret": "ab" * 32},
            {"id": "pair", "relay_url": "ws://localhost:18480/", "relay_source": "integrated",
             "client_secret": "cd" * 32},
        ]
        with patch.dict(os.environ, {
            "BOLT12_PAY_RELAY_NETWORK_TEST": "1",
            "BOLT12_PAY_RELAY_PRIVATE_WSS_URL": target,
        }):
            relay = local_nwc_relay.LocalNwcRelay({local_nwc_relay.RELAY_PUBLIC_URL_KEY: future})
        self.assertEqual(relay.local_client_address, target)
        self.assertEqual(relay.addresses()["public_wss_url"], future)
        self.assertEqual(urlsplit(relay.url).hostname, "127.0.0.1")
        relay._state = "ready"
        relay._process = SimpleNamespace(returncode=None)
        headers = {"Host": "private.example"}
        with (
            patch.object(backend.app.state, "local_nwc_relay", relay),
            patch.object(backend, "_is_nwc_session_valid", return_value=True),
            patch.object(backend, "_ensure_nostr_server_key_for_nwc", AsyncMock(return_value="ab" * 32)),
            patch.object(backend, "reload_nwc_runtime", AsyncMock()),
            patch.object(relay, "refresh_access", AsyncMock(return_value=True)),
            patch.object(nwc, "_client_key", return_value=b"x" * 32),
        ):
            nwc._save_raw(previous)
            status = await self.client.get("/api/admin/relay/status", headers=headers)
            self.assertTrue(status.json()["nwc_available"])
            response = await self.client.post("/api/admin/nwc/connections", headers=headers,
                                              json={"relay_source": "integrated", "budget_amount_sat": 100})
            response.raise_for_status()
        item = response.json()["connection"]
        self.assertEqual(item["relay_runtime_url"], relay.url)
        self.assertEqual(parse_qs(urlsplit(item["uri"]).query)["relay"],
                         [target + "nwc/" + nwc.relay_access_token(item)])
        self.assertEqual(nwc.load_connection_metadata()[:2], [
            {key: value for key, value in item.items() if key != "client_secret"} for item in previous
        ])

    async def test_checkbox_saves_address_and_applies_only_to_new_pairings(self):
        tailnet = "wss://private.example:18482/"
        public = "wss://relay.example/nwc-route"
        env = {
            "BOLT12_PAY_RELAY_NETWORK_TEST": "1",
            "BOLT12_PAY_RELAY_PRIVATE_WSS_URL": tailnet,
        }
        address = "/api/admin/relay/address"
        endpoint = "/api/admin/nwc/connections"
        headers = {"Host": "wallet.example"}
        with (
            patch.dict(os.environ, env),
            patch.object(backend.app.state, "local_nwc_relay", local_nwc_relay.LocalNwcRelay()) as relay,
            patch.object(backend, "_is_nwc_session_valid", return_value=True),
            patch.object(backend, "_ensure_nostr_server_key_for_nwc", AsyncMock(return_value="ab" * 32)),
            patch.object(backend, "reload_nwc_runtime", AsyncMock()),
            patch.object(nwc, "_client_key", return_value=b"x" * 32),
        ):
            relay._state = "ready"
            relay._process = SimpleNamespace(returncode=None)
            self.enterContext(patch.object(relay, "refresh_access", AsyncMock(return_value=True)))

            old = (await self.client.post(endpoint, headers=headers,
                json={"relay_source": "integrated", "budget_amount_sat": 100})).raise_for_status().json()["connection"]
            self.assertEqual(relay.preferred_client_url, tailnet)
            previous = self.connections_path.read_bytes()
            stale = config.load_config()
            saved = (await self.client.put(address, json={
                "public_wss_url": public, "use_public_address": True,
            })).raise_for_status().json()
            self.assertEqual(saved["local_client_url"], tailnet)
            self.assertIsNone(saved["effective_client_url"])
            self.assertIs(saved["use_public_address"], True)
            self.assertEqual(self.connections_path.read_bytes(), previous)
            config.save_runtime_config(stale)
            restored = local_nwc_relay.LocalNwcRelay(config.load_config())
            self.assertIsNone(restored.preferred_client_url)
            self.assertIs(restored.use_public_address, True)
            self.assertEqual((await self.client.post(endpoint, headers=headers,
                json={"relay_source": "integrated", "budget_amount_sat": 100})).status_code, 409)
            challenge = (await self.client.post("/api/admin/relay/probe")).raise_for_status().json()
            self.assertEqual(challenge["url"], public + local_nwc_relay.PROBE_PATH)
            self.assertNotIn("nwc/", challenge["url"])
            proof = hmac.new(relay._probe_key, challenge["challenge"].encode(), "sha256").hexdigest()
            confirmation = "/api/admin/relay/probe/confirm"
            self.assertEqual((await self.client.post(confirmation, json={"proof": proof})).json(), {"verified": True})
            self.assertEqual((await self.client.post(confirmation, json={"proof": proof})).json(), {"verified": False})
            page = await self.client.get("/relay")
            self.assertIn("connect-src 'self' wss://relay.example;", page.headers["content-security-policy"])
            self.assertEqual(self.connections_path.read_bytes(), previous)

            new = (await self.client.post(endpoint, headers=headers,
                json={"relay_source": "integrated", "budget_amount_sat": 100})).raise_for_status().json()["connection"]
            self.assertEqual(new["relay_runtime_url"], old["relay_runtime_url"])
            self.assertEqual(new["relay_access"], "pair-v1")
            self.assertEqual(parse_qs(urlsplit(new["uri"]).query)["relay"],
                             [public + "/nwc/" + nwc.relay_access_token(new)])

            previous = self.connections_path.read_bytes()
            saved = (await self.client.put(address, json={
                "public_wss_url": public, "use_public_address": False,
            })).raise_for_status().json()
            self.assertEqual(self.connections_path.read_bytes(), previous)
            self.assertEqual(saved["effective_client_url"], tailnet)
            self.assertEqual(saved["public_wss_url"], public)
            self.assertIs(saved["use_public_address"], False)
            restored = local_nwc_relay.LocalNwcRelay(config.load_config())
            self.assertEqual(restored.preferred_client_url, tailnet)
            self.assertIs(restored.use_public_address, False)
            private = (await self.client.post(endpoint, headers=headers,
                json={"relay_source": "integrated", "budget_amount_sat": 100})).raise_for_status().json()["connection"]
            self.assertEqual(parse_qs(urlsplit(private["uri"]).query)["relay"],
                             [tailnet + "nwc/" + nwc.relay_access_token(private)])
            self.assertEqual(nwc.build_nwc_uri(nwc.get_nwc_connection(old["id"])), old["uri"])
            self.assertEqual(nwc.build_nwc_uri(nwc.get_nwc_connection(new["id"])), new["uri"])

    async def test_auto_activation_serializes_first_and_later_pairs(self):
        release_start = asyncio.Event()
        starting = asyncio.Event()
        confirming = asyncio.Event()
        release_confirmation = asyncio.Event()

        async def run():
            starting.set()
            await release_start.wait()
            self.relay._process = SimpleNamespace(returncode=None)
            self.relay._state = "ready"
            self.relay._ready.set()
            await self.relay._closing.wait()
            self.relay._process = None

        phoenix_id = "phoenixd-fixture"
        config.save_config({"lightning_backend": {
            "active": "lnd-default", "phoenixd": {"id": phoenix_id, "url": "https://phoenix.fixture",
                                                  "password": "fixture"},
        }})

        async def create(source):
            return await self.client.post("/api/admin/nwc/connections",
                                          json={"relay_source": source, "budget_amount_sat": 100,
                                                "backend_id": phoenix_id})

        async def confirm(*, required_client):
            confirming.set()
            await release_confirmation.wait()
            return True

        self.addAsyncCleanup(self.relay.close)
        with (
            patch.object(self.relay, "_run", AsyncMock(side_effect=run)) as child,
            patch.object(self.relay, "refresh_access", AsyncMock(side_effect=confirm)) as access,
            patch.object(backend, "_is_nwc_session_valid", return_value=True),
            patch.object(backend, "_ensure_nostr_server_key_for_nwc", AsyncMock(return_value="ab" * 32)),
            patch.object(backend, "reload_nwc_runtime", AsyncMock()),
            patch.object(backend, "_augment_nwc_budget_info", side_effect=lambda item: item),
            patch.object(nwc, "_client_key", return_value=b"x" * 32),
        ):
            settings = (await self.client.get("/api/admin/relay/status")).json()
            self.assertEqual(settings["nwc_default_source"], "integrated")
            self.assertTrue(settings["nwc_loopback_only"])
            external = (await create("external")).raise_for_status().json()["connection"]
            child.assert_not_awaited()
            self.assertFalse(self.relay.enabled)
            settings = (await self.client.get("/api/admin/relay/status")).json()
            self.assertEqual(settings["nwc_default_source"], "external")

            first = asyncio.create_task(create("integrated"))
            await asyncio.wait_for(starting.wait(), 2)
            second = asyncio.create_task(create("integrated"))
            try:
                await asyncio.sleep(0)
                self.assertFalse(second.done())
                self.assertEqual(len(nwc.load_connection_metadata()), 1)
            finally:
                release_start.set()
            try:
                await asyncio.wait_for(confirming.wait(), 2)
                listed = (await self.client.get("/api/admin/nwc/connections")).raise_for_status().json()
                self.assertEqual([pair["id"] for pair in listed["connections"]], [external["id"]])
                self.assertFalse(first.done())
                self.assertFalse(second.done())
            finally:
                release_confirmation.set()
            replies = await asyncio.gather(first, second)
            pairs = [reply.raise_for_status().json()["connection"] for reply in replies]
            pairs.append((await create("integrated")).raise_for_status().json()["connection"])
            self.assertEqual(len({pair["id"] for pair in pairs}), 3)
            self.assertTrue(all(pair["backend_id"] == phoenix_id for pair in [external, *pairs]))
            self.assertEqual(
                {call.kwargs["required_client"] for call in access.await_args_list},
                {pair["client_pubkey"] for pair in pairs},
            )
            child.assert_awaited_once()
            self.assertTrue(local_nwc_relay.LocalNwcRelay(config.load_config()).enabled)

            response = await self.client.put("/api/admin/relay/settings", json={"enabled": False})
            self.assertEqual(response.raise_for_status().json()["state"], "disabled")
            self.assertFalse(local_nwc_relay.LocalNwcRelay(config.load_config()).enabled)
            self.assertFalse(self.relay.supervising)
            for pair in [external, *pairs]:
                self.assertEqual(nwc.build_nwc_uri(nwc.get_nwc_connection(pair["id"])), pair["uri"])

    async def test_auto_activation_failure_leaves_no_pair_or_enabled_setting(self):
        async def run():
            if not start_ok:
                self.relay.fail("bind_failed")
                self.relay._ready.set()
                return
            self.relay._process = SimpleNamespace(returncode=None)
            self.relay._state = "ready"
            self.relay._ready.set()
            await self.relay._closing.wait()
            self.relay._process = None

        with (
            patch.object(self.relay, "_run", side_effect=run),
            patch.object(self.relay, "refresh_access", AsyncMock(return_value=False)) as access,
            patch.object(backend, "_is_nwc_session_valid", return_value=True),
            patch.object(backend, "_ensure_nostr_server_key_for_nwc", AsyncMock(return_value="ab" * 32)),
            patch.object(backend, "reload_nwc_runtime", AsyncMock()),
            patch.object(nwc, "_client_key", return_value=b"x" * 32),
        ):
            for start_ok, error in ((False, "relay.nwc_start_failed"), (True, "relay.nwc_pair_failed")):
                with self.subTest(start_ok=start_ok):
                    result = await self.client.post("/api/admin/nwc/connections",
                                                    json={"relay_source": "integrated", "budget_amount_sat": 100})
                    self.assertEqual(result.status_code, 503)
                    self.assertEqual(result.json()["detail"], error)
                    self.assertFalse(self.relay.supervising)
                    self.assertFalse(self.relay.enabled)
                    self.assertIsNot(config.load_config().get(config.RELAY_ENABLED_KEY), True)
                    self.assertEqual(nwc.load_connection_metadata(), [])
                    self.assertEqual(access.await_count, int(start_ok))

    async def test_public_wss_standard_port_in_browser_and_docker(self):
        private_wss = "wss://node.tailnet.example:18482/"
        for mode, tailnet in (("0", ""), ("1", ""), ("1", private_wss)):
            with self.subTest(mode=mode, docker=bool(tailnet)), patch.dict(os.environ, {
                "BOLT12_PAY_RELAY_NETWORK_TEST": mode,
                "BOLT12_PAY_RELAY_PRIVATE_WSS_URL": tailnet,
                "BOLT12_PAY_LOCAL_RELAY_LEGACY_LOOPBACK": "0",
                "BOLT12_PAY_RELAY_CLIENT_BIND": "127.0.0.1",
                "BOLT12_PAY_RELAY_USE_WSS": "0",
            }):
                relay = local_nwc_relay.LocalNwcRelay()
                with patch.object(backend.app.state, "local_nwc_relay", relay):
                    for url in ("wss://khatru.alex71btc.com/", "wss://khatru.alex71btc.com:443"):
                        with self.subTest(url=url):
                            result = await self.client.put("/api/admin/relay/address", json={
                                "public_wss_url": url, "use_public_address": True,
                            })
                            saved = result.raise_for_status().json()
                            self.assertIsNone(saved["effective_client_url"])
                            self.assertEqual(saved["public_wss_url"], url)
                            restored = local_nwc_relay.LocalNwcRelay(config.load_config())
                            self.assertIsNone(restored.preferred_client_url)
                            self.assertEqual(restored.local_client_address,
                                             tailnet or f"ws://127.0.0.1:{relay.client_port}/")

    async def test_receipt_revocation_sends_policy_without_changing_nwc_grants(self):
        grants = [{"digest": "ab" * 32, "wallet": "12" * 32, "client": "34" * 32}]
        process = SimpleNamespace(
            returncode=None,
            stdin=SimpleNamespace(write=Mock(), drain=AsyncMock()),
            stdout=SimpleNamespace(readline=AsyncMock(return_value=b"policy-ok\n")),
        )
        with patch.dict(os.environ, {"BOLT12_PAY_RELAY_NETWORK_TEST": "1"}):
            relay = local_nwc_relay.LocalNwcRelay(
                access_pairs=lambda _: grants, receipt_view=backend._own_zap_receipt_view,
            )
        relay._state = "ready"
        relay._process = relay._policy_process = process
        url = "/api/admin/relay/address"
        payload = {"public_wss_url": "wss://khatru.example", "use_public_address": False}
        with patch.object(backend.app.state, "local_nwc_relay", relay):
            for enabled in (True, False, True):
                (await self.client.put(url, json={**payload, "own_receipts": enabled})).raise_for_status()
            for mode in ("privacy", "compatibility"):
                (await self.client.post("/api/setup/config", json={
                    "payment_mode": mode, "dns_mode": "none",
                })).raise_for_status()

        snapshots = [json.loads(call.args[0]) for call in process.stdin.write.call_args_list]
        self.assertEqual(["receipts" in frame for frame in snapshots], [True, False, True, False, True])
        self.assertTrue(all(frame["pairs"] == grants for frame in snapshots))
        self.assertEqual(len({frame["runtime"] for frame in snapshots}), 1)
        self.assertEqual(process.stdout.readline.await_count, len(snapshots))
        self.assertIs(relay._process, process)

    async def test_receipt_release_is_independent_of_nwc_address_choice(self):
        private = "wss://private.example:18482/"
        with (
            patch.dict(os.environ, {
                "BOLT12_PAY_RELAY_NETWORK_TEST": "1", "BOLT12_PAY_RELAY_PRIVATE_WSS_URL": private,
            }),
            patch.object(backend.app.state, "local_nwc_relay", local_nwc_relay.LocalNwcRelay()),
        ):
            payload = {"use_public_address": False, "own_receipts": True}
            endpoint = "/api/admin/relay/address"
            self.assertEqual((await self.client.put(endpoint, json=payload)).status_code, 422)
            self.assertFalse(self.config_path.exists())
            payload["public_wss_url"] = "wss://khatru.example/connect"
            response = (await self.client.put(endpoint, json=payload)).raise_for_status().json()
            self.assertEqual(response["receipt_url"], "wss://khatru.example/zap-receipts")
            self.assertEqual(response["effective_client_url"], private)
            self.assertIs(config.load_config()[config.RELAY_OWN_RECEIPTS_KEY], True)
            payload["own_receipts"] = False
            response = (await self.client.put(endpoint, json=payload)).raise_for_status().json()
            self.assertNotIn("receipt_url", response)
            self.assertIs(config.load_config()[config.RELAY_OWN_RECEIPTS_KEY], False)

    async def test_public_checkbox_rejects_bad_address_without_partial_save(self):
        public = "wss://relay.example/"
        tailnet = "wss://private.example:18482/"
        address = "/api/admin/relay/address"
        with (
            patch.dict(os.environ, {
                "BOLT12_PAY_RELAY_NETWORK_TEST": "1", "BOLT12_PAY_RELAY_PRIVATE_WSS_URL": tailnet,
            }),
            patch.object(backend.app.state, "local_nwc_relay", local_nwc_relay.LocalNwcRelay()) as relay,
        ):
            saved = (await self.client.put(address, json={
                "public_wss_url": public, "use_public_address": False,
            })).raise_for_status().json()
            self.assertEqual(saved["effective_client_url"], tailnet)
            before = self.config_path.read_bytes()
            for rejected in ("", "ws://relay.example/", "wss://localhost/", "wss://127.1/",
                             "wss://a:b@relay.example/", "wss://relay.example/?query=x",
                             f"wss://relay.example/nwc/{'ab' * 32}"):
                with self.subTest(rejected=rejected):
                    result = await self.client.put(address, json={
                        "public_wss_url": rejected, "use_public_address": True,
                    })
                    self.assertEqual(result.status_code, 422)
            self.assertEqual((await self.client.put(address, json={
                "public_wss_url": public, "use_public_address": "true",
            })).status_code, 422)
            self.assertEqual(self.config_path.read_bytes(), before)
            self.assertEqual(relay.preferred_client_url, tailnet)

    async def test_legacy_repeated_public_address_is_loaded_without_rewriting(self):
        public = "wss://relay.example/"
        tailnet = "wss://private.example:18482/"
        override = public.removesuffix("/")
        config.save_config({
            config.RELAY_CLIENT_URL_KEY: override,
            config.RELAY_PUBLIC_URL_KEY: public,
        })
        before = self.config_path.read_bytes()
        with patch.dict(os.environ, {
            "BOLT12_PAY_RELAY_NETWORK_TEST": "1", "BOLT12_PAY_RELAY_PRIVATE_WSS_URL": tailnet,
        }):
            relay = local_nwc_relay.LocalNwcRelay(config.load_config())
            self.assertIs(relay.use_public_address, True)
            self.assertIsNone(relay.preferred_client_url)
            self.assertEqual(self.config_path.read_bytes(), before)
            with patch.object(backend.app.state, "local_nwc_relay", relay):
                result = await self.client.put("/api/admin/relay/address", json={
                    "public_wss_url": public, "use_public_address": False,
                })
                self.assertEqual(result.raise_for_status().json()["effective_client_url"], tailnet)
            restored = config.load_config()
            self.assertEqual(restored[config.RELAY_CLIENT_URL_KEY], override)
            self.assertEqual(local_nwc_relay.LocalNwcRelay(restored).preferred_client_url, tailnet)

    def test_checkbox_form_has_one_public_field_and_effective_address(self):
        page = (Path(backend.ADMIN_DIR) / "relay.html").read_text()
        self.assertIn('id="relayUsePublicAddress" type="checkbox"', page)
        self.assertNotIn('id="relayPreferredAddress"', page)
        self.assertEqual(page.count('id="relayPublicAddress"'), 1)
        self.assertIn('id="relayEffectiveAddress"', page)
        self.assertIn('id="relaySharedEnabled" type="checkbox"', page)
        self.assertIn('id="relayAccessMode"', page)
        self.assertIn('id="relaySharedCandidate" hidden', page)
        self.assertIn('id="relayPublicStatus" role="status" hidden', page)

    def test_pairing_path_cannot_be_saved_as_relay_base(self):
        capability = "ab" * 32
        with self.assertRaises(ValueError):
            local_nwc_relay.prospective_public_url(f"wss://relay.example/nwc/{capability}")

    def test_nwc_card_reuses_the_existing_relay_pill(self):
        page = (Path(__file__).resolve().parents[1] / "frontend/admin/index.html").read_text()
        card = page.split('id="nwcWalletSection"', 1)[1].split("</details>", 1)[0]
        anchor = ('<a class="btn secondary btn-compact" href="/relay">')
        self.assertIn('class="managerToolLinks nwcRelayShortcut"', card)
        self.assertIn(anchor, card)
        self.assertIn('class="relayNavIcon"', card)
        self.assertEqual(card.count('href="/relay"'), 1)
        self.assertGreaterEqual(page.count(anchor), 2)

    def test_preferred_wss_requires_the_secured_network_mode(self):
        public = "wss://relay.example/"
        with patch.dict(os.environ, {"BOLT12_PAY_RELAY_NETWORK_TEST": "0"}):
            self.assertRaises(ValueError, local_nwc_relay.LocalNwcRelay().validate_client_address, public, public)

    def test_private_wss_fails_closed_outside_test_mode_or_with_invalid_url(self):
        for url, mode in (("wss://private.example", "0"), ("ws://private.example", "1"),
                          ("wss://localhost.", "1"), ("wss://127.0.0.1", "1"), ("wss://127.1", "1")):
            with self.subTest(url=url, mode=mode), patch.dict(os.environ, {
                "BOLT12_PAY_RELAY_PRIVATE_WSS_URL": url, "BOLT12_PAY_RELAY_NETWORK_TEST": mode,
            }):
                relay = local_nwc_relay.LocalNwcRelay()
                self.assertIsNone(relay.client_port)
                self.assertIsNone(relay.advertised_client_url(local_request=False))

    async def test_remote_admin_cannot_issue_loopback_socket_url(self):
        self.relay.enabled = True
        self.relay._state = "ready"
        self.relay._process = SimpleNamespace(returncode=None)
        headers = {"Host": "wallet.example"}
        status = await self.client.get("/api/admin/relay/status", headers=headers)
        self.assertFalse(status.json()["nwc_available"])
        with patch.object(backend, "_is_nwc_session_valid", return_value=True):
            rejected = await self.client.post("/api/admin/nwc/connections", headers=headers,
                                              json={"relay_source": "integrated", "budget_amount_sat": 100})
        self.assertEqual(rejected.status_code, 409)

    def test_wire_policy_contains_only_current_enabled_pairs_and_digests(self):
        wallet = "11" * 32
        allowed = {
            "id": "wp41-fixture", "wallet_service_pubkey": wallet, "client_pubkey": "22" * 32,
            "client_secret": "ab" * 32, "relay_source": "integrated",
            "relay_access": nwc.PAIR_RELAY_ACCESS, "relay_runtime_url": "ws://127.0.0.1:18479/",
        }
        items = [allowed, {**allowed, "enabled": False}, {**allowed, "wallet_service_pubkey": "33" * 32},
                 {**allowed, "relay_access": None}, {**allowed, "backend_id": "missing-phoenix"},
                 {**allowed, "relay_source": "external"},
                 {**allowed, "relay_runtime_url": "ws://remote.example:18479/"}]
        with (
            patch.object(backend, "_nostr_server_pubkey_hex", return_value=wallet) as signer,
            patch.object(nwc_runtime, "load_connections", return_value=items),
        ):
            emitted = nwc_runtime.relay_access_pairs(self.relay)
            self.assertEqual(len(emitted), 1)
            self.assertEqual(set(emitted[0]), {"wallet", "client", "digest"})
            self.assertNotIn(allowed["client_secret"], str(emitted))
            self.assertNotIn(nwc.relay_access_token(allowed), str(emitted))
            signer.return_value = "44" * 32
            self.assertEqual(nwc_runtime.relay_access_pairs(self.relay), [])

    def test_network_listener_and_wss_selection_use_explicit_production_config(self):
        env = {
            "BOLT12_PAY_RELAY_CLIENT_BIND": "192.168.10.2",
            "BOLT12_PAY_RELAY_CLIENT_PORT": "19576",
            "BOLT12_PAY_RELAY_USE_WSS": "1",
        }
        with patch.dict(os.environ, env):
            self.assertIsNone(local_nwc_relay.LocalNwcRelay().client_port)
            with patch.dict(os.environ, {"BOLT12_PAY_RELAY_NETWORK": "1", "BOLT12_PAY_RELAY_NETWORK_TEST": "0"}):
                relay = local_nwc_relay.LocalNwcRelay({
                    local_nwc_relay.RELAY_PUBLIC_URL_KEY: "wss://relay.example/nwc-route",
                    config.RELAY_USE_PUBLIC_ADDRESS_KEY: True,
                })
                self.assertEqual(relay.local_client_address, "ws://192.168.10.2:19576/")
                self.assertIsNone(relay.advertised_client_url(local_request=False))
                self.assertEqual(relay.status()["scope"], "network")
                with patch.dict(os.environ, {"BOLT12_PAY_RELAY_CLIENT_BIND": "0.0.0.0"}):
                    wildcard = local_nwc_relay.LocalNwcRelay()
                    self.assertIsNone(wildcard.local_client_address)
                    self.assertEqual(wildcard.client_port, 19576)
                    self.assertEqual(urlsplit(wildcard.url).hostname, "127.0.0.1")
                self.assertNotEqual(relay.url, relay.local_client_address)
                private = local_nwc_relay.LocalNwcRelay({
                    config.RELAY_CLIENT_URL_KEY: "ws://192.168.10.3:8787",
                    config.RELAY_PUBLIC_URL_KEY: "wss://relay.example/nwc-route",
                    config.RELAY_USE_PUBLIC_ADDRESS_KEY: False,
                })
                self.assertEqual(private.advertised_client_url(local_request=False), "ws://192.168.10.3:8787/")

    async def test_disabling_runtime_leaves_external_task_in_place(self):
        external = asyncio.create_task(asyncio.sleep(60))
        integrated = asyncio.create_task(asyncio.sleep(60))
        try:
            with patch.object(nwc_runtime, "_nwc_tasks", {"wss://external.example": external, None: integrated}):
                await nwc_runtime.sync_local_nwc_runtime(self.relay)
                self.assertEqual(nwc_runtime._nwc_tasks, {"wss://external.example": external})
                self.assertTrue(integrated.cancelled())
                self.assertFalse(external.done())
        finally:
            external.cancel()
            await asyncio.gather(external, return_exceptions=True)

    async def test_shared_domain_manager_consent_and_private_preference(self):
        config.save_config({"lnurl_base_url": "https://pay.example.com", config.RELAY_ENABLED_KEY: False})
        self.relay.shared_bridge.bounded = True
        private = [{"id": "synthetic", "relay_url": "wss://private.example.com/", "client_secret": "fixture-only"}]
        self.connections_path.write_text(json.dumps(private))
        before = self.connections_path.read_bytes()
        endpoint = "/api/admin/relay/address"
        payload = {"public_wss_url": "wss://pay.example.com/relay/ws", "shared_domain_enabled": True,
                   "use_public_address": True, "own_receipts": False, "notifications": "external"}
        missing_revision = await self.client.put(endpoint, json={**payload, "confirm_shared_relay_change": True})
        self.assertEqual(missing_revision.status_code, 409)
        payload["revision"] = backend._setup_revision(config.load_config())
        denied = await self.client.put(endpoint, json=payload)
        self.assertEqual(denied.status_code, 409)
        self.assertFalse(config.load_config().get(config.RELAY_SHARED_DOMAIN_KEY))
        accepted = await self.client.put(endpoint, json={**payload, "confirm_shared_relay_change": True})
        self.assertEqual(accepted.status_code, 200, accepted.text)
        self.assertTrue(accepted.json()["shared_domain_enabled"])
        self.assertFalse(accepted.json()["public_verified"])
        self.assertTrue(self.relay.shared_bridge.configured())
        # Private selection for new pairs does not revoke the explicitly enabled shared ingress.
        changed = await self.client.put(endpoint, json={"public_wss_url": payload["public_wss_url"], "use_public_address": False})
        self.assertEqual(changed.status_code, 200, changed.text)
        self.assertTrue(self.relay.shared_bridge.configured())
        self.assertFalse(self.relay.use_public_address)
        self.assertEqual(self.connections_path.read_bytes(), before)
        self.assertFalse(config.load_config().get(config.RELAY_OWN_RECEIPTS_KEY))
        self.assertEqual(backend.zap_notifications.policy(config.load_config())["mode"], "external")
        with patch.object(backend, "_start_local_nwc_relay") as start, patch.object(backend, "sync_local_nwc_runtime", AsyncMock()):
            private_mode = await self.client.put(endpoint, json={
                "revision": backend._setup_revision(config.load_config()), "public_wss_url": payload["public_wss_url"],
                "use_public_address": False, "shared_domain_enabled": False, "activate_relay": True,
                "confirm_shared_relay_change": True})
            self.assertEqual(private_mode.status_code, 200, private_mode.text)
            self.assertTrue(config.load_config()[config.RELAY_ENABLED_KEY])
            self.assertFalse(self.relay.shared_bridge.configured())
            self.assertEqual(self.connections_path.read_bytes(), before)
            start.assert_called_once_with(self.relay)

    async def test_one_click_activation_is_explicit_atomic_and_preserves_policy(self):
        from starlette.requests import Request
        from fastapi import HTTPException
        config.save_config({"lnurl_base_url": "https://pay.example.com", config.RELAY_ENABLED_KEY: False,
                            config.RELAY_PUBLIC_URL_KEY: "wss://old.example.com/",
                            config.RELAY_OWN_RECEIPTS_KEY: True,
                            config.RELAY_NOTIFICATIONS_KEY: {"mode": "both", "epoch": "a" * 64}})
        self.relay.shared_bridge.bounded = True
        self.connections_path.write_text(json.dumps([{"id": "existing", "relay_url": "wss://private.example.com/"}]))
        before = self.connections_path.read_bytes()
        self.relay.set_public_wss_url("wss://old.example.com/")
        req = Request({"type":"http","scheme":"https","headers":[],"client":("127.0.0.1",1),
                       "server":("localhost",443),"path":"/api/admin/relay/address"})
        body = dict(public_wss_url="wss://pay.example.com/relay/ws", shared_domain_enabled=True,
                    use_public_address=True, activate_relay=True, revision=backend._setup_revision(config.load_config()))
        with patch.object(backend, "require_pay_auth"), patch.object(backend, "_start_local_nwc_relay") as start,                 patch.object(backend, "sync_local_nwc_runtime", AsyncMock()) as sync:
            with self.assertRaises(HTTPException) as err:
                await backend.api_admin_relay_address(backend.RelayClientAddressRequest(**body), req)
            self.assertEqual(err.exception.status_code, 409)
            start.assert_not_called()
            self.assertFalse(config.load_config()[config.RELAY_ENABLED_KEY])
            result = await backend.api_admin_relay_address(backend.RelayClientAddressRequest(
                **body, confirm_shared_relay_change=True), req)
            self.assertEqual(result.status_code, 200)
            self.assertTrue(config.load_config()[config.RELAY_ENABLED_KEY])
            start.assert_called_once_with(self.relay)
            sync.assert_awaited_once_with(self.relay)
            self.assertFalse(self.relay.public_verified)
            self.assertIsNone(self.relay.preferred_client_url)
            self.assertTrue(config.load_config()[config.RELAY_OWN_RECEIPTS_KEY])
            self.assertEqual(config.load_config()[config.RELAY_NOTIFICATIONS_KEY], {"mode": "both", "epoch": "a"*64})
            self.assertEqual(self.connections_path.read_bytes(), before)
            with self.assertRaises(HTTPException) as stale:
                await backend.api_admin_relay_address(backend.RelayClientAddressRequest(
                    **body, confirm_shared_relay_change=True), req)
            self.assertEqual(stale.exception.status_code, 409)
