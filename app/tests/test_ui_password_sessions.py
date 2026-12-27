from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend import app as backend, config, ui_password
from test_ui_password_verifier import argon_hash


OLD_PASSWORD = "test-owner-password"
NEW_PASSWORD = "test-replacement-password"
NWC_CONNECTIONS = "/api/admin/nwc/connections"
SETUP_ADDRESS = {"public_bolt12_address": "bolt12@pay.local"}


class UiPasswordSessionTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        data_dir = Path(stack.enter_context(TemporaryDirectory()))
        stack.enter_context(patch.object(config, "CONFIG_PATH", str(data_dir / "config.json")))
        stack.enter_context(patch.multiple(
            backend,
            PAY_UI_PASSWORD="",
            PAY_SESSIONS={},
            NWC_SESSIONS={},
            _LOGIN_FAILURES={},
            _LOGIN_LOCKOUTS={},
            LOGIN_FAILURE_DELAY_MS=0,
            list_nwc_connections=lambda: [],
        ))

    def new_client(self):
        client = TestClient(backend.app, base_url="https://testserver")
        self.addCleanup(client.close)
        return client

    def login(self, client, password):
        return client.post("/api/auth/login", json={"password": password})

    def unlock_nwc(self, client, password):
        return client.post("/api/admin/nwc/unlock", json={"password": password}, headers=self.csrf(client))

    @staticmethod
    def csrf(client):
        return {"X-CSRF-Token": client.cookies.get("csrf_token", "")}

    def assert_password_change_revokes_sessions(self, change_password):
        config.initialize_ui_password(OLD_PASSWORD)
        first = self.new_client()
        second = self.new_client()
        for client in (first, second):
            self.assertEqual(self.login(client, OLD_PASSWORD).status_code, 200)
            self.assertEqual(self.unlock_nwc(client, OLD_PASSWORD).status_code, 200)
            self.assertEqual(client.get(NWC_CONNECTIONS).status_code, 200)

        change_password(first)

        for client in (first, second):
            self.assertIs(client.get("/api/auth/session").json()["ok"], False)
            self.assertEqual(client.get("/api/setup/config").status_code, 401)
            redirect = client.get("/pay", follow_redirects=False)
            self.assertEqual(redirect.status_code, 307)
            self.assertTrue(redirect.headers["location"].startswith("/pay-login?"))
            self.assertEqual(self.login(client, OLD_PASSWORD).status_code, 401)
            self.assertEqual(self.login(client, NEW_PASSWORD).status_code, 200)
            # A fresh Pay cookie must not restore the old NWC unlock.
            response = client.get(NWC_CONNECTIONS)
            self.assertEqual(response.status_code, 401)
            self.assertEqual(response.json()["detail"], "NWC unlock required")
            self.assertEqual(self.unlock_nwc(client, NEW_PASSWORD).status_code, 200)
            self.assertEqual(client.get(NWC_CONNECTIONS).status_code, 200)

    def test_setup_password_change_revokes_pay_and_nwc_sessions(self):
        def change_password(client):
            response = client.post(
                "/api/setup/config",
                json={**SETUP_ADDRESS, "password": NEW_PASSWORD, "current_password": OLD_PASSWORD},
                headers=self.csrf(client),
            )
            self.assertEqual(response.status_code, 200, response.text)

        self.assert_password_change_revokes_sessions(change_password)

    def test_setup_password_change_requires_current_password_and_csrf(self):
        config.initialize_ui_password(OLD_PASSWORD)
        client = self.new_client()
        self.assertEqual(self.login(client, OLD_PASSWORD).status_code, 200)
        change = {**SETUP_ADDRESS, "password": NEW_PASSWORD}

        self.assertEqual(client.post("/api/setup/config", json=change).status_code, 403)
        for current in ({}, {"current_password": ""}, {"current_password": "wrong"}):
            response = client.post("/api/setup/config", json={**change, **current}, headers=self.csrf(client))
            self.assertEqual(response.status_code, 403, response.text)
        self.assertEqual(self.login(self.new_client(), OLD_PASSWORD).status_code, 200)
        self.assertEqual(self.login(self.new_client(), NEW_PASSWORD).status_code, 401)
        self.assertNotIn("ui_password_hash", client.get("/api/setup/config").json())

    def test_external_password_change_revokes_pay_and_nwc_sessions(self):
        def change_password(_client):
            # StartOS writes the new hash to the running service's config file.
            settings = config.load_config()
            settings["ui_password_hash"] = config.hash_ui_password(NEW_PASSWORD)
            config.save_config(settings)

        self.assert_password_change_revokes_sessions(change_password)

    def test_setup_save_without_password_change_keeps_sessions(self):
        config.initialize_ui_password(OLD_PASSWORD)
        client = self.new_client()
        self.assertEqual(self.login(client, OLD_PASSWORD).status_code, 200)
        self.assertEqual(self.unlock_nwc(client, OLD_PASSWORD).status_code, 200)

        original_hash = config.load_config()["ui_password_hash"]
        for payload in (
            SETUP_ADDRESS,
            {**SETUP_ADDRESS, "password": OLD_PASSWORD, "current_password": OLD_PASSWORD},
        ):
            response = client.post("/api/setup/config", json=payload, headers=self.csrf(client))
            self.assertEqual(response.status_code, 200, response.text)
            self.assertIs(client.get("/api/auth/session").json()["ok"], True)
            self.assertEqual(client.get(NWC_CONNECTIONS).status_code, 200)
            self.assertEqual(config.load_config()["ui_password_hash"], original_hash)

    def test_environment_password_session_expires_when_stored_password_takes_over(self):
        with patch.object(backend, "PAY_UI_PASSWORD", OLD_PASSWORD):
            client = self.new_client()
            self.assertEqual(self.login(client, OLD_PASSWORD).status_code, 200)
            self.assertIs(client.get("/api/auth/session").json()["ok"], True)

            config.initialize_ui_password(NEW_PASSWORD)

            self.assertIs(client.get("/api/auth/session").json()["ok"], False)
            self.assertEqual(self.login(client, OLD_PASSWORD).status_code, 401)
            self.assertEqual(self.login(client, NEW_PASSWORD).status_code, 200)
            self.assertIs(client.get("/api/auth/session").json()["ok"], True)

    def test_argon2id_login_unlock_and_setup_confirmation(self):
        settings = config.load_config()
        encoded = argon_hash(OLD_PASSWORD)
        settings["ui_password_hash"] = encoded
        config.save_config(settings)
        client = self.new_client()
        self.assertEqual(self.login(client, "wrong").status_code, 401)
        self.assertEqual(self.login(client, OLD_PASSWORD).status_code, 200)
        self.assertEqual(self.unlock_nwc(client, "wrong").status_code, 401)
        self.assertEqual(self.unlock_nwc(client, OLD_PASSWORD).status_code, 200)
        self.assertEqual(config.load_config()["ui_password_hash"], encoded)
        response = client.post(
            "/api/setup/config",
            json={**SETUP_ADDRESS, "password": NEW_PASSWORD, "current_password": OLD_PASSWORD},
            headers=self.csrf(client),
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertFalse(client.get("/api/auth/session").json()["ok"])
        self.assertEqual(self.login(client, NEW_PASSWORD).status_code, 200)
        replacement = config.load_config()["ui_password_hash"]
        self.assertTrue(ui_password.is_argon_hash(replacement))
        self.assertTrue(ui_password.verify_ui_password(NEW_PASSWORD, replacement))
        self.assertFalse(ui_password.verify_ui_password(OLD_PASSWORD, replacement))

    def test_argon2id_privacy_confirmation_rejects_wrong_password(self):
        settings = config.load_config()
        settings["ui_password_hash"] = argon_hash(OLD_PASSWORD)
        config.save_config(settings)
        client = self.new_client()
        self.assertEqual(self.login(client, OLD_PASSWORD).status_code, 200)
        with patch.object(backend, "_privacy_store") as store:
            response = client.post(
                "/api/setup/lightning-backend/privacy",
                json={"action": "schedule", "backend_id": "test", "password": "wrong", "confirmed": True},
                headers=self.csrf(client),
            )
            self.assertEqual(response.status_code, 403, response.text)
            store.return_value.schedule.assert_not_called()

    def seed_legacy(self):
        encoded = config.hash_ui_password(OLD_PASSWORD)
        config.save_config({"ui_password_hash": encoded, "custom": {"keep": True}})
        return encoded

    def test_legacy_login_migrates_once_and_preserves_other_config(self):
        old = self.seed_legacy()
        stale_pay = backend._create_pay_session(old)
        stale_nwc, _ = backend._issue_nwc_session(old, stale_pay)
        client = self.new_client()
        self.assertEqual(self.login(client, "wrong").status_code, 401)
        self.assertEqual(config.load_config()["ui_password_hash"], old)
        self.assertEqual(self.login(client, OLD_PASSWORD).status_code, 200)
        encoded = config.load_config()["ui_password_hash"]
        self.assertTrue(ui_password.is_argon_hash(encoded))
        self.assertTrue(ui_password.verify_ui_password(OLD_PASSWORD, encoded))
        self.assertEqual(config.load_config()["custom"], {"keep": True})
        self.assertNotIn(stale_pay, backend.PAY_SESSIONS)
        self.assertNotIn(stale_nwc, backend.NWC_SESSIONS)
        self.assertFalse(backend._is_ui_session_valid(backend.PAY_SESSIONS, stale_pay))
        self.assertFalse(backend._is_ui_session_valid(backend.NWC_SESSIONS, stale_nwc))
        self.assertTrue(client.get("/api/auth/session").json()["ok"])
        self.assertEqual(self.unlock_nwc(client, OLD_PASSWORD).status_code, 200)
        self.assertEqual(self.login(self.new_client(), OLD_PASSWORD).status_code, 200)
        self.assertEqual(config.load_config()["ui_password_hash"], encoded)

    def test_reset_during_login_derivation_cannot_be_overwritten(self):
        self.seed_legacy()
        replacement = argon_hash(NEW_PASSWORD)
        derive = ui_password.create_ui_password_hash

        def reset_during_derivation(password):
            config.mutate_runtime_config(lambda cfg: cfg.update(custom={"new": True}) or True)
            settings = config.load_config()
            settings["ui_password_hash"] = replacement
            config.save_config(settings)
            return derive(password)

        client = self.new_client()
        with patch.object(ui_password, "create_ui_password_hash", side_effect=reset_during_derivation):
            self.assertEqual(self.login(client, OLD_PASSWORD).status_code, 409)
        self.assertNotIn(backend.PAY_UI_COOKIE_NAME, client.cookies)
        self.assertEqual(backend.PAY_SESSIONS, {})
        self.assertEqual(config.load_config()["ui_password_hash"], replacement)
        self.assertEqual(config.load_config()["custom"], {"new": True})
        self.assertEqual(self.login(client, NEW_PASSWORD).status_code, 200)

    def test_migration_write_failure_before_replace_does_not_issue_session(self):
        old = self.seed_legacy()
        client = self.new_client()
        with patch.object(config.os, "replace", side_effect=OSError("synthetic")):
            self.assertEqual(self.login(client, OLD_PASSWORD).status_code, 503)
        self.assertNotIn(backend.PAY_UI_COOKIE_NAME, client.cookies)
        self.assertEqual(backend.PAY_SESSIONS, {})
        self.assertEqual(config.load_config()["ui_password_hash"], old)
        self.assertEqual(self.login(client, OLD_PASSWORD).status_code, 200)
        self.assertTrue(ui_password.is_argon_hash(config.load_config()["ui_password_hash"]))

    def test_migration_write_failure_after_replace_does_not_issue_session(self):
        self.seed_legacy()
        client = self.new_client()
        write = config._atomic_write_config

        def uncertain_write(path, cfg):
            write(path, cfg)
            raise OSError("synthetic post-replace failure")

        with patch.object(config, "_atomic_write_config", side_effect=uncertain_write):
            self.assertEqual(self.login(client, OLD_PASSWORD).status_code, 503)
        self.assertNotIn(backend.PAY_UI_COOKIE_NAME, client.cookies)
        self.assertEqual(backend.PAY_SESSIONS, {})
        encoded = config.load_config()["ui_password_hash"]
        self.assertTrue(ui_password.is_argon_hash(encoded))
        self.assertEqual(self.login(client, OLD_PASSWORD).status_code, 200)
        self.assertEqual(config.load_config()["ui_password_hash"], encoded)

    def test_environment_only_login_does_not_persist_password(self):
        with patch.object(backend, "PAY_UI_PASSWORD", OLD_PASSWORD):
            client = self.new_client()
            self.assertEqual(self.login(client, OLD_PASSWORD).status_code, 200)
            self.assertFalse(config.load_config()["ui_password_hash"])
            self.assertTrue(client.get("/api/auth/session").json()["ok"])

    def test_first_run_setup_stores_argon2id(self):
        client = self.new_client()
        response = client.post("/api/setup/config", json={**SETUP_ADDRESS, "password": NEW_PASSWORD})
        self.assertEqual(response.status_code, 200, response.text)
        encoded = config.load_config()["ui_password_hash"]
        self.assertTrue(ui_password.is_argon_hash(encoded))
        self.assertTrue(ui_password.verify_ui_password(NEW_PASSWORD, encoded))
        self.assertEqual(self.login(client, NEW_PASSWORD).status_code, 200)
