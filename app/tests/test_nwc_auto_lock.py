"""Controlled-time, real session/HTTP/config tests; no wallet or relay I/O."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from backend import app as backend, config, nwc_runtime

ROOT = "/api/admin/nwc"
PASSWORD = "synthetic-owner-password"


class NwcAutoLockTests(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(TemporaryDirectory()))
        self.path = directory / "config.json"
        self.enterContext(patch.object(config, "CONFIG_PATH", str(self.path)))
        self.enterContext(patch.multiple(backend, PAY_UI_PASSWORD="", PAY_SESSIONS={},
                                        NWC_SESSIONS={}, PAY_UI_SESSION_TTL=7200,
                                        _LOGIN_FAILURES={}, _LOGIN_LOCKOUTS={}, LOGIN_FAILURE_DELAY_MS=0,
                                        list_nwc_connections=lambda: []))
        config.initialize_ui_password(PASSWORD)
        self.clock = self.enterContext(patch.object(backend.time, "time", return_value=2_000_000_000))

    def browser(self, *, unlock=True, login=True):
        client = TestClient(backend.app, base_url="https://testserver")
        self.addCleanup(client.close)
        if login:
            self.assertEqual(client.post("/api/auth/login", json={"password": PASSWORD}).status_code, 200)
        if unlock:
            self.assertEqual(self.write(client, "POST", "/unlock", {"password": PASSWORD}).status_code, 200)
        return client

    def write(self, c, method, path, body=None, *, csrf=True):
        headers = {"X-CSRF-Token": c.cookies.get("csrf_token", "")} if csrf else {}
        return c.request(method, ROOT + path, json=body, headers=headers)

    def advance(self, seconds):
        self.clock.return_value += seconds

    def session(self, c):
        r = c.get(ROOT + "/session")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertIn("no-store", r.headers["cache-control"])
        return r.json()

    def choose(self, c, value):
        r = self.write(c, "PATCH", "/auto-lock", {"minutes": value})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertIn("no-store", r.headers["cache-control"])
        return r.json()

    def test_default_and_idle_not_extended_by_any_get(self):
        c = self.browser()
        self.assertEqual(self.session(c)["timeout_minutes"], 15)
        self.assertEqual(self.session(c)["expires_in"], 900)
        self.assertNotIn(config.NWC_AUTO_LOCK_KEY, json.loads(self.path.read_text()))
        self.advance(899)
        self.assertEqual(c.get(ROOT + "/connections").json()["expires_in"], 1)
        self.assertEqual(self.session(c)["expires_in"], 1)
        self.advance(1)
        self.assertEqual(c.get(ROOT + "/session").status_code, 401)
        self.assertEqual(self.write(c, "POST", "/activity").status_code, 401)
        self.assertEqual(self.write(c, "PATCH", "/auto-lock", {"minutes": 0}).status_code, 401)

    def test_each_value_persists_and_only_its_idle_deadline_changes(self):
        c = self.browser()
        for value in (1, 5, 15, 30, 60, 0):
            with self.subTest(value=value):
                actual = self.choose(c, value)
                self.assertEqual(actual["timeout_minutes"], value)
                self.assertEqual(actual["expires_in"], value * 60 if value else 7200)
                self.assertEqual(config.load_config()[config.NWC_AUTO_LOCK_KEY], value)
                # A new independent browser and unlock reads the same preference.
                other = self.browser()
                self.assertEqual(self.session(other)["timeout_minutes"], value)
                self.assertEqual(self.write(other, "POST", "/lock").status_code, 200)
                self.assertEqual(other.get(ROOT + "/session").status_code, 401)
                self.assertEqual(self.session(c)["timeout_minutes"], value)
        # Reconstruct the session stores like a process restart. Persisted
        # preference survives; previous authentication never does.
        backend.PAY_SESSIONS.clear()
        backend.NWC_SESSIONS.clear()
        self.assertEqual(c.get(ROOT + "/session").status_code, 401)
        self.assertEqual(self.session(self.browser())["timeout_minutes"], 0)

    def test_activity_renewal_not_background_and_pay_expiry_caps_never(self):
        c = self.browser()
        self.choose(c, 1)
        self.advance(50)
        self.assertEqual(self.session(c)["expires_in"], 10)
        r = self.write(c, "POST", "/activity")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["expires_in"], 60)
        self.advance(50)
        self.assertEqual(self.session(c)["expires_in"], 10)
        self.assertEqual(self.choose(c, 0)["expires_in"], 7100)
        self.advance(7099)
        self.assertEqual(self.write(c, "POST", "/activity").json()["expires_in"], 1)
        self.advance(1)
        self.assertEqual(c.get(ROOT + "/session").status_code, 401)
        self.assertEqual(self.write(c, "POST", "/activity").status_code, 401)
        self.assertEqual(c.post("/api/auth/login", json={"password": PASSWORD}).status_code, 200)
        self.assertEqual(c.get(ROOT + "/session").status_code, 401)

    def test_sixty_minutes_capped_by_shorter_parent_session(self):
        with patch.object(backend, "PAY_UI_SESSION_TTL", 1800):
            c = self.browser()
            self.advance(600)
            self.assertEqual(self.choose(c, 60)["expires_in"], 1200)
            self.advance(1199)
            self.assertEqual(self.write(c, "POST", "/activity").json()["expires_in"], 1)
            self.advance(1)
            self.assertEqual(c.get(ROOT + "/session").status_code, 401)

    def test_same_cookie_tabs_share_lease_and_manual_lock(self):
        first = self.browser()
        second = self.browser(login=False, unlock=False)
        second.cookies.update(first.cookies)
        self.choose(first, 1)
        self.advance(45)
        self.assertEqual(self.write(second, "POST", "/activity").json()["expires_in"], 60)
        self.assertEqual(self.session(first)["expires_in"], 60)
        self.assertEqual(self.write(first, "POST", "/lock").status_code, 200)
        self.assertEqual(second.get(ROOT + "/session").status_code, 401)

    def test_shorter_preference_applies_to_other_live_sessions_without_resurrecting(self):
        first, second = self.browser(), self.browser()
        self.advance(70)
        self.choose(first, 1)
        self.assertEqual(second.get(ROOT + "/session").status_code, 401)
        self.choose(first, 0)
        self.assertEqual(second.get(ROOT + "/session").status_code, 401)

    def test_old_nwc_token_cannot_attach_to_new_pay_login(self):
        first = self.browser()
        self.choose(first, 0)
        old_nwc = first.cookies.get("nwc_session")
        other = self.browser(unlock=False)
        # Copy the actual cookie attributes, not a guessed cookie domain.
        for cookie in first.cookies.jar:
            if cookie.name == "nwc_session":
                other.cookies.jar.set_cookie(cookie)
        self.assertTrue(any(c.name == "nwc_session" and c.value == old_nwc for c in other.cookies.jar))
        self.assertEqual(other.get(ROOT + "/session").status_code, 401)
        self.assertEqual(self.session(first)["timeout_minutes"], 0)
        self.assertEqual(first.post("/api/auth/logout", headers={"X-CSRF-Token":first.cookies.get("csrf_token")}).status_code, 200)
        self.assertNotIn(old_nwc, backend.NWC_SESSIONS)

    def test_invalid_and_unauthorized_settings_and_activity(self):
        anon = self.browser(login=False, unlock=False)
        locked = self.browser(unlock=False)
        for c in (anon, locked):
            self.assertEqual(self.write(c, "PATCH", "/auto-lock", {"minutes":0}).status_code, 401)
            self.assertEqual(self.write(c, "POST", "/activity").status_code, 401)
        c = self.browser()
        for value in (-1, 2, 180, "15", 1.0, True, None):
            with self.subTest(value=value):
                self.assertEqual(self.write(c, "PATCH", "/auto-lock", {"minutes":value}).status_code, 422)
        self.assertEqual(self.write(c, "PATCH", "/auto-lock", {"minutes":0, "other":True}).status_code, 422)
        self.assertEqual(self.write(c, "PATCH", "/auto-lock", {"minutes":0}, csrf=False).status_code, 403)
        self.assertEqual(self.write(c, "POST", "/activity", csrf=False).status_code, 403)
        self.assertEqual(self.session(c)["timeout_minutes"], 15)

    def test_stale_config_writer_preserves_preference_and_other_fields(self):
        c = self.browser()
        old = config.load_config()
        self.choose(c, 5)
        config.save_runtime_config({**old, "custom": {"untouched":True}})
        self.assertEqual(config.load_config()[config.NWC_AUTO_LOCK_KEY], 5)
        self.assertEqual(config.load_config()["custom"], {"untouched":True})

    def test_setting_commit_after_caller_expires_still_restricts_other_sessions(self):
        first, second = self.browser(), self.browser()
        self.choose(first, 1)
        self.advance(50)
        self.write(second, "POST", "/activity")
        real_mutate = backend.mutate_runtime_config
        def delayed_commit(change):
            result = real_mutate(change)
            self.advance(10)
            return result
        with patch.object(backend, "mutate_runtime_config", side_effect=delayed_commit):
            self.assertEqual(self.write(first, "PATCH", "/auto-lock", {"minutes":5}).status_code, 401)
        self.assertEqual(self.session(second)["timeout_minutes"], 5)
        self.assertEqual(first.get(ROOT + "/session").status_code, 401)

    def test_manual_ui_lock_does_not_change_runtime_or_connections(self):
        c = self.browser()
        sentinel = object()
        with patch.object(nwc_runtime, "_nwc_tasks", {"synthetic":sentinel}), \
                patch.object(nwc_runtime, "_nwc_task_bindings", {"synthetic":sentinel}):
            self.choose(c, 0)
            self.assertEqual(self.write(c, "POST", "/lock").status_code, 200)
            self.assertIs(nwc_runtime._nwc_tasks["synthetic"], sentinel)
            self.assertIs(nwc_runtime._nwc_task_bindings["synthetic"], sentinel)

    def test_uncertain_config_write_revokes_unlocks(self):
        c = self.browser()
        with patch.object(backend, "mutate_runtime_config", side_effect=OSError("synthetic fsync failure")):
            self.assertEqual(self.write(c, "PATCH", "/auto-lock", {"minutes":1}).status_code, 503)
        self.assertEqual(c.get(ROOT + "/session").status_code, 401)
        self.assertFalse(backend.NWC_SESSIONS)
