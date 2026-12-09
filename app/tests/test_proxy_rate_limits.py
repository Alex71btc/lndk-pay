import asyncio
import concurrent.futures
import http.client
import json
import unittest
from unittest.mock import patch

from fastapi import HTTPException
from backend import app as backend
from test_client_identity import live_uvicorn, request


class ProxyRateLimitTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.multiple(
            backend, _TRUSTED_PROXIES=frozenset(), _LOGIN_FAILURES={}, _LOGIN_LOCKOUTS={},
            _CLOUDFLARE_RATE_LIMITS={}, _PUBLIC_ALIAS_INVOICE_RATE_LIMITS={},
            LOGIN_MAX_FAILED_ATTEMPTS=5, LOGIN_RATE_LIMIT_WINDOW_SECONDS=10,
            LOGIN_LOCKOUT_SECONDS=10, _LOGIN_MAX_KEYS=2, _CLOUDFLARE_MAX_KEYS=2,
            _PUBLIC_ALIAS_MAX_KEYS=6, CLOUDFLARE_RATE_LIMIT_MAX_REQUESTS=2,
            CLOUDFLARE_RATE_LIMIT_WINDOW_SECONDS=10, PUBLIC_ALIAS_INVOICE_RATE_LIMIT_MAX_REQUESTS=2,
            PUBLIC_ALIAS_INVOICE_GLOBAL_RATE_LIMIT_MAX_REQUESTS=3,
            PUBLIC_ALIAS_INVOICE_RATE_LIMIT_WINDOW_SECONDS=10,
        ))
        self.expected = backend._hash_password("correct")

    def attempt(self, req, password="wrong", reset=False):
        return backend._password_attempt(backend._client_ip(req), password, self.expected, reset_on_success=reset)

    def test_concurrent_password_attempts_share_same_lock(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as executor:
            results = list(executor.map(lambda i: self.attempt(request("127.0.0.1", f"198.51.100.{i+1}")), range(30)))
        self.assertEqual(sum(not result[0] for result in results), 5)
        self.assertEqual(len(backend._LOGIN_FAILURES["127.0.0.1"]), 5)
        self.assertTrue(self.attempt(request("127.0.0.1"), "correct")[0])

    def test_trusted_proxy_rotation_and_success_and_expiry(self):
        self.enterContext(patch.object(backend, "_TRUSTED_PROXIES", frozenset({"127.0.0.2"})))
        with patch.object(backend.time, "monotonic", return_value=100):
            for i in range(5):
                self.assertFalse(self.attempt(request("127.0.0.2", f"198.51.100.{i+1}, 192.0.2.7"))[0])
            self.assertTrue(self.attempt(request("127.0.0.2", "203.0.113.9,192.0.2.7"))[0])
            self.assertFalse(self.attempt(request("127.0.0.2", "192.0.2.8"))[0])
            self.assertTrue(self.attempt(request("127.0.0.2", "192.0.2.8"), "correct", reset=True)[2])
            self.assertNotIn("192.0.2.8", backend._LOGIN_FAILURES)
        with patch.object(backend.time, "monotonic", return_value=111):
            self.assertTrue(self.attempt(request("127.0.0.2", "192.0.2.7"), "correct", reset=True)[2])

    def test_capacity_never_evicts_active_state(self):
        with patch.object(backend.time, "monotonic", return_value=100):
            for ip in ("192.0.2.1", "192.0.2.2"):
                self.attempt(request(ip))
                backend._check_cloudflare_rate_limit(request(ip))
            self.assertTrue(self.attempt(request("192.0.2.3"))[0])
            with self.assertRaises(HTTPException):
                backend._check_cloudflare_rate_limit(request("192.0.2.3"))
            self.assertEqual(len(backend._LOGIN_FAILURES), 2)
            self.assertEqual(len(backend._CLOUDFLARE_RATE_LIMITS), 2)
        with patch.object(backend.time, "monotonic", return_value=111):
            self.assertFalse(self.attempt(request("192.0.2.3"))[0])
            backend._check_cloudflare_rate_limit(request("192.0.2.3"))
            self.assertEqual(len(backend._LOGIN_FAILURES), 1)
            self.assertEqual(len(backend._CLOUDFLARE_RATE_LIMITS), 1)

    def test_cloudflare_and_alias_rejection_does_not_grow_state(self):
        for i in range(2):
            req = request("192.0.2.1", f"198.51.100.{i+1}")
            backend._check_cloudflare_rate_limit(req)
            backend._check_public_alias_invoice_rate_limit(req, "alice")
        for i in range(10):
            req = request("192.0.2.1", f"203.0.113.{i+1}")
            for check in (lambda: backend._check_cloudflare_rate_limit(req), lambda: backend._check_public_alias_invoice_rate_limit(req, "alice")):
                with self.assertRaises(HTTPException) as exc:
                    check()
                self.assertEqual(exc.exception.status_code, 429)
        self.assertEqual(len(backend._CLOUDFLARE_RATE_LIMITS["192.0.2.1"]), 2)
        self.assertEqual(len(backend._PUBLIC_ALIAS_INVOICE_RATE_LIMITS), 4)
        backend._check_public_alias_invoice_rate_limit(request("192.0.2.2"), "alice")
        with self.assertRaises(HTTPException):
            backend._check_public_alias_invoice_rate_limit(request("192.0.2.3"), "bob")
        self.assertEqual(len(backend._PUBLIC_ALIAS_INVOICE_RATE_LIMITS), 6)

    def test_real_login_rejects_rotating_headers_after_five_failures(self):
        self.enterContext(patch.multiple(
            backend, LOGIN_FAILURE_DELAY_MS=0, PAY_SESSIONS={}, NWC_SESSIONS={},
            _get_ui_password_hash=lambda: self.expected,
        ))
        with live_uvicorn(backend.app) as port:
            for i in range(6):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    conn.request("POST", "/api/auth/login", json.dumps({"password": "wrong"}),
                                 {"Content-Type": "application/json", "X-Forwarded-For": f"198.51.100.{i+1}",
                                  "CF-Connecting-IP": f"203.0.113.{i+1}"})
                    resp = conn.getresponse()
                    resp.read()
                    self.assertEqual(resp.status, 401 if i < 5 else 429)
                finally:
                    conn.close()
        self.assertEqual(set(backend._LOGIN_FAILURES), {"127.0.0.1"})

    def test_all_three_password_paths_share_the_lockout(self):
        self.enterContext(patch.multiple(
            backend, LOGIN_FAILURE_DELAY_MS=0,
            _get_ui_password_hash=lambda: self.expected,
            require_pay_auth=lambda req: None,
        ))
        for i in range(2):
            with self.assertRaises(HTTPException) as exc:
                backend._require_current_ui_password(request("192.0.2.1", f"198.51.100.{i+1}"), "wrong")
            self.assertEqual(exc.exception.status_code, 403)
        for i in range(2):
            with self.assertRaises(HTTPException) as exc:
                asyncio.run(backend.api_admin_nwc_unlock(backend.NwcUnlockRequest(password="wrong"),
                            request("192.0.2.1", f"203.0.113.{i+1}")))
            self.assertEqual(exc.exception.status_code, 401)
        with self.assertRaises(HTTPException) as exc:
            backend.api_auth_login(backend.PayLoginRequest(password="wrong"), request("192.0.2.1"))
        self.assertEqual(exc.exception.status_code, 401)
        result = backend.api_auth_login(backend.PayLoginRequest(password="correct"), request("192.0.2.1"))
        self.assertEqual(result.status_code, 429)
        with self.assertRaises(HTTPException) as exc:
            backend._require_current_ui_password(request("192.0.2.1"), "correct")
        self.assertEqual(exc.exception.status_code, 429)
        with self.assertRaises(HTTPException) as exc:
            asyncio.run(backend.api_admin_nwc_unlock(backend.NwcUnlockRequest(password="correct"), request("192.0.2.1")))
        self.assertEqual(exc.exception.status_code, 429)
