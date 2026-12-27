import concurrent.futures
import threading
import unittest
from unittest.mock import patch

from fastapi import HTTPException
from backend import app as backend


class UiSessionBudgetTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.multiple(
            backend, PAY_SESSIONS={}, NWC_SESSIONS={},
            _PAY_SESSION_MAX_ENTRIES=3, _NWC_SESSION_MAX_ENTRIES=2,
            PAY_UI_SESSION_TTL=30,
            _CLOUDFLARE_RATE_LIMITS={}, _CLOUDFLARE_MAX_KEYS=2,
            CLOUDFLARE_RATE_LIMIT_WINDOW_SECONDS=10,
            CLOUDFLARE_RATE_LIMIT_MAX_REQUESTS=2,
        ))
        self.credential = self.enterContext(patch.object(
            backend, '_get_effective_ui_password_hash', return_value='current'))
        self.clock = self.enterContext(patch.object(backend.time, 'time', return_value=100))

    def pay(self):
        return backend._create_pay_session('current')

    def nwc(self, pay):
        return backend._issue_nwc_session('current', pay)[0]

    def test_pay_capacity_retires_oldest_without_extending_other_sessions(self):
        a, b, c = self.pay(), self.pay(), self.pay()
        original = dict(backend.PAY_SESSIONS[b])
        self.clock.return_value = 101
        d = self.pay()
        self.assertEqual(list(backend.PAY_SESSIONS), [b, c, d])
        self.assertEqual(backend.PAY_SESSIONS[b], original)
        self.assertFalse(backend._is_ui_session_valid(backend.PAY_SESSIONS, a))
        self.assertTrue(backend._is_ui_session_valid(backend.PAY_SESSIONS, d))

    def test_nwc_capacity_is_independent_of_pay_capacity(self):
        pay = self.pay()
        a, b, c = self.nwc(pay), self.nwc(pay), self.nwc(pay)
        self.assertEqual(list(backend.NWC_SESSIONS), [b, c])
        self.assertFalse(backend._is_ui_session_valid(backend.NWC_SESSIONS, a))
        self.assertTrue(backend._is_ui_session_valid(backend.PAY_SESSIONS, pay))
        self.assertEqual(backend.NWC_SESSIONS[c]['expires_at'], 130)

    def test_issuance_prunes_expired_tokens_in_both_stores(self):
        old_pay = self.pay()
        old_nwc = self.nwc(old_pay)
        self.clock.return_value = 130
        new_pay = self.pay()
        self.assertEqual(list(backend.PAY_SESSIONS), [new_pay])
        self.assertNotIn(old_pay, backend.PAY_SESSIONS)
        self.assertNotIn(old_nwc, backend.NWC_SESSIONS)

    def test_stale_authenticated_request_cannot_evict_current_sessions(self):
        tokens = [self.pay() for _ in range(3)]
        nwc = self.nwc(tokens[-1])
        for issue in (backend._create_pay_session, lambda h: backend._issue_nwc_session(h, tokens[-1])):
            with self.assertRaises(HTTPException) as exc:
                issue('old')
            self.assertEqual(exc.exception.status_code, 409)
        self.assertEqual(list(backend.PAY_SESSIONS), tokens)
        self.assertEqual(list(backend.NWC_SESSIONS), [nwc])

    def test_issuance_after_external_reset_retires_old_credential(self):
        old_pay = self.pay()
        old_nwc = self.nwc(old_pay)
        self.credential.return_value = 'replacement'
        new_pay = backend._create_pay_session('replacement')
        self.assertNotIn(old_pay, backend.PAY_SESSIONS)
        self.assertNotIn(old_nwc, backend.NWC_SESSIONS)
        self.assertTrue(backend._is_ui_session_valid(backend.PAY_SESSIONS, new_pay))
        self.assertFalse(backend._is_ui_session_valid(backend.NWC_SESSIONS, old_nwc))

    def test_concurrent_issue_and_logout_remain_bounded(self):
        def churn(i):
            pay = self.pay()
            try:
                nwc = self.nwc(pay)
            except HTTPException as exc:
                # A concurrent login may evict the parent before issuance.
                self.assertEqual(exc.status_code, 401)
                nwc = None
            if i % 2:
                backend._remove_ui_session(backend.PAY_SESSIONS, pay)
                backend._remove_ui_session(backend.NWC_SESSIONS, nwc)
            with backend._UI_SESSION_LOCK:
                self.assertLessEqual(len(backend.PAY_SESSIONS), 3)
                self.assertLessEqual(len(backend.NWC_SESSIONS), 2)
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as executor:
            list(executor.map(churn, range(200)))

    def test_logout_during_credential_read_cannot_validate_detached_session(self):
        token = self.pay()
        reading = threading.Event()
        released = threading.Event()

        def get_hash():
            reading.set()
            if not released.wait(5):
                raise AssertionError('credential read not released')
            return 'current'

        self.credential.side_effect = get_hash
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(backend._is_ui_session_valid, backend.PAY_SESSIONS, token)
            try:
                self.assertTrue(reading.wait(5))
                backend._remove_ui_session(backend.PAY_SESSIONS, token)
            finally:
                released.set()
            self.assertFalse(future.result(timeout=5))

    def test_expiry_during_credential_read_does_not_extend_session(self):
        token = self.pay()

        def get_hash():
            self.clock.return_value = 130
            return 'current'

        self.credential.side_effect = get_hash
        self.assertFalse(backend._is_ui_session_valid(backend.PAY_SESSIONS, token))
        self.assertNotIn(token, backend.PAY_SESSIONS)

    def test_revocation_selects_matching_or_nonmatching_credentials(self):
        a = self.pay()
        b = self.nwc(a)
        backend._revoke_ui_sessions('unrelated', matching=True)
        self.assertIn(a, backend.PAY_SESSIONS)
        self.assertIn(b, backend.NWC_SESSIONS)
        backend._revoke_ui_sessions('current', matching=True)
        self.assertFalse(backend.PAY_SESSIONS)
        self.assertFalse(backend.NWC_SESSIONS)
        self.nwc(self.pay())
        backend._revoke_ui_sessions('replacement', matching=False)
        self.assertFalse(backend.PAY_SESSIONS)
        self.assertFalse(backend.NWC_SESSIONS)

    def test_cloudflare_capacity_and_expiry_already_enforced(self):
        with patch.object(backend.time, 'monotonic', return_value=100) as now, \
                patch.object(backend, '_client_ip', side_effect=lambda request: request):
            for key in ('one', 'two'):
                backend._check_cloudflare_rate_limit(key)
            with self.assertRaises(HTTPException) as exc:
                backend._check_cloudflare_rate_limit('three')
            self.assertEqual(exc.exception.status_code, 429)
            self.assertEqual(set(backend._CLOUDFLARE_RATE_LIMITS), {'one', 'two'})
            now.return_value = 111
            backend._check_cloudflare_rate_limit('three')
            self.assertEqual(set(backend._CLOUDFLARE_RATE_LIMITS), {'three'})
