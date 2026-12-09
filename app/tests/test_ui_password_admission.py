import asyncio
import threading
import unittest
from unittest.mock import patch

from backend import app as backend
from backend import ui_password
from test_ui_password_verifier import argon_hash


class PasswordAdmissionTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.enterContext(patch.multiple(
            backend, _LOGIN_FAILURES={}, _LOGIN_LOCKOUTS={}, _PASSWORD_IN_FLIGHT=set(),
            _LOGIN_MAX_KEYS=4096, LOGIN_MAX_FAILED_ATTEMPTS=5,
            LOGIN_FAILURE_DELAY_MS=0,
        ))
        self.encoded = argon_hash()

    async def test_native_checks_bounded_and_cancelled_request_keeps_slot(self):
        started = [threading.Event(), threading.Event()]
        release = threading.Event()

        def verify(password, encoded):
            started[int(password)].set()
            if not release.wait(5):
                raise RuntimeError("test timed out")
            return False

        with patch.object(ui_password, "verify_ui_password", side_effect=verify) as native:
            first = asyncio.create_task(backend._password_attempt_async("a", "0", self.encoded))
            second = asyncio.create_task(backend._password_attempt_async("b", "1", self.encoded))
            try:
                for event in started:
                    self.assertTrue(await asyncio.to_thread(event.wait, 2))
                self.assertEqual(await backend._password_attempt_async("a", "0", self.encoded), (True, 1, False, 0))
                self.assertEqual(await backend._password_attempt_async("c", "0", self.encoded), (True, 1, False, 0))
                # Other rate-limited services can acquire the shared lock.
                def acquire_rate_lock():
                    with backend._RATE_LIMIT_LOCK:
                        return True
                self.assertTrue(await asyncio.wait_for(asyncio.to_thread(acquire_rate_lock), 2))
                first.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await first
                self.assertEqual(await backend._password_attempt_async("c", "0", self.encoded), (True, 1, False, 0))
                self.assertEqual(native.call_count, 2)
                self.assertEqual(backend._LOGIN_FAILURES, {})
            finally:
                release.set()
                await asyncio.gather(first, second, return_exceptions=True)
                # The cancelled request's underlying worker still finishes.
                for _ in range(200):
                    with backend._RATE_LIMIT_LOCK:
                        if not backend._PASSWORD_IN_FLIGHT:
                            break
                    await asyncio.sleep(.01)
            self.assertEqual(backend._PASSWORD_IN_FLIGHT, set())
            self.assertEqual(set(backend._LOGIN_FAILURES), {"a", "b"})

    async def test_argon_failure_lockout_and_success_reset(self):
        for _ in range(5):
            self.assertFalse((await backend._password_attempt_async("a", "wrong", self.encoded))[0])
        self.assertTrue((await backend._password_attempt_async("a", "correct", self.encoded))[0])
        self.assertFalse((await backend._password_attempt_async("b", "wrong", self.encoded))[2])
        result = await asyncio.to_thread(
            backend._password_attempt, "b", "correct", self.encoded, reset_on_success=True
        )
        self.assertTrue(result[2])
        self.assertNotIn("b", backend._LOGIN_FAILURES)

    async def test_worker_exception_releases_reservation(self):
        with patch.object(ui_password, "verify_ui_password", side_effect=RuntimeError("test")):
            with self.assertRaises(RuntimeError):
                await backend._password_attempt_async("a", "correct", self.encoded)
        self.assertEqual(backend._PASSWORD_IN_FLIGHT, set())
        self.assertTrue((await backend._password_attempt_async("a", "correct", self.encoded))[2])

    async def test_hash_creation_and_verification_share_slots_on_cancel(self):
        from fastapi import HTTPException
        creating = threading.Event()
        verifying = threading.Event()
        release = threading.Event()

        def create(password):
            creating.set()
            if not release.wait(5):
                raise RuntimeError("test timed out")
            return self.encoded

        def verify(password, encoded):
            verifying.set()
            if not release.wait(5):
                raise RuntimeError("test timed out")
            return True

        with patch.object(ui_password, "create_ui_password_hash", side_effect=create), \
             patch.object(ui_password, "verify_ui_password", side_effect=verify):
            first = asyncio.create_task(backend._await_password_worker(
                backend._submit_password_creation("a", "correct")))
            second = asyncio.create_task(backend._password_attempt_async("b", "correct", self.encoded))
            try:
                for event in (creating, verifying):
                    self.assertTrue(await asyncio.to_thread(event.wait, 2))
                first.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await first
                for ip in ("a", "c"):
                    with self.assertRaises(HTTPException) as error:
                        backend._submit_password_creation(ip, "correct")
                    self.assertEqual(error.exception.status_code, 429)
                self.assertEqual(await backend._password_attempt_async("c", "correct", self.encoded),
                                 (True, 1, False, 0))
            finally:
                release.set()
                await asyncio.gather(first, second, return_exceptions=True)
                for _ in range(200):
                    with backend._RATE_LIMIT_LOCK:
                        if not backend._PASSWORD_IN_FLIGHT:
                            break
                    await asyncio.sleep(.01)
            self.assertEqual(backend._PASSWORD_IN_FLIGHT, set())

    async def test_creation_exception_releases_slot(self):
        with patch.object(ui_password, "create_ui_password_hash", side_effect=RuntimeError("test")):
            with self.assertRaises(RuntimeError):
                await backend._await_password_worker(backend._submit_password_creation("a", "correct"))
        self.assertEqual(backend._PASSWORD_IN_FLIGHT, set())
        encoded = await backend._await_password_worker(backend._submit_password_creation("a", "correct"))
        self.assertTrue(ui_password.verify_ui_password("correct", encoded))
