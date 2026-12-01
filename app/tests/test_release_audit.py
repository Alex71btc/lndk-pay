"""Targeted release regressions with isolated state and no external I/O."""
import asyncio
import unittest
from unittest.mock import AsyncMock, patch

import httpx

from backend import app as owner, lightning_backends, wallet
from tests import test_privacy_dns as privacy_fixtures


class AccelerationStatusLockTests(unittest.IsolatedAsyncioTestCase):
    async def test_status_waits_for_confirmation_and_backend_configuration(self):
        self.enterContext(patch.object(owner, 'require_pay_auth'))
        send_lock = asyncio.Lock()
        config_lock = asyncio.Lock()
        self.enterContext(patch.object(wallet, 'SEND_LOCK', send_lock))
        self.enterContext(patch.object(lightning_backends, 'CONFIG_LOCK', config_lock))
        status = self.enterContext(patch.object(wallet.wallet_acceleration.Accelerations,
            'status', new_callable=AsyncMock, return_value={'status': 'submitted'}))
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=owner.app),
                                     base_url='https://testserver') as client:
            for lock in (send_lock, config_lock):
                with self.subTest(lock='send' if lock is send_lock else 'config'):
                    status.reset_mock()
                    async with lock:
                        task = asyncio.create_task(client.get(
                            '/api/wallet/acceleration/' + 'a' * 32,
                            params={'backend_id': 'lnd-default'}))
                        await asyncio.sleep(0.02)
                        self.assertFalse(task.done())
                        status.assert_not_awaited()
                    response = await asyncio.wait_for(task, timeout=2)
                    self.assertEqual(response.status_code, 200, response.text)
                    status.assert_awaited_once_with('lnd-default', 'a' * 32)


class CloudflareFailureDiagnosticsTests(unittest.IsolatedAsyncioTestCase):
    setUp = privacy_fixtures.PrivacyDnsTests.setUp
    read = privacy_fixtures.PrivacyDnsTests.read
    configure = privacy_fixtures.PrivacyDnsTests.configure

    async def test_startup_error_is_actionable_without_echoing_credentials(self):
        from backend.privacy_cleanup import CleanupBlocked

        self.configure()
        self.store.schedule('lnd-default')
        before = self.cfg.read_bytes(), self.db.read_bytes()
        original_client = httpx.AsyncClient
        def denied(request):
            return httpx.Response(403, text='test-only-token must not be echoed')
        with (patch.object(owner, '_privacy_store', return_value=self.store),
              patch.object(owner.httpx, 'AsyncClient', side_effect=lambda **kwargs:
                  original_client(transport=httpx.MockTransport(denied), **kwargs))):
            with self.assertRaises(CleanupBlocked) as caught:
                await owner._apply_privacy_cleanup_at_startup()
        message = str(caught.exception)
        self.assertIn('HTTP 403', message)
        self.assertIn('token, zone and network', message)
        self.assertIn('Keep the cleanup journal intact', message)
        self.assertNotIn('test-only-token', message)
        self.assertNotIn('pay.example', message)
        self.assertEqual(self.store.status(), 'applying')
        self.assertEqual(before, (self.cfg.read_bytes(), self.db.read_bytes()))
