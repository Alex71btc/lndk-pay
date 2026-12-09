"""Public QR render admission, capacity and cancellation regressions."""
import asyncio
import threading
import unittest
from io import BytesIO
from unittest.mock import patch

import qrcode
from fastapi import HTTPException
from PIL import Image
from backend import app as owner


class PublicQrBudgetTests(unittest.IsolatedAsyncioTestCase):
    async def test_byte_limit_before_rendering_including_unicode(self):
        with patch.object(owner, '_public_qr_png') as render:
            for value in ('', 'x' * 4097, 'é' * 2049, '\ud800'):
                with self.subTest(length=len(value)), self.assertRaises(HTTPException) as raised:
                    await owner.qr_code(value)
                self.assertEqual(raised.exception.status_code, 422)
            render.assert_not_called()

    async def test_capacity_overflow_is_controlled_422(self):
        with self.assertRaises(HTTPException) as raised:
            await owner.qr_code('x' * 4096)
        self.assertEqual(raised.exception.status_code, 422)
        self.assertNotIn('xxxx', raised.exception.detail)

    async def test_png_preserves_headers_and_geometry(self):
        value = 'lno1' + 'qpzry9x8gf2tvdw0s3jn54khce6mua7l' * 34
        response = await owner.qr_code(value)
        self.assertEqual(response.headers['x-bolt12-pay-qr-type'], 'bolt12_offer')
        self.assertEqual(response.headers['cache-control'], 'public, max-age=300')
        self.assertEqual(response.headers['x-content-type-options'], 'nosniff')
        with Image.open(BytesIO(response.body)) as actual:
            expected = qrcode.make(value).get_image()
            self.assertEqual(actual.size, expected.size)
            self.assertEqual(actual.tobytes(), expected.tobytes())

    async def test_shared_slots_offload_and_cancel_without_early_release(self):
        release = threading.Event()
        started = [threading.Event() for _ in range(6)]
        worker_threads = []
        def blocking(value):
            worker_threads.append(threading.get_ident())
            started[int(value)].set()
            if not release.wait(5):
                raise RuntimeError('test worker release timed out')
            return value

        tasks = [asyncio.create_task(owner._render_public_qr(blocking, str(i))) for i in range(6)]
        try:
            async with asyncio.timeout(3):
                while not all(event.is_set() for event in started[:2]):
                    await asyncio.sleep(.005)
            await asyncio.sleep(0)  # all six callers have had an opportunity to submit
            self.assertEqual(len(worker_threads), 2)
            self.assertFalse(any(event.is_set() for event in started[2:]))
            self.assertTrue(all(t != threading.get_ident() for t in worker_threads))
            # Event loop remains responsive while both actual workers are blocked.
            self.assertTrue(owner.health().ok)
            with self.assertRaises(HTTPException) as raised:
                await owner.qr_code('lno1busy')
            self.assertEqual(raised.exception.status_code, 503)
            self.assertEqual(raised.exception.headers['Retry-After'], '1')
            tasks[0].cancel()
            with self.assertRaises(asyncio.CancelledError):
                await tasks[0]
            with self.assertRaises(HTTPException) as raised:
                await owner._render_public_qr(owner._public_receiving_qr_data, 'alice@example.com')
            self.assertEqual(raised.exception.status_code, 503)
        finally:
            release.set()
            results = await asyncio.gather(*tasks, return_exceptions=True)
        self.assertEqual(results[1:], [str(i) for i in range(1, 6)])
        async with asyncio.timeout(3):
            while True:
                try:
                    response = await owner.qr_code('lno1recovered')
                    break
                except HTTPException as exc:
                    if exc.status_code != 503:
                        raise
                    await asyncio.sleep(.005)
        self.assertTrue(response.body.startswith(b'\x89PNG'))

    async def test_worker_failure_releases_slot(self):
        def broken(value):
            raise RuntimeError('synthetic worker failure')
        with self.assertRaises(RuntimeError):
            await owner._render_public_qr(broken, 'x')
        self.assertTrue((await owner.qr_code('hello')).body.startswith(b'\x89PNG'))

    async def test_svg_renderer_uses_same_budget(self):
        value = 'alice@example.com'
        self.assertEqual(await owner._render_public_qr(owner._public_receiving_qr_data, value),
                         owner._public_receiving_qr_data(value))
        with self.assertRaises(HTTPException) as raised:
            await owner._render_public_qr(owner._public_receiving_qr_data, 'x' * 4097)
        self.assertEqual(raised.exception.status_code, 422)
