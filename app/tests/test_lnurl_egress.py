"""Synthetic public DNS and HTTP responses; no external connections."""
import asyncio
import ssl
import unittest
from unittest.mock import AsyncMock, patch

import httpx
from fastapi import HTTPException

from backend import lnurl_egress as egress

PUBLIC = '93.184.216.34'
IPV6 = '2606:4700::1111'
URL = 'https://wallet.test/metadata'


class Chunks(httpx.AsyncByteStream):
    def __init__(self, chunks):
        self.chunks = chunks
        self.read = 0
        self.closed = False

    async def __aiter__(self):
        for chunk in self.chunks:
            self.read += 1
            yield chunk

    async def aclose(self):
        self.closed = True


class EgressTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.resolve = self.enterContext(patch.object(egress, '_resolve', AsyncMock(return_value=[PUBLIC])))
        self.requests = []
        self.options = []
        self.respond = lambda request: httpx.Response(200, json={'ok': True})
        original = httpx.AsyncClient

        def respond(request):
            self.requests.append(request)
            return self.respond(request)

        def client(**kwargs):
            self.options.append(kwargs)
            return original(transport=httpx.MockTransport(respond), **kwargs)

        self.enterContext(patch.object(egress.httpx, 'AsyncClient', side_effect=client))

    async def test_valid_target_pins_ip_and_preserves_tls_host_and_callback_query(self):
        response = await egress.get('https://wallet.test:8443/callback?token=a&amount=1',
                                    params={'amount': '21000', 'comment': 'test'}, timeout=5)
        self.assertEqual(response.json(), {'ok': True})
        self.resolve.assert_awaited_once_with('wallet.test', 8443)
        request = self.requests[0]
        self.assertEqual(request.url.host, PUBLIC)
        self.assertEqual(request.url.port, 8443)
        self.assertEqual(request.headers['host'], 'wallet.test:8443')
        self.assertEqual(request.extensions['sni_hostname'], 'wallet.test')
        self.assertEqual(request.headers['accept-encoding'], 'identity')
        self.assertEqual(dict(request.url.params), {'token': 'a', 'amount': '21000', 'comment': 'test'})
        self.assertEqual(response.url.host, 'wallet.test')
        self.assertFalse(self.options[0]['trust_env'])
        self.assertFalse(self.options[0]['follow_redirects'])

    async def test_invalid_urls_rejected_before_dns(self):
        for url in ('http://wallet.test/', 'file:///etc/passwd', '//wallet.test/',
                    'https://user:secret@wallet.test/', 'https://@wallet.test/',
                    'https://wallet.test/#fragment', 'https://wallet.test:0/',
                    'https://wallet.test:65536/', 'https://%77allet.test/',
                    'https://wallet.test\\@other.test/', 'https://wallet.test/\n',
                    'https://wallet.test/' + 'a' * egress.MAX_URL_BYTES, None, {}):
            with self.subTest(url=str(url)[:80]), self.assertRaises(HTTPException):
                await egress.get(url, timeout=5)
        self.resolve.assert_not_awaited()
        self.assertEqual(self.requests, [])

    async def test_private_special_and_mixed_dns_answers_rejected_before_connect(self):
        for addresses in ([], ['127.0.0.1'], ['10.0.0.1'], ['169.254.169.254'],
                          ['100.64.0.1'], ['192.168.1.1'], ['::1'], ['fc00::1'],
                          ['fe80::1'], ['::ffff:127.0.0.1'], ['64:ff9b::a00:1'],
                          ['64:ff9b:1::1'], ['224.0.0.1'], ['0.0.0.0'],
                          [PUBLIC, '192.168.1.1'], [IPV6, '::1']):
            self.resolve.return_value = addresses
            with self.subTest(addresses=addresses), self.assertRaises(HTTPException):
                await egress.get(URL, timeout=5)
        self.assertEqual(self.requests, [])

    async def test_ipv6_and_idna_host(self):
        self.resolve.return_value = [IPV6]
        await egress.get('https://bücher.de/metadata', timeout=5)
        self.resolve.assert_awaited_once_with('xn--bcher-kva.de', 443)
        self.assertEqual(self.requests[0].url.host, IPV6)
        self.assertEqual(self.requests[0].headers['host'], 'xn--bcher-kva.de')
        self.assertEqual(self.requests[0].extensions['sni_hostname'], 'xn--bcher-kva.de')

    async def test_relative_and_cross_host_redirects_each_revalidated(self):
        responses = iter([httpx.Response(302, headers={'location': '/next'}),
                          httpx.Response(307, headers={'location': 'https://other.test/final'}),
                          httpx.Response(200, json={'ok': True})])
        self.respond = lambda request: next(responses)
        self.resolve.side_effect = [[PUBLIC], [PUBLIC], [IPV6]]
        result = await egress.get(URL, timeout=5)
        self.assertEqual(result.url.host, 'other.test')
        self.assertEqual([r.url.path for r in self.requests], ['/metadata', '/next', '/final'])
        self.assertEqual([r.headers['host'] for r in self.requests], ['wallet.test', 'wallet.test', 'other.test'])
        self.assertEqual([r.url.host for r in self.requests], [PUBLIC, PUBLIC, IPV6])
        self.assertEqual(self.resolve.await_count, 3)

    async def test_redirect_to_private_or_http_and_rebinding_rejected(self):
        for location, second in (('https://internal.test/', ['127.0.0.1']),
                                 ('/next', ['10.0.0.2']), ('http://wallet.test/', [PUBLIC]),
                                 ('https://user@wallet.test/', [PUBLIC])):
            self.requests.clear()
            self.resolve.side_effect = [[PUBLIC], second]
            self.respond = lambda request: httpx.Response(302, headers={'location': location})
            with self.subTest(location=location), self.assertRaises(HTTPException):
                await egress.get(URL, timeout=5)
            self.assertEqual(len(self.requests), 1)

    async def test_redirect_budget_and_ambiguous_location(self):
        self.respond = lambda request: httpx.Response(302, headers={'location': '/again'})
        with self.assertRaises(HTTPException):
            await egress.get(URL, timeout=5)
        self.assertEqual(len(self.requests), egress.MAX_REDIRECTS + 1)
        for headers in ([], [('location', '/a'), ('location', '/b')]):
            self.requests.clear()
            self.respond = lambda request: httpx.Response(302, headers=headers)
            with self.assertRaises(HTTPException):
                await egress.get(URL, timeout=5)
            self.assertEqual(len(self.requests), 1)

    async def test_oversized_content_length_and_compression_rejected_before_body_read(self):
        for headers in ({'content-length': str(egress.MAX_BODY_BYTES + 1)},
                        {'content-encoding': 'gzip'}, {'content-length': 'invalid'}):
            stream = Chunks([b'x'])
            self.respond = lambda request: httpx.Response(200, headers=headers, stream=stream)
            with self.subTest(headers=headers), self.assertRaises(HTTPException):
                await egress.get(URL, timeout=5)
            self.assertEqual(stream.read, 0)
            self.assertTrue(stream.closed)

    async def test_streamed_body_limit_and_cleanup(self):
        stream = Chunks([b'x' * 8, b'y' * 8, b'z'])
        self.respond = lambda request: httpx.Response(200, stream=stream)
        with patch.object(egress, 'MAX_BODY_BYTES', 12), self.assertRaises(HTTPException):
            await egress.get(URL, timeout=5)
        self.assertEqual(stream.read, 2)
        self.assertTrue(stream.closed)
        stream = Chunks([b'1234', b'5678'])
        self.respond = lambda request: httpx.Response(200, stream=stream)
        with patch.object(egress, 'MAX_BODY_BYTES', 8):
            self.assertEqual((await egress.get(URL, timeout=5)).content, b'12345678')
        self.assertTrue(stream.closed)

    async def test_deadline_covers_dns_and_errors_do_not_echo_secret_urls(self):
        async def slow(*args):
            await asyncio.sleep(10)
        self.resolve.side_effect = slow
        with self.assertRaises(HTTPException) as caught:
            await egress.get(URL, timeout=0.01)
        self.assertEqual(caught.exception.status_code, 504)
        self.assertEqual(self.requests, [])
        self.resolve.side_effect = OSError('private-token')
        with self.assertRaises(HTTPException) as caught:
            await egress.get(URL + '?secret=private-token', timeout=5)
        self.assertEqual(caught.exception.status_code, 502)
        self.assertNotIn('private-token', caught.exception.detail)


class TransportContractTests(unittest.IsolatedAsyncioTestCase):
    async def test_literal_private_addresses_and_public_ip_do_not_require_dns(self):
        loop = asyncio.get_running_loop()
        with patch.object(loop, 'getaddrinfo', AsyncMock(side_effect=AssertionError('No DNS for literals'))):
            for url in ('https://127.0.0.1/', 'https://[::1]/', 'https://[::ffff:10.0.0.1]/'):
                with self.subTest(url=url), self.assertRaises(HTTPException):
                    await egress.get(url, timeout=5)
            self.assertEqual(await egress._resolve(PUBLIC, 443), [PUBLIC])

    async def test_real_httpcore_transport_uses_pinned_tcp_and_verified_original_tls_name(self):
        # Exercise the actual HTTPX/httpcore transport with a synthetic wire.
        # No socket, DNS or TLS handshake is performed by this test double.
        class Wire:
            def __init__(self):
                self.tls = None
                self.written = b''
                self.response = b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}'
            async def start_tls(self, ssl_context, server_hostname=None, timeout=None):
                self.tls = (ssl_context, server_hostname)
                return self
            async def read(self, max_bytes, timeout=None):
                data, self.response = self.response[:max_bytes], self.response[max_bytes:]
                return data
            async def write(self, buffer, timeout=None):
                self.written += bytes(buffer)
            async def aclose(self):
                pass
            def get_extra_info(self, info):
                return None
        wire = Wire()
        network = AsyncMock()
        network.connect_tcp.return_value = wire
        transport = httpx.AsyncHTTPTransport(trust_env=False)
        transport._pool._network_backend = network
        original = httpx.AsyncClient
        with (patch.object(egress, '_resolve', AsyncMock(return_value=[PUBLIC]))
              , patch.object(egress.httpx, 'AsyncClient', side_effect=lambda **kw: original(transport=transport, **kw))):
            response = await egress.get(URL, timeout=5)
        self.assertEqual(response.json(), {})
        self.assertEqual(network.connect_tcp.await_args.kwargs['host'], PUBLIC)
        context, name = wire.tls
        self.assertEqual(name, 'wallet.test')
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        self.assertIn(b'Host: wallet.test\r\n', wire.written)
