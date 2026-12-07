import http.client
import threading
import unittest
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from starlette.requests import Request
from starlette.responses import Response

from backend.cookie_policy import require_secure_cookie, set_ui_cookie, delete_ui_cookie
from test_client_identity import live_uvicorn


TRUSTED = frozenset({'127.0.0.2', '2001:db8::2'})
NAMES = ('pay_session', 'csrf_token', 'nwc_session')


def request(peer, scheme='http', *proto, extra=()):
    return Request({'type': 'http', 'scheme': scheme,
                    'client': (peer, 12345) if peer else None,
                    'headers': [(b'x-forwarded-proto', v.encode()) for v in proto] + list(extra)})


def secure(req, force=False, trusted=TRUSTED, url=""):
    return require_secure_cookie(req, force_secure=force, trusted_scheme_proxies=trusted,
                                 configured_https_url=url)


def parse_cookies(headers):
    cookies = SimpleCookie()
    for value in headers:
        cookies.load(value)
    return cookies


class CookiePolicyTests(unittest.TestCase):
    def test_native_https_and_force_cannot_be_downgraded(self):
        for peer in ('127.0.0.1', '127.0.0.2', None):
            self.assertTrue(secure(request(peer, 'https', 'http')))
            self.assertTrue(secure(request(peer, 'http', 'http'), force=True))

    def test_direct_and_untrusted_proxy_ignore_scheme_spoofing(self):
        for peer in ('127.0.0.1', '192.0.2.3', None):
            self.assertFalse(secure(request(peer, 'http', 'https', extra=[
                (b'forwarded', b'proto=https'), (b'host', b'public.example'),
                (b'origin', b'https://public.example'), (b'cf-visitor', b'{"scheme":"https"}')
            ])))
        self.assertFalse(secure(request('127.0.0.2', 'http', 'https'), trusted=frozenset()))

    def test_exact_trusted_hop_and_ambiguous_headers(self):
        for peer in ('127.0.0.2', '::ffff:127.0.0.2', '2001:0db8::2'):
            self.assertFalse(secure(request(peer, 'http', 'http')))
            for values in (('https',), (), ('http', 'http'), ('http', 'https'),
                           ('http, http',), ('HTTP',), ('',), ('ftp',), ('https,http',)):
                self.assertTrue(secure(request(peer, 'http', *values)), values)

    def test_configured_https_host_is_a_floor_not_proxy_trust(self):
        url = 'https://pay.example:8443/path'
        for host in (b'pay.example', b'PAY.EXAMPLE:443', b'pay.example.:8092'):
            for peer in ('127.0.0.1', '127.0.0.2'):
                self.assertTrue(secure(request(peer, 'http', 'http', extra=[(b'host', host)]), url=url))
        for host in (b'umbrel.local:8092', b'192.168.1.10:8092', b'pay.example.attacker.test', b'otherpay.example'):
            self.assertFalse(secure(request('127.0.0.1', 'http', 'https', extra=[
                (b'host', host), (b'x-forwarded-host', b'pay.example'), (b'origin', b'https://pay.example')
            ]), url=url))
        self.assertTrue(secure(request('127.0.0.2', 'http', 'https', extra=[(b'host', b'umbrel.local')]), url=url))
        self.assertTrue(secure(request('127.0.0.1', 'https', extra=[(b'host', b'umbrel.local')]), url=url))

    def test_configured_host_malformed_and_ip_cases(self):
        for url in ('', 'http://pay.example', 'https://user@pay.example', 'https://pay.example:99999', 'https://pay.example\n', 'https://pay.example:', 'https://pay.example\\@evil.example'):
            self.assertFalse(secure(request('127.0.0.1', extra=[(b'host', b'pay.example')]), url=url), url)
        for url, host in (('https://192.168.1.10:8092', b'192.168.1.10'),
                          ('https://[2001:db8::1]:8092', b'[2001:0db8::1]:443')):
            self.assertTrue(secure(request('127.0.0.1', extra=[(b'host', host)]), url=url))
        for hosts in ([], [(b'host', b'pay.example'), (b'host', b'lan.local')], [(b'host', b'lan.local@pay.example')]):
            self.assertTrue(secure(request('127.0.0.1', extra=hosts), url='https://pay.example'))

    def test_issuance_and_deletion_flags_and_scope(self):
        for mode in (False, True):
            for delete in (False, True):
                response = Response()
                for name in NAMES:
                    if delete:
                        delete_ui_cookie(response, name, secure=mode)
                    else:
                        set_ui_cookie(response, name, 'token', secure=mode,
                                      max_age=None if name == 'csrf_token' else 60)
                cookies = parse_cookies(response.headers.getlist('set-cookie'))
                self.assertEqual(set(cookies), set(NAMES))
                for name, cookie in cookies.items():
                    self.assertEqual(bool(cookie['secure']), mode)
                    self.assertEqual(bool(cookie['httponly']), name != 'csrf_token')
                    self.assertEqual(cookie['samesite'], 'strict' if name == 'csrf_token' else 'lax')
                    self.assertEqual(cookie['path'], '/')
                    self.assertFalse(cookie['domain'])
                    self.assertEqual(cookie['max-age'], '0' if delete else '' if name == 'csrf_token' else '60')

    def test_real_socket_with_sanitizing_proxy(self):
        async def app(scope, receive, send):
            response = Response('ok')
            for name in NAMES:
                set_ui_cookie(response, name, 'token', secure=secure(Request(scope)))
            await response(scope, receive, send)

        with live_uvicorn(app) as port:
            class Proxy(BaseHTTPRequestHandler):
                def log_message(self, *args):
                    pass

                def do_GET(self):
                    upstream = http.client.HTTPConnection('127.0.0.1', port, timeout=3,
                                                           source_address=('127.0.0.2', 0))
                    try:
                        # Discard all client-provided scheme fields.
                        upstream.request('GET', '/', headers={'X-Forwarded-Proto': 'https'})
                        result = upstream.getresponse()
                        body = result.read()
                        self.send_response(result.status)
                        for key, value in result.getheaders():
                            if key.lower() == 'set-cookie':
                                self.send_header(key, value)
                        self.send_header('Content-Length', str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                    finally:
                        upstream.close()

            proxy = ThreadingHTTPServer(('127.0.0.1', 0), Proxy)
            thread = threading.Thread(target=proxy.serve_forever, daemon=True)
            thread.start()
            try:
                for target, expected in ((port, False), (proxy.server_port, True)):
                    connection = http.client.HTTPConnection('127.0.0.1', target, timeout=3)
                    try:
                        connection.putrequest('GET', '/')
                        connection.putheader('X-Forwarded-Proto', 'https' if not expected else 'http')
                        connection.putheader('X-Forwarded-Proto', 'http')
                        connection.endheaders()
                        result = connection.getresponse()
                        result.read()
                        cookies = parse_cookies(v for k, v in result.getheaders() if k.lower() == 'set-cookie')
                        self.assertEqual(set(cookies), set(NAMES))
                        self.assertTrue(all(bool(c['secure']) == expected for c in cookies.values()))
                    finally:
                        connection.close()
            finally:
                proxy.shutdown()
                proxy.server_close()
                thread.join(5)
