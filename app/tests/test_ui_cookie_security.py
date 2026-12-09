"""Exercise the real handlers, including upgrade without extending session TTL."""
import asyncio
import unittest
from pathlib import Path
from unittest.mock import patch

from backend import app as backend, ui_password
from test_cookie_policy import request, parse_cookies, NAMES


class UiCookieSecurityTests(unittest.TestCase):
    def setUp(self):
        self.password = 'owner-test-password'
        self.password_hash = ui_password.create_ui_password_hash(self.password)
        self.enterContext(patch.multiple(
            backend, PAY_UI_PASSWORD='', PAY_UI_COOKIE_SECURE=False,
            _TRUSTED_PROXIES=frozenset({'127.0.0.2'}), _TRUSTED_SCHEME_PROXIES=frozenset(),
            PAY_SESSIONS={}, NWC_SESSIONS={}, _LOGIN_FAILURES={}, _LOGIN_LOCKOUTS={},
            LOGIN_FAILURE_DELAY_MS=0, _get_ui_password_hash=lambda: self.password_hash,
            get_lnurl_base_url=lambda: "",
        ))

    def cookies(self, response):
        self.assertEqual(response.status_code, 200)
        return parse_cookies(response.headers.getlist('set-cookie'))

    def req(self, secure=False, cookies=None, peer='127.0.0.1', proto=()):
        extra = [(b'cookie', '; '.join(f'{k}={v}' for k, v in cookies.items()).encode())] if cookies else []
        return request(peer, 'https' if secure else 'http', *proto, extra=extra)

    def login(self, req):
        return self.cookies(backend.api_auth_login(backend.PayLoginRequest(password=self.password), req))

    def unlock(self, req):
        return self.cookies(asyncio.run(backend.api_admin_nwc_unlock(backend.NwcUnlockRequest(password=self.password), req)))

    def test_login_unlock_and_logout_flags_in_all_modes(self):
        for transport, force, proxies, expected in (
            (self.req(proto=('https',)), False, frozenset(), False),
            (self.req(True, proto=('http',)), False, frozenset(), True),
            (self.req(peer='127.0.0.2', proto=('https',)), False, frozenset(), False),
            (self.req(peer='127.0.0.2', proto=('https',)), False, frozenset({'127.0.0.2'}), True),
            (self.req(peer='127.0.0.2', proto=('http',)), False, frozenset({'127.0.0.2'}), False),
            (self.req(), True, frozenset(), True),
        ):
            with self.subTest(expected=expected, force=force, proxies=proxies), patch.multiple(
                backend, PAY_UI_COOKIE_SECURE=force, _TRUSTED_SCHEME_PROXIES=proxies,
            ):
                login = self.login(transport)
                self.assertEqual(set(login), {'pay_session', 'csrf_token'})
                transport.scope['headers'].append((b'cookie', f'pay_session={login["pay_session"].value}'.encode()))
                # Create a new request to avoid Starlette's cached cookie parse.
                from starlette.requests import Request
                unlock = self.unlock(Request(transport.scope))
                self.assertEqual(set(unlock), {'nwc_session'})
                for cookie in [*login.values(), *unlock.values()]:
                    self.assertEqual(bool(cookie['secure']), expected)
                transport.scope['headers'] = [h for h in transport.scope['headers'] if h[0] != b'cookie']
                transport.scope['headers'].append((b'cookie', f'pay_session={login["pay_session"].value}; nwc_session={unlock["nwc_session"].value}'.encode()))
                deleted = self.cookies(backend.api_auth_logout(Request(transport.scope)))
                self.assertEqual(set(deleted), set(NAMES))
                for name, cookie in deleted.items():
                    self.assertEqual(bool(cookie['secure']), expected)
                    self.assertEqual(cookie['max-age'], '0')
                self.assertNotIn(login['pay_session'].value, backend.PAY_SESSIONS)
                self.assertNotIn(unlock['nwc_session'].value, backend.NWC_SESSIONS)

    def test_secure_page_upgrades_cookies_without_extending_expiration(self):
        initial = self.login(self.req())
        values = {key: cookie.value for key, cookie in initial.items()}
        unlock = self.unlock(self.req(cookies=values))
        values['nwc_session'] = unlock['nwc_session'].value
        now = int(backend.time.time())
        backend.PAY_SESSIONS[values['pay_session']]['expires_at'] = now + 90
        backend.NWC_SESSIONS[values['nwc_session']]['expires_at'] = now + 30
        with patch.object(backend.time, 'time', return_value=now):
            response = backend._admin_page_response(Path(backend.ADMIN_DIR) / 'index.html', self.req(True, values))
        refreshed = self.cookies(response)
        self.assertEqual(set(refreshed), set(NAMES))
        self.assertEqual(refreshed['pay_session']['max-age'], '90')
        self.assertEqual(refreshed['nwc_session']['max-age'], '30')
        for name, cookie in refreshed.items():
            self.assertEqual(cookie.value, values[name])
            self.assertTrue(cookie['secure'])
        self.assertEqual(backend.PAY_SESSIONS[values['pay_session']]['expires_at'], now + 90)
        self.assertEqual(backend.NWC_SESSIONS[values['nwc_session']]['expires_at'], now + 30)

    def test_csrf_reissue_and_nwc_lock_and_invalid_session(self):
        initial = self.login(self.req())
        pay = {'pay_session': initial['pay_session'].value}
        file = Path(backend.ADMIN_DIR) / 'index.html'
        for mode in (False, True):
            refreshed = self.cookies(backend._admin_page_response(file, self.req(mode, pay)))
            self.assertEqual(bool(refreshed['csrf_token']['secure']), mode)
            self.assertNotIn('nwc_session', refreshed)
        unlock = self.unlock(self.req(True, pay))
        pay['nwc_session'] = unlock['nwc_session'].value
        locked = self.cookies(asyncio.run(backend.api_admin_nwc_lock(self.req(True, pay))))
        self.assertTrue(locked['nwc_session']['secure'])
        self.assertEqual(locked['nwc_session']['max-age'], '0')
        self.assertNotIn(pay['nwc_session'], backend.NWC_SESSIONS)
        self.assertNotIn('nwc_session', self.cookies(backend._admin_page_response(file, self.req(True, pay))))
        self.assertFalse(self.cookies(backend._admin_page_response(file, self.req(True, {'pay_session':'invalid'}))))

    def test_configured_https_host_and_separate_local_http(self):
        from starlette.requests import Request
        with patch.object(backend, 'get_lnurl_base_url', return_value='https://pay.example'):
            for host, expected in ((b'pay.example', True), (b'umbrel.local:8092', False)):
                req = self.req(proto=('http',))
                req.scope['headers'].append((b'host', host))
                login = self.login(req)
                self.assertTrue(all(bool(c['secure']) == expected for c in login.values()))
                req.scope['headers'].append((b'cookie', f'pay_session={login["pay_session"].value}'.encode()))
                unlock = self.unlock(Request(req.scope))
                self.assertEqual(bool(unlock['nwc_session']['secure']), expected)
                req.scope['headers'] = [h for h in req.scope['headers'] if h[0] != b'cookie']
                req.scope['headers'].append((b'cookie', f'pay_session={login["pay_session"].value}; nwc_session={unlock["nwc_session"].value}'.encode()))
                deleted = self.cookies(backend.api_auth_logout(Request(req.scope)))
                self.assertTrue(all(bool(c['secure']) == expected for c in deleted.values()))
