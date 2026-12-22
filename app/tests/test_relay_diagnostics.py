"""WP1e.2: no real network, credentials or application state."""
import asyncio
import hmac
import json
import os
import socket
import ssl
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from websockets.exceptions import InvalidStatusCode, SecurityError

from backend import relay_diagnostics as diag


class DiagnosticTests(unittest.IsolatedAsyncioTestCase):
    async def test_uncheckable_targets_never_resolve_or_connect(self):
        for url in (
            "ws://relay.example", "wss://192.168.1.1", "wss://100.64.0.2",
            "wss://127.0.0.1", "wss://[::1]", "wss://[::ffff:8.8.8.8]",
            "wss://[::ffff:808:808]", "wss://[::ffff:127.0.0.1]",
            "wss://[64:ff9b::808:808]", "wss://localhost", "wss://node.ts.net",
            "wss://node.local", "wss://127.1", "wss://0x7f000001",
            "wss://relay.example:8443", "wss://relay.example:",
            "wss://user:pass@relay.example", "wss://relay.example/?secret=foo",
            "wss://relay.example/#key", "wss://relay.example/../relay",
            "wss://relay.example/relay%2fws", "wss://relay.example/nwc/" + "a"*64,
            "nostr+walletconnect://secret", "wss://relay.example/admin",
        ):
            with self.subTest(url=url), patch.object(diag, "_resolve_relay_addresses", AsyncMock()) as dns,                     patch.object(diag, "_NoRedirectConnect") as connect:
                self.assertEqual((await diag.RelayDiagnostics().check("s", url))["status"], "not_checkable")
                dns.assert_not_awaited()
                connect.assert_not_called()

    async def test_every_dns_answer_must_be_public(self):
        for values in ([], ["8.8.8.8", "10.0.0.1"], ["::ffff:8.8.8.8"],
                       ["8.8.8.8", "64:ff9b::808:808"], ["::1"], ["100.64.0.1"]):
            with self.subTest(values=values), patch.object(diag, "_resolve_relay_addresses", AsyncMock(return_value=values)),                     patch.object(diag, "_NoRedirectConnect") as connect:
                self.assertEqual((await diag.RelayDiagnostics().check("s", "wss://relay.example"))["status"], "not_checkable" if values else "dns_failed")
                connect.assert_not_called()

    @staticmethod
    def dns_records(*addresses):
        return [
            (socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, 443, 0, 0))
            if ":" in ip else
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, 443))
            for ip in addresses
        ]

    async def test_docker_mixed_dns_answers_normalize_deduplicate_and_pin(self):
        # Actual Docker getaddrinfo results reported during WP1e.2 acceptance.
        cases = (
            ("relay.damus.io", "", ("104.21.61.55", "172.67.206.128",
                "2606:4700:3030::6815:3d37", "2606:4700:3037::ac43:ce80",
                "::ffff:104.21.61.55", "::ffff:172.67.206.128"),
                ["104.21.61.55", "172.67.206.128",
                 "2606:4700:3030::6815:3d37", "2606:4700:3037::ac43:ce80"]),
            ("relay.getalby.com", "/v1", ("104.26.4.112", "104.26.5.112",
                "172.67.72.39", "2606:4700:20::681a:470",
                "2606:4700:20::681a:570", "::ffff:104.26.4.112"),
                ["104.26.4.112", "104.26.5.112", "172.67.72.39",
                 "2606:4700:20::681a:470", "2606:4700:20::681a:570"]),
            ("relay.example", "", ("::ffff:8.8.8.8", "::ffff:808:808"),
                ["8.8.8.8"]),
        )
        for host, path, raw, expected in cases:
            with self.subTest(host=host):
                connection = MagicMock()
                connection.__aenter__ = AsyncMock(return_value=object())
                connection.__aexit__ = AsyncMock(return_value=False)
                checker = diag.RelayDiagnostics()
                with patch.object(asyncio.get_running_loop(), "getaddrinfo",
                        AsyncMock(return_value=self.dns_records(*raw))) as resolve, \
                        patch.object(diag, "_public_ip", wraps=diag._public_ip) as validate, \
                        patch.object(diag, "_NoRedirectConnect", return_value=connection) as connect, \
                        patch.object(checker, "_protocol", AsyncMock(return_value="relay_reachable")):
                    result = await checker.check("s", "wss://" + host + path)
                    resolve.assert_awaited_once_with(host, 443, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
                    self.assertEqual([call.args[0] for call in validate.call_args_list], expected)
                    self.assertEqual(connect.call_args.kwargs["host"], expected[0])
                    self.assertEqual(connect.call_args.kwargs["server_hostname"], host)
                    self.assertEqual(connect.call_args.args[0], "wss://" + host + path)
                    self.assertTrue(connect.call_args.kwargs["ssl"].check_hostname)
                    self.assertEqual(connect.call_args.kwargs["ssl"].verify_mode, ssl.CERT_REQUIRED)
                    self.assertEqual(result["status"], "relay_reachable")
                    self.assertEqual(result["nwc_compatibility"], "unknown")

    async def test_mapped_private_reserved_and_scoped_dns_answers_fail_closed(self):
        for blocked in ("::ffff:10.0.0.1", "::ffff:127.0.0.1", "::ffff:192.168.1.1",
                        "::ffff:172.16.0.1", "::ffff:169.254.169.254",
                        "::ffff:100.64.0.1", "::ffff:240.0.0.1", "::ffff:224.0.0.1",
                        "::ffff:0.0.0.0", "::ffff:192.0.2.1",
                        "::ffff:8.8.8.8%eth0", "64:ff9b::808:808"):
            with self.subTest(blocked=blocked), \
                    patch.object(asyncio.get_running_loop(), "getaddrinfo",
                        AsyncMock(return_value=self.dns_records("104.21.61.55", "::ffff:104.21.61.55", blocked))), \
                    patch.object(diag, "_NoRedirectConnect") as connect:
                self.assertEqual((await diag.RelayDiagnostics().check("s", "wss://relay.example"))["status"], "not_checkable")
                connect.assert_not_called()

    async def test_pinned_tls_and_read_only_protocol(self):
        for values, expected_ip in ((["8.8.8.8"], "8.8.8.8"), (["2606:4700:4700::1111"], "2606:4700:4700::1111")):
            ws = SimpleNamespace(send=AsyncMock(), recv=AsyncMock())
            async def recv():
                request = json.loads(ws.send.await_args.args[0])
                return json.dumps(["EOSE", request[1]])
            ws.recv.side_effect = recv
            connection = MagicMock()
            connection.__aenter__ = AsyncMock(return_value=ws)
            connection.__aexit__ = AsyncMock(return_value=False)
            with patch.object(diag, "_resolve_relay_addresses", AsyncMock(return_value=values)) as dns,                     patch.object(diag, "_NoRedirectConnect", return_value=connection) as connect:
                result = await diag.RelayDiagnostics().check("s", "wss://relay.example/v1")
            dns.assert_awaited_once_with("relay.example", 443)
            options = connect.call_args.kwargs
            self.assertEqual(options["host"], expected_ip)
            self.assertEqual(options["server_hostname"], "relay.example")
            self.assertEqual(options["port"], 443)
            self.assertTrue(options["ssl"].check_hostname)
            self.assertEqual(options["ssl"].verify_mode, ssl.CERT_REQUIRED)
            self.assertIsNone(options["compression"])
            self.assertIsNone(options["ping_interval"])
            self.assertEqual(options["max_queue"], 1)
            self.assertEqual(options["max_size"], diag.MAX_BYTES)
            request = json.loads(ws.send.await_args.args[0])
            self.assertEqual(request[0], "REQ")
            self.assertEqual(set(request[2]), {"ids", "#e", "limit"})
            for key in ("ids", "#e"):
                self.assertEqual(len(request[2][key]), 1)
                self.assertRegex(request[2][key][0], r"^[0-9a-f]{64}$")
            self.assertEqual(request[2]["limit"], 1)
            ws.send.assert_awaited_once()
            connection.__aexit__.assert_awaited_once()
            self.assertEqual(result["status"], "relay_reachable")
            self.assertEqual(result["nwc_compatibility"], "unknown")

    async def test_failure_classification_no_remote_details(self):
        for error, expected in (
            (ssl.SSLCertVerificationError("secret"), "certificate"),
            (ssl.SSLError("secret"), "tls_failed"),
            (InvalidStatusCode(403, {}), "upgrade_rejected"),
            (SecurityError("redirect secret"), "upgrade_rejected"),
            (ConnectionRefusedError("secret"), "network_failed"),
            (TimeoutError("secret"), "timeout"),
        ):
            cm = MagicMock()
            cm.__aenter__ = AsyncMock(side_effect=error)
            with patch.object(diag, "_resolve_relay_addresses", AsyncMock(return_value=["8.8.8.8"])),                     patch.object(diag, "_NoRedirectConnect", return_value=cm):
                result = await diag.RelayDiagnostics().check("s", "wss://relay.example")
            self.assertEqual(result["status"], expected)
            self.assertNotIn("secret", json.dumps(result))
        with patch.object(diag, "_resolve_relay_addresses", AsyncMock(side_effect=socket.gaierror("secret"))):
            self.assertEqual((await diag.RelayDiagnostics().check("s", "wss://relay.example"))["status"], "dns_failed")

    async def test_bounded_nostr_protocol_and_auth_never_signed(self):
        for responses, expected in (
            ([["CLOSED", "$sub", "restricted"]], "relay_restricted"),
            ([["AUTH", "challenge"], ["EOSE", "$sub"]], "relay_reachable"),
            ([["AUTH", "challenge"], ["NOTICE", "no"], ["AUTH", "challenge"], ["NOTICE", "no"]], "relay_restricted"),
            ([["EOSE", "wrong"]] * 4, "relay_unknown"),
            (["{"], "relay_unknown"),
            (["x" * (diag.MAX_BYTES+1)], "relay_unknown"),
        ):
            ws = SimpleNamespace(send=AsyncMock(), recv=AsyncMock())
            frames = iter(responses)
            async def recv():
                frame = next(frames)
                if isinstance(frame, list):
                    frame = [json.loads(ws.send.await_args.args[0])[1] if v == "$sub" else v for v in frame]
                    return json.dumps(frame)
                return frame
            ws.recv.side_effect = recv
            self.assertEqual(await diag.RelayDiagnostics()._protocol(ws), expected)
            self.assertLessEqual(ws.recv.await_count, diag.MAX_MESSAGES)
            ws.send.assert_awaited_once()

    async def test_independent_random_diagnostic_filter(self):
        ws = SimpleNamespace(send=AsyncMock(), recv=AsyncMock())
        ws.recv.return_value = json.dumps(["EOSE", "a" * 16])
        with patch.object(diag.secrets, "token_hex",
                          side_effect=["a" * 16, "b" * 64, "c" * 64]) as rng:
            result = await diag.RelayDiagnostics()._protocol(ws)
        self.assertEqual(result, "relay_reachable")
        self.assertEqual([c.args for c in rng.call_args_list],
                         [(8,), (32,), (32,)])
        self.assertEqual(json.loads(ws.send.await_args.args[0]), [
            "REQ", "a" * 16,
            {"ids": ["b" * 64], "#e": ["c" * 64], "limit": 1},
        ])
        ws.send.assert_awaited_once()

    async def test_protocol_timeout_preserves_classification(self):
        for auth, expected in (
            (False, "relay_unknown"),
            (True, "relay_restricted"),
        ):
            ws = SimpleNamespace(send=AsyncMock(), recv=AsyncMock())
            ws.recv.side_effect = (
                [json.dumps(["AUTH", "challenge"]), TimeoutError()]
                if auth else [TimeoutError()]
            )
            self.assertEqual(
                await diag.RelayDiagnostics()._protocol(ws), expected)
            ws.send.assert_awaited_once()

    async def test_timeout_and_cancellation_keep_resolver_admission(self):
        checker = diag.RelayDiagnostics()
        release = asyncio.Event()
        async def resolve(*args, **kwargs):
            await release.wait()
            return ["8.8.8.8"]
        with patch.object(diag, "_resolve_relay_addresses", side_effect=resolve),                 patch.object(diag, "DNS_TIMEOUT", .01), patch.object(diag, "_NoRedirectConnect") as connect:
            first = await checker.check("a", "wss://relay.example")
            self.assertEqual(first["status"], "dns_timeout")
            self.assertIn("a", checker.active)
            self.assertEqual((await checker.check("a", "wss://relay.example"))["status"], "busy")
            for key in ("b", "c"):
                task = asyncio.create_task(checker.check(key, "wss://relay.example"))
                await asyncio.sleep(.001)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
            self.assertEqual(len(checker.active), 3)
            self.assertEqual((await checker.check("d", "wss://relay.example"))["status"], "busy")
            release.set()
            for _ in range(10):
                await asyncio.sleep(0)
            self.assertFalse(checker.active)
            self.assertEqual((await checker.check("a", "wss://relay.example"))["status"], "busy")
            connect.assert_not_called()


class PrivateAndApiTests(unittest.IsolatedAsyncioTestCase):
    def relay(self, value="ws://100.64.1.2:18476/"):
        from backend import local_nwc_relay
        with patch.dict(os.environ, {"BOLT12_PAY_RELAY_NETWORK_TEST": "1",
                "BOLT12_PAY_RELAY_LEGACY_LOOPBACK": "0", "BOLT12_PAY_RELAY_PRIVATE_WSS_URL": ""}):
            relay = local_nwc_relay.LocalNwcRelay({
                local_nwc_relay.RELAY_ENABLED_KEY: True,
                local_nwc_relay.RELAY_CLIENT_URL_KEY: value,
                local_nwc_relay.RELAY_USE_PUBLIC_ADDRESS_KEY: False,
            })
        relay._state = "ready"
        relay._process = SimpleNamespace(returncode=None)
        return relay

    def test_private_proof_is_separate_bound_to_session_url_process_and_expiry(self):
        from backend import local_nwc_relay
        relay = self.relay()
        url = relay.private_probe_target()
        self.assertEqual(url, "ws://100.64.1.2:18476/")
        relay.set_public_wss_url("wss://relay.example/")
        public = relay.begin_public_probe("public")
        public_pending = relay._pending_probe
        with patch.object(local_nwc_relay.time, "monotonic", return_value=100) as clock:
            first = relay.begin_private_probe("a", url)
            self.assertEqual(first["url"], url.rstrip("/") + local_nwc_relay.PROBE_PATH)
            mac = lambda check: hmac.new(relay._probe_key, check["challenge"].encode(), "sha256").hexdigest()
            with self.assertRaises(ValueError):
                relay.begin_private_probe("b", url)
            self.assertFalse(relay.confirm_private_probe("b", url, mac(first)))
            self.assertFalse(relay.confirm_private_probe("a", url, mac(public)))
            second = relay.begin_private_probe("a", url)
            self.assertTrue(relay.confirm_private_probe("a", url, mac(second)))
            self.assertFalse(relay.confirm_private_probe("a", url, mac(second)))
            third = relay.begin_private_probe("a", url)
            clock.return_value += local_nwc_relay.PROBE_LIFETIME
            self.assertFalse(relay.confirm_private_probe("a", url, mac(third)))
            fourth = relay.begin_private_probe("a", url)
            relay._process = SimpleNamespace(returncode=None)
            self.assertFalse(relay.confirm_private_probe("a", url, mac(fourth)))
            fifth = relay.begin_private_probe("a", url)
            relay.public_address_selection = True
            self.assertFalse(relay.confirm_private_probe("a", url, mac(fifth)))
        self.assertEqual(relay._pending_probe, public_pending)
        self.assertFalse(relay.public_verified)

    async def test_routes_auth_csrf_no_public_proof_or_config_mutation(self):
        import httpx
        from backend import app as owner
        relay = self.relay("ws://192.168.1.2:18476/")
        with patch.object(owner.app.state, "local_nwc_relay", relay, create=True),                 patch.object(owner, "_is_pay_ui_configured", return_value=True),                 patch.object(owner, "_is_pay_session_valid", return_value=False) as auth,                 patch.object(owner.relay_diagnostics.diagnostics, "check", AsyncMock(return_value=diag._result("relay_reachable"))) as check:
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=owner.app),
                    base_url="http://wallet.example", cookies={"csrf_token":"fixture", owner.PAY_UI_COOKIE_NAME:"s"},
                    headers={"X-CSRF-Token":"fixture"}) as client:
                for path, body in (("diagnose", {"url":"wss://relay.example"}), ("private-probe", {}),
                                   ("private-probe/confirm", {"proof":"a"*64})):
                    endpoint = "/api/admin/relay/" + path
                    self.assertEqual((await client.post(endpoint, json=body)).status_code, 401)
                auth.return_value = True
                self.assertEqual((await client.post("/api/admin/relay/diagnose", json={"url":"wss://relay.example"},
                      headers={"X-CSRF-Token":"bad"})).status_code, 403)
                self.assertEqual((await client.post("/api/admin/relay/diagnose", json={"url":"wss://relay.example"},
                      headers={"Sec-Fetch-Site":"same-site"})).status_code, 403)
                check.assert_not_awaited()
                self.assertEqual((await client.post("/api/admin/relay/diagnose", json={"url":"wss://relay.example"})).json()["status"], "relay_reachable")
                check.assert_awaited_once_with("s", "wss://relay.example")
                request = (await client.post("/api/admin/relay/private-probe", json={"url":"ws://untrusted.invalid/"})).json()
                self.assertTrue(request["url"].startswith("ws://192.168.1.2:18476/"))
                proof = hmac.new(relay._probe_key, request["challenge"].encode(), "sha256").hexdigest()
                self.assertEqual((await client.post("/api/admin/relay/private-probe/confirm", json={"proof":proof})).json()["status"], "private_reachable")
                self.assertFalse(relay.public_verified)
                page = await client.get("/relay")
                csp = page.headers["content-security-policy"]
                self.assertIn("connect-src 'self' ws://192.168.1.2:18476;", csp)
                self.assertIn("frame-ancestors 'none'", csp)
                self.assertNotIn("wss://relay.example", csp)
                same = await client.post("/api/admin/relay/private-probe", headers={"Host":"192.168.1.2:8081"})
                self.assertEqual(same.json()["status"], "not_checkable")
                same_page = await client.get("/relay", headers={"Host":"192.168.1.2:8081"})
                self.assertIn("connect-src 'self';", same_page.headers["content-security-policy"])
