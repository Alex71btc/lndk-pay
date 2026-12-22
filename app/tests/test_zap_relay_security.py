import asyncio
import socket
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from websockets.exceptions import RedirectHandshake, SecurityError

from backend import zap_relay_security as security


def dns_records(*addresses):
    return [
        (socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (address, 443, 0, 0))
        if ":" in address else
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (address, 443))
        for address in addresses
    ]


class ZapRelaySecurityTests(unittest.IsolatedAsyncioTestCase):

    def test_nonpublic_addresses_are_rejected(self):
        addresses = [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "::",
            "::1",
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:8.8.8.8",
        ]

        for address in addresses:
            with self.subTest(address=address):
                self.assertFalse(
                    security._is_public_address(address)
                )

    def test_public_addresses_are_allowed(self):
        self.assertTrue(
            security._is_public_address("8.8.8.8")
        )
        self.assertTrue(
            security._is_public_address("2606:4700:4700::1111")
        )

    async def test_mixed_dns_results_are_rejected(self):
        with (
            patch.object(
                security,
                "_resolve_relay_addresses",
                AsyncMock(return_value=["8.8.8.8", "127.0.0.1"]),
            ),
            patch.object(security, "_NoRedirectConnect") as connect,
        ):
            with self.assertRaises(SecurityError):
                await security.connect_public_zap_relay(
                    "wss://relay.example",
                    open_timeout=5,
                    close_timeout=1,
                )

            connect.assert_not_called()

    async def test_public_dns_results_pin_a_canonical_address(self):
        cases = (
            (("8.8.8.8",), "8.8.8.8"),
            (("::ffff:8.8.8.8",), "8.8.8.8"),
            (("8.8.8.8", "::ffff:808:808"), "8.8.8.8"),
            (("2606:4700:4700::1111", "::ffff:8.8.8.8"), "8.8.8.8"),
            (("2606:4700:4700::1111", "8.8.8.8"), "8.8.8.8"),
            (("2606:4700:4700::1111",), "2606:4700:4700::1111"),
        )
        for addresses, pinned in cases:
            with (
                self.subTest(addresses=addresses),
                patch.object(asyncio.get_running_loop(), "getaddrinfo",
                             AsyncMock(return_value=dns_records(*addresses))) as resolve,
                patch.object(security, "_NoRedirectConnect") as connect,
            ):
                await security.connect_public_zap_relay(
                    "wss://relay.example:443/notes", open_timeout=5, close_timeout=1,
                )
                resolve.assert_awaited_once_with(
                    "relay.example", 443, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP,
                )
                self.assertEqual(connect.call_args.kwargs["host"], pinned)
                self.assertEqual(connect.call_args.kwargs["server_hostname"], "relay.example")
                self.assertEqual(connect.call_args.args, ("wss://relay.example:443/notes",))

    async def test_dns_results_are_deduplicated_after_canonicalization(self):
        records = dns_records("::ffff:808:808", "8.8.8.8", "2606:4700:4700::1111",
                              "::ffff:8.8.8.8", "2606:4700:4700:0:0:0:0:1111", "1.1.1.1")
        with patch.object(asyncio.get_running_loop(), "getaddrinfo", AsyncMock(return_value=records)):
            self.assertEqual(await security._resolve_relay_addresses("relay.example", 443),
                             ["8.8.8.8", "2606:4700:4700::1111", "1.1.1.1"])

    async def test_dns_results_still_require_every_address_to_be_public(self):
        for addresses in (
            (),
            ("::ffff:127.0.0.1",),
            ("::ffff:10.0.0.1",),
            ("::ffff:169.254.1.1",),
            ("::ffff:240.0.0.1",),
            ("::ffff:8.8.8.8", "192.168.1.1"),
            ("8.8.8.8", "::ffff:192.168.1.1"),
            ("1.1.1.1", "2002:0808:0808::1"),
            ("1.1.1.1", "2001:0000:4136:e378:8000:63bf:3fff:fdd2"),
            ("::ffff:8.8.8.8%eth0",),
        ):
            with (
                self.subTest(addresses=addresses),
                patch.object(asyncio.get_running_loop(), "getaddrinfo",
                             AsyncMock(return_value=dns_records(*addresses))),
                patch.object(security, "_NoRedirectConnect") as connect,
            ):
                with self.assertRaisesRegex(SecurityError, "must resolve to public addresses"):
                    await security.connect_public_zap_relay(
                        "wss://relay.example", open_timeout=5, close_timeout=1,
                    )
                connect.assert_not_called()

    async def test_mapped_ipv6_literal_keeps_its_previous_policy(self):
        with patch.object(security, "_resolve_relay_addresses", AsyncMock()) as resolve:
            with self.assertRaisesRegex(SecurityError, "must resolve to public addresses"):
                await security.connect_public_zap_relay(
                    "wss://[::ffff:8.8.8.8]/", open_timeout=5, close_timeout=1,
                )
            resolve.assert_not_awaited()

    async def test_redirect_cannot_reconnect_after_pinned_tls_attempt(self):
        protocol = SimpleNamespace(
            handshake=AsyncMock(side_effect=RedirectHandshake("wss://other.example/")),
            fail_connection=lambda: None,
            wait_closed=AsyncMock(),
            origin=None, available_extensions=None, available_subprotocols=None, extra_headers=None,
        )
        loop = asyncio.get_running_loop()
        with (
            patch.object(loop, "getaddrinfo", AsyncMock(return_value=dns_records("::ffff:8.8.8.8"))) as resolve,
            patch.object(loop, "create_connection", AsyncMock(return_value=(None, protocol))) as connect,
        ):
            connection = await security.connect_public_zap_relay(
                "wss://relay.example/v1", open_timeout=5, close_timeout=1,
            )
            with self.assertRaisesRegex(SecurityError, "redirects are not allowed"):
                await connection
            resolve.assert_awaited_once()
            connect.assert_awaited_once()
            self.assertEqual(connect.await_args.args[1:], ("8.8.8.8", 443))
            self.assertEqual(connect.await_args.kwargs, {"ssl": True, "server_hostname": "relay.example"})
            handshake_uri = protocol.handshake.await_args.args[0]
            self.assertEqual((handshake_uri.host, handshake_uri.path), ("relay.example", "/v1"))
            protocol.wait_closed.assert_awaited_once()

    async def test_public_ip_is_pinned_and_tls_hostname_preserved(self):
        with (
            patch.object(
                security,
                "_resolve_relay_addresses",
                AsyncMock(return_value=["8.8.8.8"]),
            ),
            patch.object(security, "_NoRedirectConnect") as connect,
        ):
            await security.connect_public_zap_relay(
                "wss://relay.example/",
                open_timeout=5,
                close_timeout=1,
            )

            connect.assert_called_once_with(
                "wss://relay.example/",
                host="8.8.8.8",
                port=443,
                server_hostname="relay.example",
                open_timeout=5,
                close_timeout=1,
                max_size=64 * 1024,
                max_queue=4,
            )

    def test_redirects_are_rejected(self):
        connection = object.__new__(security._NoRedirectConnect)

        with self.assertRaises(SecurityError):
            connection.handle_redirect("wss://other.example")

    async def test_rejected_receipt_has_no_unguarded_fallback(self):
        from backend import app as backend
        with (
            patch.object(
                backend,
                "connect_public_zap_relay",
                AsyncMock(side_effect=SecurityError("Rejected")),
            ),
            patch.object(backend.websockets, "connect") as connect,
        ):
            result = await backend._publish_nostr_event_to_relay(
                "wss://relay.example",
                {"id": "test", "kind": 9735},
            )

            self.assertFalse(result["ok"])
            connect.assert_not_called()
