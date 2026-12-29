"""WP4b targeted negative tests. Run with pytest -k test_wp4b_ only.

Uses the existing synthetic NIP-39 API fixture; no real Nostr relays or payments.
"""
import asyncio
import httpx
from unittest.mock import patch
from test_nip39 import Nip39ApiTests, PUB, PRIVATE
from test_nip46_signer import LINK
from backend import app as owner


class WP4bSecurityEdges(Nip39ApiTests):
    async def test_wp4b_logout_while_remote_signature_pending(self):
        self.setup_addresses()
        entered = asyncio.Event()
        release = asyncio.Event()

        async def delayed_sign(connection, unsigned, **kwargs):
            entered.set()
            try:
                await release.wait()
            except asyncio.CancelledError:
                # Simulate a remote signer whose reply arrives despite local cancellation.
                pass
            return owner._sign_nostr_event_with_privkey(unsigned, PRIVATE)

        with (patch.object(owner.nip46_signer, "discover_bunker", return_value={"pubkey": PUB}),
              patch.object(owner.nip46_signer, "sign_connected", side_effect=delayed_sign)):
            started = await self.central("start", method="bunker", bunker=LINK)
            self.assertEqual(started.status_code, 200, started.text)
            record = next(iter(owner._nip39_central.values()))
            if record.get("task"):
                await record["task"]
            linked = (await self.central("status")).json()
            view = await self.address_read()
            plan = (await self.prepare_external(view)).json()
            pending = asyncio.create_task(self.complete_external(
                plan, method="session", connection=linked["connection"]))
            await asyncio.wait_for(entered.wait(), 2)
            logout = await self.client.post("/api/auth/logout")
            self.assertEqual(logout.status_code, 200, logout.text)
            release.set()
            try:
                result = await asyncio.wait_for(pending, 3)
                self.assertNotEqual(result.status_code, 200, result.text)
            except asyncio.CancelledError:
                pass
            self.assertFalse(self.published(), "A revoked signer must not publish")
            await asyncio.sleep(0)
            self.assertFalse(owner._nip39_central, "Logout must revoke the connection")

    async def test_wp4b_second_session_cannot_use_connected_signer(self):
        with patch.object(owner.nip46_signer, "discover_bunker", return_value={"pubkey": PUB}):
            started = await self.central("start", method="bunker", bunker=LINK)
            self.assertEqual(started.status_code, 200, started.text)
            record = next(iter(owner._nip39_central.values()))
            if record.get("task"):
                await record["task"]
            linked = (await self.central("status")).json()
            self.assertEqual(linked["state"], "connected")
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=owner.app),
                base_url="https://setup.invalid") as other:
                login = await other.post("/api/auth/login", json={"password": "synthetic-nip39-password"})
                self.assertEqual(login.status_code, 200, login.text)
                other_csrf = {"X-CSRF-Token": other.cookies["csrf_token"]}
                status = await other.post("/api/admin/nip39/connection/status", headers=other_csrf)
                self.assertEqual(status.status_code, 200, status.text)
                self.assertEqual(status.json()["state"], "disconnected")
                takeover = await other.post("/api/admin/nip39/connection/end", headers=other_csrf,
                    json={"connection": linked["connection"]})
                self.assertEqual(takeover.status_code, 200, takeover.text)
                self.assertEqual(takeover.json()["state"], "disconnected")
            original = (await self.central("status")).json()
            self.assertEqual(original["state"], "connected")
            self.assertEqual(original["connection"], linked["connection"])
