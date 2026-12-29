"""Remove only the personal notification envelope, using real temporary storage."""
import copy
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

import bech32
import httpx
from backend import app as owner, config

PRIVATE = "42"*32
SERVER = "43"*32
PUB = owner._derive_pubkey_from_privkey_hex(PRIVATE)
NSEC = bech32.bech32_encode("nsec",bech32.convertbits(bytes.fromhex(PRIVATE),8,5))
URL = "/api/admin/nostr-notify-key/remove"


class NotifyKeyRemovalTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        path = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.store = path/"secrets.json"
        cfg = path/"config.json"
        self.key = b"\x91"*32
        self.enterContext(patch.object(config,"CONFIG_PATH",cfg))
        self.enterContext(patch.multiple(owner,APP_DATA_DIR=path,CONFIG_DIR=path,
            CONFIG_JSON_PATH=cfg,DB_PATH=path/"wallet.db",SECRETS_JSON_PATH=self.store,
            NOSTR_SECRET_STORE_KEY=self.key,PAY_UI_PASSWORD="",PAY_SESSIONS={},
            NWC_SESSIONS={},NOSTR_NAME_MAP={},_LOGIN_FAILURES={},_LOGIN_LOCKOUTS={},LOGIN_FAILURE_DELAY_MS=0))
        self.enterContext(patch.dict(os.environ,{"NOSTR_NOTIFY_NSEC":"","NOSTR_SERVER_PRIVKEY":""}))
        config.save_config({"identity_map":{"alice":{"nostr_pubkey":PUB,"nip05_enabled":True}}})
        config.initialize_ui_password("synthetic-notification-removal")
        self.raw = {"_encryption":{"version":1,"provider":"local-file-v1","test":"preserve"},
                    "nostr_notify_nsec_encrypted":owner._encrypt_nostr_secret(NSEC,self.key,"nostr_notify_nsec"),
                    "nostr_server_privkey_encrypted":owner._encrypt_nostr_secret(SERVER,self.key,"nostr_server_privkey"),
                    "unrelated_setting":{"preserve":True}}
        field = owner.companion_push.VAPID_PRIVATE_KEY_FIELD
        self.raw[field+"_encrypted"] = owner._encrypt_nostr_secret("synthetic-companion",self.key,field)
        owner._write_secret_store_raw(self.raw)
        self.refresh = self.enterContext(patch.object(owner,"_refresh_nostr_identity_access",AsyncMock(return_value=True)))
        self.client = await self.enterAsyncContext(httpx.AsyncClient(
            transport=httpx.ASGITransport(app=owner.app),base_url="https://setup.invalid"))
        response = await self.client.post("/api/auth/login",json={"password":"synthetic-notification-removal"})
        self.assertEqual(response.status_code,200)
        self.csrf = {"X-CSRF-Token":self.client.cookies["csrf_token"]}

    async def remove(self, **fields):
        return await self.client.post(URL,headers=self.csrf,json={"pubkey":PUB,"confirmed":True,**fields})

    async def test_only_notification_envelope_removed_and_persistent(self):
        before = config.load_config()
        response = await self.client.get("/api/admin/nostr-status")
        self.assertEqual(response.json()["notify_key_removal"],"available")
        result = await self.remove()
        self.assertEqual(result.status_code,200,result.text)
        self.assertFalse(result.json()["status"]["notify_key_configured"])
        self.assertEqual(result.json()["status"]["server_pubkey_hex"],owner._derive_pubkey_from_privkey_hex(SERVER))
        self.assertTrue(result.json()["access_refreshed"])
        self.assertIn("no-store",result.headers["cache-control"])
        self.assertEqual(owner._load_secret_store_raw(),{k:v for k,v in self.raw.items() if k!="nostr_notify_nsec_encrypted"})
        # The existing fallback signer is retained; no NWC/identity/config mutation.
        self.assertEqual(owner._notification_signing_privkey_hex(),SERVER)
        self.assertEqual(config.load_config(),before)
        self.refresh.assert_awaited_once()
        self.assertEqual((await self.remove()).status_code,409)

    async def test_auth_csrf_cancel_and_stale_key_do_not_write(self):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=owner.app),base_url="https://setup.invalid") as anonymous:
            response = await anonymous.post(URL,json={"pubkey":PUB,"confirmed":True})
            self.assertEqual(response.status_code,401)
        self.assertEqual((await self.client.post(URL,json={"pubkey":PUB,"confirmed":True})).status_code,403)
        self.assertEqual((await self.remove(confirmed=False)).status_code,422)
        self.assertEqual((await self.remove(pubkey=owner._derive_pubkey_from_privkey_hex(SERVER))).status_code,409)
        self.assertEqual(owner._load_secret_store_raw(),self.raw)
        self.refresh.assert_not_awaited()

    async def test_environment_locked_and_legacy_refuse_without_removing_shadowed_key(self):
        with patch.dict(os.environ,{"NOSTR_NOTIFY_NSEC":NSEC}):
            result = await self.remove()
            self.assertEqual(result.json()["detail"]["code"],"notification_key.environment")
            status = await self.client.get("/api/admin/nostr-status")
            self.assertEqual(status.json()["notify_key_removal"],"environment")
        with patch.object(owner,"NOSTR_SECRET_STORE_KEY",None):
            result = await self.remove()
            self.assertEqual(result.json()["detail"]["code"],"notification_key.locked")
        config.mutate_runtime_config(lambda cfg:cfg.update({"nostr_notify_nsec":NSEC}) or True)
        result = await self.remove()
        self.assertEqual(result.json()["detail"]["code"],"notification_key.legacy")
        self.assertEqual(owner._load_secret_store_raw(),self.raw)
        self.refresh.assert_not_awaited()

    async def test_corrupt_other_field_blocks_and_access_failure_reports_committed(self):
        corrupted = copy.deepcopy(self.raw)
        corrupted["nostr_server_privkey_encrypted"]["tag"] = "invalid"
        owner._write_secret_store_raw(corrupted)
        result = await self.remove()
        self.assertEqual(result.status_code,503)
        self.assertEqual(owner._load_secret_store_raw(),corrupted)
        owner._write_secret_store_raw(self.raw)
        self.refresh.return_value = False
        result = await self.remove()
        self.assertEqual(result.status_code,200)
        self.assertFalse(result.json()["access_refreshed"])
        self.assertNotIn("nostr_notify_nsec_encrypted",owner._load_secret_store_raw())
