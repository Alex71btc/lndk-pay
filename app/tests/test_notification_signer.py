"""Real encrypted store, signed synthetic RPC frames and isolated Zap queue."""
import asyncio
import json
import time
import unittest
from unittest.mock import patch, AsyncMock

from backend import app as owner, config, nip46_signer as rpc
from test_notification_key_removal import NotifyKeyRemovalTests as Fixture
from test_nip46_signer import PEER, USER, PUB, LINK, REMOTE, signed
from test_integrated_zap_notifications import fixtures, RECIPIENT

BASE = "/api/admin/notification-signer/"
PAIR = "/api/admin/nip39/connection/"


class Socket:
    def __init__(self):
        self.methods = []
        self.failure = ""
        self.clients = set()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        pass

    async def send(self, raw):
        frame = json.loads(raw)
        if frame[0] == "REQ":
            self.sub = frame[1]
            return
        assert frame[0] == "EVENT" and frame[1]["kind"] == 24133
        client = frame[1]["pubkey"]
        self.clients.add(client)
        key = rpc.conversation_key(PEER.secret, client)
        req = json.loads(rpc.decrypt(key, frame[1]["content"]))
        method, params = req["method"], req["params"]
        self.methods.append(method)
        if method == "connect":
            assert params[:3] == [REMOTE, "synthetic", "nip04_encrypt,sign_event:4"]
            result = "ack"
        elif method == "get_public_key":
            result = REMOTE if self.failure == "identity" else PUB
        elif method == "nip04_encrypt":
            result = owner._nip04_encrypt(USER.secret.hex(), *params)
        else:
            assert method == "sign_event"
            event = json.loads(params[0])
            assert event["kind"] == 4
            if self.failure == "tamper":
                event["created_at"] += 1
            result = json.dumps(signed(event, USER))
        response = {"id":req["id"], "result":result}
        if method == self.failure:
            response["error"] = "denied"
        outer = signed({"kind":24133,"created_at":int(time.time()),"tags":[["p",client]],
                        "content":rpc.encrypt(key,json.dumps(response))},PEER)
        self.reply = json.dumps(["EVENT", self.sub, outer])

    async def recv(self):
        return self.reply


class SignerTests(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = Fixture.asyncSetUp

    async def post(self, url, **data):
        return await self.client.post(url, headers={**self.csrf,"Origin":"https://setup.invalid"},json=data)

    async def prepare(self):
        self.enterContext(patch.object(owner,"_nip39_central",{}))
        self.peer = Socket()
        self.socket = self.enterContext(patch.object(rpc,"connect_public_zap_relay",AsyncMock(return_value=self.peer)))
        interactive = await self.post(PAIR+"start",method="browser",pubkey=REMOTE)
        self.assertEqual(interactive.status_code,200)
        reply = await self.post(PAIR+"start?scope=notification",method="bunker",bunker=LINK)
        self.assertEqual(reply.status_code,200)
        record = next(v for k,v in owner._nip39_central.items() if k.startswith("notification:"))
        if record.get("task"):
            await record["task"]
        self.assertEqual(record["state"],"connected")
        self.selection = dict(mode="remote",revision="legacy",confirmed=True,pubkey=PUB,connection=record["id"])

    async def activate(self):
        await self.prepare()
        result = await self.post(BASE+"select",**self.selection)
        self.assertEqual(result.status_code,200,result.text)
        self.assertEqual(result.json()["pubkey"],PUB)
        self.assertEqual((await self.post(PAIR+"status")).json()["pubkey"],REMOTE)
        self.assertEqual((await self.post(PAIR+"status?scope=notification")).json()["state"],"disconnected")
        self.assertNotIn(owner._notification_profile()["client"],self.store.read_text()+result.text)
        self.assertNotIn("synthetic",self.store.read_text())
        self.assertEqual(self.raw["nostr_notify_nsec_encrypted"],owner._load_secret_store_raw()["nostr_notify_nsec_encrypted"])
        self.assertEqual(self.peer.methods,["connect","get_public_key","get_public_key","nip04_encrypt","sign_event"])
        self.peer.methods.clear()
        return result.json()["revision"]

    async def test_first_remote_pairing_without_personal_key(self):
        raw = dict(self.raw)
        raw.pop("nostr_notify_nsec_encrypted")
        owner._write_secret_store_raw(raw)
        await self.prepare()
        result = await self.post(BASE+"select", **self.selection)
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.json()["mode"], "remote")
        self.assertEqual(result.json()["options"]["personal"], "")
        self.assertEqual(owner._notification_identity(owner._notification_profile()), (PUB, ""))
        self.assertNotIn("nostr_notify_nsec_encrypted", owner._load_secret_store_raw())
        self.assertEqual(self.peer.methods[-3:], ["get_public_key", "nip04_encrypt", "sign_event"])

    async def test_remote_survives_personal_key_removal(self):
        revision = await self.activate()
        before = owner._load_secret_store_raw()
        removed = await Fixture.remove(self)
        self.assertEqual(removed.status_code, 200)
        self.assertEqual(owner._load_secret_store_raw(),
                         {k:v for k,v in before.items() if k != "nostr_notify_nsec_encrypted"})
        view = (await self.post(BASE+"status")).json()
        self.assertEqual((view["mode"],view["pubkey"],view["options"]["personal"]), ("remote",PUB,""))
        job, invoice, _, cfg = fixtures("lnd-default")
        digest = job["payment_hash"]
        job.update(notification_revision=revision,dm_prepare=True)
        cfg["pending_zaps"] = {digest:job}
        config.mutate_runtime_config(lambda current:current.update(cfg) or True)
        await owner._prepare_remote_dm(digest,job)
        event = config.load_config()["pending_zaps"][digest]["dm_event"]
        self.assertEqual((event["kind"],event["pubkey"]),(4,PUB))
        self.assertIn("21 sats",owner._nip04_decrypt(RECIPIENT,PUB,event["content"]))
        self.assertEqual(self.peer.methods,["get_public_key","nip04_encrypt","sign_event"])

    async def test_store_reload_queue_and_retry_same_event(self):
        revision = await self.activate()
        owner._nip39_central.clear()
        owner.PAY_SESSIONS.clear()
        with patch.object(owner,"NOSTR_SECRET_STORE_KEY",None):
            with self.assertRaises(ValueError):
                owner._notification_profile()
        job, invoice, _, cfg = fixtures("lnd-default")
        digest = job["payment_hash"]
        job.update(notification_revision=revision,dm_prepare=True)
        cfg["pending_zaps"] = {digest:job}
        config.mutate_runtime_config(lambda current:current.update(cfg) or True)
        self.socket.side_effect = OSError()
        await owner._prepare_remote_dm(digest,job)
        job = config.load_config()["pending_zaps"][digest]
        self.assertEqual(job["dm_attempts"],1)
        self.socket.side_effect = None
        await owner._prepare_remote_dm(digest,job)
        job = config.load_config()["pending_zaps"][digest]
        self.assertIn("21 sats",owner._nip04_decrypt(RECIPIENT,PUB,job["dm_event"]["content"]))
        self.assertEqual(len(self.peer.clients),1)
        publish=AsyncMock(side_effect=[[{"ok":False}],[{"ok":True}]])
        with patch.object(owner,"_publish_nostr_event",publish):
            await owner._deliver_zap_notification(job,invoice,None)
            self.assertTrue(job["dm_local_staged"])
            await owner._deliver_zap_notification(job,invoice,None)
        self.assertTrue(job["notification_published"])
        self.assertEqual(publish.await_args_list[0].args[1],publish.await_args_list[1].args[1])
        self.assertEqual(self.peer.methods,["get_public_key","nip04_encrypt","sign_event"])

    async def test_declined_tampered_and_wrong_identity(self):
        await self.prepare()
        for self.peer.failure in ("identity","nip04_encrypt","tamper","sign_event"):
            response = await self.post(BASE+"select",**self.selection)
            self.assertEqual(response.status_code,409)
            self.assertEqual(self.raw,owner._load_secret_store_raw())

    async def test_revoke_conflict_and_no_fallback(self):
        revision = await self.activate()
        self.assertEqual((await self.post(BASE+"select",**self.selection)).status_code,409)
        result = await self.post(BASE+"select",mode="off",confirmed=True,pubkey="",revision=revision)
        self.assertEqual(result.status_code,200)
        self.assertEqual(owner._notification_identity(owner._notification_profile()),("",""))
        job, invoice, _, cfg = fixtures("lnd-default")
        job["notification_revision"]=revision
        with patch.object(owner,"load_config",return_value=cfg):
            await owner._deliver_zap_notification(job,invoice,None)
        self.assertTrue(job["notification_skipped"])
        self.assertFalse(self.peer.methods)

    async def test_legacy_and_app_and_csrf(self):
        before=(await self.post(BASE+"status")).json()
        self.assertEqual(before["mode"],"personal")
        body=dict(mode="app",pubkey=before["options"]["app"],revision="legacy",confirmed=True)
        self.assertEqual((await self.client.post(BASE+"select",json=body)).status_code,403)
        self.assertEqual((await self.post(BASE+"select",**body)).json()["mode"],"app")
        self.assertEqual(owner._notification_identity(owner._notification_profile())[0],body["pubkey"])

    async def test_qr_permissions_and_dispatch_fence(self):
        _,_,uri=rpc.pairing_offer(rpc.PAIR_RELAYS[0],notification=True)
        self.assertIn("nip04_encrypt%2Csign_event%3A4",uri)
        self.assertNotIn("10011",uri)
        revision=await self.activate()
        job, invoice, _, cfg=fixtures("lnd-default")
        job.update(notification_revision=revision,dm_prepare=True)
        digest=job["payment_hash"]
        cfg["pending_zaps"]={digest:job}
        config.mutate_runtime_config(lambda current:current.update(cfg) or True)
        self.peer.failure="sign_event"
        await owner._prepare_remote_dm(digest,job)
        job=config.load_config()["pending_zaps"][digest]
        self.assertTrue(job["dm_sign_pending"])
        await owner._deliver_zap_notification(job,invoice,None)
        self.assertTrue(job["notification_skipped"])
        self.assertEqual(self.peer.methods.count("sign_event"),1)

    async def test_fresh_process_reopens_only_authorized_client(self):
        import subprocess
        import sys
        await self.activate()
        check = """
from backend import app as o
from pathlib import Path
import sys
o.SECRETS_JSON_PATH=Path(sys.argv[1])
o.NOSTR_SECRET_STORE_KEY=bytes([145])*32
p=o._notification_profile()
assert p["mode"]=="remote" and p["pubkey"]==sys.argv[2]
assert o.nip46_signer.BunkerSession(p["remote"],private=bytes.fromhex(p["client"])).pubkey==sys.argv[3]
assert not o._nip39_central and "secret" not in p
"""
        result=await asyncio.to_thread(subprocess.run,[sys.executable,"-c",check,str(self.store),PUB,
                                        next(iter(self.peer.clients))],capture_output=True,timeout=25)
        self.assertEqual(result.returncode,0)

    async def test_worker_stalled_signer_does_not_hold_receipt_or_revoke(self):
        revision=await self.activate()
        job, invoice, receipt_key, cfg=fixtures("lnd-default",mode="integrated")
        digest=job["payment_hash"]
        job.update(notification_revision=revision,settlement_detected_at=int(time.time()))
        cfg["pending_zaps"]={digest:job}
        config.mutate_runtime_config(lambda current:current.update(cfg) or True)
        blocked=asyncio.Event()
        async def stall(*args):
            blocked.set()
            await asyncio.Event().wait()
        with (patch.object(owner,"NOSTR_ZAP_NEXT_ATTEMPT_MONOTONIC",{}),
              patch.object(owner,"_lookup_invoice",AsyncMock(return_value=invoice)),
              patch.object(owner,"_sign_nostr_event",side_effect=lambda e:owner._sign_nostr_event_with_privkey(e,receipt_key)),
              patch.object(owner,"_publish_nostr_event",AsyncMock(return_value=[{"relay":job["relays"][0],"ok":True}])),
              patch.object(rpc,"notification_event",side_effect=stall)):
            await asyncio.wait_for(owner._process_pending_zaps_once(),2)
            await asyncio.wait_for(blocked.wait(),1)
            task=owner._notification_jobs[digest]
            self.assertTrue(config.load_config()["pending_zaps"][digest]["receipt_published"])
            response=await self.post(BASE+"select",mode="off",confirmed=True,pubkey="",revision=revision)
            self.assertEqual(response.status_code,200)
            await asyncio.gather(task,return_exceptions=True)
            self.assertNotIn("dm_event",config.load_config()["pending_zaps"][digest])
            self.assertNotIn(digest,owner._notification_jobs)
