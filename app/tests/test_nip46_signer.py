"""NIP-44 official vector and synthetic NIP-46 RPC; no real relay or identity."""
import asyncio
import json
import time
import unittest
from unittest.mock import patch
from urllib.parse import urlencode

import coincurve
from backend import nip39, nip46_signer as signer

PEER = coincurve.PrivateKey(bytes.fromhex("21"*32))
USER = coincurve.PrivateKey(bytes.fromhex("22"*32))
REMOTE = PEER.public_key_xonly.format().hex()
PUB = USER.public_key_xonly.format().hex()
LINK = "bunker://" + REMOTE + "?" + urlencode({"relay":"wss://public.example.org","secret":"synthetic"})
UNSIGNED = {"pubkey":PUB,"kind":10011,"created_at":int(time.time()),"tags":[["i","nip05:example.org","alice"]],"content":""}


def signed(event, private):
    event = {**event,"pubkey":private.public_key_xonly.format().hex()}
    event["id"] = nip39.event_digest(event)
    event["sig"] = private.sign_schnorr(bytes.fromhex(event["id"])).hex()
    return event


class Peer:
    def __init__(self, *, mismatch=False, decline=False, expected=UNSIGNED):
        self.methods = []
        self.frames = []
        self.mismatch = mismatch
        self.decline = decline
        self.expected = expected
        self.clients = set()
    async def __aenter__(self): return self
    async def __aexit__(self,*args): return False
    async def send(self, raw):
        frame = json.loads(raw)
        if frame[0] == "REQ":
            self.sub = frame[1]
            return
        assert frame[0] == "EVENT"
        event = frame[1]
        assert event["kind"] == 24133 and ["p",REMOTE] in event["tags"]
        self.clients.add(event["pubkey"])
        assert event["id"] == nip39.event_digest(event)
        assert coincurve.PublicKeyXOnly(bytes.fromhex(event["pubkey"])).verify(bytes.fromhex(event["sig"]),bytes.fromhex(event["id"]))
        key = signer.conversation_key(PEER.secret,event["pubkey"])
        request = json.loads(signer.decrypt(key,event["content"]))
        method = request["method"]
        self.methods.append(method)
        if method == "connect":
            assert request["params"][:3] == [REMOTE,"synthetic","sign_event:10011"]
            result = "ack"
        elif method == "get_public_key":
            result = REMOTE if self.mismatch else PUB
        else:
            assert method == "sign_event"
            actual = json.loads(request["params"][0])
            if self.expected is not None:
                assert actual == {k:v for k,v in self.expected.items() if k != "pubkey"}
            result = json.dumps(signed(actual,USER))
        payload = {"id":request["id"],"result":result}
        if self.decline:
            payload = {"id":request["id"],"error":"synthetic refusal"}
        outer = {"kind":24133,"created_at":int(time.time()),"tags":[["p",event["pubkey"]]],
                 "content":signer.encrypt(key,json.dumps(payload))}
        valid = signed(outer,PEER)
        # Both authentic wrong-ID responses and forged signatures must be ignored.
        wrong = signed({**outer,"content":signer.encrypt(key,json.dumps({**payload,"id":"wrong"}))},PEER)
        other_recipient = signed({**outer,"tags":[["p",PUB]]},PEER)
        self.frames += [["EVENT",self.sub,{**valid,"sig":"00"*64}],
                        ["EVENT",self.sub,other_recipient],["EVENT",self.sub,wrong],["EVENT",self.sub,valid]]
    async def recv(self): return json.dumps(self.frames.pop(0))


class Nip46Tests(unittest.IsolatedAsyncioTestCase):
    def test_nip44_official_vector(self):
        one = (1).to_bytes(32,"big")
        two = coincurve.PrivateKey((2).to_bytes(32,"big")).public_key_xonly.format().hex()
        key = signer.conversation_key(one,two)
        self.assertEqual(key.hex(),"c41c775356fd92eadc63ff5a0dc1da211b268cbea22316767095b2871ea1412d")
        expected = "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABee0G5VSK0/9YypIObAtDKfYEAjD35uVkHyB0F4DwrcNaCXlCWZKaArsGrY6M9wnuTMxWfp1RTN9Xga8no+kF5Vsb"
        self.assertEqual(signer.encrypt(key,"a",nonce=one),expected)
        self.assertEqual(signer.decrypt(key,expected),"a")
        with self.assertRaises(ValueError):
            signer.decrypt(key,expected[:-4]+"AAAA")

    def test_link_validation(self):
        self.assertEqual(signer.parse_bunker(LINK),(REMOTE,["wss://public.example.org"],"synthetic"))
        for uri in (LINK.split("&")[0], LINK.replace("public.example.org","127.0.0.1"),
                    LINK.replace("wss%3A","ws%3A"), LINK+"&secret=other", LINK+"&relay=wss://localhost"):
            with self.subTest(uri=uri), self.assertRaises(ValueError):
                signer.parse_bunker(uri)

    async def test_native_rpc_distinct_user_key_and_signed_response(self):
        peer = Peer()
        async def open_socket(*args,**kwargs): return peer
        with patch.object(signer,"connect_public_zap_relay",side_effect=open_socket):
            event = await signer.sign_bunker(LINK,UNSIGNED)
        self.assertEqual(peer.methods,["connect","get_public_key","sign_event"])
        self.assertEqual(nip39.validate_event(event,PUB)["id"],nip39.event_digest(UNSIGNED))

    async def test_discover_and_resume_one_ephemeral_client_without_link_reuse(self):
        peer = Peer()
        async def open_socket(*args,**kwargs): return peer
        with patch.object(signer,"connect_public_zap_relay",side_effect=open_socket):
            connection = await signer.discover_bunker(LINK)
            self.assertEqual(connection["pubkey"],PUB)
            self.assertEqual(set(connection),{"session","relay","pubkey"})
            event = await signer.sign_connected(connection,UNSIGNED)
        self.assertEqual(peer.methods,["connect","get_public_key","get_public_key","sign_event"])
        self.assertEqual(len(peer.clients),1)
        self.assertEqual(event["id"],nip39.event_digest(UNSIGNED))

    async def test_wrong_identity_and_refusal_do_not_request_event(self):
        for peer, reason in ((Peer(mismatch=True),"signer_mismatch"),(Peer(decline=True),"signer_declined")):
            async def open_socket(*args,**kwargs): return peer
            with patch.object(signer,"connect_public_zap_relay",side_effect=open_socket):
                with self.assertRaisesRegex(signer.SignerError,reason):
                    await signer.sign_bunker(LINK,UNSIGNED)
            self.assertNotIn("sign_event",peer.methods)

    async def test_timeout_does_not_repeat_rpc(self):
        peer = Peer()
        async def stall():
            await asyncio.sleep(10)
        peer.recv = stall
        async def open_socket(*args,**kwargs): return peer
        with patch.object(signer,"connect_public_zap_relay",side_effect=open_socket),patch.object(signer,"SECONDS",0.05):
            with self.assertRaisesRegex(signer.SignerError,"signer_unavailable"):
                await signer.sign_bunker(LINK,UNSIGNED)
        self.assertEqual(peer.methods,["connect"])


class PairPeer(Peer):
    """Client-initiated handshake with fresh transport key and distinct user."""
    def __init__(self, secret, *, legacy=False, expected=None):
        super().__init__(expected=expected)
        self.secret = secret
        self.legacy = legacy
        self.offered = False
        self.ack = False

    async def send(self, raw):
        frame = json.loads(raw)
        if frame[0] == "REQ" and not self.offered:
            self.offered = True
            self.sub = frame[1]
            self.asserted_filter = frame[2]
            client = frame[2]["#p"][0]
            key = signer.conversation_key(PEER.secret,client)
            def response(payload):
                return signed({"kind":24133,"created_at":int(time.time()),"tags":[["p",client]],
                    "content":signer.encrypt(key,json.dumps(payload))},PEER)
            valid_payload = {"id":"pair","result":self.secret}
            if self.legacy:
                valid_payload = {"id":"pair","method":"connect","params":[PUB,self.secret]}
            valid = response(valid_payload)
            self.frames += [["EOSE",self.sub],["EVENT",self.sub,response({"id":"spoof","result":"wrong"})],
                            ["EVENT",self.sub,{**valid,"sig":"00"*64}],["EVENT",self.sub,valid]]
            return
        if frame[0] == "EVENT":
            event = frame[1]
            message = json.loads(signer.decrypt(signer.conversation_key(PEER.secret,event["pubkey"]),event["content"]))
            if message == {"id":"pair","result":"ack"}:
                self.ack = True
                return
        await super().send(raw)


class ClientPairingTests(unittest.IsolatedAsyncioTestCase):
    async def test_qr_secret_signed_peer_and_reusable_signing(self):
        for legacy in (False,True):
            session, secret, uri = signer.pairing_offer(signer.PAIR_RELAYS[0])
            self.assertIn("nostrconnect://"+session.pubkey,uri)
            self.assertIn("secret="+secret,uri)
            self.assertIn("sign_event%3A10011",uri)
            peer = PairPeer(secret,legacy=legacy,expected=UNSIGNED)
            async def open_socket(*args,**kwargs): return peer
            with patch.object(signer,"connect_public_zap_relay",side_effect=open_socket):
                connection = await signer.await_pairing(session,secret,signer.PAIR_RELAYS[0])
                self.assertEqual(connection["pubkey"],PUB)
                self.assertNotIn("authors",peer.asserted_filter)
                self.assertEqual(peer.ack,legacy)
                for _ in range(2):
                    event = await signer.sign_connected(connection,UNSIGNED,reusable=True)
                    self.assertEqual(nip39.validate_event(event,PUB)["id"],nip39.event_digest(UNSIGNED))
            self.assertEqual(peer.methods,["get_public_key","get_public_key","sign_event","get_public_key","sign_event"])
            self.assertEqual(len(peer.clients),1)

    async def test_pairing_deadline_and_cancel(self):
        session, secret, _ = signer.pairing_offer(signer.PAIR_RELAYS[0])
        peer = Peer()
        async def stall():
            await asyncio.sleep(10)
        peer.recv=stall
        async def open_socket(*args,**kwargs): return peer
        with patch.object(signer,"connect_public_zap_relay",side_effect=open_socket),patch.object(signer,"PAIR_SECONDS",0.03):
            with self.assertRaisesRegex(signer.SignerError,"signer_expired"):
                await signer.await_pairing(session,secret,signer.PAIR_RELAYS[0])
        with self.assertRaises(signer.SignerError):
            signer.pairing_offer("wss://127.0.0.1")

    def test_bunker_variants_and_link_types(self):
        for suffix in ("", "&secret=synthetic"):
            uri = LINK.split("&")[0].replace("?", "/?") + suffix
            self.assertEqual(signer.parse_bunker(uri,allow_no_secret=True)[0],REMOTE)
        for scheme in ("nostrconnect","primalconnect","https","nostr+walletconnect"):
            with self.assertRaises(ValueError):
                signer.parse_bunker(LINK.replace("bunker:",scheme+":"),allow_no_secret=True)

    async def test_delayed_independent_handshake_and_test_signature(self):
        # Independent wire encoder: OpenSSL ECDH, stdlib HKDF expansion,
        # cryptography ChaCha20. No app helper constructs the connect response.
        import base64, hashlib, hmac
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
        for delay in (30,120,240):
            session, secret, _ = signer.pairing_offer(signer.PAIR_RELAYS[0])
            start=session.started
            other=ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(),bytes.fromhex("02"+session.pubkey))
            shared=ec.derive_private_key(int.from_bytes(PEER.secret,"big"),ec.SECP256K1()).exchange(ec.ECDH(),other)
            prk=hmac.digest(b"nip44-v2",shared,"sha256")
            nonce=bytes(range(32))
            keys=block=b""
            for index in (1,2,3):
                block=hmac.digest(prk,block+nonce+bytes([index]),"sha256")
                keys+=block
            raw=json.dumps({"id":"7bd6ca65-5190-4593-b680-2dff7aa5938d","result":secret,"error":None},separators=(",",":")).encode()
            self.assertTrue(96<len(raw)<=128)
            padded=len(raw).to_bytes(2,"big")+raw.ljust(128,b"\0")
            cipher=Cipher(algorithms.ChaCha20(keys[:32],bytes(4)+keys[32:44]),mode=None).encryptor().update(padded)
            wire=base64.b64encode(b"\2"+nonce+cipher+hmac.digest(keys[44:76],nonce+cipher,"sha256")).decode()
            event={"kind":24133,"created_at":start+delay,"pubkey":REMOTE,"tags":[["p",session.pubkey]],"content":wire}
            canonical=[0,REMOTE,start+delay,24133,event["tags"],wire]
            event["id"]=hashlib.sha256(json.dumps(canonical,separators=(",",":")).encode()).hexdigest()
            event["sig"]=PEER.sign_schnorr(bytes.fromhex(event["id"])).hex()
            phases=[]
            class IndependentPeer(Peer):
                async def send(self, raw):
                    frame=json.loads(raw)
                    await super().send(raw)
                    if frame[0]=="REQ" and not self.methods:
                        self.frames.extend([["EOSE",self.sub],["EVENT",self.sub,event],["EVENT",self.sub,event]])
            peer=IndependentPeer(expected=UNSIGNED)
            async def connect(*args,**kwargs): return peer
            with patch.object(signer,"connect_public_zap_relay",side_effect=connect),patch.object(time,"time",return_value=start+delay):
                binding=await signer.await_pairing(session,secret,signer.PAIR_RELAYS[0],phases.append)
                result=await signer.sign_connected(binding,UNSIGNED,reusable=True)
                self.assertEqual(nip39.validate_event(result,PUB)["id"],nip39.event_digest(UNSIGNED))
                self.assertEqual(peer.methods,["get_public_key","get_public_key","sign_event"])
                self.assertEqual(phases,["connecting","resolved","ws_open","subscribed","ready","response","confirming"])

    async def test_disconnect_before_scan_and_during_key_query(self):
        for after in ("ready","confirming"):
            client,secret,_=signer.pairing_offer(signer.PAIR_RELAYS[0])
            phases=[]
            class Interrupt(PairPeer):
                async def recv(self):
                    if phases[-1]==after:
                        raise ConnectionResetError()
                    return await super().recv()
            first=Interrupt(secret)
            second=PairPeer(secret) if after=="ready" else Peer()
            it=iter([first,second])
            async def connect(*a,**kw): return next(it)
            with patch.object(signer,"connect_public_zap_relay",side_effect=connect):
                binding=await signer.await_pairing(client,secret,signer.PAIR_RELAYS[0],phases.append,
                    alternate=lambda:self.fail("Must not switch a released offer"))
            self.assertIn("reconnecting",phases)
            self.assertEqual(binding["pubkey"],PUB)
            self.assertNotIn("sign_event",first.methods+second.methods)

    async def test_auth_notice_before_eose_and_subscription_rejection(self):
        for rejected in (False,True):
            session, secret, uri = signer.pairing_offer(signer.PAIR_RELAYS[0],notification=True)
            class Relay(PairPeer):
                async def send(self, raw):
                    await super().send(raw)
                    if json.loads(raw)[0]=="REQ":
                        self.frames[:0]=[["AUTH","challenge"],["NOTICE","notice"],["EOSE","wrong"]]
                        if rejected:
                            self.frames.insert(3,["CLOSED",self.sub,"auth-required"])
            peer=Relay(secret)
            async def connect(*args,**kwargs): return peer
            phases=[]
            with patch.object(signer,"connect_public_zap_relay",side_effect=connect):
                attempt=signer.await_pairing(session,secret,signer.PAIR_RELAYS[0],phases.append)
                if rejected:
                    with self.assertRaisesRegex(signer.SignerError,"signer_rejected"):
                        await attempt
                    self.assertNotIn("ready",phases)
                else:
                    self.assertEqual((await attempt)["pubkey"],PUB)
                    self.assertLess(phases.index("auth_challenge"),phases.index("ready"))
                    self.assertLess(phases.index("notice"),phases.index("ready"))

    async def test_cancel_at_each_pairing_phase(self):
        for phase in ("connecting","subscribed","ready","confirming"):
            client,secret,_=signer.pairing_offer(signer.PAIR_RELAYS[0])
            gate=asyncio.Event()
            phases=[]
            class Block(PairPeer):
                async def recv(self):
                    if phases[-1]==phase:
                        gate.set()
                        await asyncio.Future()
                    return await super().recv()
            peer=Block(secret)
            async def connect(*a,**kw):
                if phase=="connecting":
                    gate.set()
                    await asyncio.Future()
                return peer
            with patch.object(signer,"connect_public_zap_relay",side_effect=connect):
                task=asyncio.create_task(signer.await_pairing(client,secret,signer.PAIR_RELAYS[0],phases.append))
                await asyncio.wait_for(gate.wait(),2)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
            self.assertNotIn("sign_event",peer.methods)
