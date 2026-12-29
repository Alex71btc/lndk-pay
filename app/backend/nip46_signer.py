"""Bounded NIP-46 client. Notification client keys have a separate encrypted scope.

Uses existing coincurve, PyCryptodome and the DNS-pinned, TLS-verified relay
transport. Implements the bounded NIP-44 v2 short-message format using library
primitives, not custom elliptic-curve/cipher operations.
"""
import asyncio
import ssl
from websockets.exceptions import ConnectionClosed
import base64
import hashlib
import hmac
import json
import secrets
import time
from urllib.parse import parse_qs, urlsplit, urlencode

import coincurve
from Crypto.Cipher import ChaCha20
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

from backend import nip39
from backend.zap_relay_security import connect_public_zap_relay

MAX_PLAINTEXT = 30_000  # fits existing 64 KiB WebSocket limit, including envelope
SECONDS = 75
MAX_FRAMES = 256
PAIR_SECONDS = 300
PAIR_RELAYS = ("wss://relay.nip46.com", "wss://relay.nsec.app")


class SignerError(Exception):
    """Only predefined UI error codes; no remote text, URLs, keys or tokens."""


def parse_bunker(uri, *, allow_no_secret=False):
    if (not isinstance(uri, str) or not 1 <= len(uri) <= 2048 or not uri.isascii()
            or any(c.isspace() or ord(c) < 33 for c in uri)):
        raise ValueError("invalid bunker")
    parts = urlsplit(uri)
    if (parts.scheme != "bunker" or not nip39.HEX64.fullmatch(parts.netloc)
            or parts.path not in ("", "/") or parts.fragment):
        raise ValueError("invalid bunker")
    coincurve.PublicKeyXOnly(bytes.fromhex(parts.netloc))
    query = parse_qs(parts.query, strict_parsing=True, keep_blank_values=True, max_num_fields=9)
    if set(query) - {"relay", "secret"} or len(query.get("secret", [])) > 1:
        raise ValueError("invalid bunker parameters")
    secret = query.get("secret", [""])[0]
    if (not secret and not allow_no_secret) or len(secret) > 256 or any(ord(c) < 33 or ord(c) > 126 for c in secret):
        raise ValueError("invalid bunker secret")
    relays = nip39.publication_relays(query.get("relay", []), minimum=1, maximum=8)
    return parts.netloc, relays, secret


def conversation_key(private, peer):
    # NIP-44 uses the raw shared X coordinate, not coincurve's hashed ecdh().
    coincurve.PrivateKey(private)
    point = coincurve.PublicKey(b"\x02" + bytes.fromhex(peer))
    shared_x = point.multiply(private).format(compressed=True)[1:]
    return hmac.digest(b"nip44-v2", shared_x, "sha256")


def _pad_len(n):
    if not 1 <= n <= MAX_PLAINTEXT:
        raise ValueError("message too large")
    if n <= 32:
        return 32
    power = 1 << (n - 1).bit_length()
    chunk = 32 if power <= 256 else power // 8
    return ((n - 1) // chunk + 1) * chunk


def _keys(key, nonce):
    result = HKDFExpand(algorithm=hashes.SHA256(), length=76, info=nonce).derive(key)
    return result[:32], result[32:44], result[44:]


def encrypt(key, plaintext, *, nonce=None):
    raw = plaintext.encode("utf-8")
    n = len(raw)
    padded = n.to_bytes(2, "big") + raw + b"\x00" * (_pad_len(n) - n)
    nonce = secrets.token_bytes(32) if nonce is None else nonce
    if len(nonce) != 32:
        raise ValueError("invalid nonce")
    chacha, iv, mac = _keys(key, nonce)
    cipher = ChaCha20.new(key=chacha, nonce=iv).encrypt(padded)
    return base64.b64encode(b"\x02" + nonce + cipher + hmac.digest(mac, nonce + cipher, "sha256")).decode()


def decrypt(key, payload):
    if not isinstance(payload, str) or not 132 <= len(payload) <= 60_000:
        raise ValueError("invalid payload")
    raw = base64.b64decode(payload, validate=True)
    if len(raw) < 99 or raw[0] != 2:
        raise ValueError("invalid version")
    nonce, cipher, digest = raw[1:33], raw[33:-32], raw[-32:]
    chacha, iv, mac = _keys(key, nonce)
    if not hmac.compare_digest(digest, hmac.digest(mac, nonce + cipher, "sha256")):
        raise ValueError("invalid mac")
    padded = ChaCha20.new(key=chacha, nonce=iv).decrypt(cipher)
    length = int.from_bytes(padded[:2], "big")
    if len(padded) != 2 + _pad_len(length) or len(padded[2:2+length]) != length:
        raise ValueError("invalid padding")
    return padded[2:2+length].decode("utf-8")


class BunkerSession:
    def __init__(self, remote=None, *, private=None):
        self.private = coincurve.PrivateKey(private)
        self.pubkey = self.private.public_key_xonly.format().hex()
        self.remote = remote
        self.key = conversation_key(self.private.secret, remote) if remote else None
        self.sub = secrets.token_hex(12)
        self.started = int(time.time())
        self.frames = 0

    def message(self, payload):
        event = {"pubkey": self.pubkey, "kind": 24133, "created_at": int(time.time()),
                 "tags": [["p", self.remote]],
                 "content": encrypt(self.key, json.dumps(payload, separators=(",", ":"), ensure_ascii=False))}
        event["id"] = nip39.event_digest(event)
        event["sig"] = self.private.sign_schnorr(bytes.fromhex(event["id"])).hex()
        return event

    def request(self, method, params):
        request_id = secrets.token_hex(16)
        return request_id, self.message({"id": request_id, "method": method, "params": params})

    def decode(self, event, remote):
        # Verify the exact author and recipient before decryption.
        try:
            if (not isinstance(event, dict) or event.get("pubkey") != remote or not isinstance(remote, str) or not nip39.HEX64.fullmatch(remote)
                    or type(event.get("kind")) is not int or event["kind"] != 24133
                    or type(event.get("created_at")) is not int
                    or not self.started - 60 <= event["created_at"] <= int(time.time()) + 60
                    or not isinstance(event.get("tags"), list) or len(event["tags"]) > 32
                    or ["p", self.pubkey] not in event["tags"]
                    or not isinstance(event.get("content"), str) or len(event["content"]) > 60_000
                    or not nip39.HEX64.fullmatch(event.get("id", ""))
                    or not isinstance(event.get("sig"), str) or len(event["sig"]) != 128
                    or nip39.event_digest(event) != event["id"]
                    or not coincurve.PublicKeyXOnly(bytes.fromhex(remote)).verify(
                        bytes.fromhex(event["sig"]), bytes.fromhex(event["id"]))):
                return None
            key = self.key if self.remote == remote else conversation_key(self.private.secret, remote)
            response = json.loads(decrypt(key, event["content"]))
            return response if isinstance(response, dict) else None
        except (ValueError, KeyError, TypeError, RecursionError):
            return None

    def response(self, event, request_id):
        result = self.decode(event, self.remote)
        return result if result is not None and result.get("id") == request_id else None

    async def call(self, socket, method, params):
        request_id, event = self.request(method, params)
        await socket.send(json.dumps(["EVENT", event], separators=(",", ":"), ensure_ascii=False))
        while self.frames < MAX_FRAMES:
            self.frames += 1
            frame = json.loads(await socket.recv())
            if not isinstance(frame, list) or not frame:
                continue
            if (len(frame) >= 3 and frame[0] == "OK" and frame[1] == event["id"]
                    and frame[2] is not True):
                raise SignerError("signer_unavailable")
            if len(frame) >= 2 and frame[0] == "CLOSED" and frame[1] == self.sub:
                raise SignerError("signer_unavailable")
            if len(frame) != 3 or frame[:2] != ["EVENT", self.sub]:
                continue
            result = self.response(frame[2], request_id)
            if result is None:
                continue
            if result.get("result") == "auth_url":
                # Never navigate/fetch an arbitrary remote authorization URL.
                raise SignerError("signer_auth_required")
            if result.get("error"):
                raise SignerError("signer_declined")
            if not isinstance(result.get("result"), str):
                raise SignerError("signer_invalid")
            return result["result"]
        raise SignerError("signer_unavailable")


async def _subscribe(sock, session):
    filters = {"kinds":[24133], "#p":[session.pubkey], "since": session.started - 60}
    if session.remote:
        filters["authors"] = [session.remote]
    await sock.send(json.dumps(["REQ", session.sub, filters]))


async def _sign(sock, session, unsigned):
    request = {key: unsigned[key] for key in ("kind","created_at","tags","content")}
    result = await session.call(sock, "sign_event", [json.dumps(request, ensure_ascii=False, separators=(",", ":"))])
    return json.loads(result)


async def _bounded(run):
    try:
        return await asyncio.wait_for(run(), SECONDS)
    except SignerError:
        raise
    except Exception:
        raise SignerError("signer_unavailable") from None


async def _connect_bunker(uri, unsigned=None, *, allow_no_secret=False, progress=None, notification=False):
    """Discover the actual user key once; never reuse a one-time link."""
    try:
        remote, relays, secret = parse_bunker(uri,allow_no_secret=allow_no_secret)
    except (ValueError, TypeError):
        raise SignerError("signer_link_invalid") from None
    session = BunkerSession(remote)

    async def run():
        from contextlib import AsyncExitStack
        async with AsyncExitStack() as stack:
            sock = None
            if progress:
                progress("connecting")
            for relay in relays:
                try:
                    sock = await stack.enter_async_context(await connect_public_zap_relay(
                        relay, open_timeout=5, close_timeout=1))
                    break
                except Exception:
                    continue
            if sock is None:
                raise SignerError("signer_unavailable")
            await _subscribe(sock, session)
            if progress:
                progress("subscribed")
            result = await session.call(sock, "connect", [remote, secret, _permissions(notification),
                json.dumps({"name":_client_name(notification)})])
            if result != "ack" and (not secret or result != secret):
                raise SignerError("signer_declined")
            if progress:
                progress("response")
                progress("confirming")
            pubkey = await session.call(sock, "get_public_key", [])
            try:
                if not nip39.HEX64.fullmatch(pubkey):
                    raise ValueError("invalid public key")
                coincurve.PublicKeyXOnly(bytes.fromhex(pubkey))
            except (ValueError, TypeError):
                raise SignerError("signer_invalid") from None
            if unsigned is None:
                # The caller binds this ephemeral authorized client to the
                # authenticated onboarding plan; neither URI nor secret retained.
                return {"session":session, "relay":relay, "pubkey":pubkey}
            if pubkey != unsigned["pubkey"]:
                raise SignerError("signer_mismatch")
            return await _sign(sock, session, unsigned)

    return await _bounded(run)


async def sign_bunker(uri, unsigned):
    return await _connect_bunker(uri, unsigned)


async def discover_bunker(uri, *, allow_no_secret=False, progress=None, notification=False):
    return await _connect_bunker(uri,allow_no_secret=allow_no_secret,progress=progress,notification=notification)


async def sign_connected(connection, unsigned, *, reusable=False):
    """Reconnect the same ephemeral client, without replaying connect/secret."""
    if connection["pubkey"] != unsigned["pubkey"]:
        raise SignerError("signer_mismatch")

    async def run():
        session = connection["session"]
        # One bounded frame budget per central signing operation.
        if reusable:
            session.frames = 0
        # Drop old traffic; keep the original frame budget across both stages.
        session.sub = secrets.token_hex(12)
        session.started = int(time.time())
        async with await connect_public_zap_relay(connection["relay"], open_timeout=5, close_timeout=1) as sock:
            await _subscribe(sock, session)
            if await session.call(sock, "get_public_key", []) != unsigned["pubkey"]:
                raise SignerError("signer_mismatch")
            return await _sign(sock, session, unsigned)

    return await _bounded(run)


def _permissions(notification):
    return "nip04_encrypt,sign_event:4" if notification else "sign_event:10011"


def _client_name(notification):
    return "BOLT12 Pay Zap DM" if notification else "BOLT12 Pay"


def pairing_offer(relay, *, notification=False):
    """Client-initiated offer. Never put this URI in logs, URL fetches or storage."""
    if relay not in PAIR_RELAYS:
        raise SignerError("signer_link_invalid")
    session = BunkerSession()
    secret = secrets.token_hex(24)
    uri = "nostrconnect://" + session.pubkey + "?" + urlencode({
        "relay": relay, "secret": secret, "perms": _permissions(notification), "name": _client_name(notification)})
    return session, secret, uri


async def await_pairing(session, secret, relay, progress=None, *, alternate=None):
    ready_once = False

    def switch_before_offer():
        nonlocal session, secret, relay, alternate
        if ready_once or session.remote or alternate is None:
            return False
        session, secret, relay = alternate()
        alternate = None
        stage("alternate")
        return True

    def stage(value):
        if progress:
            progress(value)

    async def attempt():
        nonlocal ready_once
        session.sub = secrets.token_hex(12)
        stage("connecting")
        try:
            transport = await connect_public_zap_relay(relay, open_timeout=5, close_timeout=1)
        except asyncio.TimeoutError:
            stage("dns_timeout")
            raise
        stage("resolved")
        async with transport as sock:
            stage("ws_open")
            await _subscribe(sock, session)
            if session.remote:
                return await identify(sock)
            stage("subscribed")
            # Confirm that the relay processed this exact REQ before showing QR.
            async def read():
                while session.frames < MAX_FRAMES:
                    session.frames += 1
                    msg = json.loads(await sock.recv())
                    if isinstance(msg,list) and msg and msg[0] in ("AUTH","NOTICE"):
                        stage("auth_challenge" if msg[0]=="AUTH" else "notice")
                    if isinstance(msg,list) and len(msg)>=2 and msg[1]==session.sub:
                        if msg[0]=="EOSE":
                            return
                        if msg[0]=="CLOSED":
                            raise SignerError("signer_rejected")
                        if msg[0]=="EVENT":
                            buffered.append(msg)
                raise SignerError("signer_unavailable")
            buffered = []
            try:
                await asyncio.wait_for(read(), 10)
            except asyncio.TimeoutError:
                stage("no_eose")
                raise
            ready_once = True
            stage("ready")
            while session.frames < MAX_FRAMES:
                session.frames += 1
                frame = buffered.pop(0) if buffered else json.loads(await sock.recv())
                if not isinstance(frame,list):
                    continue
                if len(frame) >= 2 and frame[:2] == ["CLOSED", session.sub]:
                    raise SignerError("signer_rejected")
                if len(frame) != 3 or frame[:2] != ["EVENT", session.sub] or not isinstance(frame[2],dict):
                    continue
                event = frame[2]
                remote = event.get("pubkey")
                response = session.decode(event, remote)
                if response is None:
                    stage("invalid_response")
                    continue
                # Official NIP-46 response; older client-initiated connect
                # request is also supported (Amethyst upstream uses both).
                request_id = response.get("id")
                if not isinstance(request_id,str) or not 1 <= len(request_id) <= 256:
                    stage("invalid_id")
                    continue
                params = response.get("params")
                request = (bool(request_id) and response.get("method") == "connect" and isinstance(params,list)
                           and len(params) >= 2 and isinstance(params[1],str)
                           and hmac.compare_digest(params[1].encode(),secret.encode()))
                result = response.get("result")
                if not request and not ("method" not in response and isinstance(result,str) and not response.get("error")
                        and hmac.compare_digest(result.encode(),secret.encode())):
                    stage("unmatched")
                    continue
                stage("request" if request else "response")
                session.remote = remote
                session.key = conversation_key(session.private.secret, remote)
                if request:
                    await sock.send(json.dumps(["EVENT",session.message({"id":request_id,"result":"ack"})]))
                return await identify(sock)
            raise SignerError("signer_unavailable")

    async def identify(sock):
        stage("confirming")
        pubkey = await asyncio.wait_for(session.call(sock, "get_public_key", []), 30)
        try:
            if not nip39.HEX64.fullmatch(pubkey):
                raise ValueError("invalid key")
            coincurve.PublicKeyXOnly(bytes.fromhex(pubkey))
        except (ValueError,TypeError):
            raise SignerError("signer_invalid") from None
        return {"session":session, "relay":relay, "pubkey":pubkey}

    async def run():
        for number in range(3):
            try:
                return await attempt()
            except ssl.SSLError:
                raise SignerError("signer_unavailable") from None
            except SignerError as exc:
                if str(exc) != "signer_rejected" or number == 2 or not switch_before_offer():
                    raise
                continue
            except (ConnectionClosed, OSError, asyncio.TimeoutError) as exc:
                if isinstance(exc, asyncio.TimeoutError):
                    stage("transport_timeout")
                if number < 2 and switch_before_offer():
                    continue
                if isinstance(exc, ConnectionClosed) and exc.code not in (1000,1001,1006,1011,1012,1013):
                    raise SignerError("signer_rejected") from None
                if number == 2:
                    raise SignerError("signer_identity" if session.remote else "signer_unavailable") from None
                stage("reconnecting")
                await asyncio.sleep(1 << number)
    try:
        return await asyncio.wait_for(run(), PAIR_SECONDS)
    except SignerError:
        raise
    except asyncio.TimeoutError:
        raise SignerError("signer_expired") from None
    except Exception:
        raise SignerError("signer_unavailable") from None


async def notification_event(profile, recipient, plaintext, authorize):
    """Fixed operation only. No caller-supplied event, kind or RPC method."""
    from backend import zap_notifications
    from backend.app import _build_dm_event

    async def run():
        session = BunkerSession(profile["remote"], private=bytes.fromhex(profile["client"]))
        async with await connect_public_zap_relay(profile["relay"], open_timeout=5, close_timeout=1) as sock:
            await _subscribe(sock, session)
            if await session.call(sock, "get_public_key", []) != profile["pubkey"]:
                raise SignerError("signer_mismatch")
            authorize(False)
            content = await session.call(sock, "nip04_encrypt", [recipient, plaintext])
            data, iv = content.split("?iv=")
            if (len(content) > zap_notifications.MAX_CONTENT or
                    len(base64.b64decode(iv, validate=True)) != 16 or
                    len(base64.b64decode(data, validate=True)) != 16 * (1 + len(plaintext.encode()) // 16)):
                raise SignerError("signer_invalid")
            unsigned = _build_dm_event(recipient, content)
            authorize(True)
            signed = await _sign(sock, session, unsigned)
            if (not isinstance(signed, dict) or set(signed) != set(unsigned) | {"id","sig","pubkey"}
                    or any(signed[k] != v for k,v in unsigned.items())
                    or not zap_notifications.event_matches(signed, recipient, profile["pubkey"])):
                raise SignerError("signer_invalid")
            return signed

    return await _bounded(run)
