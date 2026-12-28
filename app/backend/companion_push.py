from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import secrets
import socket
import sqlite3
import time
import unicodedata
from pathlib import Path
from typing import Any, Awaitable, Callable
from urllib.parse import urlparse

import aiohttp
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from py_vapid import Vapid
from pywebpush import WebPushException, webpush_async

from backend.public_addresses import is_public_address
from backend import wallet_rates


PAIRING_TTL_SECONDS = 10 * 60
BROWSER_ACTION_TTL_SECONDS = 10 * 60
BROWSER_ENVELOPE_VERSION = 1
BROWSER_ENVELOPE_INFO = b"bolt12-pay/browser-action/v1"
PUSH_TTL_SECONDS = 24 * 60 * 60
MAX_PUSH_ATTEMPTS = 12
VAPID_PRIVATE_KEY_FIELD = "companion_vapid_private_key"
MAX_PUSH_COMMENT_CHARS = 160
PUSH_ENRICHMENT_DELAY_SECONDS = 0
# Old versions did not record when a Phoenixd wallet was attached. Allow for
# polling and clock skew when identifying historical events in their queues.
LEGACY_PHOENIXD_QUEUE_GRACE_SECONDS = 5 * 60


class UnsafePushEndpointError(ValueError):
    pass


class _PublicOnlyResolver(aiohttp.abc.AbstractResolver):
    def __init__(self, delegate: aiohttp.abc.AbstractResolver | None = None):
        self._delegate = delegate or aiohttp.resolver.DefaultResolver()

    async def resolve(
        self,
        host: str,
        port: int = 0,
        family: socket.AddressFamily = socket.AF_INET,
    ):
        records = await self._delegate.resolve(host, port, family)
        if not records:
            raise OSError("Push endpoint did not resolve")
        for record in records:
            if not is_public_address(record["host"]):
                raise UnsafePushEndpointError(
                    "Push endpoint resolved to a non-public address"
                )
        return records

    async def close(self) -> None:
        await self._delegate.close()


class _NoRedirectSession:
    def __init__(self, session: aiohttp.ClientSession):
        self._session = session

    async def post(self, *args, **kwargs):
        kwargs["allow_redirects"] = False
        return await self._session.post(*args, **kwargs)


async def secure_webpush_async(**kwargs):
    # aiohttp bypasses the resolver for IP literals. Recheck saved endpoints too.
    _validate_push_destination(kwargs["subscription_info"]["endpoint"])
    connector = aiohttp.TCPConnector(resolver=_PublicOnlyResolver())
    async with aiohttp.ClientSession(connector=connector) as session:
        return await webpush_async(
            **kwargs,
            aiohttp_session=_NoRedirectSession(session),
        )



async def send_pairing_confirmation(
    *,
    pairing_token: str,
    device_token: str,
    endpoint: str,
    p256dh: str,
    auth: str,
    vapid_private_key: str,
    vapid_subject: str,
    sender: Callable[..., Awaitable[Any]] = secure_webpush_async,
) -> None:
    """Send the device credential only through encrypted WebPush."""
    subscription = validate_subscription(endpoint, p256dh, auth)

    if not pairing_token or not device_token:
        raise ValueError("Missing pairing credentials")

    payload = json.dumps(
        {
            "version": 1,
            "type": "pairing_confirmed",
            "pairing_token": pairing_token,
            "device_token": device_token,
        },
        separators=(",", ":"),
    )

    await sender(
        subscription_info={
            "endpoint": subscription["endpoint"],
            "keys": {
                "p256dh": subscription["p256dh"],
                "auth": subscription["auth"],
            },
        },
        data=payload,
        vapid_private_key=vapid_private_key,
        vapid_claims={"sub": vapid_subject},
        ttl=600,
        timeout=15,
        headers={"Urgency": "high"},
    )


async def send_browser_action_confirmation(
    *,
    action_type: str,
    action_nonce: str,
    endpoint: str,
    p256dh: str,
    auth: str,
    vapid_private_key: str,
    vapid_subject: str,
    sender: Callable[..., Awaitable[Any]] = secure_webpush_async,
) -> None:
    """Confirm a browser-authorized renewal or revocation over WebPush."""
    if action_type not in {"subscription_updated", "device_revoked"}:
        raise ValueError("Invalid browser action confirmation")
    if not _valid_capability(action_nonce):
        raise ValueError("Invalid browser action nonce")

    subscription = validate_subscription(endpoint, p256dh, auth)
    payload = json.dumps(
        {
            "version": 1,
            "type": action_type,
            "action_nonce": action_nonce,
        },
        separators=(",", ":"),
    )

    await sender(
        subscription_info={
            "endpoint": subscription["endpoint"],
            "keys": {
                "p256dh": subscription["p256dh"],
                "auth": subscription["auth"],
            },
        },
        data=payload,
        vapid_private_key=vapid_private_key,
        vapid_claims={"sub": vapid_subject},
        ttl=600,
        timeout=15,
        headers={"Urgency": "high"},
    )


def _connect(db_path: Path | str) -> sqlite3.Connection:
    connection = sqlite3.connect(db_path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def init_db(db_path: Path | str) -> None:
    with _connect(db_path) as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS companion_pairing_tokens (
                token_hash TEXT PRIMARY KEY,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS companion_browser_actions (
                nonce_hash TEXT PRIMARY KEY,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS companion_devices (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                endpoint TEXT NOT NULL UNIQUE,
                p256dh TEXT NOT NULL,
                auth TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                last_seen_at INTEGER,
                last_success_at INTEGER,
                last_error TEXT
            );

            CREATE TABLE IF NOT EXISTS companion_push_events (
                id TEXT PRIMARY KEY,
                payment_hash TEXT NOT NULL UNIQUE,
                payload TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS companion_push_deliveries (
                event_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                attempts INTEGER NOT NULL DEFAULT 0,
                next_attempt_at INTEGER NOT NULL,
                delivered_at INTEGER,
                last_error TEXT,
                PRIMARY KEY (event_id, device_id),
                FOREIGN KEY(event_id) REFERENCES companion_push_events(id)
                    ON DELETE CASCADE,
                FOREIGN KEY(device_id) REFERENCES companion_devices(id)
                    ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_companion_deliveries_due
            ON companion_push_deliveries(status, next_attempt_at);

            CREATE TABLE IF NOT EXISTS companion_phoenixd_push_start (
                backend_id TEXT PRIMARY KEY,
                started_at_ms INTEGER NOT NULL
            );
            """
        )
        columns={row[1] for row in connection.execute('PRAGMA table_info(companion_devices)')}
        if 'client_info' not in columns:
            connection.execute('ALTER TABLE companion_devices ADD COLUMN client_info TEXT')


ONCHAIN_COMPANION_VERSION = "1.2.0"
ONCHAIN_COMPANION_CODE = 18
ONCHAIN_CAPABILITY = "onchain_v1"


def validate_client_info(client):
    if client is None: return None
    if not isinstance(client,dict) or set(client)!={'version_name','version_code','capabilities'}:
        raise ValueError('Invalid Companion version information')
    version,code,caps=client['version_name'],client['version_code'],client['capabilities']
    if not isinstance(version,str) or not re.fullmatch(r'[A-Za-z0-9.+_-]{1,40}',version):
        raise ValueError('Invalid Companion version')
    if type(code) is not int or not 1<=code<=2147483647:
        raise ValueError('Invalid Companion version code')
    if not isinstance(caps,list) or len(caps)>16 or any(not isinstance(cap,str) or not re.fullmatch(r'[a-z0-9_]{1,40}',cap) for cap in caps):
        raise ValueError('Invalid Companion capabilities')
    return {'version_name':version,'version_code':code,'capabilities':sorted(set(caps))}


def client_compatibility(client):
    if client is None: return 'unknown'
    return 'ready' if client['version_code']>=ONCHAIN_COMPANION_CODE and ONCHAIN_CAPABILITY in client['capabilities'] else 'update_required'


def report_client(db_path,device_token,client,*,now=None):
    info=validate_client_info(client)
    if info is None: raise ValueError('Missing Companion version information')
    timestamp=int(time.time()) if now is None else int(now)
    with _connect(db_path) as connection:
        device=_device_for_token(connection,device_token)
        if device is None: raise PermissionError('Unknown companion device')
        connection.execute('UPDATE companion_devices SET client_info=?,last_seen_at=? WHERE id=?',
                           (json.dumps(info,separators=(',',':')),timestamp,device['id']))
    return {'onchain_support':client_compatibility(info)}


def phoenixd_push_start(db_path: Path | str, backend_id: str) -> int:
    """Remember when this app began observing the wallet, across restarts."""
    with _connect(db_path) as connection:
        row = connection.execute(
            "SELECT started_at_ms FROM companion_phoenixd_push_start WHERE backend_id = ?",
            (backend_id,),
        ).fetchone()
        if row is None:
            connection.execute(
                "INSERT OR IGNORE INTO companion_phoenixd_push_start (backend_id, started_at_ms) VALUES (?, ?)",
                (backend_id, time.time_ns() // 1_000_000),
            )
            row = connection.execute(
                "SELECT started_at_ms FROM companion_phoenixd_push_start WHERE backend_id = ?",
                (backend_id,),
            ).fetchone()
        return int(row["started_at_ms"])


def discard_legacy_phoenixd_deliveries(db_path: Path | str) -> None:
    """Stop historical events left in the queue by an older app version."""
    with _connect(db_path) as connection:
        connection.execute(
            """
            UPDATE companion_push_deliveries
            SET status = 'dead', last_error = 'Historical Phoenixd payment'
            WHERE status IN ('pending', 'retry') AND event_id IN (
                SELECT e.id
                FROM companion_push_events e
                JOIN tx_history h
                  ON h.backend_id = substr(e.payment_hash, 1, instr(e.payment_hash, ':') - 1)
                 AND h.payment_hash = substr(e.payment_hash, instr(e.payment_hash, ':') + 1)
                 AND h.direction = 'incoming'
                WHERE e.payment_hash GLOB 'phoenixd-*:*'
                  AND COALESCE(CAST(h.settled_at AS INTEGER), 0) < e.created_at - ?
            )
            """,
            (LEGACY_PHOENIXD_QUEUE_GRACE_SECONDS,),
        )


def stop_phoenixd_deliveries(db_path: Path | str, backend_id: str, *, delete_history: bool = False) -> None:
    prefix = backend_id + ":"
    with _connect(db_path) as connection:
        if delete_history:
            connection.execute("DELETE FROM tx_history WHERE backend_id = ?", (backend_id,))
            connection.execute(
                "DELETE FROM companion_push_events WHERE substr(payment_hash, 1, ?) = ?",
                (len(prefix), prefix),
            )
        else:
            connection.execute(
                """
                UPDATE companion_push_deliveries
                SET status = 'dead', last_error = 'Phoenixd connection paused or removed'
                WHERE status IN ('pending', 'retry') AND event_id IN (
                    SELECT id FROM companion_push_events WHERE substr(payment_hash, 1, ?) = ?
                )
                """,
                (len(prefix), prefix),
            )
        connection.execute("DELETE FROM companion_phoenixd_push_start WHERE backend_id = ?", (backend_id,))


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _valid_capability(value: str) -> bool:
    return bool(
        isinstance(value, str)
        and 32 <= len(value) <= 200
        and re.fullmatch(r"[A-Za-z0-9_-]+", value)
    )


def _decode_base64url(value: str, label: str, *, max_length: int = 200) -> bytes:
    if not value or len(value) > max_length:
        raise ValueError(f"Invalid {label}")
    try:
        padded = value + "=" * ((4 - len(value) % 4) % 4)
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise ValueError(f"Invalid {label}") from exc


def _encode_base64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def generate_vapid_private_key() -> str:
    vapid = Vapid()
    vapid.generate_keys()
    private_value = vapid.private_key.private_numbers().private_value
    return _encode_base64url(private_value.to_bytes(32, "big"))


def vapid_public_key(private_key: str) -> str:
    vapid = Vapid.from_string(private_key)
    raw_public_key = vapid.public_key.public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    return _encode_base64url(raw_public_key)


def decrypt_browser_action(
    envelope: str,
    vapid_private_key: str,
    *,
    now: int | None = None,
) -> dict[str, Any]:
    """Decrypt and validate an Android-to-browser action envelope."""
    if (
        not isinstance(envelope, str)
        or not 140 <= len(envelope) <= 6000
        or re.fullmatch(r"[A-Za-z0-9_-]+", envelope) is None
    ):
        raise ValueError("Invalid encrypted browser action")

    try:
        packed = _decode_base64url(
            envelope, "browser action", max_length=6000
        )
        if len(packed) < 1 + 65 + 16 + 12 + 16:
            raise ValueError("Invalid encrypted browser action")
        if packed[0] != BROWSER_ENVELOPE_VERSION:
            raise ValueError("Unsupported encrypted browser action")

        ephemeral_key = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), packed[1:66]
        )
        salt = packed[66:82]
        nonce = packed[82:94]
        ciphertext = packed[94:]

        private_bytes = _decode_base64url(
            str(vapid_private_key or ""), "VAPID private key"
        )
        if len(private_bytes) != 32:
            raise ValueError("Invalid VAPID private key")
        private_value = int.from_bytes(private_bytes, "big")
        private_key = ec.derive_private_key(private_value, ec.SECP256R1())
        shared_secret = private_key.exchange(ec.ECDH(), ephemeral_key)
        action_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=BROWSER_ENVELOPE_INFO,
        ).derive(shared_secret)
        plaintext = AESGCM(action_key).decrypt(
            nonce,
            ciphertext,
            BROWSER_ENVELOPE_INFO,
        )
        payload = json.loads(plaintext.decode("utf-8"))
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("Invalid encrypted browser action") from exc

    if not isinstance(payload, dict):
        raise ValueError("Invalid encrypted browser action")

    operation = payload.get("operation")
    required = {
        "pair": {
            "operation", "issued_at", "action_nonce", "pairing_token",
            "device_name", "endpoint", "p256dh", "auth",
        },
        "renew": {
            "operation", "issued_at", "action_nonce", "device_token",
            "endpoint", "p256dh", "auth",
        },
        "revoke": {
            "operation", "issued_at", "action_nonce", "device_token",
        },
    }.get(operation)
    optional={'client'} if operation in {'pair','renew'} else set()
    if required is None or not required<=set(payload) or set(payload)-required-optional:
        raise ValueError("Invalid encrypted browser action")

    timestamp = int(time.time()) if now is None else int(now)
    issued_at = payload.get("issued_at")
    if (
        isinstance(issued_at, bool)
        or not isinstance(issued_at, int)
        or issued_at > timestamp + 60
        or issued_at < timestamp - BROWSER_ACTION_TTL_SECONDS
    ):
        raise ValueError("Encrypted browser action expired")
    if not _valid_capability(payload.get("action_nonce")):
        raise ValueError("Invalid encrypted browser action")

    for key in required - {"issued_at"}:
        if not isinstance(payload.get(key), str) or not payload[key]:
            raise ValueError("Invalid encrypted browser action")
    if "pairing_token" in payload and not _valid_capability(payload["pairing_token"]):
        raise ValueError("Invalid encrypted browser action")
    if "device_token" in payload and not _valid_capability(payload["device_token"]):
        raise ValueError("Invalid encrypted browser action")
    if len(str(payload.get("device_name", ""))) > 80:
        raise ValueError("Invalid encrypted browser action")
    if len(str(payload.get("endpoint", ""))) > 1000:
        raise ValueError("Invalid encrypted browser action")
    if len(str(payload.get("p256dh", ""))) > 200:
        raise ValueError("Invalid encrypted browser action")
    if len(str(payload.get("auth", ""))) > 200:
        raise ValueError("Invalid encrypted browser action")

    if 'client' in payload: payload['client']=validate_client_info(payload['client'])
    return payload


def claim_browser_action(
    db_path: Path | str,
    action_nonce: str,
    *,
    now: int | None = None,
) -> None:
    if not _valid_capability(action_nonce):
        raise ValueError("Invalid browser action nonce")
    timestamp = int(time.time()) if now is None else int(now)
    nonce_hash = _hash_token(action_nonce)
    try:
        with _connect(db_path) as connection:
            connection.execute(
                "DELETE FROM companion_browser_actions WHERE expires_at < ?",
                (timestamp,),
            )
            connection.execute(
                """
                INSERT INTO companion_browser_actions(
                    nonce_hash, created_at, expires_at
                ) VALUES (?, ?, ?)
                """,
                (nonce_hash, timestamp, timestamp + BROWSER_ACTION_TTL_SECONDS),
            )
    except sqlite3.IntegrityError as exc:
        raise PermissionError("Browser action was already used") from exc


def release_browser_action(db_path: Path | str, action_nonce: str) -> None:
    if not _valid_capability(action_nonce):
        return
    with _connect(db_path) as connection:
        connection.execute(
            "DELETE FROM companion_browser_actions WHERE nonce_hash = ?",
            (_hash_token(action_nonce),),
        )


def _validate_push_destination(endpoint: str) -> str:
    endpoint = str(endpoint or "").strip()
    if not endpoint or len(endpoint) > 1000:
        raise UnsafePushEndpointError("Invalid push endpoint")
    try:
        parsed = urlparse(endpoint)
        hostname = parsed.hostname
        parsed.port  # Reject invalid ports before passing the URL to aiohttp.
    except ValueError as exc:
        raise UnsafePushEndpointError("Invalid push endpoint") from exc
    if (
        parsed.scheme.lower() != "https"
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
    ):
        raise UnsafePushEndpointError("Push endpoint must be a clean HTTPS URL")
    if hostname.rstrip(".").lower() == "localhost" or "%" in hostname:
        raise UnsafePushEndpointError("Local push endpoints are not accepted")
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass  # DNS names are validated by the connector at the point of use.
    else:
        if not is_public_address(hostname):
            raise UnsafePushEndpointError("Private-network push endpoints are not accepted")
    return endpoint


def validate_subscription(
    endpoint: str,
    p256dh: str,
    auth: str,
) -> dict[str, str]:
    endpoint = _validate_push_destination(endpoint)

    public_key = _decode_base64url(str(p256dh or "").strip(), "p256dh")
    auth_secret = _decode_base64url(str(auth or "").strip(), "auth")
    if len(public_key) != 65 or public_key[0] != 4:
        raise ValueError("Invalid p256dh")
    if len(auth_secret) != 16:
        raise ValueError("Invalid auth secret")

    return {
        "endpoint": endpoint,
        "p256dh": str(p256dh).strip(),
        "auth": str(auth).strip(),
    }


def create_pairing_token(
    db_path: Path | str,
    *,
    now: int | None = None,
) -> tuple[str, int]:
    timestamp = int(time.time()) if now is None else int(now)
    expires_at = timestamp + PAIRING_TTL_SECONDS
    token = secrets.token_urlsafe(32)
    with _connect(db_path) as connection:
        connection.execute(
            "DELETE FROM companion_pairing_tokens WHERE expires_at < ?",
            (timestamp,),
        )
        connection.execute(
            """
            INSERT INTO companion_pairing_tokens(token_hash, created_at, expires_at)
            VALUES (?, ?, ?)
            """,
            (_hash_token(token), timestamp, expires_at),
        )
    return token, expires_at


def register_device(
    db_path: Path | str,
    *,
    pairing_token: str,
    name: str,
    endpoint: str,
    p256dh: str,
    auth: str,
    now: int | None = None,
    include_rollback: bool = False,
    client: dict | None = None,
) -> dict[str, Any]:
    client=validate_client_info(client)
    timestamp = int(time.time()) if now is None else int(now)
    subscription = validate_subscription(endpoint, p256dh, auth)
    device_name = " ".join(str(name or "Android Companion").split())[:80]
    if not device_name:
        device_name = "Android Companion"
    pairing_hash = _hash_token(str(pairing_token or ""))
    device_token = secrets.token_urlsafe(32)
    device_token_hash = _hash_token(device_token)

    with _connect(db_path) as connection:
        connection.execute("BEGIN IMMEDIATE")
        pairing = connection.execute(
            """
            SELECT token_hash FROM companion_pairing_tokens
            WHERE token_hash = ? AND expires_at >= ?
            """,
            (pairing_hash, timestamp),
        ).fetchone()
        if pairing is None:
            raise PermissionError("Pairing token is invalid or expired")
        connection.execute(
            "DELETE FROM companion_pairing_tokens WHERE token_hash = ?",
            (pairing_hash,),
        )

        existing = connection.execute(
            "SELECT * FROM companion_devices WHERE endpoint = ?",
            (subscription["endpoint"],),
        ).fetchone()
        device_id = str(existing["id"]) if existing else secrets.token_urlsafe(12)
        created_at = int(existing["created_at"]) if existing else timestamp
        connection.execute(
            """
            INSERT INTO companion_devices(
                id, name, token_hash, endpoint, p256dh, auth, enabled,
                created_at, updated_at, last_seen_at, last_error
            ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, NULL)
            ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                token_hash = excluded.token_hash,
                endpoint = excluded.endpoint,
                p256dh = excluded.p256dh,
                auth = excluded.auth,
                enabled = 1,
                updated_at = excluded.updated_at,
                last_seen_at = excluded.last_seen_at,
                last_error = NULL
            """,
            (
                device_id,
                device_name,
                device_token_hash,
                subscription["endpoint"],
                subscription["p256dh"],
                subscription["auth"],
                created_at,
                timestamp,
                timestamp,
            ),
        )

        connection.execute('UPDATE companion_devices SET client_info=? WHERE id=?',
                           (json.dumps(client) if client is not None else None,device_id))

    result = {
        "id": device_id,
        "name": device_name,
        "device_token": device_token,
        "created_at": created_at,
    }
    if include_rollback:
        result["_rollback"] = dict(existing) if existing is not None else None
    return result


def _device_for_token(
    connection: sqlite3.Connection,
    device_token: str,
) -> sqlite3.Row | None:
    if not device_token:
        return None
    return connection.execute(
        "SELECT * FROM companion_devices WHERE token_hash = ?",
        (_hash_token(device_token),),
    ).fetchone()


def update_device_subscription(
    db_path: Path | str,
    *,
    device_token: str,
    endpoint: str,
    p256dh: str,
    auth: str,
    now: int | None = None,
    include_rollback: bool = False,
    client: dict | None = None,
) -> dict[str, Any]:
    client=validate_client_info(client)
    timestamp = int(time.time()) if now is None else int(now)
    subscription = validate_subscription(endpoint, p256dh, auth)
    with _connect(db_path) as connection:
        connection.execute("BEGIN IMMEDIATE")
        device = _device_for_token(connection, device_token)
        if device is None:
            raise PermissionError("Unknown companion device")
        try:
            connection.execute(
                """
                UPDATE companion_devices
                SET endpoint = ?, p256dh = ?, auth = ?, enabled = 1,
                    updated_at = ?, last_seen_at = ?, last_error = NULL
                WHERE id = ?
                """,
                (
                    subscription["endpoint"],
                    subscription["p256dh"],
                    subscription["auth"],
                    timestamp,
                    timestamp,
                    device["id"],
                ),
            )
        except sqlite3.IntegrityError as exc:
            raise ValueError("Push endpoint is already paired") from exc
        if client is not None:
            connection.execute('UPDATE companion_devices SET client_info=? WHERE id=?',(json.dumps(client),device['id']))
    result = {"id": device["id"], "name": device["name"], "enabled": True}
    if include_rollback:
        result["_rollback"] = dict(device)
    return result


def rollback_device_change(
    db_path: Path | str,
    *,
    current_device_token: str,
    previous: dict[str, Any] | None,
) -> bool:
    """Undo only the device row written with current_device_token."""
    with _connect(db_path) as connection:
        connection.execute("BEGIN IMMEDIATE")
        current = _device_for_token(connection, current_device_token)
        if current is None:
            return False
        if previous is None:
            cursor = connection.execute(
                "DELETE FROM companion_devices WHERE id = ? AND token_hash = ?",
                (current["id"], current["token_hash"]),
            )
            return cursor.rowcount > 0

        if str(previous.get("id") or "") != str(current["id"]):
            return False
        cursor = connection.execute(
            """
            UPDATE companion_devices
            SET name = ?, token_hash = ?, endpoint = ?, p256dh = ?, auth = ?,
                enabled = ?, created_at = ?, updated_at = ?, last_seen_at = ?,
                last_success_at = ?, last_error = ?, client_info = ?
            WHERE id = ? AND token_hash = ?
            """,
            (
                previous["name"],
                previous["token_hash"],
                previous["endpoint"],
                previous["p256dh"],
                previous["auth"],
                previous["enabled"],
                previous["created_at"],
                previous["updated_at"],
                previous["last_seen_at"],
                previous["last_success_at"],
                previous["last_error"],
                previous.get("client_info"),
                current["id"],
                current["token_hash"],
            ),
        )
    return cursor.rowcount > 0


def device_subscription(
    db_path: Path | str,
    device_token: str,
) -> dict[str, Any] | None:
    with _connect(db_path) as connection:
        device = _device_for_token(connection, device_token)
        if device is None:
            return None
        return {
            "id": device["id"],
            "name": device["name"],
            "endpoint": device["endpoint"],
            "p256dh": device["p256dh"],
            "auth": device["auth"],
        }


def unregister_device_token(db_path: Path | str, device_token: str) -> bool:
    with _connect(db_path) as connection:
        device = _device_for_token(connection, device_token)
        if device is None:
            return False
        connection.execute(
            "DELETE FROM companion_devices WHERE id = ?",
            (device["id"],),
        )
    return True


def list_devices(db_path: Path | str) -> list[dict[str, Any]]:
    with _connect(db_path) as connection:
        rows = connection.execute(
            """
            SELECT id, name, endpoint, enabled, created_at, updated_at,
                   last_seen_at, last_success_at, last_error, client_info
            FROM companion_devices
            ORDER BY created_at DESC
            """
        ).fetchall()
    devices = []
    for row in rows:
        item = dict(row)
        raw_client=item.pop('client_info')
        try: item['client']=validate_client_info(json.loads(raw_client)) if raw_client else None
        except (ValueError,TypeError): item['client']=None
        item['onchain_support']=client_compatibility(item['client'])
        item["enabled"] = bool(item["enabled"])
        item["push_service"] = urlparse(str(item.pop("endpoint"))).hostname or ""
        devices.append(item)
    return devices


def revoke_device(db_path: Path | str, device_id: str) -> bool:
    with _connect(db_path) as connection:
        cursor = connection.execute(
            "DELETE FROM companion_devices WHERE id = ?",
            (str(device_id or ""),),
        )
    return cursor.rowcount > 0


def _sanitize_payment_comment(value: Any) -> str:
    if not isinstance(value, str):
        return ""

    cleaned: list[str] = []
    pending_space = False
    for character in unicodedata.normalize("NFC", value):
        if character.isspace():
            pending_space = bool(cleaned)
            continue
        if unicodedata.category(character).startswith("C") and character != "\u200d":
            continue
        if pending_space:
            cleaned.append(" ")
            pending_space = False
        cleaned.append(character)

    comment = "".join(cleaned).strip()
    if len(comment) > MAX_PUSH_COMMENT_CHARS:
        comment = comment[:MAX_PUSH_COMMENT_CHARS].rstrip()
    return comment.rstrip("\u200d")


def _payment_comment_details(item: dict[str, Any]) -> tuple[str, str]:
    payer_note = _sanitize_payment_comment(item.get("payer_note"))
    if payer_note:
        return payer_note, "payer_note"

    method = str(item.get("method") or "").strip().lower()
    if method in {"lightning_address", "lnurl"}:
        comment = _sanitize_payment_comment(item.get("memo"))
        return (comment, "lnurl_comment") if comment else ("", "")
    if method == "keysend":
        comment = _sanitize_payment_comment(item.get("memo"))
        return (comment, "keysend_message") if comment else ("", "")
    if method == "bolt11_alias_fallback":
        memo = str(item.get("memo") or "")
        prefix = "BOLT11 alias fallback:"
        if memo.startswith(prefix):
            description = _sanitize_payment_comment(memo[len(prefix):])
            if description:
                return description, "invoice_description"
    return "", ""


def _payment_comment(item: dict[str, Any]) -> str:
    return _payment_comment_details(item)[0]


def payment_notification_comment(item: dict[str, Any]) -> str:
    """Return only comment text that is safe and useful in payment alerts."""
    return _payment_comment(item)


def _payment_payload(event_id: str, item: dict[str, Any]) -> str:
    payload_data = {
        "version": 1,
        "event_id": event_id,
        "type": "payment_received",
        "amount_sat": max(0, int(item.get("amount_sat") or 0)),
        "method": str(item.get("method") or "lightning")[:40],
        "payment_type": str(item.get("type") or "payment")[:40],
    }
    # The encrypted UnifiedPush payload may carry the public payment identifier,
    # which lets Android open the exact receiving row instead of the activity top.
    # Never include raw transaction metadata, private wallet IDs or preimages.
    payment_hash = str(item.get('payment_hash') or '').strip().lower()
    if re.fullmatch(r'[0-9a-f]{64}', payment_hash):
        payload_data['payment_hash'] = payment_hash
    backend_id = str(item.get('backend_id') or 'lnd-default')
    if backend_id == 'lnd-default':
        payload_data['backend'] = 'lnd'
    elif backend_id.startswith('phoenixd-'):
        payload_data['backend'] = 'phoenixd'
    comment, comment_source = _payment_comment_details(item)
    if comment:
        payload_data["comment"] = comment
        payload_data["comment_source"] = comment_source
    return json.dumps(
        payload_data,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def _initial_dispatch_delay(item: dict[str, Any]) -> int:
    method = str(item.get("method") or "").strip().lower()
    if not _payment_comment(item) and method in {"bolt11", "bolt12"}:
        return PUSH_ENRICHMENT_DELAY_SECONDS
    return 0


def queue_settled_payment(
    db_path: Path | str,
    item: dict[str, Any],
    *,
    now: int | None = None,
    allow_create: bool = True,
) -> bool:
    with _connect(db_path) as connection:
        connection.execute("BEGIN IMMEDIATE")
        return queue_settled_payment_in_transaction(connection, item, now=now, allow_create=allow_create)


def queue_settled_payment_in_transaction(
    connection, item: dict[str, Any], *, now: int | None = None, allow_create: bool = True,
) -> bool:
    """Enqueue using the caller's existing transaction; never commits or sends."""
    if item.get("direction") != "incoming" or item.get("status") != "settled":
        return False
    payment_hash = str(item.get("payment_hash") or "").strip()
    if not payment_hash:
        return False
    backend_id = item.get('backend_id', 'lnd-default')
    if backend_id != 'lnd-default':
        payment_hash = f'{backend_id}:{payment_hash}'
    timestamp = int(time.time()) if now is None else int(now)
    event_id = secrets.token_urlsafe(16)
    existing = connection.execute(
        """
        SELECT id, payload FROM companion_push_events
        WHERE payment_hash = ?
        """,
        (payment_hash,),
    ).fetchone()
    if existing is not None:
        event_id = str(existing["id"])
        payload = _payment_payload(event_id, item)
        if payload == existing["payload"]:
            return False
        cursor = connection.execute(
            """
            UPDATE companion_push_events
            SET payload = ?
            WHERE id = ?
              AND NOT EXISTS (
                  SELECT 1 FROM companion_push_deliveries
                  WHERE companion_push_deliveries.event_id = companion_push_events.id
                    AND (
                        status != 'pending'
                        OR attempts != 0
                        OR next_attempt_at <= ?
                    )
              )
            """,
            (payload, event_id, timestamp),
        )
        return cursor.rowcount > 0

    if not allow_create:
        return False

    payload = _payment_payload(event_id, item)
    connection.execute(
        """
        INSERT INTO companion_push_events(
            id, payment_hash, payload, created_at
        ) VALUES (?, ?, ?, ?)
        """,
        (event_id, payment_hash, payload, timestamp),
    )
    next_attempt_at = timestamp + _initial_dispatch_delay(item)
    connection.execute(
        """
        INSERT OR IGNORE INTO companion_push_deliveries(
            event_id, device_id, status, attempts, next_attempt_at
        )
        SELECT ?, id, 'pending', 0, ?
        FROM companion_devices
        WHERE enabled = 1
        """,
        (event_id, next_attempt_at),
    )
    connection.execute(
        """
        DELETE FROM companion_push_events
        WHERE created_at < ?
          AND NOT EXISTS (
              SELECT 1 FROM companion_push_deliveries
              WHERE companion_push_deliveries.event_id = companion_push_events.id
                AND companion_push_deliveries.status IN ('pending', 'retry')
          )
        """,
        (timestamp - 7 * 24 * 60 * 60,),
    )
    return True


def queue_onchain_event(db_path: Path | str, event: dict[str, Any], *, now: int | None = None) -> bool:
    """Queue the ledger's existing event ID through encrypted UnifiedPush.

    No transaction address, node ID, raw metadata or credentials leave the app.
    ntfy is supported as the paired device's existing UnifiedPush distributor.
    """
    from backend.wallet_notifications import STAGES
    if event.get('stage') not in STAGES or not re.fullmatch('[a-f0-9]{64}',str(event.get('id',''))):
        raise ValueError('Invalid on-chain event')
    if not re.fullmatch('[a-f0-9]{64}',str(event.get('txid',''))) or event.get('network') not in {'mainnet','testnet','testnet4','signet','regtest'}:
        raise ValueError('Invalid on-chain transaction')
    backend=event['backend_id']
    if type(event.get('amount_sat')) is not int or not 0<event['amount_sat']<=2100000000000000 or event.get('direction') not in {'incoming','outgoing'}:
        raise ValueError('Invalid on-chain amount')
    if backend!='lnd-default' and not backend.startswith('phoenixd-'):
        raise ValueError('Invalid notification wallet')
    timestamp=int(time.time()) if now is None else int(now)
    payload=json.dumps({'version':1,'type':'onchain_event','event_id':event['id'],
        'stage':event['stage'],'amount_sat':event['amount_sat'],'direction':event['direction'],
        'backend':'lnd' if backend=='lnd-default' else 'phoenixd','network':event['network'],
        'txid':event['txid']},separators=(',',':'))
    with _connect(db_path) as connection:
        connection.execute('BEGIN IMMEDIATE')
        inserted=connection.execute('''INSERT OR IGNORE INTO companion_push_events
            (id,payment_hash,payload,created_at) VALUES (?,?,?,?)''',
            (event['id'],backend+':onchain:'+event['id'],payload,event['created_at'])).rowcount
        if not inserted: return False
        connection.execute('''INSERT OR IGNORE INTO companion_push_deliveries
            (event_id,device_id,status,attempts,next_attempt_at)
            SELECT ?,id,'pending',0,? FROM companion_devices WHERE enabled=1 AND created_at<=?''',
            (event['id'],timestamp,event['created_at']))
    return True


def _exception_status(error: BaseException) -> int | None:
    response = getattr(error, "response", None)
    for attribute in ("status", "status_code"):
        value = getattr(response, attribute, None)
        if isinstance(value, int):
            return value
    return None


def _retry_delay(attempts: int) -> int:
    return min(15 * (2 ** max(0, min(attempts - 1, 8))), 60 * 60)


async def refresh_requested_rates(db_path, cache):
    """Use the existing push worker/cache; never run inside payment dispatch."""
    try:
        with _connect(db_path) as connection:
            rows=connection.execute('SELECT client_info FROM companion_devices WHERE enabled=1').fetchall()
        needed=set()
        for row in rows:
            try:
                client=validate_client_info(json.loads(row['client_info'])) if row['client_info'] else None
            except (ValueError,TypeError):
                continue
            for capability in (client or {}).get('capabilities',[]):
                if capability.startswith('fiat_') and capability[5:] in wallet_rates.FIAT:
                    needed.add(capability[5:])
        for code in sorted(needed):
            try:
                # RateCache owns freshness, provider cooldown and all network I/O.
                await cache.get(code,provider='kraken',fallback=True)
            except Exception:
                pass  # Failure must not stop other currencies or notification delivery.
    except sqlite3.Error:
        pass


def _with_cached_fiat(db_path, payload, now, currency=None):
    """Optional current estimates, never a provider request or historical write."""
    data = json.loads(payload)
    if data.get('type') not in {'payment_received', 'onchain_event'}:
        return payload
    try:
        with _connect(db_path) as connection:
            rows = connection.execute("SELECT currency,rate,fetched_at FROM wallet_provider_rates "
                                      "WHERE day='current' AND rate IS NOT NULL AND fetched_at>? AND fetched_at<=? "
                                      "ORDER BY fetched_at DESC,provider", (now-300, now)).fetchall()
        rates = {}
        timestamps = {}
        from decimal import Decimal, InvalidOperation
        for row in rows:
            code = row['currency']
            if code not in wallet_rates.FIAT or code in rates or currency is not None and code != currency:
                continue
            try:
                if len(str(row['rate']))>40:
                    continue
                value = Decimal(row['rate'])
                if not value.is_finite() or not Decimal('0.00000001') <= value <= Decimal('1e15'):
                    continue
            except (InvalidOperation, ValueError, TypeError):
                continue
            rates[code] = format(value,'f')
            timestamps[code] = row['fetched_at']
        if rates:
            data['fiat'] = {'rates': rates, 'as_of': min(timestamps.values()), 'fetched_at': timestamps}
            enriched = json.dumps(data, separators=(',', ':'), ensure_ascii=False)
            # Keep within the existing Web Push envelope, including encryption overhead.
            if len(enriched.encode('utf-8')) <= 3500:
                return enriched
    except sqlite3.Error:
        pass  # Older databases and missing caches must never block notifications.
    return payload


async def dispatch_due(
    db_path: Path | str,
    *,
    vapid_private_key: str,
    vapid_subject: str,
    limit: int = 20,
    sender: Callable[..., Awaitable[Any]] = secure_webpush_async,
    now: int | None = None,
    allow_delivery: Callable[[str], bool] | None = None,
) -> int:
    timestamp = int(time.time()) if now is None else int(now)
    with _connect(db_path) as connection:
        rows = connection.execute(
            """
            SELECT d.event_id, d.device_id, d.attempts, e.payload, e.payment_hash,
                   c.endpoint, c.p256dh, c.auth, c.client_info
            FROM companion_push_deliveries d
            JOIN companion_push_events e ON e.id = d.event_id
            JOIN companion_devices c ON c.id = d.device_id
            WHERE d.status IN ('pending', 'retry')
              AND d.next_attempt_at <= ?
              AND c.enabled = 1
            ORDER BY d.next_attempt_at, e.created_at
            LIMIT ?
            """,
            (timestamp, max(1, min(int(limit), 100))),
        ).fetchall()

    delivered = 0
    for row in rows:
        if allow_delivery and not allow_delivery(row["payment_hash"]):
            continue
        if ":" in row["payment_hash"]:
            # A previous send in this batch can yield to a pause or removal.
            with _connect(db_path) as connection:
                due = connection.execute(
                    """SELECT 1 FROM companion_push_deliveries
                       WHERE event_id = ? AND device_id = ? AND status IN ('pending', 'retry')""",
                    (row["event_id"], row["device_id"]),
                ).fetchone()
            if not due:
                continue
        attempts = int(row["attempts"]) + 1
        try:
            currency = None
            try:
                client = validate_client_info(json.loads(row['client_info'])) if row['client_info'] else None
                choices = [cap[5:] for cap in (client or {}).get('capabilities', [])
                           if cap.startswith('fiat_') and cap[5:] in wallet_rates.FIAT]
                if len(choices) == 1:
                    currency = choices[0]
            except (ValueError, TypeError):
                pass
            data = _with_cached_fiat(db_path, row["payload"], timestamp, currency)
            await sender(
                subscription_info={
                    "endpoint": row["endpoint"],
                    "keys": {
                        "p256dh": row["p256dh"],
                        "auth": row["auth"],
                    },
                },
                data=data,
                vapid_private_key=vapid_private_key,
                vapid_claims={"sub": vapid_subject},
                ttl=PUSH_TTL_SECONDS,
                timeout=15,
                headers={"Urgency": "high"},
            )
        except Exception as error:
            status_code = _exception_status(error)
            detail = type(error).__name__
            if isinstance(error, WebPushException):
                detail = "WebPush delivery failed"
            unsafe_endpoint = isinstance(error, UnsafePushEndpointError)
            redirected = status_code is not None and 300 <= status_code < 400
            permanent = (
                unsafe_endpoint
                or redirected
                or status_code in {400, 404, 410}
                or attempts >= MAX_PUSH_ATTEMPTS
            )
            with _connect(db_path) as connection:
                connection.execute(
                    """
                    UPDATE companion_push_deliveries
                    SET status = ?, attempts = ?, next_attempt_at = ?, last_error = ?
                    WHERE event_id = ? AND device_id = ?
                      AND status IN ('pending', 'retry')
                    """,
                    (
                        "dead" if permanent else "retry",
                        attempts,
                        timestamp + _retry_delay(attempts),
                        detail,
                        row["event_id"],
                        row["device_id"],
                    ),
                )
                if unsafe_endpoint or redirected or status_code in {400, 404, 410}:
                    connection.execute(
                        """
                        UPDATE companion_devices
                        SET enabled = 0, updated_at = ?, last_error = ?
                        WHERE id = ?
                        """,
                        (timestamp, detail, row["device_id"]),
                    )
            continue

        with _connect(db_path) as connection:
            connection.execute(
                """
                UPDATE companion_push_deliveries
                SET status = 'delivered', attempts = ?, delivered_at = ?,
                    last_error = NULL
                WHERE event_id = ? AND device_id = ?
                  AND status IN ('pending', 'retry')
                """,
                (attempts, timestamp, row["event_id"], row["device_id"]),
            )
            connection.execute(
                """
                UPDATE companion_devices
                SET last_success_at = ?, updated_at = ?, last_error = NULL
                WHERE id = ?
                """,
                (timestamp, timestamp, row["device_id"]),
            )
        delivered += 1
    return delivered
