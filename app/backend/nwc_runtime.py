from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import math
import os
import random
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import websockets
import httpx
from bolt11 import decode as decode_bolt11
from bolt11.exceptions import Bolt11Exception
from coincurve import PublicKeyXOnly
from fastapi import HTTPException

from .nwc import (
    _derive_nostr_pubkey_from_privkey_hex, load_connections, relay_access_token,
    relay_binding, relay_assignment, replace_relay_assignment, get_nwc_connection, confirm_relay_store,
)
from . import nwc_budget, nwc_history
from .local_nwc_relay import LocalNwcRelay
from .payment_outcomes import PaymentRejected

_nwc_tasks: dict[str | None, asyncio.Task] = {}
_nwc_task_bindings: dict[str | None, tuple] = {}
_nwc_worker_queued: dict[asyncio.Task, dict[str, int]] = {}
# A rename without a durable acknowledgement cannot authorize new payments.
# On process restart the recovered store is authoritative; no worker from this
# generation survives. In this process require a successful directory sync.
_nwc_unconfirmed_reassignments: set[str] = set()
_nwc_runtime_lock = asyncio.Lock()
_nwc_dispatch_lock = asyncio.Lock()
_nwc_pending_responses: dict[str, dict[str, Any]] = {}
_nwc_response_ids_by_request: dict[str, str] = {}

NWC_RECONNECT_BASE_SECONDS = 5.0
NWC_RECONNECT_MAX_SECONDS = 300.0
NWC_STABLE_CONNECTION_SECONDS = 30.0
NWC_INITIAL_LOOKBACK_SECONDS = 30
NWC_INFO_REPUBLISH_SECONDS = 60 * 60
# WP2a's transient buffer retains info events for 15 minutes.
LOCAL_NWC_INFO_REPUBLISH_SECONDS = 5 * 60
NWC_REQUEST_DEDUP_TTL_SECONDS = 24 * 60 * 60
NWC_REQUEST_CLOCK_SKEW_SECONDS = 60
NWC_EARLY_READ_METHODS = frozenset({"get_info", "get_balance"})
NWC_REQUEST_DEDUP_MAX_ITEMS = 5000
NWC_PENDING_RESPONSE_TTL_SECONDS = 10 * 60
NWC_PENDING_RESPONSE_MAX_ITEMS = 500
NWC_RELAY_INBOX_LIMIT = 32
NWC_PENDING_HISTORY_BYTES = 4 * 1024 * 1024
NWC_RETRYABLE_RELAY_REJECTION_PREFIXES = {"rate-limited", "error"}
NWC_REQUEST_DEDUP_PATH = Path(
    os.getenv(
        "NWC_REQUEST_DEDUP_PATH",
        str(
            Path(os.getenv("APP_DATA_DIR", "/data"))
            / "config"
            / "nwc_processed_requests.json"
        ),
    )
)


class NwcRelaySubscriptionClosed(ConnectionError):
    """The relay closed the active request subscription."""


class NwcRelayPublishRejected(ConnectionError):
    """The relay rejected a response event that still needs delivery."""


class NwcRequestStoreFull(RuntimeError):
    """All retained claims are still within the replay window."""


_RELAY_LOG_URL = re.compile(r'''(?i)\bwss?://[^\s"'<>]+''')
_PAIR_LOG_PATH = re.compile(r"(?i)/nwc/[0-9a-f]{64}")


def _redact_relay_log(message: str) -> str:
    def origin(match):
        try:
            url = urlsplit(match.group(0))
            if url.hostname:
                host = f"[{url.hostname}]" if ":" in url.hostname else url.hostname
                port = f":{url.port}" if url.port is not None else ""
                return f"{url.scheme}://{host}{port}"
        except ValueError:
            pass
        return "[relay]"

    return _PAIR_LOG_PATH.sub("/nwc/[redacted]", _RELAY_LOG_URL.sub(origin, message))


def _log(message: str) -> None:
    print(f"[NWC] {_redact_relay_log(message)}", flush=True)


_SENSITIVE_LOG_TOKEN_RE = re.compile(
    r"(?i)(?:[0-9a-f]{24,}|(?:lnbc|lntb|lnbcrt|lno|lnurl|npub|nsec)1[0-9a-z]{16,})"
)


def _short_identifier(value: Any, head: int = 8, tail: int = 6) -> str:
    text = str(value or "").strip()
    if not text:
        return "-"
    if len(text) <= head + tail + 1:
        return text
    return f"{text[:head]}…{text[-tail:]}"


def _safe_log_text(value: Any, limit: int = 240) -> str:
    text = _redact_relay_log(str(value or "").replace("\n", " ").replace("\r", " "))
    text = _SENSITIVE_LOG_TOKEN_RE.sub(
        lambda match: _short_identifier(match.group(0)),
        text,
    )
    if len(text) > limit:
        text = f"{text[:limit]}…"
    return text


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _build_subscription_id(conn: dict[str, Any]) -> str:
    return f"nwc_{conn.get('id', 'unknown')}"


def _build_relay_subscription_id(relay: str) -> str:
    digest = hashlib.sha256(relay.encode("utf-8")).hexdigest()[:12]
    return f"nwc_relay_{digest}"


def _build_info_event() -> dict[str, Any]:
    return {
        "kind": 13194,
        "created_at": int(time.time()),
        "tags": [["encryption", "nip04"], ["extensions", "05 06"]],
        "content": (
            "get_info get_balance pay_invoice make_invoice "
            "lookup_invoice list_transactions"
        ),
    }


def _extract_first_p_tag(tags: list[Any]) -> str:
    for tag in tags or []:
        if isinstance(tag, list) and len(tag) >= 2 and tag[0] == "p":
            return str(tag[1] or "").strip().lower()
    return ""


def _find_matching_connection(event_pubkey: str, wallet_service_pubkey: str) -> dict[str, Any] | None:
    event_pubkey = (event_pubkey or "").strip().lower()
    wallet_service_pubkey = (wallet_service_pubkey or "").strip().lower()

    for conn in load_connections():
        if not bool(conn.get("enabled", True)) or conn.get("id") in _nwc_unconfirmed_reassignments:
            continue
        if str(conn.get("wallet_service_pubkey") or "").strip().lower() != wallet_service_pubkey:
            continue
        if str(conn.get("client_pubkey") or "").strip().lower() == event_pubkey:
            return conn
    return None


def _get_server_privkey() -> str:
    from .app import _get_secret

    return (
        _get_secret("NOSTR_SERVER_PRIVKEY", "nostr_server_privkey", default="")
        or ""
    ).strip().lower()


def _server_key_for_pair(wallet_service_pubkey: str) -> str:
    key = _get_server_privkey()
    try:
        if wallet_service_pubkey and _derive_nostr_pubkey_from_privkey_hex(key) == wallet_service_pubkey:
            return key
    except (ValueError, TypeError):
        pass
    return ""


# ---------------------------------------------------------------------------
# Budget helpers
# ---------------------------------------------------------------------------

def _budget_store():
    from .app import _db_conn
    return nwc_budget.BudgetStore(_db_conn)


def _failure_version(raw, backend_id):
    """Stable attempt evidence, not an arbitrary change in response formatting."""
    if backend_id == 'lnd-default':
        attempts = [(item.get('attempt_id'), item.get('resolve_time_ns')) for item in raw.get('htlcs', [])
                    if isinstance(item, dict)]
        identity = [raw.get('creation_time_ns'), attempts]
        if not identity[0] and not attempts:
            return 'unverifiable'
    else:
        if not raw.get('paymentId'):
            return 'unverifiable'
        identity = [raw['paymentId'], raw.get('createdAt'), raw.get('completedAt')]
    return hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()


async def _nwc_payment_identity(matched, decoded):
    from . import app as owner
    backend = matched.get('backend_id', 'lnd-default')
    instance = owner.lightning_backends.bound(owner.load_config(), backend)
    if instance is None:
        info = await owner._lnd_getinfo()
        node, network = owner._lnd_node_id(info), owner._lnd_network(info)
        if decoded.payee.lower() == node:
            raise PaymentRejected(400, "Selbstzahlungen sind nicht erlaubt.")
        absent, raw = await owner._track_lnd_payment(decoded.payment_hash)
        if absent:
            baseline = ''
        elif raw and owner._normalize_payment_hash(raw.get('payment_hash')) == decoded.payment_hash and owner._lnd_payment_status(raw) == 'FAILED':
            baseline = _failure_version(raw, backend)
        else:
            raise PaymentRejected(409, "Payment already submitted or its previous outcome cannot be verified")
    else:
        client, node = await owner.lightning_backends.checked_client(instance)
        info = await client.get_info()
        if info.get('nodeId') != node:
            raise PaymentRejected(409, "Phoenixd wallet identity changed")
        network = info.get('chain')
        try:
            raw = await client.get_outgoing(decoded.payment_hash)
        except httpx.HTTPStatusError as error:
            if error.response.status_code != 404:
                raise
            baseline = ''
        else:
            if (not isinstance(raw, dict) or raw.get('paymentHash') != decoded.payment_hash
                    or raw.get('isPaid') is not False or type(raw.get('completedAt')) is not int):
                raise PaymentRejected(409, "Payment already submitted or its previous outcome cannot be verified")
            baseline = _failure_version(raw, backend)
    if not network:
        raise PaymentRejected(502, "Wallet network could not be verified")
    return node.lower(), network, baseline


_nwc_budget_scan_offset = 0


async def reconcile_nwc_budgets():
    # Do not let a background snapshot race an active request's handoff or
    # budget commit. SQLite still serializes all accounting transactions.
    async with _nwc_dispatch_lock:
        await _reconcile_nwc_budgets()


async def _reconcile_nwc_budgets():
    """Read exact hashes at their original wallet; never submit or infer by time."""
    global _nwc_budget_scan_offset
    from . import app as owner
    store = _budget_store()
    pending = await asyncio.to_thread(store.pending, ready_only=True)
    if not pending:
        return
    start = _nwc_budget_scan_offset % len(pending)
    batch = (pending[start:] + pending[:start])[:20]
    _nwc_budget_scan_offset = start + len(batch)
    for row in batch:
        if not row['node_id']:
            continue  # Unattributed legacy wallets cannot be guessed.
        try:
            async with asyncio.timeout(2):
                instance = owner.lightning_backends.bound(owner.load_config(), row['backend_id'])
                if instance is None:
                    async with owner._lnd_access():
                        info = await owner._lnd_getinfo()
                        if (owner._lnd_node_id(info) != row['node_id'] or
                                row['network'] and owner._lnd_network(info) != row['network']):
                            continue
                        _, raw = await owner._track_lnd_payment(row['payment_hash'])
                        if not raw or owner._normalize_payment_hash(raw.get('payment_hash')) != row['payment_hash']:
                            continue
                        status = owner._lnd_payment_status(raw)
                        success = status == 'SUCCEEDED' and owner._lnd_preimage_matches(raw.get('payment_preimage'), row['payment_hash'])
                else:
                    client, node = await owner.lightning_backends.checked_client(instance)
                    info = await client.get_info()
                    if (node != row['node_id'] or info.get('nodeId') != node or
                            row['network'] and info.get('chain') != row['network']):
                        continue
                    raw = await client.get_outgoing(row['payment_hash'])
                    if not isinstance(raw, dict) or raw.get('paymentHash') != row['payment_hash']:
                        continue
                    success = raw.get('isPaid') is True and owner._lnd_preimage_matches(raw.get('preimage'), row['payment_hash'])
                # A failed record may belong to another application or retry.
                # Only a verified success can resolve an uncertain reservation.
                if success:
                    await asyncio.to_thread(store.resolve, row['event_id'], 'settled')
        except (HTTPException, httpx.HTTPError, TimeoutError, ValueError, KeyError, TypeError, OSError, sqlite3.Error):
            continue  # Retain the debit, including across restart or removal.


# ---------------------------------------------------------------------------
# Response payload helpers
# ---------------------------------------------------------------------------

def _build_nwc_success_content(result_type: str, result: dict[str, Any]) -> str:
    payload = {
        "result_type": result_type,
        "error": None,
        "result": result,
    }
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)


def _build_nwc_error_content(code: str, message: str) -> str:
    payload = {
        "result_type": None,
        "error": {
            "code": code,
            "message": message,
        },
        "result": None,
    }
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)


# ---------------------------------------------------------------------------
# Nostr response sending
# ---------------------------------------------------------------------------

def _remove_pending_nwc_response(response_event_id: str) -> None:
    pending = _nwc_pending_responses.pop(response_event_id, None)
    if not pending:
        return

    request_event_id = str(pending.get("request_event_id") or "")
    if _nwc_response_ids_by_request.get(request_event_id) == response_event_id:
        _nwc_response_ids_by_request.pop(request_event_id, None)


def _prune_pending_nwc_responses(now: float) -> None:
    cutoff = now - NWC_PENDING_RESPONSE_TTL_SECONDS
    for response_event_id, pending in list(_nwc_pending_responses.items()):
        if float(pending.get("created_at") or 0) < cutoff:
            _remove_pending_nwc_response(response_event_id)

    overflow = len(_nwc_pending_responses) - NWC_PENDING_RESPONSE_MAX_ITEMS
    if overflow > 0:
        oldest = sorted(
            _nwc_pending_responses.items(),
            key=lambda item: float(item[1].get("created_at") or 0),
        )
        for response_event_id, _ in oldest[:overflow]:
            _remove_pending_nwc_response(response_event_id)

    history = [(event_id, len(pending["signed_event"]["content"]))
               for event_id, pending in _nwc_pending_responses.items() if pending.get("wallet_read")]
    history_bytes = sum(length for _, length in history)
    for event_id, length in history:
        if history_bytes <= NWC_PENDING_HISTORY_BYTES:
            break
        _remove_pending_nwc_response(event_id)
        history_bytes -= length


def _register_pending_nwc_response(
    request_event: dict[str, Any],
    signed_response: dict[str, Any],
    *,
    wallet_read: tuple[str, str] | None = None,
    early_read_policy: tuple | None = None,
) -> None:
    request_event_id = str(request_event.get("id") or "").strip()
    response_event_id = str(signed_response.get("id") or "").strip()
    if not request_event_id or not response_event_id:
        return

    previous_response_id = _nwc_response_ids_by_request.get(request_event_id)
    if previous_response_id and previous_response_id != response_event_id:
        _remove_pending_nwc_response(previous_response_id)

    _nwc_pending_responses[response_event_id] = {
        "request_event_id": request_event_id,
        "client_pubkey": str(request_event.get("pubkey") or "").strip().lower(),
        "wallet_service_pubkey": _extract_first_p_tag(request_event.get("tags") or []),
        "signed_event": signed_response,
        "wallet_read": wallet_read,
        "early_read_policy": early_read_policy,
        "created_at": time.time(),
        "send_count": 0,
    }
    _nwc_response_ids_by_request[request_event_id] = response_event_id
    _prune_pending_nwc_responses(time.time())


def _can_retry_nwc_response(pending):
    pair = _find_matching_connection(pending["client_pubkey"], pending["wallet_service_pubkey"])
    if not pair or not _server_key_for_pair(pending["wallet_service_pubkey"]):
        return False
    if (policy := pending.get("early_read_policy")) is not None:
        return _early_read_policy_matches(pair, policy)
    wallet_read = pending.get("wallet_read")
    if wallet_read is None:
        return True

    from .app import lightning_backends, load_config

    pair_id, backend_id = wallet_read
    if (pair.get("id") != pair_id or pair.get("backend_id", "lnd-default") != backend_id
            or not (pair.get("permissions") or {}).get("get_balance")):
        return False
    try:
        lightning_backends.bound(load_config(), backend_id)
    except HTTPException:
        return False
    return True


def _pending_nwc_response_for_request(
    request_event_id: str,
) -> dict[str, Any] | None:
    _prune_pending_nwc_responses(time.time())
    response_event_id = _nwc_response_ids_by_request.get(request_event_id)
    if not response_event_id:
        return None
    return _nwc_pending_responses.get(response_event_id)


async def _send_pending_nwc_response(
    ws,
    pending: dict[str, Any],
    *,
    retry: bool,
) -> None:
    signed_event = pending.get("signed_event")
    if not isinstance(signed_event, dict):
        return
    if (retry or pending.get("early_read_policy") is not None) and not _can_retry_nwc_response(pending):
        _remove_pending_nwc_response(str(signed_event.get("id") or ""))
        return

    await ws.send(json.dumps(["EVENT", signed_event]))
    pending["send_count"] = int(pending.get("send_count") or 0) + 1
    _log(
        f"response {'retried' if retry else 'sent'}: "
        f"request_event_id={_short_identifier(pending.get('request_event_id'))} "
        f"response_event_id={_short_identifier(signed_event.get('id'))} "
        f"send_count={pending['send_count']}"
    )


async def _resend_pending_nwc_responses(
    ws,
    connections: list[dict[str, Any]],
    *,
    paced: bool = False,
) -> None:
    configured_pairs = {
        (
            str(conn.get("client_pubkey") or "").strip().lower(),
            str(conn.get("wallet_service_pubkey") or "").strip().lower(),
        )
        for conn in connections
    }
    _prune_pending_nwc_responses(time.time())

    pending_for_relay = [
        pending
        for pending in _nwc_pending_responses.values()
        if (
            str(pending.get("client_pubkey") or ""),
            str(pending.get("wallet_service_pubkey") or ""),
        ) in configured_pairs
    ]
    if pending_for_relay:
        _log(f"retrying pending responses: count={len(pending_for_relay)}")
    for pending in pending_for_relay:
        event_id = str(pending["signed_event"].get("id") or "")
        if (_nwc_pending_responses.get(event_id) is not pending
                or not _response_belongs_to_group(["OK", event_id], connections)):
            continue
        await _send_pending_nwc_response(ws, pending, retry=True)
        if paced:
            await asyncio.sleep(0.05)


async def _send_nwc_response_event(
    ws,
    request_event: dict[str, Any],
    plaintext_content: str,
    *,
    wallet_read: tuple[str, str] | None = None,
    early_read_policy: tuple | None = None,
) -> None:
    from .app import _nip04_encrypt, _sign_nostr_event_with_privkey

    request_pubkey = str(request_event.get("pubkey") or "").strip().lower()
    request_event_id = str(request_event.get("id") or "").strip()
    server_privkey = _server_key_for_pair(_extract_first_p_tag(request_event.get("tags") or []))
    if not server_privkey:
        return

    if early_read_policy is not None and not _early_read_policy_current(request_event, early_read_policy):
        return

    encrypted_content = _nip04_encrypt(server_privkey, request_pubkey, plaintext_content)
    if wallet_read is not None:
        nwc_history.trace_runtime("wallet_reply", ciphertext_bytes=len(encrypted_content))

    response_event = {
        "kind": 23195,
        "created_at": int(time.time()),
        "tags": [
            ["p", request_pubkey],
            ["e", request_event_id],
        ],
        "content": encrypted_content,
    }

    signed = _sign_nostr_event_with_privkey(response_event, server_privkey)
    _register_pending_nwc_response(request_event, signed, wallet_read=wallet_read,
                                   early_read_policy=early_read_policy)
    pending = _pending_nwc_response_for_request(request_event_id)
    if pending is None:
        if early_read_policy is not None and not _early_read_policy_current(request_event, early_read_policy):
            return
        await ws.send(json.dumps(["EVENT", signed]))
        return
    await _send_pending_nwc_response(ws, pending, retry=False)


async def _send_nwc_success(
    ws,
    request_event: dict[str, Any],
    result_type: str,
    result: dict[str, Any],
    *,
    wallet_read: tuple[str, str] | None = None,
    early_read_policy: tuple | None = None,
) -> None:
    content = _build_nwc_success_content(result_type, result)
    options = {} if early_read_policy is None else {"early_read_policy": early_read_policy}
    await _send_nwc_response_event(ws, request_event, content, wallet_read=wallet_read, **options)


async def _send_nwc_error(
    ws,
    request_event: dict[str, Any],
    code: str,
    message: str,
    *,
    early_read_policy: tuple | None = None,
) -> None:
    content = _build_nwc_error_content(code, message)
    options = {} if early_read_policy is None else {"early_read_policy": early_read_policy}
    await _send_nwc_response_event(ws, request_event, content, **options)


# ---------------------------------------------------------------------------
# Relay setup helpers
# ---------------------------------------------------------------------------

async def _publish_nwc_info_event(ws, conn: dict[str, Any]) -> None:
    from .app import _sign_nostr_event

    event = _build_info_event()
    signed = _sign_nostr_event(event)

    await ws.send(json.dumps(["EVENT", signed]))
    _log(
        f"info event published: conn={conn.get('name')} "
        f"event_id={_short_identifier(signed.get('id'))}"
    )


async def _send_nwc_subscription(ws, conn: dict[str, Any]) -> None:
    sub_id = _build_subscription_id(conn)
    wallet_service_pubkey = str(conn.get("wallet_service_pubkey") or "").strip().lower()

    req = [
        "REQ",
        sub_id,
        {
            "kinds": [23194],
            "#p": [wallet_service_pubkey],
        },
    ]

    await ws.send(json.dumps(req))
    _log(
        f"subscription active: conn={conn.get('name')} sub_id={sub_id} "
        f"wallet_pubkey={_short_identifier(wallet_service_pubkey)}"
    )


async def _send_nwc_relay_subscription(
    ws,
    relay: str,
    connections: list[dict[str, Any]],
    *,
    since: int,
) -> None:
    wallet_service_pubkeys = sorted({
        str(conn.get("wallet_service_pubkey") or "").strip().lower()
        for conn in connections
        if str(conn.get("wallet_service_pubkey") or "").strip()
    })
    if not wallet_service_pubkeys:
        raise ValueError("No wallet service pubkey configured")

    client_pubkeys = sorted({
        str(conn.get("client_pubkey") or "").strip().lower()
        for conn in connections
        if str(conn.get("client_pubkey") or "").strip()
    })
    if not client_pubkeys:
        raise ValueError("No NWC client pubkey configured")

    sub_id = _build_relay_subscription_id(relay)
    await ws.send(json.dumps([
        "REQ",
        sub_id,
        {
            "kinds": [23194],
            "authors": client_pubkeys,
            "#p": wallet_service_pubkeys,
            "since": max(0, int(since)),
        },
    ]))
    _log(
        f"relay subscription active: relay={relay} sub_id={sub_id} "
        f"connections={len(connections)} clients={len(client_pubkeys)} "
        f"wallet_keys={len(wallet_service_pubkeys)}"
    )


# ---------------------------------------------------------------------------
# Request handling
# ---------------------------------------------------------------------------

async def _handle_request_event_once(
    ws,
    conn: dict[str, Any],
    event: dict[str, Any],
) -> None:
    event_id = str(event.get("id") or "")
    event_pubkey = str(event.get("pubkey") or "").strip().lower()
    tags = event.get("tags") or []
    content = str(event.get("content") or "")

    wallet_service_pubkey = _extract_first_p_tag(tags)
    if not wallet_service_pubkey:
        _log(f"request {_short_identifier(event_id)} rejected: missing p-tag")
        await _send_nwc_error(ws, event, "INVALID_REQUEST", "Missing p-tag")
        return

    matched = _find_matching_connection(event_pubkey, wallet_service_pubkey)
    if not matched:
        _log(
            f"request {_short_identifier(event_id)} rejected: "
            f"no matching connection for client={_short_identifier(event_pubkey)}"
        )
        await _send_nwc_error(ws, event, "UNAUTHORIZED", "No matching enabled connection")
        return

    server_privkey = _server_key_for_pair(wallet_service_pubkey)
    if not server_privkey:
        _log(f"request {_short_identifier(event_id)} rejected: wallet signer unavailable or changed")
        return

    payload, parse_error = _parse_request_payload(
        event_id=event_id,
        event_pubkey=event_pubkey,
        content=content,
        server_privkey=server_privkey,
    )
    if parse_error:
        code, message = parse_error.split("::", 1)
        await _send_nwc_error(ws, event, code, message)
        return

    from .app import lightning_backends, load_config
    try:
        lightning_backends.bound(load_config(), matched.get('backend_id', lightning_backends.LND_ID))
    except HTTPException:
        await _send_nwc_error(ws, event, "RESTRICTED", "This connection's wallet is deactivated or unavailable")
        return

    method = str(payload.get("method") or "").strip()
    params = payload.get("params") or {}

    param_keys = sorted(str(key) for key in params.keys()) if isinstance(params, dict) else []
    _log(
        f"request {_short_identifier(event_id)} accepted: "
        f"conn={matched.get('name')} method={method} param_keys={param_keys}"
    )

    if method == "pay_invoice":
        if (observer := nwc_history.open_diagnostic_pipe()) is not None:
            nwc_history.send_diagnostic(observer, {"phase": "received"}, matched, None)
        await _handle_pay_invoice_request(ws, event, matched, params,
                                          raw_zap=payload.get(nwc_history.RAW_ZAP_REQUEST))
        return

    if method == "make_invoice":
        await _handle_make_invoice_request(ws, event, matched, params)
        return

    if method == "lookup_invoice":
        await _handle_lookup_invoice_request(ws, event, matched, params)
        return

    if method == "get_info":
        await _handle_get_info_request(ws, event, matched)
        return

    if method == "get_balance":
        await _handle_get_balance_request(ws, event, matched)
        return

    if method == "list_transactions":
        if isinstance(params, dict) and params.get("limit") == 0:
            if (observer := nwc_history.open_diagnostic_pipe()) is not None:
                nwc_history.send_diagnostic(observer, {"phase": "read_probe"}, matched, None)
        await _handle_list_transactions_request(ws, event, matched, params)
        return

    await _send_nwc_error(ws, event, "NOT_IMPLEMENTED", f"Unsupported method: {method}")


def _legacy_nwc_requests(cutoff: float) -> list[tuple[str, float]]:
    try:
        raw = json.loads(NWC_REQUEST_DEDUP_PATH.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    if not isinstance(raw, dict):
        raise ValueError("Invalid legacy NWC request journal")
    claims = []
    for event_id, seen_at in raw.items():
        if re.fullmatch(r"[a-f0-9]{64}", event_id) is None:
            continue  # Only canonical signed event IDs can enter the new runtime.
        if type(seen_at) not in (int, float) or not math.isfinite(seen_at):
            raise ValueError("Invalid legacy NWC request timestamp")
        if seen_at >= cutoff:
            claims.append((event_id, seen_at))
    return claims


def _nwc_request_is_fresh(created_at: Any, now: int) -> bool:
    return (
        type(created_at) is int
        and now - NWC_REQUEST_DEDUP_TTL_SECONDS < created_at <= now + NWC_REQUEST_CLOCK_SKEW_SECONDS
    )


def _claim_nwc_request(event_id: str, created_at: int) -> bool:
    """Commit a request claim to disk before its handler may touch the wallet."""
    from .app import _db_conn

    with closing(_db_conn()) as db, db:
        db.execute("PRAGMA synchronous = FULL")
        db.execute("BEGIN IMMEDIATE")
        now = time.time()
        if not _nwc_request_is_fresh(created_at, int(now)):
            return False
        cutoff = now - NWC_REQUEST_DEDUP_TTL_SECONDS - NWC_REQUEST_CLOCK_SKEW_SECONDS
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='nwc_request_claims'").fetchone() is None:
            db.execute("CREATE TABLE nwc_request_claims (event_id TEXT PRIMARY KEY NOT NULL, claimed_at REAL NOT NULL)")
            db.executemany("INSERT INTO nwc_request_claims VALUES (?, ?)", _legacy_nwc_requests(cutoff))

        db.execute("DELETE FROM nwc_request_claims WHERE claimed_at < ?", (cutoff,))
        if db.execute("SELECT 1 FROM nwc_request_claims WHERE event_id = ?", (event_id,)).fetchone():
            return False
        if db.execute("SELECT count(*) FROM nwc_request_claims").fetchone()[0] >= NWC_REQUEST_DEDUP_MAX_ITEMS:
            raise NwcRequestStoreFull
        db.execute("INSERT INTO nwc_request_claims VALUES (?, ?)", (event_id, now))
        return True


def _early_read_method(payload):
    # No aliases, normalization or permission-class inference. A future
    # method (including one sharing a read permission) stays fully fenced.
    if not isinstance(payload, dict) or set(payload) - {"method", "params"}:
        return None
    method = payload.get("method")
    params = payload.get("params", {})
    if type(method) is str and method in NWC_EARLY_READ_METHODS and isinstance(params, dict) and not params:
        return method
    return None


def _early_read_policy_matches(pair, policy):
    from .app import app, lightning_backends, load_config

    binding, revision, method, created_at = policy
    try:
        if (not pair or not pair.get("enabled", True)
                or relay_binding(pair) != binding or pair.get("settings_revision", 0) != revision
                or method not in NWC_EARLY_READ_METHODS or not (pair.get("permissions") or {}).get(method)):
            return False
        signer = pair["wallet_service_pubkey"]
        if not _server_key_for_pair(signer):
            return False
        cfg = load_config()
        if pair.get("backend_id", lightning_backends.LND_ID) == lightning_backends.LND_ID:
            # Check even on cached early replies: LND maintenance and
            # reactivation must not be bypassed by the read exception.
            with lightning_backends.lnd_operation():
                resumed_at = lightning_backends.lnd_state(cfg).get("resumed_at", 0)
                if resumed_at and created_at <= resumed_at:
                    return False
        # The same read-only projection used by the authorized GET: current
        # worker/generation, acknowledged access policy, no stale grants,
        # shared ingress and active backend. Never initiate recovery here.
        return relay_activation_statuses(
            [pair], getattr(app.state, "local_nwc_relay", None), cfg, signer,
            control_busy=app.state.relay_control_lock.locked(),
        )[pair["id"]] == "configured"
    except (OSError, RuntimeError, ValueError, KeyError, TypeError, HTTPException, AttributeError):
        return False


def _early_read_policy_current(event, policy):
    try:
        pair = _find_matching_connection(event.get("pubkey"), _extract_first_p_tag(event.get("tags") or []))
    except (OSError, RuntimeError, ValueError, KeyError):
        return None
    return pair if _early_read_policy_matches(pair, policy) else None


def _early_read_policy_for_request(pair, event):
    created_at = event.get("created_at")
    # Keep the original skew and freshness bounds. The persisted cutoff is
    # monotonic across successive switches; subtracting the existing skew
    # yields the latest conservative read floor without a new store field.
    floor = max(0, pair.get("relay_accept_after", 0) - NWC_REQUEST_CLOCK_SKEW_SECONDS)
    if (not pair.get("relay_generation", 0) or not _nwc_request_is_fresh(created_at, int(time.time()))
            or created_at <= floor):
        return None
    signer = _server_key_for_pair(pair["wallet_service_pubkey"])
    if not signer:
        return None
    payload, error = _parse_request_payload(event["id"], event["pubkey"], event.get("content", ""), signer)
    method = None if error else _early_read_method(payload)
    if method is None:
        return None
    policy = (relay_binding(pair), pair.get("settings_revision", 0), method, created_at)
    return policy if _early_read_policy_matches(pair, policy) else None


async def _dispatch_early_read(ws, event, policy):
    pair = _early_read_policy_current(event, policy)
    if not pair:
        return
    # The exact authenticated method was classified once, before the durable
    # claim. Deliberately never fall through to the general method dispatcher.
    if policy[2] == "get_info":
        await _handle_get_info_request(ws, event, pair, early_read_policy=policy)
    elif policy[2] == "get_balance":
        await _handle_get_balance_request(ws, event, pair, early_read_policy=policy)


async def _handle_request_event(
    ws,
    conn: dict[str, Any],
    event: dict[str, Any],
) -> None:
    """Dispatch a verified NIP-47 request at most once, including after restart."""
    event_id = event.get("id")
    if not isinstance(event_id, str) or re.fullmatch(r"[a-f0-9]{64}", event_id) is None:
        return

    async with _nwc_dispatch_lock:
        # Worker snapshots can outlive a policy change. Check the persisted
        # assignment BEFORE claiming or retrying any request. This also fences
        # queued events after a switch back to a previously used relay.
        if conn:
            if not conn.get("id") or conn["id"] in _nwc_unconfirmed_reassignments:
                return
            try:
                current = _find_matching_connection(event.get("pubkey"), _extract_first_p_tag(event.get("tags") or []))
            except (OSError, RuntimeError, ValueError, KeyError):
                return
            if not current or relay_binding(current) != relay_binding(conn):
                return
            if event.get("created_at", 0) <= current.get("relay_accept_after", 0):
                # Full cutoff remains the default. Only exact authenticated,
                # authorized early reads can reach the durable claim below.
                policy = _early_read_policy_for_request(current, event)
                if policy is not None:
                    await _claim_and_dispatch_request(ws, current, event, event_id, early_read_policy=policy)
                return
        await _claim_and_dispatch_request(ws, conn, event, event_id)


async def _claim_and_dispatch_request(ws, conn, event, event_id, *, early_read_policy=None):
    options = {} if early_read_policy is None else {"early_read_policy": early_read_policy}
    try:
        claimed = await asyncio.to_thread(_claim_nwc_request, event_id, event.get("created_at"))
    except (NwcRequestStoreFull, OSError, sqlite3.Error, ValueError, OverflowError, RecursionError) as exc:
        _log(f"request claim failed: {type(exc).__name__}")
        await _send_nwc_error(ws, event, "INTERNAL", "Request could not be recorded safely", **options)
        return

    if early_read_policy is not None and not _early_read_policy_current(event, early_read_policy):
        return
    if not claimed:
        pending_response = _pending_nwc_response_for_request(event_id)
        if early_read_policy is not None and (pending_response is None
                or pending_response.get("early_read_policy") != early_read_policy):
            return
        if pending_response is None:
            _log(f"duplicate or expired request ignored: event_id={_short_identifier(event_id)}")
        else:
            _log(f"duplicate request response retry: event_id={_short_identifier(event_id)}")
            await _send_pending_nwc_response(ws, pending_response, retry=True)
        return

    from .app import lightning_backends, load_config
    backend_id = conn.get("backend_id", lightning_backends.LND_ID)
    if backend_id == lightning_backends.LND_ID:
        try:
            # Include the budget update and response in the in-flight operation.
            with lightning_backends.lnd_operation():
                cfg = load_config()
                lightning_backends.bound(cfg, backend_id)
                resumed_at = lightning_backends.lnd_state(cfg).get("resumed_at", 0)
                if resumed_at and event["created_at"] <= resumed_at:
                    await _send_nwc_error(ws, event, "RESTRICTED", "This request predates the LND reactivation.", **options)
                    return
                if early_read_policy is not None:
                    await _dispatch_early_read(ws, event, early_read_policy)
                else:
                    await _handle_request_event_once(ws, conn, event)
        except HTTPException:
            await _send_nwc_error(ws, event, "RESTRICTED", "The LND wallet is deactivated or busy", **options)
    elif early_read_policy is not None:
        await _dispatch_early_read(ws, event, early_read_policy)
    else:
        await _handle_request_event_once(ws, conn, event)


# ---------------------------------------------------------------------------
# Request parsing helpers
# ---------------------------------------------------------------------------

def _parse_request_payload(
    event_id: str,
    event_pubkey: str,
    content: str,
    server_privkey: str,
) -> tuple[dict[str, Any] | None, str | None]:
    from .app import _nip04_decrypt

    try:
        plaintext = _nip04_decrypt(server_privkey, event_pubkey, content)
    except Exception as exc:
        _log(
            f"request {_short_identifier(event_id)} decrypt failed: "
            f"{type(exc).__name__}: {_safe_log_text(exc)}"
        )
        return None, f"DECRYPT_FAILED::{exc}"

    try:
        payload = json.loads(plaintext)
    except Exception as exc:
        _log(
            f"request {_short_identifier(event_id)} JSON invalid: "
            f"{type(exc).__name__}: {_safe_log_text(exc)}"
        )
        return None, f"INVALID_REQUEST::Invalid JSON: {exc}"

    if not isinstance(payload, dict):
        return None, "INVALID_REQUEST::Invalid request payload"

    params = payload.get("params")
    metadata = params.get("metadata") if isinstance(params, dict) else None
    if payload.get("method") == "pay_invoice" and isinstance(metadata, dict) and isinstance(metadata.get("nostr"), dict):
        try:
            payload[nwc_history.RAW_ZAP_REQUEST] = nwc_history.raw_zap_request(plaintext) or ""
        except (ValueError, RecursionError, IndexError):
            payload[nwc_history.RAW_ZAP_REQUEST] = ""

    return payload, None


# ---------------------------------------------------------------------------
# Method handlers
# ---------------------------------------------------------------------------

def _extract_invoice_amount_sat(decoded: Any) -> int:
    try:
        amount_msat = getattr(decoded, "amount_msat", None)
        amount = getattr(decoded, "amount", None)

        if amount_msat is not None:
            return int(amount_msat) // 1000
        if amount is not None:
            return int(amount)
    except Exception:
        return 0

    return 0


def _amount_field(value) -> int | None:
    if type(value) is int and value >= 0:
        return value
    if isinstance(value, str) and value.isascii() and value.isdecimal() and len(value) <= 19:
        return int(value)
    return None


def _build_pay_invoice_result(pay_result: Any) -> dict[str, Any]:
    from .app import _normalize_payment_hash

    result: dict[str, Any] = {}

    if not isinstance(pay_result, dict):
        return result

    payment_preimage = pay_result.get("payment_preimage")
    payment_hash = pay_result.get("payment_hash")
    route = pay_result.get("payment_route") or {}
    if not isinstance(route, dict):
        route = {}
    fee_msat = _amount_field(pay_result.get("fee_msat"))
    if fee_msat is None:
        fee_msat = _amount_field(route.get("total_fees_msat"))
    fee_sat = _amount_field(pay_result.get("fee_sat"))
    if fee_sat is None:
        fee_sat = _amount_field(route.get("total_fees"))

    if payment_preimage:
        result["preimage"] = _normalize_payment_hash(payment_preimage)
    if payment_hash:
        result["payment_hash"] = _normalize_payment_hash(payment_hash)
    if fee_msat is not None:
        result["fees_paid"] = fee_msat
    elif fee_sat is not None:
        result["fees_paid"] = fee_sat * 1000

    return result


async def _handle_pay_invoice_request(
    ws,
    event: dict[str, Any],
    matched: dict[str, Any],
    params: dict[str, Any],
    *,
    raw_zap: str | None = None,
) -> None:
    from .app import (
        _db_conn,
        _pay_bolt11_invoice,
        lightning_backends,
        load_config,
    )
    import bolt11

    event_id = str(event.get("id") or "")
    permissions = matched.get("permissions") or {}
    limits = matched.get("limits") or {}

    if not bool(permissions.get("pay_invoice", False)):
        await _send_nwc_error(ws, event, "RESTRICTED", "pay_invoice not allowed")
        return

    invoice = str(params.get("invoice") or "").strip()
    if not invoice:
        await _send_nwc_error(ws, event, "INVALID_REQUEST", "Missing invoice")
        return

    max_payment_sat = int(limits.get("max_payment_sat") or 0)

    try:
        decoded = bolt11.decode(invoice)
    except Exception as exc:
        _log(
            f"request {_short_identifier(event_id)} invoice decode failed: "
            f"{type(exc).__name__}: {_safe_log_text(exc)}"
        )
        await _send_nwc_error(ws, event, "INVALID_REQUEST", f"Invalid invoice: {exc}")
        return

    invoice_sat = _extract_invoice_amount_sat(decoded)

    if invoice_sat <= 0:
        await _send_nwc_error(ws, event, "INVALID_REQUEST", "Invoice amount missing or invalid")
        return

    if "amount" in params and _amount_field(params["amount"]) != decoded.amount_msat:
        await _send_nwc_error(ws, event, "INVALID_REQUEST", "Amount does not match the BOLT11 invoice")
        return

    if max_payment_sat > 0 and invoice_sat > max_payment_sat:
        msg = f"Invoice amount {invoice_sat} sats exceeds connection limit of {max_payment_sat} sats"
        _log(f"request {_short_identifier(event_id)} payment rejected: {msg}")
        await _send_nwc_error(ws, event, "RESTRICTED", msg)
        return

    store = _budget_store()
    try:
        node_id, network, baseline = await _nwc_payment_identity(matched, decoded)
        if not _server_key_for_pair(matched.get("wallet_service_pubkey", "")):
            return
        # Preserve the backend's existing amount/fee rules, but never reserve
        # less principal than an invoice with a fractional-sat remainder.
        reserved_sat = ((int(decoded.amount_msat) + 999) // 1000
                        if decoded.amount_msat is not None else invoice_sat)
        reservation = await asyncio.to_thread(store.reserve, matched, event_id,
            decoded.payment_hash, reserved_sat, node_id, network, baseline)
    except nwc_budget.BudgetExceeded as exc:
        await _send_nwc_error(ws, event, "QUOTA_EXCEEDED", str(exc))
        return
    except nwc_budget.BudgetDuplicate as exc:
        await _send_nwc_error(ws, event, "PAYMENT_FAILED", str(exc))
        return
    except PaymentRejected as exc:
        await _send_nwc_error(ws, event, "PAYMENT_FAILED", str(exc.detail))
        return
    except (HTTPException, httpx.HTTPError, OSError, sqlite3.Error, ValueError, KeyError, TypeError):
        await _send_nwc_error(ws, event, "INTERNAL", "Payment was not submitted: wallet or durable budget reservation unavailable")
        return

    try:
        backend_id = matched.get('backend_id', 'lnd-default')
        if backend_id != 'lnd-default':
            from .app import _phoenix_backend
            instance = lightning_backends.bound(load_config(), backend_id)
            pay_result = await _phoenix_backend(instance).pay(
                invoice, invoice_sat, method='nwc', origin='nwc',
                counterparty=str(matched.get('name') or ''),
            )
        else:
            pay_result = await _pay_bolt11_invoice(
                payment_request=invoice,
                method="nwc",
                origin="nwc",
                counterparty=str(matched.get("name") or ""),
                memo=str(params.get("description") or ""),
                amount_sat_override=invoice_sat,
            )
    except asyncio.CancelledError:
        try:
            await asyncio.shield(asyncio.to_thread(store.uncertain, reservation))
        except (OSError, sqlite3.Error, ValueError):
            pass  # The committed in-flight reservation remains blocked.
        raise
    except Exception as exc:
        if isinstance(exc, PaymentRejected):
            try:
                await asyncio.to_thread(store.resolve, reservation, 'released')
            except (OSError, sqlite3.Error, ValueError):
                _log("definitive rejection could not be recorded; budget remains reserved")
        try:
            await asyncio.to_thread(store.uncertain, reservation)
        except (OSError, sqlite3.Error, ValueError):
            pass
        _log(f"request {_short_identifier(event_id)} payment stopped: {type(exc).__name__}")
        await _send_nwc_error(ws, event, "PAYMENT_FAILED",
            str(exc.detail) if isinstance(exc, PaymentRejected) else
            "Payment outcome unknown. Budget remains reserved; do not resend. Check Lightning History.")
        return

    result = _build_pay_invoice_result(pay_result)
    from .app import _lnd_preimage_matches
    if result.get('payment_hash') != decoded.payment_hash or not _lnd_preimage_matches(result.get('preimage'), decoded.payment_hash):
        try:
            await asyncio.to_thread(store.uncertain, reservation)
        except (OSError, sqlite3.Error, ValueError):
            pass
        await _send_nwc_error(ws, event, "PAYMENT_FAILED",
            "Payment outcome could not be verified. Budget remains reserved; do not resend.")
        return
    try:
        await asyncio.to_thread(store.resolve, reservation, 'settled')
    except (OSError, sqlite3.Error, ValueError):
        try:
            await asyncio.to_thread(store.uncertain, reservation)
        except (OSError, sqlite3.Error, ValueError):
            pass
        if (observer := nwc_history.open_diagnostic_pipe()) is not None:
            nwc_history.send_diagnostic(observer, {"phase": "accounting_unconfirmed"}, matched, None)
        await _send_nwc_error(ws, event, "INTERNAL",
            "Payment succeeded but budget recording is uncertain. Budget stays charged or reserved; do not resend.")
        return

    diagnostic_fd = nwc_history.open_diagnostic_pipe()
    diagnostic = None
    stored = False
    try:
        supplied = params.get("metadata")
        if diagnostic_fd is not None:
            diagnostic = nwc_history.zap_diagnostic(supplied)
        metadata = nwc_history.payment_metadata(supplied, decoded, raw_zap=raw_zap, diagnostic=diagnostic)
        if decoded.description_hash and (supplied is None or isinstance(supplied, dict) and "nostr" not in supplied):
            cfg = load_config()
            phoenix = lightning_backends.connected_phoenixd(cfg)
            other_id = phoenix["id"] if phoenix and backend_id == lightning_backends.LND_ID else None
            if phoenix and backend_id == phoenix["id"] and lightning_backends.lnd_enabled(cfg):
                other_id = lightning_backends.LND_ID
            own_request = nwc_history.same_app_zap(cfg, other_id, decoded, invoice) if other_id else None
            if own_request:
                metadata = own_request
                if diagnostic is not None:
                    diagnostic["reason"] = "same_app_public_request"
        stored = nwc_history.store_metadata(_db_conn, backend_id, "outgoing", decoded.payment_hash, metadata)
        if diagnostic is not None and diagnostic["reason"] in {"verified", "same_app_public_request"} and not stored:
            diagnostic["reason"] = "history_not_updated"
    except (OSError, sqlite3.Error, ValueError):
        if diagnostic is not None:
            diagnostic["reason"] = "history_write_failed"
        _log("Payment confirmed; optional transaction metadata could not be saved")
    finally:
        if diagnostic_fd is not None:
            if diagnostic is not None:
                diagnostic["stored"] = stored and diagnostic["reason"] in {"verified", "same_app_public_request"}
            nwc_history.send_diagnostic(diagnostic_fd, {**(diagnostic or {}), "phase": "confirmed"},
                                        matched, decoded.payment_hash)

    _log(
        f"request {_short_identifier(event_id)} payment succeeded: "
        f"payment_hash={_short_identifier(result.get('payment_hash'))} "
        f"fees_paid_msat={result.get('fees_paid', 0)}"
    )
    await _send_nwc_success(ws, event, "pay_invoice", result)


async def _handle_make_invoice_request(
    ws,
    event: dict[str, Any],
    matched: dict[str, Any],
    params: dict[str, Any],
) -> None:
    from .app import _create_bolt11_invoice, _normalize_payment_hash

    event_id = str(event.get("id") or "")
    permissions = matched.get("permissions") or {}

    if not bool(permissions.get("get_info", False)):
        await _send_nwc_error(ws, event, "RESTRICTED", "make_invoice not allowed")
        return

    amount_msat = _amount_field(params.get("amount", params.get("amount_msat")))
    expiry = _amount_field(params.get("expiry", 3600))
    if not amount_msat or amount_msat > nwc_budget.MAX_SAT * 1000 or not expiry or expiry > 2**31 - 1:
        await _send_nwc_error(ws, event, "INVALID_REQUEST", "Invalid invoice amount or expiry")
        return

    backend_id = matched.get("backend_id", "lnd-default")
    amount_sat, remainder = divmod(amount_msat, 1000)
    if remainder and backend_id != "lnd-default":
        await _send_nwc_error(ws, event, "INVALID_REQUEST", "Phoenixd requires whole-sat invoices")
        return

    description = str(params.get("description") or params.get("memo") or "").strip()
    description_hash = params.get("description_hash") or ""
    if description_hash and (
        description or not isinstance(description_hash, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", description_hash)
    ):
        await _send_nwc_error(ws, event, "INVALID_REQUEST", "Invalid invoice description hash")
        return
    encoded_hash = base64.b64encode(bytes.fromhex(description_hash)).decode() if description_hash else None
    if not description_hash and not description:
        description = "NWC invoice"

    try:
        options = {
            "amount_sat": amount_sat, "memo": description, "method": "nwc", "expiry": expiry,
            "description_hash": encoded_hash, "counterparty": str(matched.get("name") or "NWC"),
        }
        if backend_id != "lnd-default":
            from .app import _create_bound_invoice
            invoice = await _create_bound_invoice(backend_id, **options)
        else:
            if remainder:
                options["amount_msat"] = amount_msat
            invoice = await _create_bolt11_invoice(**options)
        decoded = decode_bolt11(invoice["payment_request"])
        payment_hash = _normalize_payment_hash(invoice.get("payment_hash"))
        if int(decoded.amount_msat or 0) != amount_msat or decoded.payment_hash != payment_hash:
            raise ValueError("Unexpected invoice amount or payment hash")
    except (Bolt11Exception, HTTPException, httpx.HTTPError, OSError, ValueError, KeyError, TypeError) as exc:
        _log(f"request {_short_identifier(event_id)} invoice creation failed: {type(exc).__name__}")
        await _send_nwc_error(ws, event, "INTERNAL", "Failed to verify created invoice")
        return

    result = {
        "type": "incoming", "state": "pending", "invoice": invoice["payment_request"],
        "payment_hash": payment_hash, "amount": amount_msat,
        "description": decoded.description or "", "description_hash": decoded.description_hash or "",
        "created_at": decoded.date, "expires_at": decoded.date + decoded.expiry,
        "settled_at": None, "settled": False, "fees_paid": 0,
    }
    await _send_nwc_success(ws, event, "make_invoice", result)


def _nwc_transaction(item: dict[str, Any]) -> dict[str, Any]:
    from .app import _lnd_preimage_matches, _normalize_payment_hash

    raw = item.get("raw_json")
    if not isinstance(raw, dict):
        raw = {}
    incoming = item.get("direction") == "incoming"
    lnd = item.get("backend_id", "lnd-default") == "lnd-default"
    state = item.get("status")
    if state != "settled":
        if incoming and (state in ("expired", "failed") or raw.get("state") == "CANCELED"):
            state = "expired"
        elif incoming and raw.get("state") == "ACCEPTED":
            state = "accepted"
        elif state != "failed":
            state = "pending"

    amount = int(item.get("amount_sat") or 0) * 1000
    if lnd:
        if incoming and state == "settled":
            actual = _amount_field(raw.get("amt_paid_msat"))
            if not actual and (sats := _amount_field(raw.get("amt_paid_sat"))):
                actual = sats * 1000
        else:
            actual = _amount_field(raw.get("value_msat"))
        if actual:
            amount = actual
    fee_msat = _amount_field(raw.get("fee_msat") if lnd else raw.get("fees"))
    created_at = _amount_field(item.get("created_at")) or 0
    payment_hash = item.get("payment_hash") or ""
    payment_request = raw.get("payment_request") or ""
    invoice = None
    if isinstance(payment_request, str) and payment_request:
        try:
            decoded = decode_bolt11(payment_request)
            if decoded.payment_hash == payment_hash:
                invoice = decoded
        except (Bolt11Exception, ValueError, TypeError):
            pass
    if not invoice and not incoming and item.get("origin") == "nwc":
        saved_invoice = item.get("identifier")
        if isinstance(saved_invoice, str) and saved_invoice and saved_invoice != payment_request:
            try:
                decoded = decode_bolt11(saved_invoice)
                if decoded.payment_hash == payment_hash:
                    invoice, payment_request = decoded, saved_invoice
            except (Bolt11Exception, ValueError, TypeError):
                pass
    if invoice and invoice.amount_msat and (not incoming or state != "settled"):
        if not lnd or not _amount_field(raw.get("value_msat")):
            amount = int(invoice.amount_msat)
    settled_at = _amount_field(item.get("settled_at")) if state == "settled" else None
    if lnd and not incoming and state == "settled":
        htlcs = raw.get("htlcs")
        if isinstance(htlcs, list):
            resolved = [_amount_field(htlc.get("resolve_time_ns")) or 0 for htlc in htlcs
                        if isinstance(htlc, dict) and htlc.get("status") == "SUCCEEDED"]
            settled_at = max(resolved, default=0) // 1_000_000_000 or settled_at
    result = {
        "type": "incoming" if incoming else "outgoing", "state": state,
        "invoice": payment_request, "payment_hash": payment_hash,
        "amount": amount, "fees_paid": fee_msat if fee_msat is not None else int(item.get("fee_sat") or 0) * 1000,
        "created_at": created_at, "settled": state == "settled",
        "settled_at": settled_at,
        "description": item.get("memo") or (invoice.description if invoice else None),
        "description_hash": (invoice.description_hash or "") if invoice else
                            _normalize_payment_hash(raw.get("description_hash")),
    }
    duration = _amount_field(raw.get("expiry") if lnd else raw.get("expirySeconds"))
    absolute = _amount_field(raw.get("expires_at"))
    if not lnd and absolute is None and (phoenix_expiry := _amount_field(raw.get("expiresAt"))):
        absolute = phoenix_expiry // 1000
    if duration is not None and created_at:
        result["expires_at"] = created_at + duration
    elif absolute is not None:
        result["expires_at"] = absolute
    elif invoice:
        result["expires_at"] = invoice.date + (3600 if invoice.expiry is None else invoice.expiry)
    if incoming and state == "pending" and result.get("expires_at", float("inf")) <= time.time():
        result["state"] = "expired"
    preimage = raw.get("payment_preimage") or raw.get("r_preimage") or raw.get("preimage")
    if state == "settled" and _lnd_preimage_matches(preimage, payment_hash):
        result["preimage"] = _normalize_payment_hash(preimage)
    if state == "settled" and (metadata := nwc_history.read_metadata(item.get("nwc_metadata_json"))):
        if "nostr" not in metadata or (invoice and invoice.amount_msat and amount >= int(invoice.amount_msat)):
            result["metadata"] = metadata
    return result


def _lookup_wallet_transaction(backend_id: str, payment_hash: str) -> dict[str, Any] | None:
    from .app import _db_conn, _decode_history_row

    with closing(_db_conn()) as conn:
        row = conn.execute(
            "SELECT * FROM tx_history WHERE backend_id=? AND payment_hash=? "
            "AND direction IN ('incoming','outgoing') ORDER BY direction LIMIT 1",
            (backend_id, payment_hash),
        ).fetchone()
    return _decode_history_row(row, include_nwc_metadata=True) if row is not None else None


async def _handle_lookup_invoice_request(
    ws,
    event: dict[str, Any],
    matched: dict[str, Any],
    params: dict[str, Any],
) -> None:
    permissions = matched.get("permissions") or {}
    if not bool(permissions.get("get_balance", False)):
        await _send_nwc_error(ws, event, "RESTRICTED", "lookup_invoice not allowed")
        return

    from .app import sync_lnd_tx_history

    event_id = str(event.get("id") or "")
    backend_id = matched.get('backend_id', 'lnd-default')
    payment_hash = str(params.get("payment_hash") or "").strip().lower()
    if not payment_hash and isinstance(params.get("invoice"), str):
        try:
            payment_hash = decode_bolt11(params["invoice"]).payment_hash
        except (Bolt11Exception, ValueError, TypeError):
            pass
    if not re.fullmatch(r"[0-9a-f]{64}", payment_hash):
        await _send_nwc_error(ws, event, "INVALID_REQUEST", "Missing or invalid payment hash")
        return

    if backend_id != 'lnd-default':
        from .app import _phoenix_backend, lightning_backends, load_config
        instance = lightning_backends.bound(load_config(), backend_id)
        await _phoenix_backend(instance).sync()
    else:
        await sync_lnd_tx_history()

    # Synchronization awaits backend I/O. Honor revocation or a changed wallet
    # binding while that operation was in flight, before reading any history.
    current = _find_matching_connection(
        str(event.get("pubkey") or ""),
        _extract_first_p_tag(event.get("tags") or []),
    )
    if (
        current is None
        or current.get("id") != matched.get("id")
        or current.get("backend_id", "lnd-default") != backend_id
        or not _server_key_for_pair(current.get("wallet_service_pubkey", ""))
        or not bool((current.get("permissions") or {}).get("get_balance", False))
    ):
        await _send_nwc_error(ws, event, "RESTRICTED", "lookup_invoice not allowed")
        return

    _log(
        f"request {_short_identifier(event_id)} invoice lookup: "
        f"payment_hash={_short_identifier(payment_hash)}"
    )

    tx = _lookup_wallet_transaction(backend_id, payment_hash)

    if tx is None:
        _log(f"request {_short_identifier(event_id)} invoice lookup: not found")
        await _send_nwc_error(ws, event, "NOT_FOUND", "Invoice not found")
        return

    result = _nwc_transaction(tx)
    _log(
        f"request {_short_identifier(event_id)} invoice lookup completed: "
        f"status={tx.get('status')} method={tx.get('method')} direction={tx.get('direction')}"
    )
    await _send_nwc_success(ws, event, "lookup_invoice", result,
                            wallet_read=(matched.get("id"), backend_id))

async def _handle_get_info_request(
    ws,
    event: dict[str, Any],
    matched: dict[str, Any],
    *,
    early_read_policy: tuple | None = None,
) -> None:
    options = {} if early_read_policy is None else {"early_read_policy": early_read_policy}
    permissions = matched.get("permissions") or {}

    if not bool(permissions.get("get_info", False)):
        await _send_nwc_error(ws, event, "RESTRICTED", "get_info not allowed", **options)
        return

    # Kind 13194 advertises the wallet service's capabilities to every pair.
    # This encrypted reply describes the permissions of the requesting pair.
    methods = ["get_info", "make_invoice"]
    if permissions.get("get_balance"):
        methods.extend(("get_balance", "lookup_invoice", "list_transactions"))
    if permissions.get("pay_invoice"):
        methods.append("pay_invoice")
    result = {
        "alias": "BOLT12 Pay",
        "network": "mainnet",
        "block_height": 0,
        "methods": methods,
    }
    await _send_nwc_success(ws, event, "get_info", result, **options)


def _get_virtual_nwc_balance_msat(conn: dict[str, Any]) -> int:
    limits = conn.get("limits") or {}
    limit = nwc_budget.periodic_limit_sat(limits)
    if limit == 0:
        return 0
    if limit is not None:
        spent_sat = _budget_store().summary(conn)['spent_sat']
        return max(limit - spent_sat, 0) * 1000

    return max(int(limits.get("max_payment_sat") or 0), 0) * 1000


async def _handle_get_balance_request(
    ws,
    event: dict[str, Any],
    matched: dict[str, Any],
    *,
    early_read_policy: tuple | None = None,
) -> None:
    options = {} if early_read_policy is None else {"early_read_policy": early_read_policy}
    permissions = matched.get("permissions") or {}

    if not bool(permissions.get("get_balance", False)):
        await _send_nwc_error(ws, event, "RESTRICTED", "get_balance not allowed", **options)
        return

    try:
        result = {"balance": _get_virtual_nwc_balance_msat(matched)}
    except (OSError, sqlite3.Error, ValueError, KeyError):
        await _send_nwc_error(ws, event, "INTERNAL", "Durable budget balance unavailable", **options)
        return
    await _send_nwc_success(ws, event, "get_balance", result, **options)

async def _handle_list_transactions_request(
    ws,
    event: dict[str, Any],
    matched: dict[str, Any],
    params: dict[str, Any],
) -> None:
    from .app import _db_conn, _decode_history_row

    permissions = matched.get("permissions") or {}

    if not bool(permissions.get("get_balance", False)):
        await _send_nwc_error(ws, event, "RESTRICTED", "list_transactions not allowed")
        return

    if not isinstance(params, dict):
        await _send_nwc_error(ws, event, "INVALID_REQUEST", "Invalid history parameters")
        return
    backend_id = matched.get("backend_id", "lnd-default")
    started = time.monotonic()

    def page():
        with closing(_db_conn()) as conn:
            rows, total = nwc_history.read_page(conn, backend_id, params, int(time.time()))
        transactions = []
        for row in rows:
            transaction = _nwc_transaction(_decode_history_row(row, include_nwc_metadata=True))
            transaction.pop("preimage", None)
            transactions.append(transaction)
        return {"transactions": transactions, "total_count": total}

    try:
        result = await asyncio.to_thread(page)
    except ValueError as exc:
        await _send_nwc_error(ws, event, "INVALID_REQUEST", str(exc))
        return
    except sqlite3.Error:
        await _send_nwc_error(ws, event, "INTERNAL", "Wallet history unavailable")
        return

    if not _can_retry_nwc_response({
        "client_pubkey": str(event.get("pubkey") or ""),
        "wallet_service_pubkey": _extract_first_p_tag(event.get("tags") or []),
        "wallet_read": (matched.get("id"), backend_id),
    }):
        await _send_nwc_error(ws, event, "RESTRICTED", "list_transactions not allowed")
        return

    size = len(_build_nwc_success_content("list_transactions", result).encode("utf-8"))
    nwc_history.trace_runtime("history", offset=params.get("offset") or 0, limit=params.get("limit") or 50,
                              returned=len(result["transactions"]), total=result["total_count"],
                              plaintext_bytes=size, ms=round(1000 * (time.monotonic() - started)))
    if size > nwc_history.MAX_HISTORY_PLAINTEXT:
        await _send_nwc_error(ws, event, "OTHER", "History response too large. Request a smaller page.")
        return
    await _send_nwc_success(ws, event, "list_transactions", result,
                            wallet_read=(matched.get("id"), backend_id))

# ---------------------------------------------------------------------------
# Relay message handling
# ---------------------------------------------------------------------------

def _is_verified_request_event(event: dict[str, Any]) -> bool:
    from .app import _nostr_event_id_hex

    created_at = event.get("created_at")
    now = int(time.time())
    if (
        type(event.get("kind")) is not int or event["kind"] != 23194
        or not _nwc_request_is_fresh(created_at, now)
        or not isinstance(event.get("content"), str)
        or not isinstance(event.get("tags"), list)
    ):
        return False

    for field, size in (("id", 64), ("pubkey", 64), ("sig", 128)):
        value = event.get(field)
        if not isinstance(value, str) or re.fullmatch(r"[a-f0-9]+", value) is None or len(value) != size:
            return False

    try:
        return _nostr_event_id_hex(event) == event["id"] and PublicKeyXOnly(
            bytes.fromhex(event["pubkey"])
        ).verify(bytes.fromhex(event["sig"]), bytes.fromhex(event["id"]))
    except (ValueError, TypeError, RecursionError):
        return False


async def _handle_event_message(ws, conn: dict[str, Any], data: list[Any]) -> None:
    if len(data) < 3 or not isinstance(data[2], dict):
        _log(f"malformed EVENT on {conn.get('name')} ignored: items={len(data)}")
        return

    sub_id = str(data[1] or "")
    event = data[2]
    if not _is_verified_request_event(event):
        return

    event_id = str(event.get("id") or "")
    pubkey = str(event.get("pubkey") or "").strip().lower()
    kind = event.get("kind")
    _log(
        f"EVENT on {conn.get('name')}: sub_id={sub_id} kind={kind} "
        f"event_id={_short_identifier(event_id)} pubkey={_short_identifier(pubkey)}"
    )

    expected_client_pubkey = str(conn.get("client_pubkey") or "").strip().lower()
    if pubkey != expected_client_pubkey:
        _log(
            f"EVENT on {conn.get('name')} ignored: "
            f"client={_short_identifier(pubkey)} "
            f"expected={_short_identifier(expected_client_pubkey)}"
        )
        return

    _log(f"EVENT on {conn.get('name')} accepted: event_id={_short_identifier(event_id)}")

    await _handle_request_event(ws, conn, event)


def _handle_eose_message(conn: dict[str, Any], data: list[Any]) -> None:
    sub_id = str(data[1] or "-") if len(data) > 1 else "-"
    _log(f"EOSE on {conn.get('name')}: sub_id={sub_id}")


def _handle_notice_message(conn: dict[str, Any], data: list[Any]) -> None:
    notice = data[1] if len(data) > 1 else ""
    _log(f"NOTICE on {conn.get('name')}: {_safe_log_text(notice)}")


def _response_belongs_to_group(data, connections):
    pending = _nwc_pending_responses.get(str(data[1])) if len(data) > 1 else None
    if pending is None:
        return True
    for conn in connections:
        if (pending["client_pubkey"] != conn.get("client_pubkey")
                or pending["wallet_service_pubkey"] != conn.get("wallet_service_pubkey")):
            continue
        if not conn.get("id"):
            return True
        try:
            current = _find_matching_connection(pending["client_pubkey"], pending["wallet_service_pubkey"])
        except (OSError, RuntimeError, ValueError, KeyError):
            return False
        return bool(current and relay_binding(current) == relay_binding(conn))
    return False


def _handle_ok_message(conn: dict[str, Any], data: list[Any]) -> None:
    event_id = str(data[1] if len(data) > 1 else "").strip()
    accepted = data[2] if len(data) > 2 else None
    message = data[3] if len(data) > 3 else ""
    _log(
        f"OK on {conn.get('name')}: event_id={_short_identifier(event_id)} "
        f"accepted={accepted} message={_safe_log_text(message)}"
    )

    pending = _nwc_pending_responses.get(event_id)
    if pending is None:
        return

    message_prefix = str(message or "").strip().lower().split(":", 1)[0]
    if accepted is True or message_prefix == "duplicate":
        _remove_pending_nwc_response(event_id)
        return

    if message_prefix in NWC_RETRYABLE_RELAY_REJECTION_PREFIXES:
        raise NwcRelayPublishRejected(
            f"response {_short_identifier(event_id)} rejected: {_safe_log_text(message)}"
        )

    _remove_pending_nwc_response(event_id)
    _log(
        f"response permanently rejected: event_id={_short_identifier(event_id)} "
        f"message={_safe_log_text(message)}"
    )


def _handle_closed_message(
    conn: dict[str, Any],
    data: list[Any],
    *,
    expected_sub_id: str,
) -> None:
    sub_id = str(data[1] if len(data) > 1 else "").strip()
    message = data[2] if len(data) > 2 else ""
    _log(
        f"CLOSED on {conn.get('name')}: sub_id={sub_id or '-'} "
        f"message={_safe_log_text(message)}"
    )
    if sub_id != expected_sub_id:
        return
    raise NwcRelaySubscriptionClosed(
        f"subscription {sub_id} closed: {_safe_log_text(message)}"
    )


def _handle_unhandled_message(conn: dict[str, Any], data: list[Any]) -> None:
    msg_type = str(data[0]) if data else "unknown"
    _log(f"unhandled relay message on {conn.get('name')}: type={_safe_log_text(msg_type)}")


async def handle_nwc_message(ws, conn: dict[str, Any], msg: str) -> None:
    try:
        data = json.loads(msg)
    except Exception:
        _log(f"non-JSON message on {conn.get('name')}: {_safe_log_text(msg, limit=120)}")
        return

    if not isinstance(data, list) or not data:
        _log(
            f"unexpected message format on {conn.get('name')}: "
            f"type={type(data).__name__}"
        )
        return

    msg_type = str(data[0])

    if msg_type == "EVENT":
        await _handle_event_message(ws, conn, data)
        return

    if msg_type == "EOSE":
        _handle_eose_message(conn, data)
        return

    if msg_type == "NOTICE":
        _handle_notice_message(conn, data)
        return

    if msg_type == "OK":
        if not _response_belongs_to_group(data, [conn]):
            return
        _handle_ok_message(conn, data)
        return

    if msg_type == "CLOSED":
        _handle_closed_message(
            conn,
            data,
            expected_sub_id=_build_subscription_id(conn),
        )
        return

    _handle_unhandled_message(conn, data)


def _connection_for_relay_event(
    connections: list[dict[str, Any]],
    event: dict[str, Any],
) -> dict[str, Any] | None:
    event_pubkey = str(event.get("pubkey") or "").strip().lower()
    wallet_service_pubkey = _extract_first_p_tag(event.get("tags") or [])

    for conn in connections:
        if (
            str(conn.get("client_pubkey") or "").strip().lower()
            != event_pubkey
        ):
            continue
        if (
            str(conn.get("wallet_service_pubkey") or "").strip().lower()
            == wallet_service_pubkey
        ):
            return conn

    return None


async def handle_nwc_relay_message(
    ws,
    relay: str,
    connections: list[dict[str, Any]],
    msg: str,
    *,
    enqueue=None,
    retry_in_place=False,
) -> int | None:
    try:
        data = json.loads(msg)
    except Exception:
        _log(f"non-JSON message on {relay}: {_safe_log_text(msg, limit=120)}")
        return None

    if not isinstance(data, list) or not data:
        _log(f"unexpected message format on {relay}: type={type(data).__name__}")
        return None

    msg_type = str(data[0])
    if msg_type == "EVENT":
        if len(data) < 3 or not isinstance(data[2], dict):
            _log(f"malformed EVENT on {relay} ignored: items={len(data)}")
            return None

        event = data[2]
        if not _is_verified_request_event(event):
            return None
        matched = _connection_for_relay_event(connections, event)
        if matched is None:
            _log(
                f"EVENT on {relay} ignored: no configured client match "
                f"event_id={_short_identifier(event.get('id'))} "
                f"client={_short_identifier(event.get('pubkey'))}"
            )
            return None

        _log(
            f"EVENT on {relay} accepted: conn={matched.get('name')} "
            f"event_id={_short_identifier(event.get('id'))}"
        )
        if enqueue is not None:
            await enqueue((matched, event))
        else:
            await _handle_request_event(ws, matched, event)
        try:
            return int(event.get("created_at") or 0) or None
        except (TypeError, ValueError):
            return None

    label = {
        "name": f"relay {relay}",
    }
    if msg_type == "EOSE":
        _handle_eose_message(label, data)
        return None
    if msg_type == "NOTICE":
        _handle_notice_message(label, data)
        return None
    if msg_type == "OK":
        if not _response_belongs_to_group(data, connections):
            return None
        try:
            _handle_ok_message(label, data)
        except NwcRelayPublishRejected:
            if not retry_in_place:
                raise
            # A rejected publication isn't a failed transport. Retry this
            # signed reply once without another wallet dispatch.
            if pending := _nwc_pending_responses.get(str(data[1])):
                nwc_history.trace_runtime("reply_throttled")
                if pending["send_count"] == 1:
                    await asyncio.sleep(1)
                    if (_nwc_pending_responses.get(str(data[1])) is pending
                            and _response_belongs_to_group(data, connections)):
                        await _send_pending_nwc_response(ws, pending, retry=True)
        return None
    if msg_type == "CLOSED":
        _handle_closed_message(
            label,
            data,
            expected_sub_id=_build_relay_subscription_id(relay),
        )
        return None
    _handle_unhandled_message(label, data)
    return None


def _retry_after_seconds(exc: Exception) -> float | None:
    headers = getattr(exc, "headers", None)
    if headers is None:
        response = getattr(exc, "response", None)
        headers = getattr(response, "headers", None)
    if headers is None:
        return None

    try:
        raw_value = headers.get("Retry-After")
        if raw_value is None:
            raw_value = headers.get("retry-after")
        value = float(raw_value)
    except (AttributeError, TypeError, ValueError):
        return None
    return max(0.0, value)


def _nwc_reconnect_delay(
    failure_count: int,
    exc: Exception,
    *,
    jitter: float | None = None,
) -> float:
    exponent = max(0, min(int(failure_count) - 1, 16))
    delay = min(
        NWC_RECONNECT_BASE_SECONDS * (2 ** exponent),
        NWC_RECONNECT_MAX_SECONDS,
    )
    retry_after = _retry_after_seconds(exc)
    if retry_after is not None:
        delay = max(delay, min(retry_after, NWC_RECONNECT_MAX_SECONDS))

    jitter_value = random.uniform(0.85, 1.15) if jitter is None else jitter
    return min(delay * max(0.0, jitter_value), NWC_RECONNECT_MAX_SECONDS)




# ---------------------------------------------------------------------------
# Connection loop
# ---------------------------------------------------------------------------

async def nwc_connection_loop(conn: dict[str, Any]) -> None:
    relay = str(conn.get("relay_url") or "").strip()
    if not relay:
        name = str(conn.get("name") or "NWC Connection").strip()
        _log(f"skipping {name}: no relay URL configured")
        return

    await nwc_relay_loop(relay, [conn])


async def nwc_relay_loop(
    relay: str,
    connections: list[dict[str, Any]],
    *,
    local_relay: LocalNwcRelay | None = None,
    initial_since: int | None = None,
) -> None:
    names = ", ".join(
        str(conn.get("name") or "NWC Connection").strip()
        for conn in connections
    )
    failure_count = 0
    # One REQ covers all pairs. An individual event's timestamp is not a
    # watermark for the others (even a verified or already claimed event can
    # be ahead of their clocks). Retain the original group lookback across
    # reconnects, bounded by the same freshness horizon as durable claims.
    subscription_start = (initial_since if initial_since is not None
                          else int(time.time()) - NWC_INITIAL_LOOKBACK_SECONDS)
    info_event_published_at: float | None = None

    while True:
        connected_at: float | None = None
        try:
            if local_relay is not None and not await local_relay.wait_ready():
                return
            _log(
                f"connecting relay: {relay} "
                f"connections={len(connections)} names={names}"
            )
            options = {"extra_headers": local_relay.runtime_headers()} if local_relay is not None else {}
            async with websockets.connect(relay, ping_interval=20, ping_timeout=20, **options) as ws:
                connected_at = time.monotonic()
                _log(
                    f"connected relay: {relay} connections={len(connections)}"
                )

                if local_relay is None:
                    await _resend_pending_nwc_responses(ws, connections)
                if (
                    local_relay is not None
                    or info_event_published_at is None
                    or time.monotonic() - info_event_published_at
                    >= NWC_INFO_REPUBLISH_SECONDS
                ):
                    await _publish_nwc_info_event(ws, connections[0])
                    info_event_published_at = time.monotonic()
                await _send_nwc_relay_subscription(
                    ws,
                    relay,
                    connections,
                    since=max(subscription_start, int(time.time()) - NWC_REQUEST_DEDUP_TTL_SECONDS),
                )

                interval = LOCAL_NWC_INFO_REPUBLISH_SECONDS if local_relay is not None else NWC_INFO_REPUBLISH_SECONDS
                transport = "integrated" if local_relay is not None else "external"
                nwc_history.trace_runtime("worker_connected", transport=transport, pairs=len(connections))
                inbox = asyncio.Queue(maxsize=NWC_RELAY_INBOX_LIMIT)
                worker = asyncio.current_task()
                queued = _nwc_worker_queued[worker] = {}

                async def enqueue(message):
                    _, event = message
                    queued[event["id"]] = event["created_at"]
                    await inbox.put(message)

                async def receive():
                    nonlocal info_event_published_at
                    while True:
                        remaining = info_event_published_at + interval - time.monotonic()
                        try:
                            if remaining <= 0:
                                raise TimeoutError
                            msg = await asyncio.wait_for(ws.recv(), remaining)
                        except TimeoutError:
                            await _publish_nwc_info_event(ws, connections[0])
                            info_event_published_at = time.monotonic()
                            continue
                        await handle_nwc_relay_message(ws, relay, connections, msg, enqueue=enqueue,
                                                       retry_in_place=local_relay is not None)

                # The reader continues to consume relay acknowledgements while
                # the serial, durable wallet dispatch is awaiting backend I/O.
                reader = asyncio.create_task(receive())
                retry_task = (asyncio.create_task(_resend_pending_nwc_responses(ws, connections, paced=True))
                              if local_relay is not None else None)
                try:
                    while True:
                        next_request = asyncio.create_task(inbox.get())
                        try:
                            await asyncio.wait((reader, next_request), return_when=asyncio.FIRST_COMPLETED)
                            if reader.done():
                                await reader
                                break
                            matched, event = next_request.result()
                        finally:
                            await _cancel_nwc_task(next_request)
                        await _handle_request_event(ws, matched, event)
                        queued.pop(event["id"], None)
                finally:
                    try:
                        await _cancel_nwc_task(reader)
                    finally:
                        try:
                            if retry_task is not None:
                                await _cancel_nwc_task(retry_task)
                        finally:
                            _nwc_worker_queued.pop(worker, None)

        except Exception as exc:
            if (
                connected_at is not None
                and time.monotonic() - connected_at >= NWC_STABLE_CONNECTION_SECONDS
            ):
                failure_count = 0
            failure_count += 1
            retry_delay = _nwc_reconnect_delay(failure_count, exc)
            nwc_history.trace_runtime("worker_reconnect", transport="integrated" if local_relay else "external",
                                      cause=type(exc).__name__, delay_ms=round(1000 * retry_delay),
                                      connected_ms=round(1000 * (time.monotonic() - connected_at)) if connected_at else 0)
            _log(
                f"relay reconnect scheduled: {relay} "
                f"connections={len(connections)} failures={failure_count} "
                f"retry_in={retry_delay:.1f}s after "
                f"{type(exc).__name__}: {_safe_log_text(exc)}"
            )
            await asyncio.sleep(retry_delay)


# ---------------------------------------------------------------------------
# Runtime lifecycle
# ---------------------------------------------------------------------------

def _get_enabled_connections() -> list[dict[str, Any]]:
    try:
        connections = load_connections()
    except Exception as exc:
        _log(
            f"failed to load connections: "
            f"{type(exc).__name__}: {_safe_log_text(exc)}"
        )
        return []

    _log(f"loaded connections: {len(connections)}")

    from .app import lightning_backends, load_config
    cfg = load_config()
    enabled = [c for c in connections if bool(c.get("enabled", True))
        and c.get("id") not in _nwc_unconfirmed_reassignments and (
        c.get("backend_id", lightning_backends.LND_ID) != lightning_backends.LND_ID
        or lightning_backends.lnd_enabled(cfg)
    )]
    _log(f"enabled connections: {len(enabled)}")
    return enabled


def _log_scheduled_connection(conn: dict[str, Any]) -> None:
    _log(
        f"scheduling connection: name={conn.get('name')} "
        f"relay={conn.get('relay_url')} "
        f"client_pubkey={_short_identifier(conn.get('client_pubkey'))}"
    )


async def _cancel_nwc_task(task: asyncio.Task) -> None:
    caller = asyncio.current_task()
    cancelling = caller.cancelling() if caller is not None else 0
    if not task.done():
        task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        # Suppress the child's cancellation, not a NEW cancellation of this
        # worker. Otherwise a worker can continue into the dispatch lock while
        # reassignment owns it and is waiting for that very worker to terminate.
        if caller is not None and caller.cancelling() > cancelling:
            raise
    except Exception:
        pass


async def _stop_all_nwc_tasks() -> None:
    global _nwc_tasks

    for task in list(_nwc_tasks.values()):
        await _cancel_nwc_task(task)

    _nwc_tasks = {}
    _nwc_task_bindings.clear()


async def _start_nwc_tasks(*, resume_cursors=None, exclude_connection_id=None) -> None:
    global _nwc_tasks
    resume_cursors = resume_cursors or {}

    if not _get_server_privkey():
        _log("server key locked, relay connections waiting for unlock")
        await _stop_all_nwc_tasks()
        return

    enabled = [item for item in _get_enabled_connections()
               if exclude_connection_id is None or item.get("id") != exclude_connection_id]
    if not enabled:
        _log("no enabled connections, runtime idle")

    from .app import app
    local_relay = getattr(app.state, "local_nwc_relay", None)
    connections_by_relay: dict[str, list[dict[str, Any]]] = {}
    for conn in enabled:
        relay = str(conn.get("relay_url") or "").strip()
        if conn.get("relay_source") == "integrated":
            continue
        if not relay:
            _log(f"skipping {conn.get('name')}: no relay URL configured")
            continue
        _log_scheduled_connection(conn)
        connections_by_relay.setdefault(relay, []).append(conn)

    for key in set(_nwc_tasks) - set(connections_by_relay) - {None}:
        await _cancel_nwc_task(_nwc_tasks.pop(key))
        _nwc_task_bindings.pop(key, None)

    for relay, relay_connections in connections_by_relay.items():
        _log(
            f"scheduling shared relay connection: relay={relay} "
            f"logical_connections={len(relay_connections)}"
        )
        await _reconcile_nwc_task(relay, relay, relay_connections, initial_since=resume_cursors.get(relay))

    await _schedule_local_nwc(local_relay, enabled, initial_since=resume_cursors.get(None))


async def _reconcile_nwc_task(key, url, connections, *, local_relay=None, initial_since=None):
    bindings = (id(local_relay), frozenset(
        relay_binding(conn) for conn in connections
    ))
    current = _nwc_tasks.get(key)
    if connections and current and not current.done() and _nwc_task_bindings.get(key) == bindings:
        return
    if current is not None:
        await _cancel_nwc_task(_nwc_tasks.pop(key))
        _nwc_task_bindings.pop(key, None)
    if connections and url:
        options = {"local_relay": local_relay} if local_relay is not None else {}
        if initial_since is not None:
            options["initial_since"] = initial_since
        _nwc_tasks[key] = asyncio.create_task(nwc_relay_loop(url, connections, **options))
        _nwc_task_bindings[key] = bindings


async def _schedule_local_nwc(relay: LocalNwcRelay | None, connections: list[dict[str, Any]],
                              *, initial_since=None) -> None:
    local = ([conn for conn in connections if relay.owns_connection(conn)]
             if relay and relay.enabled and relay.supervising else [])
    await _reconcile_nwc_task(None, relay.url if local else None, local, local_relay=relay,
                              initial_since=initial_since)


def relay_access_pairs(relay: LocalNwcRelay) -> list[dict[str, str]]:
    """Only public pair keys and a digest leave the app through the private pipe."""
    from .app import lightning_backends, load_config, _nostr_server_pubkey_hex
    try:
        signer = _nostr_server_pubkey_hex()
        if not signer:
            return []
        cfg = load_config()
        pairs = []
        for item in load_connections():
            if (not relay.owns_connection(item) or not item.get("enabled", True)
                    or item.get("id") in _nwc_unconfirmed_reassignments
                    or item.get("wallet_service_pubkey") != signer):
                continue
            try:
                lightning_backends.bound(cfg, item.get("backend_id", lightning_backends.LND_ID))
            except HTTPException:
                continue
            client = item["client_pubkey"]
            if client == signer or re.fullmatch(r"[a-f0-9]{64}", client) is None:
                continue
            pair = {"wallet": signer, "client": client, "digest": hashlib.sha256(
                relay_access_token(item).encode("ascii"),
            ).hexdigest()}
            if (bridge := getattr(relay, "shared_bridge", None)) and bridge.matches_pair(item):
                pair["shared_ingress"] = True
            pairs.append(pair)
        return pairs
    except (OSError, RuntimeError, ValueError, KeyError, TypeError):
        _log("Relay access metadata unavailable; revoking all client grants")
        return []


def _worker_key(item):
    return None if item.get("relay_source") == "integrated" else item.get("relay_url")


def relay_activation_statuses(items, relay, cfg, signer, *, control_busy=False):
    """Project current assignments without awaiting locks or touching the runtime.

    All callers and the runtime/relay lifecycle execute on the app event loop.
    No await between store read and projection; in-progress control or policy
    exchanges deliberately yield conservative results. The dispatch lock alone
    is not a transition (a payment may own it for a long time).
    """
    from .app import lightning_backends

    if not items:
        return {}
    grants = relay.confirmed_pair_grants() if relay is not None else ()
    transition = control_busy or _nwc_runtime_lock.locked()
    grants_by_client = {}
    for grant in grants or ():
        grants_by_client.setdefault(grant["client"], []).append(grant)
    live_bindings = {}
    for key, bindings in _nwc_task_bindings.items():
        task = _nwc_tasks.get(key)
        if task is not None and not task.done():
            for binding in bindings[1]:
                live_bindings.setdefault(binding[0], []).append((key, binding))
    statuses = {}
    for item in items:
        ident = item["id"]
        status = "pending"
        if ident in _nwc_unconfirmed_reassignments:
            statuses[ident] = "recovery_required"
            continue
        if transition or grants is None:
            statuses[ident] = status
            continue
        integrated = item.get("relay_source") == "integrated"
        # Include grants for the same client even if the wallet key differs.
        # An old integrated capability must not survive an external switch.
        pair_grants = grants_by_client.get(item.get("client_pubkey"), [])
        disabled = not item.get("enabled", True)
        if not disabled:
            try:
                lightning_backends.bound(cfg, item.get("backend_id", lightning_backends.LND_ID))
            except HTTPException:
                disabled = True
        if disabled:
            statuses[ident] = "disabled" if not pair_grants else status
            continue
        if not signer or item.get("wallet_service_pubkey") != signer:
            statuses[ident] = status
            continue
        if integrated:
            if (relay is None or relay._process is None or not relay.enabled or not relay.supervising
                    or not relay.owns_connection(item) or relay.status()["state"] != "ready"):
                statuses[ident] = status
                continue
            if not relay.legacy_loopback:
                try:
                    digest = hashlib.sha256(relay_access_token(item).encode("ascii")).hexdigest()
                except (KeyError, ValueError, TypeError):
                    statuses[ident] = status
                    continue
                if pair_grants != [{"wallet": signer, "client": item["client_pubkey"], "digest": digest}]:
                    statuses[ident] = status
                    continue
                bridge = relay.shared_bridge
                if item.get("shared_relay_ingress"):
                    if not (bridge.matches_pair(item) and bridge.ready() and digest in bridge.digests):
                        statuses[ident] = status
                        continue
                elif digest in bridge.digests:
                    statuses[ident] = status
                    continue
        elif pair_grants:
            statuses[ident] = status
            continue
        key = _worker_key(item)
        task = _nwc_tasks.get(key)
        bindings = _nwc_task_bindings.get(key)
        try:
            binding = relay_binding(item)
            hash(binding)
        except (TypeError, ValueError):
            statuses[ident] = status
            continue
        stale_worker = any(other_key != key or value != binding
                           for other_key, value in live_bindings.get(ident, ()))
        if (not stale_worker and task is not None and not task.done() and not task.cancelling()
                and bindings is not None and bindings[0] == id(relay if integrated else None)
                and binding in bindings[1]):
            status = "configured"
        statuses[ident] = status
    return statuses


def _discard_pair_responses(item):
    for response_id, pending in list(_nwc_pending_responses.items()):
        if (pending["client_pubkey"] == item["client_pubkey"]
                and pending["wallet_service_pubkey"] == item["wallet_service_pubkey"]):
            _remove_pending_nwc_response(response_id)


async def _revoke_unconfirmed_relay(relay, integrated, current):
    # A failed rename/read-back or policy exchange must not leave the old
    # integrated grants installed while new workers are being scheduled.
    if not integrated or not relay or not relay.enabled:
        return True
    if current is not None:
        try:
            if await relay.refresh_access():
                return True
        except Exception:
            pass
    # Last resort: stop this generation if its policy cannot be established.
    # Other identities are not edited. The operator can restart the relay
    # using the stored configuration (or the next app startup does so).
    try:
        await relay.close()
        return True
    except Exception as exc:
        _log(f"relay reassignment revocation not confirmed: {type(exc).__name__}")
        return False


async def _resume_unaffected_workers(resume_cursors, exclude_connection_id=None):
    try:
        await _start_nwc_tasks(resume_cursors=resume_cursors, exclude_connection_id=exclude_connection_id)
    except Exception as exc:
        # Keep the actual storage outcome reportable even if reconciliation
        # itself fails. Never retry a wallet dispatch from this path.
        _log(f"relay reassignment runtime recovery pending: {type(exc).__name__}")


def nwc_settings_match(item, settings):
    """Match only the authorized settings, preserving other legacy keys."""
    return (item.get("name") == (settings["name"].strip() or "NWC Connection")
            and all((item.get("permissions") or {}).get(k) == v
                    for k, v in settings["permissions"].items())
            and all((item.get("limits") or {}).get(k) == v
                    for k, v in settings["limits"].items()))


async def reassign_nwc_relay(connection_id, revision, validate, relay, *, activate=None, settings=None):
    """Caller owns relay_control_lock; serialize runtime then durable dispatch.

    validate() re-reads the authorized current record and target after each wait.
    The returned tuple describes the actual on-disk state, even on failure.
    """
    async with _nwc_runtime_lock, _nwc_dispatch_lock:
        old, target = validate()
        if connection_id in _nwc_unconfirmed_reassignments:
            try:
                confirm_relay_store()
                # A combined write can lose its SQLite finalization ACK after
                # the durable JSON rename. Reconcile the existing editable
                # ledger marker against the actual stored policy before
                # allowing *any* recovery to lift the dispatch fence.
                _budget_store().ensure()
            except (OSError, sqlite3.Error, ValueError, KeyError, RuntimeError):
                return old, "store_unconfirmed"
            # A previous failure may also have left local revocation
            # unacknowledged. Re-establish the policy with this pair fenced.
            if not await _revoke_unconfirmed_relay(relay, True, old):
                return old, "runtime_pending"
            _nwc_unconfirmed_reassignments.discard(connection_id)
            old, target = validate()
        relay_changed = relay_assignment(old) != target
        settings_changed = settings is not None and not nwc_settings_match(old, settings)
        changed = relay_changed or settings_changed
        expected_raw = None
        integrated = (old.get("relay_source") == "integrated"
                      or target.get("relay_source") == "integrated")
        resume_cursors = {}
        if changed:
            # Stop both affected transport groups, including readers and reply
            # retry tasks, before changing the binding. No wallet dispatch can
            # be cancelled here: the dispatch lock has already drained it.
            for key in {_worker_key(old), _worker_key(target)}:
                task = _nwc_tasks.get(key)
                if task:
                    queued = _nwc_worker_queued.get(task)
                    await _cancel_nwc_task(task)
                    if queued:
                        # Give unrelated pairs sharing this worker a chance to
                        # retrieve queued requests on its existing subscription.
                        now = int(time.time())
                        resume_cursors[key] = max(now - NWC_REQUEST_DEDUP_TTL_SECONDS,
                            min(now - NWC_INITIAL_LOOKBACK_SECONDS, min(queued.values()) - 5))
                _nwc_tasks.pop(key, None)
                _nwc_task_bindings.pop(key, None)
            try:
                old, target = validate()
            except Exception:
                await _resume_unaffected_workers(resume_cursors)
                raise
            try:
                if settings_changed:
                    # BudgetStore already coordinates the editable ledger
                    # marker and raw-store replacement. Both relay and policy
                    # are written in that ONE replacement under dispatch.
                    expected_raw = _budget_store().edit_connection(
                        connection_id, revision=revision, **settings, assignment=target,
                        relay_cutoff=lambda: int(time.time()) + NWC_REQUEST_CLOCK_SKEW_SECONDS)
                else:
                    replace_relay_assignment(connection_id, revision=revision, assignment=target,
                        accept_after=int(time.time()) + NWC_REQUEST_CLOCK_SKEW_SECONDS)
            except Exception:
                # The atomic rename may have completed before directory fsync
                # failed. Never blindly undo a committed assignment.
                try:
                    current = get_nwc_connection(connection_id)
                except Exception:
                    current = None
                if current is None or current != old:
                    _nwc_unconfirmed_reassignments.add(connection_id)
                    _discard_pair_responses(old)
                    await _revoke_unconfirmed_relay(relay, integrated, current)
                    if current:
                        await _resume_unaffected_workers(resume_cursors, connection_id)
                    return current, "store_unconfirmed" if current else "store_unknown"
                await _resume_unaffected_workers(resume_cursors)
                return current, "store_failed"
            _discard_pair_responses(old)

        try:
            current = get_nwc_connection(connection_id)
        except Exception:
            current = None
        if current is None:
            _nwc_unconfirmed_reassignments.add(connection_id)
            await _revoke_unconfirmed_relay(relay, integrated, None)
            return None, "store_unknown"
        # For a combined edit attest the full metadata written by the raw
        # mutator (including budget carry and enabled state), and the unchanged
        # decrypted client identity. Never interpret a matching URL alone as
        # a confirmed policy. No secrets are emitted by this comparison.
        def metadata(record):
            return {k: v for k, v in record.items()
                    if k not in ("client_secret", "client_secret_encrypted")}

        if (relay_assignment(current) != target
                or current.get("settings_revision", 0) != revision + int(changed)
                or (settings is not None and not nwc_settings_match(current, settings))
                or (expected_raw is not None and (metadata(current) != metadata(expected_raw)
                    or current.get("client_secret") != old.get("client_secret")))):
            _nwc_unconfirmed_reassignments.add(connection_id)
            _discard_pair_responses(old)
            await _revoke_unconfirmed_relay(relay, integrated, current)
            await _resume_unaffected_workers(resume_cursors, connection_id)
            return current, "store_unconfirmed"
        try:
            # Revoke old integrated grants / install new ones before scheduling
            # the new transport. A failed ACK is never reported as success.
            if integrated and relay and relay.enabled:
                required = None
                if (current.get("enabled", True) and current.get("relay_source") == "integrated"
                        and not relay.legacy_loopback):
                    from .app import lightning_backends, load_config
                    try:
                        lightning_backends.bound(load_config(), current.get("backend_id", "lnd-default"))
                    except HTTPException:
                        pass  # Preserve intentionally inactive backend bindings.
                    else:
                        required = current["client_pubkey"]
                if not await relay.refresh_access(required_client=required):
                    raise RuntimeError("relay policy not acknowledged")
            if activate:
                activate()
            await _start_nwc_tasks(resume_cursors=resume_cursors)
        except Exception:
            if not await _revoke_unconfirmed_relay(relay, integrated, current):
                _nwc_unconfirmed_reassignments.add(connection_id)
            await _resume_unaffected_workers(resume_cursors, connection_id)
            return current, "runtime_pending"
        return current, "changed" if changed else "unchanged"


async def sync_local_nwc_runtime(relay: LocalNwcRelay) -> None:
    """Apply a relay lifecycle change without tearing down external clients."""
    async with _nwc_runtime_lock, _nwc_dispatch_lock:
        await _schedule_local_nwc(relay, _get_enabled_connections() if relay.enabled and _get_server_privkey() else [])


async def reload_nwc_runtime() -> None:
    from .app import app
    if relay := getattr(app.state, "local_nwc_relay", None):
        await relay.refresh_access()
    async with _nwc_runtime_lock, _nwc_dispatch_lock:
        _log("reload requested")
        await _start_nwc_tasks()
        _log("reload complete")


async def start_nwc_runtime() -> None:
    _log("runtime starting")
    async with _nwc_runtime_lock, _nwc_dispatch_lock:
        await _start_nwc_tasks()
