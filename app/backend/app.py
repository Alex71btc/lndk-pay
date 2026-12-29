from __future__ import annotations

import asyncio
import csv
import copy
import json
import math
import os
import re
import shlex
import subprocess
import secrets
import time
import tempfile
from threading import BoundedSemaphore, RLock
from contextlib import asynccontextmanager, closing, contextmanager
from heapq import merge
from concurrent.futures import Future, ThreadPoolExecutor
import hmac
import struct
from html import escape
from pathlib import Path
from typing import Any, Literal, Optional
from urllib.parse import parse_qs, urlparse, urlsplit, urlunsplit, quote

import dns.exception
import dns.flags
import dns.message
import dns.rcode
import dns.resolver
import dns.rdatatype
import httpx
import qrcode
import qrcode.image.svg
import hashlib
import base64
from bisect import bisect_left
import bech32
import sqlite3
from contextlib import nullcontext
from functools import wraps
from datetime import datetime, timezone
from io import BytesIO, StringIO
from fastapi import FastAPI, HTTPException, Query, Depends
from fastapi.exceptions import RequestValidationError
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.responses import FileResponse, Response, HTMLResponse, RedirectResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from starlette.requests import Request as StarletteRequest
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictStr, model_validator
from backend.config import hash_ui_password as _hash_password
from backend.config import load_config, mutate_runtime_config, save_runtime_config as save_config
from backend import companion_push, lightning_backends, privacy_cleanup, nwc_budget, nwc_history, lnurl_pay, bip353_records, bip353_dnssec, client_identity, cookie_policy
from backend import config as backend_config
from backend import shared_relay, relay_diagnostics, amp_payments, amp_invoices, amp_incoming
from backend.config import RELAY_OWN_RECEIPTS_KEY
from backend import zap_notifications, nip39, nip46_signer
from backend import ui_password, lnurl_egress, setup_config, cloudflare_zone
from backend.bitcoin_wallet import MAX_MONEY
from backend.local_nwc_relay import (
    KHATRU_REVISION, RELAY_CLIENT_URL_KEY, RELAY_ENABLED_KEY, RELAY_PUBLIC_URL_KEY, RELAY_USE_PUBLIC_ADDRESS_KEY, RELAY_SHARED_DOMAIN_KEY,
    LocalNwcRelay, MAX_CONNECTIONS_PER_SUBSCRIPTION, prospective_public_url,
)
from backend.payment_outcomes import PaymentRejected
from backend.offer_preview import amount_hint as offer_amount_hint
from backend.nwc import (
    list_nwc_connections,
    load_connection_metadata,
    create_nwc_connection,
    get_nwc_connection,
    build_nwc_uri,
    toggle_nwc_connection,
    delete_nwc_connection,
    relay_assignment,
    PAIR_RELAY_ACCESS,
)
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from coincurve import PrivateKey, PublicKey

# --- Configuration ---------------------------------------------------------
HOME_URL = "/"
APP_URL = "/app"
PAY_URL = "/pay"
BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent
PUBLIC_DIR = PROJECT_ROOT / "frontend" / "public"
ADMIN_DIR = PROJECT_ROOT / "frontend" / "admin"


def _load_app_version() -> str:
    configured_version = os.environ.get("BOLT12_PAY_VERSION", "").strip()
    if configured_version:
        return configured_version

    try:
        return (PROJECT_ROOT / "VERSION").read_text(encoding="utf-8").strip() or "dev"
    except OSError:
        return "dev"


APP_VERSION = _load_app_version()

LNDK_CLI = os.environ.get("LNDK_CLI", "lndk-cli")
LNDK_NETWORK = os.environ.get("LNDK_NETWORK", "bitcoin")
LNDK_GRPC_HOST = os.environ.get("LNDK_GRPC_HOST", "").strip()
LNDK_GRPC_PORT = os.environ.get("LNDK_GRPC_PORT", "7000").strip()
LNDK_CERT_PATH = os.environ.get("LNDK_CERT_PATH", str(Path.home() / "lndk-tls-cert.pem"))
LNDK_MACAROON_PATH = os.environ.get("LNDK_MACAROON_PATH", str(Path.home() / "admin.macaroon"))
LNDK_OFFER_CERT_ERROR = "error.lndk_offer_certificate_unavailable"
LNDK_INVOICE_TIMEOUT_SECONDS = max(
    1,
    int(os.environ.get("LNDK_INVOICE_TIMEOUT_SECONDS", "60")),
)
# Keep the process alive slightly longer than LNDK waits for the BOLT12 invoice.
# This prevents the wrapper from killing lndk-cli before it can return its own
# useful INVOICE_TIMEOUT error.
REQUEST_TIMEOUT = max(
    float(os.environ.get("LNDK_TIMEOUT_SECONDS", "75")),
    float(LNDK_INVOICE_TIMEOUT_SECONDS + 5),
)
CORS_ORIGINS = os.environ.get("CORS_ORIGINS", "*")
ALLOW_PAY_OFFER = os.environ.get("ALLOW_PAY_OFFER", "false").lower() in {"1", "true", "yes", "on"}
LND_ACCESS_MANAGED = os.getenv("BOLT12_PAY_LND_ACCESS_MANAGED") == "true"
LND_STATIC_MOUNT = os.getenv("BOLT12_PAY_STATIC_LND_MOUNT") == "true"
MANAGE_LNDK = os.getenv("BOLT12_PAY_MANAGE_LNDK") == "true"

PUBLIC_BIP353_ADDRESS = os.environ.get("PUBLIC_BIP353_ADDRESS", "").strip()
PUBLIC_LNURL_ADDRESS = os.environ.get("PUBLIC_LNURL_ADDRESS", "").strip()
LNURL_BASE_DOMAIN = os.environ.get("LNURL_BASE_DOMAIN", "").strip().lower()
LNURL_BASE_URL = os.environ.get("LNURL_BASE_URL", "").strip().rstrip("/")
LND_REST_URL = os.environ.get("LND_REST_URL", "").strip().rstrip("/")
LND_REST_INSECURE = os.environ.get("LND_REST_INSECURE", "false").lower() in {"1", "true", "yes", "on"}
PAY_UI_PASSWORD = os.getenv("PAY_UI_PASSWORD", "").strip()
PAY_UI_SESSION_TTL = int(os.getenv("PAY_UI_SESSION_TTL", "1800"))
PAY_UI_COOKIE_NAME = "pay_session"
PAY_UI_COOKIE_SECURE = os.getenv("PAY_UI_COOKIE_SECURE", "false").lower() in {"1", "true", "yes", "on"}
KEYSEND_MESSAGE_RECORD = "34349334"   # Textnachricht
KEYSEND_PUBKEY_RECORD  = "34349339"   # Sender-Pubkey
# --- Login brute-force protection (minimal v2) ---
LOGIN_RATE_LIMIT_WINDOW_SECONDS = int(os.getenv("LOGIN_RATE_LIMIT_WINDOW_SECONDS", "900"))
LOGIN_MAX_FAILED_ATTEMPTS = int(os.getenv("LOGIN_MAX_FAILED_ATTEMPTS", "5"))
LOGIN_LOCKOUT_SECONDS = int(os.getenv("LOGIN_LOCKOUT_SECONDS", "900"))
LOGIN_FAILURE_DELAY_MS = int(os.getenv("LOGIN_FAILURE_DELAY_MS", "1200"))

# Rate-limit state is shared by sync worker threads and async handlers.
# Retain active entries rather than evicting them on attacker-controlled churn.
_RATE_LIMIT_LOCK = RLock()
_LOGIN_MAX_KEYS = 4096
_CLOUDFLARE_MAX_KEYS = 4096
_PUBLIC_ALIAS_MAX_KEYS = 8192
_TRUSTED_PROXIES = client_identity.parse_trusted_proxies(
    os.getenv("BOLT12_PAY_TRUSTED_PROXIES", "")
)
# Trusting client identity does not implicitly authorize scheme headers.
_TRUSTED_SCHEME_PROXIES = client_identity.parse_trusted_proxies(
    os.getenv("BOLT12_PAY_TRUSTED_SCHEME_PROXIES", ""),
    setting="BOLT12_PAY_TRUSTED_SCHEME_PROXIES",
)
_LOGIN_FAILURES: dict[str, list[float]] = {}
_LOGIN_LOCKOUTS: dict[str, float] = {}
_PASSWORD_IN_FLIGHT: set[str] = set()
_PASSWORD_EXECUTOR = ThreadPoolExecutor(
    max_workers=ui_password.MAX_CONCURRENT, thread_name_prefix="ui-password"
)


def _client_ip(request: StarletteRequest) -> str:
    return client_identity.client_ip(request, _TRUSTED_PROXIES)


def _prune_attempts(state: dict[str, list[float]], now: float, window: int) -> None:
    for key, attempts in list(state.items()):
        active = [ts for ts in attempts if now - ts <= window]
        if active:
            state[key] = active
        else:
            state.pop(key, None)


def _prune_login_state(now: float) -> None:
    for ip, until in list(_LOGIN_LOCKOUTS.items()):
        if until <= now:
            _LOGIN_LOCKOUTS.pop(ip, None)
    _prune_attempts(_LOGIN_FAILURES, now, LOGIN_RATE_LIMIT_WINDOW_SECONDS)


def _login_is_locked(ip: str) -> tuple[bool, int]:
    now = time.monotonic()
    _prune_login_state(now)
    until = _LOGIN_LOCKOUTS.get(ip)
    if until and until > now:
        return True, max(1, math.ceil(until - now))
    keys = _LOGIN_FAILURES.keys() | _LOGIN_LOCKOUTS.keys() | _PASSWORD_IN_FLIGHT
    if ip not in keys and len(keys) >= _LOGIN_MAX_KEYS:
        # Fail closed for new identities until state expires; do not evict an
        # existing lockout. Existing identities retain their normal limits.
        return True, 1
    return False, 0


def _record_login_failure(ip: str) -> int:
    now = time.monotonic()
    attempts = _LOGIN_FAILURES.setdefault(ip, [])
    if len(attempts) < max(1, LOGIN_MAX_FAILED_ATTEMPTS):
        attempts.append(now)
    count = len(attempts)
    if count >= max(1, LOGIN_MAX_FAILED_ATTEMPTS):
        _LOGIN_LOCKOUTS[ip] = now + LOGIN_LOCKOUT_SECONDS
    return count


def _record_login_success(ip: str) -> None:
    _LOGIN_FAILURES.pop(ip, None)
    _LOGIN_LOCKOUTS.pop(ip, None)


def _finish_password_attempt(ip: str, valid: bool, reset_on_success: bool):
    # Caller holds the rate-limit lock.
    if valid:
        if reset_on_success:
            _record_login_success(ip)
        return False, 0, True, 0
    return False, 0, False, _record_login_failure(ip)


def _run_argon_attempt(ip: str, supplied: str, expected_hash: str, reset_on_success: bool):
    try:
        valid = ui_password.verify_ui_password(supplied, expected_hash)
        with _RATE_LIMIT_LOCK:
            return _finish_password_attempt(ip, valid, reset_on_success)
    finally:
        with _RATE_LIMIT_LOCK:
            _PASSWORD_IN_FLIGHT.discard(ip)


def _submit_password_attempt(ip: str, supplied: str, expected_hash: str, *,
                             reset_on_success: bool = False):
    # Admit before submitting work: no unbounded KDF queue, and only one
    # expensive check per client. Busy responses do not count as failures.
    with _RATE_LIMIT_LOCK:
        locked, remaining = _login_is_locked(ip)
        if locked:
            return True, remaining, False, 0
        if ip in _PASSWORD_IN_FLIGHT:
            return True, 1, False, 0
        if not ui_password.is_argon_hash(expected_hash):
            # Preserve the atomic, cheap legacy check and its lockout semantics.
            valid = ui_password.verify_ui_password(supplied, expected_hash)
            return _finish_password_attempt(ip, valid, reset_on_success)
        if len(_PASSWORD_IN_FLIGHT) >= ui_password.MAX_CONCURRENT:
            return True, 1, False, 0
        _PASSWORD_IN_FLIGHT.add(ip)
        try:
            return _PASSWORD_EXECUTOR.submit(
                _run_argon_attempt, ip, supplied, expected_hash, reset_on_success
            )
        except BaseException:
            _PASSWORD_IN_FLIGHT.discard(ip)
            raise


def _password_attempt(ip: str, supplied: str, expected_hash: str, *,
                      reset_on_success: bool = False) -> tuple[bool, int, bool, int]:
    result = _submit_password_attempt(
        ip, supplied, expected_hash, reset_on_success=reset_on_success
    )
    return result.result() if isinstance(result, Future) else result


async def _await_password_worker(result):
    if isinstance(result, Future):
        # A disconnected/cancelled request must not release its slot while
        # native work is still running, or cancel the queued worker.
        future = asyncio.wrap_future(result)
        try:
            return await asyncio.shield(future)
        except asyncio.CancelledError:
            # Retrieve a late worker exception even when the caller has gone.
            future.add_done_callback(lambda done: None if done.cancelled() else done.exception())
            raise
    return result


async def _password_attempt_async(ip: str, supplied: str, expected_hash: str):
    return await _await_password_worker(_submit_password_attempt(ip, supplied, expected_hash))


def _run_password_creation(ip: str, password: str) -> str:
    try:
        return ui_password.create_ui_password_hash(password)
    finally:
        with _RATE_LIMIT_LOCK:
            _PASSWORD_IN_FLIGHT.discard(ip)


def _submit_password_creation(ip: str, password: str) -> Future:
    # Creation and verification share both the worker pool and admission slots.
    # Never queue unbounded work, even for an authenticated caller.
    with _RATE_LIMIT_LOCK:
        locked, remaining = _login_is_locked(ip)
        if locked or ip in _PASSWORD_IN_FLIGHT or len(_PASSWORD_IN_FLIGHT) >= ui_password.MAX_CONCURRENT:
            raise HTTPException(429, f"Too many password attempts. Try again in {remaining or 1}s.",
                                headers={"Retry-After": str(remaining or 1)})
        _PASSWORD_IN_FLIGHT.add(ip)
        try:
            return _PASSWORD_EXECUTOR.submit(_run_password_creation, ip, password)
        except BaseException:
            _PASSWORD_IN_FLIGHT.discard(ip)
            raise


def _login_failure_delay(attempt_count: int) -> None:
    factor = max(1, min(attempt_count, 5))
    time.sleep((LOGIN_FAILURE_DELAY_MS * factor) / 1000.0)


# Sync login/logout handlers and async NWC/setup handlers share these stores.
# Only authenticated issuance may evict a live session; never a failed login.
_UI_SESSION_LOCK = RLock()
_PAY_SESSION_MAX_ENTRIES = 256
_NWC_SESSION_MAX_ENTRIES = 128
PAY_SESSIONS: dict[str, dict] = {}

NWC_AUTO_LOCK_OPTIONS = (1, 5, 15, 30, 60, 0)
_NWC_SESSION_REVISION = 0
NWC_COOKIE_NAME = "nwc_session"
NWC_SESSIONS: dict[str, dict] = {}

# --- Cloudflare rate limiting ---
CLOUDFLARE_RATE_LIMIT_WINDOW_SECONDS = int(os.getenv("CLOUDFLARE_RATE_LIMIT_WINDOW_SECONDS", "60"))
CLOUDFLARE_RATE_LIMIT_MAX_REQUESTS = int(os.getenv("CLOUDFLARE_RATE_LIMIT_MAX_REQUESTS", "5"))

_CLOUDFLARE_RATE_LIMITS: dict[str, list[float]] = {}
PUBLIC_ALIAS_INVOICE_RATE_LIMIT_WINDOW_SECONDS = int(
    os.getenv("PUBLIC_ALIAS_INVOICE_RATE_LIMIT_WINDOW_SECONDS", "60")
)
PUBLIC_ALIAS_INVOICE_RATE_LIMIT_MAX_REQUESTS = int(
    os.getenv("PUBLIC_ALIAS_INVOICE_RATE_LIMIT_MAX_REQUESTS", "3")
)
PUBLIC_ALIAS_INVOICE_GLOBAL_RATE_LIMIT_MAX_REQUESTS = int(
    os.getenv("PUBLIC_ALIAS_INVOICE_GLOBAL_RATE_LIMIT_MAX_REQUESTS", "30")
)
# Keep the historical per-alias settings for compatibility. Both public
# invoice protocols also consume a client-wide and an installation-wide budget.
PUBLIC_INVOICE_CLIENT_RATE_LIMIT_MAX_REQUESTS = int(
    os.getenv("PUBLIC_INVOICE_CLIENT_RATE_LIMIT_MAX_REQUESTS", "12")
)
PUBLIC_INVOICE_TOTAL_RATE_LIMIT_MAX_REQUESTS = int(
    os.getenv("PUBLIC_INVOICE_TOTAL_RATE_LIMIT_MAX_REQUESTS", "120")
)
_PUBLIC_INVOICE_MAX_IN_FLIGHT = 8
_PUBLIC_INVOICE_IN_FLIGHT = 0
_PUBLIC_ALIAS_INVOICE_RATE_LIMITS: dict[str, list[float]] = {}

def _check_cloudflare_rate_limit(request: StarletteRequest):
    ip = _client_ip(request)
    with _RATE_LIMIT_LOCK:
        now = time.monotonic()
        _prune_attempts(_CLOUDFLARE_RATE_LIMITS, now, CLOUDFLARE_RATE_LIMIT_WINDOW_SECONDS)
        attempts = _CLOUDFLARE_RATE_LIMITS.get(ip, [])
        if len(attempts) >= max(1, CLOUDFLARE_RATE_LIMIT_MAX_REQUESTS):
            retry_after = max(1, math.ceil(CLOUDFLARE_RATE_LIMIT_WINDOW_SECONDS - (now - attempts[0])))
        elif ip not in _CLOUDFLARE_RATE_LIMITS and len(_CLOUDFLARE_RATE_LIMITS) >= _CLOUDFLARE_MAX_KEYS:
            retry_after = 1
        else:
            _CLOUDFLARE_RATE_LIMITS.setdefault(ip, []).append(now)
            return
        raise HTTPException(status_code=429, detail=f"Rate limit exceeded. Try again in {retry_after}s.")


def _check_public_alias_invoice_rate_limit(
    request: StarletteRequest,
    alias_name: str,
) -> None:
    # Both handlers pass their normalized, resolved receiving name. Wildcard
    # names, different protocols and different wallets share the same budgets.
    ip = _client_ip(request)
    window = max(1, PUBLIC_ALIAS_INVOICE_RATE_LIMIT_WINDOW_SECONDS)
    with _RATE_LIMIT_LOCK:
        now = time.monotonic()
        _prune_attempts(_PUBLIC_ALIAS_INVOICE_RATE_LIMITS, now, window)
        keys_and_limits = (
            ("all", max(1, PUBLIC_INVOICE_TOTAL_RATE_LIMIT_MAX_REQUESTS)),
            (f"ip:{ip}", max(1, PUBLIC_INVOICE_CLIENT_RATE_LIMIT_MAX_REQUESTS)),
            (f"alias:{alias_name}", max(1, PUBLIC_ALIAS_INVOICE_GLOBAL_RATE_LIMIT_MAX_REQUESTS)),
            (f"client:{ip}:{alias_name}", max(1, PUBLIC_ALIAS_INVOICE_RATE_LIMIT_MAX_REQUESTS)),
        )
        new_keys = sum(key not in _PUBLIC_ALIAS_INVOICE_RATE_LIMITS for key, _ in keys_and_limits)
        retry_after = 1 if new_keys and len(_PUBLIC_ALIAS_INVOICE_RATE_LIMITS) + new_keys > _PUBLIC_ALIAS_MAX_KEYS else 0
        for key, limit in keys_and_limits:
            attempts = _PUBLIC_ALIAS_INVOICE_RATE_LIMITS.get(key, [])
            if len(attempts) >= limit:
                retry_after = max(retry_after, math.ceil(window - (now - attempts[0])), 1)
        if retry_after:
            raise HTTPException(429, f"Too many public invoice requests. Try again in {retry_after}s.",
                                headers=_no_store_headers({"Retry-After": str(retry_after)}))
        for key, _ in keys_and_limits:
            _PUBLIC_ALIAS_INVOICE_RATE_LIMITS.setdefault(key, []).append(now)


async def _create_public_bound_invoice(backend_id, **kwargs):
    """Bound concurrent public backend calls without queueing or retrying them."""
    global _PUBLIC_INVOICE_IN_FLIGHT
    with _RATE_LIMIT_LOCK:
        if _PUBLIC_INVOICE_IN_FLIGHT >= _PUBLIC_INVOICE_MAX_IN_FLIGHT:
            raise HTTPException(429, "Too many concurrent public invoice requests.",
                                headers=_no_store_headers({"Retry-After": "1"}))
        _PUBLIC_INVOICE_IN_FLIGHT += 1
    try:
        return await _create_bound_invoice(backend_id, **kwargs)
    finally:
        with _RATE_LIMIT_LOCK:
            _PUBLIC_INVOICE_IN_FLIGHT -= 1


def _get_ui_password_hash() -> str:
    cfg = load_config()
    return str(cfg.get("ui_password_hash", "")).strip()


def _is_pay_ui_enabled() -> bool:
    return bool(_get_ui_password_hash() or PAY_UI_PASSWORD)


def _is_pay_ui_configured() -> bool:
    return bool(_get_ui_password_hash() or PAY_UI_PASSWORD)


def _get_effective_ui_password_hash() -> str:
    return _get_ui_password_hash() or (_hash_password(PAY_UI_PASSWORD) if PAY_UI_PASSWORD else "")


def get_public_bolt12_address():
    cfg = load_config()
    if cfg.get("public_receiving_backend_id") == privacy_cleanup.UNASSIGNED:
        return ""
    return (cfg.get("public_bolt12_address") or "").strip() or PUBLIC_BIP353_ADDRESS

def get_public_lnurl_address():
    cfg = load_config()
    if cfg.get("public_receiving_backend_id") == privacy_cleanup.UNASSIGNED:
        return ""
    return (cfg.get("public_lnurl_address") or "").strip() or PUBLIC_LNURL_ADDRESS


def get_payment_mode():
    cfg = load_config()
    mode = str(cfg.get("payment_mode", "compatibility")).strip().lower()

    if mode not in ("compatibility", "privacy"):
        return "compatibility"

    return mode


def privacy_mode_enabled():
    return get_payment_mode() == "privacy"


def _mask_secret(value: str) -> str:
    value = (value or "").strip()
    if not value:
        return ""
    if len(value) <= 12:
        return "*" * len(value)
    return value[:4] + "…" + value[-4:]


def _hex_pubkey_to_npub(pubkey_hex: str) -> str:
    try:
        data = bytes.fromhex(pubkey_hex)
        five = bech32.convertbits(data, 8, 5, True)
        if not five:
            return ""
        return bech32.bech32_encode("npub", five)
    except Exception:
        return ""


def _derive_pubkey_from_privkey_hex(privkey_hex: str) -> str:
    privkey_hex = (privkey_hex or "").strip().lower()
    if not privkey_hex:
        return ""
    try:
        priv = coincurve.PrivateKey(bytes.fromhex(privkey_hex))
        return priv.public_key_xonly.format().hex()
    except Exception:
        return ""


def _normalize_nsec_to_hex(nsec: str) -> str:
    nsec = (nsec or "").strip()
    if not nsec:
        return ""

    if len(nsec) == 64:
        try:
            private_key = bytes.fromhex(nsec)
        except ValueError as exc:
            raise ValueError("Invalid nsec") from exc
    else:
        hrp, data = bech32.bech32_decode(nsec.lower())
        if hrp != "nsec" or data is None:
            raise ValueError("Invalid nsec")
        decoded = bech32.convertbits(data, 5, 8, False)
        if decoded is None:
            raise ValueError("Invalid nsec payload")
        private_key = bytes(decoded)

    if len(private_key) != 32:
        raise ValueError("Invalid nsec payload")

    try:
        coincurve.PrivateKey(private_key)
    except Exception as exc:
        raise ValueError("Invalid nsec private key") from exc

    return private_key.hex()


def _generate_nostr_private_key_hex() -> str:
    return secrets.token_hex(32)


def _get_nostr_admin_status() -> dict[str, Any]:
    server_privkey = str(
        _get_secret("NOSTR_SERVER_PRIVKEY", "nostr_server_privkey", default="")
        or ""
    ).strip().lower()

    notify_nsec = str(
        _get_secret("NOSTR_NOTIFY_NSEC", "nostr_notify_nsec", default="")
        or ""
    ).strip()

    server_pubkey_hex = _derive_pubkey_from_privkey_hex(server_privkey) if server_privkey else ""
    notify_pubkey_hex = ""

    try:
        notify_hex = _normalize_nsec_to_hex(notify_nsec) if notify_nsec else ""
        notify_pubkey_hex = _derive_pubkey_from_privkey_hex(notify_hex) if notify_hex else ""
    except Exception:
        notify_pubkey_hex = ""

    return {
        "server_key_configured": bool(server_privkey),
        "server_pubkey_hex": server_pubkey_hex,
        "server_npub": _hex_pubkey_to_npub(server_pubkey_hex) if server_pubkey_hex else "",
        "notify_key_configured": bool(notify_nsec),
        "notify_pubkey_hex": notify_pubkey_hex,
        "notify_npub": _hex_pubkey_to_npub(notify_pubkey_hex) if notify_pubkey_hex else "",
        "notify_nsec_masked": _mask_secret(notify_nsec),
        "notify_key_removal": _notify_key_removal_availability(bool(notify_nsec)),
        "secret_store": _nostr_secret_store_public_status(),
    }

def get_cloudflare_config():
    cfg = load_config()
    cf = cfg.get("cloudflare", {}) or {}
    dns_mode = str(cfg.get("dns_mode", "")).strip().lower()

    return {
        "enabled": bool(cf.get("enabled")) or dns_mode == "cloudflare",
        "zone_name": str(cf.get("zone_name", "")).strip(),
        "zone_id": str(cf.get("zone_id", "")).strip(),
        "api_token": str(cf.get("api_token", "")).strip(),
    }

DNS_RESOLVER_LIFETIME = float(os.environ.get("DNS_RESOLVER_LIFETIME", "10"))
DNS_RESOLVER_TIMEOUT = float(os.environ.get("DNS_RESOLVER_TIMEOUT", "10"))
DNS_RESOLVER_NAMESERVERS = [
    server
    for server in os.environ.get("DNS_RESOLVER_NAMESERVERS", "").replace(",", " ").split()
    if server
]
BIP353_DNS_FALLBACK_NAMESERVER = "1.1.1.1"
BIP353_DNS_FALLBACK_URL = "https://1.1.1.1/dns-query"
BIP353_DNS_RETRYABLE_ERRORS = (
    dns.resolver.NXDOMAIN,
    dns.resolver.NoAnswer,
    dns.resolver.NoNameservers,
    dns.exception.Timeout,
)

PUBLIC_BIP353_REPAIR_LOCK = asyncio.Lock()
ALIAS_BIP353_REPAIR_LOCK = asyncio.Lock()
PUBLIC_BIP353_VERIFY_LOCK = asyncio.Lock()
PUBLIC_BIP353_REPAIR_TASK: Optional[asyncio.Task] = None
PUBLIC_BIP353_REPAIR_JOB: dict[str, Any] = {
    "state": "idle",
    "created": False,
    "detail": "",
    "http_status": 200,
    "updated_at": "",
}

# BIP353 lookup outcomes that should fall through to the LNURL path in pay_address:
# authenticated absence only (404); no silent fallback on security/transport failure.
BIP353_LNURL_FALLBACK_STATUSES = frozenset({404})

LNURL_MIN_SENDABLE_MSAT = int(os.environ.get("LNURL_MIN_SENDABLE_MSAT", "1000"))
LNURL_MAX_SENDABLE_MSAT = int(os.environ.get("LNURL_MAX_SENDABLE_MSAT", "1000000000"))
LNURL_COMMENT_ALLOWED = int(os.environ.get("LNURL_COMMENT_ALLOWED", "120"))
LNURL_ALIAS_MODE = os.environ.get("LNURL_ALIAS_MODE", "shared").strip().lower()
LNURL_SHARED_DESCRIPTION = os.environ.get("LNURL_SHARED_DESCRIPTION", "LNURL payment").strip()
LNURL_DEFAULT_DESCRIPTION = os.environ.get("LNURL_DEFAULT_DESCRIPTION", "Lightning payment").strip()
LNURL_ALIAS_MAP_RAW = os.environ.get("LNURL_ALIAS_MAP", "").strip()
LND_TLS_CERT_PATH = os.environ.get("LND_TLS_CERT_PATH", "/secrets/tls.cert").strip()
LND_MACAROON_PATH = os.environ.get("LND_MACAROON_PATH", "/secrets/admin.macaroon").strip()
LND_REST_TIMEOUT = float(os.environ.get("LND_REST_TIMEOUT_SECONDS", "30"))
TX_HISTORY_SYNC_INTERVAL = max(
    5.0,
    float(os.environ.get("TX_HISTORY_SYNC_INTERVAL_SECONDS", "10")),
)
TX_HISTORY_SYNC_MIN_INTERVAL = max(
    0.0,
    float(os.environ.get("TX_HISTORY_SYNC_MIN_INTERVAL_SECONDS", "5")),
)
TX_HISTORY_SYNC_MAX_BACKOFF = max(
    TX_HISTORY_SYNC_INTERVAL,
    float(os.environ.get("TX_HISTORY_SYNC_MAX_BACKOFF_SECONDS", "120")),
)
TX_HISTORY_SYNC_LOCK = asyncio.Lock()
TX_HISTORY_LAST_COMPLETED_MONOTONIC = 0.0
COMPANION_PUSH_WAKE_EVENT = asyncio.Event()
# --- Nostr / Zap Config ----------------------------------------------

# === CONFIG SYSTEM (file + env fallback) ===
APP_DATA_DIR = Path(os.getenv("APP_DATA_DIR", "/data"))
CONFIG_DIR = APP_DATA_DIR / "config"
CONFIG_JSON_PATH = Path(os.getenv("CONFIG_JSON_PATH", str(APP_DATA_DIR / "config.json")))
SECRETS_JSON_PATH = Path(os.getenv("SECRETS_JSON_PATH", str(CONFIG_DIR / "secrets.json")))
DB_PATH = APP_DATA_DIR / "bolt12pay.db"
NOSTR_SECRET_FIELDS = (
    "nostr_notification_signer",
    "nostr_server_privkey",
    "nostr_notify_nsec",
    companion_push.VAPID_PRIVATE_KEY_FIELD,
)
NOSTR_SECRET_STORE_VERSION = 1
NOSTR_SECRET_STORE_PROVIDER = "lnd-ecdh-v1"
NOSTR_SECRET_STORE_INFO = b"bolt12-pay:nostr-secret-store:v1"
NOSTR_SECRET_STORE_CHECK = "bolt12-pay-nostr-secret-store-v1"
NOSTR_SECRET_STORE_KEY: Optional[bytes] = None
NOSTR_SECRET_STORE_LOCK = asyncio.Lock()
NOSTR_SECRET_STORE_STATUS: dict[str, Any] = {
    "state": "starting",
    "encrypted": False,
    "detail": "",
    "updated_at": int(time.time()),
}
CONTACT_ENTRY_TYPES = {
    "lightning_address",
    "bolt12",
    "lnurl",
    "bip353",
    "nostr",
    "node",
    "other",
}

def _ensure_history_dns_evidence_columns(conn):
    columns = {row[1] for row in conn.execute("PRAGMA table_info(history_bip353)")}
    for name in ("dns_zone_id", "published_offer"):
        if name not in columns:
            conn.execute(f"ALTER TABLE history_bip353 ADD COLUMN {name} TEXT")


def init_db():
    APP_DATA_DIR.mkdir(parents=True, exist_ok=True)

    from backend.upgrade_backup import before_backend_migration
    legacy_backup = before_backend_migration(DB_PATH, (CONFIG_JSON_PATH, CONFIG_DIR, SECRETS_JSON_PATH, Path(os.getenv('APP_CONFIG_PATH', str(CONFIG_JSON_PATH)))))
    from backend import config as backend_config
    if legacy_backup and Path(backend_config.CONFIG_PATH).is_file():
        def pin_legacy_receiving(cfg):
            if 'public_receiving_backend_id' in cfg:
                return False
            cfg['public_receiving_backend_id'] = lightning_backends.LND_ID
            return True
        mutate_runtime_config(pin_legacy_receiving)

    conn = sqlite3.connect(DB_PATH)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS offer_history (
            id TEXT PRIMARY KEY,
            offer TEXT NOT NULL,
            label TEXT,
            amount_text TEXT,
            created_at TEXT
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS history_bip353 (
            history_id TEXT NOT NULL,
            alias TEXT NOT NULL,
            address TEXT NOT NULL,
            dns_name TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    _ensure_history_dns_evidence_columns(conn)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS backend_objects (
            object_type TEXT, identifier TEXT, backend_id TEXT NOT NULL,
            PRIMARY KEY (object_type, identifier)
        )
    """)

    conn.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS idx_history_bip353_alias
        ON history_bip353(alias)
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS tx_history (
            payment_hash TEXT PRIMARY KEY,

            direction TEXT NOT NULL,
            type TEXT NOT NULL,
            method TEXT,
            counterparty TEXT,
            origin TEXT,

            amount_sat INTEGER NOT NULL,
            fee_sat INTEGER,

            status TEXT,

            memo TEXT,
            payer_note TEXT,
            identifier TEXT,

            created_at TEXT,
            settled_at TEXT,

            raw_json TEXT
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS contacts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,

            alias TEXT NOT NULL DEFAULT '',
            notes TEXT NOT NULL DEFAULT '',

            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS contact_entries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,

            contact_id INTEGER NOT NULL,

            type TEXT NOT NULL,
            identifier TEXT NOT NULL,

            label TEXT NOT NULL DEFAULT '',

            is_default INTEGER NOT NULL DEFAULT 0,

            created_at INTEGER NOT NULL,

            FOREIGN KEY(contact_id) REFERENCES contacts(id)
        )
    """)

    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_contact_entries_identifier
        ON contact_entries(identifier)
    """)
    try:
        conn.execute("""
            ALTER TABLE contact_entries
            ADD COLUMN is_default INTEGER NOT NULL DEFAULT 0
        """)
    except sqlite3.OperationalError:
        pass

    try:
        conn.execute("ALTER TABLE tx_history ADD COLUMN method TEXT")
    except sqlite3.OperationalError:
        pass

    try:
        conn.execute("ALTER TABLE tx_history ADD COLUMN counterparty TEXT")
    except sqlite3.OperationalError:
        pass
    try:
        conn.execute("ALTER TABLE tx_history ADD COLUMN origin TEXT")
    except sqlite3.OperationalError:
        pass
    try:
        conn.execute("ALTER TABLE tx_history ADD COLUMN payer_note TEXT")
    except sqlite3.OperationalError:
        pass
    lightning_backends.migrate_history(conn)
    nwc_history.init_history(conn)
    amp_payments.init_db(conn)
    amp_incoming.init_db(conn)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_tx_history_created ON tx_history(created_at DESC)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_tx_history_backend_created ON tx_history(backend_id, created_at DESC)")
    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_tx_history_bolt12_match
        ON tx_history(amount_sat, created_at DESC)
        WHERE backend_id = 'lnd-default' AND direction = 'outgoing' AND status = 'settled'
    """)
    conn.commit()
    conn.close()
    companion_push.init_db(DB_PATH)
    from backend.wallet import init_db as init_wallet_db
    with _db_conn() as wallet_conn:
        init_wallet_db(wallet_conn)
        nwc_budget.init_db(wallet_conn)

def _db_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def save_tx_history_item(item: dict, *, lnd_sync=False):
    with _db_conn() as conn:
        if lnd_sync:
            # Fence a stale async history snapshot against the AMP journal's
            # atomic Set-ID binding and terminal projection.
            conn.execute("BEGIN IMMEDIATE")
            if conn.execute("SELECT 1 FROM amp_payment_attempts WHERE set_id=?",
                            (item["payment_hash"],)).fetchone():
                return
        conn.execute(
            """
            INSERT OR REPLACE INTO tx_history (
                payment_hash,
                direction,
                type,
                method,
                counterparty,
                origin,
                amount_sat,
                fee_sat,
                status,
                memo,
                payer_note,
                identifier,
                created_at,
                settled_at,
                raw_json, backend_id, nwc_metadata_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                    (SELECT nwc_metadata_json FROM tx_history
                     WHERE backend_id = ? AND direction = ? AND payment_hash = ?))
            """,
            (
                item["payment_hash"],
                item["direction"],
                item["type"],
                item.get("method"),
                item.get("counterparty"),
                item.get("origin"),
                item["amount_sat"],
                item.get("fee_sat"),
                item.get("status"),
                item.get("memo"),
                item.get("payer_note"),
                item.get("identifier"),
                item.get("created_at"),
                item.get("settled_at"),
                json.dumps(item.get("raw_json", {})),
                item.get("backend_id", "lnd-default"),
                item.get("backend_id", "lnd-default"),
                item["direction"],
                item["payment_hash"],
            ),
        )
    _retain_history_fiat(item)


def _retain_history_fiat(item):
    # Provider I/O is never part of recording a payment. An optional local
    # quote write happens after the payment record has already committed.
    if item.get('status') == 'settled':
        from backend.wallet_fiat_history import capture_current
        try:
            with _db_conn() as conn:
                capture_current(conn, item)
        except sqlite3.Error:
            pass


def _log_tx(
    *,
    payment_hash: str,
    direction: str,
    tx_type: str,
    method: str = "unknown",
    counterparty: str = "",
    origin: str = "web",
    amount_sat: int,
    status: str,
    memo: str = "",
    payer_note: str | None = None,
    identifier: str = "",
    fee_sat: int | None = None,
    created_at: str | None = None,
    settled_at: str | None = None,
    raw_json: dict | None = None,
    lnd_sync: bool = False,
):

    payment_hash = _normalize_payment_hash(payment_hash)

    save_tx_history_item({
        "payment_hash": payment_hash,
        "direction": direction,
        "type": tx_type,
        "method": method,
        "counterparty": counterparty,
        "origin": origin,
        "amount_sat": amount_sat,
        "fee_sat": fee_sat,
        "status": status,
        "memo": memo,
        "payer_note": payer_note,
        "identifier": identifier,
        "created_at": created_at or str(int(time.time())),
        "settled_at": settled_at,
        "raw_json": raw_json or {},
    }, lnd_sync=lnd_sync)

HistoryWallet = Literal["lnd", "phoenixd"]


def list_tx_history(
    limit: int = 50,
    offset: int = 0,
    search: str = "",
    backend_id: str | None = None,
    *,
    wallet: HistoryWallet | None = None,
):
    safe_limit = max(1, min(int(limit or 50), 200))
    safe_offset = max(0, int(offset or 0))
    return _read_tx_history_page(search, backend_id, wallet, safe_limit, safe_offset)


def _history_filter(search, backend_id, wallet):
    search_value = str(search or "").strip().lower()

    where_sql = ""
    params: list[Any] = []

    if search_value:
        pattern = f"%{search_value}%"

        where_sql = """
            WHERE (
                LOWER(COALESCE(tx_history.counterparty, '')) LIKE ?
                OR LOWER(COALESCE(tx_history.identifier, '')) LIKE ?
                OR LOWER(COALESCE(tx_history.memo, '')) LIKE ?
                OR LOWER(COALESCE(tx_history.payer_note, '')) LIKE ?
                OR LOWER(COALESCE(tx_history.payment_hash, '')) LIKE ?
                OR LOWER(COALESCE(tx_history.method, '')) LIKE ?
                OR EXISTS (
                    SELECT 1
                    FROM contact_entries
                    JOIN contacts
                      ON contacts.id = contact_entries.contact_id
                    WHERE
                        LOWER(COALESCE(contacts.alias, '')) LIKE ?
                        AND LOWER(TRIM(contact_entries.identifier)) IN (
                            LOWER(TRIM(COALESCE(tx_history.counterparty, ''))),
                            LOWER(TRIM(COALESCE(tx_history.identifier, '')))
                        )
                )
            )
        """

        params.extend([pattern] * 7)

    if backend_id is not None:
        where_sql += " AND tx_history.backend_id = ?" if where_sql else " WHERE tx_history.backend_id = ?"
        params.append(backend_id)

    if wallet is not None:
        where_sql += " AND " if where_sql else " WHERE "
        where_sql += "tx_history.backend_id GLOB ?"
        params.append("phoenixd-*" if wallet == "phoenixd" else lightning_backends.LND_ID)

    where_sql += (" AND " if where_sql else " WHERE ") + "COALESCE(tx_history.status, '') != 'superseded'"
    return where_sql, params


def _read_tx_history(
    search: str = "",
    backend_id: str | None = None,
    wallet: HistoryWallet | None = None,
):
    where_sql, params = _history_filter(search, backend_id, wallet)
    with _db_conn() as conn:
        rows = conn.execute(
            f"""
            SELECT tx_history.*
            FROM tx_history
            {where_sql}
            ORDER BY created_at DESC, tx_history.rowid ASC
            """,
            params,
        ).fetchall()

    items = [_decode_history_row(row) for row in rows]
    return _collapse_bolt12_outgoing_history(items)


# Restrict the expensive matching work to settled LND outgoing rows. All
# search/wallet filters are applied before matching, just as in the full reader.
_HISTORY_MATCH_SCOPE = "backend_id = 'lnd-default' AND direction = 'outgoing' AND status = 'settled'"
_HISTORY_SYNTHETIC = "(method = 'bolt12' AND (payment_hash GLOB 'bolt12-outgoing-*' OR payment_hash GLOB 'bip353-outgoing-*'))"
_HISTORY_REAL = "(method IN ('bolt11', 'unknown') AND type = 'payment' AND COALESCE(identifier, '') = '')"


def _history_match_table(conn, where_sql, params):
    """Build a connection-local match map without retaining raw payment JSON.

    Amount groups are independent in the existing matching algorithm. Preserve
    its ordering and ambiguity rules, and process only amounts with synthetic
    records. The worst-case metadata working set is one amount group, not all
    history payloads. Nothing in the persistent history is modified.
    """
    conn.execute("CREATE TEMP TABLE history_page_matches (synthetic_id INTEGER PRIMARY KEY, real_id INTEGER UNIQUE NOT NULL)")
    scope = where_sql + (" AND " if where_sql else " WHERE ") + _HISTORY_MATCH_SCOPE
    amounts = conn.execute(
        f"SELECT DISTINCT amount_sat FROM tx_history {scope} AND {_HISTORY_SYNTHETIC}", params
    )
    for (amount,) in amounts:
        # Preserve the relative order of synthetic records and of real
        # candidates separately; the matcher's cross-group order is immaterial.
        fields = "rowid AS history_id, payment_hash, direction, type, method, backend_id, status, amount_sat, identifier, created_at"
        candidates = [dict(row) for row in conn.execute(f"""
            SELECT {fields} FROM tx_history {scope} AND amount_sat = ?
            AND {_HISTORY_SYNTHETIC} ORDER BY created_at DESC, rowid ASC
        """, [*params, amount])]
        times = sorted(t for item in candidates
                       if (t := _history_timestamp_seconds(item["created_at"])) is not None)
        if not times:
            continue
        for item in candidates:
            item["raw_json"] = {}
        real_ids = {}
        rows = conn.execute(f"""
            SELECT {fields} FROM tx_history {scope} AND amount_sat = ?
            AND {_HISTORY_REAL} ORDER BY created_at DESC, rowid ASC
        """, [*params, amount])
        for row in rows:
            payment_time = _history_timestamp_seconds(row["created_at"])
            if payment_time is None:
                continue
            pos = bisect_left(times, payment_time - BOLT12_OUTGOING_MATCH_WINDOW_SECONDS)
            if pos == len(times) or times[pos] > payment_time + BOLT12_OUTGOING_MATCH_WINDOW_SECONDS:
                continue
            item = dict(row)
            raw, = conn.execute("SELECT raw_json FROM tx_history WHERE rowid = ?", (item["history_id"],)).fetchone()
            if raw and (json.loads(raw) or {}).get("payment_request"):
                continue
            real_ids[item["payment_hash"]] = item["history_id"]
            item["raw_json"] = {}
            candidates.append(item)
        for item in _collapse_bolt12_outgoing_history(candidates):
            real_hash = item["raw_json"].get("lnd_payment_hash")
            if real_hash is not None:
                conn.execute("INSERT INTO history_page_matches VALUES (?, ?)",
                             (item["history_id"], real_ids[real_hash]))


def _decode_history_row(row, *, include_nwc_metadata=False):
    item = dict(row)
    if not include_nwc_metadata:
        item.pop("nwc_metadata_json", None)
    if item["raw_json"]:
        item["raw_json"] = json.loads(item["raw_json"])
    return item


def _read_tx_history_page(search, backend_id, wallet, limit, offset):
    if offset > 2**63 - 1:
        return []
    where_sql, params = _history_filter(search, backend_id, wallet)
    with closing(_db_conn()) as conn:
        # Matching and page selection must see the same SQLite snapshot.
        conn.execute("BEGIN")
        _history_match_table(conn, where_sql, params)
        page_where = where_sql + (" AND " if where_sql else " WHERE ")
        page_where += "NOT EXISTS (SELECT 1 FROM history_page_matches WHERE real_id = tx_history.rowid)"
        rows = conn.execute(f"""
            SELECT tx_history.*, (SELECT real_id FROM history_page_matches
                                  WHERE synthetic_id = tx_history.rowid) AS matched_id
            FROM tx_history {page_where}
            ORDER BY created_at DESC, tx_history.rowid ASC
            LIMIT ? OFFSET ?
        """, [*params, limit, offset])
        items = []
        for row in rows:
            item = _decode_history_row(row)
            matched_id = item.pop("matched_id")
            if matched_id is not None:
                real = conn.execute("SELECT * FROM tx_history WHERE rowid = ?", (matched_id,)).fetchone()
                item = _merge_bolt12_history_item(item, _decode_history_row(real))
            items.append(item)
        return items


BOLT12_OUTGOING_MATCH_WINDOW_SECONDS = 30


def _history_timestamp_seconds(value: Any) -> int | None:
    try:
        return int(float(str(value or "").strip()))
    except (TypeError, ValueError):
        return None


def _is_synthetic_bolt12_outgoing(item: dict[str, Any]) -> bool:
    payment_hash = str(item.get("payment_hash") or "")
    return (
        item.get("direction") == "outgoing"
        and item.get("backend_id", "lnd-default") == "lnd-default"
        and item.get("method") == "bolt12"
        and (
            payment_hash.startswith("bolt12-outgoing-")
            or payment_hash.startswith("bip353-outgoing-")
        )
    )


def _merge_bolt12_history_item(original, payment):
    merged = dict(original)
    merged["fee_sat"] = payment.get("fee_sat")
    merged["settled_at"] = payment.get("settled_at") or merged.get("settled_at")
    merged_raw = dict(merged.get("raw_json") or {})
    merged_raw["lnd_payment_hash"] = payment.get("payment_hash")
    merged_raw["lnd_payment_match"] = "inferred_from_amount_and_time"
    merged_raw["lnd_payment"] = payment.get("raw_json") or {}
    merged["raw_json"] = merged_raw
    return merged


def _collapse_bolt12_outgoing_history(
    items: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Fold LND's payment row into Bolt12 Pay's semantic BOLT12 row.

    LNDK's PayOffer response confirms success but does not expose the payment
    hash. Bolt12 Pay therefore records the BOLT12 context with a synthetic ID,
    while the LND history sync later sees the same payment under its real hash.
    For display only, pair mutually closest settled records. Real BOLT11
    invoices and unresolved payments are never candidates for this heuristic.
    """

    lnd_payments = [
        item
        for item in items
        if item.get("direction") == "outgoing"
        and item.get("method") in {"bolt11", "unknown"}
        and item.get("type") == "payment"
        and item.get("backend_id", "lnd-default") == "lnd-default"
        and item.get("status") == "settled"
        and not item.get("identifier")
        and not (item.get("raw_json") or {}).get("payment_request")
        and not _is_synthetic_bolt12_outgoing(item)
    ]
    matched_payment_hashes: set[str] = set()
    collapsed: list[dict[str, Any]] = []

    for original in items:
        if not _is_synthetic_bolt12_outgoing(original) or original.get("status") != "settled":
            collapsed.append(original)
            continue

        bolt12_time = _history_timestamp_seconds(original.get("created_at"))
        if bolt12_time is None:
            collapsed.append(original)
            continue

        candidates = []
        for payment in lnd_payments:
            payment_hash = str(payment.get("payment_hash") or "")
            if not payment_hash or payment_hash in matched_payment_hashes:
                continue
            if payment.get("amount_sat") != original.get("amount_sat"):
                continue
            payment_time = _history_timestamp_seconds(payment.get("created_at"))
            if payment_time is None:
                continue

            distance = abs(payment_time - bolt12_time)
            if distance <= BOLT12_OUTGOING_MATCH_WINDOW_SECONDS:
                candidates.append((distance, payment_time, payment))

        if not candidates:
            collapsed.append(original)
            continue

        candidates.sort(key=lambda candidate: candidate[:2])
        distance, payment_time, payment = candidates[0]
        if (len(candidates) > 1 and candidates[1][0] == distance) or any(
            other is not original
            and _is_synthetic_bolt12_outgoing(other)
            and other.get("status") == "settled"
            and other.get("amount_sat") == payment.get("amount_sat")
            and (other_time := _history_timestamp_seconds(other.get("created_at"))) is not None
            and abs(other_time - payment_time) <= distance
            for other in items
        ):
            collapsed.append(original)
            continue
        matched_payment_hashes.add(str(payment.get("payment_hash") or ""))

        collapsed.append(_merge_bolt12_history_item(original, payment))

    return [
        item
        for item in collapsed
        if not (
            item.get("backend_id", "lnd-default") == "lnd-default"
            and item.get("direction") == "outgoing"
            and item.get("method") in {"bolt11", "unknown"}
            and item.get("type") == "payment"
            and str(item.get("payment_hash") or "") in matched_payment_hashes
        )
    ]

def update_tx_history_metadata(
    payment_hash: str,
    *,
    memo: str | None = None,
    payer_note: str | None = None,
    counterparty: str | None = None,
    method: str | None = None,
    origin: str | None = None,
):
    fields = []
    values = []

    if memo is not None:
        fields.append("memo = ?")
        values.append(memo)

    if payer_note is not None:
        fields.append("payer_note = ?")
        values.append(payer_note)

    if counterparty is not None:
        fields.append("counterparty = ?")
        values.append(counterparty)

    if method is not None:
        fields.append("method = ?")
        values.append(method)

    if origin is not None:
        fields.append("origin = ?")
        values.append(origin)

    if not fields:
        return

    values.append(payment_hash)

    with _db_conn() as conn:
        conn.execute(
            f"""
            UPDATE tx_history
            SET {", ".join(fields)}
            WHERE payment_hash = ? AND backend_id = 'lnd-default'
            """,
            values,
        )

def list_offer_history(limit: int = 50):
    safe_limit = max(1, min(int(limit or 50), 200))

    with _db_conn() as conn:
        rows = conn.execute(
            """
            SELECT h.id, h.offer, h.label, h.amount_text, h.created_at,
                   COALESCE(o.backend_id, 'lnd-default') AS backend_id
            FROM offer_history h LEFT JOIN backend_objects o
              ON o.object_type='offer' AND o.identifier=h.offer
            ORDER BY h.created_at DESC
            LIMIT ?
            """,
            (safe_limit,),
        ).fetchall()

    items = [dict(row) for row in rows]

    for item in items:
        item["bip353_aliases"] = list_history_bip353(item["id"])

    return items

def _address_offer_references(cfg):
    """Existing config is the canonical owner; never copy offers to history."""
    refs = {}
    def add(offer, backend, address):
        if not isinstance(offer, str) or not offer.startswith("lno1"):
            return
        item = refs.setdefault(offer, {"owners": set(), "addresses": set()})
        item["owners"].add(backend or lightning_backends.LND_ID)
        if address:
            item["addresses"].add(address)
    domain = get_bip353_base_domain() or get_lnurl_base_domain()
    for alias, item in (cfg.get("aliases") or {}).items():
        if isinstance(item, dict):
            add(item.get("last_offer"), item.get("backend_id"), f"{alias}@{domain}" if domain else alias)
    for item in cfg.get("bip353_publications") or []:
        if isinstance(item, dict):
            name = str(item.get("dns_name") or "")
            address = name.replace(".user._bitcoin-payment.", "@", 1) if ".user._bitcoin-payment." in name else name
            add(item.get("offer"), item.get("backend_id"), address)
    direct = cfg.get("public_standard_offer")
    if isinstance(direct, dict):
        add(direct.get("offer"), direct.get("backend_id"), "")
    return refs


def list_manager_offer_history(limit=50):
    """One read-only view, keeping all address-owned offers out of destructive actions."""
    cfg = load_config()
    refs = _address_offer_references(cfg)
    items = list_offer_history(limit)
    # Keep older DNS-linked history accessible even outside the ordinary history limit.
    seen = {item["id"] for item in items}
    for publication in list_all_history_bip353():
        history_id = publication["history_id"]
        if history_id not in seen:
            row = get_offer_history_item(history_id)
            if row:
                items.append({**row, "backend_id": _offer_backend_id(row["offer"]),
                              "bip353_aliases": list_history_bip353(history_id)})
                seen.add(history_id)
    grouped = {}
    for item in items:
        offer = item["offer"]
        if offer not in grouped:
            grouped[offer] = {**item, "history_ids": [item["id"]],
                              "bip353_aliases": list(item.get("bip353_aliases") or [])}
        else:
            group = grouped[offer]
            group["history_ids"].append(item["id"])
            group["bip353_aliases"].extend(item.get("bip353_aliases") or [])
    for offer, ref in refs.items():
        owners = ref["owners"]
        # A conflicting saved binding is not assigned to a guessed wallet.
        recorded = _offer_backend_candidates(offer, cfg)
        backend = next(iter(owners)) if len(owners) == 1 and not (recorded - owners) else "unassigned"
        group = grouped.setdefault(offer, {"id": None, "offer": offer, "label": "", "amount_text": "", "created_at": "",
                                           "bip353_aliases": [], "history_ids": []})
        group.update(address_managed=True, managed_addresses=sorted(ref["addresses"]), backend_id=backend)
    return list(grouped.values())


def _clear_unlinked_offer_history():
    """Clear ordinary history only; keep every address/publication reference and DNS record."""
    protected = set(_address_offer_references(load_config()))
    with _db_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        rows = conn.execute("SELECT id, offer FROM offer_history WHERE id NOT IN "
                            "(SELECT history_id FROM history_bip353)").fetchall()
        removals = [(row["id"],) for row in rows if row["offer"] not in protected]
        conn.executemany("DELETE FROM offer_history WHERE id=?", removals)
    return len(removals)


def create_contact(alias: str = "", notes: str = "") -> int:
    now = int(time.time())

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    cur.execute(
        """
        INSERT INTO contacts (
            alias,
            notes,
            created_at,
            updated_at
        )
        VALUES (?, ?, ?, ?)
        """,
        (
            alias,
            notes,
            now,
            now,
        ),
    )

    contact_id = cur.lastrowid

    conn.commit()
    conn.close()

    return contact_id

def add_contact_entry(
    contact_id: int,
    entry_type: str,
    identifier: str,
    label: str = "",
    is_default: bool = False,
):
    if entry_type not in CONTACT_ENTRY_TYPES:
        raise ValueError(f"Unknown contact entry type: {entry_type}")

    conn = sqlite3.connect(DB_PATH)

    conn.execute(
        """
        INSERT INTO contact_entries (
            contact_id,
            type,
            identifier,
            label,
            is_default,
            created_at
        )
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            contact_id,
            entry_type,
            identifier,
            label,
            int(bool(is_default)),
            int(time.time()),
        ),
    )

    conn.commit()
    conn.close()

def list_contact_entries(contact_id: int):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row

    rows = conn.execute(
        """
        SELECT
            id,
            type,
            identifier,
            label,
            is_default,
            created_at
        FROM contact_entries
        WHERE contact_id = ?
        ORDER BY created_at
        """,
        (contact_id,),
    ).fetchall()

    conn.close()

    return [
        {
            "id": row["id"],
            "type": row["type"],
            "identifier": row["identifier"],
            "label": row["label"],
            "isDefault": bool(row["is_default"]),
            "created_at": row["created_at"],
        }
        for row in rows
    ]

def list_contacts():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row

    rows = conn.execute(
        """
        SELECT
            id,
            alias,
            notes,
            created_at,
            updated_at
        FROM contacts
        ORDER BY
            CASE
                WHEN alias = '' THEN 1
                ELSE 0
            END,
            LOWER(alias),
            created_at
        """
    ).fetchall()

    conn.close()

    contacts = [dict(row) for row in rows]

    for contact in contacts:
        contact["entries"] = list_contact_entries(contact["id"])

    return contacts

def update_contact(
    contact_id: int,
    alias: str,
    notes: str,
):
    conn = sqlite3.connect(DB_PATH)

    conn.execute(
        """
        UPDATE contacts
        SET
            alias = ?,
            notes = ?,
            updated_at = ?
        WHERE id = ?
        """,
        (
            alias,
            notes,
            int(time.time()),
            contact_id,
        ),
    )

    conn.commit()
    conn.close()


def delete_contact_entries(contact_id: int):
    conn = sqlite3.connect(DB_PATH)

    conn.execute(
        """
        DELETE FROM contact_entries
        WHERE contact_id = ?
        """,
        (contact_id,),
    )

    conn.commit()
    conn.close()


def delete_contact(contact_id: int):
    conn = sqlite3.connect(DB_PATH)

    conn.execute(
        """
        DELETE FROM contacts
        WHERE id = ?
        """,
        (contact_id,),
    )

    conn.commit()
    conn.close()

def get_offer_history_item(item_id: str):
    with _db_conn() as conn:
        row = conn.execute(
            """
            SELECT id, offer, label, amount_text, created_at
            FROM offer_history
            WHERE id = ?
            """,
            (str(item_id or "").strip(),),
        ).fetchone()

    return dict(row) if row else None

def list_history_bip353(history_id: str):
    with _db_conn() as conn:
        rows = conn.execute(
            """
            SELECT history_id, alias, address, dns_name, created_at
            FROM history_bip353
            WHERE history_id = ?
            ORDER BY created_at DESC
            """,
            (str(history_id or "").strip(),),
        ).fetchall()

    return [dict(row) for row in rows]


def list_all_history_bip353():
    with _db_conn() as conn:
        rows = conn.execute(
            """
            SELECT
                history_bip353.history_id,
                history_bip353.alias,
                history_bip353.address,
                history_bip353.dns_name,
                history_bip353.created_at,
                offer_history.offer,
                history_bip353.dns_zone_id,
                history_bip353.published_offer
            FROM history_bip353
            INNER JOIN offer_history
                ON offer_history.id = history_bip353.history_id
            ORDER BY history_bip353.created_at DESC
            """
        ).fetchall()

    return [dict(row) for row in rows]


def get_history_bip353_by_alias(alias: str):
    with _db_conn() as conn:
        row = conn.execute(
            """
            SELECT history_id, alias, address, dns_name, created_at, dns_zone_id, published_offer
            FROM history_bip353
            WHERE alias = ?
            """,
            (str(alias or "").strip(),),
        ).fetchone()

    return dict(row) if row else None


def save_history_bip353(history_id: str, alias: str, address: str, dns_name: str, *,
                         dns_zone_id: str | None = None, published_offer: str | None = None,
                         expected_offer: str | None = None):
    with _db_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if expected_offer is not None or published_offer is not None:
            parent = conn.execute("SELECT offer FROM offer_history WHERE id=?", (history_id,)).fetchone()
            if not parent or parent[0] != (expected_offer if expected_offer is not None else published_offer):
                raise HTTPException(409, "History offer changed during publication")
        conn.execute(
            """
            INSERT OR REPLACE INTO history_bip353 (
                history_id, alias, address, dns_name, created_at, dns_zone_id, published_offer
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(history_id or "").strip(),
                str(alias or "").strip(),
                str(address or "").strip(),
                str(dns_name or "").strip(),
                datetime.now(timezone.utc).isoformat(), dns_zone_id, published_offer,
            ),
        )


def delete_history_bip353(alias: str):
    with _db_conn() as conn:
        conn.execute(
            "DELETE FROM history_bip353 WHERE alias = ?",
            (str(alias or "").strip(),),
        )


def save_offer_history_item(item: dict):
    with _db_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        item_id = str(item.get("id") or "").strip()
        offer = str(item.get("offer") or "").strip()
        old = conn.execute("SELECT offer FROM offer_history WHERE id=?", (item_id,)).fetchone()
        if ((not old or old[0] != offer) and conn.execute(
                "SELECT 1 FROM history_bip353 WHERE history_id=?", (item_id,)).fetchone()):
            raise HTTPException(409, "Cannot replace an offer with existing DNS publications")
        conn.execute(
            """
            INSERT OR REPLACE INTO offer_history (
                id, offer, label, amount_text, created_at
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                str(item.get("id") or "").strip(),
                str(item.get("offer") or "").strip(),
                str(item.get("label") or "").strip(),
                str(item.get("amountText") or item.get("amount_text") or "").strip(),
                str(item.get("createdAt") or item.get("created_at") or "").strip(),
            ),
        )


def _offer_backend_id(offer: str) -> str:
    with _db_conn() as conn:
        row = conn.execute(
            "SELECT backend_id FROM backend_objects WHERE object_type='offer' AND identifier=?",
            (offer,),
        ).fetchone()
    return row[0] if row else lightning_backends.LND_ID


def _offer_backend_candidates(offer: str, cfg: dict) -> set[str]:
    """Return stored provenance without guessing an unknown offer owner."""
    if not offer:
        return set()
    owners = {item.get('backend_id', lightning_backends.LND_ID)
              for item in [*(cfg.get('aliases') or {}).values(), *cfg.get('bip353_publications', [])]
              if (item.get('last_offer') or item.get('offer')) == offer}
    with _db_conn() as conn:
        row = conn.execute("SELECT backend_id FROM backend_objects WHERE object_type='offer' AND identifier=?",
                           (offer,)).fetchone()
        if row:
            owners.add(row[0])
        elif conn.execute('SELECT 1 FROM offer_history WHERE offer=?',(offer,)).fetchone():
            owners.add(lightning_backends.LND_ID)
    return owners


def _known_offer_backend_id(offer: str, cfg: dict) -> Optional[str]:
    """Return an owner only when stored provenance is unambiguous."""
    owners = _offer_backend_candidates(offer, cfg)
    if len(owners) != 1:
        return None
    return owners.pop()


def _known_offer_backend_name(offer: str, cfg: dict) -> Optional[str]:
    return _receiving_wallet_name(_known_offer_backend_id(offer, cfg))


def _receiving_wallet_name(owner: Optional[str]) -> Optional[str]:
    if not owner:
        return None
    return 'LND' if owner == lightning_backends.LND_ID else 'Phoenixd' if owner.startswith('phoenixd-') else None


def delete_offer_history_item(item_id: str):
    with _db_conn() as conn:
        conn.execute(
            """
            DELETE FROM history_bip353
            WHERE history_id = ?
            """,
            (item_id,),
        )

        conn.execute(
            "DELETE FROM offer_history WHERE id = ?",
            (item_id,),
        )

        conn.commit()

def delete_history_bip353(
    history_id: str,
    alias: str,
):
    with _db_conn() as conn:
        conn.execute(
            """
            DELETE FROM history_bip353
            WHERE history_id = ?
            AND alias = ?
            """,
            (
                history_id,
                alias,
            ),
        )
        conn.commit()

def clear_offer_history():
    with _db_conn() as conn:
        conn.execute("DELETE FROM history_bip353")
        conn.execute("DELETE FROM offer_history")
        conn.commit()

def _load_json_file(path: Path):
    try:
        if not path.exists():
            return {}
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _deep_get(data, *keys, default=None):
    cur = data
    for key in keys:
        if not isinstance(cur, dict) or key not in cur:
            return default
        cur = cur[key]
    return cur


def _get_setting(env_name, *config_path, default=None):
    env_val = os.getenv(env_name)
    if env_val not in (None, ""):
        return env_val
    return _deep_get(_load_json_file(CONFIG_JSON_PATH), *config_path, default=default)


def _get_secret(env_name, *config_path, default=None):
    env_val = os.getenv(env_name)
    if env_val not in (None, ""):
        return env_val
    return _deep_get(load_secrets(), *config_path, default=default)

_NOSTR_DEFAULT_RELAYS_RAW = _get_setting(
    "NOSTR_DEFAULT_RELAYS",
    "nostr",
    "default_relays",
    default=[
        "wss://relay.primal.net",
        "wss://relay.damus.io",
        "wss://nos.lol",
        "wss://relay.getalby.com/v1",
        "wss://offchain.pub"
    ],
)

if isinstance(_NOSTR_DEFAULT_RELAYS_RAW, str):
    NOSTR_DEFAULT_RELAYS = [x.strip() for x in _NOSTR_DEFAULT_RELAYS_RAW.split(",") if x.strip()]
else:
    NOSTR_DEFAULT_RELAYS = [str(x).strip() for x in (_NOSTR_DEFAULT_RELAYS_RAW or []) if str(x).strip()]


OLD_DEFAULT_NOSTR_RELAYS = [
    "wss://relay.primal.net",
    "wss://relay.damus.io",
    "wss://nos.lol",
    "wss://relay.getalby.com/v1",
    "wss://offchain.pub",
    "wss://relay.alex71btc.com",
]

TARGET_DEFAULT_NOSTR_RELAYS = [
    "wss://relay.primal.net",
    "wss://relay.damus.io",
    "wss://nos.lol",
    "wss://relay.getalby.com/v1",
    "wss://offchain.pub"
]


def _local_normalize_relays(relays):
    out = []
    seen = set()
    for relay in relays or []:
        parts = str(relay).replace("\r", "").split("\n")
        for part in parts:
            value = part.strip()
            if not value:
                continue
            if not (
                value.startswith("wss://")
                or value.startswith("ws://")
            ):
                continue
            if value in seen:
                continue
            seen.add(value)
            out.append(value)
    return out


def _effective_default_nostr_relays():
    current = _local_normalize_relays(NOSTR_DEFAULT_RELAYS)
    old = _local_normalize_relays(OLD_DEFAULT_NOSTR_RELAYS)
    target = _local_normalize_relays(TARGET_DEFAULT_NOSTR_RELAYS)

    if not current or current == old:
        return target
    return current


def _migrate_default_nostr_relays() -> None:
    def mutate(cfg, existed):
        nostr_cfg = cfg.get("nostr") or {}
        if not isinstance(nostr_cfg, dict):
            return False
        current = _local_normalize_relays(nostr_cfg.get("default_relays") or [])
        old = _local_normalize_relays(OLD_DEFAULT_NOSTR_RELAYS)
        target = _local_normalize_relays(TARGET_DEFAULT_NOSTR_RELAYS)
        if current and current != old:
            return False
        nostr_cfg["default_relays"] = target
        cfg["nostr"] = nostr_cfg
        # A direct Uvicorn start may seed relays before the entrypoint.
        if (not existed and CONFIG_JSON_PATH.resolve() == Path(backend_config.CONFIG_PATH).resolve()):
            cfg["address_privacy"] = dict(backend_config.NEW_ADDRESS_PRIVACY)
        return True

    try:
        backend_config.update_raw_config(CONFIG_JSON_PATH, mutate)
    except Exception as exc:
        print(f"[Nostr] relay migration skipped: {type(exc).__name__}", flush=True)


_migrate_default_nostr_relays()


def _migrate_legacy_nostr_zap_poll_interval() -> None:
    """Replace the old 15 second default without overriding an env setting."""
    if os.getenv("NOSTR_ZAP_POLL_INTERVAL") not in (None, ""):
        return

    def mutate(cfg, existed):
        nostr_cfg = cfg.get("nostr") or {}
        if not isinstance(nostr_cfg, dict):
            return False
        current = nostr_cfg.get("zap_poll_interval")
        if current is None or float(current) != 15.0:
            return False
        nostr_cfg["zap_poll_interval"] = 1
        cfg["nostr"] = nostr_cfg
        return True

    try:
        if backend_config.update_raw_config(CONFIG_JSON_PATH, mutate):
            print("[Zap] migrated polling interval from 15s to 1s", flush=True)
    except Exception as exc:
        print(f"[Zap] polling interval migration skipped: {type(exc).__name__}", flush=True)


_migrate_legacy_nostr_zap_poll_interval()

NOSTR_ZAP_POLL_INTERVAL = max(
    0.1,
    float(
        _get_setting(
            "NOSTR_ZAP_POLL_INTERVAL",
            "nostr",
            "zap_poll_interval",
            default=1,
        )
        or 1
    ),
)
NOSTR_RELAY_OPEN_TIMEOUT = max(
    0.1,
    float(os.getenv("NOSTR_RELAY_OPEN_TIMEOUT_SECONDS", "5")),
)
NOSTR_RELAY_ACK_TIMEOUT = max(
    0.1,
    float(os.getenv("NOSTR_RELAY_ACK_TIMEOUT_SECONDS", "3")),
)
NOSTR_ZAP_RETRY_BASE_SECONDS = max(
    1.0,
    float(os.getenv("NOSTR_ZAP_RETRY_BASE_SECONDS", "2")),
)
NOSTR_ZAP_RETRY_MAX_SECONDS = max(
    NOSTR_ZAP_RETRY_BASE_SECONDS,
    float(os.getenv("NOSTR_ZAP_RETRY_MAX_SECONDS", "60")),
)
NOSTR_ZAP_INVOICE_EXPIRY_SECONDS = max(
    60,
    int(os.getenv("NOSTR_ZAP_INVOICE_EXPIRY_SECONDS", "3600")),
)
NOSTR_ZAP_EXPIRY_GRACE_SECONDS = max(
    0,
    int(os.getenv("NOSTR_ZAP_EXPIRY_GRACE_SECONDS", "300")),
)
NOSTR_ZAP_NOT_FOUND_GRACE_SECONDS = max(
    0,
    int(os.getenv("NOSTR_ZAP_NOT_FOUND_GRACE_SECONDS", "120")),
)
NOSTR_ZAP_WAKE_EVENT = asyncio.Event()
NOSTR_ZAP_NEXT_ATTEMPT_MONOTONIC: dict[str, float] = {}
# Single supported app process: bound new Zap work without evicting open items.
_ZAP_MAX_PENDING = 256
_ZAP_MAX_TERMINAL = 128
_ZAP_TERMINAL_RETENTION_SECONDS = 7 * 86400
_ZAP_QUEUE_IN_FLIGHT = 0
_ZAP_RELAY_PARALLELISM = 4
_ZAP_RELAY_ATTEMPTS_PER_PASS = 16
_ZAP_RELAY_ATTEMPT_SECONDS = 20.0
_ZAP_RELAY_PASS_SECONDS = 60.0
_ZAP_RELAY_MAX_ACK_FRAMES = 64
_ZAP_WORKER_MAX_ITEMS = 16
_ZAP_WORKER_PASS_SECONDS = 60.0

# Extract the lno... offer string from lndk-cli output like:
# Offer: CreateOfferResponse { offer: "lno1..." }.
OFFER_RE = re.compile(
    r'offer:\s*CreateOfferResponse\s*\{\s*offer:\s*"(?P<offer>lno[^"\s]+)"',
    re.IGNORECASE,
)

HRN_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
LNURL_USERNAME_RE = re.compile(r"^[a-z0-9._-]{1,64}$")


# --- Models ----------------------------------------------------------------


class NwcUnlockRequest(BaseModel):
    password: str = Field(default="")

class NwcAutoLockRequest(BaseModel):
    model_config = {"extra": "forbid"}
    minutes: int = Field(strict=True)

class OfferRequest(BaseModel):
    backend_id: Optional[str] = None
    save_history: bool = Field(default=False, strict=True)
    amount: Optional[int] = Field(
        default=None,
        ge=1,
        description="Minimum amount in sats. Leave empty for an amountless offer."
    )
    description: str = Field(default="bolt12@example.com", min_length=1, max_length=200)
    issuer: Optional[str] = Field(default=None, max_length=120)
    expiry: Optional[int] = Field(default=None, ge=1)
    quantity: Optional[int] = Field(default=None, ge=0)


class OfferResponse(BaseModel):
    offer: str
    raw_output: str


class DecodeRequest(BaseModel):
    backend_id: Optional[str] = None
    offer: str = Field(min_length=4)


class DecodeResponse(BaseModel):
    raw_output: str

class PayBolt11Request(BaseModel):
    backend_id: Optional[str] = None
    amp_confirmation: Optional[str] = Field(default=None, max_length=43)
    amp_previous_attempt: Optional[str] = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    amount_sat: Optional[int] = Field(default=None, strict=True, ge=1, le=MAX_MONEY)
    invoice: str = Field(
        min_length=10,
        description="BOLT11 invoice like lnbc...",
    )

class PayKeysendRequest(BaseModel):
    node_id: str = Field(
        min_length=66,
        max_length=66,
        description="Compressed Lightning node public key",
    )
    amount_sat: int = Field(ge=1, description="Amount to pay in sats")
    message: Optional[str] = Field(default=None, max_length=300)

class PayOfferRequest(BaseModel):
    backend_id: Optional[str] = None
    offer: str = Field(
        min_length=4,
        description="Either an lno... offer or a BIP353 human-readable address",
    )
    amount_sat: int = Field(ge=1, description="Amount to pay in sats")
    payer_note: Optional[str] = Field(default=None, max_length=300)

class PayAddressRequest(BaseModel):
    backend_id: Optional[str] = None
    target: str = Field(
        min_length=3,
        description="Lightning Address or BIP353 human-readable address",
    )
    amount_sat: int = Field(ge=1, description="Amount to pay in sats")
    payer_note: Optional[str] = Field(default=None, max_length=300)
    payment_method: Literal["auto", "bolt12", "lnurl"] = "auto"
    unsigned_confirmation: Optional[str] = Field(default=None, min_length=43, max_length=43)


class ResolvePayAddressRequest(BaseModel):
    payment_method: Literal["auto", "bolt12", "lnurl"] = "auto"
    backend_id: Optional[str] = None
    amount_sat: Optional[int] = Field(default=None, ge=1)
    payer_note: Optional[str] = Field(default=None, max_length=300)
    target: str = Field(
        min_length=3,
        description="Lightning Address or BIP353 human-readable address",
    )


class PayOfferResponse(BaseModel):
    resolved_offer: str
    raw_output: str


class HealthResponse(BaseModel):
    ok: bool
    cli: str
    grpc_host: str
    grpc_port: str
    cert_path: str
    macaroon_path: str
    allow_pay_offer: bool


class PublicInfoResponse(BaseModel):
    version: str
    address: str
    fallback_address: str
    offer: str
    offer_backend: Optional[Literal['LND','Phoenixd']] = None
    same_receiving_wallet: bool = False


class LnurlInfoResponse(BaseModel):
    lightning_address: str
    lnurl: str
    lnurlp_url: str


class LnurlPayMetadataResponse(BaseModel):
    callback: str
    minSendable: int
    maxSendable: int
    metadata: str
    tag: str = "payRequest"
    commentAllowed: int = 0
    allowsNostr: bool = True
    nostrPubkey: str = ""
    bolt12PayDiscovery: str = ""


class CloudflareBIP353Request(BaseModel):
    record_name: str
    offer: str

class PublishHistoryBIP353Request(BaseModel):
    alias: str = Field(min_length=1, max_length=64)


class StandardReceivingBackendRequest(BaseModel):
    backend_id: str = Field(min_length=1, max_length=100)
    expected_backend_id: str = Field(min_length=1, max_length=100)
    address: str = Field(min_length=3, max_length=320)


class AliasDnsRepairRequest(BaseModel):
    revision: str = Field(pattern=r'^[0-9a-f]{64}$')
    aliases: list[str] = Field(min_length=1, max_length=100)
    replace_records: dict[str, str] = Field(default_factory=dict)
    confirm_only: list[str] = Field(default_factory=list, max_length=100)

class AliasCreateRequest(BaseModel):
    backend_id: Optional[str] = Field(default=None, min_length=1, max_length=100)
    kind: Optional[Literal["lnurl"]] = None
    name: str = Field(min_length=1, max_length=64)
    description: str = Field(default="Lightning payment", min_length=1, max_length=200)
    amount_sat: Optional[int] = Field(default=None, strict=True, ge=1, le=MAX_MONEY)
    publish_dns: bool = Field(default=False)


class AliasResponse(BaseModel):
    backend_id: str = 'lnd-default'
    kind: Literal['lnurl', 'combined'] = 'lnurl'
    lnurl_available: bool = False
    name: str
    address: str
    bip353_address: Optional[str] = None
    lnurl_address: Optional[str] = None
    description: str
    amount_sat: Optional[int] = None
    dns_name: Optional[str] = None
    expected_dns_name: Optional[str] = None
    dns_needs_republish: bool = False
    dns_content: Optional[str] = None
    dns_txt_name: Optional[str] = None
    dns_txt_content: Optional[str] = None
    publication_state: Literal["none", "prepared", "published"] = "none"
    public_dns_verification: Optional[dict[str, Any]] = None
    dns_mode: str = "none"
    published: bool = False
    last_offer: Optional[str] = None
    listed: bool = True
    payment_page_enabled: bool = True


class AliasPrivacyUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    payment_page_enabled: StrictBool


class AddressPrivacyUpdate(setup_config.SetupAddressPrivacy):
    public_listing: StrictBool
    lnurl_wildcard: StrictBool


class CreateInvoiceRequest(BaseModel):
    backend_id: Optional[str] = None
    amount_sat: Optional[int] = Field(strict=True, ge=0, le=MAX_MONEY)
    memo: str = Field(default="bolt12-pay", max_length=200)
    expiry: Optional[int] = Field(default=None, ge=1)
    is_amp: StrictBool = False

    @model_validator(mode="before")
    @classmethod
    def validate_amp_fields(cls, values):
        if not isinstance(values, dict):
            return values
        if values.get("is_amp") is True:
            expiry = values.get("expiry")
            memo = values.get("memo", "bolt12-pay")
            if not isinstance(memo, str) or len(memo) > 200:
                raise ValueError("Invalid AMP description")
            try:
                memo.encode("utf-8")
            except UnicodeEncodeError:
                raise ValueError("Invalid AMP description") from None
            if expiry is not None and (type(expiry) is not int or not 1 <= expiry <= amp_invoices.MAX_EXPIRY):
                raise ValueError("Invalid AMP expiry")
        return values


class CreateInvoiceResponse(BaseModel):
    payment_request: str
    payment_hash: str
    expires_at: Optional[str] = None
    is_amp: bool = False

class AliasUpdateRequest(BaseModel):
    description: str = Field(min_length=1, max_length=200)
    amount_sat: Optional[int] = Field(default=None, strict=True, ge=1, le=MAX_MONEY)

class PayLoginRequest(BaseModel):
    password: str = Field(min_length=1, max_length=300)
    totp_code: Optional[str] = Field(default="")


class CompanionPairRequest(BaseModel):
    client: dict | None = None
    pairing_token: str = Field(min_length=32, max_length=200)
    device_name: str = Field(default="Android Companion", max_length=80)
    endpoint: str = Field(min_length=12, max_length=1000)
    p256dh: str = Field(min_length=40, max_length=200)
    auth: str = Field(min_length=16, max_length=200)


class CompanionSubscriptionRequest(BaseModel):
    client: dict | None = None
    endpoint: str = Field(min_length=12, max_length=1000)
    p256dh: str = Field(min_length=40, max_length=200)
    auth: str = Field(min_length=16, max_length=200)


class CompanionClientRequest(BaseModel):
    client: dict


class CompanionBrowserActionRequest(BaseModel):
    envelope: str = Field(min_length=140, max_length=6000)

from typing import Literal

class NwcConnectionCreateRequest(BaseModel):
    backend_id: Optional[str] = None
    name: str = "NWC Connection"
    relay_url: str = "wss://relay.getalby.com/v1"
    relay_source: Literal["external", "integrated"] = "external"
    allow_get_info: bool = True
    allow_get_balance: bool = True
    allow_pay_invoice: bool = True
    max_payment_sat: int = Field(default=100000, ge=1, le=100000000)
    budget_period: Literal["none", "day", "week", "month"] = "day"
    budget_amount_sat: int = Field(default=0, ge=0, le=1000000000)



class NwcConnectionSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    allow_get_info: StrictBool
    allow_get_balance: StrictBool
    allow_pay_invoice: StrictBool
    max_payment_sat: int = Field(strict=True, ge=0, le=100000000)
    budget_period: Literal["none", "day", "week", "month"]
    budget_amount_sat: int = Field(strict=True, ge=0, le=1000000000)


class NwcConnectionEditRequest(NwcConnectionSettings):
    revision: int = Field(strict=True, ge=0)


class NwcRelayReassignmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    revision: int = Field(strict=True, ge=0)
    relay_source: Literal["external", "integrated"]
    # Also required for integrated: reject a stale advertised address instead
    # of choosing a different public/private mode on the user's behalf.
    relay_url: str = Field(min_length=1, max_length=2048)
    settings: NwcConnectionSettings | None = None


# --- App -------------------------------------------------------------------


# -------------------------------
# NOSTR NIP-05 Mapping
# -------------------------------


def _get_nostr_pubkey_for_name(name: str) -> str:
    if not name:
        return ""
    return NOSTR_NAME_MAP.get(name.strip().lower(), "")




def _npub_to_hex_pubkey(npub: str) -> str:
    npub = (npub or "").strip().lower()
    if not npub:
        return ""

    hrp, data = bech32.bech32_decode(npub)
    if hrp != "npub" or data is None:
        return ""

    decoded = bech32.convertbits(data, 5, 8, False)
    if decoded is None:
        return ""

    return bytes(decoded).hex()


def _get_nostr_pubkey_hex_for_name(name: str) -> str:
    identity = _get_identity_entry(name)
    if identity and identity.get("nostr_pubkey"):
        return identity["nostr_pubkey"]

    return _get_nostr_pubkey_hex_for_name_from_env(name)

def _get_nostr_pubkey_hex_for_name_from_env(name: str) -> str:
    return NOSTR_NAME_MAP.get(name.strip().lower(), "")

def _sha256_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


# Sender-controlled Zap requests are stored verbatim and embedded in receipts.
# Limit the original UTF-8 bytes and the structural work before signature checks.
_ZAP_REQUEST_MAX_BYTES = 16 * 1024
_ZAP_REQUEST_MAX_TAGS = 64
_ZAP_REQUEST_MAX_TAG_FIELDS = 32
_ZAP_REQUEST_MAX_RELAYS = 16
_ZAP_REQUEST_MAX_RELAY_BYTES = 512


def _validate_nostr_relay_url(relay: str, max_bytes: int):
    if (len(relay.encode("utf-8")) > max_bytes
            or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in relay)):
        raise ValueError("invalid relay length or whitespace")
    target = urlsplit(relay)
    if (not relay.startswith(("ws://", "wss://"))
            or not target.hostname or target.username is not None
            or target.password is not None or "#" in relay
            or "%" in target.hostname):
        raise ValueError("invalid relay URL")
    if target.port == 0:
        raise ValueError("invalid relay port")


def _zap_request_relays(tags: list[list[str]]) -> list[str]:
    relay_tags = [tag for tag in tags if tag and tag[0] == "relays"]
    if len(relay_tags) != 1 or len(relay_tags[0]) < 2:
        raise HTTPException(status_code=400, detail="Zap request must contain one nonempty relays tag")
    relays = relay_tags[0][1:]
    # Count raw entries, not merely unique URLs. No newline splitting or
    # normalization of sender-selected URLs can increase publication fan-out.
    if len(relays) > _ZAP_REQUEST_MAX_RELAYS:
        raise HTTPException(status_code=400, detail="Too many Zap relays")
    for relay in relays:
        try:
            _validate_nostr_relay_url(relay, _ZAP_REQUEST_MAX_RELAY_BYTES)
        except (ValueError, UnicodeError) as exc:
            raise HTTPException(status_code=400, detail="Invalid Zap relay URL") from exc
    return list(dict.fromkeys(relays))


def _parse_zap_request(nostr_raw: str, expected_pubkey_hex: str, amount_msat: int) -> dict[str, Any]:
    if len(nostr_raw) > _ZAP_REQUEST_MAX_BYTES:
        raise HTTPException(status_code=400, detail="Zap request too large")
    try:
        if len(nostr_raw.encode("utf-8")) > _ZAP_REQUEST_MAX_BYTES:
            raise HTTPException(status_code=400, detail="Zap request too large")
        event = json.loads(nostr_raw)
    except HTTPException:
        raise
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise HTTPException(status_code=400, detail="Invalid nostr zap request JSON") from exc

    if not isinstance(event, dict):
        raise HTTPException(status_code=400, detail="Invalid nostr zap request")

    if type(event.get("kind")) is not int or event["kind"] != 9734:
        raise HTTPException(status_code=400, detail="Invalid zap request kind")
    if type(event.get("created_at")) is not int or not isinstance(event.get("content"), str):
        raise HTTPException(status_code=400, detail="Invalid zap request event fields")
    tags = event.get("tags")
    if (not isinstance(tags, list) or len(tags) > _ZAP_REQUEST_MAX_TAGS
            or any(not isinstance(tag, list) or len(tag) > _ZAP_REQUEST_MAX_TAG_FIELDS
                   or any(not isinstance(field, str) for field in tag) for tag in tags)):
        raise HTTPException(status_code=400, detail="Invalid or oversized zap request tags")
    _zap_request_relays(tags)

    event_id = event.get("id")
    pubkey = event.get("pubkey")
    signature = event.get("sig")
    try:
        if not all(isinstance(value, str) for value in (event_id, pubkey, signature)):
            raise ValueError("invalid signed event fields")
        if len(event_id) != 64 or len(pubkey) != 64 or len(signature) != 128:
            raise ValueError("invalid signed event fields")
        event_id, pubkey, signature = event_id.lower(), pubkey.lower(), signature.lower()
        if _nostr_event_id_hex(event) != event_id:
            raise ValueError("event id mismatch")
        if not coincurve.PublicKeyXOnly(bytes.fromhex(pubkey)).verify(
            bytes.fromhex(signature),
            bytes.fromhex(event_id),
        ):
            raise ValueError("signature verification failed")
    except Exception as exc:
        raise HTTPException(
            status_code=400,
            detail="Invalid zap request signature",
        ) from exc

    p_tags = [t for t in tags if isinstance(t, list) and len(t) >= 2 and t[0] == "p"]
    if len(p_tags) != 1:
        raise HTTPException(status_code=400, detail="Zap request must contain exactly one p tag")

    for tag_name in ("e", "a", "P"):
        matching_tags = [
            tag
            for tag in tags
            if isinstance(tag, list) and len(tag) >= 2 and tag[0] == tag_name
        ]
        if len(matching_tags) > 1:
            raise HTTPException(
                status_code=400,
                detail=f"Zap request contains multiple {tag_name} tags",
            )

    p_value = str(p_tags[0][1]).strip().lower()
    if expected_pubkey_hex and p_value != expected_pubkey_hex.lower():
        raise HTTPException(status_code=400, detail="Zap request p tag does not match recipient")

    amount_tags = [t for t in tags if isinstance(t, list) and len(t) >= 2 and t[0] == "amount"]
    if amount_tags:
        try:
            tagged_amount = int(str(amount_tags[0][1]).strip())
            if tagged_amount != amount_msat:
                raise HTTPException(status_code=400, detail="Zap request amount does not match callback amount")
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(status_code=400, detail="Invalid zap request amount tag")

    return event

def _load_nostr_name_map():
    raw = NOSTR_NAME_MAP

    if isinstance(raw, dict):
        out = {}
        for k, v in raw.items():
            key = str(k).strip().lower()
            val = str(v).strip()
            if key and val:
                out[key] = val
        return out

    result = {}
    for pair in str(raw or "").split(","):
        pair = pair.strip()
        if not pair or ":" not in pair:
            continue
        name, npub = pair.split(":", 1)
        name = name.strip().lower()
        npub = npub.strip()
        if name and npub:
            result[name] = npub
    return result


NOSTR_NAME_MAP = _get_setting("NOSTR_NAME_MAP", "nostr", "name_map", default={})

app = FastAPI(
    title="LNDK Backend",
    version=APP_VERSION,
)
shared_relay.register(app)

_CORS_ORIGIN_LIST = [origin.strip() for origin in CORS_ORIGINS.split(",") if origin.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_CORS_ORIGIN_LIST,
    # With a wildcard, Starlette echoes the caller's Origin back when credentials
    # are allowed, which would let any page the owner visits drive the
    # authenticated API. Public LNURL/NIP-05 callers never need cookies.
    allow_credentials="*" not in _CORS_ORIGIN_LIST,
    allow_methods=["*"],
    allow_headers=["*"],
)
# --- Identity Config (Nostr / NIP-05 / Zap) -------------------------------

class IdentityConfigPayload(BaseModel):
    alias: str = Field(min_length=1, max_length=64)
    nostr_pubkey: str = Field(max_length=128)
    relays: list[str] | None = Field(default=None, max_length=20)
    nip05_enabled: bool = True
    zap_enabled: bool = True


IDENTITY_RELAY_URL_MAX_LENGTH = 256
IDENTITY_MAP_MAX_ENTRIES = 200


def _normalize_nostr_pubkey(value: str) -> str:
    v = (value or "").strip()
    if not v:
        return ""

    if v.startswith("npub"):
        return _npub_to_hex_pubkey(v)

    if len(v) != 64:
        raise ValueError("Nostr Pubkey muss 64-stelliger HEX-Key oder npub sein.")

    try:
        bytes.fromhex(v)
    except Exception:
        raise ValueError("Ungültiger HEX-Pubkey.")

    return v.lower()


def _get_identity_map(cfg=None) -> dict[str, dict]:
    cfg = load_config() if cfg is None else cfg
    identity_map = cfg.get("identity_map", {})
    return identity_map if isinstance(identity_map, dict) else {}


def _put_identity_entry(cfg, alias, entry):
    identities = cfg.setdefault("identity_map", {})
    if not isinstance(identities, dict):
        raise HTTPException(409, "Invalid identity configuration")
    if alias not in identities and len(identities) >= IDENTITY_MAP_MAX_ENTRIES:
        raise HTTPException(400, "too many identity entries")
    identities[alias] = entry


def _save_identity_entry(alias: str, entry: dict) -> None:
    def mutate(cfg):
        previous = _get_identity_map(cfg).get(alias) or {}
        updated = {**previous, **entry}
        updated.pop("nip05_use_zap_identity", None)
        _put_identity_entry(cfg, alias, updated)
        return True
    mutate_runtime_config(mutate)


def _get_identity_entry(alias: str) -> dict:
    alias = (alias or "").strip().lower()
    if not alias:
        return {}
    return _get_identity_map().get(alias, {})


def _identity_relays(identities, alias):
    entry = identities.get(alias)
    relays = entry.get("relays") if isinstance(entry, dict) else None
    return _normalize_relays(relays or _effective_default_nostr_relays())


def _get_nostr_identity_for_name(name: str, cfg=None) -> dict:
    username = (name or "").strip().lower()
    if not username:
        return {}

    identities = _get_identity_map(cfg)
    entry = identities.get(username) or {}
    if entry:
        source = username
        pubkey = entry.get("nostr_pubkey", "")
        if entry.get("zap_managed"):
            source, pubkey = zap_notifications.identity_recipient(identities, NOSTR_NAME_MAP, username)
        return {
            "alias": username,
            "nostr_pubkey": str(pubkey).strip().lower(),
            "relays": _identity_relays(identities, source),
            "nip05_enabled": bool(entry.get("nip05_enabled", True)),
            "zap_enabled": bool(entry.get("zap_enabled", True)),
            "source": "config",
        }

    # Fallback auf bestehende ENV-Map
    env_pub = _get_nostr_pubkey_hex_for_name_from_env(username)
    if env_pub:
        return {
            "alias": username,
            "nostr_pubkey": env_pub,
            "relays": _normalize_relays(_effective_default_nostr_relays()),
            "nip05_enabled": True,
            "zap_enabled": True,
            "source": "env",
        }

    return {}


@app.get("/api/identity-config")
async def get_identity_config(alias: str, request: StarletteRequest):
    require_pay_auth(request)
    alias = (alias or "").strip().lower()
    if not alias:
        raise HTTPException(status_code=400, detail="alias is required")

    entry = _get_identity_entry(alias)
    if not entry:
        return {
            "alias": alias,
            "nostr_pubkey": "",
            "relays": _normalize_relays(_effective_default_nostr_relays()),
            "nip05_enabled": True,
            "zap_enabled": True,
            "exists": False,
        }

    return {
        "alias": alias,
        "nostr_pubkey": str(entry.get("nostr_pubkey", "")).strip(),
        "relays": _normalize_relays(entry.get("relays") or _effective_default_nostr_relays()),
        "nip05_enabled": bool(entry.get("nip05_enabled", True)),
        "zap_enabled": bool(entry.get("zap_enabled", True)),
        "exists": True,
    }


@app.post("/api/identity-config")
async def save_identity_config(payload: IdentityConfigPayload, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    alias = (payload.alias or "").strip().lower()
    if not alias:
        raise HTTPException(status_code=400, detail="alias is required")

    try:
        normalized_pubkey = _normalize_nostr_pubkey(payload.nostr_pubkey)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    relays = [str(x).strip() for x in (payload.relays or []) if str(x).strip()]
    if any(len(relay) > IDENTITY_RELAY_URL_MAX_LENGTH for relay in relays):
        raise HTTPException(status_code=400, detail="relay URL is too long")

    entry = {
        "nostr_pubkey": normalized_pubkey,
        "relays": relays,
        "nip05_enabled": bool(payload.nip05_enabled),
        "zap_enabled": bool(payload.zap_enabled),
    }
    _save_identity_entry(alias, entry)
    await _refresh_nostr_identity_access()

    return {"alias": alias, **entry, "saved": True}


def _nip39_error(code, status=409):
    raise HTTPException(status, detail={"code": f"nip39.{code}"}, headers=_no_store_headers())


def _nip39_context(alias, cfg=None):
    alias = alias.strip().lower()
    if not LNURL_USERNAME_RE.fullmatch(alias):
        _nip39_error("invalid", 422)
    cfg = load_config() if cfg is None else cfg
    if not isinstance(cfg.get("identity_map", {}), dict) or not isinstance(NOSTR_NAME_MAP, dict):
        _nip39_error("profile_conflict")
    identities = _get_identity_map(cfg)
    source, key = zap_notifications.identity_recipient(identities, NOSTR_NAME_MAP, alias)
    if any(name in identities and not isinstance(identities[name], dict) for name in (alias, source)):
        _nip39_error("profile_conflict")
    pubkey = _zap_public_key(key)
    if not pubkey:
        _nip39_error("no_identity", 404)
    if zap_notifications.private_mode(cfg):
        _nip39_error("private_mode")

    # Explicit public proof scope is independent of payment and receipt relays.
    try:
        relays = nip39.publication_relays(cfg.get(nip39.RELAY_KEY, nip39.DEFAULT_RELAYS))
    except ValueError:
        _nip39_error("relay_scope")
    return {"alias": alias, "source": source, "pubkey": pubkey, "relays": relays}


def _nip39_local_signer(pubkey):
    # Same existing authorized sources/priority as before. Report only
    # categorical results, never a private key, fingerprint or key material.
    key = ""
    diagnosis = {"store_locked": NOSTR_SECRET_STORE_KEY is None}
    for role, env, field in (
        ("notification", "NOSTR_NOTIFY_NSEC", "nostr_notify_nsec"),
        ("app", "NOSTR_SERVER_PRIVKEY", "nostr_server_privkey"),
    ):
        try:
            raw = str(_get_secret(env, field, default="") or "").strip()
            private = _normalize_nostr_private_key(raw)
            derived = _derive_pubkey_from_privkey_hex(private) if private else ""
            diagnosis[role] = ("missing" if not raw else "invalid" if not derived else
                               "match" if derived == pubkey else "other")
            if derived and derived == pubkey and not key:
                key = private
        except (ValueError, RuntimeError):
            diagnosis[role] = "invalid"
    return key, diagnosis


def _nip39_signing_key(pubkey):
    return _nip39_local_signer(pubkey)[0]


def _nip39_evidence(cfg, pubkey):
    records = cfg.get(nip39.EVIDENCE_KEY, {})
    if not isinstance(records, dict):
        _nip39_error("evidence_failed")
    try:
        return nip39.validated_evidence(records.get(pubkey, {}), pubkey)
    except (ValueError, TypeError):
        _nip39_error("evidence_failed")


def _nip39_store(context, previous, current):
    if previous == current:
        return
    def mutate(raw):
        cfg = backend_config._deep_merge(backend_config.DEFAULT_CONFIG, raw)
        if context != (_nip39_address_context(context["address"], cfg) if "address" in context
                       else _nip39_context(context["alias"], cfg)):
            _nip39_error("stale")
        if _nip39_evidence(cfg, context["pubkey"]) != previous:
            _nip39_error("stale")
        raw.setdefault(nip39.EVIDENCE_KEY, {})[context["pubkey"]] = current
        return True
    try:
        mutate_runtime_config(mutate)
    except (OSError, ValueError):
        _nip39_error("evidence_failed", 503)


@app.post("/api/admin/nip39/relays")
async def api_admin_nip39_relays(payload: nip39.RelaySelection, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    if not payload.confirmed:
        _nip39_error("invalid", 422)
    try:
        relays = nip39.publication_relays(payload.relays)
        previous = nip39.publication_relays(payload.previous)
    except ValueError:
        _nip39_error("relay_scope", 422)
    if nip39.operation_lock.locked():
        _nip39_error("busy", 429)
    async with nip39.operation_lock:
        def mutate(raw):
            context = _nip39_context(payload.alias, raw)
            if context["relays"] != previous:
                _nip39_error("stale")
            records = raw.get(nip39.EVIDENCE_KEY, {})
            if not isinstance(records, dict):
                _nip39_error("evidence_failed")
            # Scope is shared; an unresolved intent on any identity may still
            # require readback at its original destinations.
            if any(not isinstance(record, dict) or record.get("pending") and
                   record.get("pending_relays") != relays for record in records.values()):
                _nip39_error("pending")
            raw[nip39.RELAY_KEY] = relays
            return relays != previous
        try:
            mutate_runtime_config(mutate)
        except (OSError, ValueError):
            _nip39_error("evidence_failed", 503)
    return JSONResponse({"relays": relays}, headers=_no_store_headers())


async def _nip39_snapshot(context, request):
    prior = _nip39_evidence(load_config(), context["pubkey"])
    diagnostics = [{"status": "relay_unreachable"} for _ in context["relays"]]
    replies = await asyncio.gather(*(nip39.read_relay(relay, context["pubkey"], diagnostic)
                                     for relay, diagnostic in zip(context["relays"], diagnostics)))
    legacy = []
    if not prior and not any(row and nip39.KIND in row for row in replies) and not any(
            item.get("_events") for item in diagnostics):
        legacy_diagnostics = [{} for _ in context["relays"]]
        legacy = await asyncio.gather(*(nip39.read_relay(relay, context["pubkey"], diagnostic, kind=0)
                                         for relay, diagnostic in zip(context["relays"], legacy_diagnostics)))
        # Retain legacy claims observed before an incomplete read, and block
        # on invalid or conflicting evidence from either subscription.
        for index, diag in enumerate(legacy_diagnostics):
            if diagnostics[index]["status"] == "relay_ok" and diag.get("status") != "relay_ok":
                diagnostics[index]["status"] = diag.get("status", "relay_unreachable")
            elif diag.get("status") in ("relay_invalid", "relay_conflict"):
                diagnostics[index]["status"] = diag["status"]
            if legacy[index] is None and diag.get("_events"):
                diagnostics[index]["legacy_partial"] = diag["_events"]
    require_pay_auth(request)
    if context != (_nip39_address_context(context["address"]) if "address" in context
                   else _nip39_context(context["alias"])):
        _nip39_error("stale")
    view, event, tags, updated = nip39.snapshot(context, replies, prior, diagnostics, legacy)
    _nip39_store(context, prior, updated)
    view["relay_results"] = [{"status": item["status"]} for item in diagnostics]
    return view, event, tags, updated


def _nip39_check_change(view, payload):
    if view["state"] != "ready":
        _nip39_error(view["state"])
    if payload.action == "remove" and not view["can_remove"]:
        _nip39_error("remove_unconfirmed")
    if payload.action == "edit" and not view["can_edit"]:
        _nip39_error("incomplete")
    if view["partial_first"] and not payload.partial_confirmed:
        _nip39_error("partial_consent")
    if view["revision"] != payload.revision:
        _nip39_error("stale")


@app.post("/api/admin/nip39/read")
async def api_admin_nip39_read(payload: nip39.Read, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    if nip39.operation_lock.locked():
        _nip39_error("busy", 429)
    async with nip39.operation_lock:
        context = _nip39_context(payload.alias)
        view, _, _, _ = await _nip39_snapshot(context, request)
        require_pay_auth(request)
        if context != _nip39_context(payload.alias):
            _nip39_error("stale")
        key, diagnostic = _nip39_local_signer(context["pubkey"])
        central = _nip39_central_current(request)
        connected = (central and central["state"] == "connected" and central["pubkey"] == context["pubkey"])
        return JSONResponse({**context, **view, "npub": _hex_pubkey_to_npub(context["pubkey"]),
                             "can_sign": bool(key or connected), "signer_diagnostic": diagnostic,
                             "session_signer": {"method":central["method"],"id":central["id"]} if connected else None},
                            headers=_no_store_headers())


@app.post("/api/admin/nip39/publish")
async def api_admin_nip39_publish(payload: nip39.Change, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    if payload.confirmed is not True:
        _nip39_error("invalid", 422)
    if nip39.operation_lock.locked():
        _nip39_error("busy", 429)
    async with nip39.operation_lock:
        context = _nip39_context(payload.alias)
        if not _nip39_signing_key(context["pubkey"]):
            _nip39_error("no_signer")
        view, event, tags, evidence = await _nip39_snapshot(context, request)
        _nip39_check_change(view, payload)
        if context != _nip39_context(payload.alias):
            _nip39_error("stale")
        require_pay_auth(request)
        key = _nip39_signing_key(context["pubkey"])
        if not key:
            _nip39_error("no_signer")
        return await _nip39_send(context, event, tags, payload, key, evidence)


def _nip39_address_context(address, cfg=None):
    cfg = load_config() if cfg is None else cfg
    if zap_notifications.private_mode(cfg):
        _nip39_error("private_mode")
    try:
        actual, alias, _ = _zap_activation_target(cfg, address)
    except HTTPException:
        _nip39_error("address_unavailable")
    context = _nip39_context(alias, cfg)
    # Use the exact name-specific public resolver, not the global signer or
    # inferred Lightning address. A differing NIP-05 domain is legitimate.
    domain = _global_nip05_domain(cfg)
    try:
        tag = nip39.nip05_tag(domain, alias)
    except ValueError:
        _nip39_error("nip05_unconfigured")
    actual_pubkey = _nostr_well_known_data(cfg, alias)["names"].get(alias)
    if not actual_pubkey:
        _nip39_error("nip05_unconfigured")
    if actual_pubkey != context["pubkey"]:
        _nip39_error("nip05_mismatch")
    return {**context, "address": actual, "nip05_address": f"{alias}@{domain}", "address_tag": tag}


# Onboarding is a separate, explicitly authorized local identity operation.
# Never infer a new public key from the global app/notification signer.
def _nip39_onboard_state(address, cfg):
    if zap_notifications.private_mode(cfg):
        _nip39_error("private_mode")
    try:
        actual, alias, _ = _zap_activation_target(cfg, address)
    except HTTPException:
        _nip39_error("address_unavailable")
    identities = cfg.get("identity_map", {})
    if not isinstance(identities, dict) or not isinstance(NOSTR_NAME_MAP, dict):
        _nip39_error("profile_conflict")
    entry = identities.get(alias, {})
    if not isinstance(entry, dict):
        _nip39_error("profile_conflict")
    source, raw_key = zap_notifications.identity_recipient(identities, NOSTR_NAME_MAP, alias)
    key = _zap_public_key(raw_key)
    if (raw_key and not key or entry.get("zap_identity_alias") and not key
            or any(not isinstance(item, dict) for item in identities.values())):
        _nip39_error("profile_conflict")
    if not key and (alias in NOSTR_NAME_MAP or any(
            item.get("zap_identity_alias") == alias for item in identities.values())):
        _nip39_error("profile_conflict")
    domain = _global_nip05_domain(cfg)
    new_domain = not domain
    if new_domain:
        # A domain is shared across all names. Only initialize an unused
        # NIP-05 domain, never implicitly move other configured identities.
        if any(item.get("nip05_enabled") for name, item in identities.items() if name != alias):
            _nip39_error("onboard_domain_shared")
        domain = actual.rsplit("@", 1)[1]
    try:
        address_tag = nip39.nip05_tag(domain, alias)
        relays = nip39.publication_relays(cfg.get(nip39.RELAY_KEY, nip39.DEFAULT_RELAYS))
    except ValueError:
        _nip39_error("onboard_domain" if not nip39._domain(domain) else "relay_scope")
    published_key = _nostr_well_known_data(cfg, alias)["names"].get(alias)
    if published_key and published_key != key:
        _nip39_error("nip05_mismatch")
    if key and published_key and not new_domain:
        _nip39_error("stale")
    choices = {} if key else _zap_activation_identities(cfg)
    choices = {name: {"npub": value["npub"]} for name, value in choices.items()}
    state = {"state":"onboarding", "address":actual, "alias":alias,
             "source":source, "pubkey":key, "npub":_hex_pubkey_to_npub(key) if key else "",
             "nip05_address":f"{alias}@{domain}", "new_domain":new_domain,
             "address_tag":address_tag, "choices":choices, "relays":relays,
             "can_sign":bool(key and _nip39_signing_key(key))}
    state["revision"] = nip39._fingerprint([_setup_revision(cfg), state])
    return state


def _nip39_onboard_candidate(cfg, state, pubkey, chosen=""):
    """Build only the reviewed alias association; preserve other recipients."""
    alias = state["alias"]
    identities = _get_identity_map(cfg)
    entry = dict(identities.get(alias, {}))
    if state["pubkey"]:
        if pubkey != state["pubkey"] or chosen:
            _nip39_error("signer_mismatch")
    else:
        if set(entry) - _IDENTITY_FIELDS or entry.get("nostr_pubkey") or entry.get("zap_identity_alias"):
            _nip39_error("profile_conflict")
        matches = [name for name, item in state["choices"].items()
                   if _zap_public_key(item["npub"]) == pubkey]
        if chosen:
            if chosen not in matches:
                _nip39_error("signer_mismatch")
        elif len(matches) == 1:
            chosen = matches[0]
        elif len(matches) > 1:
            _nip39_error("onboard_choose_existing")
        if chosen:
            entry["zap_identity_alias"] = chosen
        else:
            entry["nostr_pubkey"] = pubkey
        # New NIP-05 association never opts into Zaps or generates an app key.
        entry.update(zap_managed=True, zap_enabled=False)
    entry["nip05_enabled"] = True
    if not entry.get("nostr_pubkey"):
        entry["nip05_use_zap_identity"] = True
    else:
        entry.pop("nip05_use_zap_identity", None)
    updated = copy.deepcopy(cfg)
    if state["new_domain"]:
        # Explicit preview only; the base and other domain choices stay intact.
        updated["nip05_domain"] = state["nip05_address"].rsplit("@",1)[1]
        policy = updated.get("setup_domains")
        if isinstance(policy, dict) and policy.get("sources", {}).get("nip05_domain") == "inherited":
            policy["sources"]["nip05_domain"] = "custom"
    _put_identity_entry(updated, alias, entry)
    before, after = _nostr_well_known_data(cfg), _nostr_well_known_data(updated)
    if (any(after["names"].get(name) != value for name,value in before["names"].items() if name != alias)
            or any(after.get("relays", {}).get(key) != value for key,value in before.get("relays", {}).items())
            or _nip39_address_context(state["address"], updated)["pubkey"] != pubkey):
        _nip39_error("profile_conflict")
    return updated, chosen


# Bounded in-memory proposals and one-use remote connection capabilities.
# They are session/address bound and expire even when no further request comes.
_NIP39_ONBOARD_TTL = 240
_nip39_onboard_records = {}


def _nip39_onboard_drop(token):
    record = _nip39_onboard_records.pop(token, None)
    if record and record.get("timer"):
        record["timer"].cancel()
    return record


def _nip39_onboard_keep(token, record):
    record["expires"] = time.monotonic() + _NIP39_ONBOARD_TTL
    record["timer"] = asyncio.get_running_loop().call_later(_NIP39_ONBOARD_TTL, _nip39_onboard_drop, token)
    _nip39_onboard_records[token] = record


def _nip39_onboard_get(token, request, address, phase):
    record = _nip39_onboard_records.get(token)
    if (not record or record["session"] != _nip39_plan_session(request)
            or record["address"] != address or record["phase"] != phase
            or record["expires"] <= time.monotonic()):
        _nip39_error("signer_expired")
    return record


@app.post("/api/admin/nip39/address/onboard-preview")
async def api_admin_nip39_onboard_preview(payload: nip39.OnboardPreview, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    _assert_no_pending_privacy_cleanup()
    cfg = load_config()
    state = _nip39_onboard_state(payload.address, cfg)
    if state["revision"] != payload.revision:
        _nip39_error("stale")
    if (bool(payload.bunker) != (payload.method == "bunker")
            or bool(payload.nsec) != (payload.method == "nsec")
            or bool(payload.pubkey) != (payload.method == "browser")
            or bool(payload.connection) != (payload.method == "session")
            or (payload.method == "existing" and not payload.identity_alias and not state["pubkey"])):
        _nip39_error("invalid", 422)
    if payload.method in ("bunker", "nsec") and not _nip39_secret_transport(request):
        _nip39_error("signer_https", 403)
    session = _nip39_plan_session(request)
    for token, old in list(_nip39_onboard_records.items()):
        if old["session"] == session and old["address"] == state["address"]:
            _nip39_onboard_drop(token)
    if len(_nip39_onboard_records) >= _NIP39_MAX_PLANS:
        _nip39_error("busy", 429)
    connection = None
    if payload.method == "bunker":
        if _nip39_remote_sign_lock.locked():
            _nip39_error("busy", 429)
        async with _nip39_remote_sign_lock:
            try:
                connection = await nip46_signer.discover_bunker(payload.bunker)
            except nip46_signer.SignerError as error:
                _nip39_error(str(error))
            finally:
                payload.bunker = ""
        pubkey = connection["pubkey"]
    elif payload.method == "nsec":
        key = _normalize_nostr_private_key(payload.nsec) if payload.nsec.lower().startswith("nsec1") else ""
        pubkey = _derive_pubkey_from_privkey_hex(key) if key else ""
        key = ""
        payload.nsec = ""
    elif payload.method == "browser":
        pubkey = _zap_public_key(payload.pubkey)
    elif payload.method == "session":
        pubkey = _nip39_central_require(request,payload.connection)["pubkey"]
    else:
        pubkey = state["pubkey"] or _zap_public_key(state["choices"].get(payload.identity_alias, {}).get("npub"))
    require_pay_auth(request)
    _assert_no_pending_privacy_cleanup()
    cfg = load_config()
    if state != _nip39_onboard_state(payload.address, cfg):
        _nip39_error("stale")
    if not _zap_public_key(pubkey):
        _nip39_error("signer_invalid", 422)
    _, chosen = _nip39_onboard_candidate(cfg, state, pubkey, payload.identity_alias)
    # No store or relay publication before the explicit confirmation.
    if len(_nip39_onboard_records) >= _NIP39_MAX_PLANS:
        _nip39_error("busy", 429)
    token = secrets.token_hex(32)
    _nip39_onboard_keep(token, {"session":session, "address":state["address"],
        "phase":"preview", "state":state, "pubkey":pubkey, "chosen":chosen, "connection":connection,
        "central":payload.connection})
    return JSONResponse({"status":"onboard_preview", "token":token, "npub":_hex_pubkey_to_npub(pubkey),
        "pubkey":pubkey, "nip05_address":state["nip05_address"], "identity_alias":chosen,
        "new_domain":state["new_domain"]}, headers=_no_store_headers())


@app.post("/api/admin/nip39/address/onboard-confirm")
async def api_admin_nip39_onboard_confirm(payload: nip39.OnboardConfirm, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    _assert_no_pending_privacy_cleanup()
    if not payload.confirmed:
        _nip39_error("invalid",422)
    if nip39.operation_lock.locked():
        _nip39_error("busy",429)
    async with nip39.operation_lock:
        record = _nip39_onboard_get(payload.token, request, payload.address, "preview")
        _nip39_onboard_drop(payload.token)
        if record.get("central"):
            _nip39_central_require(request,record["central"],record["pubkey"])
        cfg = load_config()
        state = _nip39_onboard_state(payload.address, cfg)
        if state != record["state"]:
            _nip39_error("stale")
        updated, _ = _nip39_onboard_candidate(cfg,state,record["pubkey"],record["chosen"])
        try:
            save_config(updated,expected_config=cfg,strict_setup=True)
        except HTTPException as error:
            if error.status_code == 409:
                _nip39_error("stale")
            raise
        # Zaps and relay access policy remain unchanged. The next normal read
        # checks the *public* NIP-05 endpoint before a publication is enabled.
        if record["connection"] is not None:
            record["phase"] = "connected"
            _nip39_onboard_keep(payload.token,record)
        return JSONResponse({"status":"identity_saved", "pubkey":record["pubkey"],
            "connection":payload.token if record["connection"] is not None else ""}, headers=_no_store_headers())


@app.post("/api/admin/nip39/address/onboard-cancel")
async def api_admin_nip39_onboard_cancel(payload: nip39.OnboardCancel, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    record = _nip39_onboard_records.get(payload.token)
    if record and record["session"] == _nip39_plan_session(request) and record["address"] == payload.address:
        _nip39_onboard_drop(payload.token)
    return JSONResponse({"status":"cancelled"},headers=_no_store_headers())


def _nip39_address_view(context, view, event):
    exact = [tag for tag in nip39.identity_tags(event)
             if nip39.nip05_claim(tag) == context["address_tag"]]
    key, diagnostic = _nip39_local_signer(context["pubkey"])
    return {**context, **view,
            "npub": _hex_pubkey_to_npub(context["pubkey"]),
            "can_sign": bool(key), "signer_diagnostic": diagnostic,
            "claim_count": len(exact)}


@app.post("/api/admin/nip39/address/read")
async def api_admin_nip39_address_read(payload: nip39.AddressRead, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    if nip39.operation_lock.locked():
        _nip39_error("busy", 429)
    async with nip39.operation_lock:
        try:
            context = _nip39_address_context(payload.address)
        except HTTPException as error:
            if isinstance(error.detail, dict) and error.detail.get("code") in ("nip39.no_identity","nip39.nip05_unconfigured"):
                return JSONResponse(_nip39_onboard_state(payload.address,load_config()),headers=_no_store_headers())
            raise
        # Verification may fail even when the local configuration is correct.
        proof = await nip39.verify_nip05(context["address_tag"], context["pubkey"])
        view, event, _, _ = await _nip39_snapshot(context, request)
        require_pay_auth(request)
        if context != _nip39_address_context(payload.address):
            _nip39_error("stale")
        return JSONResponse({**_nip39_address_view(context, view, event), "proof_status": proof},
                            headers=_no_store_headers())


async def _nip39_address_preflight(payload, request):
    context = _nip39_address_context(payload.address)
    if payload.action == "add":
        proof = await nip39.verify_nip05(context["address_tag"], context["pubkey"])
        if proof != "verified":
            _nip39_error(proof)
    view, event, tags, evidence = await _nip39_snapshot(context, request)
    _nip39_check_change(view, payload)
    require_pay_auth(request)
    if context != _nip39_address_context(payload.address):
        _nip39_error("stale")
    count = sum(nip39.nip05_claim(tag) == context["address_tag"] for tag in nip39.identity_tags(event))
    if payload.action == "remove" and count != 1:
        _nip39_error("ambiguous_claim")
    return context, event, tags, evidence, count


def _nip39_unchanged(context):
    return JSONResponse({"status": "unchanged", "accepted": 0, "total": len(context["relays"])},
                        headers=_no_store_headers())


@app.post("/api/admin/nip39/address/publish")
async def api_admin_nip39_address_publish(payload: nip39.AddressChange, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    if payload.confirmed is not True:
        _nip39_error("invalid", 422)
    if nip39.operation_lock.locked():
        _nip39_error("busy", 429)
    async with nip39.operation_lock:
        if not _nip39_signing_key(_nip39_address_context(payload.address)["pubkey"]):
            _nip39_error("no_signer")
        context, event, tags, evidence, count = await _nip39_address_preflight(payload, request)
        key = _nip39_signing_key(context["pubkey"])
        if not key:
            _nip39_error("no_signer")
        if payload.action == "add" and count:
            return _nip39_unchanged(context)
        return await _nip39_send(context, event, tags, payload, key, evidence, address_tag=context["address_tag"])


# Short-lived, one-use plans bind an exact unsigned event to the current
# authenticated Pay session and authorized address operation. No private keys
# or bunker credentials are stored in these plans, including across restart.
_NIP39_PLAN_TTL = 180
_NIP39_MAX_PLANS = 24
_nip39_plans = {}
_nip39_remote_sign_lock = asyncio.Lock()


def _nip39_plan_session(request):
    return hashlib.sha256((_get_pay_session_token(request) or "").encode()).hexdigest()


# Central signer connections are separate from administration credentials.
# Only the Pay session can access its bounded, volatile signer capability.
from collections import deque as _diagnostic_queue
_NIP39_CENTRAL_TTL = 1800

def _pair_phase(record, phase):
    if phase not in ("auth_challenge","notice","invalid_response","invalid_id","unmatched"):
        record["phase"] = phase
    record["trace"].append([int(1000*(time.monotonic()-record["began"])),phase])
    if phase in ("confirming","failed","connected"):
        record.pop("offer",None)

_nip39_central = {}


class NostrConnectionStart(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    method: Literal["browser", "qr", "bunker"]
    pubkey: str = Field(default="", max_length=64)
    bunker: str = Field(default="", max_length=2048, repr=False)
    relay: str = Field(default=nip46_signer.PAIR_RELAYS[0], max_length=128)


class NostrConnectionEnd(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    connection: str = Field(pattern=r"^[0-9a-f]{64}$", repr=False)


def _nip39_central_drop(session, record=None):
    current = _nip39_central.get(session)
    if current is None or (record is not None and current is not record):
        return
    _nip39_central.pop(session, None)
    if current.get("timer"):
        current["timer"].cancel()
    for name in ("task","sign_task"):
        task = current.get(name)
        if task and not task.done():
            task.cancel()


def _nip39_central_invalidate_pay(token):
    # Session eviction/logout can run on a worker thread. Cancel in the
    # owning event loop, and only the record that was actually revoked.
    if not token:
        return
    session = hashlib.sha256(token.encode()).hexdigest()
    for slot in (session, "notification:"+session):
        record = _nip39_central.get(slot)
        if record:
            try:
                record["loop"].call_soon_threadsafe(_nip39_central_drop, slot, record)
            except RuntimeError:
                pass


def _pair_slot(request):
    return ("notification:" if request.query_params.get("scope")=="notification" else "") + _nip39_plan_session(request)


def _nip39_central_current(request, notification=False):
    require_pay_auth(request)
    session = ("notification:" if notification else "") + _nip39_plan_session(request)
    record = _nip39_central.get(session)
    if record and record["expires"] <= time.monotonic():
        _nip39_central_drop(session,record)
        return None
    return record


def _nip39_central_require(request, connection, pubkey=None):
    _assert_no_pending_privacy_cleanup()
    record = _nip39_central_current(request)
    if not record or record["id"] != connection or record["state"] != "connected":
        _nip39_error("signer_expired")
    if pubkey is not None and record["pubkey"] != pubkey:
        _nip39_error("signer_mismatch")
    return record


def _nip39_central_view(record, *, resume=False):
    if not record:
        return {"state":"disconnected"}
    view = {"state":record["state"], "connection":record["id"], "method":record["method"],
            "remaining":max(0,int(record["expires"]-time.monotonic()))}
    if record["state"] == "pairing":
        view.update(phase=record["phase"],pair_remaining=max(0, int(record["deadline"]-time.monotonic()+0.999)))
        if resume and record["phase"]=="ready" and record.get("offer"):
            view.update(record["offer"])
    if record["state"] == "connected":
        view.update(pubkey=record["pubkey"], npub=_hex_pubkey_to_npub(record["pubkey"]))
    elif record["state"] == "failed":
        view["error"] = record["error"]
    return view


@app.post("/api/admin/nip39/connection/status")
async def api_admin_nip39_connection_status(request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    record = _nip39_central_current(request, request.query_params.get("scope")=="notification")
    view = _nip39_central_view(record, resume=request.query_params.get("offer")=="1")
    if record:
        record["polls"] += 1
        view["diagnosis"] = {"phases":list(record["trace"]), "polls":record["polls"]}
    return JSONResponse(view,headers=_no_store_headers())


@app.post("/api/admin/nip39/connection/end")
async def api_admin_nip39_connection_end(payload: NostrConnectionEnd, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    record = _nip39_central_current(request, request.query_params.get("scope")=="notification")
    if record and record["id"] == payload.connection:
        _nip39_central_drop(_pair_slot(request),record)
    return JSONResponse(_nip39_central_view(_nip39_central_current(request, request.query_params.get("scope")=="notification")),headers=_no_store_headers())


@app.post("/api/admin/nip39/connection/start")
async def api_admin_nip39_connection_start(payload: NostrConnectionStart, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    _assert_no_pending_privacy_cleanup()
    if zap_notifications.private_mode(load_config()):
        _nip39_error("private_mode")
    if bool(payload.pubkey) != (payload.method == "browser") or bool(payload.bunker) != (payload.method == "bunker"):
        _nip39_error("invalid",422)
    if payload.method != "browser" and not _nip39_secret_transport(request):
        _nip39_error("signer_https",403)
    session = _pair_slot(request)
    notification = session.startswith("notification:")
    if notification and (payload.method == "browser" or NOSTR_SECRET_STORE_KEY is None):
        _nip39_error("signer_invalid",422)
    # Validate inputs before replacing a previous connection.
    offer = None
    if payload.method == "browser":
        if not nip39.HEX64.fullmatch(payload.pubkey) or not _zap_public_key(payload.pubkey):
            _nip39_error("signer_invalid",422)
    elif payload.method == "qr":
        try:
            selected = nip46_signer.PAIR_RELAYS[0] if payload.relay == "auto" else payload.relay
            offer = nip46_signer.pairing_offer(selected, **({"notification":True} if notification else {}))
        except nip46_signer.SignerError as error:
            _nip39_error(str(error),422)
    else:
        try:
            nip46_signer.parse_bunker(payload.bunker,allow_no_secret=True)
        except (ValueError,TypeError):
            _nip39_error("signer_link_invalid",422)
    if session not in _nip39_central and len(_nip39_central) >= _NIP39_MAX_PLANS:
        _nip39_error("busy",429)
    # Cap live remote handshakes separately from established connections.
    if payload.method != "browser" and sum(
            item["state"] == "pairing" for key,item in _nip39_central.items() if key != session) >= 4:
        _nip39_error("busy",429)
    _nip39_central_drop(session)
    loop = asyncio.get_running_loop()
    with _UI_SESSION_LOCK:
        meta = PAY_SESSIONS.get(_get_pay_session_token(request))
        if not meta:
            raise HTTPException(401,"Authentication required")
        lifetime = min(_NIP39_CENTRAL_TTL, max(0,meta["expires_at"]-time.time()))
    if lifetime <= 0:
        raise HTTPException(401,"Authentication required")
    record = {"id":secrets.token_hex(32), "state":"connected" if payload.method == "browser" else "pairing",
              "method":payload.method, "expires":time.monotonic()+lifetime, "loop":loop}
    record.update(began=time.monotonic(),trace=_diagnostic_queue(maxlen=32),polls=0,
                  deadline=min(record["expires"],time.monotonic()+nip46_signer.PAIR_SECONDS))
    _pair_phase(record,record["state"])
    _nip39_central[session] = record
    record["timer"] = loop.call_later(lifetime,_nip39_central_drop,session,record)
    if payload.method == "browser":
        # NIP-07 public key is a selected identity, not proof of admin auth.
        # The exact event must still be signed by it and checked server-side.
        record["pubkey"] = payload.pubkey
        return JSONResponse(_nip39_central_view(record),headers=_no_store_headers())
    def progress(phase):
        _pair_phase(record,phase)
    if offer:
        client, secret, uri = offer
        qr = _public_receiving_qr_data(uri)
        record["offer"]={"uri":uri,"qr":qr}
        def alternate():
            # No offer was ever released. Use an unrelated key and secret,
            # and advertise only the relay that confirms the new subscription.
            relay = nip46_signer.PAIR_RELAYS[1]
            new_client, new_secret, link = nip46_signer.pairing_offer(relay,notification=notification)
            record["offer"] = {"uri":link,"qr":_public_receiving_qr_data(link)}
            return new_client, new_secret, relay

        async def handshake():
            if payload.relay == "auto":
                return await nip46_signer.await_pairing(client,secret,selected,progress,alternate=alternate)
            return await nip46_signer.await_pairing(client,secret,selected,progress)
    else:
        # Capture only the one-use link for this bounded task.
        bunker = payload.bunker
        payload.bunker = ""
        async def handshake():
            return await nip46_signer.discover_bunker(bunker,allow_no_secret=True,progress=progress, **({"notification":True} if notification else {}))

    async def finish():
        try:
            connection = await handshake()
            if _nip39_central.get(session) is record and record["expires"] > time.monotonic():
                progress("connected")
                record.update(state="connected", pubkey=connection["pubkey"], remote=connection)
        except nip46_signer.SignerError as error:
            if _nip39_central.get(session) is record:
                progress("failed")
                record.update(state="failed",error=str(error))
        except asyncio.CancelledError:
            raise
        except Exception:
            if _nip39_central.get(session) is record:
                progress("failed")
                record.update(state="failed",error="signer_unavailable")
        finally:
            # Drop task closure (and its one-use credential) once it finishes.
            record.pop("task",None)
    record["task"] = loop.create_task(finish())
    return JSONResponse(_nip39_central_view(record),headers=_no_store_headers())


def _nip39_prune_plans():
    now = time.monotonic()
    for token, plan in list(_nip39_plans.items()):
        if plan["expires"] <= now:
            _nip39_plans.pop(token, None)


def _nip39_unsigned(context, event, tags, payload, *, created_at=None):
    try:
        return {**nip39.change_event(event, tags, payload, address_tag=context.get("address_tag"),
                                    created_at=created_at), "pubkey": context["pubkey"]}
    except ValueError:
        _nip39_error("invalid", 422)
    except RuntimeError:
        _nip39_error("timestamp")


@app.post("/api/admin/nip39/address/prepare")
async def api_admin_nip39_address_prepare(payload: nip39.AddressChange, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    if not payload.confirmed:
        _nip39_error("invalid", 422)
    if nip39.operation_lock.locked():
        _nip39_error("busy", 429)
    async with nip39.operation_lock:
        context, event, tags, evidence, count = await _nip39_address_preflight(payload, request)
        if payload.action == "add" and count:
            return _nip39_unchanged(context)
        unsigned = _nip39_unsigned(context, event, tags, payload)
        _nip39_prune_plans()
        session = _nip39_plan_session(request)
        for old_token, old in list(_nip39_plans.items()):
            if old["session"] == session and getattr(old["payload"],"address",None) == payload.address:
                _nip39_plans.pop(old_token)
        if len(_nip39_plans) >= _NIP39_MAX_PLANS:
            _nip39_error("busy", 429)
        token = secrets.token_hex(32)
        _nip39_plans[token] = {"session":_nip39_plan_session(request), "expires":time.monotonic()+_NIP39_PLAN_TTL,
                               "context":context, "payload":payload, "unsigned":unsigned}
        return JSONResponse({"status":"prepared", "token":token, "event":unsigned}, headers=_no_store_headers())


def _nip39_secret_transport(request):
    # Native HTTPS or the existing configured-HTTPS cookie floor together
    # with a browser's same-origin HTTPS Origin (TLS may terminate upstream).
    # Never trust a free-form X-Forwarded-Proto header or permit a LAN HTTP
    # browser to submit a personal key. The frontend also checks its scheme.
    origin = request.headers.getlist("origin")
    host = request.headers.getlist("host")
    return (len(origin) == len(host) == 1 and origin[0] == "https://" + host[0]
            and (request.scope.get("scheme") == "https" or _secure_ui_cookies(request)))


async def _expert_preflight(payload, request, connection):
    context = _nip39_context(payload.alias)
    _nip39_central_require(request,connection,context["pubkey"])
    view, event, tags, evidence = await _nip39_snapshot(context, request)
    _nip39_check_change(view, payload)
    _nip39_central_require(request,connection,context["pubkey"])
    if context != _nip39_context(payload.alias):
        _nip39_error("stale")
    return context, event, tags, evidence, 0


@app.post("/api/admin/nip39/prepare")
async def prepare_expert(payload: nip39.Change, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    connection = request.headers.get("X-Nostr-Connection")
    if not payload.confirmed:
        _nip39_error("invalid",422)
    if nip39.operation_lock.locked():
        _nip39_error("busy",429)
    async with nip39.operation_lock:
        context, event, tags, _, _ = await _expert_preflight(payload, request, connection)
        unsigned = _nip39_unsigned(context, event, tags, payload)
        _nip39_prune_plans()
        if len(_nip39_plans) >= _NIP39_MAX_PLANS:
            _nip39_error("busy",429)
        token = secrets.token_hex(32)
        _nip39_plans[token] = {"session":_nip39_plan_session(request), "expires":time.monotonic()+_NIP39_PLAN_TTL,
                               "context":context, "payload":payload, "unsigned":unsigned, "expert":connection}
        return JSONResponse({"token":token, "event":unsigned},headers=_no_store_headers())


async def _nip39_recheck_plan(plan, request):
    if plan.get("expert"):
        context, event, tags, evidence, count = await _expert_preflight(plan["payload"],request,plan["expert"])
    else:
        context, event, tags, evidence, count = await _nip39_address_preflight(plan["payload"], request)
    if (context != plan["context"] or
            (plan["payload"].action == "add" and count) or
            nip39.event_digest(_nip39_unsigned(context, event, tags, plan["payload"],
                            created_at=plan["unsigned"]["created_at"])) != nip39.event_digest(plan["unsigned"])):
        _nip39_error("stale")
    if time.monotonic() >= plan["expires"]:
        _nip39_error("signer_expired")
    if _nip39_evidence(load_config(), context["pubkey"]) != evidence:
        _nip39_error("stale")
    return context, evidence


def _nip39_exact_signed(signed, unsigned):
    try:
        result = nip39.validate_event(signed, unsigned["pubkey"])
        if result["id"] != nip39.event_digest(unsigned):
            raise ValueError("unexpected signed event")
        return result
    except (ValueError, TypeError, KeyError, RecursionError):
        _nip39_error("signer_invalid", 422)


@app.post("/api/admin/nip39/address/complete")
async def api_admin_nip39_address_complete(payload: nip39.ExternalComplete, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    candidates = (payload.signed is not None, bool(payload.nsec), bool(payload.bunker), bool(payload.connection))
    central = None
    if payload.method == "session":
        if not payload.connection or payload.nsec or payload.bunker:
            _nip39_error("invalid",422)
        central = _nip39_central_require(request,payload.connection)
        if (payload.signed is not None) != (central["method"] == "browser"):
            _nip39_error("invalid",422)
    elif candidates != tuple(payload.method == m for m in ("browser", "nsec", "bunker", "connected")):
        _nip39_error("invalid", 422)
    if payload.method != "browser" and not (central and central["method"] == "browser") and not _nip39_secret_transport(request):
        _nip39_error("signer_https", 403)
    _nip39_prune_plans()
    plan = _nip39_plans.get(payload.token)
    if not plan or plan["session"] != _nip39_plan_session(request):
        _nip39_error("signer_expired")
    # Consume before any await. No automatic replay, even after errors.
    _nip39_plans.pop(payload.token)
    unsigned = plan["unsigned"]
    if plan.get("expert") and (not central or payload.connection != plan["expert"]):
        _nip39_error("signer_mismatch")
    if central:
        _nip39_central_require(request,payload.connection,unsigned["pubkey"])
    if payload.method == "browser" or (central and central["method"] == "browser"):
        signed = _nip39_exact_signed(payload.signed, unsigned)
    elif payload.method == "nsec":
        if nip39.operation_lock.locked():
            _nip39_error("busy", 429)
        async with nip39.operation_lock:
            context, evidence = await _nip39_recheck_plan(plan, request)
            key = _normalize_nostr_private_key(payload.nsec) if payload.nsec.lower().startswith("nsec1") else ""
            if not key or _derive_pubkey_from_privkey_hex(key) != context["pubkey"]:
                _nip39_error("signer_mismatch", 422)
            try:
                signed = _sign_nostr_event_with_privkey(unsigned, key)
            finally:
                # Best effort reference removal; Python strings cannot be securely zeroized.
                key = ""
                payload.nsec = ""
            signed = _nip39_exact_signed(signed, unsigned)
            return await _nip39_publish_signed(context, evidence, signed)
    else:
        if _nip39_remote_sign_lock.locked() or nip39.operation_lock.locked():
            _nip39_error("busy", 429)
        async with _nip39_remote_sign_lock:
            async with nip39.operation_lock:
                await _nip39_recheck_plan(plan, request)
            try:
                if central:
                    _nip39_central_require(request,payload.connection,unsigned["pubkey"])
                    task = asyncio.create_task(nip46_signer.sign_connected(central["remote"],unsigned,reusable=True))
                    central["sign_task"] = task
                    try:
                        signed = await task
                    except asyncio.CancelledError:
                        # Disconnect/expiry revokes the capability and closes
                        # its RPC socket. An already sent request cannot be
                        # recalled, but its result must never be published.
                        if _nip39_central.get(_nip39_plan_session(request)) is not central:
                            _nip39_error("signer_expired")
                        raise
                    finally:
                        central.pop("sign_task",None)
                elif payload.method == "connected":
                    record = _nip39_onboard_get(payload.connection,request,plan["context"]["address"],"connected")
                    if record["pubkey"] != unsigned["pubkey"]:
                        _nip39_error("signer_mismatch")
                    _nip39_onboard_drop(payload.connection)
                    signed = await nip46_signer.sign_connected(record["connection"],unsigned)
                else:
                    signed = await nip46_signer.sign_bunker(payload.bunker, unsigned)
            except nip46_signer.SignerError as error:
                _nip39_error(str(error))
            finally:
                payload.bunker = ""
            signed = _nip39_exact_signed(signed, unsigned)

    # After an external signature/approval, re-read; no lock held during
    # approval. No changed alias, head, scope, proof or unsafe quorum may pass.
    if nip39.operation_lock.locked():
        _nip39_error("busy", 429)
    async with nip39.operation_lock:
        context, evidence = await _nip39_recheck_plan(plan, request)
        if central:
            _nip39_central_require(request,payload.connection,unsigned["pubkey"])
        return await _nip39_publish_signed(context, evidence, signed)


async def _nip39_send(context, event, tags, payload, key, evidence, *, address_tag=None):
    if _nip39_evidence(load_config(), context["pubkey"]) != evidence:
        _nip39_error("stale")
    try:
        unsigned = nip39.change_event(event, tags, payload, address_tag=address_tag)
        signed = _sign_nostr_event_with_privkey(unsigned, key)
        if signed["pubkey"] != context["pubkey"]:
            _nip39_error("stale")
        signed = nip39.validate_event(signed, context["pubkey"])
    except ValueError:
        _nip39_error("invalid", 422)
    except RuntimeError:
        _nip39_error("timestamp")
    return await _nip39_publish_signed(context, evidence, signed)


async def _nip39_publish_signed(context, evidence, signed):
    # Same ACK protocol as receipts, with the public DNS-pinned connection
    # and a separate bounded interactive batch. No automatic retry.
    async def send(relay):
        try:
            result = await asyncio.wait_for(_publish_nostr_event_to_relay(relay, signed), 8)
            return result.get("accepted") is True
        except Exception:
            return False
    prior = evidence
    pending = {**prior, "pending": signed, "pending_relays": context["relays"]}
    # Durable intent precedes all network writes. Lost ACKs and process
    # interruption cannot authorize a different replacement event.
    _nip39_store(context, prior, pending)
    results = await asyncio.gather(*(send(relay) for relay in context["relays"]))
    accepted = sum(results)
    if accepted:
        confirmed = {**pending, "head": signed, "head_confirmed": True}
        confirmed.pop("pending", None)
        confirmed.pop("pending_relays", None)
        confirmed["acks"] = {"event_id": signed["id"], "accepted": [relay for relay, ok in zip(context["relays"], results) if ok],
                              "total": len(results), "relays": context["relays"]}
        _nip39_store(context, pending, confirmed)
    return JSONResponse({"status": "published" if accepted else "unconfirmed",
                         "accepted": accepted, "total": len(results),
                         "relay_results": [{"status": "relay_ack" if ok else "relay_no_ack"} for ok in results]},
                        headers=_no_store_headers())

async def _refresh_nostr_identity_access():
    cfg = load_config()
    if zap_notifications.policy(cfg)["mode"] in zap_notifications.LOCAL_MODES:
        if relay := getattr(app.state, "local_nwc_relay", None):
            if relay.enabled:
                return await asyncio.shield(relay.refresh_access())
        return not bool(cfg.get(backend_config.RELAY_ENABLED_KEY))
    return True

# --- End Identity Config ---------------------------------------------------

# --- Helpers ----------------------------------------------------------------
def _base_command() -> list[str]:
    return [
        LNDK_CLI,
        "--network",
        LNDK_NETWORK,
        "--grpc-host",
        LNDK_GRPC_HOST,
        "--grpc-port",
        LNDK_GRPC_PORT,
        "--cert-path",
        LNDK_CERT_PATH,
        "--macaroon-path",
        LNDK_MACAROON_PATH,
    ]


def _run_command(args: list[str]) -> str:
    # The worker retains its lease even if the awaiting HTTP request is cancelled.
    with lightning_backends.lnd_operation():
        _require_lnd_enabled()
        return _run_lndk_command(args)


def _run_lndk_command(args: list[str]) -> str:
    try:
        result = subprocess.run(
            args,
            check=False,
            capture_output=True,
            text=True,
            timeout=REQUEST_TIMEOUT,
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=500, detail=f"lndk-cli not found: {exc}") from exc
    except subprocess.TimeoutExpired as exc:
        raise HTTPException(status_code=504, detail="lndk-cli timed out") from exc

    stdout = (result.stdout or "").strip()
    stderr = (result.stderr or "").strip()

    if result.returncode != 0:
        message = stderr or stdout or f"lndk-cli failed with exit code {result.returncode}"
        raise HTTPException(status_code=502, detail=message)

    return stdout or stderr


def _get_incoming_bolt12_payer_notes(
    payment_hashes: list[str],
) -> dict[str, str]:
    normalized_hashes = []
    seen = set()
    for payment_hash in payment_hashes:
        normalized = _normalize_payment_hash(payment_hash)
        if (
            len(normalized) == 64
            and normalized not in seen
            and all(character in "0123456789abcdef" for character in normalized)
        ):
            seen.add(normalized)
            normalized_hashes.append(normalized)

    if not normalized_hashes:
        return {}

    try:
        raw_output = _run_command(
            _base_command()
            + ["list-incoming-payment-metadata", *normalized_hashes]
        )
        payload = json.loads(raw_output)
    except (HTTPException, json.JSONDecodeError, TypeError) as exc:
        # Keep history synchronization compatible with an older LNDK while the
        # two containers are being upgraded. A later poll will backfill notes.
        print(
            f"incoming BOLT12 payer-note sync unavailable: {exc}",
            flush=True,
        )
        return {}

    notes: dict[str, str] = {}
    for item in payload.get("items", []) if isinstance(payload, dict) else []:
        if not isinstance(item, dict):
            continue
        payment_hash = _normalize_payment_hash(item.get("payment_hash"))
        payer_note = item.get("payer_note")
        if payment_hash in seen and isinstance(payer_note, str):
            notes[payment_hash] = payer_note

    return notes


def _run_command_retry(args: list[str], retries: int = 3) -> str:
    last_exc = None

    for attempt in range(retries):
        try:
            return _run_command(args)

        except HTTPException as exc:
            last_exc = exc

            if exc.status_code == 502 and attempt < retries - 1:
                print(
                    f"Offer creation failed (attempt {attempt + 1}/{retries}): {exc.detail}"
                )
                time.sleep(1)
                continue

            raise

    raise last_exc

def _extract_offer(raw_output: str) -> str:
    match = OFFER_RE.search(raw_output)
    if match:
        return match.group("offer")

    for line in raw_output.splitlines():
        line = line.strip().strip('"')
        if line.startswith("lno"):
            return line

    raise HTTPException(status_code=500, detail="Could not parse offer from lndk-cli output")


def _normalize_dns_txt_record(txt_value: str) -> str:
    return re.sub(r'"\s*"', "", txt_value.strip().strip('"')).strip()


def _extract_offer_from_txt_record(txt_value: str) -> Optional[str]:
    value = _normalize_dns_txt_record(txt_value)
    if not value:
        return None

    if value.startswith("lno"):
        return value

    if value.lower().startswith("bitcoin:"):
        parsed = urlparse(value)
        offer_values = parse_qs(parsed.query).get("lno", [])
        if offer_values:
            offer = offer_values[0].strip()
            return offer if offer.startswith("lno") else None

        payload = value[len("bitcoin:") :].strip()
        if payload.startswith("lno"):
            return payload

    return None


def _new_resolver() -> dns.resolver.Resolver:
    # Default to the host's own resolver (/etc/resolv.conf). Some runtimes only
    # permit DNS via the resolver they configure, so pinning one here fails there.
    resolver = dns.resolver.Resolver()
    if DNS_RESOLVER_NAMESERVERS:
        resolver.nameservers = DNS_RESOLVER_NAMESERVERS
    resolver.lifetime = DNS_RESOLVER_LIFETIME
    resolver.timeout = DNS_RESOLVER_TIMEOUT
    return resolver


def _resolve_bip353_txt_via_doh(fqdn: str) -> list[Any]:
    query = dns.message.make_query(fqdn, dns.rdatatype.TXT)

    try:
        response = httpx.post(
            BIP353_DNS_FALLBACK_URL,
            content=query.to_wire(),
            headers={
                "accept": "application/dns-message",
                "content-type": "application/dns-message",
            },
            timeout=DNS_RESOLVER_LIFETIME,
        )
    except httpx.TimeoutException as exc:
        raise dns.exception.Timeout from exc

    response.raise_for_status()
    message = dns.message.from_wire(response.content)

    if not query.is_response(message):
        raise RuntimeError("Cloudflare DoH returned a response for a different DNS query")

    if message.flags & dns.flags.TC:
        raise RuntimeError("Truncated DNS response")

    response_code = message.rcode()
    if response_code == dns.rcode.NXDOMAIN:
        raise dns.resolver.NXDOMAIN()
    if response_code != dns.rcode.NOERROR:
        raise RuntimeError(
            f"Cloudflare DoH returned DNS status {dns.rcode.to_text(response_code)}"
        )

    # Follow the response's CNAME chain from the actual question, rather than
    # accepting arbitrary TXT records at unrelated owners in the answer.
    # This is response parsing, not DNSSEC authentication (WP6.3b).
    answer = message.resolve_chaining().answer
    if answer is None:
        raise dns.resolver.NoAnswer()
    return list(answer)


def _resolve_bip353_txt(
    resolver: dns.resolver.Resolver,
    fqdn: str,
) -> Any:
    try:
        return resolver.resolve(fqdn, "TXT")
    except BIP353_DNS_RETRYABLE_ERRORS as primary_exc:
        lookup_name = _redacted_bip353_dns_name(fqdn)
        print(
            f"[BIP353 DNS] system resolver failed ({type(primary_exc).__name__}) "
            f"for {lookup_name}; retrying via {BIP353_DNS_FALLBACK_NAMESERVER} "
            "over HTTPS",
            flush=True,
        )

        try:
            answers = _resolve_bip353_txt_via_doh(fqdn)
        except Exception as fallback_exc:
            print(
                f"[BIP353 DNS] fallback via {BIP353_DNS_FALLBACK_NAMESERVER} "
                f"over HTTPS failed ({type(fallback_exc).__name__}) for {lookup_name}",
                flush=True,
            )
            raise

        print(
            f"[BIP353 DNS] fallback via {BIP353_DNS_FALLBACK_NAMESERVER} "
            f"over HTTPS succeeded for {lookup_name}",
            flush=True,
        )
        return answers


_BECH32_ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polymod(values: list[int]) -> int:
    generator = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for i in range(5):
            if (top >> i) & 1:
                chk ^= generator[i]
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _bech32_create_checksum(hrp: str, data: list[int]) -> list[int]:
    values = _bech32_hrp_expand(hrp) + data
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ 1
    return [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]


def _convertbits(data: bytes, frombits: int, tobits: int, pad: bool = True) -> list[int]:
    acc = 0
    bits = 0
    result: list[int] = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1

    for value in data:
        if value < 0 or (value >> frombits):
            raise HTTPException(status_code=400, detail="Invalid data for bit conversion")
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            result.append((acc >> bits) & maxv)

    if pad:
        if bits:
            result.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        raise HTTPException(status_code=400, detail="Invalid LNURL padding")

    return result

def _lnd_rest_verify_setting():
    if LND_REST_INSECURE:
        return False
    return LND_TLS_CERT_PATH

def _lnd_is_configured() -> bool:
    return bool(LND_REST_URL)


def _lnd_is_enabled(cfg: dict[str, Any] | None = None) -> bool:
    return _lnd_is_configured() and lightning_backends.lnd_enabled(
        load_config() if cfg is None else cfg
    )


def _require_lnd_enabled() -> None:
    if not lightning_backends.lnd_enabled(load_config()):
        raise HTTPException(409, "LND is deactivated. Resume the original node in Setup first.")


def _lnd_node_id(info: dict[str, Any]) -> str:
    node_id = str(info.get("identity_pubkey") or info.get("identityPubkey") or "").strip().lower()
    if not re.fullmatch(r"0[23][0-9a-f]{64}", node_id):
        raise HTTPException(502, "LND returned an invalid node identity.")
    return node_id


def _lnd_network(info: dict[str, Any]) -> str | None:
    chains = info.get("chains") or []
    if not isinstance(chains, list):
        return None
    return next((str(chain["network"]).lower() for chain in chains
                 if isinstance(chain, dict) and chain.get("network")), None)


def _lnd_identity_matches(info, lnd):
    node_id = lnd.get("node_id")
    network = lnd.get("network")
    return (not node_id or node_id == _lnd_node_id(info)) and (not network or network == _lnd_network(info))


async def _lnd_getinfo(*, allow_disabled: bool = False) -> dict[str, Any]:
    if allow_disabled:
        return await _request_lnd_info()
    with lightning_backends.lnd_operation():
        _require_lnd_enabled()
        info = await _request_lnd_info()
        if not _lnd_identity_matches(info, lightning_backends.lnd_state(load_config())):
            raise HTTPException(409, "LND node identity changed. Restore the original connection.")
        return info


async def _request_lnd_info() -> dict[str, Any]:
    if not _lnd_is_configured():
        raise HTTPException(503, "LND is not configured in this installation.")

    macaroon_hex = _read_macaroon_hex(LND_MACAROON_PATH)
    headers = {
        "Grpc-Metadata-macaroon": macaroon_hex,
    }

    async with httpx.AsyncClient(
        timeout=LND_REST_TIMEOUT,
        verify=_lnd_rest_verify_setting(),
    ) as client:

        response = await client.get(
            f"{LND_REST_URL}/v1/getinfo",
            headers=headers,
        )
    response.raise_for_status()
    data = response.json()
    if not isinstance(data, dict):
        raise HTTPException(502, "LND returned invalid node information.")
    return data


@asynccontextmanager
async def _lnd_access():
    with lightning_backends.lnd_operation():
        cfg = load_config()
        _require_lnd_enabled()
        if lightning_backends.lnd_state(cfg).get("node_id"):
            await _lnd_getinfo()
        yield


def _guard_lnd(handler):
    @wraps(handler)
    async def guarded(*args, **kwargs):
        async with _lnd_access():
            return await handler(*args, **kwargs)
    return guarded

def _encode_lnurl(url: str) -> str:
    if not url.startswith("https://"):
        raise HTTPException(status_code=400, detail="LNURL target must be an https URL")

    hrp = "lnurl"
    data = _convertbits(url.encode("utf-8"), 8, 5)
    checksum = _bech32_create_checksum(hrp, data)
    return hrp + "1" + "".join(_BECH32_ALPHABET[d] for d in data + checksum)

def _lnurl_metadata_for_alias(alias: dict[str, Any]) -> str:
    return _lnurl_metadata_json(alias["identifier"], alias["description"])

def _resolve_bip353_address(address: str, *, require_unique: bool = True) -> str:
    # Retain the keyword for existing callers, but never allow a non-unique
    # payment result. DNSSEC validation is a separate step (WP6.3b).
    if not HRN_RE.fullmatch(address):
        raise HTTPException(status_code=400, detail="Invalid human-readable address format")

    user, domain = address.split("@", 1)
    candidate_fqdns = [
        f"{user}.user._bitcoin-payment.{domain}",
        f"{user}._bitcoin-payment.{domain}",  # Legacy name, until WP6.3b policy review.
    ]
    resolver = _new_resolver()
    for fqdn in candidate_fqdns:
        try:
            answers = _resolve_bip353_txt(resolver, fqdn)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            continue
        except dns.exception.Timeout as exc:
            raise HTTPException(status_code=504, detail="BIP353 DNS lookup timed out") from exc
        except Exception as exc:
            raise HTTPException(status_code=502, detail="BIP353 DNS lookup failed") from exc
        try:
            offer = bip353_records.select_offer(answers)
        except bip353_records.PaymentRecordError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
        if offer is not None:
            return offer
    raise HTTPException(status_code=404, detail="No BIP353 payment record found")


def _bip353_http_error(exc):
    status = {"missing": 404, "invalid": 400, "ambiguous": 409,
              "invalid_record": 422, "bogus": 422,
              "insecure_unclassified": 422}.get(exc.status, 502)
    return HTTPException(status_code=status, detail={"code": "bip353_" + exc.status, "message": str(exc)})


def _resolve_payment_bip353_address(address: str) -> str:
    """Strict outgoing resolution, never the publication/DNS repair resolver."""
    try:
        return bip353_dnssec.resolve(address)
    except bip353_dnssec.ResolutionError as exc:
        raise _bip353_http_error(exc) from exc


def _resolve_compatible_bip353_candidate(address: str):
    try:
        return bip353_dnssec.resolve_candidate(address, allow_unsigned=True)
    except bip353_dnssec.ResolutionError as exc:
        raise _bip353_http_error(exc) from exc


def _allow_unsigned_bip353(cfg):
    return cfg.get("allow_unsigned_bip353") is True


_unsigned_confirmations = bip353_dnssec.UnsignedConfirmations()


def _unsigned_confirmation_error():
    return HTTPException(409, detail={"code": "bip353_confirmation_required",
                         "message": "Review and confirm the exact unsigned BIP353 payment again."})


def _unsigned_binding(request, payload, cfg):
    session = _get_pay_session_token(request)
    if not session or not payload.backend_id or payload.amount_sat is None:
        raise _unsigned_confirmation_error()
    state = lightning_backends.state(cfg)
    owner = state["lnd"] if payload.backend_id == lightning_backends.LND_ID else (state.get("phoenixd") or {})
    return (session, payload.target.strip(), payload.amount_sat, payload.backend_id,
            payload.payer_note or "", owner.get("node_id"), owner.get("revision"))


async def _confirmed_unsigned_offer(request, payload, cfg):
    if not _allow_unsigned_bip353(cfg) or payload.payment_method != "bolt12":
        raise _unsigned_confirmation_error()
    binding = _unsigned_binding(request, payload, cfg)
    digest = _unsigned_confirmations.consume(payload.unsigned_confirmation, binding)
    if digest is None:
        raise _unsigned_confirmation_error()
    # Consume before doing network I/O; no retry on failed/changed resolution.
    candidate = await asyncio.to_thread(_resolve_compatible_bip353_candidate, payload.target.strip())
    if (candidate.status != "unsigned_delegation" or not hmac.compare_digest(
            digest, _unsigned_confirmations.fingerprint(candidate.offer))):
        raise _unsigned_confirmation_error()
    require_pay_auth(request)
    fresh = load_config()
    if not _allow_unsigned_bip353(fresh) or binding != _unsigned_binding(request, payload, fresh):
        raise _unsigned_confirmation_error()
    lightning_backends.selected(fresh, payload.backend_id)
    return candidate.offer


def _normalize_offer_or_hrn(value: str) -> str:
    candidate = value.strip()
    if HRN_RE.fullmatch(candidate):
        return _resolve_payment_bip353_address(candidate)
    if candidate.startswith("lno") and "@" not in candidate:
        return candidate
    raise HTTPException(
        status_code=400,
        detail="Value must be either an lno... offer or a user@domain BIP353 address",
    )


def build_bip353_txt_value(offer: str) -> str:
    clean_offer = offer.strip()
    if not clean_offer.startswith("lno"):
        raise HTTPException(status_code=400, detail="Offer must start with lno")
    return f'"bitcoin:?lno={clean_offer}"'


def _normalize_lnurl_username(username: str) -> str:
    user = username.strip().lower()
    if not LNURL_USERNAME_RE.fullmatch(user):
        raise HTTPException(status_code=400, detail="Invalid LNURL username")
    return user


def _parse_lnurl_alias_map() -> dict[str, dict[str, Any]]:
    if not LNURL_ALIAS_MAP_RAW:
        return {}

    try:
        raw = json.loads(LNURL_ALIAS_MAP_RAW)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Invalid LNURL_ALIAS_MAP JSON: {exc}") from exc

    if not isinstance(raw, dict):
        raise RuntimeError("LNURL_ALIAS_MAP must be a JSON object")

    parsed: dict[str, dict[str, Any]] = {}
    for key, value in raw.items():
        username = _normalize_lnurl_username(str(key))

        if isinstance(value, str):
            parsed[username] = {"description": value.strip() or LNURL_DEFAULT_DESCRIPTION}
            continue

        if not isinstance(value, dict):
            raise RuntimeError(f"LNURL alias '{username}' must be a string or object")

        description = str(value.get("description", LNURL_DEFAULT_DESCRIPTION)).strip() or LNURL_DEFAULT_DESCRIPTION
        fixed_amount_sat = value.get("fixed_amount_sat")

        if fixed_amount_sat is not None:
            try:
                fixed_amount_sat = int(fixed_amount_sat)
            except Exception as exc:
                raise RuntimeError(f"LNURL alias '{username}' fixed_amount_sat must be an integer") from exc
            if fixed_amount_sat < 1:
                raise RuntimeError(f"LNURL alias '{username}' fixed_amount_sat must be >= 1")

        parsed[username] = {
            "description": description,
            "fixed_amount_sat": fixed_amount_sat,
        }

    return parsed


try:
    LNURL_ALIAS_MAP = _parse_lnurl_alias_map()
except RuntimeError as exc:
    raise RuntimeError(str(exc)) from exc


def _lnurl_identifier(username: str) -> str:
    return f"{username}@{get_lnurl_base_domain()}"

ASSETS_DIR = PROJECT_ROOT / "assets"
LNURL_LOGO_PATH = ASSETS_DIR / "lnurl-logo.png"
APP_ICON_PATH = ASSETS_DIR / "icon.png"


def _read_base64_file(path: Path) -> str:
    if not path.exists():
        return ""
    return base64.b64encode(path.read_bytes()).decode("ascii")


def get_lnurl_logo_base64() -> str:
    return _read_base64_file(LNURL_LOGO_PATH)


def get_app_icon_url() -> str:
    return "/assets/icon.png" if APP_ICON_PATH.exists() else ""

def _lnurl_metadata_json(identifier: str, description: str) -> str:
    logo_b64 = get_lnurl_logo_base64()

    metadata = [
        ["text/plain", description],
        ["text/identifier", identifier],
    ]

    if logo_b64:
        metadata.append(["image/png;base64", logo_b64])

    return json.dumps(
        metadata,
        separators=(",", ":"),
        ensure_ascii=False,
    )

def _address_privacy(cfg: dict[str, Any]) -> dict[str, bool]:
    settings = cfg.get("address_privacy") or {}
    return {
        "public_listing": settings.get("public_listing", True) is True,
        "lnurl_wildcard": settings.get("lnurl_wildcard", LNURL_ALIAS_MODE in {"open", "shared"}) is True,
        "show_standard_receiving_qr": settings.get("show_standard_receiving_qr") is True,
        # Missing keys retain the previously available homepage protocols.
        "show_standard_offer": settings.get("show_standard_offer", True) is True,
        "show_standard_bip353": settings.get("show_standard_bip353", True) is True,
        "show_standard_lnurl": settings.get("show_standard_lnurl", True) is True,
    }


def _alias_payment_page_enabled(alias: dict[str, Any]) -> bool:
    # Preserve the more restrictive value of the two WP2 settings. Older
    # records without either field retain their public page and listing.
    return alias.get("listed", True) is True and alias.get("payment_page_enabled", True) is True


def _resolve_lnurl_alias(username: str, cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    user = _normalize_lnurl_username(username)
    identifier = _lnurl_identifier(user)

    if cfg is None:
        cfg = load_config()
    registered = cfg.get('aliases') or {}
    if user in registered:
        saved_alias = registered[user]
        if not isinstance(saved_alias, dict):
            raise HTTPException(404, "LNURL is unavailable for this alias")
        # Explicit registrations always win. Availability is checked by the
        # caller so a stopped/removed owner returns 404 instead of falling
        # through to the legacy open/shared wildcard wallet.
        public_description = saved_alias.get('description') if _alias_payment_page_enabled(saved_alias) else None
        return {'username': user, 'identifier': identifier,
                'description': public_description or LNURL_DEFAULT_DESCRIPTION,
                'fixed_amount_sat': saved_alias.get('amount_sat'),
                'backend_id': saved_alias.get('backend_id', lightning_backends.LND_ID),
                'discovery_enabled': _alias_payment_page_enabled(saved_alias)
                and not lightning_backends.alias_page_hidden(cfg, saved_alias)}

    return _resolve_legacy_lnurl_alias(user, identifier, cfg)


def _resolve_legacy_lnurl_alias(user: str, identifier: str, cfg: dict[str, Any]) -> dict[str, Any]:
    """Resolve unregistered names through the original map and wildcard modes."""
    explicitly_assigned = cfg.get("public_receiving_backend_id") not in (None, privacy_cleanup.UNASSIGNED) and user in {
        str(cfg.get(field) or "").split("@", 1)[0].strip().lower()
        for field in ("public_bolt12_address", "public_lnurl_address")
    }
    if user in cfg.get('retired_payment_aliases', []) or (not explicitly_assigned and privacy_cleanup.purged_alias(
            cfg, user, CONFIG_DIR / "privacy-alias.key")):
        raise HTTPException(status_code=404, detail=f"LNURL alias not found: {user}")

    alias_entry = LNURL_ALIAS_MAP.get(user)
    if alias_entry is not None:
        description = alias_entry.get("description", LNURL_DEFAULT_DESCRIPTION)
        fixed_amount_sat = alias_entry.get("fixed_amount_sat")
        return {
            "username": user,
            "identifier": identifier,
            "description": description,
            "fixed_amount_sat": fixed_amount_sat,
        }

    standard = cfg.get("public_receiving_backend_id") != privacy_cleanup.UNASSIGNED and identifier in {
        str(cfg.get("public_lnurl_address") or PUBLIC_LNURL_ADDRESS).strip().lower(),
        str(cfg.get("public_bolt12_address") or PUBLIC_BIP353_ADDRESS).strip().lower(),
    }
    wildcard_enabled = _address_privacy(cfg)["lnurl_wildcard"]
    if wildcard_enabled or (standard and "lnurl_wildcard" in (cfg.get("address_privacy") or {})):
        return {
            "username": user,
            "identifier": identifier,
            "description": (f"{LNURL_DEFAULT_DESCRIPTION}: {identifier}"
                            if LNURL_ALIAS_MODE == "open" else LNURL_SHARED_DESCRIPTION),
            "fixed_amount_sat": None,
        }

    raise HTTPException(status_code=404, detail=f"LNURL alias not found: {user}")


def _receiving_lnurl_alias(username: str) -> dict[str, Any]:
    cfg = load_config()
    alias = _resolve_lnurl_alias(username, cfg)
    backend_id = alias.get("backend_id", _public_receiving_backend_id(cfg))
    if not lightning_backends.can_issue_public_invoice(cfg, backend_id):
        raise HTTPException(status_code=404, detail="LNURL is unavailable for this alias")
    return {**alias, "backend_id": backend_id}


def _zap_public_key(value) -> str:
    try:
        pubkey = _normalize_nostr_pubkey(value) if isinstance(value, str) else ""
        if len(pubkey) == 64:
            coincurve.PublicKeyXOnly(bytes.fromhex(pubkey))
            return pubkey
    except ValueError:
        pass
    return ""


def _managed_zap_entry(cfg, username):
    entry = _get_identity_map(cfg).get(username)
    return entry if isinstance(entry, dict) and entry.get("zap_managed") is True else None


def _lnurl_zap_keys(username, cfg):
    managed = _managed_zap_entry(cfg, username)
    if managed is None:
        return _nostr_server_pubkey_hex(), _get_nostr_pubkey_hex_for_name(username)
    if not managed.get("zap_enabled"):
        return "", ""
    _, pubkey = zap_notifications.identity_recipient(_get_identity_map(cfg), NOSTR_NAME_MAP, username)
    recipient = _zap_public_key(pubkey)
    return (_zap_activation_signer() if recipient else ""), recipient


def _lnurl_callback_url(username: str) -> str:
    return f"{get_lnurl_base_url()}/api/lnurl/callback/{username}"


def _classify_qr_value(value: str) -> str:
    normalized = str(value or "").strip().lower()
    if normalized.startswith("lightning:"):
        normalized = normalized.removeprefix("lightning:").lstrip("//")
    normalized = normalized.split("?", 1)[0]

    if normalized.startswith("lno1"):
        return "bolt12_offer"
    if normalized.startswith("lni1"):
        return "bolt12_invoice"
    if normalized.startswith("lnr1"):
        return "bolt12_invoice_request"
    if re.match(r"^ln(?:bc|tb|bcrt|sb)(?:[0-9]+[munp]?)?1", normalized):
        return "bolt11_invoice"
    if normalized.startswith("lnurl1"):
        return "lnurl"
    if HRN_RE.fullmatch(normalized):
        return "payment_address"
    return "unknown"


def _payment_target_discovery(username: str) -> dict[str, Any]:
    user = _normalize_lnurl_username(username)
    cfg = load_config()
    aliases = cfg.get("aliases") or {}
    configured_alias = aliases.get(user)
    lnurl_domain = get_lnurl_base_domain()
    bip353_domain = get_bip353_base_domain()
    if user in aliases:
        # This branch never consults wildcard resolution. Page/lifecycle policy
        # may hide an unavailable address, but an explicit name is never
        # rebound to the wildcard wallet.
        if (not isinstance(configured_alias, dict)
                or not _alias_payment_page_enabled(configured_alias)
                or lightning_backends.alias_page_hidden(cfg, configured_alias)):
            raise HTTPException(status_code=404, detail="Alias not found", headers=_no_store_headers())
        backend_id = configured_alias.get("backend_id", lightning_backends.LND_ID)
        if lnurl_domain:
            identifier = f"{user}@{lnurl_domain}"
        elif bip353_domain:
            identifier = f"{user}@{bip353_domain}"
        else:
            identifier = user
        description = str(
            configured_alias.get("description") or LNURL_DEFAULT_DESCRIPTION
        ).strip()
        fixed_amount_sat = configured_alias.get("amount_sat")
        offer = str(configured_alias.get("last_offer") or "").strip()
    else:
        alias = _resolve_lnurl_alias(user, cfg)
        backend_id = alias.get("backend_id", _public_receiving_backend_id(cfg))
        identifier = alias["identifier"]
        description = alias["description"]
        fixed_amount_sat = alias["fixed_amount_sat"]
        offer = ""

    fixed_amount_msat = (
        int(fixed_amount_sat) * 1000
        if fixed_amount_sat is not None
        else None
    )
    lnurl_min_msat = fixed_amount_msat or LNURL_MIN_SENDABLE_MSAT
    lnurl_max_msat = fixed_amount_msat or LNURL_MAX_SENDABLE_MSAT
    methods: list[dict[str, Any]] = []

    if offer.startswith("lno"):
        methods.append(
            {
                "type": "bolt12_offer",
                "reusable": True,
                "offer": offer,
                "amount": {
                    "fixed_msat": fixed_amount_msat,
                    "min_msat": fixed_amount_msat or 1000,
                    "max_msat": fixed_amount_msat,
                },
                "payer_note": {
                    "supported": True,
                    "max_chars": None,
                },
                "zap": {"supported": False},
            }
        )

    invoice_fallback_enabled = (
        not privacy_mode_enabled() and lightning_backends.can_issue_public_invoice(cfg, backend_id)
    )
    lnurl_base_url = get_lnurl_base_url()
    lnurl_enabled = bool(
        invoice_fallback_enabled
        and lnurl_domain
        and lnurl_base_url.startswith("https://")
    )
    if lnurl_enabled and _managed_zap_entry(cfg, user) is not None:
        signer, nostr_pubkey = _lnurl_zap_keys(user, cfg)
        zap_supported = bool(signer and nostr_pubkey)
    else:
        identity = _get_nostr_identity_for_name(user) if lnurl_enabled else {}
        nostr_pubkey = str(identity.get("nostr_pubkey") or "").strip()
        zap_supported = bool(identity.get("zap_enabled") and nostr_pubkey and _nostr_server_pubkey_hex())
    if lnurl_enabled:
        common_lnurl_capabilities = {
            "amount": {
                "fixed_msat": fixed_amount_msat,
                "min_msat": lnurl_min_msat,
                "max_msat": lnurl_max_msat,
            },
            "comment": {
                "supported": LNURL_COMMENT_ALLOWED > 0,
                "max_chars": max(0, LNURL_COMMENT_ALLOWED),
            },
            "zap": {
                "supported": zap_supported,
                "nostr_pubkey": nostr_pubkey if zap_supported else None,
            },
        }
        methods.append(
            {
                "type": "lightning_address",
                "reusable": True,
                "address": identifier,
                "resolves_to": "lnurl_pay",
                **common_lnurl_capabilities,
            }
        )
        methods.append(
            {
                "type": "lnurl_pay",
                "reusable": True,
                "endpoint": f"{lnurl_base_url}/.well-known/lnurlp/{user}",
                **common_lnurl_capabilities,
            }
        )

    bip353_address = f"{user}@{bip353_domain}" if bip353_domain else None
    if offer.startswith("lno"):
        primary_qr = {"type": "bolt12_offer", "value": offer}
    elif lnurl_enabled:
        primary_qr = {"type": "lightning_address", "value": identifier}
    else:
        primary_qr = None
    fallback_endpoint = (
        f"/api/alias/{user}/bolt11-fallback"
        if isinstance(configured_alias, dict) and invoice_fallback_enabled
        else None
    )
    return {
        "schema": "bolt12-pay/payment-target-discovery",
        "version": 1,
        "identifier": identifier,
        "description": description,
        "addresses": {
            "lightning": identifier if lnurl_enabled else None,
            "bip353": bip353_address if offer.startswith("lno") else None,
        },
        "methods": methods,
        "qr": {
            "primary": primary_qr,
            "bolt11_fallback": {
                "type": "bolt11_invoice",
                "reusable": False,
                "generated_on_demand": True,
                "endpoint": fallback_endpoint,
            }
            if fallback_endpoint
            else None,
        },
    }


def _read_macaroon_hex(path: str) -> str:
    try:
        return Path(path).read_bytes().hex()
    except FileNotFoundError as exc:
        raise HTTPException(status_code=500, detail=f"macaroon file not found: {path}") from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"failed to read macaroon file: {exc}") from exc
def get_lnurl_base_domain(cfg=None):
    cfg = load_config() if cfg is None else cfg
    return (cfg.get("lnurl_base_domain") or "").strip().lower() or LNURL_BASE_DOMAIN


def get_lnurl_base_url(cfg=None):
    cfg = load_config() if cfg is None else cfg
    return (cfg.get("lnurl_base_url") or "").strip().rstrip("/") or LNURL_BASE_URL

async def _amp_receive_available(backend_id):
    if backend_id != lightning_backends.LND_ID:
        return False
    try:
        async with _lnd_access():
            info = await _lnd_getinfo()
            _lnd_node_id(info)
            return amp_invoices.supported(info) and _lnd_network(info) in amp_invoices.CURRENCIES
    except (HTTPException, httpx.HTTPError, OSError, ValueError):
        return False


@_guard_lnd
async def _create_bolt11_invoice(
    *,
    amount_sat: int | None,
    amount_msat: int | None = None,
    memo: str = "",
    expiry: int = 3600,
    description_hash: Optional[str] = None,
    log_history: bool = True,
    method: str = "bolt11",
    counterparty: str = "",
    is_amp: bool = False,
) -> dict[str, Any]:
    info = None
    if is_amp:
        info = await _lnd_getinfo()
        if not amp_invoices.supported(info) or _lnd_network(info) not in amp_invoices.CURRENCIES:
            raise HTTPException(400, detail={"code": "receive.amp_unavailable"})
        _lnd_node_id(info)
        if (amount_msat is not None or description_hash is not None
                or (amount_sat is not None and (type(amount_sat) is not int or not 1 <= amount_sat <= MAX_MONEY))
                or not 1 <= expiry <= amp_invoices.MAX_EXPIRY):
            raise amp_payments.error("amp_invalid", 400)
    macaroon_hex = _read_macaroon_hex(LND_MACAROON_PATH)

    headers = {
        "Grpc-Metadata-macaroon": macaroon_hex,
        "Content-Type": "application/json",
    }

    payload: dict[str, Any] = {"expiry": str(expiry)}
    if amount_msat is None:
        payload["value"] = str(0 if is_amp and amount_sat is None else amount_sat)
    else:
        payload["value_msat"] = str(amount_msat)

    if is_amp:
        payload["is_amp"] = True

    if memo:
        payload["memo"] = memo

    if description_hash:
        payload["description_hash"] = description_hash

    verify = False if LND_REST_INSECURE else LND_TLS_CERT_PATH

    try:
        async with httpx.AsyncClient(timeout=LND_REST_TIMEOUT, verify=verify) as client:
            response = await client.post(
                f"{LND_REST_URL}/v1/invoices",
                headers=headers,
                json=payload,
            )
    except Exception as exc:
        if is_amp:
            raise HTTPException(502, detail={"code": "receive.amp_invalid_response"}) from None
        raise HTTPException(status_code=502, detail=f"LND REST invoice request failed: {exc}") from exc

    try:
        data = response.json()

    except Exception:
        if is_amp:
            raise HTTPException(502, detail={"code": "receive.amp_invalid_response"}) from None
        raise HTTPException(status_code=502, detail="LND REST returned invalid JSON")

    if is_amp and (response.status_code >= 400 or not isinstance(data, dict)):
        raise HTTPException(502, detail={"code": "receive.amp_invalid_response"})

    if response.status_code >= 400:
        raise HTTPException(status_code=502, detail=f"LND REST invoice error: {data}")

    payment_request = data.get("payment_request") or data.get("paymentRequest")
    payment_hash = data.get("r_hash") or data.get("rHash") or ""

    if not payment_request:
        if is_amp:
            raise HTTPException(502, detail={"code": "receive.amp_invalid_response"}) from None
        raise HTTPException(status_code=502, detail=f"LND REST invoice missing payment_request: {data}")

    if is_amp:
        # AddInvoice has already persisted the parent in LND. Do not
        # project it as a payment or send a notification. WP2c imports
        # individual sets from native invoice data, including older parents.
        try:
            expires = amp_invoices.verify_created(
                payment_request, _normalize_payment_hash(payment_hash),
                node_id=_lnd_node_id(info), network=_lnd_network(info),
                amount_sat=amount_sat, memo=memo, expiry=expiry,
            )
        except Exception:
            raise HTTPException(502, detail={"code": "receive.amp_invalid_response"}) from None
        return {"payment_request": payment_request, "payment_hash": payment_hash,
                "expires_at": datetime.fromtimestamp(expires, timezone.utc).isoformat(),
                "raw": data, "is_amp": True}

    if amount_sat == 0 and amount_msat is None:
        from backend.bolt11_signatures import verify_amountless_invoice
        try:
            verify_amountless_invoice(payment_request, _normalize_payment_hash(payment_hash))
        except Exception:
            raise HTTPException(502, "LND returned an invalid amountless invoice") from None

    if log_history:
        _log_tx(
            payment_hash=payment_hash,
            direction="incoming",
            tx_type="invoice",
            amount_sat=amount_sat,
            status="pending",
            memo=memo,
            raw_json=data,
            method=method,
            counterparty=counterparty,
            identifier=counterparty or memo,
        )

    return {
        "payment_request": payment_request,
        "payment_hash": payment_hash,
        "raw": data,
    }

def _normalize_payment_hash(value: Any) -> str:
    raw = str(value or "").strip()

    if not raw:
        return ""

    # Already a 32-byte hash encoded as 64 hex characters.
    if len(raw) == 64:
        try:
            bytes.fromhex(raw)
            return raw.lower()
        except ValueError:
            pass

    # Some LND REST responses encode byte fields as Base64.
    try:
        decoded = base64.b64decode(raw, validate=True)
        if len(decoded) == 32:
            return decoded.hex()
    except Exception:
        pass

    return raw

@_guard_lnd
async def _decode_bolt11_invoice(payment_request: str) -> dict[str, Any]:
    macaroon_hex = _read_macaroon_hex(LND_MACAROON_PATH)

    headers = {
        "Grpc-Metadata-macaroon": macaroon_hex,
    }

    verify = False if LND_REST_INSECURE else LND_TLS_CERT_PATH

    try:
        async with httpx.AsyncClient(
            timeout=LND_REST_TIMEOUT,
            verify=verify,
        ) as client:
            response = await client.get(
                f"{LND_REST_URL}/v1/payreq/{payment_request}",
                headers=headers,
            )
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"LND REST decodepayreq failed: {exc}",
        ) from exc

    try:
        data = response.json()
    except Exception:
        raise HTTPException(
            status_code=502,
            detail="LND REST decodepayreq returned invalid JSON",
        )

    if response.status_code >= 400:
        raise HTTPException(
            status_code=502,
            detail=f"LND REST decodepayreq error: {data}",
        )

    return data

@_guard_lnd
async def _pay_bolt11_invoice(
    *,
    payment_request: str,
    fee_limit_sat: int | None = None,
    method: str = "bolt11",
    counterparty: str = "",
    memo: str = "",
    origin: str = "web",
    amount_sat_override: int | None = None,
) -> dict[str, Any]:
    macaroon_hex = _read_macaroon_hex(LND_MACAROON_PATH)

    headers = {
        "Grpc-Metadata-macaroon": macaroon_hex,
        "Content-Type": "application/json",
    }

    payload: dict[str, Any] = {
        "payment_request": payment_request,
    }

    if fee_limit_sat is not None and fee_limit_sat > 0:
        payload["fee_limit_sat"] = str(fee_limit_sat)

    from bolt11 import decode
    try:
        invoice = decode(payment_request)
        payment_hash = invoice.payment_hash
    except Exception:
        raise PaymentRejected(400, "Invalid BOLT11 invoice") from None
    if amp_payments.is_amp(invoice):
        raise PaymentRejected(400, "AMP is supported only in the direct Wallet Manager payment flow.")
    # Only direct ordinary Wallet Manager invoices may take a user-entered
    # amount. LNURL and NWC retain their own existing integrity/amount paths.
    direct_amountless = False
    if origin == "web" and method == "bolt11":
        fixed_msat = invoice.amount_msat
        if fixed_msat is None:
            if type(amount_sat_override) is not int or not 0 < amount_sat_override <= MAX_MONEY:
                raise PaymentRejected(400, "A positive whole-sat amount is required for an amountless invoice.")
            # Both LND SendRequest and RouterRPC SendPaymentRequest use amt.
            payload["amt"] = str(amount_sat_override)
            direct_amountless = True
        elif (not 0 < int(fixed_msat) <= MAX_MONEY * 1000 or
              (amount_sat_override is not None and amount_sat_override * 1000 != int(fixed_msat))):
            raise PaymentRejected(400, "Invoice amount is invalid or does not match the fixed invoice amount.")
    attempt = {
        "payment_hash": payment_hash, "direction": "outgoing", "tx_type": "invoice",
        "method": method, "counterparty": counterparty, "origin": origin,
        "amount_sat": int(amount_sat_override or int(invoice.amount_msat or 0) // 1000),
        "memo": memo, "identifier": payment_request,
    }

    if origin == "nwc":
        attempt["invoice_amount_msat"] = int(invoice.amount_msat or 0)
    attempt["memo"] = memo or invoice.description or ""
    return await _send_lnd_payment(
        attempt, invoice.payee, headers, payload, legacy=True,
        router_fee_limit=fee_limit_sat or 5000,
        router_timeout_seconds=max(1, min(60, int(LND_REST_TIMEOUT))) if direct_amountless else None,
    )


def _lnd_preimage_matches(preimage, payment_hash):
    try:
        raw = bytes.fromhex(_normalize_payment_hash(preimage))
        return len(raw) == 32 and hashlib.sha256(raw).hexdigest() == payment_hash
    except ValueError:
        return False


def _record_lnd_submission(attempt, *, unique_offer=False, node_id=None, network=None):
    with _db_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if unique_offer:
            previous = conn.execute("""SELECT 1 FROM tx_history WHERE backend_id=? AND direction='outgoing'
                AND method='bolt12' AND status='pending' AND identifier=?""",
                (lightning_backends.LND_ID, attempt["identifier"])).fetchone()
        else:
            previous = conn.execute("""SELECT 1 FROM tx_history WHERE backend_id=? AND direction='outgoing'
                AND status IN ('settled','pending') AND payment_hash=?""",
                (lightning_backends.LND_ID, attempt["payment_hash"])).fetchone()
        if previous:
            raise HTTPException(409, "Payment already submitted. Check Lightning History before retrying.")
        conn.execute("""INSERT INTO tx_history (backend_id, direction, payment_hash, type, method,
            counterparty, origin, amount_sat, status, memo, identifier, created_at, raw_json)
            VALUES (?, 'outgoing', ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?)
            ON CONFLICT(backend_id, direction, payment_hash) DO UPDATE SET
            type=excluded.type, method=excluded.method, counterparty=excluded.counterparty,
            origin=excluded.origin, amount_sat=excluded.amount_sat, status=excluded.status,
            memo=excluded.memo, identifier=excluded.identifier, created_at=excluded.created_at,
            raw_json=excluded.raw_json, fee_sat=NULL, settled_at=NULL""",
            (lightning_backends.LND_ID, attempt["payment_hash"], attempt["tx_type"],
             attempt["method"], attempt["counterparty"], attempt.get("origin", "web"),
             attempt["amount_sat"], attempt["memo"], attempt["identifier"],
             attempt.get("created_at") or str(int(time.time())),
             json.dumps({"lnd_submission": True, "lnd_node_id": node_id, "lnd_network": network})))


def _lnd_payment_status(data):
    status = str(data.get("status") or "").upper()
    return {"2": "SUCCEEDED", "3": "FAILED", "1": "IN_FLIGHT", "4": "INITIATED"}.get(status, status)


def _lnd_payment_response(raw):
    """Decode unary JSON or RouterRPC's newline-delimited JSON."""
    try:
        frames = [json.loads(raw)]
    except ValueError:
        try:
            frames = [json.loads(line) for line in raw.splitlines() if line.strip()]
        except ValueError:
            return {}
    if not frames or any(not isinstance(frame, dict) for frame in frames):
        return {}
    # Preserve any reported payment state when a stream ends in a transport error.
    for frame in reversed(frames):
        data = frame.get("result", frame)
        if isinstance(data, dict) and data.get("status"):
            return data
    return frames[-1]


def _lnd_rpc_error(data):
    error = data.get("error", data)
    if not isinstance(error, dict):
        return "", ""
    return str(error.get("code", "")), str(error.get("message") or "")


def _finish_lnd_submission(payment_hash, status, evidence, *, fee_sat=None, amount_sat=None):
    """Update only the pending outgoing LND row, preserving app metadata."""
    with _db_conn() as conn:
        changed = conn.execute(
            """UPDATE tx_history SET status=?, raw_json=?, fee_sat=COALESCE(?, fee_sat),
               amount_sat=COALESCE(?, amount_sat), settled_at=?
               WHERE backend_id=? AND direction='outgoing' AND payment_hash=? AND status='pending'""",
            (status, json.dumps(evidence), fee_sat, amount_sat,
             str(int(time.time())) if status == "settled" else None,
             lightning_backends.LND_ID, payment_hash),
        ).rowcount

    if changed and status == 'settled':
        # Observe the existing lifecycle result for fiat only; its state update
        # and return value are unchanged, and an enrichment failure is harmless.
        try:
            with _db_conn() as conn:
                row = conn.execute("""SELECT * FROM tx_history WHERE backend_id=?
                    AND direction='outgoing' AND payment_hash=?""",
                    (lightning_backends.LND_ID, payment_hash)).fetchone()
            if row:
                _retain_history_fiat(_decode_history_row(row))
        except sqlite3.Error:
            pass
    return changed


def _lnd_amount_field(data, name):
    try:
        return max(0, int(data[name]))
    except (KeyError, ValueError, TypeError, OverflowError):
        return None


async def _send_lnd_payment(attempt, destination, headers, payload, *, legacy=False, router_fee_limit=5000,
                            router_timeout_seconds=None):
    try:
        info = await _lnd_getinfo()
        node_id = _lnd_node_id(info)
    except (httpx.HTTPError, ValueError, OSError):
        raise HTTPException(502, "Could not verify the LND node before payment.") from None
    if not destination:
        raise PaymentRejected(400, "Payment destination could not be verified.")
    if destination.lower() == node_id:
        raise PaymentRejected(400, "Selbstzahlungen sind nicht erlaubt.")

    payment_hash = attempt["payment_hash"]
    unknown = "LND payment outcome unknown. Check Lightning History before retrying."
    async with httpx.AsyncClient(timeout=LND_REST_TIMEOUT, verify=_lnd_rest_verify_setting()) as client:
        _record_lnd_submission(attempt, node_id=node_id, network=_lnd_network(info))
        try:
            if legacy:
                response = await client.post(f"{LND_REST_URL}/v1/channels/transactions", headers=headers, json=payload)
                data = _lnd_payment_response(response.text)
                # The gateway's exact route-not-found response permits the compatibility endpoint.
                # A payment-specific 404 or an intermediary's generic 404 does not.
                code, message = _lnd_rpc_error(data)
                legacy = not (
                    (response.status_code, code, message) == (404, "5", "Not Found")
                    and not any(data.get(field) for field in ("payment_hash", "status", "payment_error"))
                )
            if not legacy:
                router_payload = {**payload, "fee_limit_sat": str(router_fee_limit)}
                if router_timeout_seconds is not None:
                    router_payload["timeout_seconds"] = router_timeout_seconds
                response = await client.post(
                    f"{LND_REST_URL}/v2/router/send", headers=headers, json=router_payload,
                )
                data = _lnd_payment_response(response.text)
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout) as exc:
            _finish_lnd_submission(payment_hash, "failed", {"lnd_rejection": type(exc).__name__})
            raise PaymentRejected(502, "Could not connect to LND to submit the payment.") from None
        except httpx.HTTPError:
            raise HTTPException(502, unknown) from None

    status = _lnd_payment_status(data)
    returned_hash = _normalize_payment_hash(data.get("payment_hash"))
    code, message = _lnd_rpc_error(data)
    payment_error = str(data.get("payment_error") or data.get("paymentError") or "")
    reason = str(data.get("failure_reason") or data.get("failureReason") or "")
    if reason.lower() in {"0", "none", "failure_reason_none"}:
        reason = ""
    error_text = (payment_error or message).strip().lower()
    if response.is_success and returned_hash == payment_hash and not (payment_error or reason) and (
        status == "SUCCEEDED" or legacy and not status
        and _lnd_preimage_matches(data.get("payment_preimage"), payment_hash)
    ):
        if attempt.get("origin") == "nwc":
            paid = _lnd_amount_field(data, "value_msat")
            if (not _lnd_preimage_matches(data.get("payment_preimage"), payment_hash)
                    or paid is not None and paid != attempt["invoice_amount_msat"]):
                raise HTTPException(502, unknown)
        _finish_lnd_submission(payment_hash, "settled", data,
                               fee_sat=_lnd_amount_field(data, "fee_sat") or 0,
                               amount_sat=_lnd_amount_field(data, "value_sat"))
        return {**data, "status": "SUCCEEDED"} if status else data

    terminal = response.is_success and returned_hash == payment_hash and status == "FAILED"
    self_rejected = error_text in {"self-payments not allowed", "self payments not allowed"}
    already_paid = error_text in {
        "invoice is already paid", "payment is already paid", "payment already paid", "already paid",
    }
    if already_paid and not status and not returned_hash:
        try:
            _, tracked = await asyncio.wait_for(_track_lnd_payment(payment_hash), timeout=5)
            if tracked and _lnd_payment_status(tracked) == "SUCCEEDED":
                _finish_lnd_submission(payment_hash, "settled", tracked,
                                       fee_sat=_lnd_amount_field(tracked, "fee_sat"),
                                       amount_sat=_lnd_amount_field(tracked, "value_sat"))
        except (HTTPException, httpx.HTTPError, ValueError, OSError, TimeoutError):
            pass
        raise HTTPException(400, "Diese Rechnung wurde bereits bezahlt.")

    rejected = not status and not returned_hash and (
        self_rejected or (bool(message) and (response.status_code, code) in {(400, "3"), (401, "16"), (403, "7")})
        or legacy and response.is_success and bool(payment_error)
        and error_text in {"unable to find a path to destination", "no route found", "insufficient balance"}
    )
    if terminal or rejected:
        _finish_lnd_submission(payment_hash, "failed", data)
        if self_rejected:
            raise PaymentRejected(400, "Selbstzahlungen sind nicht erlaubt.")
        detail = await _explain_payment_failure(reason or payment_error or message, attempt["amount_sat"])
        raise PaymentRejected(400 if terminal or response.is_success else response.status_code,
                            detail or reason or payment_error or message or "LND payment failed.")
    raise HTTPException(409 if response.is_success else 502, unknown)


@_guard_lnd
async def _pay_keysend(
    *,
    node_id: str,
    amount_sat: int,
    message: str = "",
    fee_limit_sat: int = 5000,
    origin: str = "web",
) -> dict[str, Any]:
    node_id = node_id.strip().lower()

    if not re.fullmatch(r"0[23][0-9a-f]{64}", node_id):
        raise HTTPException(
            status_code=400,
            detail="Invalid Lightning node public key.",
        )

    preimage = secrets.token_bytes(32)
    payment_hash = hashlib.sha256(preimage).digest()

    macaroon_hex = _read_macaroon_hex(LND_MACAROON_PATH)

    headers = {
        "Grpc-Metadata-macaroon": macaroon_hex,
        "Content-Type": "application/json",
    }

    custom_records = {
        "5482373484": base64.b64encode(preimage).decode("ascii"),
    }

    if message:
        custom_records[KEYSEND_MESSAGE_RECORD] = base64.b64encode(
            message.encode("utf-8"),
        ).decode("ascii")

    payload = {
        "dest": base64.b64encode(bytes.fromhex(node_id)).decode("ascii"),
        "amt": str(amount_sat),
        "payment_hash": base64.b64encode(payment_hash).decode("ascii"),
        "fee_limit_sat": str(fee_limit_sat),
        "timeout_seconds": 60,
        "dest_custom_records": custom_records,
    }

    attempt = {"payment_hash": payment_hash.hex(), "direction": "outgoing", "tx_type": "payment",
               "method": "keysend", "counterparty": node_id, "origin": origin,
               "amount_sat": amount_sat, "memo": message, "identifier": node_id}
    return await _send_lnd_payment(attempt, node_id, headers, payload, router_fee_limit=fee_limit_sat)

async def _resolve_lnurl_invoice(
    *,
    target: str,
    amount_sat: int,
    payer_note: Optional[str] = None,
) -> dict[str, Any]:
    lnurlp_url = _lightning_address_to_lnurlp_url(target)
    meta = await _fetch_lnurl_metadata_from_url(lnurlp_url)

    callback = meta.get("callback")
    min_sendable = int(meta.get("minSendable") or 0)
    max_sendable = int(meta.get("maxSendable") or 0)
    comment_allowed = int(meta.get("commentAllowed") or 0)

    if not callback:
        raise HTTPException(status_code=502, detail="LNURL metadata missing callback")

    amount_msat = amount_sat * 1000

    if min_sendable and amount_msat < min_sendable:
        raise HTTPException(
            status_code=400,
            detail=f"Amount too low for LNURL target. Minimum is {min_sendable // 1000} sats.",
        )

    if max_sendable and amount_msat > max_sendable:
        raise HTTPException(
            status_code=400,
            detail=f"Amount too high for LNURL target. Maximum is {max_sendable // 1000} sats.",
        )

    params = {"amount": str(amount_msat)}
    if payer_note and comment_allowed > 0:
        params["comment"] = payer_note[:comment_allowed]

    invoice_resp = await lnurl_egress.get(callback, timeout=REQUEST_TIMEOUT, params=params)

    invoice_data = lnurl_pay.callback_invoice_response(invoice_resp)

    payment_request = invoice_data.get("pr")
    if not payment_request:
        lnurl_pay.reject('invalid')

    return {
        "lnurlp_url": lnurlp_url,
        "callback": callback,
        "payment_request": payment_request,
        "metadata": meta,
        "invoice_data": invoice_data,
    }


def _decode_lnurl_bech32(lnurl: str) -> str:
    lnurl = lnurl.strip().lower()
    hrp, data = bech32.bech32_decode(lnurl)
    if hrp != "lnurl" or data is None:
        raise HTTPException(status_code=400, detail="Ungültiger LNURL-String.")

    decoded = bech32.convertbits(data, 5, 8, False)
    if decoded is None:
        raise HTTPException(status_code=400, detail="LNURL konnte nicht dekodiert werden.")

    try:
        return bytes(decoded).decode("utf-8")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"LNURL URL decode failed: {exc}") from exc
def _extract_lnurl_metadata_info(metadata_raw: Any) -> dict[str, Any]:
    text_plain = ""
    image_data_url = ""
    entries: list[Any] = []

    if isinstance(metadata_raw, str):
        try:
            entries = json.loads(metadata_raw)
        except Exception:
            entries = []
    elif isinstance(metadata_raw, list):
        entries = metadata_raw

    for item in entries:
        if not isinstance(item, list) or len(item) != 2:
            continue
        k, v = item[0], item[1]
        if k == "text/plain" and isinstance(v, str):
            text_plain = v
        elif isinstance(k, str) and k.startswith("image/") and isinstance(v, str):
            if ";base64" in k:
                mime = k.split(";")[0]
                image_data_url = f"data:{mime};base64,{v}"
            else:
                image_data_url = f"data:{k},{v}"

    return {
        "text_plain": text_plain,
        "image_data_url": image_data_url,
        "raw": metadata_raw,
    }


def _parse_lnurl_metadata_response(response: httpx.Response) -> dict[str, Any]:
    # Never expose full URLs, tokens or HTML in errors for payment endpoints.
    try:
        host = urlparse(str(response.url)).hostname or 'LNURL service'
    except RuntimeError:
        host = 'LNURL service'
    try:
        data = response.json()
    except ValueError:
        body = response.text[:12000].lower()
        if 'cloudflare' in body and '1033' in body:
            raise HTTPException(503, f'LNURL unavailable at {host}: Cloudflare Tunnel error 1033. '
                                'Start the cloudflared tunnel and try again.') from None
        raise HTTPException(502, f'LNURL metadata at {host} returned HTTP {response.status_code} '
                            'without JSON. Check the public URL, tunnel or access/login page.') from None
    if response.status_code >= 400:
        raise HTTPException(502, f'LNURL metadata at {host} returned HTTP {response.status_code}.')
    if not isinstance(data, dict):
        raise HTTPException(502, f'LNURL metadata at {host} must be a JSON object.')
    if str(data.get('status') or '').upper() == 'ERROR':
        raise HTTPException(400, 'LNURL service rejected the metadata request.')
    return data


async def _fetch_lnurl_metadata_from_url(url: str) -> dict[str, Any]:
    resp = await lnurl_egress.get(url, timeout=REQUEST_TIMEOUT)
    return _parse_lnurl_metadata_response(resp)


def _lightning_address_to_lnurlp_url(target: str) -> str:
    target = target.strip()
    if "@" not in target:
        raise HTTPException(status_code=400, detail="Invalid lightning address")

    username, domain = target.split("@", 1)
    username = username.strip()
    domain = domain.strip()

    if not username or not domain or any(c in domain for c in '/?#@\\%'):
        raise HTTPException(status_code=400, detail="Invalid lightning address")

    return str(lnurl_egress.checked_url(f"https://{domain}/.well-known/lnurlp/{quote(username, safe='')}"))

async def _resolve_lnurl_bech32_invoice(
    *,
    lnurl: str,
    amount_sat: int,
    comment: Optional[str] = None,
) -> dict[str, Any]:
    url = _decode_lnurl_bech32(lnurl)

    meta = await _fetch_lnurl_metadata_from_url(url)

    callback = meta.get("callback")
    min_sendable = int(meta.get("minSendable") or 0)
    max_sendable = int(meta.get("maxSendable") or 0)
    comment_allowed = int(meta.get("commentAllowed") or 0)

    if not callback:
        raise HTTPException(status_code=502, detail="LNURL metadata missing callback")

    amount_msat = amount_sat * 1000

    if min_sendable and amount_msat < min_sendable:
        raise HTTPException(
            status_code=400,
            detail=f"Amount too low for LNURL target. Minimum is {min_sendable // 1000} sats.",
        )

    if max_sendable and amount_msat > max_sendable:
        raise HTTPException(
            status_code=400,
            detail=f"Amount too high for LNURL target. Maximum is {max_sendable // 1000} sats.",
        )

    params = {"amount": str(amount_msat)}
    if comment and comment_allowed > 0:
        params["comment"] = comment[:comment_allowed]

    invoice_resp = await lnurl_egress.get(callback, timeout=REQUEST_TIMEOUT, params=params)

    invoice_data = lnurl_pay.callback_invoice_response(invoice_resp)

    payment_request = invoice_data.get("pr")
    if not payment_request:
        lnurl_pay.reject('invalid')

    return {
        "lnurl_url": url,
        "callback": callback,
        "payment_request": payment_request,
        "metadata": meta,
        "invoice_data": invoice_data,
    }

def get_bip353_base_domain(cfg=None):
    cfg = load_config() if cfg is None else cfg

    return backend_config.bip353_base_domain(cfg)


def _build_lnurl_info_for_address(address: str) -> dict[str, str]:
    normalized = (address or "").strip().lower()
    if not HRN_RE.match(normalized):
        raise HTTPException(status_code=400, detail="Invalid lightning address")

    username, domain = normalized.split("@", 1)
    lnurlp_url = f"https://{domain}/.well-known/lnurlp/{username}"
    lnurl = _encode_lnurl(lnurlp_url)

    return {
        "lightning_address": normalized,
        "lnurlp_url": lnurlp_url,
        "lnurl": lnurl,
    }

def _normalize_alias_name(name: str) -> str:
    alias = name.strip().lower()
    if not LNURL_USERNAME_RE.fullmatch(alias):
        raise HTTPException(status_code=400, detail="Invalid alias name")
    return alias


def _alias_address(name: str) -> str:
    return f"{name}@{get_lnurl_base_domain()}"


def _alias_dns_name(name: str, cfg=None) -> str:
    cf = get_cloudflare_config() if cfg is None else (cfg.get("cloudflare") or {})
    # A receiving subdomain belongs in the TXT name even when Cloudflare
    # manages its parent zone (for example alice@phoenixd-test.example.com).
    domain = get_bip353_base_domain(cfg) or get_lnurl_base_domain(cfg) or str(cf.get("zone_name", "")).strip()
    return f"{name}.user._bitcoin-payment.{domain}"


def _bip353_setup_address_domain(payload: dict[str, Any]) -> tuple[str, str]:
    address = str(payload.get('public_bolt12_address') or '').strip().lower()
    if not HRN_RE.fullmatch(address):
        raise HTTPException(400, 'A valid public BOLT12 address is required')
    username, address_domain = address.split('@', 1)
    username = _normalize_alias_name(username)
    # Older clients send only the address. Preserve that API while making the
    # shared domain explicit for the new Setup and every BIP353 alias.
    domain = str(payload.get('bip353_base_domain', address_domain) or '').strip().lower().rstrip('.')
    domain = setup_config.domain_name(domain)
    address_domain = setup_config.domain_name(address_domain)
    if domain != address_domain:
        raise HTTPException(400, 'The public BOLT12 address must use the BIP353 domain')
    return f'{username}@{domain}', domain


def _public_bip353_dns_name(address: str, zone_name: str) -> str:
    normalized_address = address.strip().lower()
    if not HRN_RE.fullmatch(normalized_address):
        raise HTTPException(status_code=400, detail="Invalid public BOLT12 address")

    username, domain = normalized_address.split("@", 1)
    try:
        username = _normalize_alias_name(username)
    except HTTPException as exc:
        raise HTTPException(status_code=400, detail="Invalid BIP353 username") from exc

    normalized_zone = zone_name.strip().lower().rstrip(".")
    if not normalized_zone:
        raise HTTPException(status_code=400, detail="Cloudflare zone name is required")

    if domain != normalized_zone and not domain.endswith(f".{normalized_zone}"):
        raise HTTPException(
            status_code=400,
            detail="Public BOLT12 address must use the configured Cloudflare zone",
        )

    return f"{username}.user._bitcoin-payment.{domain}"


def _address_username(value: Any) -> str:
    normalized = str(value or "").strip().lower()
    if not HRN_RE.fullmatch(normalized):
        return ""
    return normalized.split("@", 1)[0]


def _assert_bip353_name_available(cfg: dict[str, Any], name: str) -> None:
    if name == _address_username(cfg.get("public_bolt12_address") or PUBLIC_BIP353_ADDRESS):
        raise HTTPException(409, detail={"code": "receive.alias_conflict"})
    if get_history_bip353_by_alias(name):
        raise HTTPException(409, detail={"code": "receive.alias_conflict"})

    for publication in cfg.get("bip353_publications", []) or []:
        dns_name = str(publication.get("dns_name") or "").strip().lower()
        if dns_name.startswith(name + ".user._bitcoin-payment."):
            raise HTTPException(409, detail={"code": "receive.alias_conflict"})


def _assert_alias_name_available(cfg: dict[str, Any], name: str) -> None:
    """Keep a new local address from shadowing an existing receiving name."""
    if name in (cfg.get("aliases") or {}) or name in LNURL_ALIAS_MAP:
        raise HTTPException(409, detail={"code": "receive.alias_conflict"})
    if name == _address_username(cfg.get("public_lnurl_address") or PUBLIC_LNURL_ADDRESS):
        raise HTTPException(409, detail={"code": "receive.alias_conflict"})
    _assert_bip353_name_available(cfg, name)


def _lnurl_registration_configured(cfg=None) -> bool:
    domain = get_lnurl_base_domain(cfg)
    try:
        base_url = urlparse(get_lnurl_base_url(cfg))
        return bool(
            _valid_lnurl_hostname(domain) and base_url.scheme == "https"
            and _valid_lnurl_hostname(base_url.hostname or "")
            and (base_url.port is None or base_url.port > 0)
            and base_url.username is None and base_url.password is None
            and not base_url.query and not base_url.fragment
        )
    except ValueError:
        return False


def _valid_lnurl_hostname(domain: str) -> bool:
    return "." in domain and len(domain) <= 253 and all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in domain.split(".")
    )


def _alias_is_combined(alias: dict[str, Any]) -> bool:
    # Older installations may store the offer without a published flag.
    return bool(alias.get("published") or alias.get("last_offer"))


def _build_alias_response(name: str, alias_data: dict[str, Any], cfg=None) -> dict[str, Any]:
    combined = _alias_is_combined(alias_data)
    cfg = load_config() if cfg is None else cfg
    expected_dns_name = _alias_dns_name(name, cfg) if combined else None
    bip353_domain = get_bip353_base_domain(cfg) or get_lnurl_base_domain(cfg)
    backend_id = alias_data.get('backend_id', lightning_backends.LND_ID)
    offer = alias_data.get("last_offer")
    txt = build_bip353_txt_value(offer) if isinstance(offer, str) and offer.startswith("lno1") else None
    # published is a historical local preparation flag, not proof of DNS.
    # A recorded successful Cloudflare publication is evidence only for the
    # same name/content and currently selected zone. Public verification is separate.
    zone_id = (cfg.get("cloudflare") or {}).get("zone_id")
    provider_evidence = bool(txt and expected_dns_name and cfg.get("dns_mode") == "cloudflare"
        and zone_id and alias_data.get("dns_zone_id") == zone_id
        and alias_data.get("dns_name") == expected_dns_name
        and _normalize_dns_txt_record(str(alias_data.get("dns_content") or "")) == _normalize_dns_txt_record(txt))
    proof = backend_config.alias_dns_check(cfg, name)
    if proof and (not txt or not expected_dns_name
                  or proof["dns_name"] != expected_dns_name.lower().rstrip(".")
                  or proof["offer_sha256"] != hashlib.sha256(offer.encode()).hexdigest()):
        proof = None
    # A later explicit public check can disprove earlier provider evidence.
    # Preserve the provider metadata, but never call a failed public check green.
    public_verification = _public_alias_dns_check_view(proof)
    confirmed = (proof.get("status") == "present" and bool(proof.get("last_verified_at"))) if proof else provider_evidence
    lnurl_address = _alias_address(name) if get_lnurl_base_domain() and not privacy_mode_enabled() else None
    return {
        "backend_id": backend_id,
        "kind": "combined" if combined else "lnurl",
        "lnurl_available": bool(lnurl_address and lightning_backends.can_issue_public_invoice(
            load_config() if cfg is None else cfg, backend_id
        )),
        "name": name,
        "address": _alias_address(name),
        # Retain the legacy Lightning Address field for API clients, while the
        # manager explicitly distinguishes DNS/BIP353 from the HTTPS fallback.
        "bip353_address": f"{name}@{bip353_domain}" if combined and bip353_domain else None,
        "lnurl_address": lnurl_address,
        "description": alias_data.get("description", "Lightning payment"),
        "amount_sat": alias_data.get("amount_sat"),
        "dns_name": alias_data.get("dns_name"),
        "expected_dns_name": expected_dns_name,
        "dns_needs_republish": bool(alias_data.get("published") and
                                    alias_data.get("dns_name") != expected_dns_name),
        "dns_content": alias_data.get("dns_content"),
        "dns_txt_name": expected_dns_name if txt and bip353_domain else None,
        "dns_txt_content": txt,
        "publication_state": "published" if txt and confirmed else "prepared" if txt else "none",
        "public_dns_verification": public_verification,
        "dns_mode": cfg.get("dns_mode", "none"),
        "published": bool(alias_data.get("published", False)),
        "last_offer": alias_data.get("last_offer"),
        "listed": _alias_payment_page_enabled(alias_data),
        "payment_page_enabled": _alias_payment_page_enabled(alias_data),
    }


def _available_receiving_backends(cfg: dict[str, Any]) -> list[dict[str, str]]:
    result = []
    if _lnd_is_enabled(cfg):
        result.append({"id": lightning_backends.LND_ID, "name": "LND"})
    phoenix = lightning_backends.connected_phoenixd(cfg)
    if phoenix and lightning_backends.can_issue_public_invoice(cfg, phoenix.get("id")):
        result.append({"id": phoenix["id"], "name": "Phoenixd"})
    return result


def _cloudflare_publication_available(cfg: dict[str, Any], address: str) -> bool:
    if cfg.get("dns_mode") != "cloudflare":
        return False
    try:
        cf = _require_cloudflare_config(_saved_cloudflare_config(cfg))
        _public_bip353_dns_name(address, cf["zone_name"])
    except HTTPException:
        return False
    return True


def _receiving_bip353_aliases(
    cfg: dict[str, Any], backend_id: str, standard_address: str = "",
) -> list[dict[str, str]]:
    """Return address/offer pairs with exactly one saved owner."""
    standard = str(standard_address or "").strip().lower()
    targets: dict[str, dict[str, str]] = {}

    def add(name: str, address: str, offer: str) -> None:
        normalized = str(address or "").strip().lower()
        if (
            not HRN_RE.fullmatch(normalized)
            or normalized == standard
            or not str(offer or "").startswith("lno1")
        ):
            return
        targets.setdefault(normalized, {})[offer] = name

    for name, alias in sorted((cfg.get("aliases") or {}).items()):
        if not isinstance(alias, dict) or not alias.get("published"):
            continue
        response = _build_alias_response(name, alias)
        if response["dns_name"] and not response["dns_needs_republish"]:
            add(name, response["bip353_address"], alias.get("last_offer"))

    for publication in list_all_history_bip353():
        address = str(publication.get("address") or "").strip().lower()
        if publication.get("dns_name") == address.replace("@", ".user._bitcoin-payment.", 1):
            add(publication.get("alias"), address, publication.get("offer"))

    result = []
    for address, offers in targets.items():
        if len(offers) != 1:
            continue
        offer, name = next(iter(offers.items()))
        if _offer_backend_candidates(offer, cfg) == {backend_id}:
            result.append({"name": name, "address": address, "offer": offer, "backend_id": backend_id})
    return result

def _create_offer_internal(payload: OfferRequest) -> OfferResponse:
    cert = Path(LNDK_CERT_PATH)
    if not os.access(cert, os.R_OK) or not cert.is_file():
        raise HTTPException(503, detail={"code": LNDK_OFFER_CERT_ERROR})

    args = _base_command() + ["create-offer", "--description", payload.description]

    if payload.amount is not None:
        args += ["--amount", str(payload.amount * 1000)]
    if payload.issuer:
        args += ["--issuer", payload.issuer]
    if payload.expiry is not None:
        args += ["--expiry", str(payload.expiry)]
    if payload.quantity is not None:
        args += ["--quantity", str(payload.quantity)]

    raw_output = _run_command_retry(args)
    offer = _extract_offer(raw_output)
    return OfferResponse(offer=offer, raw_output=raw_output)


def _public_receiving_backend_id(cfg):
    saved = cfg.get('public_receiving_backend_id')
    if saved:
        return saved
    settings = lightning_backends.state(cfg)
    if settings.get("lifecycle_version") and settings["lnd"]["removed"]:
        return settings["active"]
    # A configured LND installation retains its existing receiving wallet.
    if LND_REST_URL or not lightning_backends.lnd_enabled(cfg):
        return lightning_backends.LND_ID
    return lightning_backends.state(cfg).get('active', lightning_backends.LND_ID)


async def _create_bound_offer(payload, backend_id, cfg=None):
    instance = lightning_backends.bound(load_config() if cfg is None else cfg, backend_id)
    if instance is None:
        async with _lnd_access():
            response = await asyncio.to_thread(_create_offer_internal, payload)
            with _db_conn() as conn:
                conn.execute('INSERT OR IGNORE INTO backend_objects VALUES (?, ?, ?)',
                             ('offer', response.offer, lightning_backends.LND_ID))
            return response
    if payload.issuer or payload.expiry or payload.quantity is not None:
        raise HTTPException(400, 'Phoenixd offers do not support issuer, expiry or quantity options')
    if len(payload.description) > 128:
        raise HTTPException(400, 'Phoenixd descriptions are limited to 128 characters')
    client, _ = await lightning_backends.checked_client(instance)
    offer = await client.create_offer(payload.amount, payload.description)
    if not isinstance(offer, str) or not offer.startswith('lno1'):
        raise HTTPException(502, 'Invalid Phoenixd offer response')
    lightning_backends.bound(load_config(), backend_id)
    with _db_conn() as conn:
        conn.execute('INSERT OR IGNORE INTO backend_objects VALUES (?, ?, ?)', ('offer', offer, instance['id']))
    return OfferResponse(offer=offer, raw_output=json.dumps({'offer': offer, 'backend_id': instance['id']}))


async def _create_bound_invoice(backend_id, **kwargs):
    instance = lightning_backends.bound(load_config(), backend_id)
    if instance is None:
        return await _create_bolt11_invoice(**kwargs)
    return await _phoenix_backend(instance).create(
        kwargs['amount_sat'], kwargs.get('memo', ''), kwargs.get('expiry', 3600),
        description_hash=kwargs.get('description_hash'), method=kwargs.get('method', 'bolt11'),
        counterparty=kwargs.get('counterparty', ''),
    )

def qr_data(data: str) -> str:
    qr = qrcode.make(data)
    buffer = BytesIO()
    qr.save(buffer, format="PNG")
    encoded = base64.b64encode(buffer.getvalue()).decode()
    return f"data:image/png;base64,{encoded}"


def _serialize_offer_publication(handler):
    @wraps(handler)
    async def locked(*args, **kwargs):
        async with lightning_backends.CONFIG_LOCK:
            return await handler(*args, **kwargs)

    return locked

def _require_cloudflare_config(
    cloudflare_config: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    cf = cloudflare_config if cloudflare_config is not None else get_cloudflare_config()

    token = str(cf.get("api_token", "")).strip()
    zone_id = str(cf.get("zone_id", "")).strip()
    zone_name = str(cf.get("zone_name", "")).strip().lower().rstrip(".")
    enabled = bool(cf.get("enabled"))

    if not enabled:
        raise HTTPException(
            status_code=400,
            detail="Cloudflare integration is not enabled in app config",
        )

    if not token or not zone_id or not zone_name:
        raise HTTPException(
            status_code=500,
            detail="Cloudflare config missing: api_token, zone_id or zone_name",
        )

    return {
        "enabled": True,
        "api_token": token,
        "zone_id": zone_id,
        "zone_name": zone_name,
    }


async def _cloudflare_lookup_txt_records(
    *,
    name: str,
    cloudflare_config: Optional[dict[str, Any]] = None,
) -> list[dict[str, Any]]:
    cf = _require_cloudflare_config(cloudflare_config)
    headers = {
        "Authorization": f"Bearer {cf['api_token']}",
        "Content-Type": "application/json",
    }

    records = []
    async with httpx.AsyncClient(timeout=20) as client:
        page = 1
        while True:
            response = await client.get(
                f"https://api.cloudflare.com/client/v4/zones/{cf['zone_id']}/dns_records",
                headers=headers, params={"type":"TXT", "name":name, "page":page, "per_page":100},
            )
            if response.status_code >= 400:
                raise HTTPException(502, f"Cloudflare HTTP {response.status_code}")
            try:
                data = response.json()
                if not isinstance(data,dict) or not isinstance(data.get('result_info') or {},dict):
                    raise ValueError('Invalid lookup')
                result = data['result']
                total_pages = int((data.get('result_info') or {}).get('total_pages', 1))
                if (response.status_code >= 400 or data.get('success') is not True
                        or not isinstance(result,list) or not all(isinstance(r,dict) for r in result)
                        or not 0 <= total_pages <= 100):
                    raise ValueError('Invalid lookup')
            except (ValueError,TypeError,KeyError):
                raise HTTPException(502, 'Cloudflare returned invalid lookup response') from None
            records.extend(result)
            if page >= total_pages:
                return records
            page += 1


async def _cloudflare_upsert_txt_record(
    *,
    name: str,
    content: str,
    cloudflare_config: Optional[dict[str, Any]] = None,
    existing_records: Optional[list[dict[str, Any]]] = None,
) -> dict[str, Any]:
    cf = _require_cloudflare_config(cloudflare_config)
    headers = {
        "Authorization": f"Bearer {cf['api_token']}",
        "Content-Type": "application/json",
    }
    # An unqualified create may be idempotent, but must never overwrite
    # another publication. Updates require a caller-reviewed snapshot.
    marker = ".user._bitcoin-payment."
    username, sep, domain = name.partition(marker)
    if (not sep or _public_bip353_dns_name(f"{username}@{domain}", cf["zone_name"]) != name
            or not re.fullmatch(r"[A-Za-z0-9_-]+", cf["zone_id"])):
        raise HTTPException(400, "Invalid Cloudflare publication scope")

    def snapshot(records):
        if not records:
            return ()
        if len(records) != 1:
            raise HTTPException(409, "Multiple TXT records; DNS publication unchanged")
        record = records[0]
        record_id = str(record.get("id") or "")
        old_content = str(record.get("content") or "")
        old_offer = _extract_offer_from_txt_record(old_content)
        if (not re.fullmatch(r"[A-Za-z0-9_-]+", record_id)
                or not _is_standard_offer_txt(record, name, old_offer)):
            raise HTTPException(409, "Existing TXT record is not an unambiguous BIP353 publication")
        return (record_id, _normalize_dns_txt_record(old_content), record.get("ttl"))

    existing = await _cloudflare_lookup_txt_records(name=name, cloudflare_config=cf)
    current = snapshot(existing)
    if existing_records is not None and current != snapshot(existing_records):
        raise HTTPException(409, "DNS records changed; review the publication again")
    if existing_records is None and existing:
        if current[1] == _normalize_dns_txt_record(content):
            return existing[0]
        raise HTTPException(409, "Existing DNS publication differs; no record overwritten")

    payload = {
        "type": "TXT",
        "name": name,
        "content": content,
        "ttl": 1,
    }

    async with httpx.AsyncClient(timeout=20) as client:
        if existing:
            record_id = existing[0]["id"]
            response = await client.put(
                f"https://api.cloudflare.com/client/v4/zones/{cf['zone_id']}/dns_records/{record_id}",
                headers=headers,
                json=payload,
            )
        else:
            response = await client.post(
                f"https://api.cloudflare.com/client/v4/zones/{cf['zone_id']}/dns_records",
                headers=headers,
                json=payload,
            )

    try:
        data = response.json()
    except Exception:
        raise HTTPException(status_code=502, detail="Cloudflare returned invalid response")

    if response.status_code >= 400 or not isinstance(data, dict) or data.get("success") is not True:
        raise HTTPException(status_code=502, detail="Cloudflare DNS publication failed")

    return data.get("result", {})


async def _lookup_receiving_txt(name, cloudflare):
    try:
        return await _cloudflare_lookup_txt_records(name=name, cloudflare_config=cloudflare)
    except (HTTPException, httpx.HTTPError):
        raise HTTPException(502, detail={"code": "receive.dns_publication_failed"}) from None


async def _publish_receiving_txt(name, offer, cloudflare, records):
    try:
        await _cloudflare_upsert_txt_record(
            name=name, content=build_bip353_txt_value(offer),
            cloudflare_config=cloudflare, existing_records=records,
        )
    except (HTTPException, httpx.HTTPError, ValueError):
        raise HTTPException(502, detail={"code": "receive.dns_publication_failed"}) from None


async def _cloudflare_delete_txt_record(
    *,
    name: str,
    cloudflare_config: Optional[dict[str, Any]] = None,
    expected_offers: set[str] | None = None,
    recheck: bool = False,
) -> dict[str, Any]:
    if recheck and expected_offers is None:
        raise ValueError('Scoped recheck requires expected offers')
    cf = _require_cloudflare_config(cloudflare_config)
    headers = {
        "Authorization": f"Bearer {cf['api_token']}",
        "Content-Type": "application/json",
    }
    existing = await _cloudflare_lookup_txt_records(
        name=name,
        cloudflare_config=cf,
    )
    deleted_ids = []
    retained_bolt12 = False
    expected_contents = (
        {_normalize_dns_txt_record(build_bip353_txt_value(offer)) for offer in expected_offers}
        if expected_offers is not None else None
    )

    async with httpx.AsyncClient(timeout=20) as client:
        for record in existing:
            if expected_contents is not None:
                if (str(record.get("name", "")).rstrip(".").lower() != name.rstrip(".").lower()
                    or str(record.get("type", "")).upper() != "TXT"):
                    continue
                content = str(record.get("content", ""))
                if _normalize_dns_txt_record(content) not in expected_contents:
                    retained_bolt12 |= bool(_extract_offer_from_txt_record(content))
                    continue
            record_id = record.get("id")
            if not isinstance(record_id,str) or not re.fullmatch(r'[A-Za-z0-9_-]+',record_id):
                if expected_contents is not None:
                    raise HTTPException(502, 'Cloudflare returned an invalid record ID')
                continue
            if recheck:
                response = await client.get(
                    f"https://api.cloudflare.com/client/v4/zones/{cf['zone_id']}/dns_records/{record_id}", headers=headers)
                # A previous attempt (or another administrator) may have removed it.
                if response.status_code == 404:
                    continue
                if response.status_code >= 400:
                    raise HTTPException(502, f"Cloudflare HTTP {response.status_code}")
                try:
                    data = response.json()
                    latest = data['result']
                    if response.status_code >= 400 or data.get('success') is not True or not isinstance(latest,dict):
                        raise ValueError('Invalid record')
                except (ValueError,TypeError,KeyError):
                    raise HTTPException(502, 'Cloudflare returned invalid record response') from None
                if (latest.get('id') != record_id or latest.get('type') != 'TXT'
                    or str(latest.get('name','')).lower().rstrip('.') != name.lower().rstrip('.')
                    or _normalize_dns_txt_record(str(latest.get('content',''))) not in expected_contents):
                    retained_bolt12 = True
                    continue

            response = await client.delete(
                f"https://api.cloudflare.com/client/v4/zones/{cf['zone_id']}/dns_records/{record_id}",
                headers=headers,
            )

            if response.status_code == 404 and recheck:
                continue
            if recheck and response.status_code >= 400:
                raise HTTPException(502, f"Cloudflare HTTP {response.status_code}")

            try:
                data = response.json()
            except Exception:
                raise HTTPException(status_code=502, detail="Cloudflare returned invalid delete response")

            if response.status_code >= 400 or not isinstance(data,dict) or data.get("success") is not True:
                raise HTTPException(status_code=502, detail=f"Cloudflare delete error: {data}")

            deleted_ids.append(record_id)

    return {
        "ok": True,
        "name": name,
        "deleted_record_ids": deleted_ids,
        **({"retained_bolt12": retained_bolt12} if expected_offers is not None else {}),
    }


def _saved_cloudflare_config(cfg: dict[str, Any]) -> dict[str, Any]:
    cloudflare = cfg.get("cloudflare", {}) or {}
    dns_mode = str(cfg.get("dns_mode", "none")).strip().lower()
    return {
        "enabled": bool(cloudflare.get("enabled")) or dns_mode == "cloudflare",
        "zone_name": str(cloudflare.get("zone_name", "")).strip().lower().rstrip("."),
        "zone_id": str(cloudflare.get("zone_id", "")).strip(),
        "api_token": str(cloudflare.get("api_token", "")).strip(),
    }


def _remember_public_bip353(cfg, name, offer, backend_id, cf):
    """Retain exact publication evidence, including previous default addresses."""
    item = {'dns_name':name, 'offer':offer, 'backend_id':backend_id, 'zone_id':cf['zone_id']}
    publications = cfg.setdefault('bip353_publications', [])
    if item in publications:
        publications.remove(item)
    publications.append(item)


def _last_public_bip353_publication(cfg, name, cf):
    return next((item for item in reversed(cfg.get("bip353_publications") or [])
                 if item.get("dns_name") == name and item.get("zone_id") == cf["zone_id"]), None)


def _public_bip353_backend_id(cfg, name, cf):
    item = _last_public_bip353_publication(cfg, name, cf)
    if not item and cfg.get("bip353_publications"):
        item = cfg["bip353_publications"][-1]
    if item:
        backend_id = _known_offer_backend_id(item.get("offer"), cfg)
        if backend_id and backend_id == item.get("backend_id"):
            return backend_id
        raise HTTPException(409, "The original BIP353 receiving wallet cannot be verified.")
    if len(_available_receiving_backends(cfg)) > 1:
        raise HTTPException(409, "Select the standard BIP353 receiving wallet explicitly.")
    return _public_receiving_backend_id(cfg)


def _offer_from_cloudflare_records(records: list[dict[str, Any]]) -> Optional[str]:
    return next(
        (
            offer
            for record in records
            if (offer := _extract_offer_from_txt_record(str(record.get("content", ""))))
        ),
        None,
    )


def _is_standard_offer_txt(record, name, offer):
    content = _normalize_dns_txt_record(str(record.get("content") or ""))
    return (
        str(offer or "").startswith("lno1")
        and str(record.get("name") or "").lower().rstrip(".") == name
        and record.get("type") == "TXT"
        and (content == offer or content[:8].lower() == "bitcoin:"
             and content[8:] in (offer, "?lno=" + offer))
    )


async def _load_standard_txt(name, cf):
    try:
        records = await _cloudflare_lookup_txt_records(name=name, cloudflare_config=cf)
    except (HTTPException, httpx.HTTPError):
        raise HTTPException(502, detail={"code": "receive.standard_dns_lookup_failed"}) from None
    if not records:
        return records, ""
    if len(records) == 1:
        record = records[0]
        offer = _extract_offer_from_txt_record(str(record.get("content") or ""))
        if (_is_standard_offer_txt(record, name, offer)
                and re.fullmatch(r"[A-Za-z0-9_-]+", str(record.get("id") or ""))):
            return records, offer
    raise HTTPException(409, detail={"code": "receive.standard_dns_conflict"})


async def _standard_receive_offer(cfg, address, resolved_offer):
    """Use the managed name when recursive DNS has no current publication evidence."""
    if not _cloudflare_publication_available(cfg, address):
        return resolved_offer
    cf = _saved_cloudflare_config(cfg)
    name = _public_bip353_dns_name(address, cf["zone_name"])
    publication = _last_public_bip353_publication(cfg, name, cf)
    if publication and publication.get("offer") == resolved_offer:
        return resolved_offer
    _, offer = await _load_standard_txt(name, cf)
    return offer


async def _standard_offer_for_backend(cfg, address, backend_id, offer=""):
    if backend_id not in {choice["id"] for choice in _available_receiving_backends(cfg)}:
        raise HTTPException(409, detail={"code": "receive.standard_backend_unavailable"})
    try:
        instance = lightning_backends.bound(cfg, backend_id)
        if instance is None:
            _lnd_node_id(await _lnd_getinfo())
        elif offer:
            await lightning_backends.checked_client(instance)
        if not offer:
            offer = (await _create_bound_offer(
                OfferRequest(description=address[:128]), backend_id, cfg,
            )).offer
    except (HTTPException, httpx.HTTPError, OSError, ValueError) as error:
        if isinstance(error, HTTPException) and error.detail == {"code": LNDK_OFFER_CERT_ERROR}:
            raise
        raise HTTPException(502, detail={"code": "receive.standard_offer_failed"}) from None
    if not offer.startswith("lno1") or _offer_backend_candidates(offer, cfg) != {backend_id}:
        raise HTTPException(409, detail={"code": "receive.standard_offer_conflict"})
    return offer


async def _publish_standard_txt(name, cf, records, offer):
    # Keep the compare-before-write check, without treating provider metadata
    # (for example a reserialized timestamp) as a different TXT record.
    def key(items):
        return [(item["id"], item.get("ttl"), _normalize_dns_txt_record(item["content"]))
                for item in items]
    latest, _ = await _load_standard_txt(name, cf)
    if key(latest) != key(records):
        raise HTTPException(409, detail={"code": "receive.standard_dns_changed"})
    await _publish_receiving_txt(name, offer, cf, latest)


def _redacted_bip353_dns_name(dns_name: str) -> str:
    marker = ".user._bitcoin-payment."
    normalized = str(dns_name or "").strip().lower().rstrip(".")
    if marker not in normalized:
        return "<redacted>"

    username, _domain = normalized.split(marker, 1)
    return f"{username}.user._bitcoin-payment.<domain>"


def _set_public_bip353_runtime_status(
    status: str,
    *,
    address: str = "",
    dns_name: str = "",
    detail: str = "",
) -> dict[str, Any]:
    result = {
        "status": status,
        "address": address,
        "dns_name": dns_name,
        "detail": detail,
        "checked_at": int(time.time()),
    }
    app.state.public_bip353_status = result
    return result


def _provider_dns_error(exc):
    # The provider wrapper uses HTTP 502 internally; retain a sanitized
    # upstream status when available, never the API response or credentials.
    detail = exc.detail if isinstance(exc, HTTPException) else ""
    if isinstance(detail, str) and re.fullmatch(r"Cloudflare HTTP [1-5][0-9]{2}", detail):
        return detail
    if detail == "Cloudflare returned invalid lookup response":
        return "Cloudflare invalid lookup response"
    if detail == "Cloudflare config missing: api_token, zone_id or zone_name":
        return "Cloudflare configuration incomplete"
    if detail == "Public BOLT12 address must use the configured Cloudflare zone":
        return "Cloudflare zone does not cover address"
    return f"HTTP {exc.status_code}" if isinstance(exc, HTTPException) else type(exc).__name__


async def _check_public_bip353_record() -> dict[str, Any]:
    cfg = load_config()
    dns_mode = str(cfg.get("dns_mode", "none")).strip().lower()
    if cfg.get("public_receiving_backend_id") == privacy_cleanup.UNASSIGNED:
        return _set_public_bip353_runtime_status("disabled")
    if dns_mode != "cloudflare":
        print(
            f"[BIP353 check] skipped: dns_mode={dns_mode or 'none'}",
            flush=True,
        )
        return _set_public_bip353_runtime_status(
            "disabled",
            detail=f"dns_mode={dns_mode or 'none'}",
        )

    address = str(cfg.get("public_bolt12_address", "")).strip().lower()
    cloudflare_config = _saved_cloudflare_config(cfg)

    try:
        dns_name = _public_bip353_dns_name(
            address,
            cloudflare_config["zone_name"],
        )
        _require_cloudflare_config(cloudflare_config)
    except HTTPException as exc:
        print(
            f"[BIP353 check] configuration_error ({_provider_dns_error(exc)})",
            flush=True,
        )
        return _set_public_bip353_runtime_status(
            "configuration_error",
            address=address,
            detail=_provider_dns_error(exc),
        )

    try:
        existing_records = await _cloudflare_lookup_txt_records(
            name=dns_name,
            cloudflare_config=cloudflare_config,
        )
    except HTTPException as exc:
        print(
            f"[BIP353 check] failed ({_provider_dns_error(exc)}): "
            f"{_redacted_bip353_dns_name(dns_name)}",
            flush=True,
        )
        return _set_public_bip353_runtime_status(
            "error",
            address=address,
            dns_name=dns_name,
            detail=_provider_dns_error(exc),
        )
    except Exception as exc:
        print(
            f"[BIP353 check] failed ({type(exc).__name__}): "
            f"{_redacted_bip353_dns_name(dns_name)}",
            flush=True,
        )
        return _set_public_bip353_runtime_status(
            "error",
            address=address,
            dns_name=dns_name,
            detail=type(exc).__name__,
        )

    existing_offer = _offer_from_cloudflare_records(existing_records)
    if existing_offer:
        status = "present"
    elif existing_records:
        status = "invalid"
    else:
        status = "missing"

    print(
        f"[BIP353 check] {status}: {_redacted_bip353_dns_name(dns_name)}",
        flush=True,
    )
    result = _set_public_bip353_runtime_status(
        status,
        address=address,
        dns_name=dns_name,
    )
    if status == "missing":
        try:
            backend_id = _public_bip353_backend_id(cfg, dns_name, cloudflare_config)
        except HTTPException:
            backend_id = None
        result["receiving_wallet_available"] = lightning_backends.can_issue_public_invoice(cfg, backend_id)
        result["can_recreate_with_lnd"] = _lnd_is_enabled(cfg) and backend_id != lightning_backends.LND_ID
    return result


class PublicBip353RepairRequest(BaseModel):
    address: str
    use_lnd: bool = False


@_serialize_offer_publication
async def _repair_public_bip353_record(payload: PublicBip353RepairRequest | None = None) -> dict[str, Any]:
    async with PUBLIC_BIP353_REPAIR_LOCK:
        status = await _check_public_bip353_record()
        if payload and payload.address != status["address"]:
            raise HTTPException(409, "The public BOLT12 address changed. Reload before continuing.")
        if status["status"] == "present":
            return {"ok": True, "created": False, "status": status}
        if status["status"] == "invalid":
            raise HTTPException(
                status_code=409,
                detail="An existing TXT record is not a usable BOLT12 record",
            )
        if status["status"] != "missing":
            raise HTTPException(
                status_code=503,
                detail="Public BIP353 record cannot be repaired in the current state",
            )

        cfg = load_config()
        expected_config = copy.deepcopy(cfg)
        address = str(cfg.get("public_bolt12_address", "")).strip().lower()
        cloudflare_config = _saved_cloudflare_config(cfg)
        dns_name = _public_bip353_dns_name(
            address,
            cloudflare_config["zone_name"],
        )
        _require_cloudflare_config(cloudflare_config)

        if address != status["address"] or dns_name != status["dns_name"]:
            raise HTTPException(
                status_code=409,
                detail="Setup changed while the BIP353 record was being checked; please try again",
            )

        if payload and payload.use_lnd:
            if not _lnd_is_enabled(cfg):
                raise HTTPException(409, "LND is not enabled and configured in this installation.")
            backend_id = lightning_backends.LND_ID
        else:
            backend_id = _public_bip353_backend_id(cfg, dns_name, cloudflare_config)

        offer_response = await _create_bound_offer(
            OfferRequest(amount=None, description=address),
            backend_id, cfg,
        )

        # A record may have appeared while the user was confirming the repair.
        latest_records = await _cloudflare_lookup_txt_records(
            name=dns_name,
            cloudflare_config=cloudflare_config,
        )
        latest_offer = _offer_from_cloudflare_records(latest_records)
        if latest_offer:
            current = _set_public_bip353_runtime_status(
                "present",
                address=address,
                dns_name=dns_name,
            )
            print(
                "[BIP353 repair] reused_existing: "
                f"{_redacted_bip353_dns_name(dns_name)}",
                flush=True,
            )
            return {"ok": True, "created": False, "status": current}
        if latest_records:
            current = _set_public_bip353_runtime_status(
                "invalid",
                address=address,
                dns_name=dns_name,
            )
            raise HTTPException(
                status_code=409,
                detail="A TXT record appeared but is not a usable BOLT12 record",
            )

        await _cloudflare_upsert_txt_record(
            name=dns_name,
            content=build_bip353_txt_value(offer_response.offer),
            cloudflare_config=cloudflare_config,
            existing_records=latest_records,
        )
        # Commit only this operation's changes against its original snapshot.
        # A successful DNS write is not rolled back blindly on a local conflict.
        latest_cfg = cfg
        _remember_public_bip353(latest_cfg,dns_name,offer_response.offer,backend_id,cloudflare_config)
        if payload and payload.use_lnd:
            latest_cfg["public_receiving_backend_id"] = backend_id
        try:
            save_config(latest_cfg, expected_config=expected_config)
        except (HTTPException, OSError):
            raise HTTPException(503, detail={"code": "receive.dns_published_save_failed"}) from None
        current = _set_public_bip353_runtime_status(
            "present",
            address=address,
            dns_name=dns_name,
        )
        print(
            f"[BIP353 repair] created: {_redacted_bip353_dns_name(dns_name)}",
            flush=True,
        )
        return {"ok": True, "created": True, "status": current}


def _set_public_bip353_repair_job(
    state: str,
    *,
    created: bool = False,
    detail: str = "",
    http_status: int = 200,
) -> dict[str, Any]:
    global PUBLIC_BIP353_REPAIR_JOB

    PUBLIC_BIP353_REPAIR_JOB = {
        "state": state,
        "created": bool(created),
        "detail": str(detail or ""),
        "http_status": int(http_status),
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    return dict(PUBLIC_BIP353_REPAIR_JOB)


def _public_bip353_repair_job_snapshot() -> dict[str, Any]:
    return dict(PUBLIC_BIP353_REPAIR_JOB)


async def _run_public_bip353_repair_job(payload: PublicBip353RepairRequest | None) -> None:
    try:
        result = await _repair_public_bip353_record(payload)
        _set_public_bip353_repair_job(
            "completed",
            created=bool(result.get("created")),
        )
    except HTTPException as exc:
        detail = exc.detail
        if not isinstance(detail, str):
            try:
                detail = json.dumps(detail, ensure_ascii=False)
            except Exception:
                detail = str(detail)

        _set_public_bip353_repair_job(
            "error",
            detail=detail,
            http_status=exc.status_code,
        )
    except Exception as exc:
        print(
            f"[BIP353 repair] background job failed ({type(exc).__name__})",
            flush=True,
        )
        _set_public_bip353_repair_job(
            "error",
            detail="Unexpected error while recreating the BIP353 TXT record",
            http_status=500,
        )


def _start_public_bip353_repair_job(payload: PublicBip353RepairRequest | None) -> dict[str, Any]:
    global PUBLIC_BIP353_REPAIR_TASK

    if PUBLIC_BIP353_REPAIR_TASK and not PUBLIC_BIP353_REPAIR_TASK.done():
        raise HTTPException(409, "A public BIP353 repair is already running.")

    job = _set_public_bip353_repair_job("running", http_status=202)
    PUBLIC_BIP353_REPAIR_TASK = asyncio.create_task(
        _run_public_bip353_repair_job(payload)
    )
    return job


def _alias_dns_revision(cfg: dict[str, Any]) -> str:
    snapshot = {
        'dns_mode': cfg.get('dns_mode'),
        'zone_id': (cfg.get('cloudflare') or {}).get('zone_id'),
        'entries': _published_bip353_verification_entries(cfg, 'aliases'),
        'owners': {name: alias.get('backend_id', lightning_backends.LND_ID)
                   for name, alias in (cfg.get('aliases') or {}).items() if alias.get('published')},
    }
    return hashlib.sha256(json.dumps(snapshot, sort_keys=True).encode()).hexdigest()


def _alias_dns_records_revision(records: list[dict[str, Any]]) -> str:
    snapshot = sorted((str(record.get('id', '')), str(record.get('content', '')),
                       str(record.get('name', '')), str(record.get('type', '')),
                       str(record.get('ttl', ''))) for record in records)
    return hashlib.sha256(json.dumps(snapshot).encode()).hexdigest()


def _published_bip353_verification_entries(
    cfg: dict[str, Any],
    scope: str,
    *,
    alias: Optional[str] = None,
) -> list[dict[str, str]]:
    entries: list[dict[str, str]] = []

    if scope in {"aliases", "all"}:
        aliases = cfg.get("aliases", {}) or {}
        if alias is not None:
            aliases = {alias: aliases[alias]} if alias in aliases else {}
        for name, alias_data in sorted(aliases.items()):
            if not _alias_is_combined(alias_data):
                continue

            alias_name = _normalize_alias_name(str(name))
            entries.append(
                {
                    "source": "alias",
                    "name": alias_name,
                    "address": f"{alias_name}@{get_bip353_base_domain(cfg) or get_lnurl_base_domain(cfg)}",
                    # Verify where wallets actually look, not a legacy saved
                    # name which may have omitted the receiving subdomain.
                    "dns_name": _alias_dns_name(alias_name, cfg),
                    "expected_offer": str(alias_data.get("last_offer") or "").strip(),
                    "stored_dns_name": str(alias_data.get("dns_name") or ""),
                    "stored_zone_id": str(alias_data.get("dns_zone_id") or ""),
                }
            )

    if scope in {"history", "all"}:
        for item in list_all_history_bip353():
            entries.append(
                {
                    "source": "history",
                    "name": str(item.get("alias") or "").strip(),
                    "address": str(item.get("address") or "").strip(),
                    "dns_name": str(item.get("dns_name") or "").strip(),
                    "expected_offer": str(item.get("offer") or "").strip(),
                }
            )

    return [entry for entry in entries if entry["dns_name"]]


async def _verify_published_bip353_records(scope: str) -> dict[str, Any]:
    normalized_scope = str(scope or "all").strip().lower()
    if normalized_scope not in {"aliases", "history", "all"}:
        raise HTTPException(status_code=400, detail="Invalid BIP353 verification scope")

    cfg = load_config()
    dns_mode = str(cfg.get("dns_mode", "none")).strip().lower()
    if dns_mode != "cloudflare":
        return {
            "ok": True,
            "scope": normalized_scope,
            "status": "disabled",
            "summary": {"checked": 0},
            "items": [],
        }

    cloudflare_config = _saved_cloudflare_config(cfg)
    _require_cloudflare_config(cloudflare_config)
    entries = _published_bip353_verification_entries(cfg, normalized_scope)

    lookup_results: dict[str, dict[str, Any]] = {}
    semaphore = asyncio.Semaphore(4)

    async def lookup(dns_name: str) -> tuple[str, dict[str, Any]]:
        async with semaphore:
            try:
                records = await _cloudflare_lookup_txt_records(
                    name=dns_name,
                    cloudflare_config=cloudflare_config,
                )
                return dns_name, {"records": records, "error": ""}
            except HTTPException as exc:
                return dns_name, {
                    "records": [],
                    "error": _provider_dns_error(exc),
                }
            except Exception as exc:
                return dns_name, {
                    "records": [],
                    "error": type(exc).__name__,
                }

    if entries:
        lookup_results = dict(
            await asyncio.gather(
                *(lookup(dns_name) for dns_name in sorted({entry["dns_name"] for entry in entries}))
            )
        )

    results: list[dict[str, Any]] = []
    summary = {
        "checked": len(entries),
        "present": 0,
        "missing": 0,
        "mismatch": 0,
        "invalid": 0,
        "error": 0,
    }

    for entry in entries:
        lookup_result = lookup_results.get(entry["dns_name"], {})
        records = lookup_result.get("records", []) or []
        error = str(lookup_result.get("error") or "")
        actual_offers = [
            offer
            for record in records
            if (offer := _extract_offer_from_txt_record(str(record.get("content", ""))))
        ]

        if error:
            status = "error"
        elif not records:
            status = "missing"
        elif not actual_offers:
            status = "invalid"
        elif len(actual_offers) != 1:
            status = "invalid"
        elif entry["expected_offer"] and entry["expected_offer"] not in actual_offers:
            status = "mismatch"
        else:
            status = "present"

        summary[status] += 1
        results.append(
            {
                "source": entry["source"],
                "name": entry["name"],
                "address": entry["address"],
                "dns_name": entry["dns_name"],
                "expected_offer": entry["expected_offer"],
                "status": status,
                "detail": error,
                "stored_dns_name": entry.get('stored_dns_name', entry['dns_name']),
                "needs_update": (status != 'present'
                    or entry.get('stored_dns_name', entry['dns_name']) != entry['dns_name']
                    or (entry['source'] == 'alias' and entry.get('stored_zone_id') != cloudflare_config['zone_id'])),
                "repairable": entry['source'] == 'alias' and entry['expected_offer'].startswith('lno')
                    and (status == 'missing' or (status == 'present' and len(records) == 1
                         and _normalize_dns_txt_record(str(records[0].get('content') or '')) ==
                             _normalize_dns_txt_record(build_bip353_txt_value(entry['expected_offer'])))),
                # Replacement requires separate, explicit confirmation of this
                # exact single BIP353 record. Other TXT data and duplicates stay manual.
                "replaceable": entry['source'] == 'alias' and status == 'mismatch'
                    and len(records) == 1 and bool(records[0].get('id'))
                    and entry['expected_offer'].startswith('lno'),
                "dns_revision": _alias_dns_records_revision(records),
            }
        )

    print(
        "[BIP353 verify] "
        f"scope={normalized_scope} checked={summary['checked']} "
        f"present={summary['present']} missing={summary['missing']} "
        f"mismatch={summary['mismatch']} invalid={summary['invalid']} "
        f"error={summary['error']}",
        flush=True,
    )

    return {
        "ok": True,
        "scope": normalized_scope,
        "status": "completed",
        "summary": summary,
        "items": results,
        "revision": _alias_dns_revision(cfg),
    }


def _public_alias_dns_check_view(check):
    if not check:
        return None
    return {key: check.get(key) for key in ("status", "detail", "checked_at", "last_verified_at")}


def _persist_public_alias_dns_checks(snapshot, results, summary):
    """Merge only evidence, under the existing atomic configuration lock."""
    def commit(current):
        changed = False
        for item in results:
            if item["source"] != "alias" or item["detail"] == "busy":
                continue
            name = item["name"]
            binding = backend_config.alias_dns_binding(snapshot, name)
            if not binding:
                continue  # no prepared offer
            expected_digest = hashlib.sha256(item["expected_offer"].encode()).hexdigest()
            previous = backend_config.alias_dns_check(current, name)
            checked_at = item.pop("_checked_at")
            if (binding != backend_config.alias_dns_binding(current, name)
                    or binding["dns_name"] != item["dns_name"].lower().rstrip(".")
                    or binding["offer_sha256"] != expected_digest
                    or previous != backend_config.alias_dns_check(snapshot, name)):
                summary[item["status"]] -= 1
                summary["error"] += 1
                item.update(status="error", detail="configuration_changed")
                continue
            check = {
                **binding, "status": item["status"], "detail": item["detail"],
                "checked_at": checked_at,
                "last_verified_at": checked_at if item["status"] == "present" else
                    (previous or {}).get("last_verified_at"),
            }
            checks = current.get(backend_config.PUBLIC_ALIAS_DNS_CHECKS)
            if not isinstance(checks, dict):
                checks = {}
                current[backend_config.PUBLIC_ALIAS_DNS_CHECKS] = checks
            checks[name] = check
            item["public_dns_verification"] = _public_alias_dns_check_view(check)
            changed = True
        return changed

    try:
        mutate_runtime_config(commit)
    except OSError:
        raise HTTPException(503, "Could not save public DNS verification") from None
    finally:
        for item in results:
            item.pop("_checked_at", None)


async def _verify_public_bip353_records(scope: str, *, alias: Optional[str] = None,
                                        persist_aliases: bool = False) -> dict[str, Any]:
    """Strict and provider-independent; optional local evidence, never DNS writes."""
    if persist_aliases and scope != "aliases":
        raise HTTPException(400, "Only alias verification can save publication evidence")
    if scope not in {"aliases", "history", "standard", "all"} or (alias is not None and scope != "aliases"):
        raise HTTPException(400, "Invalid BIP353 verification scope")
    if alias is not None:
        alias = _normalize_alias_name(alias)
    cfg = load_config()
    entries = _published_bip353_verification_entries(cfg, scope, alias=alias)
    if alias is not None and (not entries or not entries[0]["expected_offer"].startswith("lno1")):
        raise HTTPException(404, "Alias has no prepared BIP353 offer")
    if scope in {"standard", "all"} and cfg.get("public_receiving_backend_id") != privacy_cleanup.UNASSIGNED:
        address = str(cfg.get("public_bolt12_address") or PUBLIC_BIP353_ADDRESS).strip().lower()
        user, sep, domain = address.partition("@")
        if sep:
            name = f"{user}.user._bitcoin-payment.{domain}"
            previous = next((p for p in reversed(cfg.get("bip353_publications") or [])
                             if p.get("dns_name") == name), {})
            entries.append({"source": "standard", "name": user, "address": address,
                            "dns_name": name, "expected_offer": previous.get("offer") or ""})
    summary = dict.fromkeys(("checked", "present", "missing", "mismatch", "invalid", "error"), 0)
    results = []
    # One diagnostic worker at a time leaves the other resolver slot for payments.
    # A bounded on-demand batch never queues a long backlog or retries.
    acquired = not PUBLIC_BIP353_VERIFY_LOCK.locked()
    if not acquired and persist_aliases:
        raise HTTPException(503, "Public DNS verification is busy. Try again.")
    if acquired:
        await PUBLIC_BIP353_VERIFY_LOCK.acquire()
    deadline = time.monotonic() + 30
    observations = {}
    try:
        for entry in entries:
            address = entry["address"]
            expected = entry["expected_offer"]
            key = (address, entry["dns_name"])
            if key not in observations:
                status, resolved, detail = "error", "", "unavailable"
                try:
                    canonical = str(bip353_dnssec.payment_names(address)[0]).rstrip(".")
                    domain = address.rsplit("@", 1)[-1].lower()
                    if canonical != entry["dns_name"].lower().rstrip("."):
                        detail = "noncanonical"
                    elif domain.endswith((".local", ".onion", ".localhost", ".internal")):
                        detail = "not_public"
                    elif acquired and time.monotonic() < deadline:
                        resolved = await asyncio.to_thread(bip353_dnssec.resolve_publication, address)
                        status, detail = "present", ""
                    else:
                        detail = "busy"
                except bip353_dnssec.ResolutionError as exc:
                    detail = exc.status
                    status = ("missing" if detail == "missing" else
                              "invalid" if detail in {"invalid", "invalid_record", "ambiguous"} else "error")
                except Exception:
                    detail = "unavailable"
                observations[key] = (status, resolved, detail)
            status, resolved, detail = observations[key]
            if status == "present" and expected and resolved != expected:
                status = "mismatch"
            elif status == "present" and not expected and entry["source"] != "standard":
                status, detail = "invalid", "no_expected_offer"
            summary["checked"] += 1
            summary[status] += 1
            results.append({**entry, "status": status, "detail": detail,
                            "expected_known": bool(expected), "needs_update": False,
                            "repairable": False, "replaceable": False})
            if persist_aliases:
                results[-1]["_checked_at"] = time.time_ns() // 1_000_000
        if persist_aliases:
            _persist_public_alias_dns_checks(cfg, results, summary)
    finally:
        if acquired:
            PUBLIC_BIP353_VERIFY_LOCK.release()
    return {"ok": True, "scope": scope, "source": "public", "status": "completed",
            "summary": summary, "items": results}


@_serialize_offer_publication
async def _repair_alias_dns_records(payload: AliasDnsRepairRequest) -> dict[str, Any]:
    async with ALIAS_BIP353_REPAIR_LOCK:
        cfg = load_config()
        if cfg.get('dns_mode') != 'cloudflare':
            raise HTTPException(409, 'Automatic alias DNS repair requires Cloudflare mode')
        if payload.revision != _alias_dns_revision(cfg):
            raise HTTPException(409, 'Alias settings changed. Check the records again before repairing.')
        cf = _require_cloudflare_config(_saved_cloudflare_config(cfg))
        entries = {entry['name']: entry for entry in _published_bip353_verification_entries(cfg, 'aliases')}
        names = list(dict.fromkeys(_normalize_alias_name(name) for name in payload.aliases))
        confirm_only = {_normalize_alias_name(name) for name in payload.confirm_only}
        if not confirm_only.issubset(names) or confirm_only.intersection(payload.replace_records):
            raise HTTPException(400, 'Invalid confirmation-only aliases')
        if any(name not in entries or not entries[name]['expected_offer'].startswith('lno') for name in names):
            raise HTTPException(409, 'Only published aliases with an existing offer can be repaired')
        results = []
        for name in names:
            entry = entries[name]
            owner = (cfg.get('aliases') or {})[name].get('backend_id', lightning_backends.LND_ID)
            try:
                snapshot = load_config()
                expected_config = copy.deepcopy(snapshot)
                original_alias = (snapshot.get("aliases") or {}).get(name)
                if (not original_alias or original_alias.get("last_offer") != entry["expected_offer"]
                    or original_alias.get("backend_id", lightning_backends.LND_ID) != owner
                    or snapshot.get("dns_mode") != "cloudflare"
                    or _saved_cloudflare_config(snapshot) != _saved_cloudflare_config(cfg)):
                    results.append({"name": name, "status": "conflict"})
                    continue
                # Validate against the parent zone without changing the address.
                dns_name = _public_bip353_dns_name(entry['address'], cf['zone_name'])
                records = await _cloudflare_lookup_txt_records(name=dns_name, cloudflare_config=cf)
                expected_content = _normalize_dns_txt_record(build_bip353_txt_value(entry['expected_offer']))
                matching = lambda values: len(values) == 1 and _normalize_dns_txt_record(
                    str(values[0].get('content') or '')) == expected_content
                # A confirmation is local metadata adoption, never a DNS write,
                # even if the provider record disappeared after the preview.
                if name in confirm_only and not matching(records):
                    results.append({'name': name, 'status': 'conflict'})
                    continue
                created = False
                replace = (len(records) == 1 and bool(records[0].get('id')) and
                           bool(_extract_offer_from_txt_record(str(records[0].get('content') or ''))) and
                           _extract_offer_from_txt_record(str(records[0].get('content') or '')) != entry['expected_offer'] and
                           payload.replace_records.get(name) == _alias_dns_records_revision(records))
                if not records or (not matching(records) and replace):
                    current = load_config()
                    if owner == lightning_backends.LND_ID:
                        lightning_backends.bound(current, owner)
                    current_alias = (current.get('aliases') or {}).get(name, {})
                    if (current_alias.get('last_offer') != entry['expected_offer'] or
                        current_alias.get('backend_id', lightning_backends.LND_ID) != owner or
                        _alias_dns_name(name) != dns_name or
                        _saved_cloudflare_config(current)['zone_id'] != cf['zone_id']):
                        results.append({'name': name, 'status': 'conflict'})
                        continue
                    await _cloudflare_upsert_txt_record(
                        name=dns_name, content=build_bip353_txt_value(entry['expected_offer']),
                        cloudflare_config=cf, existing_records=records,
                    )
                    created = True
                    records = await _cloudflare_lookup_txt_records(name=dns_name, cloudflare_config=cf)
                if not matching(records):
                    results.append({'name': name, 'status': 'conflict'})
                    continue
                # Commit against the per-alias snapshot from before the DNS call.
                latest = snapshot
                alias = (latest.get('aliases') or {}).get(name)
                if (not alias or alias.get('last_offer') != entry['expected_offer'] or
                    alias.get('backend_id', lightning_backends.LND_ID) != owner or
                    _alias_dns_name(name) != dns_name):
                    results.append({'name': name, 'status': 'conflict'})
                    continue
                alias['dns_name'] = dns_name
                alias['dns_content'] = build_bip353_txt_value(entry['expected_offer'])
                alias['dns_zone_id'] = cf['zone_id']
                save_config(latest, expected_config=expected_config)
                results.append({'name': name, 'status': 'repaired' if created else 'already_present'})
            except Exception as exc:
                results.append({'name': name, 'status': 'error'})
                print(f'[Alias DNS repair] failed: {type(exc).__name__}', flush=True)
        repaired = sum(item['status'] in {'repaired', 'already_present'} for item in results)
        return {'ok': repaired == len(results), 'repaired': repaired,
                'failed': len(results) - repaired, 'items': results}

# --- API -------------------------------------------------------------------
@app.get("/api/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse(
        ok=True,
        cli=LNDK_CLI,
        grpc_host=LNDK_GRPC_HOST,
        grpc_port=LNDK_GRPC_PORT,
        cert_path=LNDK_CERT_PATH,
        macaroon_path=LNDK_MACAROON_PATH,
        allow_pay_offer=ALLOW_PAY_OFFER,
    )


@app.get("/api/info", response_model=PublicInfoResponse)
def public_info() -> PublicInfoResponse:
    address = get_public_bolt12_address().strip()
    fallback_address = get_public_lnurl_address().strip()

    offer = _resolve_bip353_address(address) if address else ""

    cfg = load_config()
    owner = _known_offer_backend_id(offer, cfg)
    _, lnurl_owner = _manager_standard_lnurl_binding(cfg, fallback_address)
    return PublicInfoResponse(
        version=APP_VERSION,
        address=address,
        fallback_address=fallback_address,
        offer=offer,
        offer_backend=_receiving_wallet_name(owner),
        same_receiving_wallet=owner is not None and owner == lnurl_owner,
    )

@app.get("/api/lnurl/address/{address:path}", response_model=LnurlInfoResponse)
def lnurl_for_address(address: str) -> LnurlInfoResponse:
    clean_address = address.strip().lower()
    lnurlp_url = _lightning_address_to_lnurlp_url(clean_address)
    return LnurlInfoResponse(
        lightning_address=clean_address,
        lnurl=_encode_lnurl(lnurlp_url),
        lnurlp_url=lnurlp_url,
    )


@app.get("/.well-known/lnurlp/{username}", response_model=LnurlPayMetadataResponse)
def lnurl_pay_metadata(username: str, response: Response = None) -> LnurlPayMetadataResponse:
    if privacy_mode_enabled():
        raise HTTPException(
            status_code=404,
            detail="LNURL disabled by privacy mode",
            headers=_no_store_headers(),
        )

    try:
        alias = _receiving_lnurl_alias(username)
    except HTTPException as error:
        error.headers = _no_store_headers(error.headers)
        raise
    if response is not None:
        response.headers.update(_no_store_headers())
    min_sendable = LNURL_MIN_SENDABLE_MSAT
    max_sendable = LNURL_MAX_SENDABLE_MSAT

    if alias["fixed_amount_sat"] is not None:
        fixed_msat = int(alias["fixed_amount_sat"]) * 1000

        min_sendable = fixed_msat
        max_sendable = fixed_msat

    receipt_signer_pubkey, _ = _lnurl_zap_keys(alias["username"], load_config())
    return LnurlPayMetadataResponse(
        callback=_lnurl_callback_url(alias["username"]),
        minSendable=min_sendable,
        maxSendable=max_sendable,
        metadata=_lnurl_metadata_json(alias["identifier"], alias["description"]),
        commentAllowed=max(0, LNURL_COMMENT_ALLOWED),
        allowsNostr=bool(receipt_signer_pubkey),
        nostrPubkey=receipt_signer_pubkey,
        bolt12PayDiscovery=(f"{get_lnurl_base_url()}/.well-known/bolt12-pay/{alias['username']}"
                            if alias.get("discovery_enabled", True) else ""),
    )


@app.get("/.well-known/bolt12-pay/{username}")
def payment_target_discovery(username: str):
    try:
        payload = _payment_target_discovery(username)
    except HTTPException as error:
        error.headers = _no_store_headers(error.headers)
        raise
    return JSONResponse(
        payload,
        headers=_no_store_headers({"X-Content-Type-Options": "nosniff"}),
    )


@app.get("/api/lnurl/callback/{username}")
async def lnurl_callback(
    username: str,
    amount: int = Query(..., ge=1, description="Requested amount in millisatoshis"),
    comment: Optional[str] = Query(default=None),
    nostr: Optional[str] = Query(default=None),
    lnurl: Optional[str] = Query(default=None),
    *,
    request: StarletteRequest,
) -> dict[str, Any]:

    if privacy_mode_enabled():
        raise HTTPException(
            status_code=404,
            detail="LNURL disabled by privacy mode",
        )

    alias = _receiving_lnurl_alias(username)

    min_sendable = LNURL_MIN_SENDABLE_MSAT
    max_sendable = LNURL_MAX_SENDABLE_MSAT

    if alias["fixed_amount_sat"] is not None:
        fixed_msat = int(alias["fixed_amount_sat"]) * 1000
        min_sendable = fixed_msat
        max_sendable = fixed_msat

    if amount < min_sendable or amount > max_sendable:
        raise HTTPException(status_code=400, detail="amount outside configured LNURL min/max range")

    if comment and len(comment) > max(0, LNURL_COMMENT_ALLOWED):
        raise HTTPException(status_code=400, detail="comment too long")

    # Admit before metadata construction, Nostr signature checks or backend I/O.
    _check_public_alias_invoice_rate_limit(request, alias["username"])

    print(f"LNURL callback username={username} amount={amount}")
    amount_sat = max(1, math.ceil(amount / 1000))

    metadata = _lnurl_metadata_for_alias(alias)
    description_hash = hashlib.sha256(metadata.encode("utf-8")).digest()
    description_hash_b64 = base64.b64encode(description_hash).decode("ascii")

    memo = comment.strip() if comment else ""
    zap_request_event = None
    receipt_signer = ""
    zap_config = load_config()
    zap_alias = username.strip().lower()
    managed_zap = _managed_zap_entry(zap_config, zap_alias)
    available_signer, recipient_nostr_hex = _lnurl_zap_keys(zap_alias, zap_config)

    if nostr:
        receipt_signer = available_signer
        if not receipt_signer:
            if managed_zap is not None and not recipient_nostr_hex:
                raise HTTPException(403, "Zaps are disabled for this Lightning Address")
            raise HTTPException(
                status_code=503,
                detail="Nostr zap receipt signer is not available",
            )
        zap_request_event = _parse_zap_request(
            nostr_raw=nostr,
            expected_pubkey_hex=recipient_nostr_hex,
            amount_msat=amount,
        )
        description_hash_b64 = _sha256_b64(nostr.encode("utf-8"))
        memo = ""

    receiving_backend_id = alias["backend_id"]

    async with _zap_queue_admission(bool(zap_request_event)):
        if zap_request_event:
            # Removal may have committed between public validation and admission.
            latest = load_config()
            if (_lnurl_zap_keys(zap_alias, latest) != (available_signer, recipient_nostr_hex)
                    or _managed_zap_entry(latest, zap_alias) != managed_zap):
                raise HTTPException(409, "Nostr identity changed; request a new invoice")
        invoice = await _create_public_bound_invoice(
            receiving_backend_id,
            amount_sat=amount_sat,
            memo=memo,
            description_hash=description_hash_b64,
            method="zap" if zap_request_event else "lightning_address",
            counterparty=alias["identifier"],
            **({"expiry": NOSTR_ZAP_INVOICE_EXPIRY_SECONDS} if zap_request_event else {}),
        )

        payment_request = invoice["payment_request"] if isinstance(invoice, dict) else str(invoice)
        # --- ZAP QUEUE STORE -----------------------------------------
        if nostr and zap_request_event:
            try:
                zap_request = zap_request_event
                relays = _zap_request_relays(zap_request["tags"])

                payment_hash = ""
                if isinstance(invoice, dict):
                    payment_hash = str(invoice.get("payment_hash") or "").strip()

                if not payment_hash:
                    raise ValueError("Invoice missing payment_hash")

                queued_at = int(time.time())
                pending_key = payment_hash if receiving_backend_id == lightning_backends.LND_ID else f'{receiving_backend_id}:{payment_hash}'
                pending_item = {
                    "payment_hash": payment_hash,
                    "created_at": queued_at,
                    "expires_at": queued_at + NOSTR_ZAP_INVOICE_EXPIRY_SECONDS,
                    "invoice_expiry_explicit": True,
                    "identity_alias": username,
                    "backend_id": receiving_backend_id,
                    "recipient_pubkey_hex": recipient_nostr_hex,
                    "payer_pubkey_hex": zap_request.get("pubkey"),
                    "amount_msat": amount,
                    "payment_request": payment_request,
                    "relays": relays,
                    "zap_request_event": zap_request,
                    "zap_request_raw": nostr,
                    "comment": comment or "",
                    "is_zap": bool(zap_request_event),
                    "identifier": alias["identifier"],
                    "published": False,
                }
                if managed_zap is not None:
                    pending_item["expected_receipt_signer"] = receipt_signer
                relay_cfg = load_config()
                if relay_cfg.get(RELAY_OWN_RECEIPTS_KEY) is True:
                    pending_item["local_receipt_signer"] = receipt_signer
                try:
                    pending_item["notification_revision"] = _notification_profile()["revision"]
                except Exception:
                    pending_item["notification_revision"] = "unavailable"
                delivery = zap_notifications.policy(relay_cfg)
                # External is the implicit plan of old jobs; all other modes,
                # including disabled, must survive settlement and restart.
                if delivery["mode"] != "external":
                    pending_item["notification_delivery"] = delivery

                _queue_pending_zap(pending_key, pending_item)
                nwc_history.remember_incoming_zap(_db_conn, pending_item)
                NOSTR_ZAP_WAKE_EVENT.set()
                print(
                    f"[Zap] queued hash={payment_hash[-12:]} relays={len(relays)}",
                    flush=True,
                )

            except Exception as exc:
                # Never return a payable Zap invoice without a durable receipt job.
                print(f"[Zap] queue save failed: {type(exc).__name__}", flush=True)
                raise HTTPException(503, "Zap receipt queue unavailable") from exc
    # -------------------------------------------------------------
    success_message = f"Payment request for {alias['identifier']}"
    if comment:
        success_message = f"{success_message} • Comment: {comment}"
    if zap_request_event:
        success_message = f"Zap invoice for {alias['identifier']}"

    return {
        "pr": payment_request,
        "routes": [],
        "successAction": {
            "tag": "message",
            "message": success_message,
        },
        "disposable": False,
        "allowsNostr": bool(available_signer),
        "nostrPubkey": available_signer,
    }

@app.get("/api/setup/status")
async def setup_status(request: StarletteRequest):
    if _is_pay_ui_enabled() and not _is_pay_session_valid(request):
        raise HTTPException(status_code=401, detail="Authentication required")

    cfg = load_config()
    configured = bool(cfg.get("lnurl_base_domain")) or bool(lightning_backends.state(cfg).get("phoenixd"))

    lnd_version = ""
    native_onion_messaging = False

    try:
        info = await _lnd_getinfo() if _lnd_is_enabled(cfg) else {}
        lnd_version = str(info.get("version") or "")

        # Native Onion Messaging is available from LND 0.21 onward.
        m = re.match(r"^v?(\d+)\.(\d+)", lnd_version)
        if m:
            major = int(m.group(1))
            minor = int(m.group(2))
            native_onion_messaging = (major, minor) >= (0, 21)

    except Exception as exc:
        print("setup status lnd getinfo failed:", repr(exc))

    return {
        "app_version": APP_VERSION,
        "configured": configured,
        "lnd_version": lnd_version,
        "native_onion_messaging": native_onion_messaging,
        "lnd_configured": bool(LND_REST_URL),
        "lnd_enabled": _lnd_is_enabled(cfg),
    }

@app.middleware("http")
async def guard_phoenix_interactive_methods(request: StarletteRequest, call_next):
    if request.method == "POST" and request.url.path in {
        "/api/pay-keysend", "/api/offer",
    } and lightning_backends.state(load_config()).get("active", "lnd-default") != "lnd-default":
        return JSONResponse({"detail": "Phoenixd does not provide a Keysend HTTP endpoint."}, status_code=409)
    return await call_next(request)


def _phoenix_backend(instance):
    def require_connected():
        connected = lightning_backends.connected_phoenixd(load_config())
        if not connected or (connected['id'], connected.get('revision')) != (
            instance['id'], instance.get('revision'),
        ):
            raise HTTPException(409, 'The Phoenixd connection has changed.')

    require_connected()
    push_start = companion_push.phoenixd_push_start(DB_PATH, instance['id'])

    def notify(item, previous):
        _queue_wallet_payment_notification(item, previous, push_start)

    return lightning_backends.PhoenixBackend(
        instance, _db_conn, save_tx_history_item, notify, require_connected,
    )


def _queue_wallet_payment_notification(item, previous, push_start_ms):
    if item.get('direction') != 'incoming' or item.get('status') != 'settled':
        return
    # Use settlement time. An invoice created before attachment can be paid later.
    completed_at = item['raw_json'].get('completedAt')
    if completed_at is None or int(completed_at) < push_start_ms:
        return
    try:
        if companion_push.queue_settled_payment(DB_PATH, item, allow_create=not previous or previous.get('status') != 'settled'):
            COMPANION_PUSH_WAKE_EVENT.set()
    except Exception as exc:
        print(f'[Companion push] queue failed: {type(exc).__name__}', flush=True)


@app.get("/api/lightning-backend")
async def get_lightning_backend(request: StarletteRequest, probe: bool = True, probe_backend: str | None = None):
    require_pay_auth(request)
    cfg = load_config()
    settings = _backend_setup_state(cfg)
    # Lifecycle watchers need only persisted state, including while every
    # backend is paused. Do not turn those display reads into node probes.
    if not probe:
        return JSONResponse(settings, headers=_no_store_headers())
    instance = lightning_backends.connected_phoenixd(cfg)
    if probe_backend is not None and probe_backend not in {
        lightning_backends.LND_ID, (instance or {}).get('id'),
    }:
        raise HTTPException(400, 'Unknown backend probe target.')
    probe_lnd_selected = probe_backend in (None, lightning_backends.LND_ID)
    probe_phoenix_selected = probe_backend is None or bool(instance and probe_backend == instance['id'])

    async def reachable(probe):
        try:
            await asyncio.wait_for(probe, timeout=2)
            return True
        except (HTTPException, httpx.HTTPError, OSError, ValueError, asyncio.TimeoutError):
            return False

    async def probe_lnd():
        _lnd_node_id(await _lnd_getinfo())

    async def probe_phoenix():
        if instance and probe_phoenix_selected:
            return await reachable(lightning_backends.checked_client(instance))
        return False

    async def lnd_reachable():
        if settings["lnd_enabled"] and probe_lnd_selected:
            return await reachable(probe_lnd())
        return False

    lnd_online, phoenix_online = await asyncio.gather(lnd_reachable(), probe_phoenix())
    latest = load_config()
    if lightning_backends.state(latest) != lightning_backends.state(cfg):
        return JSONResponse(_backend_setup_state(latest), headers=_no_store_headers())
    if probe_lnd_selected:
        settings["lnd_reachable"] = lnd_online
    if probe_phoenix_selected:
        settings["phoenixd_reachable"] = phoenix_online
    return JSONResponse(settings, headers=_no_store_headers())


def _backend_setup_state(cfg):
    settings = lightning_backends.public_state(cfg)
    settings["lnd_configured"] = _lnd_is_configured()
    settings["lnd_access_managed"] = LND_ACCESS_MANAGED
    settings["lnd_static_mount"] = LND_STATIC_MOUNT
    settings["lnd_installed"] = not settings["lnd"]["removed"] and (
        settings["lnd_configured"] or bool(settings["lnd"].get("node_id"))
    )
    settings["lnd_add_pending"] = bool(
        settings["lnd"].get("removed") and settings["lnd"].get("access_requested")
    )
    settings["lnd_enabled"] = _lnd_is_enabled(cfg)
    settings["privacy_retained"] = privacy_cleanup.retained_backends(cfg)
    try:
        job = _privacy_store().read_job()
        settings["privacy_cleanup"] = job.get('state','idle')
        settings["privacy_manual_dns_count"] = job.get('manual_dns_count',0)
    except (OSError, ValueError, privacy_cleanup.CleanupBlocked):
        settings["privacy_cleanup"] = "blocked"
    settings["privacy_public_unassigned"] = cfg.get("public_receiving_backend_id") == privacy_cleanup.UNASSIGNED
    return settings


def _privacy_store():
    from backend import config, nwc
    return privacy_cleanup.CleanupStore(APP_DATA_DIR, config.CONFIG_PATH, DB_PATH,
                                        nwc.NWC_CONNECTIONS_PATH, managed_lndk=MANAGE_LNDK)


async def _apply_privacy_cleanup_at_startup():
    store = _privacy_store()
    if not store.begin_at_startup():
        return
    if not store.read_job().get('dns_complete'):
        cfg, records = store.dns_plan()
        manual = set()
        if records and cfg.get('dns_mode') == 'cloudflare':
            try:
                cf = _require_cloudflare_config(_saved_cloudflare_config(cfg))
                for name, offers in sorted(records.items()):
                    if not offers or not name.endswith('.' + cf['zone_name']):
                        manual.add(name)
                        continue
                    result = await _cloudflare_delete_txt_record(
                        name=name, cloudflare_config=cf, expected_offers=offers, recheck=True)
                    if result.get('retained_bolt12'):
                        manual.add(name)
            except (HTTPException,httpx.HTTPError) as error:
                # Keep every local ownership record and the applying journal.
                # Do not include credentials, DNS names or remote responses in logs.
                if isinstance(error, httpx.HTTPStatusError):
                    reason = f"HTTP {error.response.status_code}"
                elif isinstance(error, HTTPException):
                    reason = (error.detail if isinstance(error.detail, str)
                              and re.fullmatch(r"Cloudflare HTTP [1-5][0-9]{2}", error.detail)
                              else f"HTTP {error.status_code}")
                elif isinstance(error, httpx.TimeoutException):
                    reason = "request timed out"
                else:
                    reason = "connection or TLS failure"
                raise privacy_cleanup.CleanupBlocked(
                    f'Cloudflare cleanup failed ({reason}); local data retained. '
                    'Check the Cloudflare token, zone and network connection in the saved app config. '
                    'Restart the app to retry. Keep the cleanup journal intact.') from None
        else:
            manual.update(records)
        store.finish_dns(len(manual))
    store.apply_at_startup()


def _assert_no_pending_privacy_cleanup():
    if _privacy_store().pending():
        raise HTTPException(409, {"code":"privacy_pending", "message":"Restart the app or cancel the pending privacy cleanup before changing backends."})


class PrivacyCleanupAction(BaseModel):
    action: Literal["schedule", "cancel"]
    backend_id: str = Field(default="", max_length=100)
    password: str = Field(default="", max_length=4096)
    confirmed: bool = False


@app.post("/api/setup/lightning-backend/privacy")
async def schedule_privacy_cleanup(payload: PrivacyCleanupAction, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    async with lightning_backends.CONFIG_LOCK, lightning_backends.PAYMENT_LOCK, NOSTR_SECRET_STORE_LOCK:
        store = _privacy_store()
        try:
            if payload.action == "cancel":
                store.cancel()
            else:
                if not payload.confirmed:
                    raise HTTPException(400, "Explicit deletion confirmation is required.")
                await _require_current_ui_password_async(request, payload.password)
                # A second runtime config path may contain stale backend data.
                from backend import config
                if CONFIG_JSON_PATH.resolve() != Path(config.CONFIG_PATH).resolve():
                    raise privacy_cleanup.CleanupBlocked("Configuration paths differ")
                store.schedule(payload.backend_id)
        except (privacy_cleanup.CleanupBlocked, OSError, ValueError, sqlite3.Error, KeyError):
            raise HTTPException(409, {"code":"privacy_blocked", "message":"Privacy cleanup is blocked. Review pending operations, app backups and storage before retrying."}) from None
    return JSONResponse(_backend_setup_state(load_config()), headers=_no_store_headers())


def _lnd_binding_summary(cfg):
    return _lightning_binding_summary(cfg, lightning_backends.LND_ID)


def _lightning_binding_summary(cfg, backend_id):
    from backend.nwc import load_connection_metadata

    aliases = sorted(name for name, alias in (cfg.get("aliases") or {}).items()
                     if alias.get("backend_id", lightning_backends.LND_ID) == backend_id)
    with _db_conn() as conn:
        offers = conn.execute("""SELECT COUNT(*) FROM (
            SELECT h.offer FROM offer_history h LEFT JOIN backend_objects o
                ON o.object_type='offer' AND o.identifier=h.offer
            WHERE COALESCE(o.backend_id, ?) = ?
            UNION SELECT identifier FROM backend_objects WHERE object_type='offer' AND backend_id=?
        )""", (lightning_backends.LND_ID, backend_id, backend_id)).fetchone()[0]
        dns = [row[0] for row in conn.execute("""SELECT DISTINCT h.address FROM history_bip353 h
            JOIN offer_history offers ON offers.id=h.history_id
            LEFT JOIN backend_objects o ON o.object_type='offer' AND o.identifier=offers.offer
            WHERE COALESCE(o.backend_id, ?) = ? ORDER BY h.address""",
            (lightning_backends.LND_ID, backend_id))]
    return {
        "offers": offers,
        "aliases": aliases,
        "addresses": sorted(set(dns + ([
            get_public_bolt12_address(), get_public_lnurl_address(),
        ] if _public_receiving_backend_id(cfg) == backend_id else [])) - {""}),
        "nwc": sorted(str(c.get("name") or "NWC") for c in load_connection_metadata()
                      if c.get("backend_id", lightning_backends.LND_ID) == backend_id),
    }


class LndConnectionAction(BaseModel):
    action: Literal["add", "pause", "resume", "remove"]
    revision: str | None = None
    expected_backend_id: str | None = None
    phoenixd_revision: str | None = None
    bindings: dict | None = None
    hide_alias_pages: bool | None = None


def _lnd_setup_error(code, message, status=409, *, message_key=None):
    detail = {"code": f"lnd_error_{code}", "message": message}
    if message_key:
        detail["message_key"] = message_key
    return HTTPException(status, detail)


@app.get("/api/setup/lightning-backend/lnd")
async def lnd_deactivation_preview(request: StarletteRequest):
    require_pay_auth(request)
    try:
        bindings = _lnd_binding_summary(load_config())
    except (OSError, RuntimeError, ValueError):
        raise _lnd_setup_error("keys", "LND bindings could not be verified. Restore the original Nostr and NWC keys from backup.") from None
    return JSONResponse(bindings, headers=_no_store_headers())


def _assert_lnd_idle():
    if nwc_budget.BudgetStore(_db_conn).pending(lightning_backends.LND_ID):
        raise _lnd_setup_error("payments", "Resolve reserved NWC payments on the original LND node before deactivation.")
    now = int(time.time())
    with _db_conn() as conn:
        if conn.execute("""SELECT 1 FROM amp_payment_attempts a
            WHERE a.state IN ('prepared','submitted','in_flight') AND NOT EXISTS (
                SELECT 1 FROM tx_history h WHERE h.backend_id=a.backend_id
                AND h.direction='outgoing' AND h.status='pending'
                AND h.payment_hash=COALESCE(a.set_id,'amp-outgoing-'||a.attempt_id))""").fetchone():
            raise _lnd_setup_error("payments", "Unresolved AMP payment journal requires investigation.")
        for table in ("wallet_intents", "wallet_accelerations"):
            if conn.execute(f"""SELECT 1 FROM {table} WHERE backend_id=? AND
                (status IN ('sending','unknown') OR (status='prepared' AND expires_at>?)) LIMIT 1""",
                (lightning_backends.LND_ID, now)).fetchone():
                raise _lnd_setup_error("onchain", "Finish, cancel or resolve LND on-chain transactions in Wallet before deactivation.")
        for row in conn.execute("""SELECT data FROM wallet_intents
            WHERE backend_id=? AND status='prepared' AND expires_at<=? AND expires_at>?""",
            (lightning_backends.LND_ID, now, now - 60)):
            if json.loads(row["data"]).get("leases"):
                raise _lnd_setup_error("locks", "Wait for the expired LND quote’s temporary coin locks to clear, then retry.")


def _has_lnd_history():
    with _db_conn() as conn:
        return any(conn.execute(f"SELECT 1 FROM {table} WHERE backend_id=? LIMIT 1",
                                (lightning_backends.LND_ID,)).fetchone()
                   for table in ("tx_history", "wallet_intents", "wallet_accelerations", "amp_payment_attempts"))


def _pending_lnd_payments(payment_hash=None):
    query = """SELECT * FROM tx_history WHERE backend_id=? AND direction='outgoing' AND status='pending'"""
    params = [lightning_backends.LND_ID]
    if payment_hash is not None:
        query += " AND payment_hash=?"
        params.append(payment_hash)
    with _db_conn() as conn:
        return [dict(row) for row in conn.execute(query, params)]


async def _track_lnd_payment(payment_hash):
    """Read the first current state; an in-flight stream must not hold Setup open."""
    encoded = base64.urlsafe_b64encode(bytes.fromhex(payment_hash)).decode("ascii")
    headers = {"Grpc-Metadata-macaroon": _read_macaroon_hex(LND_MACAROON_PATH)}
    async with httpx.AsyncClient(timeout=5, verify=_lnd_rest_verify_setting()) as client:
        async with client.stream("GET", f"{LND_REST_URL}/v2/router/track/{encoded}",
                                 headers=headers, params={"no_inflight_updates": False}) as response:
            async for line in response.aiter_lines():
                if not line.strip():
                    continue
                data = _lnd_payment_response(line)
                code, message = _lnd_rpc_error(data)
                if response.status_code in {200, 404} and code == "5" and message == "payment isn't initiated":
                    return True, None
                if response.is_success and _normalize_payment_hash(data.get("payment_hash")) == payment_hash:
                    return False, data
                break
    return False, None


def _verified_local_bolt11(row, node_id):
    from bolt11 import decode

    invoice = row.get("identifier") or ""
    if row["type"] not in {"invoice", "payment"} or not invoice.lower().startswith("ln"):
        return False
    try:
        decoded = decode(invoice)
        return decoded.payment_hash == row["payment_hash"] and decoded.payee == node_id
    except Exception:
        return False


async def _check_pending_lnd_payment(row, info, lnd, listed=None):
    payment_hash = row["payment_hash"]
    if row.get("method") == "amp":
        return await _check_pending_amp_payment(payment_hash, info, listed)
    if not re.fullmatch(r"[0-9a-f]{64}", payment_hash):
        return "lnd_reconcile_no_hash"
    node_id = _lnd_node_id(info)
    try:
        raw = json.loads(row.get("raw_json") or "{}")
        recorded_node = raw.get("lnd_node_id")
        if recorded_node and (recorded_node != node_id or
                              raw.get("lnd_network") not in (None, _lnd_network(info))):
            return "lnd_reconcile_identity"
    except (ValueError, AttributeError):
        return "lnd_reconcile_unknown"
    local_invoice = _verified_local_bolt11(row, node_id)
    if not (recorded_node or lnd.get("node_id") or local_invoice):
        return "lnd_reconcile_identity"
    try:
        absent, payment = (False, listed) if listed else await _track_lnd_payment(payment_hash)
        if payment:
            status = _lnd_payment_status(payment)
            if status in {"FAILED", "SUCCEEDED"}:
                if status == "FAILED":
                    _finish_lnd_submission(payment_hash, "failed", payment)
                    return "lnd_reconcile_failed"
                _finish_lnd_submission(payment_hash, "settled", payment,
                                       fee_sat=_lnd_amount_field(payment, "fee_sat"),
                                       amount_sat=_lnd_amount_field(payment, "value_sat"))
                return "lnd_reconcile_settled"
            if status in {"IN_FLIGHT", "INITIATED"}:
                return "lnd_reconcile_inflight"
        if absent and local_invoice:
            # This is the receiving invoice of a self-payment. A canceled,
            # unsettled invoice cannot have paid out, even if old payment
            # records are missing. An incoming settlement is never used as
            # proof of outgoing settlement.
            invoice = await _lookup_lnd_invoice_unlocked(payment_hash)
            if (_normalize_payment_hash(invoice.get("r_hash")) == payment_hash
                    and str(invoice.get("state")) in {"CANCELED", "2"}
                    and invoice.get("settled") is False
                    and invoice.get("payment_request", "").lower() == row["identifier"].lower()):
                _finish_lnd_submission(payment_hash, "failed", {
                    "lnd_reconciliation": "canceled_self_invoice", "invoice_state": "CANCELED",
                    "tracking_code": 5,
                })
                return "lnd_reconcile_failed"
    except (HTTPException, httpx.HTTPError, OSError, ValueError, TypeError, AttributeError):
        return "lnd_reconcile_unknown"
    return "lnd_reconcile_absent" if absent else "lnd_reconcile_unknown"


async def _verify_lnd_connection(lnd, *, require_binding=False):
    try:
        info = await _lnd_getinfo(allow_disabled=True)
        _lnd_node_id(info)
    except (HTTPException, httpx.HTTPError, ValueError, OSError):
        raise _lnd_setup_error("node", "The original LND node could not be verified. Check its connection and credentials.") from None
    if (require_binding and not lnd.get("node_id")) or not _lnd_identity_matches(info, lnd):
        raise _lnd_setup_error("node", "LND node identity changed. Reconnect the original node. Existing bindings were preserved.")
    return info


class LndPaymentCheck(BaseModel):
    payment_hash: str = Field(pattern=r"^(?:[0-9a-f]{64}|amp-outgoing-[0-9a-f]{64}|(?:bip353|bolt12)-outgoing-(?:[0-9]{1,12}|[0-9a-f]{32}))$")


@app.post("/api/lightning/lnd/reconcile")
async def reconcile_lnd_payment(payload: LndPaymentCheck, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    async with lightning_backends.CONFIG_LOCK:
        with lightning_backends.lnd_maintenance():
            _require_lnd_enabled()
            rows = _pending_lnd_payments(payload.payment_hash)
            if not rows:
                code = "lnd_reconcile_changed"
            else:
                lnd = lightning_backends.lnd_state(load_config())
                try:
                    async with asyncio.timeout(12):
                        info = await _verify_lnd_connection(lnd)
                        code = await _check_pending_lnd_payment(rows[0], info, lnd)
                except TimeoutError:
                    code = "lnd_reconcile_unknown"
    return JSONResponse({"code": code}, headers=_no_store_headers())


async def _assert_no_lnd_payments_in_flight(pending_hashes=()):
    matches = {}
    offset = 0
    try:
        channel_info = await app.state.wallet_service._request_lnd("GET", "/v1/channels")
        channels = channel_info["channels"]
        if not isinstance(channels, list):
            raise ValueError("Invalid LND channel list")
        if any(channel.get("pending_htlcs") for channel in channels):
            raise _lnd_setup_error("payments", "Resolve the pending incoming or outgoing HTLCs on the original LND node first.",
                                   message_key="lnd_error_htlcs")
        while True:
            page = await _request_lnd_payments(include_incomplete=True, index_offset=offset)
            payments = page["payments"]
            if not isinstance(payments, list):
                raise ValueError("Invalid payment list")
            for payment in payments:
                if _lnd_payment_status(payment) not in {"SUCCEEDED", "FAILED"}:
                    raise _lnd_setup_error("payments", "Resolve in-flight or unconfirmed payments on the original LND node first.",
                                           message_key="lnd_error_inflight")
                payment_hash = _normalize_payment_hash(payment.get("payment_hash") or payment.get("payment_hash_hex"))
                if payment_hash in pending_hashes:
                    matches[payment_hash] = payment
            if len(payments) < 200:
                return matches
            next_offset = int(page["last_index_offset"])
            if next_offset <= offset:
                raise ValueError("Invalid payment cursor")
            offset = next_offset
    except HTTPException as exc:
        if exc.status_code == 409:
            raise
    except (OSError, ValueError, KeyError, TypeError, AttributeError, httpx.HTTPError):
        pass
    raise _lnd_setup_error("payments", "Could not verify that the original LND node has no in-flight payments.",
                           message_key="lnd_error_payment_check")


async def _assert_lnd_coins_unlocked():
    # A cancelled funding request may have leased inputs before our SQLite
    # quote was written. Inspect LND's leases while the operation gate is closed.
    try:
        result = await app.state.wallet_service._request_lnd("POST", "/v2/wallet/utxos/leases", {})
        leases = result.get("locked_utxos", [])
        if not isinstance(leases, list):
            raise ValueError("Invalid LND lease list")
        locked = any(int(lease["expiration"]) > time.time() for lease in leases)
    except (OSError, httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError, HTTPException):
        raise _lnd_setup_error("locks", "Could not verify LND coin locks. Check WalletKit access before deactivating.") from None
    if locked:
        raise _lnd_setup_error("locks", "LND has temporarily locked coins. Finish or cancel the wallet operation, or wait for its lock to expire.")


@app.post("/api/setup/lightning-backend/lnd")
async def manage_lnd_connection(payload: LndConnectionAction, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    async with lightning_backends.CONFIG_LOCK, NOSTR_SECRET_STORE_LOCK:
        _assert_no_pending_privacy_cleanup()
        cfg = load_config()
        expected_config = copy.deepcopy(cfg)
        settings = lightning_backends.state(cfg)
        lnd = settings["lnd"]
        if payload.revision != lnd.get("revision") or payload.expected_backend_id != settings["active"]:
            raise _lnd_setup_error("stale", "The backend settings changed. Reload Setup and try again.")
        adding = payload.action == "add"
        resuming = payload.action == "resume"
        removing = payload.action == "remove"
        deactivating = payload.action in {"pause", "remove"}
        if adding and not lnd.get("removed"):
            raise _lnd_setup_error("stale", "LND is already attached. Reload Setup and try again.")
        if resuming and (lnd.get("removed") or lnd["enabled"]):
            raise _lnd_setup_error("stale", "The LND state changed. Reload Setup and try again.")
        if payload.action == "pause" and not lnd["enabled"]:
            raise _lnd_setup_error("stale", "The LND state changed. Reload Setup and try again.")
        if removing and lnd.get("removed") and not lightning_backends.lnd_access_requested(cfg):
            raise _lnd_setup_error("stale", "The LND integration is already removed.")

        if adding:
            bindings = _confirm_lnd_bindings(payload.bindings)
            if not lnd.get("node_id") and (any(bindings.values()) or _has_lnd_history()):
                raise _lnd_setup_error("node", "Restore the original LND binding from backup before reattaching.")
        if adding and not _lnd_is_configured():
            if not LND_ACCESS_MANAGED:
                raise _lnd_setup_error("access", "Configure LND access in your deployment first.")
            if lightning_backends.lnd_access_requested(cfg):
                raise _lnd_setup_error("access", "The platform has not provided LND access yet.")
            # The app cannot grant itself dependency credentials. Persist the
            # explicit request so a capable platform can rebuild the container
            # with the LND mount; the user still confirms Add after restart.
            lnd.update({
                "enabled": False,
                "removed": True,
                "access_requested": True,
                "revision": secrets.token_hex(16),
            })
            settings["lnd"] = lnd
            cfg["lightning_backend"] = settings
            save_config(cfg, expected_lnd_revision=payload.revision, expected_config=expected_config)
            result = _backend_setup_state(load_config())
            result["lnd_provisioning_required"] = True
            return JSONResponse(result, status_code=202, headers=_no_store_headers())

        offline_removal = removing and not lnd["enabled"]
        if not offline_removal and not _lnd_is_configured():
            raise _lnd_setup_error("node", "Connect the original LND node and restore its configuration first.")
        with lightning_backends.lnd_maintenance():
            if deactivating and not offline_removal:
                phoenix = lightning_backends.connected_phoenixd(cfg)
                if phoenix:
                    if settings["active"] != phoenix["id"]:
                        raise HTTPException(409, {"code": "lnd_select_phoenix", "message": "Select and save Phoenixd as the active backend before deactivating LND."})
                    if payload.phoenixd_revision != phoenix.get("revision"):
                        raise _lnd_setup_error("stale", "The Phoenixd connection changed. Reload Setup and try again.")
                    try:
                        await lightning_backends.checked_client(phoenix)
                    except HTTPException:
                        raise _lnd_setup_error("phoenix", "The active Phoenixd wallet could not be verified.") from None
                _assert_lnd_idle()
            if not adding and (payload.bindings is not None or deactivating):
                _confirm_lnd_bindings(payload.bindings)
            if offline_removal:
                _assert_lnd_idle()
                if _pending_lnd_payments():
                    raise _lnd_setup_error("payments", "Resolve pending LND payments before removal.")
                if not lnd["removed"]:
                    try:
                        _verify_local_nostr_store()
                    except (OSError, ValueError, RuntimeError, KeyError):
                        raise _lnd_setup_error("keys", "The migrated local key store could not be verified.") from None
                identity = {key: lnd[key] for key in ("node_id", "network") if key in lnd}
            else:
                info = await _verify_lnd_connection(lnd, require_binding=resuming)
                identity = {"node_id": _lnd_node_id(info), "network": _lnd_network(info)}
                if adding and not identity["network"]:
                    raise _lnd_setup_error("node", "LND did not report its network.")
            if deactivating and not offline_removal:
                try:
                    async with asyncio.timeout(30):
                        pending = _pending_lnd_payments()
                        matches = await _assert_no_lnd_payments_in_flight({row["payment_hash"] for row in pending})
                        for row in pending:
                            await _check_pending_lnd_payment(row, info, lnd, matches.get(row["payment_hash"]))
                except TimeoutError:
                    raise _lnd_setup_error("payments", "LND payment verification timed out. Retry when the node is responsive.",
                                           message_key="lnd_error_payment_check") from None
                if _pending_lnd_payments():
                    raise _lnd_setup_error("payments", "Resolve pending or unconfirmed LND payments in Lightning History before deactivation.")
                await _assert_lnd_coins_unlocked()
                try:
                    _confirm_lnd_bindings(payload.bindings)
                    await _rewrap_nostr_store_for_lnd_deactivation()
                except HTTPException:
                    raise
                except (OSError, ValueError, RuntimeError, KeyError, httpx.HTTPError):
                    raise _lnd_setup_error("keys", "LND remains enabled. The original Nostr or NWC keys could not be verified or migrated. Restore the original node, keys and app backup before trying again.") from None
                _confirm_lnd_bindings(payload.bindings)
            if not cfg.get("public_receiving_backend_id"):
                if not lnd["removed"]:
                    cfg["public_receiving_backend_id"] = _public_receiving_backend_id(cfg)
                elif adding:
                    cfg["public_receiving_backend_id"] = (
                        _public_receiving_backend_id(cfg) or lightning_backends.LND_ID
                    )
            settings["lnd"] = {
                "enabled": adding or resuming,
                "removed": removing,
                "access_requested": not removing,
                **identity,
                "revision": secrets.token_hex(16),
            }
            if lnd.get("local_key_required", bool(lnd.get("node_id") and lnd.get("revision"))) or (
                deactivating and not lnd["removed"]
            ):
                settings["lnd"]["local_key_required"] = True
            else:
                settings["lnd"]["local_key_required"] = False
            settings["lnd"]["alias_pages_hidden"] = (
                bool(lnd.get("alias_pages_hidden", True))
                if adding or resuming or payload.hide_alias_pages is None else payload.hide_alias_pages
            )
            if adding or resuming:
                settings["lnd"]["resumed_at"] = int(time.time())
                phoenix = lightning_backends.connected_phoenixd(cfg)
                active = settings.get("active")
                if active != lightning_backends.LND_ID and not (
                    phoenix and active == phoenix["id"]
                ):
                    settings["active"] = lightning_backends.LND_ID
            elif settings.get("active") == lightning_backends.LND_ID:
                phoenix = lightning_backends.connected_phoenixd(cfg)
                settings["active"] = phoenix["id"] if phoenix else None
            if removing:
                settings["lnd"]["removed_at"] = int(time.time())
            cfg["lightning_backend"] = settings
            try:
                save_config(cfg, expected_lnd_revision=payload.revision, expected_config=expected_config)
            except OSError:
                raise HTTPException(503, "Could not confirm that the LND setting was saved. Reload Setup before retrying.") from None
    if adding or resuming:
        _start_wallet_workers()
        app.state.lnd_history_sync_completed = 0
    if supervisor := getattr(app.state, "lndk_supervisor", None):
        await asyncio.shield(supervisor.reconcile())
    await asyncio.shield(reload_nwc_runtime())
    NOSTR_ZAP_WAKE_EVENT.set()
    return JSONResponse(_backend_setup_state(load_config()), headers=_no_store_headers())


def _confirm_lnd_bindings(expected):
    try:
        bindings = _lnd_binding_summary(load_config())
    except (OSError, RuntimeError, ValueError):
        raise _lnd_setup_error("keys", "LND bindings could not be verified. Restore the original keys from backup.") from None
    if expected != bindings:
        raise _lnd_setup_error("stale", "LND bindings changed. Review them and confirm again.")
    return bindings


class PhoenixLnurlAction(BaseModel):
    backend_id: str
    lnurl: str = Field(min_length=5)
    action: Literal['withdraw', 'auth']


@app.post('/api/lightning/lnurl-info')
async def lnurl_action_info(payload: PhoenixLnurlAction, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    from backend.lnurl_actions import lnurl_url
    url = lnurl_url(payload.lnurl, _decode_lnurl_bech32)
    from urllib.parse import parse_qs
    parsed = urlparse(url)
    return {'domain': parsed.hostname, 'action': 'auth' if parse_qs(parsed.query).get('tag') == ['login'] else 'unknown'}


@app.post('/api/lightning/lnurl-inspect')
async def inspect_lnurl_withdraw(payload: PhoenixLnurlAction, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    from backend.lnurl_actions import lnurl_url, action_error
    url = lnurl_url(payload.lnurl, _decode_lnurl_bech32)
    try:
        async with httpx.AsyncClient(timeout=15, follow_redirects=False) as client:
            response = await client.get(url)
    except httpx.HTTPError as exc:
        error = action_error(exc, 'App server', 'withdraw')
        error.detail = f'Metadata ({urlparse(url).netloc}): {error.detail}'
        raise error from None
    # Metadata only: never call the callback or create an invoice here.
    try:
        metadata = response.json()
        if not isinstance(metadata, dict):
            metadata = {}
    except ValueError:
        metadata = {}
    callback = urlparse(str(metadata.get('callback') or ''))
    return {'host': urlparse(url).netloc, 'http_status': response.status_code,
            'content_type': response.headers.get('content-type', '').split(';')[0],
            'html': 'html' in response.headers.get('content-type', '').lower(),
            'tag': metadata.get('tag') if metadata.get('tag') in ('withdrawRequest', 'payRequest', 'login') else '',
            'callback_host': callback.netloc if callback.scheme in ('http', 'https') else ''}


@app.post('/api/lightning/lnurl-action')
@app.post('/api/phoenixd/lnurl-action')
async def phoenix_lnurl_action(payload: PhoenixLnurlAction, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    instance = lightning_backends.selected(load_config(), payload.backend_id)
    if not instance:
        from backend import lnurl_actions
        import sys
        try:
            async with _lnd_access():
                return {'result': await lnurl_actions.execute(sys.modules[__name__], payload.lnurl, payload.action)}
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            raise lnurl_actions.action_error(exc, 'LND', payload.action) from None
    client, _ = await lightning_backends.checked_client(instance)
    try:
        if payload.action == 'auth':
            return {'result': await client.lnurl_auth(payload.lnurl)}
        result = await client.lnurl_withdraw(payload.lnurl)
    except (httpx.HTTPError, ValueError) as exc:
        from backend.lnurl_actions import action_error
        raise action_error(exc, 'Phoenixd', payload.action) from None
    from bolt11 import decode
    try:
        decoded = decode(result['invoice'])
    except Exception:
        raise HTTPException(502, 'Invalid Phoenixd withdraw response') from None
    _phoenix_backend(instance).store({
        'backend_id': instance['id'], 'payment_hash': decoded.payment_hash,
        'direction': 'incoming', 'type': 'invoice', 'method': 'lnurl',
        'origin': 'web', 'amount_sat': int(decoded.amount_msat or 0) // 1000,
        'status': 'pending', 'identifier': payload.lnurl,
        'memo': result.get('description') or '', 'created_at': str(int(time.time())),
        'raw_json': {**result, 'payment_request': result['invoice']},
    })
    return {'result': result}


@app.post("/api/setup/lightning-backend/test")
async def test_lightning_backend(payload: dict, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    updated = await lightning_backends.configure(load_config(), payload)
    return {"ok": True, "node_id": updated["lightning_backend"]["phoenixd"]["node_id"]}


@app.post("/api/setup/lightning-backend")
async def save_lightning_backend(payload: dict, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    async with lightning_backends.CONFIG_LOCK, lightning_backends.PAYMENT_LOCK:
        _assert_no_pending_privacy_cleanup()
        cfg = load_config()
        expected_config = copy.deepcopy(cfg)
        had_wallet = bool(_lnd_is_enabled(cfg) or lightning_backends.connected_phoenixd(cfg))
        current = lightning_backends.state(cfg)
        expected = {
            "expected_backend_id": current["active"],
            "expected_lnd_revision": current["lnd"].get("revision"),
            "expected_phoenixd_revision": (current["phoenixd"] or {}).get("revision"),
        }
        if any(field in payload and payload[field] != value for field, value in expected.items()):
            raise HTTPException(409, "Lightning backend changed. Reload before switching.")
        if payload.get("active") == "lnd-default" and not payload.get("url") and not payload.get("password"):
            settings = lightning_backends.state(cfg)
            settings["active"] = "lnd-default"
        else:
            updated = await lightning_backends.configure(cfg, payload)
            settings = updated["lightning_backend"]
        if settings["active"] == "lnd-default":
            if not _lnd_is_enabled(cfg):
                raise HTTPException(409, "LND is missing or deactivated. Resume the original node before selecting it.")
            if settings["lnd"].get("node_id"):
                await _lnd_getinfo()
        if not cfg.get("public_receiving_backend_id"):
            if _lnd_is_enabled(cfg) or had_wallet:
                cfg["public_receiving_backend_id"] = _public_receiving_backend_id(cfg)
            elif settings.get("phoenixd"):
                cfg["public_receiving_backend_id"] = settings["phoenixd"]["id"]
        cfg["lightning_backend"] = settings
        phoenixd = lightning_backends.connected_phoenixd(cfg)
        cfg = save_config(cfg, expected_config=expected_config)
        if phoenixd:
            companion_push.phoenixd_push_start(DB_PATH, settings['phoenixd']['id'])
        if not had_wallet and phoenixd:
            _start_wallet_workers()
    return JSONResponse(_backend_setup_state(cfg), headers=_no_store_headers())


class PhoenixConnectionAction(BaseModel):
    action: Literal['pause', 'resume', 'remove']
    backend_id: str
    revision: str | None = None
    delete_history: bool = False
    hide_alias_pages: bool | None = None
    delete_publications: bool = False
    bindings: dict | None = None


@app.get("/api/setup/lightning-backend/phoenixd")
async def phoenix_connection_preview(request: StarletteRequest):
    require_pay_auth(request)
    cfg = load_config()
    instance = lightning_backends.state(cfg)["phoenixd"]
    if not instance:
        raise HTTPException(409, "The Phoenixd connection has changed.")
    try:
        bindings = _lightning_binding_summary(cfg, instance["id"])
    except (OSError, RuntimeError, ValueError):
        raise _lnd_setup_error("keys", "Phoenixd bindings could not be verified. Restore the original keys from backup.") from None
    return JSONResponse({"bindings": bindings, "backend_id": instance["id"], "revision": instance.get("revision")},
                        headers=_no_store_headers())


async def _delete_phoenixd_publications(cfg, backend_id):
    """Withdraw only locally tracked publications for the selected wallet."""
    expected_config = copy.deepcopy(cfg)
    aliases = {
        name: alias for name, alias in (cfg.get('aliases') or {}).items()
        if alias.get('backend_id') == backend_id
    }
    with _db_conn() as conn:
        registered_offers = {row[0] for row in conn.execute(
            "SELECT identifier FROM backend_objects WHERE object_type='offer' AND backend_id=?",
            (backend_id,),
        )}
    offers = registered_offers | {alias['last_offer'] for alias in aliases.values() if alias.get('last_offer')}
    cloudflare = _saved_cloudflare_config(cfg)
    records: dict[str, set[str]] = {}
    unverified = set()
    for name, alias in aliases.items():
        if offer := alias.get('last_offer'):
            if alias.get('dns_zone_id'):
                dns_names = {alias.get('dns_name')} - {None, ''}
                if (alias['dns_zone_id'] != cloudflare['zone_id']
                        or _normalize_dns_txt_record(str(alias.get('dns_content') or ''))
                           != _normalize_dns_txt_record(build_bip353_txt_value(offer))):
                    unverified.update(dns_names)
                    continue
            else:
                dns_names = {alias.get('dns_name'), _alias_dns_name(name)} - {None, ''}
                if cloudflare['zone_name']:
                    # Historical zone-root publications with no recorded scope.
                    dns_names.add(f"{name}.user._bitcoin-payment.{cloudflare['zone_name']}")
            for dns_name in dns_names:
                records.setdefault(dns_name, set()).add(offer)
    for item in list_all_history_bip353():
        if item['offer'] in offers and item['dns_name']:
            if ((item.get('dns_zone_id') or item.get('published_offer'))
                    and (item.get('dns_zone_id') != cloudflare['zone_id']
                         or item.get('published_offer') != item['offer'])):
                unverified.add(item['dns_name'])
                continue
            records.setdefault(item['dns_name'], set()).add(item['offer'])
    for name in unverified:
        records.pop(name, None)

    dns_mode = cfg.get('dns_mode')
    # The public Setup address is managed separately from generated offers and aliases.
    username, separator, domain = str(cfg.get('public_bolt12_address') or '').strip().lower().partition('@')
    if separator and username and domain:
        public_dns_name = f'{username}.user._bitcoin-payment.{domain.rstrip(".")}'
        records = {
            name: expected_offers for name, expected_offers in records.items()
            if name.rstrip('.').lower() != public_dns_name
        }

    manual_dns = sorted(unverified)
    if records and dns_mode == 'cloudflare':
        cf = _require_cloudflare_config(cloudflare)
        for name, expected_offers in sorted(records.items()):
            if not name.rstrip('.').lower().endswith('.' + cf['zone_name']):
                manual_dns.append(name)
                continue
            deleted = await _cloudflare_delete_txt_record(name=name, cloudflare_config=cf,
                                                          expected_offers=expected_offers, recheck=True)
            if deleted.get('retained_bolt12'):
                manual_dns.append(name)
    elif records:
        manual_dns = sorted(set(manual_dns) | set(records))

    # Keep local ownership data available for retry if any DNS request failed.
    latest = copy.deepcopy(expected_config)
    current_aliases = latest.get('aliases') or {}
    retired = set(latest.get('retired_payment_aliases', []))
    for name, alias in aliases.items():
        current = current_aliases.get(name) or {}
        if current.get('backend_id') == backend_id and current.get('last_offer') == alias.get('last_offer'):
            del current_aliases[name]
            retired.add(name)
    latest['aliases'] = current_aliases
    direct = latest.get('public_standard_offer')
    if isinstance(direct, dict) and direct.get('backend_id') == backend_id:
        latest['public_standard_offer'] = None
    latest['retired_payment_aliases'] = sorted(retired)
    latest = save_config(latest, expected_config=expected_config)
    with _db_conn() as conn:
        conn.executemany(
            "DELETE FROM history_bip353 WHERE history_id IN (SELECT id FROM offer_history WHERE offer=?)",
            ((offer,) for offer in offers),
        )
        conn.executemany("DELETE FROM offer_history WHERE offer=?", ((offer,) for offer in offers))
        # Keep ownership registered for safe retries and later setup operations.

    return latest, manual_dns


@app.post("/api/setup/lightning-backend/phoenixd")
async def manage_phoenix_connection(payload: PhoenixConnectionAction, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    if (payload.delete_history or payload.delete_publications) and payload.action != 'remove':
        raise HTTPException(400, 'Cleanup is available only when removing the connection.')

    manual_dns = []
    async with lightning_backends.CONFIG_LOCK, lightning_backends.PAYMENT_LOCK:
        _assert_no_pending_privacy_cleanup()
        cfg = load_config()
        expected_config = copy.deepcopy(cfg)
        settings = lightning_backends.state(cfg)
        instance = settings.get('phoenixd')
        if not instance or (instance['id'], instance.get('revision')) != (payload.backend_id, payload.revision):
            raise HTTPException(409, 'The Phoenixd connection has changed.')
        backend_id = instance['id']
        if payload.bindings is not None and payload.bindings != _lightning_binding_summary(cfg, backend_id):
            raise _lnd_setup_error("stale", "Phoenixd bindings changed. Review them and confirm again.")

        if payload.action == 'resume':
            if instance.get('paused'):
                await lightning_backends.checked_client(instance)
                instance.pop('paused')
                instance['revision'] = secrets.token_hex(16)
                active = settings.get("active")
                if active != backend_id and not (
                    active == lightning_backends.LND_ID
                    and _lnd_is_enabled(cfg)
                ):
                    settings["active"] = backend_id
                cfg['lightning_backend'] = settings
                cfg = save_config(cfg, expected_config=expected_config)
                companion_push.stop_phoenixd_deliveries(DB_PATH, backend_id)
                companion_push.phoenixd_push_start(DB_PATH, backend_id)
                _start_wallet_workers()
        else:
            if payload.delete_history:
                if nwc_budget.BudgetStore(_db_conn).pending(backend_id):
                    raise HTTPException(409, 'Resolve reserved NWC payments before deleting their history.')
                with _db_conn() as conn:
                    pending = conn.execute(
                        "SELECT 1 FROM tx_history WHERE backend_id=? AND direction='outgoing' AND status='pending' LIMIT 1",
                        (backend_id,),
                    ).fetchone()
                if pending:
                    raise HTTPException(409, 'Resolve pending Phoenixd payments before deleting their history.')

            cfg.setdefault('public_receiving_backend_id', _public_receiving_backend_id(cfg))
            instance['paused'] = True
            if payload.hide_alias_pages is not None:
                hidden = set(settings.get('hidden_phoenixd_aliases', []))
                if payload.hide_alias_pages:
                    hidden.add(backend_id)
                else:
                    hidden.discard(backend_id)
                settings['hidden_phoenixd_aliases'] = sorted(hidden)
            if settings['active'] == backend_id:
                settings['active'] = lightning_backends.LND_ID if _lnd_is_enabled(cfg) else None
            cfg['lightning_backend'] = settings
            cfg = save_config(cfg, expected_config=expected_config)
            # Persist the paused state first so an interrupted removal can be
            # retried without bringing the wallet back online.
            if payload.delete_publications:
                cfg, manual_dns = await _delete_phoenixd_publications(cfg, backend_id)
            companion_push.stop_phoenixd_deliveries(DB_PATH, backend_id, delete_history=payload.delete_history)
            if payload.action == 'remove':
                expected_config = copy.deepcopy(cfg)
                settings = lightning_backends.state(cfg)
                if instance.get('node_id'):
                    settings.setdefault('detached_phoenixd', {})[instance['node_id']] = backend_id
                settings['phoenixd'] = None
                cfg['lightning_backend'] = settings
                cfg = save_config(cfg, expected_config=expected_config)

    result = _backend_setup_state(cfg)
    if manual_dns:
        result['manual_dns_names'] = manual_dns
    return JSONResponse(result, headers=_no_store_headers())


@app.get("/api/setup/config")
def get_setup_config(request: StarletteRequest, response: Response = None):
    authenticated_setup = _is_pay_ui_enabled()
    if authenticated_setup:
        require_pay_auth(request)
    if response is not None:
        response.headers.update(_no_store_headers())

    cfg = load_config()
    # This is a settings view, never an export of the server configuration.
    # In particular, a hidden Setup panel must not receive saved credentials.
    result = {key: cfg.get(key, "") for key in (
        "public_bolt12_address", "public_lnurl_address", "lnurl_base_domain",
        "lnurl_base_url", "payment_mode", "dns_mode", "public_receiving_backend_id",
    )}
    cf = _saved_cloudflare_config(cfg)
    result["cloudflare"] = {key: cf[key] for key in ("enabled", "zone_name", "zone_id")}
    result["cloudflare"]["api_token_set"] = bool(cf["api_token"])
    result['bip353_base_domain'] = get_bip353_base_domain()
    result["receiving_addresses"] = _manager_receiving_addresses(cfg, include_zaps=authenticated_setup)
    result["allow_unsigned_bip353"] = _allow_unsigned_bip353(cfg)
    if authenticated_setup:
        result["address_privacy"] = _address_privacy(cfg)
        result["public_standard_offer"] = _public_standard_offer_status(cfg)
    result.update(_setup_public_fields(cfg, authenticated=authenticated_setup))
    result["lightning_backend"] = lightning_backends.public_state(cfg)
    return result


def _manager_receiving_addresses(cfg: dict[str, Any], *, include_zaps=False) -> dict[str, Any]:
    """Report the same owner the LNURL callback uses for the standard address."""
    lnurl, _ = _manager_standard_lnurl_binding(cfg, get_public_lnurl_address().strip())
    if include_zaps and lnurl["address"]:
        signer = _zap_activation_signer()
        alias = _address_username(lnurl["address"])
        lnurl["identity_status"] = _manager_identity_status(cfg, alias, signer)
        if lnurl["available"] and _lnurl_registration_configured(cfg):
            lnurl["zap_status"] = lnurl["identity_status"]["zap"]
    return {"bip353_address": get_public_bolt12_address().strip(), "lnurl": lnurl}


def _manager_standard_lnurl_binding(cfg: dict[str, Any], address: str):
    lnurl = {"address": address, "wallet": None, "available": None}
    owner = None
    username, _, domain = address.lower().partition("@")
    if domain and domain == get_lnurl_base_domain():
        try:
            target = _resolve_lnurl_alias(username, cfg)
        except HTTPException:
            lnurl["available"] = False
        else:
            owner = target.get("backend_id", _public_receiving_backend_id(cfg))
            lnurl["wallet"] = _receiving_wallet_name(owner)
            lnurl["available"] = not privacy_mode_enabled() and lightning_backends.can_issue_public_invoice(cfg, owner)
    return lnurl, owner


def _zap_activation_signer():
    try:
        return _nostr_server_pubkey_hex()
    except ValueError:
        return ""


def _zap_activation_status(cfg, alias, signer):
    if not _zap_configured(cfg, alias):
        return "off"
    _, pubkey = zap_notifications.identity_recipient(_get_identity_map(cfg), NOSTR_NAME_MAP, alias)
    if not signer or not _zap_public_key(pubkey):
        return "waiting"
    return "on" if _managed_zap_entry(cfg, alias) is not None else "legacy"


def _manager_nostr_published(cfg, alias, pubkey):
    """Last verified evidence only. Never fetch relays while listing addresses."""
    try:
        if not pubkey or zap_notifications.private_mode(cfg):
            return False
        evidence = _nip39_evidence(cfg, pubkey)
        if not evidence.get("head_confirmed") or evidence.get("pending") or "conflict_at" in evidence:
            return False
        tag = nip39.nip05_tag(_global_nip05_domain(cfg), alias)
        return any(nip39.nip05_claim(item) == tag
                   for item in nip39.identity_tags(evidence["head"]))
    except (HTTPException, ValueError, TypeError, KeyError):
        return False


def _manager_identity_status(cfg, alias, signer):
    """Authenticated, display-only projection; no public verification or mutation."""
    identities = _get_identity_map(cfg)
    entry = identities.get(alias, {})
    entry = entry if isinstance(entry, dict) else {}
    environment = NOSTR_NAME_MAP if isinstance(NOSTR_NAME_MAP, dict) else {}
    _, key = zap_notifications.identity_recipient(identities, environment, alias)
    associated = bool(_zap_public_key(key))
    # Match the name-specific NIP-05 resolver, not the Zap enable flag.
    nip05_key = entry.get("nostr_pubkey")
    if not nip05_key and entry.get("nip05_use_zap_identity") is True:
        nip05_key = key
    nip05 = bool(entry.get("nip05_enabled") and _global_nip05_domain(cfg)
                 and _zap_public_key(nip05_key))
    return {"associated": associated, "nip05_configured": nip05,
            "nostr_published": bool(nip05 and _zap_public_key(nip05_key) == _zap_public_key(key)
                                    and _manager_nostr_published(cfg, alias, _zap_public_key(key))),
            "zap": _zap_activation_status(cfg, alias, signer) if isinstance(NOSTR_NAME_MAP, dict) else "off"}


def _zap_configured(cfg, alias):
    identities = _get_identity_map(cfg)
    entry = identities.get(alias, {})
    if not isinstance(entry, dict):
        return False
    if entry.get("zap_managed") is True:
        return bool(entry.get("zap_enabled"))
    _, pubkey = zap_notifications.identity_recipient(identities, NOSTR_NAME_MAP, alias)
    return bool(entry.get("zap_enabled", True) and _zap_public_key(pubkey))


def _zap_activation_target(cfg, address):
    address = address.strip().lower()
    alias, _, domain = address.partition("@")
    standard = (cfg.get("public_lnurl_address") or PUBLIC_LNURL_ADDRESS).strip().lower()
    if (zap_notifications.private_mode(cfg) or not _lnurl_registration_configured(cfg)
            or domain != get_lnurl_base_domain(cfg) or not LNURL_USERNAME_RE.fullmatch(alias)
            or (alias not in (cfg.get("aliases") or {}) and address != standard)):
        raise HTTPException(409, detail={"code": "zap.activation.unavailable"})
    try:
        target = _resolve_lnurl_alias(alias, cfg)
    except HTTPException:
        raise HTTPException(409, detail={"code": "zap.activation.unavailable"}) from None
    owner = target.get("backend_id", _public_receiving_backend_id(cfg))
    if not lightning_backends.can_issue_public_invoice(cfg, owner):
        raise HTTPException(409, detail={"code": "zap.activation.unavailable"})
    return address, alias, owner


def _zap_activation_identities(cfg):
    identities = _get_identity_map(cfg)
    choices = {}
    for alias in sorted(identities.keys() | NOSTR_NAME_MAP.keys()):
        entry = identities.get(alias) or {}
        if not LNURL_USERNAME_RE.fullmatch(alias) or not isinstance(entry, dict):
            continue
        pubkey = _zap_public_key(entry.get("nostr_pubkey") or NOSTR_NAME_MAP.get(alias))
        if pubkey:
            choices[alias] = {"npub": _hex_pubkey_to_npub(pubkey), "relays": _identity_relays(identities, alias)}
    return choices


def _zap_identity_relay_editable(identities, source, pubkey):
    # Environment-only identities are not converted into stored profiles by
    # editing relays. Keep legacy identity ownership and publication unchanged.
    profile = identities.get(source)
    return bool(pubkey and isinstance(profile, dict)
                and _zap_public_key(profile.get("nostr_pubkey")) == pubkey)


def _validated_identity_relays(relays):
    try:
        cleaned = []
        for raw in relays:
            if len(raw.encode("utf-8")) > IDENTITY_RELAY_URL_MAX_LENGTH:
                raise ValueError("invalid relay length")
            relay = raw.strip()
            if not relay:
                continue
            _validate_nostr_relay_url(relay, IDENTITY_RELAY_URL_MAX_LENGTH)
            if "\\" in relay:
                raise ValueError("invalid relay URL")
            # The same WebSocket URI parser used by receipt publication.
            parse_nostr_relay_uri(relay)
            cleaned.append(relay)
        return list(dict.fromkeys(cleaned))
    except (ValueError, UnicodeError, websockets.exceptions.InvalidURI):
        raise HTTPException(422, detail={"code": "zap.activation.invalid_relays"}) from None


def _global_nip05_domain(cfg):
    # Only explicit inheritance may use the base for an unmaterialized value.
    policy = cfg.get("setup_domains") or {}
    inherited = (policy.get("sources") or {}).get("nip05_domain") == "inherited"
    return cfg.get("nip05_domain") or (policy.get("base_domain") if inherited else "") or ""


def _setup_nip05_associations(cfg):
    # Authenticated preview only; every association uses the same Setup domain.
    domain = _global_nip05_domain(cfg)
    return [{"alias": alias, "domain": domain, "enabled": bool(entry.get("nip05_enabled"))}
            for alias, entry in sorted(_get_identity_map(cfg).items())
            if isinstance(entry, dict) and (entry.get("nostr_pubkey")
                or entry.get("zap_identity_alias") or entry.get("nip05_enabled"))]


_REMOVED_IDENTITY = {"zap_managed": True, "zap_enabled": False, "nip05_enabled": False}
_IDENTITY_FIELDS = frozenset({"nostr_pubkey", "zap_identity_alias", "relays",
                              "nip05_use_zap_identity", *_REMOVED_IDENTITY})


def _zap_removal_state(cfg, alias):
    """Pure preview/commit guard. No queue maintenance or secret access."""
    identities = cfg.get("identity_map", {})
    nostr = cfg.get("nostr", {})
    file_map = nostr.get("name_map", {}) if isinstance(nostr, dict) else None
    state = {"present": True, "allowed": False, "scope": "profile", "dependents": 0}

    def blocked(reason):
        return {**state, "reason": "remove_" + reason}

    if not isinstance(identities, dict) or not isinstance(NOSTR_NAME_MAP, dict) or not isinstance(file_map, dict):
        return blocked("ambiguous")
    entry = identities.get(alias, {})
    if not isinstance(entry, dict):
        return blocked("ambiguous")
    reference = entry.get("zap_identity_alias")
    state["scope"] = "reference" if reference else "profile"
    # Also protect shadowed external mappings: removing a direct entry must
    # never reveal a legacy fallback or rewrite operator-owned configuration.
    if alias in NOSTR_NAME_MAP or alias in file_map:
        return blocked("external")
    if not (entry.get("nostr_pubkey") or reference):
        return {**state, "present": False, "reason": ""}
    if (CONFIG_JSON_PATH.resolve() != Path(backend_config.CONFIG_PATH).resolve()
            or os.getenv("NOSTR_NAME_MAP") not in (None, "")
            or set(entry) - _IDENTITY_FIELDS):
        return blocked("ambiguous")

    if reference == alias:
        return blocked("ambiguous")
    dependents = 0
    for item in identities.values():
        if not isinstance(item, dict):
            return blocked("ambiguous")
        # A corrupt field could also prevent the post-removal chooser from
        # rendering. Do not repair or discard another profile to get past it.
        if item.get("relays") and not isinstance(item["relays"], (list, str)):
            return blocked("ambiguous")
        ref = item.get("zap_identity_alias")
        if ref is not None and (not isinstance(ref, str) or
                                (ref and not LNURL_USERNAME_RE.fullmatch(ref))):
            return blocked("ambiguous")
        if ref == alias:
            dependents += 1
    state["dependents"] = dependents
    if dependents:
        return blocked("shared")
    if reference:
        profile = identities.get(reference, {})
        if (entry.get("nostr_pubkey") or not isinstance(profile, dict)
                or profile.get("zap_identity_alias")):
            return blocked("ambiguous")
    else:
        if not entry.get("nostr_pubkey"):
            return blocked("ambiguous")
    _, key = zap_notifications.identity_recipient(identities, NOSTR_NAME_MAP, alias)
    if not _zap_public_key(key):
        return blocked("ambiguous")
    for flag in ("zap_managed", "zap_enabled", "nip05_enabled", "nip05_use_zap_identity"):
        if flag in entry and type(entry[flag]) is not bool:
            return blocked("ambiguous")
    if "relays" in entry and (not isinstance(entry["relays"], list)
                            or any(not isinstance(url, str) for url in entry["relays"])):
        return blocked("ambiguous")

    # The aggregate NIP-05 relay map is keyed by pubkey (not alias). Do not
    # silently change another published identity's relay list on removal.
    candidate = {**cfg, "identity_map": {**identities, alias: _REMOVED_IDENTITY}}
    before = _nostr_well_known_data(cfg)
    after = _nostr_well_known_data(candidate)
    if (after["names"] != {name: pub for name, pub in before["names"].items() if name != alias}
            or any(before.get("relays", {}).get(pub) != after.get("relays", {}).get(pub)
                   for pub in after["names"].values())):
        return blocked("ambiguous")

    pending = cfg.get("pending_zaps")
    if pending is None:
        pending = {}
    if not isinstance(pending, dict) or _ZAP_QUEUE_IN_FLIGHT:
        return blocked("pending")
    for item in pending.values():
        if _zap_is_terminal(item):
            continue
        if not isinstance(item, dict):
            return blocked("pending")
        recorded = item.get("identity_alias")
        identifier = item.get("identifier")
        fallback = identifier.split("@", 1)[0].strip().lower() if isinstance(identifier, str) else ""
        if ((recorded not in (None, "") and (not isinstance(recorded, str) or not LNURL_USERNAME_RE.fullmatch(recorded)))
                or (identifier not in (None, "") and (not fallback or not LNURL_USERNAME_RE.fullmatch(fallback)))
                or (recorded and fallback and recorded != fallback)
                or not (recorded or fallback) or alias in (recorded, fallback)):
            return blocked("pending")
    return {**state, "allowed": True, "reason": ""}


async def _remove_zap_identity(payload):
    target = None

    def mutate(raw):
        nonlocal target
        # Match the snapshot used by GET while writing only the raw entry.
        cfg = backend_config._deep_merge(backend_config.DEFAULT_CONFIG, raw)
        _assert_no_pending_privacy_cleanup()
        if payload.revision != _setup_revision(cfg):
            raise HTTPException(409, detail={"code": "zap.activation.conflict"})
        target = _zap_activation_target(cfg, payload.address)
        alias = target[1]
        state = _zap_removal_state(cfg, alias)
        if not state["allowed"]:
            raise HTTPException(409, detail={"code": "zap.activation." + (state["reason"] or "remove_unavailable")})
        _, removed_key = zap_notifications.identity_recipient(_get_identity_map(cfg), NOSTR_NAME_MAP, alias)
        removed_pubkey = _zap_public_key(removed_key)
        raw["identity_map"][alias] = dict(_REMOVED_IDENTITY)
        remaining = _get_identity_map(raw)
        if removed_pubkey and not any(
            _zap_public_key(zap_notifications.identity_recipient(remaining, NOSTR_NAME_MAP, name)[1]) == removed_pubkey
            for name in set(remaining) | set(NOSTR_NAME_MAP)
        ):
            records = raw.get(nip39.EVIDENCE_KEY)
            if isinstance(records, dict):
                records.pop(removed_pubkey, None)
        return True

    # Check admission and pending queue while both guards are held. Neither
    # guard spans an await here; unrelated queue/credential writes are retained.
    try:
        with backend_config.zap_identity_admission_guard(exclusive=True):
            mutate_runtime_config(mutate)
    except OSError:
        raise HTTPException(503, detail={"code": "zap.activation.remove_failed"}) from None
    except (ValueError, TypeError):
        raise HTTPException(409, detail={"code": "zap.activation.remove_ambiguous"}) from None
    # The config is already committed. Never roll it back if runtime refresh
    # fails: that would overwrite later changes and resurrect authorization.
    try:
        refreshed = await _refresh_nostr_identity_access()
    except Exception as error:
        print(f"[Nostr identity] Relay access refresh failed: {type(error).__name__}", flush=True)
        refreshed = False
    if not refreshed:
        raise HTTPException(503, detail={"code": "zap.activation.remove_refresh_failed", "committed": True})
    return _zap_activation_view(load_config(), target)


def _zap_activation_view(cfg, target):
    address, alias, owner = target
    signer = _zap_activation_signer()
    identities = _get_identity_map(cfg)
    if not isinstance(NOSTR_NAME_MAP, dict):
        raise HTTPException(409, detail={"code": "zap.activation.remove_ambiguous"})
    source, key = zap_notifications.identity_recipient(identities, NOSTR_NAME_MAP, alias)
    pubkey = _zap_public_key(key)
    entry = identities.get(alias, {})
    profile = identities.get(source)
    profile = profile if isinstance(profile, dict) else {}
    domain = _global_nip05_domain(cfg)
    removal = _zap_removal_state(cfg, alias)
    # Display-only data from this authenticated snapshot; the deletion guard
    # and its count remain unchanged. Do not invent addresses for standalone
    # Nostr aliases that have no registered Lightning address.
    removal["references"] = []
    if removal["reason"] == "remove_shared":
        lnurl_domain = address.rsplit("@", 1)[1]
        standard = (cfg.get("public_lnurl_address") or PUBLIC_LNURL_ADDRESS).strip().lower()
        registered = cfg.get("aliases") or {}
        for name, item in sorted(identities.items()):
            if isinstance(item, dict) and item.get("zap_identity_alias") == alias:
                candidate = f"{name}@{lnurl_domain}"
                removal["references"].append(
                    candidate if LNURL_USERNAME_RE.fullmatch(name)
                    and (name in registered or candidate == standard) else name
                )
    return JSONResponse({
        "address": address,
        "wallet": _receiving_wallet_name(owner),
        "revision": _setup_revision(cfg),
        "status": _zap_activation_status(cfg, alias, signer),
        "identity_status": _manager_identity_status(cfg, alias, signer),
        "zap_enabled": _zap_configured(cfg, alias),
        "signer_ready": bool(signer),
        "nip05_address": f"{alias}@{domain}" if domain else "",
        "nip05_default": bool(domain and setup_config.startos_public_domain(f"https://{domain}")),
        "nip05_enabled": isinstance(entry, dict) and bool(entry.get("nip05_enabled")),
        "identity": {"alias": source, "npub": _hex_pubkey_to_npub(pubkey),
                     "relays": _identity_relays(identities, source),
                     "relays_editable": _zap_identity_relay_editable(identities, source, pubkey),
                     "relays_inherited": not bool(profile.get("relays"))} if pubkey else None,
        "new_identity": not pubkey and not removal["present"] and alias not in identities and alias not in NOSTR_NAME_MAP,
        "identity_blocked": not isinstance(entry, dict) or (bool(key or entry.get("zap_identity_alias")) and not pubkey),
        "choices": {} if pubkey else _zap_activation_identities(cfg),
        "removal": removal,
    }, headers=_no_store_headers())


class ZapActivation(setup_config.SetupInput):
    address: str = Field(max_length=320)
    revision: str = Field(min_length=64, max_length=64)
    action: Literal["enable", "save", "initialize_signer", "remove"]
    confirmed: StrictBool
    zap_enabled: StrictBool | None = None
    nip05_enabled: StrictBool | None = None
    identity_alias: str = Field(default="", max_length=64)
    nostr_pubkey: str = Field(default="", max_length=128, repr=False)
    relays: list[StrictStr] | None = Field(default=None, max_length=20)


@app.get("/api/identity-config/zap")
def get_zap_activation(request: StarletteRequest, address: str = Query(max_length=320)):
    require_pay_auth(request)
    cfg = load_config()
    try:
        return _zap_activation_view(cfg, _zap_activation_target(cfg, address))
    except (ValueError, TypeError):
        raise HTTPException(409, detail={"code": "zap.activation.remove_ambiguous"}) from None


@app.post("/api/identity-config/zap")
async def set_zap_activation(payload: ZapActivation, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    _assert_no_pending_privacy_cleanup()
    if not payload.confirmed:
        raise HTTPException(422, detail={"code": "zap.activation.confirm_required"})
    if payload.action == "remove":
        if payload.model_fields_set - {"action", "address", "revision", "confirmed"}:
            raise HTTPException(422, detail={"code": "zap.activation.remove_invalid"})
        return await _remove_zap_identity(payload)
    cfg = load_config()
    if payload.revision != _setup_revision(cfg):
        raise HTTPException(409, detail={"code": "zap.activation.conflict"})
    target = _zap_activation_target(cfg, payload.address)
    if payload.action == "initialize_signer":
        if payload.relays is not None:
            raise HTTPException(422, detail={"code": "zap.activation.invalid_relays"})
        try:
            await _ensure_nostr_server_key_for_nwc(for_zaps=True)
        except (HTTPException, OSError, RuntimeError, ValueError):
            raise HTTPException(409, detail={"code": "zap.activation.signer_unavailable"}) from None
        return _zap_activation_view(cfg, target)
    zap_enabled = True if payload.action == "enable" else payload.zap_enabled
    nip05_enabled = payload.nip05_enabled
    if zap_enabled is None and nip05_enabled is None and payload.relays is None:
        raise HTTPException(422, detail={"code": "zap.activation.confirm_required"})
    if nip05_enabled is True and not _global_nip05_domain(cfg):
        raise HTTPException(409, detail={"code": "zap.activation.nip05_domain_required"})

    _, alias, _ = target
    identities = _get_identity_map(cfg)
    stored = identities.get(alias, {})
    if not isinstance(stored, dict):
        raise HTTPException(409, detail={"code": "zap.activation.identity_preserved"})
    entry = dict(stored)
    source, key = zap_notifications.identity_recipient(identities, NOSTR_NAME_MAP, alias)
    relays = None
    if payload.relays is not None:
        if payload.action != "save" or not _zap_identity_relay_editable(identities, source, _zap_public_key(key)):
            raise HTTPException(409, detail={"code": "zap.activation.relays_readonly"})
        relays = _validated_identity_relays(payload.relays)
    if key or entry.get("zap_identity_alias"):
        if ((zap_enabled is True or nip05_enabled is True) and not _zap_public_key(key)
                or payload.identity_alias or payload.nostr_pubkey):
            raise HTTPException(409, detail={"code": "zap.activation.identity_preserved"})
    elif zap_enabled is True or nip05_enabled is True:
        choices = _zap_activation_identities(cfg)
        if payload.identity_alias:
            if payload.nostr_pubkey or payload.identity_alias not in choices:
                raise HTTPException(422, detail={"code": "zap.activation.invalid_identity"})
            entry["zap_identity_alias"] = payload.identity_alias
        else:
            pubkey = _zap_public_key(payload.nostr_pubkey)
            if not pubkey:
                raise HTTPException(422, detail={"code": "zap.activation.invalid_identity"})
            npub = _hex_pubkey_to_npub(pubkey)
            if any(npub == choice["npub"] for choice in choices.values()):
                raise HTTPException(409, detail={"code": "zap.activation.choose_existing"})
            entry["nostr_pubkey"] = pubkey
        # A newly associated public key must not implicitly opt in to legacy Zaps.
        if zap_enabled is None:
            zap_enabled = False
    if zap_enabled is not None:
        entry.update(zap_managed=True, zap_enabled=zap_enabled)
    if nip05_enabled is not None:
        entry["nip05_enabled"] = nip05_enabled
        if nip05_enabled and not entry.get("nostr_pubkey"):
            entry["nip05_use_zap_identity"] = True
        else:
            entry.pop("nip05_use_zap_identity", None)
    elif zap_enabled is not None:
        entry.setdefault("nip05_enabled", False)
    updated = copy.deepcopy(cfg)
    # Relay-only saves must not materialize alias entries or change legacy
    # activation flags. A shared recipient profile owns its list.
    if zap_enabled is not None or nip05_enabled is not None:
        _put_identity_entry(updated, alias, entry)
    if relays is not None:
        profile = dict(_get_identity_map(updated).get(source, {}))
        profile["relays"] = relays
        _put_identity_entry(updated, source, profile)
    if zap_enabled is True and not _zap_activation_signer():
        # Validate the association first. The existing key-store lock ensures
        # concurrent attempts reuse one signer and never rotate an existing key.
        try:
            await _ensure_nostr_server_key_for_nwc(for_zaps=True)
        except (HTTPException, OSError, RuntimeError, ValueError):
            raise HTTPException(409, detail={"code": "zap.activation.signer_unavailable"}) from None
    try:
        saved = save_config(updated, expected_config=cfg, strict_setup=True)
    except HTTPException as error:
        if error.status_code == 409:
            raise HTTPException(409, detail={"code": "zap.activation.conflict"}) from None
        raise
    await _refresh_nostr_identity_access()
    return _zap_activation_view(saved, target)


_own_dnssec_status_cache = None
_own_dnssec_status_busy = False


@app.get("/api/bip353/dnssec-status")
async def own_bip353_dnssec_status(request: StarletteRequest):
    """Informational check of the configured standard address, not every alias.

    Never accept a query-supplied name or use this cache for payment validation.
    No periodic worker; at most one status query in flight, shared native limits.
    """
    global _own_dnssec_status_cache, _own_dnssec_status_busy
    require_pay_auth(request)

    def reply(status):
        return JSONResponse({"status": status}, headers=_no_store_headers())

    address = get_public_bolt12_address().strip().lower()
    if not address or address == backend_config.DEFAULT_CONFIG["public_bolt12_address"]:
        return reply("not_configured")
    try:
        bip353_dnssec.payment_names(address)
    except bip353_dnssec.ResolutionError:
        return reply("unavailable")
    if address.rsplit("@", 1)[-1].endswith((".local", ".onion", ".localhost")):
        return reply("not_configured")
    cached = _own_dnssec_status_cache
    if cached and cached[0] == address and time.monotonic() < cached[2]:
        return reply(cached[1])
    if _own_dnssec_status_busy:
        return reply("unavailable")
    _own_dnssec_status_busy = True
    try:
        try:
            # Always use the strict resolver here, even if payment compatibility
            # policy is later configurable. A DNS failure is not proof of no DNSSEC.
            await asyncio.to_thread(bip353_dnssec.resolve, address)
            status = "secure"
        except bip353_dnssec.ResolutionError as exc:
            status = exc.status if exc.status in {"bogus", "insecure_unclassified", "missing"} else "unavailable"
        except Exception:
            status = "unavailable"
        if get_public_bolt12_address().strip().lower() != address:
            return reply("unavailable")
        _own_dnssec_status_cache = (address, status, time.monotonic() + (60 if status == "secure" else 10))
        return reply(status)
    finally:
        _own_dnssec_status_busy = False


@app.get("/api/setup/public-bip353-status")
async def get_public_bip353_status(request: StarletteRequest):
    if _is_pay_ui_enabled():
        require_pay_auth(request)

    return await _check_public_bip353_record()


@app.post("/api/setup/public-bip353-repair")
async def repair_public_bip353_record(request: StarletteRequest, payload: PublicBip353RepairRequest | None = None):
    if _is_pay_ui_enabled():
        require_pay_auth(request)
        _require_csrf(request)

    return JSONResponse(
        _start_public_bip353_repair_job(payload),
        status_code=202,
        headers=_no_store_headers({"Retry-After": "2"}),
    )


@app.get("/api/setup/public-bip353-repair-status")
async def get_public_bip353_repair_status(request: StarletteRequest):
    if _is_pay_ui_enabled():
        require_pay_auth(request)

    return JSONResponse(
        _public_bip353_repair_job_snapshot(),
        headers=_no_store_headers(),
    )


@app.get("/api/bip353/verify-published")
async def verify_published_bip353_records(
    request: StarletteRequest,
    scope: str = Query(default="all"),
    source: Literal["provider", "public"] = "provider",
    alias: Optional[str] = None,
):
    require_pay_auth(request)
    if source == "public":
        return await _verify_public_bip353_records(scope, alias=alias)
    if alias is not None:
        raise HTTPException(400, "Alias selection requires public DNS verification")
    return await _verify_published_bip353_records(scope)


@app.post("/api/bip353/verify-published")
async def verify_and_save_public_alias_dns(
    request: StarletteRequest,
    scope: Literal["aliases"] = "aliases",
    source: Literal["public"] = "public",
    alias: Optional[str] = None,
):
    require_pay_auth(request)
    _require_csrf(request)
    return JSONResponse(await _verify_public_bip353_records(scope, alias=alias, persist_aliases=True),
                        headers=_no_store_headers())


@app.post('/api/bip353/repair-aliases')
async def repair_alias_dns_records(payload: AliasDnsRepairRequest, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    _check_cloudflare_rate_limit(request)
    return JSONResponse(await _repair_alias_dns_records(payload), headers=_no_store_headers())

from fastapi.staticfiles import StaticFiles

app.mount("/assets", StaticFiles(directory=ASSETS_DIR), name="assets")


_SETUP_REVISION_KEY = secrets.token_bytes(32)


def _setup_revision(cfg):
    snapshot = {key: cfg[key] for key in backend_config.SETUP_CONFIG_FIELDS if key in cfg}
    encoded = json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(_SETUP_REVISION_KEY, encoded, hashlib.sha256).hexdigest()


def _check_setup_revision(cfg, revision):
    if revision is not None and revision != _setup_revision(cfg):
        raise HTTPException(409, "Configuration changed. Reload Setup before saving.")


def _previous_setup_dns_address(cfg):
    cf = _saved_cloudflare_config(cfg)
    if not _cloudflare_publication_available(cfg, cfg["public_bolt12_address"]):
        return None
    current = _public_bip353_dns_name(cfg["public_bolt12_address"], cf["zone_name"])
    if not _last_public_bip353_publication(cfg, current, cf):
        return None
    for item in reversed(cfg.get("bip353_publications") or []):
        name = item.get("dns_name", "")
        if item.get("zone_id") == cf["zone_id"] and name != current:
            user, marker, domain = name.partition(".user._bitcoin-payment.")
            if marker and HRN_RE.fullmatch(f"{user}@{domain}") and (
                domain == cf["zone_name"] or domain.endswith("." + cf["zone_name"])
            ):
                return f"{user}@{domain}"
    return None


def _startos_domain_prefill(cfg, domain):
    """Only recognize an unused domain setup; ambiguity gets a suggestion."""
    if not domain or "setup_domains" in cfg or cfg.get("dns_mode") != "none":
        return False
    # The StartOS bootstrap creates this lifecycle state before Setup. Do not
    # mistake an old config lacking the central policy for a first install.
    lifecycle = cfg.get("lightning_backend") or {}
    if (not isinstance(lifecycle, dict)
            or lifecycle.get("lifecycle_version") != backend_config.BACKEND_LIFECYCLE_VERSION):
        return False
    if any(cfg.get(key) for key in (
        "aliases", "retired_payment_aliases", "bip353_publications", "identity_map", "pending_zaps",
        "bip353_base_domain", "lnurl_base_domain", "lnurl_base_url", "nip05_domain",
    )) or "public_standard_offer" in cfg:
        return False
    if any(_saved_cloudflare_config(cfg).values()):
        return False
    if cfg.get("public_receiving_backend_id") == privacy_cleanup.UNASSIGNED:
        return False
    if (cfg.get("public_bolt12_address") not in ("", "bolt12@pay.local")
            or cfg.get("public_lnurl_address") not in ("", "lnurl@pay.local")):
        return False
    nostr = cfg.get("nostr") or {}
    if (not isinstance(nostr, dict) or NOSTR_NAME_MAP or nostr.get("name_map")
            or LNURL_ALIAS_MAP or os.getenv("BIP353_BASE_DOMAIN")):
        return False
    # Ignore only matching wrapper defaults, never unrelated legacy ENV values.
    if (LNURL_BASE_DOMAIN not in ("", domain)
            or (LNURL_BASE_URL and setup_config.startos_public_domain(LNURL_BASE_URL) != domain)
            or PUBLIC_BIP353_ADDRESS not in ("", f"bolt12@{domain}")
            or PUBLIC_LNURL_ADDRESS not in ("", f"lnurl@{domain}")):
        return False
    try:
        # Metadata only: do not decrypt any NWC credentials or open a writable
        # DB. An absent, unreadable or older database is ambiguous.
        if load_connection_metadata():
            return False
        with closing(sqlite3.connect(Path(DB_PATH).resolve().as_uri() + "?mode=ro", uri=True, timeout=0.1)) as conn:
            return not any(conn.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone()
                           for table in ("offer_history", "history_bip353", "tx_history", "backend_objects"))
    except (OSError, sqlite3.Error, ValueError, TypeError):
        return False


def _setup_public_fields(cfg, *, authenticated=True):
    policy = cfg.get("setup_domains") or {}
    effective = _setup_domain_values(cfg)
    cf = _saved_cloudflare_config(cfg)
    fallbacks = {}
    if authenticated:
        startos_domain = setup_config.startos_public_domain(os.getenv("BOLT12_PAY_STARTOS_PRIMARY_URL", ""))
        try:
            fallbacks["lnurl_base_domain"] = setup_config.domain_name(LNURL_BASE_DOMAIN)
        except HTTPException:
            pass
        try:
            public_url = lnurl_egress.checked_url(LNURL_BASE_URL)
            if not public_url.query:
                fallbacks["lnurl_base_url"] = LNURL_BASE_URL
        except HTTPException:
            pass
    return {
        "revision": _setup_revision(cfg),
        "base_domain": policy.get("base_domain"),
        "domain_sources": {key: policy.get("sources", {}).get(key, "legacy")
                           for key in setup_config.DOMAIN_FIELDS},
        "effective_domains": effective,
        **({
            "domain_overrides": {
                **{key: cfg.get(key, "") for key in setup_config.DOMAIN_FIELDS if key != "cloudflare_zone_name"},
                "cloudflare_zone_name": cf["zone_name"],
            },
            "domain_fallbacks": fallbacks,
            "startos_primary_domain": startos_domain or None,
            "startos_domain_prefill": _startos_domain_prefill(cfg, startos_domain),
            "setup_backend_required": _is_initial_setup_required(cfg),
            "nip05_associations": _setup_nip05_associations(cfg),
            "effective_addresses": {
                "public_bolt12_address": cfg.get("public_bolt12_address") or PUBLIC_BIP353_ADDRESS,
                "public_lnurl_address": cfg.get("public_lnurl_address") or PUBLIC_LNURL_ADDRESS,
            },
        } if authenticated else {}),
        "guided_defaults": not policy and _setup_pristine(cfg, effective),
        "cloudflare": {key: cf[key] for key in ("enabled", "zone_name", "zone_id")} | {"api_token_set": bool(cf["api_token"])},
        "authenticated_setup": authenticated,
        "allow_unsigned_bip353": _allow_unsigned_bip353(cfg),
        "public_receiving_backend_id": cfg.get("public_receiving_backend_id", ""),
        "public_wss_url": cfg.get(RELAY_PUBLIC_URL_KEY) if authenticated else None,
        **(_shared_relay_fields(cfg, getattr(app.state, "local_nwc_relay", None)) if authenticated else {}),
        "previous_bip353_address": _previous_setup_dns_address(cfg) if authenticated else None,
        "public_bolt12_address": cfg.get("public_bolt12_address", ""),
        "public_lnurl_address": cfg.get("public_lnurl_address", ""),
        "payment_mode": cfg.get("payment_mode", "compatibility"),
        "dns_mode": cfg.get("dns_mode", "none"),
        **({"address_privacy": _address_privacy(cfg)} if authenticated else {}),
    }


def _setup_domain_values(cfg):
    return {
        "bip353_base_domain": get_bip353_base_domain(cfg),
        "lnurl_base_domain": get_lnurl_base_domain(cfg),
        "lnurl_base_url": get_lnurl_base_url(cfg),
        "cloudflare_zone_name": _saved_cloudflare_config(cfg)["zone_name"],
        "nip05_domain": _global_nip05_domain(cfg),
    }


def _setup_pristine(cfg, values):
    return (
        not cfg.get("bip353_base_domain")
        and values["bip353_base_domain"] in {"", "pay.local"}
        and not any(values[key] for key in setup_config.DOMAIN_FIELDS[1:])
        and not any(cfg.get(key) for key in ("aliases", "bip353_publications", "identity_map"))
        and cfg.get("public_bolt12_address", "") in {"", "bolt12@pay.local"}
        and cfg.get("public_lnurl_address", "") in {"", "lnurl@pay.local"}
        and not (PUBLIC_BIP353_ADDRESS or PUBLIC_LNURL_ADDRESS or os.getenv("BIP353_BASE_DOMAIN"))
    )


def _setup_domains(cfg, changes, previous, *, legacy):
    old_values = _setup_domain_values(previous)
    policy = previous.get("setup_domains") or {}
    base = changes.get("base_domain", policy.get("base_domain"))
    if base is not None and "base_domain" in changes:
        base = setup_config.domain_name(base, field="base_domain" if not legacy else None)
    sources = dict(policy.get("sources", {}))
    requested = changes.get("domain_sources", {})
    if base and not policy.get("base_domain"):
        # Keep every existing value unless inheritance was selected expressly.
        # Only a setup with no public domain, aliases or environment defaults
        # can take all the guided defaults automatically.
        pristine = _setup_pristine(previous, old_values)
        sources = {**dict.fromkeys(setup_config.DOMAIN_FIELDS, "inherited" if pristine else "custom"),
                   **sources}
    sources.update(requested)
    explicit = {key: changes[key] for key in setup_config.DOMAIN_FIELDS if key in changes}
    if "zone_name" in changes.get("cloudflare", {}):
        explicit["cloudflare_zone_name"] = changes["cloudflare"]["zone_name"]

    for key, value in explicit.items():
        if sources.get(key) == "inherited" and key not in requested:
            if (legacy and value != old_values[key]) or (not policy and not legacy):
                sources[key] = "custom"
            elif not legacy:
                raise HTTPException(422, f"Select custom for {key} before setting a value.")
    if not base and (requested or "base_domain" in changes) and "inherited" in sources.values():
        raise HTTPException(422, "Inherited domain fields require a base domain.")
    if base:
        cfg["setup_domains"] = {"base_domain": base, "sources": sources}
    elif requested or "base_domain" in changes:
        if sources:
            cfg["setup_domains"] = {"sources": sources}
        else:
            cfg.pop("setup_domains", None)

    for key in setup_config.DOMAIN_FIELDS:
        if sources.get(key) == "inherited":
            if key in explicit and not legacy:
                raise HTTPException(422, f"Remove the override for inherited field {key}.")
            # The zone follows the actual receiving domain, resolved below.
            if key == "cloudflare_zone_name":
                continue
            value = (f"https://{get_lnurl_base_domain(cfg)}" if key == "lnurl_base_url" else base)
            if key == "lnurl_base_url" and not get_lnurl_base_domain(cfg):
                raise HTTPException(422, "An inherited LNURL URL requires an effective LNURL domain.")
        elif key in explicit:
            value = explicit[key].strip()
            if key == "lnurl_base_url":
                value = value.rstrip("/")
                if value and value != old_values[key]:
                    with setup_config.field_error("lnurl_base_url" if not legacy else None):
                        lnurl_egress.checked_url(value)
                    if urlsplit(value).query:
                        raise setup_config.setup_error(400, "The LNURL base URL cannot contain a query.",
                                                       "lnurl_base_url" if not legacy else None)
            elif value:
                value = setup_config.domain_name(value, field=key if not legacy else None)
        else:
            continue
        if key == "cloudflare_zone_name":
            cfg["cloudflare"]["zone_name"] = value
        else:
            cfg[key] = value


def _apply_setup_changes(cfg, changes, previous, *, legacy=False):
    for key in ("payment_mode", "dns_mode"):
        if key in changes:
            cfg[key] = changes[key]
    if previous.get("dns_mode") == "cloudflare" and cfg["dns_mode"] != "cloudflare":
        cfg["cloudflare"]["enabled"] = False
    if "zone_id" in changes.get("cloudflare", {}):
        zone_id = changes["cloudflare"]["zone_id"].strip()
        if zone_id and not re.fullmatch(r"[a-zA-Z0-9_-]+", zone_id):
            raise setup_config.setup_error(400, "Invalid Cloudflare zone ID", "cloudflare_zone_id" if not legacy else None)
        cfg["cloudflare"]["zone_id"] = zone_id
    if "address_privacy" in changes:
        _apply_address_privacy(cfg, changes["address_privacy"])
    _setup_domains(cfg, changes, previous, legacy=legacy)

    for address_key, domain_key, domain_resolver, legacy_placeholder in (
        ("public_bolt12_address", "bip353_base_domain", get_bip353_base_domain, "bolt12@pay.local"),
        ("public_lnurl_address", "lnurl_base_domain", get_lnurl_base_domain, "lnurl@pay.local"),
    ):
        old_address = previous.get(address_key, "")
        value = changes.get(address_key, old_address).strip()
        before_domain, after_domain = domain_resolver(previous), domain_resolver(cfg)
        # Keep unrelated legacy LNURL addresses. Move a standard address that
        # belongs to an inherited domain only when that domain changes.
        sources = (cfg.get("setup_domains") or {}).get("sources", {})
        if (address_key not in changes and sources.get(domain_key) == "inherited"
                and after_domain != before_domain and "@" in value
                and (value == legacy_placeholder or value.rsplit("@", 1)[1].lower() == before_domain)):
            value = f"{value.split('@', 1)[0]}@{after_domain}"
        legacy_bip353_input = legacy and address_key == "public_bolt12_address" and address_key in changes
        if value == old_address and before_domain == after_domain and not legacy_bip353_input:
            continue
        if address_key == "public_bolt12_address":
            if value:
                inputs = {"public_bolt12_address": value}
                if (domain_key in changes or sources.get(domain_key) == "inherited"
                        or (cfg.get(domain_key) and not legacy_bip353_input)):
                    inputs[domain_key] = cfg[domain_key]
                with setup_config.field_error(address_key if not legacy else None):
                    value, cfg[domain_key] = _bip353_setup_address_domain(inputs)
            elif (cfg.get(domain_key) or cfg["dns_mode"] != "none"
                  or (legacy and old_address not in {"", legacy_placeholder})):
                raise setup_config.setup_error(400, "A public BOLT12 address is required for this setup.",
                                               address_key if not legacy else None)
        elif value and value != old_address:
            if not HRN_RE.fullmatch(value):
                raise setup_config.setup_error(400, "Invalid public LNURL address", address_key if not legacy else None)
            name, domain = value.rsplit("@", 1)
            with setup_config.field_error(address_key if not legacy else None):
                value = f"{_normalize_alias_name(name)}@{setup_config.domain_name(domain)}"
        if value.lower() != old_address.lower() and _address_username(value) in (cfg.get("aliases") or {}):
            detail = {"code": "receive.alias_conflict"}
            if not legacy:
                detail["field"] = address_key
            raise HTTPException(409, detail=detail)
        cfg[address_key] = value

    old_cf = _saved_cloudflare_config(previous)
    if (cfg.get("dns_mode") == "cloudflare"
            and (cfg.get("setup_domains") or {}).get("sources", {}).get("cloudflare_zone_name") == "inherited"):
        receiving = cfg["public_bolt12_address"] or PUBLIC_BIP353_ADDRESS
        host = receiving.rpartition("@")[2].strip().lower().rstrip(".")
        old_host = (previous["public_bolt12_address"] or PUBLIC_BIP353_ADDRESS).rpartition("@")[2].strip().lower().rstrip(".")
        # No automatic repair of old/incomplete provider configuration on
        # unrelated saves. Re-evaluate only on an intentional domain/source
        # edit or when activating Cloudflare DNS.
        if (previous.get("dns_mode") != "cloudflare" or host != old_host
                or changes.get("domain_sources", {}).get("cloudflare_zone_name") == "inherited"):
            suggested = cloudflare_zone.automatic_zone(host, old_cf["zone_name"])
            if suggested != old_cf["zone_name"]:
                cfg["cloudflare"]["zone_name"] = suggested

    new_cf = _saved_cloudflare_config(cfg)
    if (new_cf["zone_name"] != old_cf["zone_name"]
            and new_cf["zone_id"].casefold() == old_cf["zone_id"].casefold()):
        # IDs identify provider resources, not names. Even a stale resubmitted
        # ID must not be used for a different zone; a new explicit ID is allowed.
        cfg["cloudflare"]["zone_id"] = ""

    old_values, new_values = _setup_domain_values(previous), _setup_domain_values(cfg)
    if cfg.get("dns_mode") == "cloudflare" and (
        previous.get("dns_mode") != "cloudflare"
        or old_values["cloudflare_zone_name"] != new_values["cloudflare_zone_name"]
        or cfg["public_bolt12_address"] != previous["public_bolt12_address"]
        or cfg["bip353_base_domain"] != previous["bip353_base_domain"]
    ):
        with setup_config.field_error("cloudflare_zone_name" if not legacy else None):
            _public_bip353_dns_name(
                cfg["public_bolt12_address"] or PUBLIC_BIP353_ADDRESS, new_values["cloudflare_zone_name"],
            )
    if not legacy and not changes.get("confirm_public_address_change"):
        moves_domain = any(
            old_values[key] not in {"", "pay.local"} and old_values[key] != new_values[key]
            for key in setup_config.DOMAIN_FIELDS if key != "cloudflare_zone_name"
        )
        moves_address = any(
            previous[key] not in {"", "bolt12@pay.local", "lnurl@pay.local"} and previous[key] != cfg[key]
            for key in ("public_bolt12_address", "public_lnurl_address")
        )
        moves_nip05 = (old_values["nip05_domain"] != new_values["nip05_domain"]
                       and any(item["enabled"]
                               for item in _setup_nip05_associations(previous)))
        if moves_domain or moves_address or moves_nip05:
            raise HTTPException(409, detail={"code": "setup.confirm_public_address_change"})


async def _commit_setup(previous, cfg, *, authenticated=True, activate_relay=False):
    relay = getattr(app.state, "local_nwc_relay", None)
    wss_changed = cfg.get(RELAY_PUBLIC_URL_KEY) != previous.get(RELAY_PUBLIC_URL_KEY)
    selection_changed = (cfg.get(RELAY_SHARED_DOMAIN_KEY) != previous.get(RELAY_SHARED_DOMAIN_KEY)
                         or cfg.get(RELAY_USE_PUBLIC_ADDRESS_KEY) != previous.get(RELAY_USE_PUBLIC_ADDRESS_KEY))
    receipts_changed = cfg.get(RELAY_OWN_RECEIPTS_KEY) != previous.get(RELAY_OWN_RECEIPTS_KEY)
    refresh_relay = relay and (activate_relay or wss_changed or selection_changed or receipts_changed or cfg["payment_mode"] != previous["payment_mode"])
    async with app.state.relay_control_lock if refresh_relay else nullcontext():
        if wss_changed or (receipts_changed and cfg.get(RELAY_OWN_RECEIPTS_KEY) is True):
            _validate_setup_relay_address(cfg, previous, relay)
        saved = save_config(cfg, expected_config=previous, strict_setup=True)
        if refresh_relay:
            if wss_changed:
                relay.set_public_wss_url(saved[RELAY_PUBLIC_URL_KEY])
            if selection_changed:
                relay.set_shared_domain_selection(saved.get(RELAY_SHARED_DOMAIN_KEY))
                if relay.public_address_selection is not saved.get(RELAY_USE_PUBLIC_ADDRESS_KEY):
                    relay.invalidate_private_probe()
                relay.public_address_selection = saved.get(RELAY_USE_PUBLIC_ADDRESS_KEY)
            if activate_relay and (not relay.enabled or not relay.supervising):
                try:
                    await _activate_saved_relay(relay)
                except Exception:
                    return _setup_saved_response(saved, authenticated=authenticated, relay_refresh_pending=True)
            if relay.enabled and relay.status()["state"] == "ready":
                try:
                    if not await asyncio.shield(relay.refresh_access()):
                        return _setup_saved_response(saved, authenticated=authenticated, relay_refresh_pending=True)
                except Exception:
                    # Configuration is already durably committed.
                    return _setup_saved_response(saved, authenticated=authenticated, relay_refresh_pending=True)
    return _setup_saved_response(saved, authenticated=authenticated)


def _setup_saved_response(cfg, *, authenticated=True, **status):
    return JSONResponse({"ok": True, **_setup_public_fields(cfg, authenticated=authenticated), **status},
                        headers=_no_store_headers())


@app.exception_handler(RequestValidationError)
async def _setup_validation_errors(request, exc):
    if request.url.path.startswith(("/api/admin/nip39/", "/api/admin/notification-signer/")):
        return JSONResponse({"detail": {"code": "nip39.invalid"}}, status_code=422, headers=_no_store_headers())
    if request.url.path in {"/api/setup/config", "/api/setup/password", "/api/setup/cloudflare-token", "/api/identity-config/zap",
                             "/api/setup/previous-bip353-record/delete", "/api/admin/nostr-notify-key/remove", "/api/admin/relay/address",
                             "/api/admin/relay/probe/confirm"}:
        # FastAPI normally includes the invalid raw input in validation errors.
        return JSONResponse({"detail": "Invalid setup settings"}, status_code=422, headers=_no_store_headers())
    return await request_validation_exception_handler(request, exc)


@app.patch("/api/setup/config")
@_serialize_offer_publication
async def patch_setup_config(payload: setup_config.SetupPatch, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    _assert_no_pending_privacy_cleanup()
    previous = load_config()
    if payload.revision != _setup_revision(previous):
        raise HTTPException(409, detail={"code": "setup.revision_conflict"})
    cfg = copy.deepcopy(previous)
    changes = payload.model_dump(exclude_unset=True, exclude={"revision", "cloudflare_api_token"})
    _apply_setup_changes(cfg, changes, previous)
    token = payload.cloudflare_api_token.strip()
    if token:
        if cfg["dns_mode"] != "cloudflare":
            raise HTTPException(422, "Select Cloudflare as the DNS mode before saving its token.")
        cfg["cloudflare"]["api_token"] = token
    if "public_wss_url" in changes:
        with setup_config.field_error("public_wss_url"):
            cfg[RELAY_PUBLIC_URL_KEY] = _normalize_setup_relay_address(changes["public_wss_url"])
    if changes.get("shared_domain_enabled") is not None:
        cfg[RELAY_SHARED_DOMAIN_KEY] = changes["shared_domain_enabled"]
    if changes.get("relay_use_public_address") is not None:
        cfg[RELAY_USE_PUBLIC_ADDRESS_KEY] = changes["relay_use_public_address"]
    _validate_shared_relay_change(cfg, previous, getattr(app.state, "local_nwc_relay", None),
        explicit=changes.get("shared_domain_enabled") is not None,
        confirmed=changes.get("confirm_shared_relay_change") is True)
    if payload.relay_own_receipts is not None:
        if payload.relay_own_receipts and previous.get(RELAY_OWN_RECEIPTS_KEY) is not True:
            if not payload.confirm_shared_relay_change:
                raise HTTPException(409, detail={"code": "relay.confirm_shared_change"})
            if zap_notifications.private_mode(cfg):
                raise HTTPException(422, detail={"code": "relay.address_invalid"})
            try:
                _validate_relay_public_address(getattr(app.state, "local_nwc_relay", None),
                    cfg.get(RELAY_PUBLIC_URL_KEY), required=True)
            except ValueError:
                raise HTTPException(422, detail={"code": "relay.address_invalid"}) from None
        cfg[RELAY_OWN_RECEIPTS_KEY] = payload.relay_own_receipts
    if payload.activate_relay:
        _validate_relay_activation(cfg, getattr(app.state, "local_nwc_relay", None),
                                   explicit=changes.get("relay_use_public_address") is not None,
                                   confirmed=payload.confirm_shared_relay_change)
        cfg[RELAY_ENABLED_KEY] = True
    try:
        return await _commit_setup(previous, cfg, activate_relay=payload.activate_relay)
    except HTTPException as error:
        if error.status_code == 409 and error.detail == "Configuration changed. Reload Setup before saving.":
            raise HTTPException(409, detail={"code": "setup.revision_conflict"}) from None
        if error.status_code == 422 and "public_wss_url" in changes:
            raise setup_config.setup_error(422, error.detail, "public_wss_url") from None
        raise


async def _setup_password_hash(previous, password, current_password, request):
    if not password or len(password) > 4096 or len(current_password) > 4096:
        raise HTTPException(422, "Invalid password")
    previous_hash = str(previous.get("ui_password_hash") or "").strip()
    verified_hash = previous_hash or (_hash_password(PAY_UI_PASSWORD) if PAY_UI_PASSWORD else "")
    if verified_hash:
        require_pay_auth(request)
        _require_csrf(request)
    await _require_current_ui_password_async(request, current_password, current_hash=verified_hash)
    new_hash = previous_hash if ui_password.is_argon_hash(previous_hash) and password == current_password else (
        await _await_password_worker(_submit_password_creation(_client_ip(request), password))
    )
    if verified_hash != _get_effective_ui_password_hash():
        raise HTTPException(409, "Password changed. Please sign in again.")
    if verified_hash:
        require_pay_auth(request)
    return new_hash


class PreviousSetupDnsRecord(setup_config.SetupInput):
    address: str = Field(max_length=320)
    revision: str = Field(min_length=64, max_length=64)


@app.post("/api/setup/previous-bip353-record/delete")
@_serialize_offer_publication
async def delete_previous_setup_bip353(payload: PreviousSetupDnsRecord, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    _assert_no_pending_privacy_cleanup()
    _check_cloudflare_rate_limit(request)
    cfg = load_config()
    _check_setup_revision(cfg, payload.revision)
    address = payload.address.strip().lower()
    if address == (cfg["public_bolt12_address"] or PUBLIC_BIP353_ADDRESS).strip().lower():
        raise HTTPException(409, "The current BIP353 address cannot be removed here.")
    if address != _previous_setup_dns_address(cfg):
        raise HTTPException(409, "Publish the new standard address before removing the previous record.")
    cloudflare = _require_cloudflare_config(_saved_cloudflare_config(cfg))
    dns_name = _public_bip353_dns_name(address, cloudflare["zone_name"])
    publication = _last_public_bip353_publication(cfg, dns_name, cloudflare)
    alias_dns_names = {item.get("dns_name") for item in (cfg.get("aliases") or {}).values()}
    alias_dns_names.update(item.get("dns_name") for item in list_all_history_bip353())
    if (dns_name in alias_dns_names or _address_username(address) in (cfg.get("aliases") or {})
            or not publication or not publication.get("offer")
            or _known_offer_backend_id(publication["offer"], cfg) != publication.get("backend_id")):
        raise HTTPException(409, "Ownership of the previous DNS record could not be verified.")
    current_name = _public_bip353_dns_name(cfg["public_bolt12_address"], cloudflare["zone_name"])
    current = _last_public_bip353_publication(cfg, current_name, cloudflare)
    _, current_offer = await _load_standard_txt(current_name, cloudflare)
    if not current_offer or current_offer != current["offer"]:
        raise HTTPException(409, "The new standard DNS record could not be verified.")
    _check_setup_revision(load_config(), payload.revision)
    require_pay_auth(request)
    result = await _cloudflare_delete_txt_record(
        name=dns_name, cloudflare_config=cloudflare, expected_offers={publication["offer"]}, recheck=True,
    )
    return {"ok": True, "deleted": bool(result.get("deleted_record_ids"))}


@app.post("/api/setup/password")
@_serialize_offer_publication
async def set_setup_password(payload: setup_config.SetupPassword, request: StarletteRequest):
    previous = load_config()
    _check_setup_revision(previous, payload.revision)
    new_hash = await _setup_password_hash(previous, payload.password.strip(), payload.current_password, request)
    saved = save_config({**previous, "ui_password_hash": new_hash}, expected_config=previous, strict_setup=True)
    if new_hash != previous["ui_password_hash"]:
        _revoke_ui_sessions(new_hash, matching=False)
    return JSONResponse({"ok": True, "revision": _setup_revision(saved)}, headers=_no_store_headers())


@app.post("/api/setup/cloudflare-token")
@_serialize_offer_publication
async def set_setup_cloudflare_token(payload: setup_config.SetupCloudflareToken, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    _assert_no_pending_privacy_cleanup()
    previous = load_config()
    _check_setup_revision(previous, payload.revision)
    token = payload.api_token.strip() if payload.api_token is not None else ""
    if payload.api_token is not None and not token:
        raise HTTPException(422, "Enter a token or explicitly remove it.")
    cfg = {**previous, "cloudflare": {**previous["cloudflare"], "api_token": token}}
    return _setup_saved_response(save_config(cfg, expected_config=previous, strict_setup=True))


@app.post("/api/setup/config")
@_serialize_offer_publication
async def set_setup_config(payload: dict, request: StarletteRequest):
    """Compatibility adapter for the existing setup form and older clients."""
    previous = load_config()
    if previous.get("ui_password_hash") or PAY_UI_PASSWORD:
        require_pay_auth(request)
        _require_csrf(request)
    _assert_no_pending_privacy_cleanup()
    cfg = copy.deepcopy(previous)
    changes = dict(payload)
    _check_setup_revision(previous, changes.pop("revision", None))
    if changes.pop("delete_previous_bip353_record", False):
        raise HTTPException(422, "Delete the old DNS record with the separate DNS action.")
    reassign = changes.pop("reassign_public_receiving", False)
    if reassign is True and cfg.get("public_receiving_backend_id") == privacy_cleanup.UNASSIGNED:
        require_pay_auth(request)
        owner = lightning_backends.state(cfg).get("active")
        if not owner or not lightning_backends.can_issue_public_invoice(cfg, owner):
            raise HTTPException(409, "Select an available receiving backend first.")
        cfg["public_receiving_backend_id"] = owner

    password = str(changes.pop("password", "") or "").strip()
    current_password = str(changes.pop("current_password", "") or "")
    if "allow_unsigned_bip353" in changes:
        value = changes.pop("allow_unsigned_bip353")
        if type(value) is not bool:
            raise HTTPException(422, "Invalid BIP353 DNSSEC policy")
        if value != _allow_unsigned_bip353(previous):
            require_pay_auth(request)
        cfg["allow_unsigned_bip353"] = value
    if isinstance(changes.get("cloudflare"), dict):
        cf = {**changes["cloudflare"]}
        token = str(cf.pop("api_token", "") or "").strip()
        if token:
            if len(token) > 4096:
                raise HTTPException(422, "Invalid Cloudflare token")
            if not password or previous.get("ui_password_hash") or PAY_UI_PASSWORD:
                require_pay_auth(request)
            cfg["cloudflare"]["api_token"] = token
        if "enabled" in cf:
            cfg["cloudflare"]["enabled"] = bool(cf.pop("enabled"))
        changes["cloudflare"] = cf

    try:
        # New inherited fields and WSS writes are available only in the
        # authenticated PATCH, including on an unconfigured installation.
        protected = {"base_domain", "domain_sources", "nip05_domain", "public_wss_url", "address_privacy", "shared_domain_enabled", "relay_use_public_address", "confirm_shared_relay_change"}
        if protected.intersection(changes):
            raise ValueError()
        typed = setup_config.SetupChanges.model_validate(changes)
    except ValueError:
        raise HTTPException(422, "Invalid setup settings") from None

    _apply_setup_changes(cfg, typed.model_dump(exclude_unset=True), previous, legacy=True)
    if password:
        cfg["ui_password_hash"] = await _setup_password_hash(previous, password, current_password, request)
    response = await _commit_setup(previous, cfg, authenticated=bool(previous.get("ui_password_hash") or PAY_UI_PASSWORD))
    if password and cfg["ui_password_hash"] != previous["ui_password_hash"]:
        _revoke_ui_sessions(cfg["ui_password_hash"], matching=False)
    return response


@app.post("/api/create-offer", response_model=OfferResponse)
@_serialize_offer_publication
async def create_offer(payload: OfferRequest, request: StarletteRequest) -> OfferResponse:
    _require_csrf(request)
    cfg = load_config()
    lightning_backends.selected(cfg, payload.backend_id)
    require_pay_auth(request)
    result = await _create_bound_offer(payload, lightning_backends.state(cfg).get('active', lightning_backends.LND_ID), cfg)
    if payload.save_history:
        # The existing Generated Offers store also survives a closed dialog or
        # a lost browser response. This never publishes an address or DNS record.
        save_offer_history_item({'id': secrets.token_hex(16), 'offer': result.offer,
            'label': payload.description,
            'amount_text': f'{payload.amount} sats min' if payload.amount else 'Amountless offer',
            'created_at': datetime.now(timezone.utc).isoformat()})
    return result


class PublicStandardOfferRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal["create", "remove"]
    backend_id: str | None = None


def _public_standard_offer(cfg):
    """Only a deliberately selected, locally owned direct offer is public."""
    item = cfg.get("public_standard_offer")
    if not isinstance(item, dict):
        return ""
    offer, backend_id = item.get("offer"), item.get("backend_id")
    if (not isinstance(offer, str) or not re.fullmatch(r"lno1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]+", offer)
            or not isinstance(backend_id, str)
            or not lightning_backends.can_issue_public_invoice(cfg, backend_id)
            or _known_offer_backend_id(offer, cfg) != backend_id):
        return ""
    return offer


def _public_standard_offer_status(cfg):
    item = cfg.get("public_standard_offer")
    backend_id = item.get("backend_id") if isinstance(item, dict) else None
    return {
        "configured": isinstance(item, dict),
        "available": bool(_public_standard_offer(cfg)),
        "wallet": _receiving_wallet_name(backend_id) if isinstance(backend_id, str) else None,
    }


@app.post("/api/receive/standard/direct-offer")
@_serialize_offer_publication
async def update_public_standard_offer(payload: PublicStandardOfferRequest, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    async with lightning_backends.PAYMENT_LOCK:
        _assert_no_pending_privacy_cleanup()
        cfg = load_config()
        _check_setup_revision(cfg, request.headers.get("x-setup-revision"))
        expected_config = copy.deepcopy(cfg)
        if payload.action == "remove":
            cfg["public_standard_offer"] = None
        else:
            if not payload.backend_id:
                raise HTTPException(400, "Select a receiving wallet first.")
            lightning_backends.selected(cfg, payload.backend_id)
            if not lightning_backends.can_issue_public_invoice(cfg, payload.backend_id):
                raise HTTPException(409, "Receiving wallet unavailable.")
            # Never reuse the latest private offer or accept arbitrary client-supplied LNO strings.
            offer = (await _create_bound_offer(OfferRequest(description="BOLT12 Pay"), payload.backend_id, cfg)).offer
            lightning_backends.selected(load_config(), payload.backend_id)
            cfg["public_standard_offer"] = {"offer": offer, "backend_id": payload.backend_id}
            if _public_standard_offer(cfg) != offer:
                raise HTTPException(502, "Public offer ownership could not be verified.")
            try:
                _public_receiving_qr_data(offer)
            except (qrcode.exceptions.DataOverflowError, ValueError):
                raise HTTPException(422, "Public offer is too large for a QR code.") from None
        saved = save_config(cfg, expected_config=expected_config)
        return JSONResponse(_public_standard_offer_status(saved), headers=_no_store_headers({
            "X-Setup-Revision": _setup_revision(saved),
        }))


@app.post("/api/receive/standard/republish")
@_serialize_offer_publication
async def republish_standard_receiving_address(
    payload: StandardReceivingBackendRequest,
    request: StarletteRequest,
):
    """Explicitly bind and republish the existing standard BIP353 address."""
    require_pay_auth(request)
    _require_csrf(request)
    _check_cloudflare_rate_limit(request)

    async with lightning_backends.PAYMENT_LOCK:
        _assert_no_pending_privacy_cleanup()
        cfg = load_config()
        expected_config = copy.deepcopy(cfg)
        try:
            lightning_backends.selected(cfg, payload.expected_backend_id)
        except HTTPException:
            raise HTTPException(409, detail={"code": "receive.republish_conflict"}) from None
        address = get_public_bolt12_address().strip().lower()
        if payload.address.strip().lower() != address or not HRN_RE.fullmatch(address):
            raise HTTPException(409, detail={"code": "receive.republish_conflict"})
        if not _cloudflare_publication_available(cfg, address):
            raise HTTPException(409, detail={"code": "receive.republish_requires_cloudflare"})

        backend_id = payload.backend_id
        if backend_id not in {choice["id"] for choice in _available_receiving_backends(cfg)}:
            raise HTTPException(409, detail={"code": "receive.standard_backend_unavailable"})

        cloudflare = _saved_cloudflare_config(cfg)
        dns_name = _public_bip353_dns_name(address, cloudflare["zone_name"])
        records, current_offer = await _load_standard_txt(dns_name, cloudflare)
        current_owners = _offer_backend_candidates(current_offer, cfg)
        if current_owners and current_owners != {backend_id}:
            raise HTTPException(409, detail={"code": "receive.standard_offer_conflict"})

        offer = current_offer if current_owners == {backend_id} else ""
        if not offer:
            for publication in reversed(cfg.get("bip353_publications") or []):
                candidate = str(publication.get("offer") or "")
                if (
                    str(publication.get("dns_name") or "").rstrip(".").lower()
                    == dns_name.rstrip(".").lower()
                    and publication.get("zone_id") == cloudflare["zone_id"]
                    and publication.get("backend_id") == backend_id
                    and _offer_backend_candidates(candidate, cfg) == {backend_id}
                ):
                    offer = candidate
                    break
        offer = await _standard_offer_for_backend(cfg, address, backend_id, offer)
        await _publish_standard_txt(dns_name, cloudflare, records, offer)

        # Ownership is persisted only after Cloudflare accepted the publication.
        latest = cfg
        if get_public_bolt12_address().strip().lower() != address:
            raise HTTPException(409, detail={"code": "receive.republish_conflict"})
        lightning_backends.bound(load_config(), backend_id)
        # The publication records the BOLT12 owner independently of payments
        # and of the separate public LNURL routing pin.
        latest.setdefault("public_receiving_backend_id", _public_receiving_backend_id(cfg))
        _remember_public_bip353(latest, dns_name, offer, backend_id, cloudflare)
        try:
            save_config(latest, expected_config=expected_config)
        except (HTTPException, OSError):
            raise HTTPException(503, detail={"code": "receive.dns_published_save_failed"}) from None

        return JSONResponse({
            "ok": True,
            "backend_id": backend_id,
            "standard": {
                "offer": offer,
                "address": address,
                "backend_id": backend_id,
                "available": True,
            },
        }, headers=_no_store_headers())

@app.post("/api/decode-offer", response_model=DecodeResponse)
async def decode_offer(payload: DecodeRequest, request: StarletteRequest) -> DecodeResponse:
    require_pay_auth(request)
    _require_csrf(request)
    instance = lightning_backends.selected(load_config(), payload.backend_id)
    if instance:
        offer = payload.offer.strip()
        if '@' in offer:
            offer = await asyncio.to_thread(_resolve_payment_bip353_address, offer)
        client, _ = await lightning_backends.checked_client(instance)
        result = await client.decode_offer(offer)
        return DecodeResponse(raw_output=json.dumps(result, ensure_ascii=False))
    normalized_offer = await asyncio.to_thread(_normalize_offer_or_hrn, payload.offer)
    args = _base_command() + ["decode-offer", normalized_offer]
    async with _lnd_access():
        raw_output = await asyncio.to_thread(_run_command, args)
    return DecodeResponse(raw_output=raw_output)


def _pay_offer_command(
    normalized_offer: str,
    amount_sat: int,
    payer_note: str | None = None,
) -> list[str]:
    args = _base_command() + [
        "pay-offer",
        normalized_offer,
        str(amount_sat * 1000),
    ]

    if payer_note:
        args.append(payer_note)

    args.extend([
        "--response-invoice-timeout",
        str(LNDK_INVOICE_TIMEOUT_SECONDS),
    ])
    return args


@_guard_lnd
async def _submit_lnd_offer(offer, amount_sat, payer_note=None, target=None):
    attempt = {
        "payment_hash": ("bip353" if target else "bolt12") + "-outgoing-" + secrets.token_hex(16),
        "direction": "outgoing", "tx_type": "offer", "method": "bolt12",
        "counterparty": target or "", "amount_sat": amount_sat,
        "memo": payer_note or "", "identifier": offer, "created_at": str(int(time.time())),
    }
    args = _pay_offer_command(offer, amount_sat, payer_note)
    _record_lnd_submission(attempt, unique_offer=True)
    try:
        raw = await asyncio.to_thread(_run_command, args)
    except HTTPException as exc:
        # These LNDK errors occur before an invoice can be submitted to LND.
        preflight = re.match(
            r"ERROR \((INVOICE_TIMEOUT|INVALID_AMOUNT|INVALID_CURRENCY|PARSE_OFFER_FAILURE|"
            r"BUILD_UIR_FAILURE|SIGN_ERROR|DERIVE_KEY_FAILURE)\):", str(exc.detail)
        )
        if not preflight:
            raise HTTPException(409, "LND payment outcome unknown. Check Lightning History before retrying.") from None
        _finish_lnd_submission(attempt["payment_hash"], "failed", {"lndk_rejection": preflight[1]})
        raise

    if "Successfully paid for offer!" not in raw.splitlines():
        raise HTTPException(409, "LNDK did not confirm settlement. Check Lightning History before retrying.")
    _log_tx(
        **attempt, status="settled", settled_at=str(int(time.time())),
        raw_json={"mode": "bip353" if target else "bolt12", "offer": offer,
                  "target": target, "raw_output": raw},
    )
    return raw


@app.post("/api/pay-offer", response_model=PayOfferResponse)
@_serialize_offer_publication
async def pay_offer(payload: PayOfferRequest, request: StarletteRequest) -> PayOfferResponse:
    require_pay_auth(request)
    _require_csrf(request)
    instance = lightning_backends.selected(load_config(), payload.backend_id)
    if instance:
        offer = payload.offer.strip()
        if '@' in offer:
            offer = await asyncio.to_thread(_resolve_payment_bip353_address, offer)
        result = await _phoenix_backend(instance).pay_offer(offer, payload.amount_sat, payload.payer_note, payload.offer)
        return PayOfferResponse(resolved_offer=offer, raw_output=json.dumps({'mode': 'bolt12', 'payment_result': result}))
    if not ALLOW_PAY_OFFER:
        raise HTTPException(status_code=403, detail="pay-offer endpoint is disabled")

    normalized_offer = await asyncio.to_thread(_normalize_offer_or_hrn, payload.offer)
    try:
        raw_output = await _submit_lnd_offer(normalized_offer, payload.amount_sat, payload.payer_note)
    except HTTPException as exc:
        detail = _payment_failure_detail(str(exc.detail))
        if detail:
            raise HTTPException(status_code=400, detail=detail) from exc
        raise

    return PayOfferResponse(resolved_offer=normalized_offer, raw_output=raw_output)


def _payment_resolution_error(exc: Exception) -> str:
    if isinstance(exc, HTTPException):
        if isinstance(exc.detail, dict):
            return str(exc.detail.get("message") or "Payment resolution failed")
        return str(exc.detail)
    return str(exc) or type(exc).__name__


async def _resolve_pay_address_methods(target: str, *, allow_unsigned=False, payment_method="auto") -> dict[str, Any]:
    """Probe BIP353 and LNURL without creating an invoice or paying either path."""
    clean_target = target.strip()

    async def probe_bolt12() -> dict[str, Any]:
        try:
            unsigned = False
            if allow_unsigned is True:
                candidate = await asyncio.to_thread(_resolve_compatible_bip353_candidate, clean_target)
                offer = candidate.offer
                unsigned = candidate.status == "unsigned_delegation"
            else:
                offer = await asyncio.to_thread(_resolve_payment_bip353_address, clean_target)
            return {
                "available": True,
                "resolved_offer": offer,
                "requires_unsigned_confirmation": unsigned,
                **offer_amount_hint(offer),
                "error": "",
            }
        except Exception as exc:
            return {
                "available": False,
                "resolved_offer": "",
                "error": _payment_resolution_error(exc),
                "requires_explicit_lnurl": not (isinstance(exc, HTTPException) and exc.status_code == 404),
                "error_code": exc.detail.get("code", "") if isinstance(exc, HTTPException) and isinstance(exc.detail, dict) else "",
            }

    async def probe_lnurl() -> dict[str, Any]:
        try:
            lnurlp_url = _lightning_address_to_lnurlp_url(clean_target)
            meta = await _fetch_lnurl_metadata_from_url(lnurlp_url)

            if not isinstance(meta, dict):
                raise HTTPException(status_code=502, detail="LNURL metadata must be an object")
            if str(meta.get("status") or "").upper() == "ERROR":
                raise HTTPException(
                    status_code=400,
                    detail=meta.get("reason") or "LNURL returned an error",
                )
            if not meta.get("callback"):
                raise HTTPException(status_code=502, detail="LNURL metadata missing callback")

            meta_info = _extract_lnurl_metadata_info(meta.get("metadata"))
            return {
                "available": True,
                "lnurlp_url": lnurlp_url,
                "description": meta_info["text_plain"] or meta.get("description", ""),
                "image_data_url": meta_info["image_data_url"],
                "min_sat": int(meta.get("minSendable") or 0) // 1000,
                "max_sat": int(meta.get("maxSendable") or 0) // 1000,
                "comment_allowed": int(meta.get("commentAllowed") or 0),
                "error": "",
            }
        except Exception as exc:
            return {
                "available": False,
                "lnurlp_url": "",
                "description": "",
                "image_data_url": "",
                "min_sat": 0,
                "max_sat": 0,
                "comment_allowed": 0,
                "error": _payment_resolution_error(exc),
            }

    if payment_method == "lnurl":
        bolt12 = {"available": False, "resolved_offer": "", "error": "", "attempted": False}
        lnurl = await probe_lnurl()
    elif payment_method == "bolt12":
        bolt12 = await probe_bolt12()
        lnurl = {"available": False, "error": "", "attempted": False}
    else:
        bolt12, lnurl = await asyncio.gather(probe_bolt12(), probe_lnurl())
    available_methods = [
        method
        for method, result in (("bolt12", bolt12), ("lnurl", lnurl))
        if result["available"]
    ]

    return {
        "target": clean_target,
        "available_methods": available_methods,
        "bolt12": bolt12,
        "lnurl": lnurl,
    }


@app.post("/api/resolve-pay-address")
async def resolve_pay_address(
    payload: ResolvePayAddressRequest,
    request: StarletteRequest,
):
    require_pay_auth(request)
    cfg = load_config()
    if payload.amount_sat is not None:
        _require_csrf(request)
        lightning_backends.selected(cfg, payload.backend_id)
    result = await _resolve_pay_address_methods(payload.target, allow_unsigned=_allow_unsigned_bip353(cfg),
                                                payment_method=payload.payment_method)
    bolt12 = result["bolt12"]
    if bolt12.get("requires_unsigned_confirmation") and payload.amount_sat is not None:
        fresh = load_config()
        if not _allow_unsigned_bip353(fresh):
            raise _unsigned_confirmation_error()
        lightning_backends.selected(fresh, payload.backend_id)
        binding = _unsigned_binding(request, payload, cfg)
        if binding != _unsigned_binding(request, payload, fresh):
            raise _unsigned_confirmation_error()
        try:
            bolt12["unsigned_confirmation"] = _unsigned_confirmations.issue(
                binding, bolt12["resolved_offer"])
        except bip353_dnssec.ProbeError as exc:
            raise HTTPException(503, detail={"code": "bip353_unavailable"}) from exc
    return JSONResponse(result, headers=_no_store_headers())


async def _pay_lnurl_invoice(resolved, *, amount_sat, instance=None, method, counterparty, memo=""):
    """The mandatory integrity gate for every LNURL/Address payment handoff."""
    try:
        if instance:
            client, _ = await lightning_backends.checked_client(instance)
            info = await client.get_info()
            network = info.get('chain')
        else:
            network = _lnd_network(await _lnd_getinfo())
    except (HTTPException, httpx.HTTPError, ValueError, TypeError, AttributeError):
        lnurl_pay.reject('network_unknown')
    payment_request = resolved.get('payment_request')
    metadata = resolved.get('metadata')
    lnurl_pay.validate_invoice(
        payment_request, amount_msat=amount_sat * 1000,
        metadata=metadata.get('metadata') if isinstance(metadata, dict) else None,
        network=network,
    )
    # No retry or alternate payment protocol after this boundary.
    if instance:
        return await _phoenix_backend(instance).pay(
            payment_request, amount_sat, method=method, counterparty=counterparty)
    return await _pay_bolt11_invoice(
        payment_request=payment_request, method=method, counterparty=counterparty, memo=memo)


async def _pay_address_via_lnurl(payload: PayAddressRequest) -> PayOfferResponse:
    target = payload.target.strip()
    lnurl_result = await _resolve_lnurl_invoice(
        target=target,
        amount_sat=payload.amount_sat,
        payer_note=payload.payer_note,
    )

    pay_result = await _pay_lnurl_invoice(
        lnurl_result, amount_sat=payload.amount_sat,
        method="lightning_address",
        counterparty=target,
        memo=payload.payer_note or "",
    )
    raw_output = json.dumps(
        {
            "mode": "lnurl",
            "target": target,
            "payment_request": lnurl_result["payment_request"],
            "lnurlp_url": lnurl_result["lnurlp_url"],
            "payment_result": pay_result,
        },
        indent=2,
        ensure_ascii=False,
    )

    return PayOfferResponse(
        resolved_offer=target,
        raw_output=raw_output,
    )


@app.post("/api/pay-address", response_model=PayOfferResponse)
@_serialize_offer_publication
async def pay_address(payload: PayAddressRequest, request: StarletteRequest) -> PayOfferResponse:
    require_pay_auth(request)
    _require_csrf(request)
    target = payload.target.strip()
    if not target:
        raise HTTPException(status_code=400, detail="target required")
    cfg = load_config()
    instance = lightning_backends.selected(cfg, payload.backend_id)
    confirmed_offer = None
    if payload.unsigned_confirmation is not None:
        confirmed_offer = await _confirmed_unsigned_offer(request, payload, cfg)
    if instance:
        if payload.payment_method != 'lnurl':
            try:
                offer = confirmed_offer or await asyncio.to_thread(_resolve_payment_bip353_address, target)
            except HTTPException as exc:
                if payload.payment_method == 'bolt12' or exc.status_code not in BIP353_LNURL_FALLBACK_STATUSES:
                    raise
            else:
                result = await _phoenix_backend(instance).pay_offer(offer, payload.amount_sat, payload.payer_note, target)
                return PayOfferResponse(resolved_offer=offer, raw_output=json.dumps({'mode': 'bip353', 'payment_result': result}))
        resolved = await _resolve_lnurl_invoice(target=target, amount_sat=payload.amount_sat, payer_note=payload.payer_note)
        result = await _pay_lnurl_invoice(resolved, amount_sat=payload.amount_sat, instance=instance,
                                         method='lnurl', counterparty=target)
        return PayOfferResponse(resolved_offer=target, raw_output=json.dumps({'mode': 'lnurl', 'payment_result': result}))

    if payload.payment_method == "lnurl":
        return await _pay_address_via_lnurl(payload)

    try:
        normalized_offer = confirmed_offer or await asyncio.to_thread(_normalize_offer_or_hrn, target)
    except HTTPException as exc:
        if payload.payment_method == "bolt12":
            raise

        # A Lightning Address is indistinguishable from a BIP353 address here, so
        # fall through to LNURL whenever the offer lookup found nothing to pay --
        # only when absence was authenticated (404). Security and transport
        # failures require an explicitly selected LNURL payment.
        if exc.status_code not in BIP353_LNURL_FALLBACK_STATUSES:
            raise
        return await _pay_address_via_lnurl(payload)

    # Resolution failures may use LNURL. A submitted BOLT12 payment never does.
    try:
        raw_cli_output = await _submit_lnd_offer(normalized_offer, payload.amount_sat, payload.payer_note, target)
    except HTTPException as exc:
        detail = _payment_failure_detail(str(exc.detail))
        if detail and exc.status_code != 409:
            raise HTTPException(400, detail) from exc
        raise
    return PayOfferResponse(resolved_offer=normalized_offer, raw_output=json.dumps({
        "mode": "bip353", "target": target, "resolved_offer": normalized_offer,
        "raw_output": raw_cli_output,
    }, indent=2, ensure_ascii=False))


# Separate one-use, expiring capabilities for AMP. The bearer itself is not
# persisted; its SHA256 is the durable attempt ID. Losing an unconsumed grant
# (e.g. on restart) cannot permit a send. A consumed grant is never renewed.
_amp_confirmations = bip353_dnssec.UnsignedConfirmations()


def _decode_amp_candidate(value):
    from bolt11 import decode
    try:
        decoded = decode(value)
    except Exception:
        return None  # The existing BOLT11 decoder still rejects malformed invoices.
    return decoded if amp_payments.is_amp(decoded) else None


def _amp_payment_spec(payload, decoded, info):
    from backend.bolt11_signatures import verify_invoice_signature
    node_id, network = _lnd_node_id(info), _lnd_network(info)
    version = re.match(r"^(\d+)\.(\d+)\.", str(info.get("version") or ""))
    # Reusable native invoices require 0.14+, not the older address-override
    # pseudo-reuse path. Unknown backend capability is not positive evidence.
    if not version or tuple(map(int, version.groups())) < (0, 14):
        raise amp_payments.error("amp_incompatible", 400)
    try:
        verify_invoice_signature(decoded)
        if not decoded.payee or decoded.payee.lower() == node_id or not decoded.payment_secret:
            raise ValueError("Invalid AMP destination")
        currency = {"bitcoin": "bc", "mainnet": "bc", "testnet": "tb", "testnet3": "tb",
                    "testnet4": "tb", "regtest": "bcrt", "signet": "tbs"}.get(network)
        if currency is None or currency != decoded.currency:
            raise ValueError("Invalid AMP network")
        if not amp_payments.ID.fullmatch(decoded.payment_hash):
            raise ValueError("Invalid invoice hash")
        fixed = int(decoded.amount_msat or 0)
        if fixed and payload.amount_sat is not None and payload.amount_sat * 1000 != fixed:
            raise ValueError("Invoice amount mismatch")
        if not fixed and payload.amount_sat is None:
            raise ValueError("Amount required")
        amount = fixed or payload.amount_sat * 1000
        if not 0 < amount <= MAX_MONEY * 1000:
            raise ValueError("Invalid amount")
        # A feature pair must not advertise both mandatory and optional.
        bits = decoded.features.data.uint
        if bits & (1 << 30) and bits & (1 << 31):
            raise ValueError("Conflicting AMP features")
        expiry = decoded.expiry if decoded.expiry is not None else 3600
        expired = time.time() >= decoded.date + expiry
    except (ValueError, TypeError, AttributeError, OverflowError):
        raise amp_payments.error("amp_invalid", 400) from None
    # Expiry is a specific pre-handoff rejection only for an otherwise
    # valid invoice. Never mask a bad signature, network, amount or payee.
    if expired:
        raise amp_payments.error("amp_expired", 400)
    return {"backend_id": lightning_backends.LND_ID, "node_id": node_id, "network": network,
            "invoice_hash": decoded.payment_hash, "invoice_fingerprint": amp_payments.fingerprint(payload.invoice),
            "amount_msat": amount, "fee_limit_msat": amp_payments.FEE_LIMIT_SAT * 1000}


def _amp_confirmation_binding(request, spec, previous):
    session = _get_pay_session_token(request)
    if not session:
        raise amp_payments.error("amp_confirmation_required")
    lnd = lightning_backends.lnd_state(load_config())
    return (session, spec, previous, lnd.get("revision"))


@app.post("/api/pay-amp/prepare")
@_serialize_offer_publication
async def prepare_amp_payment(payload: PayBolt11Request, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    if (lightning_backends.selected(load_config(), payload.backend_id)
            or payload.backend_id != lightning_backends.LND_ID):
        raise amp_payments.error("amp_incompatible", 400)
    decoded = _decode_amp_candidate(payload.invoice.strip())
    if decoded is None:
        raise amp_payments.error("amp_invalid", 400)
    async with _lnd_access():
        info = await _lnd_getinfo()
        spec = _amp_payment_spec(payload, decoded, info)
        head = amp_payments.Journal(_db_conn).head(spec["invoice_hash"])
        if head and head["state"] in amp_payments.PENDING:
            raise amp_payments.error("amp_unresolved")
        previous = head["attempt_id"] if head else None
        try:
            token = _amp_confirmations.issue(_amp_confirmation_binding(request, spec, previous), spec)
        except bip353_dnssec.ProbeError:
            raise amp_payments.error("amp_confirmation_required") from None
        # Warn even if the latest completed attempt failed after an earlier
        # successful payment of this reusable invoice.
        with _db_conn() as conn:
            paid = bool(conn.execute("""SELECT 1 FROM amp_payment_attempts
                WHERE backend_id=? AND invoice_hash=? AND state='settled' LIMIT 1""",
                (spec["backend_id"], spec["invoice_hash"])).fetchone())
        return JSONResponse({"amp_confirmation": token, "amp_previous_attempt": previous,
                             "amount_msat": str(spec["amount_msat"]),
                             "fee_limit_sat": amp_payments.FEE_LIMIT_SAT,
                             "previously_paid": paid}, headers=_no_store_headers())


def _amp_result(row):
    if row["state"] == "settled":
        result = json.loads(row["evidence_json"])
        return {**result, "amp": True, "value_sat": row["amount_msat"] // 1000,
                "fee_sat": int(result["fee_msat"]) // 1000}
    if row["state"] == "failed":
        raise amp_payments.error("amp_failed", 400)
    raise amp_payments.error("amp_unresolved")


def _amp_capture_fiat(row):
    if row["state"] == "settled":
        try:
            with _db_conn() as conn:
                history = conn.execute("""SELECT * FROM tx_history WHERE backend_id=?
                    AND direction='outgoing' AND payment_hash=?""",
                    (row["backend_id"], row["set_id"])).fetchone()
            if history:
                _retain_history_fiat(_decode_history_row(history))
        except sqlite3.Error:
            # The terminal journal/history transaction is already committed.
            pass


@_guard_lnd
async def _pay_amp_invoice(payload, request, decoded):
    aid = amp_payments.attempt_id(payload.amp_confirmation)
    journal = amp_payments.Journal(_db_conn)
    info = await _lnd_getinfo()
    spec = _amp_payment_spec(payload, decoded, info)
    existing = journal.get(aid)
    if existing:
        if not journal.matches(existing, spec):
            raise amp_payments.error("amp_confirmation_required")
        return _amp_result(existing)
    binding = _amp_confirmation_binding(request, spec, payload.amp_previous_attempt)
    if _amp_confirmations.consume(payload.amp_confirmation, binding) is None:
        raise amp_payments.error("amp_confirmation_required")
    # Read credentials and establish all local parameters BEFORE the fence.
    headers = {"Grpc-Metadata-macaroon": _read_macaroon_hex(LND_MACAROON_PATH),
               "Content-Type": "application/json"}
    native = {"payment_request": payload.invoice.strip(), "amp": True,
              "fee_limit_sat": str(amp_payments.FEE_LIMIT_SAT),
              "timeout_seconds": max(1, min(60, int(LND_REST_TIMEOUT))),
              "no_inflight_updates": False}
    if not decoded.amount_msat:
        native["amt_msat"] = str(spec["amount_msat"])
    row, created = journal.begin(aid, spec, payload.amp_previous_attempt,
                                 payload.invoice.strip(), decoded.description)
    if not created:
        return _amp_result(row)

    # No await between the durable send fence and entering the one native
    # RPC. If the process dies after the fence but before actual handoff,
    # non-handoff cannot be proven after restart, so remain fail-closed.
    if not journal.mark_submitted(aid):
        raise amp_payments.error("amp_unresolved")
    try:
        async with asyncio.timeout(max(1, LND_REST_TIMEOUT)):
            async with httpx.AsyncClient(timeout=LND_REST_TIMEOUT, verify=_lnd_rest_verify_setting()) as client:
                async with client.stream("POST", f"{LND_REST_URL}/v2/router/send",
                                         headers=headers, json=native) as response:
                    if not response.is_success:
                        raise amp_payments.error("amp_unresolved")
                    async for line in response.aiter_lines():
                        if not line.strip():
                            continue
                        frame = json.loads(line)
                        data = frame.get("result", frame)
                        if not isinstance(data, dict) or not data.get("status"):
                            raise amp_payments.error("amp_unresolved")
                        row = journal.observe(aid, data)
                        if row["state"] in ("settled", "failed"):
                            _amp_capture_fiat(row)
                            return _amp_result(row)
    except (httpx.HTTPError, TimeoutError, ValueError, TypeError, AttributeError, sqlite3.Error):
        # Even absence of a first frame is no evidence of non-submission.
        raise amp_payments.error("amp_unresolved") from None
    raise amp_payments.error("amp_unresolved")


async def _check_pending_amp_payment(key, info, listed=None):
    journal = amp_payments.Journal(_db_conn)
    row = journal.by_history(key)
    if not row:
        return "lnd_reconcile_unknown"
    if (row["node_id"] != _lnd_node_id(info) or row["network"] != _lnd_network(info)):
        return "lnd_reconcile_identity"
    if row["state"] in ("settled", "failed"):
        return "lnd_reconcile_changed"
    if row["state"] == "prepared":
        # A compare-and-swap prevents a concurrent dispatch from later
        # claiming the prepared attempt. No remote request was permitted.
        return "lnd_reconcile_failed" if journal.abandon_prepared(row["attempt_id"]) else "lnd_reconcile_unknown"
    if not row["set_id"]:
        return "amp_reconcile_unknown"
    try:
        _, payment = (False, listed) if listed else await _track_lnd_payment(row["set_id"])
        if not payment:
            return "amp_reconcile_unknown"
        observed = journal.observe(row["attempt_id"], payment)
        _amp_capture_fiat(observed)
        return {"settled": "lnd_reconcile_settled", "failed": "lnd_reconcile_failed"}.get(
            observed["state"], "lnd_reconcile_inflight")
    except (HTTPException, httpx.HTTPError, OSError, ValueError, TypeError, AttributeError, sqlite3.Error):
        return "amp_reconcile_unknown"


@app.post("/api/pay-bolt11", response_model=PayOfferResponse)
@_serialize_offer_publication
async def pay_bolt11(payload: PayBolt11Request, request: StarletteRequest) -> PayOfferResponse:
    require_pay_auth(request)
    _require_csrf(request)

    invoice = payload.invoice.strip()
    if not invoice:
        raise HTTPException(status_code=400, detail="invoice required")

    instance = lightning_backends.selected(load_config(), payload.backend_id)
    decoded = _decode_amp_candidate(invoice)
    if decoded is not None:
        if instance or payload.backend_id != lightning_backends.LND_ID:
            raise amp_payments.error("amp_incompatible", 400)
        result = await _pay_amp_invoice(payload, request, decoded)
    elif payload.amp_confirmation is not None or payload.amp_previous_attempt is not None:
        raise amp_payments.error("amp_confirmation_required")
    elif instance:
        result = await _phoenix_backend(instance).pay(invoice, payload.amount_sat)
    else:
        result = await _pay_bolt11_invoice(payment_request=invoice, amount_sat_override=payload.amount_sat)

    raw_output = json.dumps(
        {
            "mode": "amp" if decoded is not None else "bolt11",
            "invoice": invoice,
            "payment_result": result,
        },
        indent=2,
        ensure_ascii=False,
    )

    return PayOfferResponse(
        resolved_offer=invoice,
        raw_output=raw_output,
    )

@app.post("/api/pay-keysend", response_model=PayOfferResponse)
@_serialize_offer_publication
async def pay_keysend(
    payload: PayKeysendRequest,
    request: StarletteRequest,
) -> PayOfferResponse:
    require_pay_auth(request)
    _require_csrf(request)
    if lightning_backends.state(load_config())["active"] != lightning_backends.LND_ID:
        raise HTTPException(409, "Select LND before sending a Keysend payment.")

    node_id = payload.node_id.strip().lower()
    message = (payload.message or "").strip()

    result = await _pay_keysend(
        node_id=node_id,
        amount_sat=payload.amount_sat,
        message=message,
    )

    raw_output = json.dumps(
        {
            "mode": "keysend",
            "node_id": node_id,
            "amount_sat": payload.amount_sat,
            "message": message,
            "payment_result": result,
        },
        indent=2,
        ensure_ascii=False,
    )

    return PayOfferResponse(
        resolved_offer=node_id,
        raw_output=raw_output,
    )

class DecodeBolt11Request(BaseModel):
    invoice: str = Field(min_length=10, description="BOLT11 invoice like lnbc...")


class PreviewPayTargetRequest(BaseModel):
    target: str = Field(min_length=3, description="Lightning Address or lnurl1...")

class PayLnurlRequest(BaseModel):
    backend_id: Optional[str] = None
    lnurl: str
    amount_sat: int
    comment: Optional[str] = None

@app.post("/api/preview-pay-target")
async def preview_pay_target(
    payload: PreviewPayTargetRequest,
    request: StarletteRequest,
):
    require_pay_auth(request)

    target = payload.target.strip()
    if not target:
        raise HTTPException(status_code=400, detail="target required")

    lowered = target.lower()

    if lowered.startswith('lno1'):
        return {'kind': 'bolt12', 'titleKey': 'history.bolt12_offer',
                **offer_amount_hint(target)}

    if lowered.startswith("lnbc") or lowered.startswith("lntb") or lowered.startswith("lnbcrt"):
        # The signed BOLT11 amount is exact in msat. A rounded zero from
        # LND's num_satoshis must never turn a fixed sub-sat invoice into
        # a variable-amount invoice. Use the same local decoder for both
        # kinds of BOLT11 and both wallet backends.
        from bolt11 import decode
        try:
            decoded = decode(target)
            amount_msat = decoded.amount_msat
            if amount_msat is not None and not 0 < int(amount_msat) <= MAX_MONEY * 1000:
                raise ValueError("Invalid invoice amount")
            is_amp = amp_payments.is_amp(decoded)
        except Exception:
            raise HTTPException(400, "Invalid BOLT11 invoice") from None
        return {"kind": "bolt11", "amp": is_amp,
                "titleKey": "history.amp_invoice" if is_amp else "history.bolt11_invoice",
                "amount_sat": int(amount_msat or 0) / 1000,
                "amountless": amount_msat is None,
                "description": decoded.description or "", "destination": decoded.payee or "",
                "image_data_url": "", "comment_allowed": 0, "min_sat": "", "max_sat": ""}

    if "@" in target and " " not in target:
        lnurlp_url = _lightning_address_to_lnurlp_url(target)
        meta = await _fetch_lnurl_metadata_from_url(lnurlp_url)
        meta_info = _extract_lnurl_metadata_info(meta.get("metadata"))

        return {
            "kind": "lightning_address",
            "title": "Lightning Address",
            "identifier": target,
            "description": meta_info["text_plain"] or meta.get("description", ""),
            "image_data_url": meta_info["image_data_url"],
            "comment_allowed": int(meta.get("commentAllowed") or 0),
            "min_sat": int(meta.get("minSendable") or 0) // 1000,
            "max_sat": int(meta.get("maxSendable") or 0) // 1000,
            "raw": meta,
        }

    if lowered.startswith("lnurl1"):
        url = _decode_lnurl_bech32(target)
        meta = await _fetch_lnurl_metadata_from_url(url)
        meta_info = _extract_lnurl_metadata_info(meta.get("metadata"))

        return {
            "kind": "lnurl",
            "title": "LNURL Pay",
            "identifier": target,
            "description": meta_info["text_plain"] or meta.get("description", ""),
            "image_data_url": meta_info["image_data_url"],
            "comment_allowed": int(meta.get("commentAllowed") or 0),
            "min_sat": int(meta.get("minSendable") or 0) // 1000,
            "max_sat": int(meta.get("maxSendable") or 0) // 1000,
            "raw": meta,
        }

    return {
        "kind": "unknown",
        "title": "",
        "description": "",
        "image_data_url": "",
        "comment_allowed": 0,
        "min_sat": "",
        "max_sat": "",
    }

@app.post("/api/pay-lnurl", response_model=PayOfferResponse)
@_serialize_offer_publication
async def pay_lnurl(payload: PayLnurlRequest, request: StarletteRequest) -> PayOfferResponse:
    require_pay_auth(request)
    _require_csrf(request)

    instance = lightning_backends.selected(load_config(), payload.backend_id)
    result = await _resolve_lnurl_bech32_invoice(
        lnurl=payload.lnurl,
        amount_sat=payload.amount_sat,
        comment=payload.comment,
    )

    pay_result = await _pay_lnurl_invoice(
        result, amount_sat=payload.amount_sat, instance=instance,
        method="lnurl", counterparty=payload.lnurl, memo=payload.comment or "")

    raw_output = json.dumps(
        {
            "mode": "lnurl",
            "lnurl": payload.lnurl,
            "payment_request": result["payment_request"],
            "payment_result": pay_result,
        },
        indent=2,
        ensure_ascii=False,
    )

    return PayOfferResponse(
        resolved_offer=payload.lnurl,
        raw_output=raw_output,
    )

@app.post("/api/cloudflare/create-bip353")
@_serialize_offer_publication
async def create_cloudflare_bip353(req: CloudflareBIP353Request, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    _check_cloudflare_rate_limit(request)
    _assert_no_pending_privacy_cleanup()
    record_name = _normalize_alias_name(req.record_name)
    if not str(req.offer).startswith("lno1"):
        raise HTTPException(400, "BOLT12 offer required")

    cfg = load_config()
    cf = _require_cloudflare_config(_saved_cloudflare_config(cfg))
    txt_name = _alias_dns_name(record_name)
    txt_value = build_bip353_txt_value(req.offer)
    # This legacy tool does not own existing managed names. It is create-only
    # (or an exact idempotent retry) and cannot bypass the managed refresh path.
    _assert_alias_name_available(cfg, record_name)
    result = await _cloudflare_upsert_txt_record(name=txt_name, content=txt_value,
                                                 cloudflare_config=cf)

    cfg = load_config()
    public_bolt12_address = str(cfg.get("public_bolt12_address", "")).strip()

    human_readable_address = ""
    if "@" in public_bolt12_address:
        domain = public_bolt12_address.split("@", 1)[1].strip()
        if domain:
            human_readable_address = f"{record_name}@{domain}"

    return {
        "ok": True,
        "name": txt_name,
        "content": txt_value,
        "result": result,
        "human_readable_address": human_readable_address,
    }

@app.get("/api/alias")
def list_aliases(request: StarletteRequest):
    require_pay_auth(request)
    cfg = load_config()
    aliases = cfg.get("aliases", {}) or {}

    items = [_build_alias_response(name, alias_data, cfg) for name, alias_data in sorted(aliases.items())]
    if items:
        signer = _zap_activation_signer()
        registered = _lnurl_registration_configured(cfg)
        for item in items:
            item["identity_status"] = _manager_identity_status(cfg, item["name"], signer)
            if item["lnurl_available"] and registered:
                item["zap_status"] = item["identity_status"]["zap"]
    return JSONResponse({
        "items": items,
        "address_privacy": _address_privacy(cfg),
    }, headers=_no_store_headers())


def _apply_address_privacy(cfg, changes):
    cfg["address_privacy"] = {**(cfg.get("address_privacy") or {}), **changes}


@app.patch("/api/address-privacy")
@_serialize_offer_publication
async def update_address_privacy(payload: AddressPrivacyUpdate, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    _assert_no_pending_privacy_cleanup()
    cfg = load_config()
    _check_setup_revision(cfg, request.headers.get("x-setup-revision"))
    expected_config = copy.deepcopy(cfg)
    _apply_address_privacy(cfg, payload.model_dump(exclude_unset=True))
    saved = save_config(cfg, expected_config=expected_config, strict_setup=True)
    return JSONResponse(_address_privacy(saved), headers=_no_store_headers({
        "X-Setup-Revision": _setup_revision(saved),
    }))


@app.patch("/api/alias/{name}/privacy", response_model=AliasResponse)
@_serialize_offer_publication
async def update_alias_privacy(name: str, payload: AliasPrivacyUpdate, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    _assert_no_pending_privacy_cleanup()
    cfg = load_config()
    expected_config = copy.deepcopy(cfg)
    alias_name = _normalize_alias_name(name)
    alias = (cfg.get("aliases") or {}).get(alias_name)
    if not isinstance(alias, dict):
        raise HTTPException(404, "Alias not found")
    alias.update(listed=payload.payment_page_enabled, payment_page_enabled=payload.payment_page_enabled)
    save_config(cfg, expected_config=expected_config)
    return _build_alias_response(alias_name, alias, cfg)


# Both public PNG and landing-page SVG rendering share a fixed worker budget.
# Allow a small bounded queue for pages loading multiple QR images at once.
# Reject overload beyond that queue. The slot belongs to
# the actual worker future, not the HTTP request (which may be cancelled).
_PUBLIC_QR_MAX_BYTES = 4096
_PUBLIC_QR_MAX_CONCURRENT = 2
_PUBLIC_QR_MAX_WAITING = 4
_PUBLIC_QR_SLOTS = BoundedSemaphore(_PUBLIC_QR_MAX_CONCURRENT + _PUBLIC_QR_MAX_WAITING)
_PUBLIC_QR_EXECUTOR = ThreadPoolExecutor(
    max_workers=_PUBLIC_QR_MAX_CONCURRENT, thread_name_prefix="public-qr"
)


async def _render_public_qr(renderer, value: str):
    if not value or len(value) > _PUBLIC_QR_MAX_BYTES:
        raise HTTPException(422, "QR payload is empty or too large.")
    try:
        byte_length = len(value.encode("utf-8"))
    except UnicodeError:
        raise HTTPException(422, "Invalid QR payload.") from None
    if byte_length > _PUBLIC_QR_MAX_BYTES:
        raise HTTPException(422, "QR payload is too large.")
    if not _PUBLIC_QR_SLOTS.acquire(blocking=False):
        raise HTTPException(503, "QR renderer busy. Try again shortly.",
                            headers={"Retry-After": "1"})
    try:
        work = _PUBLIC_QR_EXECUTOR.submit(renderer, value)
    except BaseException:
        _PUBLIC_QR_SLOTS.release()
        raise
    work.add_done_callback(lambda _: _PUBLIC_QR_SLOTS.release())
    future = asyncio.wrap_future(work)
    try:
        return await asyncio.shield(future)
    except asyncio.CancelledError:
        # Do not cancel native work or free its admission slot prematurely.
        future.add_done_callback(lambda done: None if done.cancelled() else done.exception())
        raise
    except (qrcode.exceptions.DataOverflowError, ValueError):
        # qrcode versions may report capacity overflow as either exception.
        raise HTTPException(422, "Payload exceeds QR code capacity.") from None


def _public_qr_png(value: str) -> bytes:
    img = qrcode.make(value)
    buf = BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


@app.get("/api/qr/{value}")
async def qr_code(value: str):
    png = await _render_public_qr(_public_qr_png, value)
    return Response(
        png,
        media_type="image/png",
        headers={
            "Cache-Control": "public, max-age=300",
            "X-BOLT12-Pay-QR-Type": _classify_qr_value(value),
            "X-Content-Type-Options": "nosniff",
        },
    )

@app.post("/api/alias", response_model=AliasResponse)
async def create_alias_http(payload: AliasCreateRequest, request: StarletteRequest):
    _require_csrf(request)
    async with lightning_backends.CONFIG_LOCK:
        if payload.publish_dns:
            if payload.kind == "lnurl":
                raise HTTPException(422, "An LNURL-only request cannot publish BIP353.")
            require_pay_auth(request)
            _check_cloudflare_rate_limit(request)
            return await _create_published_receiving_alias(payload)
        return create_alias(payload, request)


async def _create_published_receiving_alias(payload: AliasCreateRequest):
    _assert_no_pending_privacy_cleanup()
    cfg = load_config()
    expected_config = copy.deepcopy(cfg)
    lightning_backends.selected(cfg, payload.backend_id)
    backend_id = lightning_backends.state(cfg)["active"]
    name = _normalize_alias_name(payload.name)
    address = f"{name}@{get_bip353_base_domain()}"
    if not _cloudflare_publication_available(cfg, address):
        raise HTTPException(409, detail={"code": "receive.republish_requires_cloudflare"})

    def assert_name_free(config):
        _assert_alias_name_available(config, name)
        if address == get_public_bolt12_address().strip().lower():
            raise HTTPException(409, detail={"code": "receive.alias_conflict"})

    assert_name_free(cfg)
    cloudflare = _saved_cloudflare_config(cfg)
    dns_name = _public_bip353_dns_name(address, cloudflare["zone_name"])
    if await _lookup_receiving_txt(dns_name, cloudflare):
        raise HTTPException(409, detail={"code": "receive.alias_conflict"})

    description = payload.description.strip()
    if not description or (backend_id != lightning_backends.LND_ID and len(description) > 128):
        raise HTTPException(422, detail={"code": "wallet.invalid_target"})
    try:
        offer = (await _create_bound_offer(
            OfferRequest(description=description, amount=payload.amount_sat), backend_id, cfg,
        )).offer
    except (httpx.HTTPError, OSError, ValueError):
        raise HTTPException(502, detail={"code": "wallet.unavailable"}) from None
    if not offer.startswith("lno1") or _offer_backend_candidates(offer, cfg) != {backend_id}:
        raise HTTPException(409, detail={"code": "receive.alias_conflict"})
    if await _lookup_receiving_txt(dns_name, cloudflare):
        raise HTTPException(409, detail={"code": "receive.alias_conflict"})
    assert_name_free(load_config())
    await _publish_receiving_txt(dns_name, offer, cloudflare, [])

    latest = cfg
    alias = {
        "backend_id": backend_id,
        "description": description,
        "amount_sat": payload.amount_sat,
        "published": True,
        "dns_name": dns_name,
        "dns_content": build_bip353_txt_value(offer),
        "dns_zone_id": cloudflare["zone_id"],
        "last_offer": offer,
        "listed": False,
        "payment_page_enabled": False,
    }
    latest["aliases"] = {**(latest.get("aliases") or {}), name: alias}
    try:
        save_config(latest, expected_config=expected_config)
    except (HTTPException, OSError):
        raise HTTPException(503, detail={"code": "receive.dns_published_save_failed"}) from None
    return _build_alias_response(name, alias)


def create_alias(payload: AliasCreateRequest, request: StarletteRequest):
    require_pay_auth(request)
    _assert_no_pending_privacy_cleanup()
    cfg = load_config()
    expected_config = copy.deepcopy(cfg)
    aliases = cfg.get("aliases", {}) or {}

    name = _normalize_alias_name(payload.name)
    if payload.kind == "lnurl":
        if name in _PUBLIC_ALIAS_RESERVED_NAMES:
            raise HTTPException(400, detail={"code":"alias.reserved_name"})
        if name in {".", ".."}:
            raise HTTPException(400, "Invalid Lightning address name")
        if privacy_mode_enabled() or not _lnurl_registration_configured():
            raise HTTPException(409, detail={"code": "receive.alias_https_required"})
        if payload.backend_id is None:
            raise HTTPException(422, "Select a receiving wallet.")
        if payload.backend_id == lightning_backends.LND_ID and not _lnd_is_configured():
            raise HTTPException(409, "LND is not configured in this installation.")
    _assert_alias_name_available(cfg, name)
    lightning_backends.selected(cfg, payload.backend_id)
    description = payload.description.strip()
    if not description:
        raise HTTPException(422, "Lightning address description cannot be empty.")

    aliases[name] = {
        "backend_id": lightning_backends.state(cfg).get('active', lightning_backends.LND_ID),
        "description": description,
        "amount_sat": payload.amount_sat,
        "published": False,
        "dns_name": None,
        "dns_content": None,
        "last_offer": None,
        "listed": False,
        "payment_page_enabled": False,
    }

    cfg["aliases"] = aliases
    save_config(cfg, expected_config=expected_config)

    return _build_alias_response(name, aliases[name], cfg)


def _manual_alias_dns_scope(cfg, alias_name, alias):
    """Use recorded publication evidence, not the current receiving address."""
    cf = _require_cloudflare_config(_saved_cloudflare_config(cfg))
    name = str(alias.get("dns_name") or "").strip().lower().rstrip(".")
    offer = alias.get("last_offer")
    marker = f"{alias_name}.user._bitcoin-payment."
    zone_id = alias.get("dns_zone_id")
    if (not name.startswith(marker) or not name.endswith("." + cf["zone_name"])
            or not name[len(marker):] or not isinstance(offer, str)
            or not offer.startswith("lno") or offer != offer.strip()
            or not _valid_lnurl_hostname(name[len(marker):])
            or zone_id != cf["zone_id"]):
        raise HTTPException(409, "Saved DNS ownership cannot be verified. Check and repair DNS first; alias retained.")
    expected = _normalize_dns_txt_record(build_bip353_txt_value(offer))
    content = alias.get("dns_content")
    if not isinstance(content, str) or _normalize_dns_txt_record(content) != expected:
        raise HTTPException(409, "Saved DNS content cannot be verified. Check and repair DNS first; alias retained.")
    # Do not remove a record claimed by another local publication.
    def same_name(value):
        return str(value or "").strip().lower().rstrip(".") == name
    if (any(same_name(item.get("dns_name")) for key, item in (cfg.get("aliases") or {}).items()
            if key != alias_name)
            or any(same_name(item.get("dns_name")) for item in list_all_history_bip353())
            or any(same_name(item.get("dns_name")) for item in cfg.get("bip353_publications") or [])):
        raise HTTPException(409, "DNS name belongs to another local publication. Alias retained.")
    user, sep, domain = str(cfg.get("public_bolt12_address") or PUBLIC_BIP353_ADDRESS).strip().lower().partition("@")
    if sep and same_name(f"{user}.user._bitcoin-payment.{domain}"):
        raise HTTPException(409, "DNS name belongs to the standard receiving address. Alias retained.")
    return name, offer, cf


@app.delete("/api/alias/{name}")
@_serialize_offer_publication
async def delete_alias(name: str, request: StarletteRequest, delete_dns: bool = False):
    require_pay_auth(request)
    _require_csrf(request)
    _assert_no_pending_privacy_cleanup()
    cfg = load_config()
    expected_config = copy.deepcopy(cfg)
    aliases = cfg.get("aliases", {}) or {}

    alias_name = _normalize_alias_name(name)

    if alias_name not in aliases:
        raise HTTPException(status_code=404, detail="Alias not found")

    deleted = aliases[alias_name]
    dns_result = None

    if delete_dns and _alias_is_combined(deleted) and cfg.get("dns_mode") == "cloudflare":
        dns_name, offer, cf = _manual_alias_dns_scope(cfg, alias_name, deleted)
        # Do not discard the ownership evidence on a provider error or conflict.
        # A retry after partial deletion is safe: absent records are success.
        try:
            dns_result = await _cloudflare_delete_txt_record(
                name=dns_name, cloudflare_config=cf, expected_offers={offer}, recheck=True,
            )
        except (httpx.HTTPError, HTTPException):
            raise HTTPException(502, "Cloudflare DNS deletion failed. Alias retained; retry is safe.") from None
        if dns_result.get("retained_bolt12"):
            raise HTTPException(409, "DNS record changed or conflicts with another payment record. Alias retained.")

    aliases.pop(alias_name)
    # A deleted registration must never begin routing to another wallet.
    cfg["retired_payment_aliases"] = sorted(set(cfg.get("retired_payment_aliases") or ()) | {alias_name})
    cfg["aliases"] = aliases
    save_config(cfg, expected_config=expected_config)

    return {
        "ok": True,
        "deleted": _build_alias_response(alias_name, deleted),
        "dns_deleted": dns_result,
    }

@app.patch("/api/alias/{name}", response_model=AliasResponse)
@_serialize_offer_publication
async def update_alias(name: str, payload: AliasUpdateRequest, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    _assert_no_pending_privacy_cleanup()
    cfg = load_config()
    expected_config = copy.deepcopy(cfg)
    aliases = cfg.get("aliases", {}) or {}

    alias_name = _normalize_alias_name(name)

    if alias_name not in aliases:
        raise HTTPException(status_code=404, detail="Alias not found")

    alias_data = aliases[alias_name]
    description = payload.description.strip()
    if not description:
        raise HTTPException(422, "Lightning address description cannot be empty.")
    alias_data["description"] = description
    alias_data["amount_sat"] = payload.amount_sat

    aliases[alias_name] = alias_data
    cfg["aliases"] = aliases
    save_config(cfg, expected_config=expected_config)

    return _build_alias_response(alias_name, alias_data)

@app.post("/api/create-invoice", response_model=CreateInvoiceResponse)
async def create_invoice(payload: CreateInvoiceRequest, request: StarletteRequest) -> CreateInvoiceResponse:
    # Only explicit JSON null or integer zero denotes an amountless invoice.
    amount = payload.amount_sat if payload.amount_sat != 0 else None
    if payload.is_amp:
        require_pay_auth(request)
        _require_csrf(request)
        if payload.backend_id != lightning_backends.LND_ID:
            raise HTTPException(400, detail={"code": "receive.amp_unavailable"})
        lightning_backends.selected(load_config(), payload.backend_id)
        result = await _create_bolt11_invoice(
            amount_sat=amount, memo=payload.memo,
            expiry=payload.expiry or amp_invoices.DEFAULT_EXPIRY, is_amp=True,
        )
        return CreateInvoiceResponse(
            payment_request=result["payment_request"], payment_hash=result["payment_hash"],
            expires_at=result["expires_at"], is_amp=True,
        )
    if _is_pay_ui_enabled() and not _is_pay_session_valid(request):
        raise HTTPException(status_code=401, detail="Authentication required")
    _require_csrf(request)
    instance = lightning_backends.selected(load_config(), payload.backend_id)
    if instance:
        require_pay_auth(request)
        result = await _phoenix_backend(instance).create(amount, payload.memo, payload.expiry or 3600)
    else:
        result = await _create_bolt11_invoice(
            amount_sat=0 if amount is None else amount,
            memo=payload.memo,
            expiry=payload.expiry or 3600,
        )

    return CreateInvoiceResponse(
        payment_request=result["payment_request"],
        payment_hash=result["payment_hash"],
        expires_at=None,
    )


@app.post("/api/alias/{name}/bolt11-fallback")
async def create_public_alias_bolt11_fallback(
    name: str,
    request: StarletteRequest,
):
    if privacy_mode_enabled():
        raise HTTPException(status_code=404, detail="BOLT11 fallback is disabled")

    alias_name = _normalize_alias_name(name)
    cfg = load_config()
    alias_data = (cfg.get("aliases", {}) or {}).get(alias_name)
    if not isinstance(alias_data, dict) or not _alias_payment_page_enabled(alias_data):
        raise HTTPException(status_code=404, detail="Alias not found")
    backend_id = alias_data.get('backend_id', lightning_backends.LND_ID)
    if not lightning_backends.can_issue_public_invoice(cfg, backend_id):
        raise HTTPException(status_code=404, detail="BOLT11 fallback is unavailable for this alias")

    _check_public_alias_invoice_rate_limit(request, alias_name)

    fixed_amount_sat = alias_data.get("amount_sat")
    request_data: dict[str, Any] = {}
    try:
        parsed_request_data = await request.json()
        if isinstance(parsed_request_data, dict):
            request_data = parsed_request_data
    except Exception:
        request_data = {}

    amount_sat = fixed_amount_sat or request_data.get("amount_sat")
    try:
        amount_sat = int(amount_sat)
    except (TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=400,
            detail="Enter an amount for the BOLT11 fallback invoice",
        ) from exc

    max_amount_sat = max(1, LNURL_MAX_SENDABLE_MSAT // 1000)
    if amount_sat < 1 or amount_sat > max_amount_sat:
        raise HTTPException(
            status_code=400,
            detail=f"Amount must be between 1 and {max_amount_sat} sats",
        )

    address = _alias_address(alias_name)
    description = str(alias_data.get("description") or "Lightning payment").strip()
    result = await _create_public_bound_invoice(
        backend_id,
        amount_sat=amount_sat,
        memo=f"BOLT11 alias fallback: {address} · {description}",
        expiry=3600,
        method="bolt11_alias_fallback",
        counterparty=address,
    )
    return {
        "payment_request": result["payment_request"],
        "payment_hash": result["payment_hash"],
        "expires_in": 3600,
    }

@app.post("/api/alias/{name}/publish", response_model=AliasResponse)
@_serialize_offer_publication
async def publish_alias(name: str, request: StarletteRequest):
    return await _publish_or_refresh_alias(name, request)

@app.post("/api/alias/{name}/refresh-offer", response_model=AliasResponse)
@_serialize_offer_publication
async def refresh_alias_offer(name: str, request: StarletteRequest):
    return await _publish_or_refresh_alias(name, request, allow_first_publication=False)


async def _publish_or_refresh_alias(name: str, request: StarletteRequest, *, allow_first_publication: bool = True):
    require_pay_auth(request)
    _require_csrf(request)
    _assert_no_pending_privacy_cleanup()
    cfg = load_config()
    expected_config = copy.deepcopy(cfg)
    aliases = cfg.get("aliases", {}) or {}

    alias_name = _normalize_alias_name(name)

    if alias_name not in aliases:
        raise HTTPException(status_code=404, detail="Alias not found")

    alias_data = aliases[alias_name]
    new_publication = not _alias_is_combined(alias_data)
    if new_publication and not allow_first_publication:
        raise HTTPException(409, "Publish BIP353 before renewing its offer.")
    dns_name = _alias_dns_name(alias_name)
    cloudflare = None
    records = []
    _assert_bip353_name_available(cfg, alias_name)
    if cfg.get("dns_mode") == "cloudflare":
        cloudflare = _require_cloudflare_config(_saved_cloudflare_config(cfg))
        address = f"{alias_name}@{dns_name.split('.user._bitcoin-payment.', 1)[1]}"
        if _public_bip353_dns_name(address, cloudflare["zone_name"]) != dns_name:
            raise HTTPException(409, "Alias DNS name changed; check DNS before refreshing")
        if alias_data.get("dns_zone_id") not in (None, "", cloudflare["zone_id"]):
            raise HTTPException(409, "Saved Cloudflare zone differs; check and repair DNS first")
        records = await _lookup_receiving_txt(dns_name, cloudflare)
        if records:
            # Only replace an exact, previously recorded publication. Legacy
            # entries can acquire evidence via the existing DNS repair action.
            if new_publication or len(records) != 1:
                raise HTTPException(409, detail={"code": "receive.alias_conflict"})
            saved_name, saved_offer, _ = _manual_alias_dns_scope(cfg, alias_name, alias_data)
            record = records[0]
            if (saved_name != dns_name or not _is_standard_offer_txt(record, dns_name, saved_offer)
                    or _normalize_dns_txt_record(str(record.get("content") or ""))
                       != _normalize_dns_txt_record(alias_data["dns_content"])
                    or not re.fullmatch(r"[A-Za-z0-9_-]+", str(record.get("id") or ""))):
                raise HTTPException(409, "DNS content changed; check and repair DNS first")
    elif alias_data.get("dns_zone_id"):
        # Do not destroy evidence for an outstanding Cloudflare publication
        # by replacing its local offer while DNS management is disabled.
        raise HTTPException(409, "Previous Cloudflare publication must be retained")
    description = alias_data.get("description") or f"{alias_name}@{get_lnurl_base_domain()}"
    amount_sat = alias_data.get("amount_sat")

    offer_response = await _create_bound_offer(
        OfferRequest(
            amount=amount_sat,
            description=description,
        ), alias_data.get('backend_id', lightning_backends.LND_ID), cfg,
    )

    dns_content = build_bip353_txt_value(offer_response.offer)

    if cloudflare is not None:
        current = load_config()
        if ((current.get("aliases") or {}).get(alias_name) != alias_data
                or current.get("dns_mode") != "cloudflare"
                or _saved_cloudflare_config(current) != cloudflare
                or _alias_dns_name(alias_name) != dns_name):
            raise HTTPException(409, "Alias or Cloudflare configuration changed; retry")
        _assert_bip353_name_available(current, alias_name)
        # The central writer repeats the provider read immediately before
        # writing; this check also protects callers using mocked writers.
        latest_records = await _lookup_receiving_txt(dns_name, cloudflare)
        if _alias_dns_records_revision(latest_records) != _alias_dns_records_revision(records):
            raise HTTPException(409, "DNS records changed; review before refreshing")
        await _cloudflare_upsert_txt_record(name=dns_name, content=dns_content,
                                          cloudflare_config=cloudflare, existing_records=records)

    alias_data["published"] = True
    alias_data["dns_name"] = dns_name
    alias_data["dns_content"] = dns_content
    alias_data["last_offer"] = offer_response.offer
    if cloudflare is not None:
        alias_data["dns_zone_id"] = cloudflare["zone_id"]

    # Never reinsert an alias deleted or rebound while the DNS call was running.
    # The conditional merge preserves unrelated changes (e.g. pending zaps).
    cfg["aliases"] = aliases
    try:
        save_config(cfg, expected_config=expected_config)
    except (HTTPException, OSError):
        if cfg.get("dns_mode") == "cloudflare":
            raise HTTPException(503, detail={"code": "receive.dns_published_save_failed"}) from None
        raise

    return _build_alias_response(alias_name, alias_data)

def _public_description_html(description: str | None) -> str:
    if description:
        return escape(str(description))
    return '<span data-i18n="payment.default_description">Lightning payment</span>'


def _public_amount_html(amount_sat: int | None) -> str:
    if not amount_sat:
        return '<span data-i18n="amount.variable">variable amount</span>'
    params = escape(json.dumps({"amount": amount_sat}))
    return (
        f'<span data-i18n="amount.fixed" data-i18n-params="{params}">'
        f'{escape(str(amount_sat))} sats</span>'
    )


_PUBLIC_ALIAS_RESERVED_NAMES = frozenset({
    "admin", "pay", "app", "links", "api", "favicon.ico", "service-worker.js",
    "pwa-install.js", "pay-intent", "bolt12-pay-companion.apk",
    "public.webmanifest", "pay.webmanifest", "admin.webmanifest",
    "icon.svg", "static", "alias",
})


def _public_receiving_qr_data(value: str) -> str:
    # Vector output keeps address modules sharp at any CSS size/device pixel ratio.
    # A full four-module white quiet zone is part of the image, never CSS padding.
    code = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, box_size=10, border=4)
    code.add_data(value)
    try:
        code.make(fit=True)
    except ValueError as exc:
        # Some qrcode versions validate the computed version before reporting overflow.
        if str(exc).startswith("Invalid version (was 41,"):
            raise qrcode.exceptions.DataOverflowError("QR payload exceeds maximum capacity") from None
        raise
    image = code.make_image(image_factory=qrcode.image.svg.SvgPathFillImage,
                           attrib={"shape-rendering": "crispEdges"})
    encoded = base64.b64encode(image.to_string()).decode("ascii")
    return f"data:image/svg+xml;base64,{encoded}"


def _landing_receiving_display(value: str) -> str:
    if value.lower().startswith("lno1") and len(value) > 40:
        return value[:30] + "..."
    return value


def _matching_standard_bip353_alias(cfg: dict[str, Any], address: str, resolved: str) -> bool:
    """Permit an overlapping public alias only with exact managed provenance.

    This is display-only: do not publish, repair, rebind or select a direct
    public offer. An existing explicit standard publication takes precedence.
    """
    alias = (cfg.get("aliases") or {}).get(_address_username(address))
    if not isinstance(alias, dict) or alias.get("published") is not True:
        return False
    if not _alias_payment_page_enabled(alias):
        return False
    if not _cloudflare_publication_available(cfg, address):
        return False
    cf = _saved_cloudflare_config(cfg)
    name = _public_bip353_dns_name(address, cf["zone_name"])
    if (alias.get("dns_name") != name or alias.get("dns_zone_id") != cf["zone_id"]
            or alias.get("last_offer") != resolved
            or alias.get("dns_content") != build_bip353_txt_value(resolved)):
        return False
    owner = alias.get("backend_id", lightning_backends.LND_ID)
    if _offer_backend_candidates(resolved, cfg) != {owner}:
        return False
    publication = _last_public_bip353_publication(cfg, name, cf)
    if publication is not None:
        if publication.get("offer") != resolved or publication.get("backend_id") != owner:
            return False
    elif _public_receiving_backend_id(cfg) != owner:
        return False
    return lightning_backends.can_issue_public_invoice(cfg, owner)


async def _public_standard_receiving_card(cfg: dict[str, Any]) -> str:
    visibility = _address_privacy(cfg)
    if not visibility["show_standard_receiving_qr"]:
        return ""
    show_offer = visibility["show_standard_offer"]
    show_bip353 = visibility["show_standard_bip353"]
    show_lnurl = visibility["show_standard_lnurl"]
    direct_offer = _public_standard_offer(cfg) if show_offer else ""
    # Legacy managed DNS offers can remain the first target even when their
    # address is hidden, but only with the existing explicit publication proof.
    legacy_offer = show_offer and "public_standard_offer" not in cfg

    def configured_address(field: str, environment_address: str) -> str:
        if cfg.get("public_receiving_backend_id") == privacy_cleanup.UNASSIGNED:
            return ""
        address = str(cfg.get(field) or environment_address).strip().lower()
        if address == backend_config.DEFAULT_CONFIG[field]:
            return ""
        username = _address_username(address)
        if not username or not _valid_lnurl_hostname(address.split("@", 1)[1]):
            return ""
        # LNURL aliases change callback routing. Keep that conflict guard.
        # BIP353 can share an exact published DNS target, verified below.
        if username in (cfg.get("aliases") or {}):
            if field != "public_bolt12_address":
                return ""
            alias = (cfg.get("aliases") or {})[username]
            if (not isinstance(alias, dict) or alias.get("published") is not True
                    or not _alias_payment_page_enabled(alias)):
                return ""
        return address

    bip353_address = configured_address("public_bolt12_address", PUBLIC_BIP353_ADDRESS) if show_bip353 or legacy_offer else ""
    lnurl_address = configured_address("public_lnurl_address", PUBLIC_LNURL_ADDRESS) if show_lnurl else ""
    lnurl_available = False
    if lnurl_address:
        binding, _ = _manager_standard_lnurl_binding(cfg, lnurl_address)
        if binding["available"] is True:
            lnurl_available = True

    offer = ""
    if bip353_address:
        try:
            # Use only the DNS payment record for the configured standard
            # address. Creating an Offer or saving history cannot select it.
            resolved = await asyncio.to_thread(_resolve_bip353_address, bip353_address, require_unique=True)
            if re.fullmatch(r"lno1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]+", resolved, re.I):
                owners = _offer_backend_candidates(resolved, cfg)
                overlaps_alias = _address_username(bip353_address) in (cfg.get("aliases") or {})
                if (len(owners) < 2
                        and all(lightning_backends.can_issue_public_invoice(cfg, owner) for owner in owners)
                        and (not overlaps_alias or _matching_standard_bip353_alias(cfg, bip353_address, resolved))):
                    offer = resolved
                    # Upgrade only from exact, previously managed publication evidence.
                    # A manually cleared standalone offer must stay cleared.
                    if (legacy_offer and len(owners) == 1
                            and _cloudflare_publication_available(cfg, bip353_address)):
                        cf = _saved_cloudflare_config(cfg)
                        name = _public_bip353_dns_name(bip353_address, cf["zone_name"])
                        published = _last_public_bip353_publication(cfg, name, cf)
                        if published and published.get("offer") == resolved and published.get("backend_id") in owners:
                            direct_offer = resolved
        except HTTPException:
            pass

    # A standalone public offer is independent of DNS and always comes first.
    addresses = [("BOLT12 Offer", direct_offer)] if direct_offer else []
    bip353_visible = bool(show_bip353 and offer)
    if bip353_visible:
        addresses.append(("BIP353 · LNURL" if lnurl_available and bip353_address == lnurl_address else "BIP353", bip353_address))
    if lnurl_available and not (bip353_visible and bip353_address == lnurl_address):
        addresses.append(("LNURL", lnurl_address))
    choices = []
    for protocol, address in addresses:
        try:
            qr_src = await _render_public_qr(_public_receiving_qr_data, address)
            choices.append((protocol, address, qr_src))
        except HTTPException as exc:
            # Oversized legacy offers must not break other receiving targets.
            # Overload is temporary: return 503 rather than silently hide a target.
            if exc.status_code != 422:
                raise
            continue
    if not choices:
        return ""
    protocol, address, qr_src = choices[0]
    if len(choices) > 1:
        selector = '<div class="landingReceiveChoices" role="group" data-i18n-aria-label="receive.protocol" aria-label="Address protocol">'
        selector += "".join(
            f'<button type="button" class="secondary" data-receive-protocol="{kind}" '
            f'data-receive-address="{escape(value)}" data-receive-qr="{src}" '
            f'aria-pressed="{str(index == 0).lower()}">{kind}</button>'
            for index, (kind, value, src) in enumerate(choices)
        )
        selector += '</div>'
    else:
        selector = f'<div class="aliasMeta landingReceiveProtocol">{protocol}</div>'
    return f"""
    <section class="aliasCard landingReceive" id="landingReceiveCard" data-offer="{str(protocol == "BOLT12 Offer").lower()}" data-expanded="false" aria-labelledby="landingReceiveTitle">
      <h2 id="landingReceiveTitle" data-i18n="receive.title">Standard receiving addresses</h2>
      <div class="landingReceiveContent">
        <div class="landingReceiveVisual">
          {selector}
          <button type="button" class="landingReceiveQrAction" id="landingReceiveCopyQr"
                  data-copy-address="{escape(address)}" data-i18n-aria-label="action.copy_address" aria-label="Copy address">
            <img class="landingReceiveQr" id="landingReceiveQr" src="{qr_src}" width="190" height="190"
                 alt="Standard receiving address QR" data-i18n-alt="receive.qr">
          </button>
        </div>
        <div>
          <div class="landingReceiveAddress">
            <button type="button" class="mono landingAddressValue" id="landingReceiveAddress"
                    data-copy-address="{escape(address)}" data-i18n-title="action.copy_address" data-i18n-aria-label="action.copy_address">{escape(_landing_receiving_display(address))}</button>
          </div>
          <a class="btn secondary" id="landingReceiveWallet" href="lightning:{escape(address)}"
             data-i18n="receive.wallet">Open with wallet</a>
          <button type="button" class="secondary landingQrExpand" id="landingReceiveExpand" aria-pressed="false" aria-controls="landingReceiveQr" data-i18n="receive.enlarge_qr" {"" if protocol == "BOLT12 Offer" else "hidden"}>Enlarge QR</button>
        </div>
      </div>
    </section>
    """


@app.get("/", response_class=HTMLResponse)
@app.get("/links", response_class=HTMLResponse)
async def public_index_page(request: StarletteRequest):
    cfg = load_config()
    privacy = _address_privacy(cfg)
    listing_enabled = privacy["public_listing"]
    standard_receiving_html = await _public_standard_receiving_card(cfg) if privacy["show_standard_receiving_qr"] else ""
    aliases = (cfg.get("aliases") or {}) if listing_enabled else {}

    items_html = ""

    for alias_name, alias in aliases.items():
        if not _alias_payment_page_enabled(alias) or lightning_backends.alias_page_hidden(cfg, alias):
            continue
        description_html = _public_description_html(alias.get("description"))
        amount_sat = alias.get("amount_sat")
        amount_html = _public_amount_html(amount_sat)

        combined = _alias_is_combined(alias)
        domain = get_bip353_base_domain() if combined else get_lnurl_base_domain()
        if not domain:
            continue
        display_address = f"{alias_name}@{domain}"

        items_html += f"""
        <div class="aliasCard">
          <div class="aliasTitle mono">{escape(display_address)}</div>
          <div class="aliasMeta">
            {description_html}<br />
            <span class="amount-label" data-i18n="amount.label">Amount</span>: {amount_html}
          </div>
          <div class="row">
            <button data-i18n="action.open" data-alias-path="/alias/{escape(quote(alias_name, safe=''))}" onclick="window.open(this.dataset.aliasPath, '_blank', 'noopener')">Open</button>
            <button data-i18n="action.copy_address" class="secondary" data-copy-address="{escape(display_address)}">Copy address</button>
          </div>
        </div>
        """
    if listing_enabled and not items_html:
        items_html = """
    <div class="aliasCard" data-empty-alias-list="1">
      <div class="aliasMeta" data-i18n="alias.empty">No public aliases available yet.</div>
    </div>
        """


    configured = _is_pay_ui_configured()
    authenticated = configured and _is_pay_session_valid(request)

    if authenticated:
        header_actions = """
          <button type="button" class="secondary headerIconAction"
                  id="landingNavToggle" aria-expanded="false"
                  aria-controls="landingNavPanel"
                  data-i18n-title="nav.menu"
                  data-i18n-aria-label="nav.menu"
                  aria-label="Navigation">
            <svg viewBox="0 0 24 24" fill="none"
                 stroke="currentColor" stroke-width="1.7"
                 stroke-linecap="round" aria-hidden="true">
              <path d="M4 6h16M4 12h16M4 18h16"/>
            </svg>
          </button>
          <button type="button"
                  class="secondary headerIconAction headerLogout"
                  id="landingLogoutBtn"
                  data-i18n-title="nav.logout"
                  data-i18n-aria-label="nav.logout"
                  aria-label="Logout">
            <svg viewBox="0 0 24 24" fill="none"
                 stroke="currentColor" stroke-width="1.7"
                 stroke-linecap="round" stroke-linejoin="round"
                 aria-hidden="true">
              <path d="M10 17l5-5-5-5M15 12H3M13 3h6a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-6"/>
            </svg>
          </button>
        """

        nav_panel = """
          <nav id="landingNavPanel" class="headerNavPanel"
               data-i18n-aria-label="nav.menu" hidden>
            <a href="/pay">
              <img src="/assets/icons/bolt.svg" alt="" aria-hidden="true">
              <span data-i18n="action.pay">Wallet</span>
            </a>
            <a href="/app">
              <img src="/assets/icons/lightning-address.svg?rev=2" alt="" aria-hidden="true">
              <span data-i18n="nav.console">Lightning Address Manager</span>
            </a>
            <a href="/relay">
              <span class="relayNavIcon" aria-hidden="true"></span>
              <span data-i18n="relay.title">Relay Manager</span>
            </a>
            <a href="/app?setup=1">
              <svg viewBox="0 0 24 24" fill="none"
                   stroke="currentColor" stroke-width="1.7"
                   aria-hidden="true">
                <path d="M4 6h16M4 12h16M4 18h16"/>
                <circle cx="8" cy="6" r="2" fill="currentColor"/>
                <circle cx="16" cy="12" r="2" fill="currentColor"/>
                <circle cx="10" cy="18" r="2" fill="currentColor"/>
              </svg>
              <span data-i18n="action.setup">Setup wizard</span>
            </a>
          </nav>
        """

        owner_actions = """
          <div class="landingOwnerActions">
            <a class="landingAction" id="landingOpenPay" href="/pay">
              <span data-i18n="action.pay">Wallet</span>
            </a>
            <a class="landingAction secondary"
               id="landingOpenApp" href="/app">
              <span data-i18n="nav.console">Lightning Address Manager</span>
            </a>
          </div>
        """

    elif configured:
        header_actions = """
          <a class="landingAction secondary landingLogin"
             id="landingLoginBtn" href="/pay-login?next=/pay">
            <svg viewBox="0 0 24 24" fill="none"
                 stroke="currentColor" stroke-width="1.7"
                 stroke-linecap="round" stroke-linejoin="round"
                 aria-hidden="true">
              <path d="m10 17 5-5-5-5M15 12H3M13 3h6a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-6"/>
            </svg>
            <span data-i18n="action.login">Login</span>
          </a>
        """
        nav_panel = ""
        owner_actions = ""

    else:
        header_actions = ""
        nav_panel = ""
        owner_actions = """
          <div class="landingOwnerActions">
            <a class="landingAction" id="landingSetup"
               href="/app?setup=1">
              <span data-i18n="action.setup">Setup wizard</span>
            </a>
          </div>
        """

    html = f"""
<!doctype html>
<html lang="en">
<head>
<script src="/assets/i18n/runtime.js?v={escape(APP_VERSION)}"></script>
<script src="/assets/i18n/landing.js?v={escape(APP_VERSION)}&amp;rev=8"></script>
<script src="/assets/csrf-fetch.js"></script>
<link rel="stylesheet" href="/assets/header-nav.css?v=2">
<script defer src="/assets/header-nav.js?v=2"></script>
<script>window.Bolt12I18n.use("landing");</script>

  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <link rel="icon" href="/assets/icon.png" sizes="32x32" />
  <link rel="icon" href="/assets/icon.png" sizes="192x192" />
  <link rel="icon" href="/assets/icon.png" sizes="512x512" />
  <link rel="apple-touch-icon" href="/assets/icon.png" sizes="180x180" />
  <link rel="icon" href="/assets/icon.png" sizes="32x32" />
  <link rel="icon" href="/assets/icon.png" sizes="192x192" />
  <link rel="icon" href="/assets/icon.png" sizes="512x512" />
  <link rel="apple-touch-icon" href="/assets/icon.png" sizes="180x180" />
  <link rel="icon" href="/assets/icon.png" sizes="32x32" />
  <link rel="icon" href="/assets/icon.png" sizes="192x192" />
  <link rel="icon" href="/assets/icon.png" sizes="512x512" />
  <link rel="apple-touch-icon" href="/assets/icon.png" sizes="180x180" />
  <title data-i18n="page.title">BOLT12 Pay</title>
  <style>
    body {{
      margin: 0;
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      background: linear-gradient(180deg, #0b1220, #0f172a);
      color: #eef2ff;
      min-height: 100vh;
      display: grid;
      align-items: start;
      justify-items: center;
      box-sizing: border-box;
      padding: 18px;
    }}
    .card {{
      width: 100%;
      max-width: 760px;
      box-sizing: border-box;
      background: rgba(18, 26, 43, 0.96);
      border: 1px solid #26324a;
      border-radius: 24px;
      box-shadow: 0 20px 60px rgba(0, 0, 0, .35);
      padding: 24px;
    }}
    h1 {{
      margin: 0 0 10px;
      font-size: clamp(1.35rem, 4.5vw, 2rem);
      text-align: left;
    }}
    .sub {{
      color: #a7b0c3;
      margin-bottom: 20px;
      text-align: left;
      line-height: 1.5;
    }}
    .mono {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      word-break: break-all;
    }}
    .aliasList {{
      display: grid;
      gap: 14px;
      margin-top: 18px;
    }}
    .aliasCard {{
      border: 1px solid #26324a;
      background: rgba(255,255,255,0.02);
      border-radius: 18px;
      padding: 16px;
    }}
    .aliasTitle {{
      font-weight: 700;
      font-size: 1rem;
      margin-bottom: 8px;
    }}
    .aliasMeta {{
      color: #a7b0c3;
      line-height: 1.5;
      margin-bottom: 12px;
    }}
    .row {{
      display: flex;
      gap: 10px;
      flex-wrap: wrap;
      justify-content: center;
    }}
.landingToast {{
  display: none;
  margin-bottom: 14px;
  padding: 12px 14px;
  border-radius: 14px;
  border: 1px solid rgba(143,227,136,.35);
  background: rgba(143,227,136,.10);
  color: #8fe388;
  text-align: center;
  font-size: .95rem;
  line-height: 1.4;
}}

.landingToast.show {{
  display: block;
}}

.landingToast.error {{
  border-color: rgba(255,123,114,.35);
  background: rgba(255,123,114,.10);
  color: #ff7b72;
}}

    :root {{
      --border: #26324a;
      --text: #eef2ff;
      --panel2: #151d2c;
    }}
    .pageHeaderTools {{
      margin-bottom: 18px;
    }}
    .pageHeaderTools .pill {{
      font-size: 12px;
      color: #a7b0c3;
      border: 1px solid var(--border);
      padding: 5px 9px;
      border-radius: 999px;
    }}
    .pageHeaderTools .langSwitch {{
      display: flex;
      align-items: center;
      gap: 6px;
      margin-left: auto;
    }}
    .pageHeaderTools select {{
      min-height: 36px;
      padding: 6px 10px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: #131c2e;
      color: var(--text);
    }}
    .landingBrand {{
      display: flex;
      align-items: center;
      gap: 14px;
      margin-bottom: 14px;
    }}
    .landingBrand img {{
      flex: none;
      width: 64px;
      height: 64px;
      object-fit: contain;
    }}
    .landingOwnerActions {{
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      margin-bottom: 22px;
    }}
    .landingOwnerActions .landingAction {{
      flex: 1 1 140px;
    }}
    .landingLogin svg {{
      width: 18px;
      height: 18px;
    }}
    .aliasCard .row {{
      justify-content: flex-start;
    }}
    .landingReceive h2 {{
      margin: 0 0 12px;
      font-size: 1.1rem;
      font-weight: 680;
    }}
    .landingReceiveContent {{
      display: grid;
      grid-template-columns: auto minmax(0, 1fr);
      align-items: center;
      gap: 12px clamp(14px, 3vw, 30px);
    }}
    .landingReceiveQr {{
      display: block;
      width: 190px;
      max-width: 100%;
      height: auto;
      border-radius: 0;
      image-rendering: pixelated;
    }}
    .landingReceive[data-offer="true"] .landingReceiveQr {{ width: 280px; }}
    .landingReceive[data-expanded="true"] .landingReceiveContent {{ grid-template-columns: minmax(0, 1fr); }}
    .landingReceive[data-expanded="true"] .landingReceiveQr {{ width: 520px; }}
    .landingQrExpand {{ margin-top: 6px; }}
    .landingQrExpand[hidden] {{ display: none; }}
    .landingReceiveVisual {{ min-width: 0; }}
    .landingReceiveQrAction {{
      display: block;
      max-width: 100%;
      padding: 0;
      border: 0;
      border-radius: 0;
      background: none;
      cursor: pointer;
    }}
    .landingReceiveChoices {{ display: flex; gap: 6px; margin-bottom: 8px; flex-wrap: wrap; }}
    .landingReceiveChoices button {{ min-height: 32px; padding: 4px 10px; font-size: .8rem; }}
    .landingReceiveChoices button[aria-pressed="true"] {{ border-color: #a476e0; }}
    .landingReceiveProtocol {{ margin: 0 0 8px; }}
    .landingReceiveQrAction:focus-visible, .landingAddressValue:focus-visible {{ outline: 2px solid #a476e0; outline-offset: 3px; }}
    .landingReceiveAddress {{ margin-bottom: 5px; }}
    .landingReceiveAddress .aliasMeta {{ display: block; margin: 0; font-size: .8rem; }}
    .landingAddressValue {{
      display: block;
      min-height: 30px;
      max-width: 100%;
      padding: 1px 0;
      background: none;
      border: 0;
      border-radius: 4px;
      color: #a476e0;
      font-size: .875rem;
      font-weight: 450;
      text-align: left;
      text-decoration: none;
      overflow-wrap: anywhere;
      word-break: normal;
    }}
    .landingAddressValue:is(:hover, :focus-visible) {{
      color: color-mix(in srgb, #a476e0 76%, white);
    }}
    @media (max-width: 460px) {{
      .landingReceiveContent {{ grid-template-columns: minmax(0, 1fr); }}
    }}
    @media (max-width: 700px), (pointer: coarse) {{
      .landingAddressValue {{ min-height: 44px; }}
    }}
    @media (max-width: 560px) {{
      body {{ padding: 10px; }}
      .card {{ padding: 16px; border-radius: 18px; }}
      .landingBrand img {{ width: 54px; height: 54px; }}
    }}
    @media (pointer: coarse) {{
      .landingLogin, .pageHeaderTools select {{
        min-height: 44px;
      }}
    }}
  </style>
  <link rel="stylesheet" href="/assets/buttons.css?rev=2">
</head>
<body>
<main class="card">
<div id="landingToast" class="landingToast" role="status"></div>

  <div class="pageHeaderTools" data-header-nav>
    <div class="pill">BOLT12 Pay Server</div>
    <div class="langSwitch">
      {header_actions}
      <select data-i18n-language
              data-i18n-aria-label="nav.language"
              aria-label="Language"></select>
    </div>
    {nav_panel}
  </div>
<div class="landingBrand">
  <a href="{HOME_URL}" data-i18n-aria-label="nav.home" aria-label="Back to homepage" data-i18n-title="nav.home" title="Back to homepage" style="display:inline-flex;align-items:center;justify-content:center;text-decoration:none;">
    <img
      src="/assets/icon.png"
      data-i18n-alt="brand.logo" alt="BOLT12 Pay Server logo"
      style="display:block;cursor:pointer;filter:drop-shadow(0 0 3px rgba(255,200,0,0.35));"
    >
  </a>
<h1 id="landingTitle" style="margin:0;font-weight:650;letter-spacing:-.025em;min-width:0;overflow-wrap:anywhere;"><span aria-hidden="true">⚡</span> Lightning Payments · BOLT12 Pay</h1>
</div>
<div class="sub">
  <span id="landingSubtitle" data-i18n="page.subtitle">Self-hosted Lightning addresses, payments, Nostr identity and Zaps.</span><br />
  <span id="landingSubline" data-i18n="page.subline" style="font-size:.92rem;">BOLT12 · LNURL · BOLT11 · Nostr</span>
</div>
    {owner_actions}
    {standard_receiving_html}
    {f'<div class="aliasList">{items_html}</div>' if listing_enabled else ''}
  </main>
<script>
(function () {{
  function showLandingToast(key, kind) {{
    const toast = document.getElementById("landingToast");
    toast.dataset.i18n = key;
    toast.textContent = window.__t(key);
    toast.className = "landingToast show " + kind;
    toast.style.display = "block";
    clearTimeout(window.__landingToastTimer);
    window.__landingToastTimer = setTimeout(() => {{
      delete toast.dataset.i18n;
      toast.className = "landingToast";
      toast.style.display = "none";
      toast.textContent = "";
    }}, 1800);
  }}

  async function copyLandingText(text) {{
    const value = String(text || "").trim();
    if (!value) return alert(window.__t("error.copy"));

    try {{
      if (navigator.clipboard && window.isSecureContext) {{
        await navigator.clipboard.writeText(value);
      }} else {{
        const previousFocus = document.activeElement;
        const textarea = document.createElement("textarea");
        textarea.value = value;
        textarea.setAttribute("readonly", "");
        textarea.style.position = "fixed";
        textarea.style.opacity = "0";
        textarea.style.left = "-9999px";
        document.body.appendChild(textarea);
        try {{
          textarea.focus();
          textarea.select();
          if (!document.execCommand("copy")) throw new Error("copy failed");
        }} finally {{
          document.body.removeChild(textarea);
          previousFocus?.focus();
        }}
      }}
        showLandingToast("toast.address_copied", "ok");
    }} catch (e) {{
        showLandingToast("error.copy", "error");
    }}
  }}
  document.getElementById("landingLogoutBtn")?.addEventListener(
    "click", async function () {{
      this.disabled = true;
      try {{
        const response = await fetch("/api/auth/logout", {{
          method: "POST",
          credentials: "same-origin",
          cache: "no-store"
        }});
        if (!response.ok) throw new Error("logout failed");
        window.location.reload();
      }} catch (_) {{
        this.disabled = false;
        showLandingToast("error.logout", "error");
      }}
    }}
  );

  window.addEventListener("pageshow", event => {{
    if (event.persisted) window.location.reload();
  }});

  window.addEventListener("load", function () {{
    const choices = document.querySelectorAll("[data-receive-protocol]");
    const card = document.getElementById("landingReceiveCard");
    const expand = document.getElementById("landingReceiveExpand");
    function setQrExpanded(expanded) {{
      if (!card || !expand) return;
      card.dataset.expanded = String(expanded);
      expand.setAttribute("aria-pressed", String(expanded));
      const key = expanded ? "receive.reduce_qr" : "receive.enlarge_qr";
      expand.dataset.i18n = key;
      expand.textContent = window.__t(key);
    }}
    expand?.addEventListener("click", () => setQrExpanded(card.dataset.expanded !== "true"));
    choices.forEach(choice => {{
      choice.addEventListener("click", () => {{
        // Synchronous update of all four representations; no remote QR service.
        const address = choice.dataset.receiveAddress;
        const text = document.getElementById("landingReceiveAddress");
        text.textContent = /^lno1/i.test(address) && address.length > 40
          ? address.slice(0, 30) + "..." : address;
        const isOffer = /^lno1/i.test(address);
        if (card && expand) {{
          card.dataset.offer = String(isOffer);
          expand.hidden = !isOffer;
          setQrExpanded(false);
        }}
        text.dataset.copyAddress = address;
        document.getElementById("landingReceiveCopyQr").dataset.copyAddress = address;
        document.getElementById("landingReceiveQr").src = choice.dataset.receiveQr;
        document.getElementById("landingReceiveWallet").setAttribute("href", "lightning:" + address);
        choices.forEach(button => button.setAttribute("aria-pressed", String(button === choice)));
      }});
    }});
    document.querySelectorAll("[data-copy-address]").forEach((btn) => {{
      btn.onclick = function () {{
        copyLandingText(btn.dataset.copyAddress);
      }};
    }});

  }});
}})();
</script>
</body>
</html>
"""
    return HTMLResponse(html, headers=_no_store_headers({"Vary": "Cookie"}))



def _no_store_headers(extra: Optional[dict] = None) -> dict:
    headers = {
        "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
        "Pragma": "no-cache",
        "Expires": "0",
    }
    if extra:
        headers.update(extra)
    return headers


def _base32_normalize(secret: str) -> str:
    return secret.strip().replace(" ", "").upper()


def _totp_now(secret: str, timestep: int = 30, digits: int = 6) -> str:
    secret = _base32_normalize(secret)
    padded = secret + "=" * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    counter = int(time.time() // timestep)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    code = code_int % (10 ** digits)
    return str(code).zfill(digits)


def _verify_totp(secret: str, code: str, window: int = 1, timestep: int = 30, digits: int = 6) -> bool:
    secret = _base32_normalize(secret)
    code = (code or "").strip().replace(" ", "")
    if not secret:
        return True
    if not code or not code.isdigit():
        return False

    padded = secret + "=" * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    now_counter = int(time.time() // timestep)

    for delta in range(-window, window + 1):
        counter = now_counter + delta
        msg = struct.pack(">Q", counter)
        digest = hmac.new(key, msg, hashlib.sha1).digest()
        offset = digest[-1] & 0x0F
        code_int = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
        candidate = str(code_int % (10 ** digits)).zfill(digits)
        if hmac.compare_digest(candidate, code):
            return True
    return False


def _prune_ui_sessions(sessions: dict[str, dict], now: int) -> None:
    # Caller holds _UI_SESSION_LOCK. Dict insertion order is issuance order,
    # including multiple sessions issued in the same second.
    for token, meta in list(sessions.items()):
        if int(meta.get("expires_at", 0)) <= now:
            _remove_ui_session(sessions, token)


def _revoke_ui_sessions(password_hash: str, *, matching: bool) -> None:
    with _UI_SESSION_LOCK:
        for sessions in (PAY_SESSIONS, NWC_SESSIONS):
            for token, meta in list(sessions.items()):
                if (meta.get("password_hash") == password_hash) == matching:
                    sessions.pop(token, None)
                    if sessions is PAY_SESSIONS:
                        _nip39_central_invalidate_pay(token)


def _remove_ui_session(sessions: dict[str, dict], token: str | None) -> None:
    if token:
        with _UI_SESSION_LOCK:
            sessions.pop(token, None)
            if sessions is PAY_SESSIONS:
                _nip39_central_invalidate_pay(token)
                for child, meta in list(NWC_SESSIONS.items()):
                    if meta.get("pay_session_token") == token:
                        NWC_SESSIONS.pop(child, None)


def _new_ui_session(sessions: dict[str, dict], password_hash: str,
                    ttl: int, capacity: int) -> tuple[str, int]:
    with _UI_SESSION_LOCK:
        # Do not let a stale, already verified request evict a current session.
        # The configuration file is read atomically; external password changes
        # are still checked on every subsequent use of the token.
        if not password_hash or password_hash != _get_effective_ui_password_hash():
            raise HTTPException(409, "Password changed. Please sign in again.")
        now = int(time.time())
        for store in (PAY_SESSIONS, NWC_SESSIONS):
            _prune_ui_sessions(store, now)
        _revoke_ui_sessions(password_hash, matching=False)
        token = secrets.token_urlsafe(32)
        while token in sessions:
            token = secrets.token_urlsafe(32)
        # Keep new logins possible even if an authenticated client has filled
        # the store. Retire the oldest issued token, not a financial record.
        while len(sessions) >= max(1, capacity):
            _remove_ui_session(sessions, next(iter(sessions)))
        expires_at = now + ttl
        sessions[token] = {
            "created_at": now,
            "expires_at": expires_at,
            "password_hash": password_hash,
        }
        return token, expires_at


def _create_pay_session(password_hash: str) -> str:
    token, _ = _new_ui_session(PAY_SESSIONS, password_hash,
                               PAY_UI_SESSION_TTL, _PAY_SESSION_MAX_ENTRIES)
    return token


def _is_ui_session_valid(sessions: dict[str, dict], token: str | None) -> bool:
    with _UI_SESSION_LOCK:
        _prune_ui_sessions(sessions, int(time.time()))
        if not token or not (meta := sessions.get(token)):
            return False
    # Do not serialize configuration reads on ordinary authenticated requests.
    password_hash = _get_effective_ui_password_hash()
    with _UI_SESSION_LOCK:
        # Logout, capacity eviction or credential revocation may have happened
        # during the config read. Never validate the detached metadata object.
        if sessions.get(token) is not meta:
            return False
        if (int(meta.get("expires_at", 0)) <= int(time.time())
                or not password_hash or meta.get("password_hash") != password_hash):
            _remove_ui_session(sessions, token)
            return False
        return True


def _get_pay_session_token(request: StarletteRequest) -> Optional[str]:
    return request.cookies.get(PAY_UI_COOKIE_NAME)




def _require_csrf(request: StarletteRequest):
    csrf_cookie = request.cookies.get("csrf_token")
    csrf_header = request.headers.get("x-csrf-token")

    if not csrf_cookie or not csrf_header or not hmac.compare_digest(csrf_cookie, csrf_header):
        raise HTTPException(status_code=403, detail="CSRF validation failed")

def _check_current_password_result(result):
    locked, remaining, valid, _ = result
    if locked:
        raise HTTPException(
            status_code=429,
            detail=f"Too many password attempts. Try again in {remaining}s.",
        )
    if not valid:
        raise HTTPException(status_code=403, detail="Current password is incorrect")


def _require_current_ui_password(request: StarletteRequest, supplied: str, *,
                                 current_hash: Optional[str] = None) -> None:
    if current_hash is None:
        current_hash = _get_effective_ui_password_hash()
    if not current_hash:
        return  # First-run setup: there is no password to confirm yet.
    _check_current_password_result(
        _password_attempt(_client_ip(request), supplied, current_hash)
    )


async def _require_current_ui_password_async(request: StarletteRequest, supplied: str, *,
                                             current_hash: Optional[str] = None) -> None:
    if current_hash is None:
        current_hash = _get_effective_ui_password_hash()
    if not current_hash:
        return
    _check_current_password_result(
        await _password_attempt_async(_client_ip(request), supplied, current_hash)
    )
    if ui_password.is_argon_hash(current_hash):
        # An await introduced a new race with password/session changes.
        if current_hash != _get_effective_ui_password_hash():
            raise HTTPException(409, "Password changed. Please sign in again.")
        require_pay_auth(request)


def _is_pay_session_valid(request: StarletteRequest) -> bool:
    return _is_ui_session_valid(PAY_SESSIONS, _get_pay_session_token(request))


def require_pay_auth(request: StarletteRequest) -> None:
    if not _is_pay_ui_configured():
        raise HTTPException(
            status_code=403,
            detail="Pay UI setup incomplete. Please set an admin password first.",
        )
    if not _is_pay_session_valid(request):
        raise HTTPException(status_code=401, detail="Authentication required")


def _companion_bearer_token(request: StarletteRequest) -> str:
    authorization = str(request.headers.get("authorization") or "")
    scheme, separator, token = authorization.partition(" ")
    if not separator or scheme.lower() != "bearer" or not token.strip():
        raise HTTPException(status_code=401, detail="Companion authorization required")
    return token.strip()


def _nwc_auto_lock_minutes() -> int:
    value = load_config().get(backend_config.NWC_AUTO_LOCK_KEY, 15)
    return value if type(value) is int and value in NWC_AUTO_LOCK_OPTIONS else 15


def _set_nwc_expiry(meta: dict, parent: dict, minutes: int) -> None:
    """Caller holds the session lock; the Pay lifetime is an absolute cap."""
    global _NWC_SESSION_REVISION
    expiry = parent["expires_at"]
    if minutes:
        expiry = min(expiry, meta["last_activity_at"] + minutes * 60)
    _NWC_SESSION_REVISION += 1
    meta.update(expires_at=expiry, timeout_minutes=minutes,
                session_revision=_NWC_SESSION_REVISION)


def _issue_nwc_session(password_hash: str, pay_token: str | None) -> tuple[str, int]:
    with _UI_SESSION_LOCK:
        if password_hash != _get_effective_ui_password_hash():
            raise HTTPException(409, "Password changed. Please sign in again.")
        if not _is_ui_session_valid(PAY_SESSIONS, pay_token):
            raise HTTPException(401, "Authentication required")
        parent = PAY_SESSIONS[pay_token]
        minutes = _nwc_auto_lock_minutes()
        token, _ = _new_ui_session(NWC_SESSIONS, password_hash,
                                    PAY_UI_SESSION_TTL, _NWC_SESSION_MAX_ENTRIES)
        meta = NWC_SESSIONS[token]
        meta.update(pay_session_token=pay_token, last_activity_at=meta["created_at"])
        _set_nwc_expiry(meta, parent, minutes)
        return token, meta["expires_at"]


def _get_nwc_session_token(request: StarletteRequest) -> Optional[str]:
    return request.cookies.get(NWC_COOKIE_NAME)


def _read_nwc_session_token(request: StarletteRequest) -> Optional[str]:
    return _get_nwc_session_token(request)


def _is_nwc_session_valid(request: StarletteRequest) -> bool:
    with _UI_SESSION_LOCK:
        token = _get_nwc_session_token(request)
        pay_token = _get_pay_session_token(request)
        if not _is_ui_session_valid(PAY_SESSIONS, pay_token):
            return False
        if not _is_ui_session_valid(NWC_SESSIONS, token):
            return False
        return NWC_SESSIONS[token].get("pay_session_token") == pay_token


def require_nwc_auth(request: StarletteRequest) -> None:
    require_pay_auth(request)
    if not _is_nwc_session_valid(request):
        raise HTTPException(status_code=401, detail="NWC unlock required")


# --- API access policy -------------------------------------------------------
# Every /api/* route requires a Pay session unless it is listed here. A new
# route is therefore private until someone decides otherwise; tests walk the
# route table to keep this list honest.
PUBLIC_API_ROUTES: frozenset[tuple[str, str]] = frozenset({
    # Liveness probe for container health checks.
    ("GET", "/api/health"),
    # The public address and its current offer; the console shows the same data.
    ("GET", "/api/info"),
    # Pure LNURL bech32 encoding of a Lightning Address; reads no state.
    ("GET", "/api/lnurl/address/{address:path}"),
    # LNURL-pay callback: payers' wallets request invoices here.
    ("GET", "/api/lnurl/callback/{username}"),
    # QR images embedded in the public alias page.
    ("GET", "/api/qr/{value}"),
    # "BOLT11 fallback" button on the public alias page (rate limited, off in privacy mode).
    ("POST", "/api/alias/{name}/bolt11-fallback"),
    # Session management itself.
    ("POST", "/api/auth/login"),
    ("GET", "/api/auth/session"),
    ("POST", "/api/auth/logout"),
    # Companion app: authenticated by a one-time pairing token or its bearer token.
    ("POST", "/api/companion/pair"),
    ("PUT", "/api/companion/subscription"),
    ("PUT", "/api/companion/client"),
    ("DELETE", "/api/companion/subscription"),
})

# Reachable without a session only while no UI password exists (first-run setup),
# exactly as these handlers already allowed. Once a password is set they are
# ordinary authenticated routes.
FIRST_RUN_API_ROUTES: frozenset[tuple[str, str]] = frozenset({
    ("GET", "/api/setup/status"),
    ("GET", "/api/setup/config"),
    ("POST", "/api/setup/config"),
    ("POST", "/api/setup/password"),
    ("GET", "/api/setup/public-bip353-status"),
    ("POST", "/api/setup/public-bip353-repair"),
    ("GET", "/api/setup/public-bip353-repair-status"),
    ("GET", "/api/admin/nostr-status"),
    ("POST", "/api/admin/nostr-secret-store/reset"),
    ("POST", "/api/admin/nostr-notify-key"),
    ("POST", "/api/admin/nostr-server-key/generate"),
    ("POST", "/api/create-invoice"),
})

_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def _matched_route_template(scope) -> Optional[str]:
    from starlette.routing import Match

    # Recent FastAPI versions retain included routers as branches rather than
    # flattening their APIRoutes. Keep the explicit wallet routes in this
    # authentication inventory on both representations.
    for route in [*app.router.routes, *_wallet_api_router.routes]:
        match, _ = route.matches(scope)
        if match == Match.FULL:
            if template := getattr(route, "path", None):
                return template
    return None


def _is_cross_origin_browser_request(request: StarletteRequest) -> bool:
    # Browsers label every request; another origin on the same host (a different
    # port, e.g. another service's UI) is "same-site", which SameSite cookies do
    # not stop and which can read the non-HttpOnly CSRF cookie.
    return request.headers.get("sec-fetch-site", "").lower() in {"cross-site", "same-site"}


@app.middleware("http")
async def enforce_api_authentication(request: StarletteRequest, call_next):
    path = request.url.path
    if not path.startswith("/api/") or request.method == "OPTIONS":
        return await call_next(request)

    template = _matched_route_template(request.scope)
    if template is None:
        return await call_next(request)  # 404/405 from the router; no handler runs.

    method = "GET" if request.method == "HEAD" else request.method
    key = (method, template)
    if key in PUBLIC_API_ROUTES:
        return await call_next(request)

    unsafe = method not in _SAFE_METHODS
    if unsafe and _is_cross_origin_browser_request(request):
        return JSONResponse({"detail": "Cross-origin request rejected"}, status_code=403)

    if key in FIRST_RUN_API_ROUTES and not _is_pay_ui_configured():
        return await call_next(request)

    try:
        # The same checks handlers use: 403 before setup, 401 without a session.
        require_pay_auth(request)
        if unsafe:
            _require_csrf(request)
    except HTTPException as exc:
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)

    return await call_next(request)


# --- Admin page delivery (Content-Security-Policy) ---------------------------
_SCRIPT_OPEN_TAG = re.compile(r"<script(?=[\s>])", re.IGNORECASE)
_WALLET_TOOL_SECTION = re.compile(r"<!-- wallet-tool:(\w+) -->\s*(.*?)\s*<!-- /wallet-tool:\1 -->", re.DOTALL)


def _admin_csp(nonce: str, relay_origin: str | None = None, private_origin: str | None = None) -> str:
    return "; ".join((
        "default-src 'self'",
        # Every <script> the server ships carries the per-response nonce, so
        # markup injected later (innerHTML, inline on*= handlers) cannot run.
        f"script-src 'nonce-{nonce}'",
        # Inline style attributes are used throughout; CSS cannot run script.
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data: blob:",
        "font-src 'self'",
        "connect-src 'self'" + (f" {relay_origin}" if relay_origin else "") + (f" {private_origin}" if private_origin else ""),
        "media-src 'self' blob: mediastream:",
        "worker-src 'self'",
        "manifest-src 'self'",
        "object-src 'none'",
        "base-uri 'none'",
        "form-action 'self'",
        "frame-ancestors 'none'",
    ))


def _insert_manager_tools(html: str, *, authenticated: bool) -> str:
    if not authenticated:
        return html
    wallet = (ADMIN_DIR / "index.html").read_text(encoding="utf-8")
    sections = dict(_WALLET_TOOL_SECTION.findall(wallet))

    sections["identity"] = sections["identity"].replace('id="nostrIdentitySection"', 'id="managerNostr"', 1)
    cards = "\n".join(sections[name] for name in ("offers", "identity", "android", "zap", "nwc", "cloudflare"))
    return html.replace("<!-- manager-tool:all -->", cards)


def _admin_page_response(file: Path, request: StarletteRequest, *, manager: bool = False,
                         relay_origin: str | None = None, private_origin: str | None = None) -> HTMLResponse:
    nonce = secrets.token_urlsafe(18)
    authenticated = _is_pay_session_valid(request)
    html = file.read_text(encoding="utf-8")
    if manager:
        html = _insert_manager_tools(html, authenticated=authenticated)
    html = _SCRIPT_OPEN_TAG.sub(f'<script nonce="{nonce}"', html)
    resp = HTMLResponse(
        html,
        headers=_no_store_headers(
            {
                "Content-Security-Policy": _admin_csp(nonce, relay_origin if authenticated else None, private_origin if authenticated else None),
                "Referrer-Policy": "no-referrer",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
            }
        ),
    )
    if authenticated:
        _refresh_admin_cookies(resp, request)
    return resp


def _secure_ui_cookies(request: StarletteRequest) -> bool:
    return cookie_policy.require_secure_cookie(
        request, force_secure=PAY_UI_COOKIE_SECURE,
        trusted_scheme_proxies=_TRUSTED_SCHEME_PROXIES,
        configured_https_url=get_lnurl_base_url(),
    )


def _set_csrf_cookie(resp: Response, *, secure: bool, value: str | None = None) -> None:
    cookie_policy.set_ui_cookie(
        resp, "csrf_token", value or secrets.token_hex(16), secure=secure,
    )


def _refresh_admin_cookies(resp: Response, request: StarletteRequest) -> None:
    secure = _secure_ui_cookies(request)
    csrf = request.cookies.get("csrf_token")
    if not csrf or secure:
        # Preserve a valid existing token on an HTTP -> HTTPS transition so
        # other open tabs and in-progress confirmations do not lose CSRF state.
        _set_csrf_cookie(resp, secure=secure,
                         value=csrf if csrf and re.fullmatch(r"[0-9a-f]{32}", csrf) else None)
    if not secure:
        return
    # Browsers do not transmit the original cookie flags. Reissue authenticated
    # cookies on secure admin pages with their *remaining* server-side TTL.
    # No new session, expiry extension, or NWC connection changes.
    for name, sessions, valid in (
        (PAY_UI_COOKIE_NAME, PAY_SESSIONS, True),
        (NWC_COOKIE_NAME, NWC_SESSIONS, _is_nwc_session_valid(request)),
    ):
        token = request.cookies.get(name)
        with _UI_SESSION_LOCK:
            meta = sessions.get(token) if token and valid else None
            if meta and sessions is NWC_SESSIONS:
                meta = PAY_SESSIONS.get(meta.get("pay_session_token"))
            remaining = int(meta.get("expires_at", 0)) - int(time.time()) if meta else 0
        if remaining > 0:
            cookie_policy.set_ui_cookie(resp, name, token, secure=True, max_age=remaining)


def _pay_login_html() -> str:
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <link rel="icon" href="/assets/icon.png" sizes="32x32" />
  <link rel="icon" href="/assets/icon.png" sizes="192x192" />
  <link rel="icon" href="/assets/icon.png" sizes="512x512" />
  <link rel="apple-touch-icon" href="/assets/icon.png" sizes="180x180" />
  <title>BOLT12 Pay Login</title>
  <link rel="icon" type="image/png" href="/assets/icon.png" />
  <meta http-equiv="Cache-Control" content="no-store" />
  <style>
    html {{
      min-height: 100%;
      background: #0b1220;
    }}
    *, *::before, *::after {{
      box-sizing: border-box;
    }}
    body {{
      margin: 0;
      min-height: 100vh;
      min-height: 100dvh;
      width: 100%;
      display: grid;
      place-items: center;
      place-items: safe center;
      background: #0b1220;
      color: #eef2ff;
      font-family: Inter, system-ui, sans-serif;
      padding: 16px;
      overflow-x: hidden;
    }}
    .card {{
      width: min(420px, 100%);
      max-width: 100%;
      background: #111827;
      border: 1px solid #26324a;
      border-radius: 18px;
      padding: 24px;
      box-shadow: 0 10px 30px rgba(0,0,0,.25);
    }}
    input {{
      width: 100%;
      box-sizing: border-box;
      padding: 12px 14px;
      border-radius: 12px;
      border: 1px solid #334155;
      background: #0f172a;
      color: #eef2ff;
      margin-top: 8px;
      margin-bottom: 14px;
    }}
    button {{
      width: 100%;
      padding: 12px 16px;
      border-radius: 12px;
      border: none;
      background: #f59e0b;
      color: #111827;
      font-weight: 700;
      cursor: pointer;
    }}
    .muted {{ opacity: .8; font-size: .95rem; margin-bottom: 16px; }}
    .error {{ color: #fca5a5; min-height: 24px; margin-top: 12px; white-space: pre-wrap; }}
    @media (max-height: 520px) {{
      body {{
        align-items: start;
      }}
    }}
  </style>
</head>
<body>
  <main class="card">
    <div style="display:flex;align-items:center;gap:12px;margin-bottom:14px;">
<a href="{HOME_URL}" aria-label="Back to homepage" title="Back to homepage" style="display:inline-flex;align-items:center;justify-content:center;text-decoration:none;">
  <img src="/assets/icon.png" alt="Logo" style="width:48px;height:48px;border-radius:12px;cursor:pointer;">
</a>
      <div>
        <div style="font-size:1.25rem;font-weight:800;">⚡ BOLT12 Pay</div>
        <div class="muted">Protected Pay Area</div>
      </div>
    </div>

    <label>Password</label>
    <input id="password" type="password" autocomplete="current-password" placeholder="Enter password" />

    <button id="loginBtn" type="button">Login</button>
    <div id="msg" class="error"></div>
  </main>

  <script>
    const loginBtn = document.getElementById("loginBtn");
    const passwordEl = document.getElementById("password");
    const msgEl = document.getElementById("msg");

    loginBtn.addEventListener("click", async () => {{
      msgEl.textContent = "";
      const payload = {{
        password: passwordEl.value || "",
        totp_code: totpEl ? (totpEl.value || "") : ""
      }};

      try {{
        const res = await fetch("/api/auth/login", {{
          method: "POST",
          headers: {{ "Content-Type": "application/json" }},
          credentials: "same-origin",
          cache: "no-store",
          body: JSON.stringify(payload)
        }});

        const data = await res.json();

if (!res.ok) {{
  // 🚨 Rate limit / brute-force lock
  if (res.status === 429 && data.retry_after) {{
    let remaining = data.retry_after;

    msgEl.textContent = `Too many attempts. Try again in ${remaining}s`;

    loginBtn.disabled = true;

    const interval = setInterval(() => {{
      remaining--;

      if (remaining <= 0) {{
        clearInterval(interval);
        loginBtn.disabled = false;
        msgEl.textContent = "";
      }} else {{
        msgEl.textContent = `Too many attempts. Try again in ${remaining}s`;
      }}
    }}, 1000);

    return;
  }}

  // ❌ normal error
  msgEl.textContent = data.detail || data.error || "Login failed";
  return;
}}
        window.location.href = "/pay";
      }} catch (err) {{
        msgEl.textContent = "Login request failed";
      }}
    }});
  </script>
</body>
</html>"""

# --- Web files --------------------------------------------------------------
if PUBLIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=PUBLIC_DIR), name="static")


@app.get("/app")
async def app_shell(request: StarletteRequest):
    if _is_pay_ui_enabled() and not _is_pay_session_valid(request):
        next_url = str(request.url.path)
        if request.url.query:
            next_url += f"?{request.url.query}"
        return RedirectResponse(
            url=f"/pay-login?next={quote(next_url, safe='/')}",
            status_code=307,
        )

    index_file = PUBLIC_DIR / "index.html"
    if not index_file.exists():
        raise HTTPException(status_code=404, detail="frontend/public/index.html not found")

    relay = getattr(app.state, "local_nwc_relay", None)
    return _admin_page_response(index_file, request, manager=True,
                                relay_origin=relay.public_probe_origin() if relay else None,
                                private_origin=_private_relay_probe_origin(relay, request))


@app.get("/pay")
def pay_page(request: StarletteRequest):
    if not _is_pay_ui_configured():
        return RedirectResponse(url="/app?setup=1", status_code=307)

    if not _is_pay_session_valid(request):
        next_url = str(request.url.path)
        if request.url.query:
            next_url += f"?{request.url.query}"
        return RedirectResponse(
            url=f"/pay-login?next={quote(next_url, safe='/')}",
            status_code=307,
        )

    if _is_initial_setup_required():
        return RedirectResponse(
            url="/app?setup=1",
            status_code=307,
            headers=_no_store_headers(),
        )

    index_file = ADMIN_DIR / "index.html"
    if not index_file.exists():
        raise HTTPException(status_code=404, detail="frontend/admin/index.html not found")

    return _admin_page_response(index_file, request,
                                private_origin=_private_relay_probe_origin(getattr(app.state, "local_nwc_relay", None), request))


@app.get("/relay")
def relay_manager_page(request: StarletteRequest):
    if not _is_pay_ui_configured():
        return RedirectResponse("/app?setup=1", status_code=307)
    if not _is_pay_session_valid(request):
        return RedirectResponse("/pay-login?next=/relay", status_code=307)
    relay = getattr(app.state, "local_nwc_relay", None)
    return _admin_page_response(ADMIN_DIR / "relay.html", request,
                                relay_origin=relay.public_probe_origin() if relay else None,
                                private_origin=_private_relay_probe_origin(relay, request))


@app.get("/admin")
def admin_legacy_redirect() -> RedirectResponse:
    return RedirectResponse(url="/pay", status_code=307)


def _is_initial_setup_required(cfg=None) -> bool:
    from backend.config import initial_backend_setup_required

    cfg = load_config() if cfg is None else cfg

    if initial_backend_setup_required(cfg):
        return True

    settings = lightning_backends.state(cfg)
    lnd = settings["lnd"]

    # A paused or temporarily unavailable Phoenixd remains configured.
    if settings.get("phoenixd"):
        return False

    # A retained LND binding remains configured even while paused.
    if not lnd.get("removed") and lnd.get("node_id"):
        return False

    # Preserve legacy installations without a recorded node identity.
    if "lifecycle_version" not in settings:
        if not lnd.get("removed") and _lnd_is_configured():
            return False
        if not lnd.get("removed") and not settings.get("detached_phoenixd"):
            return False

    # No retained backend: return to Setup.
    return True


def _pay_login_target(target: str) -> str:
    if target.startswith("//") or "\\" in target or any(ord(char) < 32 for char in target):
        return "/pay"
    try:
        parsed = urlsplit(target)
    except ValueError:
        return "/pay"
    if parsed.scheme or parsed.netloc or parsed.path not in {"/pay", "/app", "/relay"}:
        return "/pay"
    return urlunsplit(("", "", parsed.path, parsed.query, parsed.fragment))


@app.get("/pay-login")
def pay_login_page(request: StarletteRequest):
    if not _is_pay_ui_configured():
        return RedirectResponse(url="/app?setup=1", status_code=307)

    if _is_pay_session_valid(request):
        target = (
            "/app?setup=1"
            if _is_initial_setup_required()
            else _pay_login_target(request.query_params.get("next", "/pay"))
        )
        return RedirectResponse(url=target, status_code=307, headers=_no_store_headers())

    file = ADMIN_DIR / "pay-login.html"
    if not file.exists():
        raise HTTPException(status_code=404, detail="frontend/admin/pay-login.html not found")
    return _admin_page_response(file, request)


@app.post("/api/auth/login")
def api_auth_login(payload: PayLoginRequest, request: StarletteRequest):
    stored_hash = _get_ui_password_hash()
    password_hash = stored_hash or (_hash_password(PAY_UI_PASSWORD) if PAY_UI_PASSWORD else "")
    if not password_hash:
        return JSONResponse({"ok": True, "disabled": True}, headers=_no_store_headers())

    ip = _client_ip(request)
    locked, remaining, valid, attempts = _password_attempt(
        ip, payload.password or "", password_hash, reset_on_success=True
    )
    if locked:
        return JSONResponse(
            {
                "ok": False,
                "error": "Too many login attempts. Please try again later.",
                "retry_after": remaining,
            },
            status_code=429,
            headers=_no_store_headers(),
        )

    if not valid:
        _login_failure_delay(attempts)
        raise HTTPException(status_code=401, detail="Invalid password")

    if password_hash != _get_effective_ui_password_hash():
        raise HTTPException(409, "Password changed. Please sign in again.")
    if stored_hash and ui_password.is_legacy_hash(stored_hash):
        # Only a successful login can migrate a stored legacy credential.
        # Environment-only credentials retain their existing configuration.
        replacement = _submit_password_creation(ip, payload.password or "").result()
        try:
            migrated = backend_config.migrate_ui_password_hash(stored_hash, replacement)
        except OSError:
            # A write can fail before or after atomic replacement. Never issue
            # a session against an uncertain credential; retry reads fresh state.
            raise HTTPException(503, "Password upgrade could not be saved. Try again.") from None
        if not migrated:
            raise HTTPException(409, "Password changed. Please sign in again.")
        # Do not let a later legacy reset to the old hash resurrect an old
        # token that was never presented while the migrated hash was active.
        _revoke_ui_sessions(stored_hash, matching=True)
        password_hash = replacement
    if password_hash != _get_effective_ui_password_hash():
        raise HTTPException(409, "Password changed. Please sign in again.")
    # Old sessions are not rebound: their original hash binding revokes them.
    token = _create_pay_session(password_hash)

    resp = JSONResponse({"ok": True}, headers=_no_store_headers())
    secure = _secure_ui_cookies(request)
    _set_csrf_cookie(resp, secure=secure)
    cookie_policy.set_ui_cookie(
        resp, PAY_UI_COOKIE_NAME, token, secure=secure, max_age=PAY_UI_SESSION_TTL,
    )
    return resp


@app.get("/api/auth/session")
def api_auth_session(request: StarletteRequest):
    configured = _is_pay_ui_configured()
    if not configured:
        return JSONResponse(
            {
                "ok": False,
                "enabled": False,
                "configured": False,
                "setup_required": True,
            },
            headers=_no_store_headers(),
        )

    ok = _is_pay_session_valid(request)
    return JSONResponse(
        {
            "ok": ok,
            "enabled": True,
            "configured": True,
            "setup_required": _is_initial_setup_required(),
        },
        headers=_no_store_headers(),
    )


@app.post("/api/auth/logout")
def api_auth_logout(request: StarletteRequest):
    token = _get_pay_session_token(request)
    _remove_ui_session(PAY_SESSIONS, token)

    resp = JSONResponse({"ok": True}, headers=_no_store_headers({"Clear-Site-Data": '"cache"'}))
    secure = _secure_ui_cookies(request)
    nwc_token = _read_nwc_session_token(request)
    _remove_ui_session(NWC_SESSIONS, nwc_token)
    for name in (PAY_UI_COOKIE_NAME, "csrf_token", NWC_COOKIE_NAME):
        cookie_policy.delete_ui_cookie(resp, name, secure=secure)
    return resp


@app.get("/api/admin/companion/devices")
def api_admin_companion_devices(request: StarletteRequest):
    require_pay_auth(request)
    private_key = _companion_vapid_private_key(create=False)
    return JSONResponse(
        {
            "devices": companion_push.list_devices(DB_PATH),
            "vapid_ready": bool(private_key),
            "requirements": {"onchain_min_version": companion_push.ONCHAIN_COMPANION_VERSION},
        },
        headers=_no_store_headers(),
    )


@app.post("/api/admin/companion/pairing-token")
def api_admin_companion_pairing_token(request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    try:
        private_key = _companion_vapid_private_key(create=True)
        public_key = companion_push.vapid_public_key(private_key)
    except NostrSecretStoreLockedError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail="Companion notification keys are unavailable",
        ) from exc
    token, expires_at = companion_push.create_pairing_token(DB_PATH)
    return JSONResponse(
        {
            "pairing_token": token,
            "expires_at": expires_at,
            "vapid_public_key": public_key,
            "client_info_supported": True,
        },
        headers=_no_store_headers(),
    )


@app.delete("/api/admin/companion/devices/{device_id}")
def api_admin_companion_device_delete(
    device_id: str,
    request: StarletteRequest,
):
    require_pay_auth(request)
    _require_csrf(request)
    if not companion_push.revoke_device(DB_PATH, device_id):
        raise HTTPException(status_code=404, detail="Companion device not found")
    return JSONResponse({"ok": True}, headers=_no_store_headers())


@app.post("/api/admin/companion/browser-action")
async def api_admin_companion_browser_action(
    payload: CompanionBrowserActionRequest,
    request: StarletteRequest,
):
    require_pay_auth(request)
    _require_csrf(request)

    try:
        private_key = _companion_vapid_private_key(create=False)
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail="Companion encryption keys are unavailable",
        ) from exc

    if not private_key:
        raise HTTPException(
            status_code=503,
            detail="Companion encryption keys are not initialized",
        )

    try:
        action = companion_push.decrypt_browser_action(
            payload.envelope,
            private_key,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    action_nonce = action["action_nonce"]
    try:
        companion_push.claim_browser_action(DB_PATH, action_nonce)
    except PermissionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    operation = action["operation"]
    device = None
    try:
        if operation == "pair":
            device = companion_push.register_device(
                DB_PATH,
                pairing_token=action["pairing_token"],
                name=action["device_name"],
                endpoint=action["endpoint"],
                p256dh=action["p256dh"],
                auth=action["auth"],
                include_rollback=True,
                client=action.get("client"),
            )
            previous = device.pop("_rollback")
            try:
                await companion_push.send_pairing_confirmation(
                    pairing_token=action["pairing_token"],
                    device_token=device["device_token"],
                    endpoint=action["endpoint"],
                    p256dh=action["p256dh"],
                    auth=action["auth"],
                    vapid_private_key=private_key,
                    vapid_subject=_companion_vapid_subject(),
                )
            except Exception:
                companion_push.rollback_device_change(
                    DB_PATH,
                    current_device_token=device["device_token"],
                    previous=previous,
                )
                raise
        elif operation == "renew":
            device = companion_push.update_device_subscription(
                DB_PATH,
                device_token=action["device_token"],
                endpoint=action["endpoint"],
                p256dh=action["p256dh"],
                auth=action["auth"],
                include_rollback=True,
                client=action.get("client"),
            )
            previous = device.pop("_rollback")
            try:
                await companion_push.send_browser_action_confirmation(
                    action_type="subscription_updated",
                    action_nonce=action_nonce,
                    endpoint=action["endpoint"],
                    p256dh=action["p256dh"],
                    auth=action["auth"],
                    vapid_private_key=private_key,
                    vapid_subject=_companion_vapid_subject(),
                )
            except Exception:
                companion_push.rollback_device_change(
                    DB_PATH,
                    current_device_token=action["device_token"],
                    previous=previous,
                )
                raise
        elif operation == "revoke":
            subscription = companion_push.device_subscription(
                DB_PATH,
                action["device_token"],
            )
            if subscription is None:
                raise PermissionError("Unknown companion device")
            await companion_push.send_browser_action_confirmation(
                action_type="device_revoked",
                action_nonce=action_nonce,
                endpoint=subscription["endpoint"],
                p256dh=subscription["p256dh"],
                auth=subscription["auth"],
                vapid_private_key=private_key,
                vapid_subject=_companion_vapid_subject(),
            )
            if not companion_push.unregister_device_token(
                DB_PATH, action["device_token"]
            ):
                raise PermissionError("Unknown companion device")
            device = subscription
        else:
            raise ValueError("Invalid browser action")
    except PermissionError as exc:
        companion_push.release_browser_action(DB_PATH, action_nonce)
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except ValueError as exc:
        companion_push.release_browser_action(DB_PATH, action_nonce)
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        companion_push.release_browser_action(DB_PATH, action_nonce)
        raise HTTPException(
            status_code=503,
            detail=(
                "Encrypted companion confirmation could not be sent. "
                "Retry the browser action."
            ),
        ) from exc

    # Never return device credentials or subscription secrets to the browser.
    return JSONResponse(
        {
            "ok": True,
            "operation": operation,
            "device": {
                "id": device["id"],
                "name": device["name"],
            },
        },
        headers=_no_store_headers(),
    )


@app.post("/api/companion/pair")
def api_companion_pair(payload: CompanionPairRequest):
    try:
        device = companion_push.register_device(
            DB_PATH,
            pairing_token=payload.pairing_token,
            name=payload.device_name,
            endpoint=payload.endpoint,
            p256dh=payload.p256dh,
            auth=payload.auth,
            client=payload.client,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return JSONResponse(
        {"ok": True, "device": device},
        headers=_no_store_headers(),
    )


@app.put("/api/companion/subscription")
def api_companion_subscription_update(
    payload: CompanionSubscriptionRequest,
    request: StarletteRequest,
):
    try:
        device = companion_push.update_device_subscription(
            DB_PATH,
            device_token=_companion_bearer_token(request),
            endpoint=payload.endpoint,
            p256dh=payload.p256dh,
            auth=payload.auth,
            client=payload.client,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return JSONResponse(
        {"ok": True, "device": device},
        headers=_no_store_headers(),
    )


@app.put("/api/companion/client")
def api_companion_client(payload: CompanionClientRequest,request: StarletteRequest):
    try:
        result=companion_push.report_client(DB_PATH,_companion_bearer_token(request),payload.client)
    except PermissionError as error:
        raise HTTPException(status_code=401,detail=str(error)) from error
    except ValueError as error:
        raise HTTPException(status_code=400,detail=str(error)) from error
    return JSONResponse({"ok":True,**result},headers=_no_store_headers())


@app.delete("/api/companion/subscription")
def api_companion_subscription_delete(request: StarletteRequest):
    removed = companion_push.unregister_device_token(
        DB_PATH,
        _companion_bearer_token(request),
    )
    if not removed:
        raise HTTPException(status_code=401, detail="Unknown companion device")
    return JSONResponse({"ok": True}, headers=_no_store_headers())



@app.get("/public.webmanifest")
def public_manifest() -> FileResponse:
    file = PUBLIC_DIR / "public.webmanifest"
    if not file.exists():
        raise HTTPException(status_code=404, detail="public.webmanifest not found")
    return FileResponse(
        file,
        media_type="application/manifest+json",
        headers={"Cache-Control": "no-cache, must-revalidate"},
    )


@app.get("/pay.webmanifest")
def pay_manifest() -> FileResponse:
    file = ADMIN_DIR / "pay.webmanifest"
    if not file.exists():
        raise HTTPException(status_code=404, detail="pay.webmanifest not found")
    return FileResponse(
        file,
        media_type="application/manifest+json",
        headers={"Cache-Control": "no-cache, must-revalidate"},
    )


@app.get("/admin.webmanifest")
def admin_manifest_legacy() -> RedirectResponse:
    return RedirectResponse(url="/pay.webmanifest", status_code=307)


@app.get("/service-worker.js")
def service_worker() -> FileResponse:
    file = PUBLIC_DIR / "service-worker.js"
    if not file.exists():
        raise HTTPException(status_code=404, detail="service-worker.js not found")
    resp = FileResponse(file, media_type="application/javascript")
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    return resp


@app.get("/pwa-install.js")
def pwa_install_script() -> FileResponse:
    file = ADMIN_DIR / "pwa-install.js"
    if not file.exists():
        raise HTTPException(status_code=404, detail="pwa-install.js not found")
    return FileResponse(
        file,
        media_type="application/javascript",
        headers={"Cache-Control": "no-store, no-cache, must-revalidate, max-age=0"},
    )


@app.get("/pay-intent")
def pay_intent_page() -> FileResponse:
    file = ADMIN_DIR / "pay-intent.html"
    if not file.exists():
        raise HTTPException(status_code=404, detail="pay-intent.html not found")
    return FileResponse(
        file,
        media_type="text/html",
        headers=_no_store_headers(
            {
                "Content-Security-Policy": (
                    "default-src 'none'; script-src 'unsafe-inline'; "
                    "style-src 'unsafe-inline'; base-uri 'none'; "
                    "frame-ancestors 'none'; form-action 'none'"
                ),
                "Referrer-Policy": "no-referrer",
                "X-Content-Type-Options": "nosniff",
            }
        ),
    )


@app.get("/bolt12-pay-companion.apk")
def android_companion_apk() -> FileResponse:
    file = ADMIN_DIR / "downloads" / "bolt12-pay-companion.apk"
    if not file.exists():
        raise HTTPException(status_code=404, detail="Android companion APK not found")
    return FileResponse(
        file,
        media_type="application/vnd.android.package-archive",
        filename="bolt12-pay-companion.apk",
        headers={
            "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
            "X-Content-Type-Options": "nosniff",
        },
    )


from fastapi.responses import FileResponse

@app.get("/icon.svg")
def icon_svg():
    return FileResponse(
        PROJECT_ROOT / "assets" / "icon.png",
        media_type="image/png",
    )

@app.get("/alias/{alias_name}", response_class=HTMLResponse)
async def public_alias_page(alias_name: str):
    if alias_name in _PUBLIC_ALIAS_RESERVED_NAMES:
        raise HTTPException(status_code=404, detail="Not found")

    cfg = load_config()
    aliases = cfg.get("aliases", {}) or {}

    not_found_html = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<script src="/assets/i18n/runtime.js?v={escape(APP_VERSION)}"></script>
<script src="/assets/i18n/alias.js?v={escape(APP_VERSION)}"></script>
<script>window.Bolt12I18n.use("alias");</script>
<title data-i18n="error.not_found">Alias not found</title></head>
<body><select data-i18n-language data-i18n-aria-label="nav.language" aria-label="Language"></select>
<h1 data-i18n="error.not_found">Alias not found</h1></body></html>"""
    try:
        alias_name = _normalize_alias_name(alias_name)
    except HTTPException:
        return HTMLResponse(not_found_html, status_code=404)

    alias = aliases.get(alias_name)
    if (not isinstance(alias, dict) or not _alias_payment_page_enabled(alias)
            or lightning_backends.alias_page_hidden(cfg, alias)):
        return HTMLResponse(not_found_html, status_code=404, headers=_no_store_headers())

    invoice_fallback_enabled = (
        not privacy_mode_enabled()
        and lightning_backends.can_issue_public_invoice(cfg, alias.get("backend_id", lightning_backends.LND_ID))
    )

    bip353_domain = get_bip353_base_domain()
    lnurl_domain = get_lnurl_base_domain()
    has_bip353 = bool(_alias_is_combined(alias) and bip353_domain)
    bip353_address = f"{alias_name}@{bip353_domain}" if has_bip353 else ""
    lnurl_address = f"{alias_name}@{lnurl_domain}" if lnurl_domain else ""

    primary_address = bip353_address or lnurl_address

    description_html = _public_description_html(alias.get("description"))
    amount_sat = alias.get("amount_sat")
    amount_html = _public_amount_html(amount_sat)

    last_offer = alias.get("last_offer") or ""

    lnurl_fallback = ""
    if invoice_fallback_enabled:
        try:
            lnurl_fallback = _build_lnurl_info_for_address(lnurl_address)["lnurl"]
        except Exception:
            lnurl_fallback = ""

    if has_bip353:
        subline_key = "page.subline" if invoice_fallback_enabled else "page.private_subline"
        subline = "BOLT12 first · LNURL and BOLT11 as fallback" if invoice_fallback_enabled else "BOLT12 only"
    elif invoice_fallback_enabled and lnurl_domain:
        subline_key = "page.lnurl_subline"
        subline = "Lightning Address via LNURL · no BOLT12 offer or Nostr identity required"
    else:
        subline_key = "page.unavailable_subline"
        subline = "This address currently cannot receive via LNURL"
    offer_section = ""
    if last_offer:
        offer_section = f"""
        <div class="section">
          <div id="aliasOfferTitle" data-i18n="offer.title" class="sectionTitle">BOLT12 Offer (primary)</div>
          <div class="qr">
            <img id="aliasOfferQr" class="copyable" src="/api/qr/{escape(last_offer)}" width="260" height="260" data-payment-type="bolt12_offer" data-i18n-alt="qr.offer" alt="BOLT12 Offer QR" data-i18n-title="hint.enlarge_qr" title="Enlarge QR code">
          </div>
          <div id="aliasOfferString" class="mono copyable" data-i18n-title="hint.copy" title="Tap to copy">{escape(last_offer)}</div>
          <div class="row">
          <button id="aliasOfferWalletBtn" data-i18n="action.wallet" data-wallet-target="{escape(last_offer)}" onclick="window.location.href='lightning:'+this.dataset.walletTarget">Open with wallet</button>
          <button id="aliasCopyOfferBtn" data-i18n="action.copy_offer" class="secondary">Copy offer</button>
          </div>
          <div id="aliasOfferHint" data-i18n="offer.hint" class="hint">
          Primary payment method. Wallets with BOLT12 support should use this.
          </div>
        </div>
        """
    bolt11_section = ""
    if invoice_fallback_enabled:
        bolt11_amount_input = ""
        if not amount_sat:
            max_amount_sat = max(1, LNURL_MAX_SENDABLE_MSAT // 1000)
            bolt11_amount_input = f"""
          <div class="bolt11AmountField">
            <label id="aliasBolt11AmountLabel" data-i18n="invoice.amount" for="aliasBolt11AmountInput">Amount in sats</label>
            <input
              id="aliasBolt11AmountInput"
              type="number"
              inputmode="numeric"
              min="1"
              max="{max_amount_sat}"
              step="1"
              placeholder="Enter amount" data-i18n-placeholder="invoice.amount_placeholder"
            >
          </div>
            """
        bolt11_section = f"""
        <div class="section">
          <div id="aliasBolt11Title" data-i18n="invoice.title" class="sectionTitle">Optional BOLT11 fallback</div>
          <div id="aliasBolt11Hint" data-i18n="invoice.hint" class="hint">
          Most wallets can use the Lightning Address or LNURL above. Generate a one-time BOLT11 invoice only for an older wallet that needs it.
          </div>
          {bolt11_amount_input}
          <div class="row">
            <button id="aliasGenerateBolt11Btn" data-i18n="invoice.generate"
              data-endpoint="/api/alias/{escape(alias_name)}/bolt11-fallback">Generate BOLT11 fallback invoice</button>
          </div>
          <div id="aliasBolt11Result" hidden>
            <div class="qr">
              <img id="aliasBolt11Qr" class="copyable" width="220" height="220" data-payment-type="bolt11_invoice" data-i18n-alt="qr.invoice" alt="BOLT11 Invoice QR" data-i18n-title="hint.enlarge_qr" title="Enlarge QR code">
            </div>
            <div id="aliasBolt11String" class="mono copyable" data-i18n-title="hint.copy" title="Tap to copy"></div>
            <div class="row">
              <button id="aliasBolt11WalletBtn" data-i18n="action.wallet">WebLN / Wallet</button>
              <button id="aliasCopyInvoiceBtn" data-i18n="action.copy_invoice" class="secondary">Copy invoice</button>
            </div>
            <div id="aliasBolt11ExpiryHint" data-i18n="invoice.expiry" class="hint">
              This invoice is valid for one hour. Generate another only if it expires.
            </div>
          </div>
        </div>
        """

    lnurl_section = ""
    if lnurl_fallback:
        lnurl_section = f"""
        <div class="section">
          <div id="aliasLnurlTitle" data-i18n="lnurl.title" class="sectionTitle">LNURL Fallback</div>
          <div id="aliasLnurlString" class="mono copyable" data-i18n-title="hint.copy" title="Tap to copy">{escape(lnurl_address)}</div>
          <div class="qr">
            <img id="aliasLnurlQr" data-copy-target="{escape(lnurl_fallback)}" data-payment-type="lnurl" class="copyable" src="/api/qr/{escape(lnurl_fallback)}" width="220" height="220" data-i18n-alt="qr.lnurl" alt="LNURL QR" data-i18n-title="hint.enlarge_qr" title="Enlarge QR code">
          </div>
          <div class="row">
          <button id="aliasCopyLnurlBtn" data-i18n="action.copy_lnurl">Copy LNURL</button>
          <button id="aliasLnurlWalletBtn" data-i18n="lnurl.wallet" class="secondary" data-wallet-target="{escape(lnurl_address)}" onclick="window.location.href='lightning:'+this.dataset.walletTarget">Open fallback with wallet</button>
          </div>
          <div id="aliasLnurlHint" data-i18n="lnurl.hint" class="hint">
          For wallets without BOLT12 support. QR contains the LNURL, wallet button uses Lightning Address.
         </div>
        </div>
        """

    bip353_section = ""
    if has_bip353:
        bip353_section = f"""
<div class="section">
<div id="aliasBip353Title" data-i18n="bip353.title" class="sectionTitle">BIP353 Address</div>
  <div id="aliasBip353String" class="mono">{escape(bip353_address)}</div>
  <div class="qr">
    <img id="aliasBip353Qr" class="copyable" src="/api/qr/{escape(bip353_address)}" width="220" height="220" data-i18n-alt="qr.bip353" alt="BIP353 QR" data-i18n-title="hint.enlarge_qr" title="Enlarge QR code">
  </div>
  <div class="row">
   <button id="aliasCopyAddressBtn" data-i18n="action.copy_address">Copy address</button>
   <button id="aliasOpenWalletBtn" data-i18n="action.wallet" class="secondary" data-wallet-target="{escape(bip353_address)}" onclick="window.location.href='lightning:'+this.dataset.walletTarget">Open with wallet</button>
  </div>
  <div id="aliasBip353Hint" data-i18n="bip353.hint" class="hint">
  Human-readable address for this payment page.
  </div>
</div>
        """

    html = f"""
<!doctype html>
<html lang="en">
<head>
<script src="/assets/i18n/runtime.js?v={escape(APP_VERSION)}"></script>
<script src="/assets/i18n/alias.js?v={escape(APP_VERSION)}&amp;rev=2"></script>
<script src="/assets/qr-dialog.js?rev=1"></script>
<link rel="stylesheet" href="/assets/qr-dialog.css?rev=2">
<script>window.Bolt12I18n.use("alias");</script>

<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<link rel="icon" href="/assets/icon.png" sizes="32x32" />
<link rel="icon" href="/assets/icon.png" sizes="192x192" />
<link rel="icon" href="/assets/icon.png" sizes="512x512" />
<link rel="apple-touch-icon" href="/assets/icon.png" sizes="180x180" />
<title>{escape(primary_address)}</title>

<style>
body {{
  margin:0;
  font-family: system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;
  background: linear-gradient(180deg,#0b1220,#0f172a);
  color:#eef2ff;
  min-height:100vh;
  display:grid;
  place-items:center;
  padding:18px;
}}

.card {{
  width:100%;
  max-width:720px;
  box-sizing:border-box;
  background: rgba(18,26,43,.96);
  border:1px solid #26324a;
  border-radius:24px;
  box-shadow:0 20px 60px rgba(0,0,0,.35);
  padding:24px;
}}

h1 {{
  margin:0 0 10px;
  font-size:2rem;
  text-align:center;
}}

.sub {{
  color:#a7b0c3;
  margin-bottom:20px;
  text-align:center;
  line-height:1.5;
}}

.section {{
  margin-top:24px;
  padding-top:18px;
  border-top:1px solid #26324a;
}}

.sectionTitle {{
  font-weight:700;
  margin-bottom:12px;
}}

.qr {{
  display:flex;
  justify-content:center;
  margin:14px 0;
}}

.qr img {{
  max-width:100%;
  box-sizing:border-box;
  background:white;
  padding:12px;
  border-radius:14px;
}}

.row {{
  display:flex;
  gap:10px;
  justify-content:center;
  flex-wrap:wrap;
  margin-top:10px;
}}

.mono {{
  font-family: ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;
  word-break:break-all;
  text-align:center;
  margin-top:6px;
}}

.copyable {{
  cursor: pointer;
}}

.copyable:hover {{
  opacity: .9;
}}

.hint {{
  color:#9aa6bd;
  font-size:.9rem;
  text-align:center;
  margin-top:8px;
}}

.bolt11AmountField {{
  width:min(320px, 100%);
  margin:16px auto 4px;
}}

.bolt11AmountField label {{
  display:block;
  color:#c7d0e0;
  font-size:.9rem;
  margin-bottom:7px;
  text-align:left;
}}

.bolt11AmountField input {{
  width:100%;
  box-sizing:border-box;
  border:1px solid #26324a;
  background:#0c1322;
  color:#eef2ff;
  padding:12px 14px;
  border-radius:12px;
  font:inherit;
}}

.bolt11AmountField input:focus {{
  outline:2px solid rgba(247,147,26,.38);
  border-color:#f7931a;
}}
.toastWrap {{
  position: fixed;
  top: 14px;
  left: 50%;
  transform: translateX(-50%);
  width: min(760px, calc(100vw - 20px));
  z-index: 3000;
  pointer-events: none;
}}

.statusBar {{
  display: none;
  padding: 12px 14px;
  border-radius: 14px;
  border: 1px solid #26324a;
  background: #0c1322;
  font-size: .95rem;
  line-height: 1.4;
  box-shadow: 0 12px 30px rgba(0,0,0,.35);
  pointer-events: auto;
  text-align: center;
}}

.statusBar.show {{ display: block; }}

.statusBar.ok {{
  border-color: rgba(143,227,136,.35);
  background: rgba(143,227,136,.10);
  color: #8fe388;
}}

.statusBar.error {{
  border-color: rgba(255,123,114,.35);
  background: rgba(255,123,114,.10);
  color: #ff7b72;
}}

.statusBar.warn {{
  border-color: rgba(255,209,102,.35);
  background: rgba(255,209,102,.10);
  color: #ffd166;
}}
</style>
  <link rel="stylesheet" href="/assets/buttons.css?rev=2">
</head>

<body>
<main class="card">

  <div style="display:flex;justify-content:flex-end;margin-bottom:6px;">
    <select data-i18n-language data-i18n-aria-label="nav.language" aria-label="Language"
      style="padding:6px 10px;border-radius:10px;border:1px solid #26324a;background:#131c2e;color:#eef2ff"></select>
  </div>
<h1 id="aliasTitle" data-i18n="page.heading">⚡ Lightning Payment</h1>
<div style="text-align:center;margin:0 0 16px 0;">
  <a href="{HOME_URL}" data-i18n-aria-label="nav.home" aria-label="Back to homepage" data-i18n-title="nav.home" title="Back to homepage" style="display:inline-flex;align-items:center;justify-content:center;text-decoration:none;">
    <img
      src="/assets/icon.png"
      data-i18n-alt="brand.logo" alt="BOLT12 Pay Server logo"
      style="width:64px;height:64px;object-fit:contain;display:block;margin:0 auto;cursor:pointer;filter:drop-shadow(0 0 2px rgba(255,200,0,0.30));"
    >
  </a>
</div>
<div id="aliasPrimaryString" class="mono copyable" data-i18n-title="hint.copy" title="Tap to copy">{escape(primary_address)}</div>

<div class="sub">
<span id="aliasDescription">{description_html}</span><br/>
<span id="aliasAmountLabel" data-i18n="amount.label">Amount</span>: <span id="aliasAmountValue">{amount_html}</span><br/>
<span id="aliasSubline" data-i18n="{subline_key}" style="font-size:.92rem;">{subline}</span>
</div>

{offer_section}

{bip353_section}

{lnurl_section}

{bolt11_section}
</main>

<script>
let currentAliasBolt11Invoice = "";

async function payBolt11Invoice() {{
  const invoice = currentAliasBolt11Invoice;

  if (!invoice) return;

  if (window.webln?.enable && window.webln?.sendPayment) {{
    try {{
      await window.webln.enable();
      await window.webln.sendPayment(invoice);
      return;
    }} catch (err) {{
      console.warn('WebLN failed, falling back to wallet link', err);
    }}
  }}

  window.location.href = 'lightning:' + invoice;
}}
</script>
<script>
(function () {{
  function showAliasToast(key, kind, params = {{}}) {{
    const toast = document.getElementById("aliasToast");
    if (!toast) return;

    const dialog = document.querySelector(".paymentQrDialog[open]");
    if (dialog) dialog.append(toast.parentElement);
    const toastKind = kind || "ok";
    toast.dataset.i18n = key;
    toast.dataset.i18nParams = JSON.stringify(params);
    toast.textContent = window.__t(key, params);
    toast.className = "statusBar show " + toastKind;
    toast.style.display = "block";

    clearTimeout(window.__aliasToastTimer);
    window.__aliasToastTimer = setTimeout(() => {{
      delete toast.dataset.i18n;
      delete toast.dataset.i18nParams;
      toast.className = "statusBar";
      toast.textContent = "";
      toast.style.display = "none";
    }}, 1800);
  }}

  async function copyWithToast(text, messageKey) {{
    const value = String(text || "").trim();

    if (!value) {{
      showAliasToast("error.copy", "error");
      return;
    }}

    try {{
      if (navigator.clipboard && window.isSecureContext) {{
        await navigator.clipboard.writeText(value);
      }} else {{
        throw new Error("Clipboard API unavailable");
      }}
      showAliasToast(messageKey, "ok");
      return;
    }} catch (err) {{
      try {{
        const textarea = document.createElement("textarea");
        textarea.value = value;
        textarea.setAttribute("readonly", "");
        textarea.style.position = "fixed";
        textarea.style.opacity = "0";
        textarea.style.pointerEvents = "none";
        textarea.style.left = "-9999px";
        const host = document.querySelector(".paymentQrDialog[open]") || document.body;
        const focused = document.activeElement;
        host.appendChild(textarea);
        textarea.focus();
        textarea.select();
        textarea.setSelectionRange(0, textarea.value.length);

        let ok;
        try {{ ok = document.execCommand("copy"); }}
        finally {{
          textarea.remove();
          focused?.focus({{preventScroll:true}});
        }}

        if (!ok) {{
          throw new Error("execCommand copy failed");
        }}

        showAliasToast(messageKey, "ok");
        return;
      }} catch (fallbackErr) {{
        showAliasToast("error.copy", "error");
      }}
    }}
  }}

  async function generateBolt11Fallback() {{
    const button = document.getElementById("aliasGenerateBolt11Btn");
    const result = document.getElementById("aliasBolt11Result");
    const invoiceString = document.getElementById("aliasBolt11String");
    const invoiceQr = document.getElementById("aliasBolt11Qr");
    const amountInput = document.getElementById("aliasBolt11AmountInput");
    let requestedAmount = null;

    if (amountInput) {{
      requestedAmount = Number(amountInput.value);
      if (!Number.isInteger(requestedAmount) || requestedAmount < 1) {{
        showAliasToast("error.amount_required", "error");
        amountInput.focus();
        return;
      }}
    }}

    if (button) {{
      button.disabled = true;
      button.dataset.i18n = "invoice.generating";
      button.textContent = window.__t("invoice.generating");
    }}

    try {{
      const response = await fetch(
        button.dataset.endpoint,
        {{
          method: "POST",
          cache: "no-store",
          headers: {{ "Content-Type": "application/json" }},
          body: JSON.stringify(requestedAmount === null ? {{}} : {{ amount_sat: requestedAmount }}),
        }},
      );
      const bodyText = await response.text();
      let data = {{}};
      try {{
        data = bodyText ? JSON.parse(bodyText) : {{}};
      }} catch (_) {{
        data = {{ detail: bodyText }};
      }}
      if (!response.ok) {{
        throw new Error(data.detail || "");
      }}

      currentAliasBolt11Invoice = String(data.payment_request || "").trim();
      if (!currentAliasBolt11Invoice) {{
        throw new Error();
      }}
      if (invoiceString) invoiceString.textContent = currentAliasBolt11Invoice;
      if (invoiceQr) {{
        invoiceQr.src = "/api/qr/" + encodeURIComponent(currentAliasBolt11Invoice);
      }}
      if (result) result.hidden = false;
      showAliasToast("toast.invoice_created", "ok");
    }} catch (error) {{
      if (error?.message) {{
        showAliasToast("error.invoice_detail", "error", {{ detail: error.message }});
      }} else {{
        showAliasToast("error.invoice", "error");
      }}
    }} finally {{
      if (button) {{
        button.disabled = false;
        button.dataset.i18n = "invoice.generate";
        button.textContent = window.__t("invoice.generate");
      }}
    }}
  }}

  window.addEventListener("load", function () {{
    const copyAddressBtn = document.getElementById("aliasCopyAddressBtn");
    const copyOfferBtn = document.getElementById("aliasCopyOfferBtn");
    const copyLnurlBtn = document.getElementById("aliasCopyLnurlBtn");
    const copyInvoiceBtn = document.getElementById("aliasCopyInvoiceBtn");
    const generateInvoiceBtn = document.getElementById("aliasGenerateBolt11Btn");
    const bolt11WalletBtn = document.getElementById("aliasBolt11WalletBtn");

    const bip353String = document.getElementById("aliasBip353String");
    const primaryString = document.getElementById("aliasPrimaryString");
    const offerString = document.getElementById("aliasOfferString");
    const lnurlString = document.getElementById("aliasLnurlString");
    const bolt11String = document.getElementById("aliasBolt11String");

    const bip353Qr = document.getElementById("aliasBip353Qr");
    const offerQr = document.getElementById("aliasOfferQr");
    const lnurlQr = document.getElementById("aliasLnurlQr");
    const bolt11Qr = document.getElementById("aliasBolt11Qr");

    if (generateInvoiceBtn) generateInvoiceBtn.onclick = generateBolt11Fallback;
    if (bolt11WalletBtn) bolt11WalletBtn.onclick = payBolt11Invoice;

    if (copyAddressBtn) copyAddressBtn.onclick = function () {{
      copyWithToast(bip353String.textContent, "toast.address_copied");
    }};
    if (copyOfferBtn) copyOfferBtn.onclick = function () {{
      copyWithToast(offerString.textContent, "toast.offer_copied");
    }};
    if (copyLnurlBtn) copyLnurlBtn.onclick = function () {{
      copyWithToast(lnurlQr.dataset.copyTarget, "toast.lnurl_copied");
    }};
    if (copyInvoiceBtn) copyInvoiceBtn.onclick = function () {{
      copyWithToast(currentAliasBolt11Invoice, "toast.invoice_copied");
    }};

    if (bip353String) bip353String.onclick = function () {{
      copyWithToast(bip353String.textContent, "toast.address_copied");
    }};
    if (primaryString) primaryString.onclick = function () {{
      copyWithToast(primaryString.textContent, "toast.address_copied");
    }};
    if (offerString) offerString.onclick = function () {{
      copyWithToast(offerString.textContent, "toast.offer_copied");
    }};
    if (lnurlString) lnurlString.onclick = function () {{
      copyWithToast(lnurlString.textContent, "toast.address_copied");
    }};
    if (bolt11String) bolt11String.onclick = function () {{
      copyWithToast(currentAliasBolt11Invoice, "toast.invoice_copied");
    }};

    for (const [trigger, value, key] of [
      [bip353Qr, () => bip353String.textContent, "toast.address_copied"],
      [offerQr, () => offerString.textContent, "toast.offer_copied"],
      [lnurlQr, () => lnurlQr.dataset.copyTarget, "toast.lnurl_copied"],
      [bolt11Qr, () => currentAliasBolt11Invoice, "toast.invoice_copied"],
    ]) {{
      QrDialog.bindTrigger(trigger, window.__t("hint.enlarge_qr"), () => {{
        QrDialog.open({{
          image: trigger, trigger, value: value(), copy: text => copyWithToast(text, key),
          closeLabel: window.__t("action.close"), copyLabel: window.__t("hint.copy_qr"),
        }});
      }});
      if (trigger) trigger.dataset.i18nAriaLabel = "hint.enlarge_qr";
    }}
  }});
}})();
</script>
<div class="toastWrap" data-qr-toast>
  <div id="aliasToast" class="statusBar"></div>
</div>
</body>
</html>
"""
    return HTMLResponse(html, headers=_no_store_headers())

@app.get("/{alias_name}")
async def legacy_alias_redirect(alias_name: str):
    try:
        alias_name = _normalize_alias_name(alias_name)
    except HTTPException:
        raise HTTPException(404, "Not found", headers=_no_store_headers()) from None
    cfg = load_config()
    alias = (cfg.get("aliases") or {}).get(alias_name)
    if (alias_name in _PUBLIC_ALIAS_RESERVED_NAMES or not isinstance(alias, dict)
            or not _alias_payment_page_enabled(alias) or lightning_backends.alias_page_hidden(cfg, alias)):
        raise HTTPException(status_code=404, detail="Not found", headers=_no_store_headers())

    return RedirectResponse(
        url=f"/alias/{alias_name}",
        status_code=301,
        headers=_no_store_headers(),
    )
# --- Minimal self-tests -----------------------------------------------------
def _test_extract_offer() -> None:
    sample = 'Offer: CreateOfferResponse { offer: "lno1example123" }.'
    assert _extract_offer(sample) == "lno1example123"
    assert _extract_offer("lno1justaline") == "lno1justaline"


def _test_extract_offer_from_txt_record() -> None:
    assert _extract_offer_from_txt_record("bitcoin:?lno=lno1abc") == "lno1abc"
    assert _extract_offer_from_txt_record("bitcoin:lno1abc") == "lno1abc"
    assert _extract_offer_from_txt_record("lno1abc") == "lno1abc"
    assert _extract_offer_from_txt_record("bitcoin:?something=else") is None
    assert _extract_offer_from_txt_record("bitcoin:?lno=lno1abc123") == "lno1abc123"


def _test_build_command() -> None:
    cmd = _base_command()
    assert "--grpc-host" in cmd
    assert LNDK_GRPC_HOST in cmd
    assert "--macaroon-path" in cmd
    assert "--grpc-port" in cmd


def _test_lnurl_encoding() -> None:
    encoded = _encode_lnurl(f"https://{get_lnurl_base_domain()}/.well-known/lnurlp/lnurl")
    assert encoded.startswith("lnurl1")
    assert len(encoded) > 20


def _test_alias_resolution() -> None:
    alias = _resolve_lnurl_alias("lnurl")
    assert alias["username"] == "lnurl"
    assert alias["identifier"].endswith(f"@{get_lnurl_base_domain()}")

if __name__ == "__main__":
    _test_extract_offer()
    _test_extract_offer_from_txt_record()
    _test_build_command()
    _test_lnurl_encoding()
    _test_alias_resolution()
    print("Self-tests passed.")
    print("Run with: uvicorn backend.app:app --host 0.0.0.0 --port 8081 --no-proxy-headers")
    print(f"ALLOW_PAY_OFFER={ALLOW_PAY_OFFER}")
    print(f"LNURL_ALIAS_MODE={LNURL_ALIAS_MODE}")
    print(f"LNURL_BASE_URL={LNURL_BASE_URL}")
    print(f"LND_REST_URL={LND_REST_URL}")
    print("Base command:")
    print(" ".join(shlex.quote(part) for part in _base_command()))
    if PUBLIC_DIR.exists():
        print(f"Serving web files from: {PUBLIC_DIR}")
    else:
        print(f"Warning: {PUBLIC_DIR} does not exist")



def _nostr_well_known_data(cfg, name=None):
    identity_map = cfg.get("identity_map", {}) or {}
    nostr_cfg = cfg.get("nostr", {}) or {}
    default_relays = nostr_cfg.get("default_relays", []) or []

    names = {}
    relays = {}

    def _add_alias(alias_name: str, item: dict):
        if not isinstance(item, dict):
            return
        if not item.get("nip05_enabled"):
            return

        pubkey_hex = str(item.get("nostr_pubkey") or "").strip().lower()
        alias_relays = item.get("relays") or default_relays
        if not pubkey_hex and item.get("nip05_use_zap_identity") is True:
            source, key = zap_notifications.identity_recipient(identity_map, NOSTR_NAME_MAP, alias_name)
            pubkey_hex = _zap_public_key(key)
            profile = identity_map.get(source)
            alias_relays = (profile.get("relays") or default_relays) if isinstance(profile, dict) else default_relays
        if not pubkey_hex:
            return

        names[alias_name] = pubkey_hex

        if isinstance(alias_relays, list) and alias_relays:
            relays[pubkey_hex] = alias_relays

    if name:
        alias_name = name.strip().lower()
        item = identity_map.get(alias_name)
        if item:
            _add_alias(alias_name, item)
    else:
        aliases = cfg.get("aliases") or {}
        listing_enabled = _address_privacy(cfg)["public_listing"]
        for alias_name, item in identity_map.items():
            alias = aliases.get(alias_name)
            if isinstance(alias, dict) and (not listing_enabled or not _alias_payment_page_enabled(alias)):
                continue
            _add_alias(alias_name, item)

    response = {"names": names}
    if relays:
        response["relays"] = relays

    return response


@app.get("/.well-known/nostr.json")
async def nostr_well_known(name: str = Query(default=None)):
    return JSONResponse(_nostr_well_known_data(load_config(), name), status_code=200, headers=_no_store_headers())


# ===== ZAP EVENT PUBLISHING =====

from contextlib import suppress

import coincurve
import websockets
from websockets.uri import parse_uri as parse_nostr_relay_uri
from .zap_relay_security import connect_public_zap_relay

def _hex_to_bytes(value: str) -> bytes:
    return bytes.fromhex((value or "").strip())

def _nostr_server_pubkey_hex() -> str:
    server_privkey = str(
        _get_secret("NOSTR_SERVER_PRIVKEY", "nostr_server_privkey", default="")
        or ""
    ).strip().lower()
    if not server_privkey:
        return ""
    pk = coincurve.PrivateKey(_hex_to_bytes(server_privkey))
    compressed = pk.public_key.format(compressed=True).hex()
    return compressed[2:]

def _nostr_event_id_hex(event):
    payload = [
        0,
        event["pubkey"],
        event["created_at"],
        event["kind"],
        event["tags"],
        event["content"],
    ]
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode()).hexdigest()

def _normalize_nostr_private_key(raw: str) -> str:
    raw = (raw or "").strip()
    if not raw:
        return ""

    raw_lower = raw.lower()

    if raw_lower.startswith("nsec1"):
        try:
            hrp, data = bech32.bech32_decode(raw_lower)
            if hrp != "nsec" or data is None:
                return ""
            decoded = bech32.convertbits(data, 5, 8, False)
            if decoded is None:
                return ""
            return bytes(decoded).hex()
        except Exception:
            return ""

    try:
        if len(raw_lower) == 64:
            bytes.fromhex(raw_lower)
            return raw_lower
    except Exception:
        return ""

    return ""


_NOTIFICATION_FIELD = "nostr_notification_signer"
_notification_jobs = {}


def _notification_profile():
    raw = _load_secret_store_raw()
    if _NOTIFICATION_FIELD + "_encrypted" not in raw:
        return {"mode": "legacy", "revision": "legacy"}
    if NOSTR_SECRET_STORE_KEY is None:
        raise ValueError("Locked")
    return json.loads(_logical_secrets_from_raw(raw, NOSTR_SECRET_STORE_KEY)[_NOTIFICATION_FIELD])


def _notification_identity(profile):
    mode = profile["mode"]
    if mode == "remote":
        return profile["pubkey"], ""
    if mode == "legacy":
        key = _notification_signing_privkey_hex()
    elif mode == "app":
        key = _get_secret("NOSTR_SERVER_PRIVKEY", "nostr_server_privkey", default="")
    elif mode == "personal":
        key = _get_secret("NOSTR_NOTIFY_NSEC", "nostr_notify_nsec", default="")
    else:
        return "", ""
    key = _normalize_nostr_private_key(key) if key else ""
    pub = _derive_pubkey_from_privkey_hex(key) if key else ""
    if profile.get("pubkey", pub) != pub:
        return "", ""
    return pub, key


def _notification_view():
    profile = _notification_profile()
    pub, _ = _notification_identity(profile)
    options = {name: _notification_identity({"mode":name})[0] for name in ("app","personal")}
    mode = profile["mode"]
    if mode == "legacy":
        mode = "personal" if options["personal"] else "app" if pub else "off"
    return {"mode": mode if pub else "off", "pubkey": pub, "options": options, "revision": profile["revision"],
            "npub": _hex_pubkey_to_npub(pub) if pub else ""}


class NotificationSelection(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    mode: Literal["remote", "personal", "app", "off", "test"]
    revision: str = Field(max_length=64)
    pubkey: str = Field(max_length=64)
    connection: str = Field(default="", max_length=64, repr=False)
    confirmed: StrictBool


@app.post("/api/admin/notification-signer/status")
async def notification_status(request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    try:
        return JSONResponse(_notification_view(), headers=_no_store_headers())
    except Exception:
        _nip39_error("signer_unavailable",503)


_notification_probe_lock = asyncio.Lock()


@app.post("/api/admin/notification-signer/select")
async def notification_select(payload: NotificationSelection, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    _assert_no_pending_privacy_cleanup()
    if not payload.confirmed or not _nip39_secret_transport(request):
        _nip39_error("signer_https",403)
    candidate = {"mode":payload.mode,"revision":secrets.token_hex(32)}
    record = None

    def check(_signing=False):
        require_pay_auth(request)
        _assert_no_pending_privacy_cleanup()
        if NOSTR_SECRET_STORE_KEY is None or _notification_profile()["revision"] != payload.revision:
            _nip39_error("stale")
        if payload.mode in ("remote","test") and zap_notifications.private_mode(load_config()):
            _nip39_error("private_mode")
        if record and record is not _nip39_central_current(request, True):
            _nip39_error("signer_expired")
        pub, _ = _notification_identity(candidate)
        if pub != payload.pubkey or (not pub and payload.mode != "off"):
            _nip39_error("signer_mismatch")

    if payload.mode == "remote":
        record = _nip39_central_current(request, True)
        if not record or record["state"] != "connected" or record["id"] != payload.connection:
            _nip39_error("signer_expired")
        remote = record["remote"]
        session = remote["session"]
        candidate.update(pubkey=remote["pubkey"], remote=session.remote,
                         client=session.private.secret.hex(), relay=remote["relay"])
    elif payload.mode == "test":
        candidate = _notification_profile()
        if candidate["mode"] != "remote":
            _nip39_error("signer_invalid")
    check()
    if candidate["mode"] == "remote":
        if _notification_probe_lock.locked():
            _nip39_error("busy",429)
        async with _notification_probe_lock:
            # Explicitly approved capability check. No real recipient and no publication.
            target = coincurve.PrivateKey().public_key_xonly.format().hex()
            try:
                await nip46_signer.notification_event(candidate, target, "BOLT12 Pay capability check", check)
            except nip46_signer.SignerError as exc:
                _nip39_error(str(exc))
            check()
            if payload.mode == "test":
                return JSONResponse(_notification_view(), headers=_no_store_headers())
    async with NOSTR_SECRET_STORE_LOCK:
        check()
        if payload.mode in ("personal","app"):
            candidate["pubkey"] = payload.pubkey
        raw = _load_secret_store_raw()
        if not isinstance(raw.get("_encryption"), dict):
            _nip39_error("signer_unavailable",503)
        _logical_secrets_from_raw(raw, NOSTR_SECRET_STORE_KEY)
        raw[_NOTIFICATION_FIELD+"_encrypted"] = _encrypt_nostr_secret(
            json.dumps(candidate), NOSTR_SECRET_STORE_KEY, _NOTIFICATION_FIELD)
        _write_secret_store_raw(raw)
        # Also invalidate other outstanding notification pairings. A stale
        # proposal must not become eligible after a change in a different tab.
        for slot in list(_nip39_central):
            if slot.startswith("notification:"):
                _nip39_central_drop(slot)
        for task in list(_notification_jobs.values()):
            task.cancel()
    try:
        refreshed = await _refresh_nostr_identity_access()
    except Exception:
        refreshed = False
    return JSONResponse({**_notification_view(),"access_refreshed":bool(refreshed)}, headers=_no_store_headers())


def _notification_allowed(item, profile, cfg):
    if item.get("notification_revision", "legacy") != profile["revision"]:
        return False
    if profile["mode"] == "legacy":
        return True
    planned = item.get("notification_delivery") or {}
    if planned.get("epoch") and planned["epoch"] != zap_notifications.policy(cfg).get("epoch"):
        return False
    recipients = zap_notifications.recipient_map(cfg, NOSTR_NAME_MAP)
    return (profile["mode"] != "off" and not zap_notifications.private_mode(cfg)
            and zap_notifications.recipient_matches(item, recipients)
            and (zap_notifications.eligible_for_local(item, cfg, recipients)
                 or zap_notifications.external_allowed(item, zap_notifications.policy(cfg))))


async def _prepare_remote_dm(payment_hash, item):
    # Independently scheduled after the normal worker's durable merge.
    expected = copy.deepcopy(item)

    def commit(**fields):
        updated = {**expected, **fields}
        if not _merge_pending_zap_updates({payment_hash:updated}, {payment_hash:expected}):
            raise ValueError("Stale notification")
        expected.update(fields)

    def authorize(signing):
        _assert_no_pending_privacy_cleanup()
        cfg = load_config()
        if (cfg.get("pending_zaps",{}).get(payment_hash) != expected or
                not _notification_allowed(expected, _notification_profile(), cfg)):
            raise ValueError("Revoked notification")
        if signing:
            # A crash or lost response from this point must not trigger a new signature.
            commit(dm_sign_pending=True)

    try:
        profile = _notification_profile()
        if (item.get("dm_event") or item.get("dm_sign_pending") or item.get("dm_attempts",0) >= 5
                or profile["mode"] != "remote" or profile["revision"] != item["notification_revision"]):
            return
        authorize(False)
        commit(dm_attempts=item.get("dm_attempts",0)+1)
        event = await nip46_signer.notification_event(
            profile, item["recipient_pubkey_hex"], _build_zap_dm_message(item), authorize)
        authorize(False)
        commit(dm_event=event, dm_sign_pending=False, dm_prepare=False)
        NOSTR_ZAP_NEXT_ATTEMPT_MONOTONIC.pop(payment_hash,None)
        NOSTR_ZAP_WAKE_EVENT.set()
    except Exception:
        # Keep the delay relative to failure, even if the signer was slow.
        # No remote error text, keys, link or message enters the queue or log.
        NOSTR_ZAP_NEXT_ATTEMPT_MONOTONIC[payment_hash] = time.monotonic() + min(
            300, 10 * 2 ** min(5, expected.get("dm_attempts",1)-1))
    finally:
        _notification_jobs.pop(payment_hash,None)


def _notification_signing_privkey_hex() -> str:
    notify_nsec = str(
        _get_secret("NOSTR_NOTIFY_NSEC", "nostr_notify_nsec", default="")
        or ""
    ).strip()
    if notify_nsec:
        return _normalize_nostr_private_key(notify_nsec)

    server_privkey = str(
        _get_secret("NOSTR_SERVER_PRIVKEY", "nostr_server_privkey", default="")
        or ""
    ).strip().lower()
    if server_privkey:
        return _normalize_nostr_private_key(server_privkey)

    return ""


def _sign_nostr_event_with_privkey(event: dict[str, Any], privkey_hex: str) -> dict[str, Any]:
    event = dict(event)
    privkey = coincurve.PrivateKey(_hex_to_bytes(privkey_hex))
    pubkey_hex = privkey.public_key_xonly.format().hex()

    event["pubkey"] = pubkey_hex
    serialized = json.dumps(
        [0, pubkey_hex, event["created_at"], event["kind"], event["tags"], event["content"]],
        separators=(",", ":"),
        ensure_ascii=False,
    )
    event_id = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
    sig = privkey.sign_schnorr(bytes.fromhex(event_id), aux_randomness=b"\x00" * 32).hex()

    event["id"] = event_id
    event["sig"] = sig
    return event

def _sign_nostr_event(event):
    event = dict(event)
    event["pubkey"] = _nostr_server_pubkey_hex()
    event["id"] = _nostr_event_id_hex(event)

    server_privkey = str(
        _get_secret("NOSTR_SERVER_PRIVKEY", "nostr_server_privkey", default="")
        or ""
    ).strip().lower()
    if not server_privkey:
        raise ValueError("No nostr server private key configured")
    privkey = coincurve.PrivateKey(_hex_to_bytes(server_privkey))
    sig = privkey.sign_schnorr(bytes.fromhex(event["id"]), aux_randomness=b"\x00"*32)
    event["sig"] = sig.hex()
    return event

def _nip04_encrypt(privkey_hex: str, pubkey_hex: str, plaintext: str) -> str:
    privkey_bytes = bytes.fromhex(privkey_hex)
    recipient_pubkey = PublicKey(bytes.fromhex("02" + pubkey_hex))

    shared_point = recipient_pubkey.multiply(privkey_bytes)
    shared_point_compressed = shared_point.format(compressed=True)

    key = shared_point_compressed[1:33]

    iv = os.urandom(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    encrypted = cipher.encrypt(pad(plaintext.encode("utf-8"), 16))

    return (
        base64.b64encode(encrypted).decode("ascii")
        + "?iv="
        + base64.b64encode(iv).decode("ascii")
    )



def _nip04_decrypt(privkey_hex: str, pubkey_hex: str, payload: str) -> str:
    try:
        if "?iv=" not in payload:
            raise ValueError("Missing ?iv= separator")

        ciphertext_b64, iv_b64 = payload.split("?iv=", 1)
        ciphertext = base64.b64decode(ciphertext_b64)
        iv = base64.b64decode(iv_b64)

        privkey_bytes = bytes.fromhex(privkey_hex)
        sender_pubkey = PublicKey(bytes.fromhex("02" + pubkey_hex))

        shared_point = sender_pubkey.multiply(privkey_bytes)
        shared_point_compressed = shared_point.format(compressed=True)

        key = shared_point_compressed[1:33]

        cipher = AES.new(key, AES.MODE_CBC, iv)
        decrypted = unpad(cipher.decrypt(ciphertext), 16)

        return decrypted.decode("utf-8")

    except Exception as exc:
        raise ValueError(f"NIP-04 decrypt failed: {exc}") from exc


def _build_dm_event(recipient_pubkey_hex: str, encrypted_content: str) -> dict[str, Any]:
    return {
        "kind": 4,
        "created_at": int(time.time()),
        "tags": [["p", recipient_pubkey_hex]],
        "content": encrypted_content,
    }

def _nostr_encode_bech32(hrp: str, raw: bytes) -> str:
    data = bech32.convertbits(list(raw), 8, 5, True)
    if data is None:
        raise ValueError("bech32 convertbits failed")
    return bech32.bech32_encode(hrp, data)

def _build_zap_dm_message(item: dict[str, Any]) -> str:
    sats = int(item.get("amount_msat") or 0) // 1000
    identifier = item.get("identifier") or "your address"
    comment = (item.get("comment") or "").strip()
    payer_hex = (item.get("payer_pubkey_hex") or "").strip()
    zap_request_event = item.get("zap_request_event") or {}

    payer_display = "someone"
    if payer_hex:
        try:
            payer_display = "@" + _nostr_encode_bech32("npub", bytes.fromhex(payer_hex))
        except Exception:
            payer_display = payer_hex[:12] + "…"

    note_event_id = ""
    for tag in zap_request_event.get("tags") or []:
        if isinstance(tag, list) and len(tag) >= 2 and tag[0] == "e":
            note_event_id = str(tag[1]).strip()
            if note_event_id:
                break

    is_profile_zap = not bool(note_event_id)

    note_ref = ""
    if note_event_id:
        try:
            note_ref = "nostr:" + _nostr_encode_bech32("note", bytes.fromhex(note_event_id))
        except Exception:
            note_ref = note_event_id

    lines = []

    if is_profile_zap:
        line = f"Received Profile Zap from {payer_display} with amount: {sats} sats ⚡"
        if comment:
            line += f" for Comment: {comment}"
        return line

    lines.append(f"Received Zap from {payer_display} with amount: {sats} sats ⚡ for note:")

    if note_ref:
        lines.append(note_ref)
    else:
        lines.append(identifier)

    if comment:
        lines.append("")
        lines.append(f"Comment: {comment}")

    return "\n".join(lines)

async def _publish_nostr_event_to_relay(relay_url, event):
    started_at = time.monotonic()
    event_id = str(event.get("id") or "")
    notice = ""

    try:
        if event.get("kind") in (9735, nip39.KIND):
            connection = await connect_public_zap_relay(
                relay_url,
                open_timeout=NOSTR_RELAY_OPEN_TIMEOUT,
                close_timeout=1,
            )
        else:
            connection = websockets.connect(
                relay_url,
                open_timeout=NOSTR_RELAY_OPEN_TIMEOUT,
                close_timeout=1,
                max_size=64 * 1024,
                max_queue=4,
            )

        async with connection as ws:
            await ws.send(json.dumps(["EVENT", event]))

            deadline = time.monotonic() + NOSTR_RELAY_ACK_TIMEOUT
            for _ in range(_ZAP_RELAY_MAX_ACK_FRAMES):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise asyncio.TimeoutError

                raw_message = await asyncio.wait_for(ws.recv(), timeout=remaining)
                if isinstance(raw_message, bytes):
                    raw_message = raw_message.decode("utf-8", errors="replace")

                try:
                    message = json.loads(raw_message)
                except Exception:
                    continue

                if not isinstance(message, list) or not message:
                    continue

                if message[0] == "NOTICE" and len(message) >= 2:
                    notice = str(message[1])[:512]
                    continue

                if (
                    message[0] == "OK"
                    and len(message) >= 3
                    and str(message[1]) == event_id
                ):
                    accepted = message[2] is True
                    relay_message = str(message[3])[:512] if len(message) >= 4 else ""
                    return {
                        "relay": relay_url,
                        "ok": accepted,
                        "accepted": accepted,
                        "message": relay_message,
                        "duration_ms": round(
                            (time.monotonic() - started_at) * 1000,
                            1,
                        ),
                    }
            return {"relay": relay_url, "ok": False, "accepted": False,
                    "error": "relay acknowledgement frame limit"}
    except asyncio.TimeoutError:
        detail = "relay acknowledgement timeout"
        if notice:
            detail = f"{detail}; notice: {notice}"
        return {
            "relay": relay_url,
            "ok": False,
            "accepted": False,
            "error": detail,
            "duration_ms": round((time.monotonic() - started_at) * 1000, 1),
        }
    except Exception as e:
        return {
            "relay": relay_url,
            "ok": False,
            "accepted": False,
            "error": str(e),
            "duration_ms": round((time.monotonic() - started_at) * 1000, 1),
        }

async def _publish_nostr_event(relays, event):
    """Bound live tasks, attempts and time per receipt/notification publication.

    Return only attempted relays, so a later retry can prioritize untried ones.
    Cancellation propagates and gather joins its children; no detached work.
    The Zap worker is the single caller of this helper in production.
    """
    deadline = time.monotonic() + _ZAP_RELAY_PASS_SECONDS
    results = []

    async def publish_one(relay, timeout):
        try:
            result = await asyncio.wait_for(
                _publish_nostr_event_to_relay(relay, event), timeout=timeout)
            # Untrusted relay notices/errors must not grow the persisted queue.
            return {key: (value[:512] if isinstance(value, str) and key != "relay" else value)
                    for key, value in result.items()}
        except asyncio.TimeoutError:
            return {"relay": relay, "ok": False, "accepted": False, "error": "relay publication timeout"}
        except Exception as exc:
            return {"relay": relay, "ok": False, "accepted": False, "error": type(exc).__name__}

    selected = relays[:_ZAP_RELAY_ATTEMPTS_PER_PASS]
    for offset in range(0, len(selected), _ZAP_RELAY_PARALLELISM):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        timeout = min(remaining, _ZAP_RELAY_ATTEMPT_SECONDS)
        results.extend(await asyncio.gather(*(
            publish_one(relay, timeout)
            for relay in selected[offset:offset + _ZAP_RELAY_PARALLELISM]
        )))
    return results


def _build_notification_event(item, settled_invoice):
    amount_msat = int(item.get("amount_msat") or 0)
    amount_sat = amount_msat // 1000 if amount_msat else 0
    comment = (item.get("comment") or "").strip()
    identifier = item.get("identifier") or "your address"
    is_zap = bool(item.get("is_zap"))

    if is_zap and comment:
        content = f"⚡ Zap received on {identifier}: {amount_sat} sats • {comment}"
    elif is_zap:
        content = f"⚡ Zap received on {identifier}: {amount_sat} sats"
    else:
        content = f"⚡ Lightning payment received on {identifier}: {amount_sat} sats"

    tags = [
        ["p", item["recipient_pubkey_hex"]],
    ]

    payer = item.get("payer_pubkey_hex")
    if payer:
        tags.append(["P", payer])

    if amount_msat:
        tags.append(["amount", str(amount_msat)])

    if comment:
        tags.append(["comment", comment])

    return {
        "kind": 1,
        "created_at": int(time.time()),
        "tags": tags,
        "content": content,
    }

def _normalize_relays(relays):
    out = []
    seen = set()

    for relay in relays or []:
        parts = str(relay).replace("\r", "").split("\n")
        for part in parts:
            value = part.strip()
            if not value:
                continue
            if not (
                value.startswith("wss://")
                or value.startswith("ws://")
            ):
                continue
            if value in seen:
                continue
            seen.add(value)
            out.append(value)

    return out


def _normalize_pending_zap_relays(data):
    changed = False
    for item in data.values():
        if isinstance(item, dict):
            cleaned = _normalize_relays(item.get("relays", []))
            if cleaned != item.get("relays", []):
                item["relays"] = cleaned
                changed = True
    return changed


def _get_pending_zaps():
    data = load_config().get("pending_zaps")
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ValueError("Invalid pending zap configuration")
    if not _normalize_pending_zap_relays(data):
        return data

    # Normalize the latest queue under the same lock as other queue writers.
    def mutate(cfg):
        nonlocal data
        data = cfg.get("pending_zaps")
        if data is None:
            data = {}
        if not isinstance(data, dict):
            raise ValueError("Invalid pending zap configuration")
        return _normalize_pending_zap_relays(data)
    mutate_runtime_config(mutate)
    return data


def _zap_has_settlement_evidence(item):
    return bool(item.get("settlement_detected_at") or item.get("receipt_published")
                or item.get("receipt_event"))


def _zap_is_terminal(item):
    if not isinstance(item, dict):
        return False
    if item.get("published") is True:
        return True
    if item.get("processing_finished") is not True or _zap_has_settlement_evidence(item):
        return False
    # Older versions inferred expiry solely from the local clock. Recheck
    # those invoices, rather than deleting potentially paid receipt jobs.
    if item.get("terminal_reason") == "invoice expired unpaid" and not item.get("terminal_verified"):
        return False
    return True


def _prune_terminal_zaps(pending, now):
    """Mutate only terminal queue records, never payment/transaction history."""
    changed = False
    retained = []
    for payment_hash, item in list(pending.items()):
        if not _zap_is_terminal(item):
            continue
        finished_at = item.get("finished_at")
        if type(finished_at) is not int or not 0 < finished_at <= now:
            # Legacy published items have no completion timestamp. Start their
            # retention period now, not at invoice creation or settlement.
            finished_at = now
            pending[payment_hash] = {**item, "finished_at": finished_at}
            changed = True
        if now - finished_at >= _ZAP_TERMINAL_RETENTION_SECONDS:
            del pending[payment_hash]
            changed = True
        else:
            retained.append((finished_at, payment_hash))
    retained.sort(key=lambda entry: entry[0])  # stable for equal timestamps
    for _, payment_hash in retained[:max(0, len(retained) - _ZAP_MAX_TERMINAL)]:
        del pending[payment_hash]
        changed = True
    return changed


def _maintain_pending_zaps(pending):
    now = int(time.time())
    # Avoid a disk write / lock acquisition on every poll without changes.
    if not _prune_terminal_zaps(dict(pending), now):
        return pending

    def mutate(cfg):
        nonlocal pending
        pending = cfg.get("pending_zaps", {})
        if not isinstance(pending, dict):
            raise ValueError("Invalid pending zap configuration")
        return _prune_terminal_zaps(pending, now)

    mutate_runtime_config(mutate)
    return pending


@asynccontextmanager
async def _zap_queue_admission(required):
    """Reserve capacity before creating a public Zap invoice (single process)."""
    global _ZAP_QUEUE_IN_FLIGHT
    if not required:
        yield
        return
    with backend_config.zap_identity_admission_guard():
        # No await between reading the queue, checking capacity and reserving.
        pending = load_config().get("pending_zaps")
        if pending is None:
            pending = {}
        if not isinstance(pending, dict):
            raise HTTPException(503, "Zap receipt queue unavailable")
        active = sum(not _zap_is_terminal(item) for item in pending.values())
        if active + _ZAP_QUEUE_IN_FLIGHT >= _ZAP_MAX_PENDING:
            raise HTTPException(429, "Zap receipt queue full",
                                headers=_no_store_headers({"Retry-After": "60"}))
        _ZAP_QUEUE_IN_FLIGHT += 1
        try:
            yield
        finally:
            _ZAP_QUEUE_IN_FLIGHT -= 1


def _queue_pending_zap(payment_hash, item):
    def mutate(cfg):
        current = cfg.get("pending_zaps")
        if current is None:
            current = cfg["pending_zaps"] = {}
        if not isinstance(current, dict):
            raise ValueError("Invalid pending zap configuration")
        # Do not reset delivery progress if the invoice key is encountered again.
        if payment_hash in current:
            return False
        if sum(not _zap_is_terminal(entry) for entry in current.values()) >= _ZAP_MAX_PENDING:
            raise ValueError("Zap receipt queue full")
        current[payment_hash] = item
        return True
    mutate_runtime_config(mutate)


def _merge_pending_zap_updates(updates: dict[str, dict[str, Any]], originals: dict[str, dict[str, Any]]) -> bool:
    """Commit worker progress only for the exact entry it processed."""
    if not updates:
        return False

    def mutate(cfg):
        current = cfg.get("pending_zaps")
        if current is None:
            return False
        if not isinstance(current, dict):
            raise ValueError("Invalid pending zap configuration")
        changed = False
        for payment_hash, update in updates.items():
            existing = current.get(payment_hash)
            if not isinstance(existing, dict) or existing != originals.get(payment_hash):
                continue  # Do not resurrect deleted entries or overwrite newer progress.
            if existing != update:
                current[payment_hash] = update
                changed = True
        return changed
    return mutate_runtime_config(mutate)

import base64


def _payment_failure_detail(reason: str, amount_sat: int | None = None,
                            channels: list[dict] | None = None) -> dict | None:
    """Only explicit LND evidence or an insufficient active-balance upper bound.

    Local balances are an upper bound, not a promise of routable liquidity:
    reserves, pending HTLCs, fees and the remote route can reduce capacity.
    """
    normalized = str(reason).strip().lower().replace("_", " ")
    if normalized in {"3", "failure reason incorrect payment details"} or "incorrect payment details" in normalized:
        return {"code": "incorrect_details", "liquidity": False}
    insufficient = "insufficient balance" in normalized or normalized == "5"
    no_route = "no route" in normalized or "unable to find a path" in normalized or normalized == "2"
    if insufficient:
        return {"code": "local_liquidity", "liquidity": True}
    if no_route:
        if amount_sat and channels is not None:
            upper_bound = sum(int(channel["outgoing_sat"]) for channel in channels)
            if upper_bound < amount_sat:
                return {"code": "no_route_local_liquidity", "liquidity": True}
        return {"code": "no_route", "liquidity": True}
    if "timeout" in normalized or "time out" in normalized or normalized == "1":
        return {"code": "timeout", "liquidity": False}
    return None


@_guard_lnd
async def _active_channel_liquidity(*, include_peer_aliases: bool = False, include_inactive: bool = False) -> list[dict]:
    headers = {"Grpc-Metadata-macaroon": _read_macaroon_hex(LND_MACAROON_PATH)}
    verify = False if LND_REST_INSECURE else LND_TLS_CERT_PATH
    async with httpx.AsyncClient(timeout=10, verify=verify) as client:
        response = await client.get(f"{LND_REST_URL}/v1/channels", headers=headers,
                                    params={"active_only": "false" if include_inactive else "true", **({"peer_alias_lookup": "true"} if include_peer_aliases else {})})
        response.raise_for_status()
        payload = response.json()
    if not isinstance(payload.get("channels"), list):
        raise ValueError("Missing channel data")
    result = []
    for channel in payload["channels"]:
        if not isinstance(channel.get("active"), bool):
            raise ValueError("Missing channel state")
        if not include_inactive and not channel["active"]:
            continue
        # Missing/malformed balances must never become a zero-balance diagnosis.
        outgoing = int(channel["local_balance"])
        incoming = int(channel["remote_balance"])
        if min(outgoing, incoming) < 0:
            raise ValueError("Invalid channel balance")
        result.append({"channel_id": str(channel["chan_id"]),
                       "outgoing_sat": outgoing, "incoming_sat": incoming})
        if include_inactive:
            result[-1]["active"] = channel["active"]
        if include_peer_aliases:
            try:
                capacity = int(str(channel.get("capacity")))
            except ValueError:
                capacity = 0
            result[-1].update(
                peer_alias=channel.get("peer_alias"),
                remote_pubkey=channel.get("remote_pubkey"),
                capacity_sat=capacity if capacity > 0 else None,
            )
    return result


async def _explain_payment_failure(reason: str, amount_sat: int | None = None) -> dict | None:
    detail = _payment_failure_detail(reason)
    if not detail or detail["code"] != "no_route" or not amount_sat:
        return detail
    try:
        channels = await _active_channel_liquidity()
    except Exception:
        channels = None
    return _payment_failure_detail(reason, amount_sat, channels)


@app.get("/api/liquidity")
async def api_liquidity(request: StarletteRequest):
    require_pay_auth(request)
    if not _lnd_is_enabled():
        raise HTTPException(status_code=409, detail={"code": "lnd_disabled"})
    try:
        snapshot = await _active_channel_liquidity(include_peer_aliases=True, include_inactive=True)
    except Exception as exc:
        # A pause/remove can win the operation gate after the initial check.
        if not _lnd_is_enabled():
            raise HTTPException(status_code=409, detail={"code": "lnd_disabled"}) from exc
        if isinstance(exc, HTTPException) and exc.status_code == 409:
            # App maintenance/identity conflicts are not a failed node probe.
            raise HTTPException(status_code=409, detail={"code": "lnd_busy"}) from exc
        raise HTTPException(status_code=503, detail={"code": "lnd_unavailable"}) from exc
    try:
        local_alias = (await _lnd_getinfo()).get("alias")
    except (HTTPException, httpx.HTTPError, OSError, ValueError):
        local_alias = None
    return JSONResponse({"channels": [row for row in snapshot if row['active']],
                         "inactive_channels": [row for row in snapshot if not row['active']],
                         "local_alias": local_alias}, headers=_no_store_headers())


async def _lookup_invoice(payment_hash, backend_id='lnd-default'):
    instance = lightning_backends.bound(load_config(), backend_id)
    if instance:
        backend = _phoenix_backend(instance)
        client, _ = await lightning_backends.checked_client(instance)
        normalized_hash = _normalize_payment_hash(payment_hash)
        raw = await client.get_incoming(normalized_hash)
        if raw.get('paymentHash') != normalized_hash:
            raise HTTPException(502, 'Phoenixd returned a different invoice')
        if raw.get('isPaid'):
            try:
                valid = hashlib.sha256(bytes.fromhex(raw.get('preimage') or '')).hexdigest() == normalized_hash
            except (ValueError, TypeError):
                valid = False
            if not valid:
                raise HTTPException(502, 'Phoenixd returned an invalid settlement preimage')
        backend.store(lightning_backends.history_item(raw, 'incoming', backend_id))
        return {**raw, 'settled': raw.get('isPaid') is True,
                'state': 'SETTLED' if raw.get('isPaid') else 'OPEN',
                'r_preimage': raw.get('preimage') or '',
                'payment_request': raw.get('invoice', ''),
                'settle_date': int(raw.get('completedAt') or 0) // 1000}
    return await _lookup_lnd_invoice(payment_hash)


@_guard_lnd
async def _lookup_lnd_invoice(payment_hash):
    return await _lookup_lnd_invoice_unlocked(payment_hash)


async def _lookup_lnd_invoice_unlocked(payment_hash):
    macaroon_hex = _read_macaroon_hex(LND_MACAROON_PATH)
    headers = {"Grpc-Metadata-macaroon": macaroon_hex}
    payment_hash_hex = _normalize_payment_hash(payment_hash)
    verify = False if LND_REST_INSECURE else LND_TLS_CERT_PATH

    async with httpx.AsyncClient(timeout=10, verify=verify) as client:
        r = await client.get(
            f"{LND_REST_URL}/v1/invoice/{payment_hash_hex}",
            headers=headers
        )
        r.raise_for_status()
        return r.json()

@_guard_lnd
async def _list_invoices(*, index_offset=None):
    macaroon_hex = _read_macaroon_hex(LND_MACAROON_PATH)
    headers = {"Grpc-Metadata-macaroon": macaroon_hex}

    async with httpx.AsyncClient(
        timeout=LND_REST_TIMEOUT,
        verify=_lnd_rest_verify_setting(),
    ) as client:
        r = await client.get(
            f"{LND_REST_URL}/v1/invoices",
            headers=headers,
            params={
                "reversed": index_offset is None,
                "num_max_invoices": 100,
                **({"index_offset": index_offset} if index_offset is not None else {}),
            },
        )
    r.raise_for_status()
    data = r.json()
    return data if isinstance(data, dict) else {}

@_guard_lnd
async def _list_payments(*, index_offset=None) -> dict[str, Any]:
    return await _request_lnd_payments(include_incomplete=True, index_offset=index_offset)


async def _request_lnd_payments(*, include_incomplete=False, index_offset=None) -> dict[str, Any]:
    _require_lnd_enabled()
    macaroon_hex = _read_macaroon_hex(LND_MACAROON_PATH)

    headers = {
        "Grpc-Metadata-macaroon": macaroon_hex,
    }

    verify = False if LND_REST_INSECURE else LND_TLS_CERT_PATH

    async with httpx.AsyncClient(
        timeout=LND_REST_TIMEOUT,
        verify=verify,
    ) as client:

        response = await client.get(
            f"{LND_REST_URL}/v1/payments",
            headers=headers,
            params={
                "max_payments": 200,
                "reversed": index_offset is None,
                **({"include_incomplete": True} if include_incomplete else {}),
                **({"index_offset": index_offset} if index_offset is not None else {}),
            },
        )

    try:
        data = response.json()
    except Exception:
        raise HTTPException(
            status_code=502,
            detail="LND payments returned invalid JSON",
        )

    if response.status_code >= 400:
        raise HTTPException(
            status_code=502,
            detail=f"LND payments error: {data}",
        )

    return data

def _invoice_to_tx_history(
    inv: dict,
    payer_notes: dict[str, str] | None = None,
):
    memo = inv.get("memo") or ""
    payment_hash = _normalize_payment_hash(inv.get("r_hash"))
    payer_note = (payer_notes or {}).get(payment_hash)

    tx_type = "invoice"
    method = "bolt11"
    counterparty = ""
    state = str(inv.get("state") or "").upper()
    settled = bool(inv.get("settled")) or state == "SETTLED"

    if inv.get("is_keysend"):
        method = "keysend"
        tx_type = "payment"

        for htlc in inv.get("htlcs", []):
            records = htlc.get("custom_records") or {}

            sender = records.get(KEYSEND_PUBKEY_RECORD)
            if sender:
                counterparty = sender

            msg = records.get(KEYSEND_MESSAGE_RECORD)
            if msg:
                try:
                    memo = base64.b64decode(msg).decode("utf-8")
                except Exception:
                    try:
                        memo = bytes.fromhex(msg).decode("utf-8")
                    except Exception:
                        memo = msg
                break

    memo_lower = memo.lower()

    if payer_note is not None:
        tx_type = "offer"
        method = "bolt12"

    elif memo_lower.startswith("bolt12 offer"):
        tx_type = "offer"
        method = "bolt12"

    elif memo.startswith("BOLT12 Pay"):
        tx_type = "payment"
        method = "bolt12"

    elif memo.startswith("Nostr zap"):
        tx_type = "zap"
        method = "zap"

    elif memo.startswith("BOLT11 alias fallback:"):
        method = "bolt11_alias_fallback"
        counterparty = memo.split(":", 1)[1].split(" · ", 1)[0].strip()

    elif memo.startswith("OCEAN"):
        tx_type = "mining"
        method = "mining"
        counterparty = "OCEAN"

    elif memo.startswith("Coffee"):
        tx_type = "donation"
        method = "bolt11"

    amount_sat = int(inv.get("value") or 0)
    if settled:
        # Native paid amount is authoritative, also for amountless and MPP.
        if inv.get("amt_paid_msat") is not None:
            amount_sat = int(inv["amt_paid_msat"]) // 1000
        elif inv.get("amt_paid_sat") is not None:
            amount_sat = int(inv["amt_paid_sat"])
        elif inv.get("amt_paid") is not None:  # deprecated millisatoshi field
            amount_sat = int(inv["amt_paid"]) // 1000
    return {
        "payment_hash": payment_hash,
        "direction": "incoming",
        "type": tx_type,
        "method": method,
        "counterparty": counterparty,
        "amount_sat": amount_sat,
        "fee_sat": None,
        "status": "settled" if settled else ("failed" if state == "CANCELED" else "pending"),
        "memo": memo,
        "payer_note": payer_note,
        "identifier": memo,
        "created_at": inv.get("creation_date"),
        "settled_at": inv.get("settle_date") if settled else None,
        "raw_json": inv,
    }

async def _payment_to_tx_history(payment: dict, existing: dict | None = None):
    payment_request = str(payment.get("payment_request") or "")
    memo = ""
    method = "bolt11" if payment_request else "unknown"
    tx_type = "payment"
    counterparty = ""

    status_raw = _lnd_payment_status(payment)

    if status_raw == "SUCCEEDED":
        status = "settled"
    elif status_raw == "FAILED":
        status = "failed"
    else:
        status = "pending"

    # Final destination and custom records are normally on the final hop
    # of the successful HTLC attempt.
    for htlc in payment.get("htlcs") or []:
        if str(htlc.get("status") or "").upper() != "SUCCEEDED":
            continue

        route = htlc.get("route") or {}
        hops = route.get("hops") or []

        if not hops:
            continue

        final_hop = hops[-1]
        counterparty = str(final_hop.get("pub_key") or "")
        records = final_hop.get("custom_records") or {}

        keysend_message = records.get(KEYSEND_MESSAGE_RECORD)

        # No payment_request + Keysend TLV/preimage record = outgoing Keysend.
        if not payment_request and (
            keysend_message or records.get("5482373484")
        ):
            method = "keysend"

            if keysend_message:
                try:
                    memo = base64.b64decode(keysend_message).decode("utf-8")
                except Exception:
                    try:
                        memo = bytes.fromhex(keysend_message).decode("utf-8")
                    except Exception:
                        memo = str(keysend_message)

        break

    # Normal outgoing BOLT11/LNURL/Lightning Address payment.
    if existing:
        if existing.get("memo"):
            memo = existing["memo"]

        if existing.get("counterparty"):
            counterparty = existing["counterparty"]

        existing_method = existing.get("method")
        if existing_method and not (
            existing_method == "bolt11" and method == "unknown"
            and existing["type"] == "payment" and not existing.get("identifier")
        ):
            method = existing_method
        tx_type = existing["type"]

    needs_decode = bool(payment_request and existing is None)

    if needs_decode:
        try:
            decoded = await _decode_bolt11_invoice(payment_request)

            if not memo:
                memo = str(decoded.get("description") or "").strip()

            if not counterparty:
                counterparty = str(decoded.get("destination") or "")

            if decoded.get("description_hash") and method == "bolt11":
                method = "lnurl"

        except Exception:
            pass

    creation_time_ns = int(payment.get("creation_time_ns") or 0)
    created_at = (
        str(creation_time_ns // 1_000_000_000)
        if creation_time_ns
        else str(payment.get("creation_date") or int(time.time()))
    )

    settled_at = created_at if status == "settled" else None

    return {
        "payment_hash": _normalize_payment_hash(
            payment.get("payment_hash") or payment.get("payment_hash_hex")
        ),
        "direction": "outgoing",
        "type": tx_type,
        "method": method,
        "counterparty": counterparty,
        "amount_sat": int(
            payment.get("value_sat")
            or payment.get("value")
            or 0
        ),
        "fee_sat": int(
            payment.get("fee_sat")
            or payment.get("fee")
            or 0
        ),
        "status": status,
        "memo": memo,
        "identifier": payment_request,
        "created_at": created_at,
        "settled_at": settled_at,
        "raw_json": payment,
    }


def _upsert_invoice_history(
    inv: dict[str, Any],
    payer_notes: dict[str, str] | None = None,
    *,
    notify: bool = True,
) -> bool:
    """Store one ordinary invoice while preserving app-side classification."""
    if amp_invoices.is_aggregate(inv):
        # Native AMP sets are handled exclusively by the invoice scanner.
        return False
    item = _invoice_to_tx_history(inv, payer_notes)
    payment_hash = item["payment_hash"]
    if item["status"] == "settled" and item["amount_sat"] == 0:
        # A zero nominal invoice is not proof of a zero-value payment.
        # Leave missing/inconsistent native evidence untouched for retry.
        paid_msat = inv.get("amt_paid_msat", inv.get("amt_paid"))
        if paid_msat is None or int(paid_msat) <= 0:
            return False

    existing = None
    with _db_conn() as conn:
        floor = amp_incoming.privacy_floor(conn)
        stamp = _history_timestamp_seconds(item.get("settled_at") or item.get("created_at"))
        if floor >= 0 and (stamp is None or stamp <= floor):
            return False
        row = conn.execute(
            "SELECT * FROM tx_history WHERE payment_hash = ? AND backend_id = 'lnd-default' AND direction = 'incoming'",
            (payment_hash,),
        ).fetchone()
        if row:
            existing = dict(row)
            if existing.get("raw_json"):
                try:
                    existing["raw_json"] = json.loads(existing["raw_json"])
                except Exception:
                    existing["raw_json"] = {}

    if existing:
        if existing.get("status") == "settled" and item["status"] != "settled":
            return False
        if (existing.get("status") == "settled" and existing.get("amount_sat") == 0
                and item["amount_sat"] > 0):
            # Repair only a uniquely identified invoice with actual native
            # paid-amount evidence, never the nominal value alone.
            if (not re.fullmatch(r"[0-9a-f]{64}", payment_hash)
                    or not any(inv.get(field) is not None for field in
                               ("amt_paid_msat", "amt_paid_sat", "amt_paid"))):
                return False
        if item.get("payer_note") is None:
            item["payer_note"] = existing.get("payer_note")
            if item["payer_note"] is not None and not inv.get("is_keysend"):
                item["method"] = "bolt12"
                item["type"] = "offer"

        if item.get("method") == "bolt11" and existing.get("method") in {
            "lnurl",
            "lightning_address",
            "bolt11_alias_fallback",
            "zap",
            "nwc",
        }:
            item["method"] = existing.get("method")
            item["counterparty"] = existing.get("counterparty") or ""
            item["identifier"] = existing.get("identifier") or item["identifier"]
            item["origin"] = existing.get("origin") or "web"

        comparable = {
            "direction": item["direction"],
            "type": item["type"],
            "method": item.get("method"),
            "counterparty": item.get("counterparty", ""),
            "amount_sat": item["amount_sat"],
            "fee_sat": item["fee_sat"],
            "status": item["status"],
            "memo": item["memo"],
            "payer_note": item.get("payer_note"),
            "identifier": item["identifier"],
            "created_at": item["created_at"],
            "settled_at": item["settled_at"],
            "raw_json": item["raw_json"],
        }
        existing_comparable = {
            "direction": existing.get("direction"),
            "type": existing.get("type"),
            "method": existing.get("method"),
            "counterparty": existing.get("counterparty") or "",
            "amount_sat": existing.get("amount_sat"),
            "fee_sat": existing.get("fee_sat"),
            "status": existing.get("status"),
            "memo": existing.get("memo"),
            "payer_note": existing.get("payer_note"),
            "identifier": existing.get("identifier"),
            "created_at": existing.get("created_at"),
            "settled_at": existing.get("settled_at"),
            "raw_json": existing.get("raw_json") or {},
        }
        if json.dumps(comparable, sort_keys=True, default=str) == json.dumps(
            existing_comparable,
            sort_keys=True,
            default=str,
        ):
            return False

    _log_tx(
        payment_hash=item["payment_hash"],
        direction=item["direction"],
        tx_type=item["type"],
        amount_sat=item["amount_sat"],
        fee_sat=item["fee_sat"],
        status=item["status"],
        memo=item["memo"],
        payer_note=item.get("payer_note"),
        identifier=item["identifier"],
        created_at=item["created_at"],
        settled_at=item["settled_at"],
        raw_json=item["raw_json"],
        method=item.get("method", "unknown"),
        counterparty=item.get("counterparty", ""),
        origin=item.get("origin", "web"),
    )
    became_settled = (
        item.get("direction") == "incoming"
        and item.get("status") == "settled"
        and (not existing or existing.get("status") != "settled")
    )
    if notify and item.get("direction") == "incoming" and item.get("status") == "settled":
        try:
            if companion_push.queue_settled_payment(
                DB_PATH,
                item,
                allow_create=became_settled,
            ):
                COMPANION_PUSH_WAKE_EVENT.set()
        except Exception as exc:
            print(
                f"[Companion push] queue failed: {type(exc).__name__}",
                flush=True,
            )
    return True


async def _lnd_history_pages(fetch, key):
    """Keep the live window fresh and import at most one older page per sync."""
    cursors = getattr(app.state, "lnd_history_offsets", None)
    if cursors is None:
        cursors = app.state.lnd_history_offsets = {}
    recent = await fetch()
    yield recent.get(key, []), True
    first = int(recent.get("first_index_offset") or 0)
    last = int(recent.get("last_index_offset") or 0)
    if not first or last < first:
        return
    cursor = cursors.get(key, 0)
    if cursor + 1 >= first:
        cursors[key] = last
        return

    older = await fetch(index_offset=cursor)
    index_name = "add_index" if key == "invoices" else "payment_index"
    yield [item for item in older.get(key, [])
           if int(item.get(index_name) or 0) < first], False
    end = int(older.get("last_index_offset") or 0)
    if end >= first - 1 or not older.get(key):
        cursors[key] = last
    elif end > cursor:
        cursors[key] = end


async def _sync_lnd_invoice_history(items, *, notify, scan=None):
    ordinary = [item for item in items if not amp_invoices.is_aggregate(item)]
    payer_notes = await asyncio.to_thread(
        _get_incoming_bolt12_payer_notes,
        [_normalize_payment_hash(invoice.get("r_hash")) for invoice in ordinary if isinstance(invoice, dict)],
    )
    count = sum(_upsert_invoice_history(item, payer_notes, notify=notify) for item in ordinary)
    incomplete = False
    for invoice in items:
        if not amp_invoices.is_aggregate(invoice):
            continue
        if scan is None:
            raise ValueError("Missing verified LND settlement identity")
        try:
            with _db_conn() as conn:
                conn.execute("BEGIN IMMEDIATE")
                added, queued = amp_incoming.store_parent(
                    conn, invoice, _normalize_payment_hash(invoice.get("r_hash")), scan)
        except (ValueError, sqlite3.Error):
            # Do not advance the historical cursor on incomplete evidence,
            # but still record independent valid parents in this page.
            incomplete = True
            continue
        count += added
        if queued:
            COMPANION_PUSH_WAKE_EVENT.set()
    if incomplete:
        raise ValueError("Incomplete native AMP settlement synchronization")
    return count


async def _sync_lnd_invoices():
    """Recent window plus one durable rotating historical page each poll.

    An old invoice can receive new AMP sets after its original add index.
    A full rotation is therefore repeated, rather than a one-time backfill.
    """
    info = await _lnd_getinfo()
    with _db_conn() as conn:
        scan = amp_incoming.scan_state(conn, _lnd_node_id(info), _lnd_network(info))
    recent = await _list_invoices()
    items = recent.get("invoices", [])
    if not items:
        return 0
    count = await _sync_lnd_invoice_history(items, notify=True, scan=scan)
    first = int(recent.get("first_index_offset") or 0)
    if not first:
        return count
    cursor = scan["cursor"]
    if cursor + 1 >= first:
        next_cursor = 0
    else:
        older = await _list_invoices(index_offset=cursor)
        older_items = [item for item in older.get("invoices", []) if int(item.get("add_index") or 0) < first]
        count += await _sync_lnd_invoice_history(older_items, notify=False, scan=scan)
        end = int(older.get("last_index_offset") or 0)
        if not older_items or end >= first - 1:
            next_cursor = 0
        elif end > cursor:
            next_cursor = end
        else:
            raise ValueError("LND invoice pagination did not advance")
    # Advance only after both windows were durably processed.
    with _db_conn() as conn:
        amp_incoming.advance(conn, scan, next_cursor)
    return count


async def _sync_lnd_payment_history(items):
    count = 0
    journal = amp_payments.Journal(_db_conn)
    amp_info = None
    for payment in items:
        payment_hash = _normalize_payment_hash(
            payment.get("payment_hash") or payment.get("payment_hash_hex") or ""
        )

        owned_amp = journal.by_history(payment_hash) if re.fullmatch(r"[0-9a-f]{64}", payment_hash) else None
        if owned_amp:
            if owned_amp["state"] in amp_payments.PENDING:
                try:
                    if amp_info is None:
                        amp_info = await _lnd_getinfo()
                    code = await _check_pending_amp_payment(payment_hash, amp_info, payment)
                    count += code in ("lnd_reconcile_settled", "lnd_reconcile_failed")
                except (HTTPException, httpx.HTTPError, ValueError, OSError):
                    pass
            # Never replace the journal's canonical projection via generic import.
            continue
        existing = None

        with _db_conn() as conn:
            row = conn.execute(
                "SELECT * FROM tx_history WHERE payment_hash = ? AND backend_id = 'lnd-default' AND direction = 'outgoing'",
                (payment_hash,),
            ).fetchone()

            if row:
                existing = dict(row)

        # A history scan is a snapshot and may overlap a send or an explicit
        # retry of a failed hash. Only the fenced status check resolves local
        # submissions. For older app-created rows the pending payload was {}.
        if existing and existing["status"] == "pending":
            raw = json.loads(existing.get("raw_json") or "{}")
            if not raw or raw.get("lnd_submission"):
                continue
        item = await _payment_to_tx_history(payment, existing)

        if existing:
            if existing.get("status") == "settled" and item["status"] != "settled":
                continue
            if existing.get("method") in {
                "lnurl",
                "lightning_address",
                "bolt12",
                "zap",
                "nwc",
                "keysend",
            }:
                item["method"] = existing.get("method")
                item["counterparty"] = existing.get("counterparty") or ""

            if existing.get("memo"):
                item["memo"] = existing.get("memo")

            if existing.get("identifier"):
                item["identifier"] = existing.get("identifier")

            item["origin"] = existing.get("origin") or item.get("origin") or "web"

        if existing:
            existing_raw = existing.get("raw_json") or {}

            if isinstance(existing_raw, str):
                try:
                    existing_raw = json.loads(existing_raw)
                except Exception:
                    existing_raw = {}

            comparable = {
                "direction": item["direction"],
                "type": item["type"],
                "method": item.get("method"),
                "counterparty": item.get("counterparty") or "",
                "origin": item.get("origin") or "web",
                "amount_sat": item["amount_sat"],
                "fee_sat": item["fee_sat"],
                "status": item["status"],
                "memo": item["memo"],
                "identifier": item["identifier"],
                "created_at": item["created_at"],
                "settled_at": item["settled_at"],
                "raw_json": item["raw_json"],
            }

            existing_comparable = {
                "direction": existing.get("direction"),
                "type": existing.get("type"),
                "method": existing.get("method"),
                "counterparty": existing.get("counterparty") or "",
                "origin": existing.get("origin") or "web",
                "amount_sat": existing.get("amount_sat"),
                "fee_sat": existing.get("fee_sat"),
                "status": existing.get("status"),
                "memo": existing.get("memo"),
                "identifier": existing.get("identifier"),
                "created_at": existing.get("created_at"),
                "settled_at": existing.get("settled_at"),
                "raw_json": existing_raw,
            }

            if json.dumps(
                comparable,
                sort_keys=True,
                default=str,
            ) == json.dumps(
                existing_comparable,
                sort_keys=True,
                default=str,
            ):
                continue

        _log_tx(
            payment_hash=item["payment_hash"],
            direction=item["direction"],
            tx_type=item["type"],
            amount_sat=item["amount_sat"],
            fee_sat=item["fee_sat"],
            status=item["status"],
            memo=item["memo"],
            identifier=item["identifier"],
            created_at=item["created_at"],
            settled_at=item["settled_at"],
            raw_json=item["raw_json"],
            method=item.get("method", "unknown"),
            counterparty=item.get("counterparty", ""),
            origin=item.get("origin", "web"),
            lnd_sync=True,
        )

        count += 1

    return count


@_guard_lnd
async def _sync_lnd_tx_history_once():
    count = 0
    incoming_error = None
    try:
        count = await _sync_lnd_invoices()
    except (ValueError, sqlite3.Error) as exc:
        # A malformed incoming set or failed write must not prevent the
        # existing outgoing reconciliation from running.
        incoming_error = exc
    async for items, _ in _lnd_history_pages(_list_payments, "payments"):
        count += await _sync_lnd_payment_history(items)
    if incoming_error is not None:
        raise incoming_error
    return count


async def _sync_tx_history_once():
    count = 0
    failures = []
    if _lnd_is_enabled():
        try:
            count += await _sync_lnd_tx_history_once()
            app.state.lnd_history_sync_completed = time.monotonic()
        except Exception:
            failures.append("LND")
    instance = lightning_backends.connected_phoenixd(load_config())
    if instance:
        try:
            count += await _phoenix_backend(instance).sync()
        except Exception:
            failures.append("Phoenixd")
    if failures:
        raise HTTPException(502, "History sync unavailable: " + ", ".join(failures))
    return count


async def sync_lnd_tx_history():
    """Pinned legacy NWC synchronization must not depend on Phoenixd availability."""
    async with TX_HISTORY_SYNC_LOCK:
        _require_lnd_enabled()
        last = getattr(app.state, "lnd_history_sync_completed", 0)
        if last and time.monotonic() - last < TX_HISTORY_SYNC_MIN_INTERVAL:
            return 0
        count = await _sync_lnd_tx_history_once()
        app.state.lnd_history_sync_completed = time.monotonic()
        return count


async def sync_tx_history(*, force: bool = False):
    """Coalesce expensive LND history scans across background, UI, and NWC."""
    global TX_HISTORY_LAST_COMPLETED_MONOTONIC

    async with TX_HISTORY_SYNC_LOCK:
        elapsed = time.monotonic() - TX_HISTORY_LAST_COMPLETED_MONOTONIC
        if (
            not force
            and TX_HISTORY_LAST_COMPLETED_MONOTONIC > 0
            and elapsed < TX_HISTORY_SYNC_MIN_INTERVAL
        ):
            return 0

        count = await _sync_tx_history_once()
        TX_HISTORY_LAST_COMPLETED_MONOTONIC = time.monotonic()
        return count


async def _tx_history_sync_loop():
    retry_delay = TX_HISTORY_SYNC_INTERVAL
    while True:
        try:
            await sync_tx_history()
            retry_delay = TX_HISTORY_SYNC_INTERVAL
        except Exception as exc:
            retry_delay = min(
                max(TX_HISTORY_SYNC_INTERVAL, retry_delay * 2),
                TX_HISTORY_SYNC_MAX_BACKOFF,
            )
            detail = str(exc) or type(exc).__name__
            print(
                f"tx history sync error: {detail}; retry_in={retry_delay:.1f}s",
                flush=True,
            )

        try:
            async with asyncio.timeout(10):
                await reconcile_nwc_budgets()
        except (OSError, sqlite3.Error, ValueError, TimeoutError):
            print("[NWC] Budget reconciliation deferred; reservations retained", flush=True)
        await asyncio.sleep(retry_delay)


def _notification_relays_for_pending_zap(item: dict[str, Any]) -> list[str]:
    alias = str(item.get("identity_alias") or "").strip().lower()
    if not alias:
        identifier = str(item.get("identifier") or "").strip().lower()
        alias = identifier.split("@", 1)[0]

    if alias:
        identity = _get_nostr_identity_for_name(alias)
        identity_relays = _normalize_relays(identity.get("relays") or [])
        if identity_relays:
            return identity_relays

    return _normalize_relays(_effective_default_nostr_relays())


def _build_zap_receipt_event(
    item: dict[str, Any],
    settled_invoice: dict[str, Any],
) -> dict[str, Any]:
    existing = item.get("receipt_event")
    if isinstance(existing, dict) and existing.get("id") and existing.get("sig"):
        return existing

    zap_request = item.get("zap_request_event") or {}
    zap_request_raw = str(item.get("zap_request_raw") or "")
    if not zap_request_raw:
        zap_request_raw = json.dumps(
            zap_request,
            separators=(",", ":"),
            ensure_ascii=False,
        )
    tags = [
        ["p", item["recipient_pubkey_hex"]],
        ["bolt11", item["payment_request"]],
        ["description", zap_request_raw],
    ]

    payer_pubkey = item.get("payer_pubkey_hex")
    if payer_pubkey:
        tags.append(["P", payer_pubkey])

    for tag in zap_request.get("tags", []):
        if isinstance(tag, list) and len(tag) >= 2 and tag[0] in {"e", "a", "k"}:
            tags.append(tag)

    if item.get("amount_msat"):
        tags.append(["amount", str(item["amount_msat"])])

    preimage = (
        settled_invoice.get("r_preimage")
        or settled_invoice.get("payment_preimage")
        or ""
    )
    if preimage:
        tags.append(["preimage", _normalize_payment_hash(preimage)])

    try:
        paid_at = int(settled_invoice.get("settle_date") or 0)
    except (TypeError, ValueError):
        paid_at = 0

    signed = _sign_nostr_event(
        {
            "kind": 9735,
            # An open invoice can predate settlement by hours. The worker's
            # first observation is the fallback when the backend has no date.
            "created_at": paid_at if paid_at > 0 else int(item.get("settlement_detected_at") or time.time()),
            "tags": tags,
            "content": "",
        }
    )
    if item.get("expected_receipt_signer") and item["expected_receipt_signer"] != signed["pubkey"]:
        raise ValueError("The original Zap receipt signer is unavailable")
    return signed


def _verified_local_zap_receipt(item, invoice, event):
    """Bind the opt-in receipt to the invoice and its confirmed backend settlement."""
    from bolt11 import decode
    from backend.bolt11_signatures import verify_invoice_signature

    try:
        raw = item["zap_request_raw"]
        amount = item["amount_msat"]
        req = _parse_zap_request(raw, item["recipient_pubkey_hex"], amount)
        if req != item["zap_request_event"] or req["pubkey"] != item["payer_pubkey_hex"]:
            return False
        if any(tag and tag[0] in {"anon", "-"} for tag in req["tags"]):
            return False
        if invoice.get("settled") is not True or invoice.get("state") != "SETTLED":
            return False
        request = item["payment_request"]
        if invoice.get("payment_request") != request:
            return False
        payment = decode(request)
        payment_hash = _normalize_payment_hash(item["payment_hash"])
        backend_hash = _normalize_payment_hash(invoice.get("paymentHash") or invoice.get("r_hash"))
        preimage = bytes.fromhex(_normalize_payment_hash(invoice.get("r_preimage")))
        if (len(preimage) != 32 or payment.payment_hash != payment_hash or backend_hash != payment_hash
                or hashlib.sha256(preimage).hexdigest() != payment_hash
                or payment.description_hash != hashlib.sha256(raw.encode("utf-8")).hexdigest()
                or payment.amount_msat != amount):
            return False
        verify_invoice_signature(payment)
        received_msat = (int(invoice["amt_paid_msat"]) if item["backend_id"] == lightning_backends.LND_ID
                         else int(invoice["receivedSat"]) * 1000)
        tags = event["tags"]
        return (received_msat >= amount and event["kind"] == 9735
                and event["pubkey"] == item["local_receipt_signer"]
                and all(tag in tags for tag in (
                    ["p", item["recipient_pubkey_hex"]], ["P", item["payer_pubkey_hex"]],
                    ["bolt11", request], ["description", raw], ["amount", str(amount)],
                    ["preimage", preimage.hex()],
                )))
    except Exception:
        # A failed local integrity check never prevents the existing external delivery.
        return False


def _own_zap_receipt_view():
    """Bounded volatile projection of the existing durable Zap queue."""
    try:
        cfg = load_config()
        if cfg.get(RELAY_OWN_RECEIPTS_KEY) is not True or str(cfg.get("payment_mode")).strip().lower() == "privacy":
            return None
        jobs = cfg.get("pending_zaps") or {}
        if not isinstance(jobs, dict):
            return None
        cutoff = int(time.time()) - _ZAP_TERMINAL_RETENTION_SECONDS
        events = {
            event["id"]: event
            for item in jobs.values()
            if isinstance(item, dict) and item.get("local_receipt_verified") is True
            and isinstance((event := item.get("receipt_event")), dict)
            and isinstance(event.get("id"), str) and event.get("kind") == 9735
            and type(event.get("created_at")) is int and event["created_at"] >= cutoff
        }
        projection = []
        size = 0
        for event in sorted(events.values(), key=lambda event: (-event["created_at"], event["id"])):
            encoded = len(json.dumps(event, ensure_ascii=True, separators=(",", ":")))
            if encoded > 32 * 1024:
                continue
            if len(projection) >= 48 or size + encoded > 768 * 1024:
                break
            projection.append(event)
            size += encoded
        return projection
    except (OSError, ValueError, TypeError):
        return None


def _own_zap_notification_view():
    try:
        cfg = load_config()
        if zap_notifications.policy(cfg)["mode"] not in zap_notifications.LOCAL_MODES or zap_notifications.private_mode(cfg):
            return None
        signer, _ = _notification_identity(_notification_profile())
        return zap_notifications.projection(cfg, signer, NOSTR_NAME_MAP)
    except (OSError, ValueError, TypeError, RuntimeError):
        return None


def _zap_unsettled_poll_delay(item: dict[str, Any]) -> float:
    try:
        queue_age = max(0, int(time.time()) - int(item.get("created_at") or 0))
    except (TypeError, ValueError):
        queue_age = 0

    if queue_age < 60:
        return NOSTR_ZAP_POLL_INTERVAL
    if queue_age < 300:
        return max(NOSTR_ZAP_POLL_INTERVAL, 3.0)
    return max(NOSTR_ZAP_POLL_INTERVAL, 15.0)


def _zap_retry_delay(payment_hash: str, failure_count: int) -> float:
    exponent = max(0, min(int(failure_count) - 1, 16))
    delay = min(
        NOSTR_ZAP_RETRY_BASE_SECONDS * (2 ** exponent),
        NOSTR_ZAP_RETRY_MAX_SECONDS,
    )
    digest = hashlib.sha256(payment_hash.encode("utf-8")).digest()
    jitter = 0.9 + (digest[0] / 255.0) * 0.2
    return min(delay * jitter, NOSTR_ZAP_RETRY_MAX_SECONDS)


def _zap_item_age_seconds(item: dict[str, Any]) -> int:
    try:
        return max(0, int(time.time()) - int(item.get("created_at") or 0))
    except (TypeError, ValueError):
        return 0


def _zap_item_expired(item: dict[str, Any], invoice: dict[str, Any]) -> bool:
    try:
        created_at = int(item.get("created_at") or 0)
        expires_at = int(item.get("expires_at") or 0)
        if created_at <= 0:
            return False
        if expires_at <= 0:
            expires_at = created_at + NOSTR_ZAP_INVOICE_EXPIRY_SECONDS
        # Before explicit Zap expiry was passed through, both backends used
        # the ordinary invoice default (3600 seconds), regardless of the
        # local Zap polling configuration. Never use an earlier local cutoff.
        if not item.get("invoice_expiry_explicit"):
            expires_at = max(expires_at, created_at + 3600)
        if invoice.get("creation_date") and invoice.get("expiry"):
            expires_at = max(expires_at, int(invoice["creation_date"]) + int(invoice["expiry"]))
    except (TypeError, ValueError):
        return False
    return int(time.time()) > expires_at + NOSTR_ZAP_EXPIRY_GRACE_SECONDS


def _finish_pending_zap(
    payment_hash: str,
    item: dict[str, Any],
    reason: str,
) -> dict[str, Any]:
    finished = dict(item)
    finished["processing_finished"] = True
    finished["terminal_reason"] = reason
    finished["terminal_verified"] = True
    finished["finished_at"] = int(time.time())
    finished.pop("last_error", None)
    finished.pop("last_error_at", None)
    finished.pop("retry_count", None)
    NOSTR_ZAP_NEXT_ATTEMPT_MONOTONIC.pop(payment_hash, None)
    print(
        f"[Zap] stopped hash={payment_hash[-12:]} reason={reason}",
        flush=True,
    )
    return finished


def _schedule_zap_retry(
    payment_hash: str,
    item: dict[str, Any],
    *,
    error: str | None = None,
) -> float:
    failure_count = int(item.get("retry_count") or 0) + 1
    delay = _zap_retry_delay(payment_hash, failure_count)
    item["retry_count"] = failure_count
    item["last_attempt_at"] = int(time.time())
    if error:
        item["last_error"] = error
        item["last_error_at"] = int(time.time())
    NOSTR_ZAP_NEXT_ATTEMPT_MONOTONIC[payment_hash] = time.monotonic() + delay
    return delay


async def _process_pending_zap_item(
    payment_hash: str,
    item: dict[str, Any],
    *,
    checkpoint=None,
) -> dict[str, Any] | None:
    # Expiry alone cannot establish that an invoice was never paid. Recover
    # previously marked local-clock expiry or a paid but unfinished Zap.
    if item.get("processing_finished") and not _zap_is_terminal(item):
        item = dict(item)
        for field in ("processing_finished", "terminal_reason", "terminal_verified", "finished_at"):
            item.pop(field, None)
    try:
        backend_id = item.get('backend_id', lightning_backends.LND_ID)
        invoice_hash = item.get('payment_hash') or payment_hash
        inv = await _lookup_invoice(invoice_hash, backend_id) if backend_id != lightning_backends.LND_ID else await _lookup_invoice(invoice_hash)
    except httpx.HTTPStatusError as exc:
        status_code = getattr(exc.response, "status_code", 0)
        if (
            status_code == 404
            and backend_id == lightning_backends.LND_ID
            and not _zap_has_settlement_evidence(item)
            and _zap_item_age_seconds(item) >= NOSTR_ZAP_NOT_FOUND_GRACE_SECONDS
        ):
            return _finish_pending_zap(
                payment_hash,
                item,
                "invoice not found in LND",
            )
        raise

    invoice_state = str(inv.get("state") or "").strip().upper()
    if inv.get("settled") is not True:
        if _zap_has_settlement_evidence(item):
            # Conflicting or temporarily unavailable backend evidence: keep
            # the already-observed payment and its receipt job intact.
            raise ValueError("Zap settlement status changed")
        if invoice_state in {"CANCELED", "CANCELLED"}:
            return _finish_pending_zap(payment_hash, item, "invoice canceled unpaid")
        if (inv.get("settled") is False and invoice_state == "OPEN" and _zap_item_expired(item, inv)):
            return _finish_pending_zap(payment_hash, item, "invoice expired unpaid")
        return None

    item = dict(item)
    now = int(time.time())
    if not item.get("settlement_detected_at"):
        item["settlement_detected_at"] = now
        queued_at = int(item.get("created_at") or now)
        try:
            settled_at = int(inv.get("settle_date") or now)
        except (TypeError, ValueError):
            settled_at = now
        print(
            "[Zap] settlement detected "
            f"hash={payment_hash[-12:]} "
            f"queue_age_ms={max(0, now - queued_at) * 1000} "
            f"detection_lag_ms={max(0, now - settled_at) * 1000}",
            flush=True,
        )
        try:
            if backend_id == lightning_backends.LND_ID:
                _upsert_invoice_history(inv)
        except Exception as exc:
            print(
                f"[Zap] activity update failed hash={payment_hash[-12:]}: "
                f"{type(exc).__name__}: {exc}",
                flush=True,
            )
        nwc_history.remember_incoming_zap(_db_conn, item)

    if not item.get("receipt_published"):
        signed = _build_zap_receipt_event(item, inv)
        item["receipt_event"] = signed
        if item.get("local_receipt_signer") and not item.get("local_receipt_verified"):
            item["local_receipt_verified"] = _verified_local_zap_receipt(item, inv, signed)
            if item["local_receipt_verified"] and checkpoint is not None:
                # Persist the signed event before external I/O. A retry or
                # restart must reuse the exact same ID and signature.
                checkpoint(item)
        receipt_relays = _normalize_relays(
            item.get("relays") or NOSTR_DEFAULT_RELAYS
        )

        stored_results = item.get("receipt_relay_results")
        relay_results = dict(stored_results) if isinstance(stored_results, dict) else {}
        relays_to_publish = [
            relay
            for relay in receipt_relays
            if not bool((relay_results.get(relay) or {}).get("ok"))
        ]

        if relays_to_publish:
            # For legacy lists longer than the new ingress limit, give untried
            # relays precedence, then rotate failures in insertion order.
            attempts_order = {relay: index for index, relay in enumerate(relay_results)}
            relays_to_publish.sort(key=lambda relay: attempts_order.get(relay, -1))
            attempt_results = await _publish_nostr_event(relays_to_publish, signed)
            for result in attempt_results:
                if isinstance(result, dict) and result.get("relay") in relays_to_publish:
                    relay = str(result["relay"])
                    relay_results.pop(relay, None)
                    relay_results[relay] = result

        item["receipt_relay_results"] = relay_results
        item["result"] = [
            relay_results.get(
                relay,
                {"relay": relay, "ok": False, "error": "not attempted"},
            )
            for relay in receipt_relays
        ]
        accepted_count = sum(
            bool((relay_results.get(relay) or {}).get("ok"))
            for relay in receipt_relays
        )
        # A Nostr event is published once any requested relay has accepted it.
        # Requiring every relay to accept causes permanent retries when one
        # relay rejects the event (for example with a policy-level "blocked"
        # response), even though clients can already receive the receipt from
        # the relays that stored it.
        item["receipt_published"] = accepted_count > 0
        print(
            f"[Zap] receipt hash={payment_hash[-12:]} "
            f"accepted={accepted_count}"
            f"/{len(receipt_relays)}",
            flush=True,
        )

    if not item.get("notification_published") and not item.get("notification_skipped"):
        try:
            await _deliver_zap_notification(item, inv, checkpoint)
        except Exception as exc:
            item["notification_published"] = False
            item["dm_error"] = type(exc).__name__
            print(f"[Nostr notify] DM failed: {type(exc).__name__}", flush=True)

    item["published"] = bool(
        item.get("receipt_published") and (item.get("notification_published") or item.get("notification_skipped"))
    )
    if item["published"]:
        item["finished_at"] = int(time.time())
        item.pop("last_error", None)
        item.pop("last_error_at", None)
        item.pop("retry_count", None)
    return item


async def _deliver_zap_notification(item, invoice, checkpoint):
    cfg = load_config()
    current = zap_notifications.policy(cfg)
    local = zap_notifications.eligible_for_local(
        item, cfg, zap_notifications.recipient_map(cfg, NOSTR_NAME_MAP),
    )
    external = zap_notifications.external_allowed(item, current)
    if not local and not external:
        item["notification_skipped"] = True
        item["dm_error"] = "Notification delivery no longer authorized"
        return

    dm = item.get("dm_event")
    dirty = False
    recipient = item["recipient_pubkey_hex"]
    profile = _notification_profile()
    if not _notification_allowed(item, profile, cfg):
        item.update(notification_skipped=True, dm_error="Signer authorization changed", dm_prepare=False)
        return
    signer, key = _notification_identity(profile)
    if profile["mode"] != "legacy" and (not signer or
            (dm and not zap_notifications.event_matches(dm, recipient, signer))):
        item.update(notification_skipped=True, dm_error="Signer unavailable or changed", dm_prepare=False)
        return
    if not dm and profile["mode"] == "remote":
        if item.get("dm_sign_pending") or item.get("dm_attempts",0) >= 5:
            item.update(notification_skipped=True, dm_error="Remote signing unconfirmed", dm_prepare=False)
            return
        if not zap_notifications.verified_settlement(item, invoice):
            raise ValueError("Unverified notification")
        item.pop("dm_error", None)
        item["dm_prepare"] = True
        return
    if not dm:
        if not key:
            raise ValueError("Notification signer unavailable")
        encrypted = _nip04_encrypt(key, recipient, _build_zap_dm_message(item))
        dm = item["dm_event"] = _sign_nostr_event_with_privkey(_build_dm_event(recipient, encrypted), key)
        dirty = True

    if local and not item.get("dm_local_staged"):
        if zap_notifications.event_matches(dm, recipient, signer) and zap_notifications.verified_settlement(item, invoice):
            item["dm_local_staged"] = True
            dirty = True
        elif not external:
            raise ValueError("Local notification authorization failed")
        else:
            local = False
    if dirty and checkpoint is not None:
        checkpoint(item)

    if external and not item.get("dm_external_delivered"):
        relays = _notification_relays_for_pending_zap(item)
        if relays:
            offset = int(item.get("retry_count") or 0) % len(relays)
            relays = relays[offset:] + relays[:offset]
        results = item["dm_result"] = await _publish_nostr_event(relays, dm)
        item["dm_external_delivered"] = any(isinstance(entry, dict) and entry.get("ok") is True
                                             for entry in results)
    item["notification_published"] = bool(
        (not local or item.get("dm_local_staged")) and (not external or item.get("dm_external_delivered"))
        and (local or external)
    )
    if item["notification_published"]:
        item.pop("dm_error", None)
    else:
        item["dm_error"] = "No saved Identity relay accepted the notification DM"
    print(f"[Zap] notification staged or published={item['notification_published']}", flush=True)


async def _process_pending_zaps_once():
    remote_ready = set()
    pending = _maintain_pending_zaps(_get_pending_zaps())
    for payment_hash in list(NOSTR_ZAP_NEXT_ATTEMPT_MONOTONIC):
        if payment_hash not in pending or _zap_is_terminal(pending[payment_hash]):
            NOSTR_ZAP_NEXT_ATTEMPT_MONOTONIC.pop(payment_hash, None)
    originals: dict[str, dict[str, Any]] = {}
    updates: dict[str, dict[str, Any]] = {}
    now_monotonic = time.monotonic()
    deadline = now_monotonic + _ZAP_WORKER_PASS_SECONDS
    processed = 0
    # Oldest due jobs first: a long outage / legacy queue must not let
    # repeatedly failing early entries starve newly queued receipts.
    ordered = sorted(pending.items(), key=lambda entry: NOSTR_ZAP_NEXT_ATTEMPT_MONOTONIC.get(entry[0], 0))
    for payment_hash, original_item in ordered:
        if processed >= _ZAP_WORKER_MAX_ITEMS or time.monotonic() >= deadline:
            break
        if payment_hash in _notification_jobs or not isinstance(original_item, dict) or _zap_is_terminal(original_item):
            continue
        if (original_item.get('backend_id', lightning_backends.LND_ID) == lightning_backends.LND_ID
                and not lightning_backends.lnd_enabled(load_config())):
            continue
        if (
            NOSTR_ZAP_NEXT_ATTEMPT_MONOTONIC.get(payment_hash, 0)
            > now_monotonic
        ):
            continue

        processed += 1
        originals[payment_hash] = copy.deepcopy(original_item)
        try:
            def checkpoint(item):
                if not _merge_pending_zap_updates({payment_hash: item}, originals):
                    raise ValueError("Zap receipt checkpoint no longer matches the queued invoice")
                originals[payment_hash] = copy.deepcopy(item)

            item = await _process_pending_zap_item(payment_hash, original_item, checkpoint=checkpoint)
            if item is None:
                NOSTR_ZAP_NEXT_ATTEMPT_MONOTONIC[payment_hash] = (
                    time.monotonic() + _zap_unsettled_poll_delay(original_item)
                )
                continue

            if item.get("dm_prepare") and not item.get("dm_error"):
                remote_ready.add(payment_hash)
            if _zap_is_terminal(item):
                NOSTR_ZAP_NEXT_ATTEMPT_MONOTONIC.pop(payment_hash, None)
            else:
                retry_delay = _schedule_zap_retry(payment_hash, item)
                print(
                    f"[Zap] incomplete hash={payment_hash[-12:]} "
                    f"retry_in={retry_delay:.1f}s",
                    flush=True,
                )
            updates[payment_hash] = item
        except Exception as exc:
            failed_item = dict(originals[payment_hash])
            detail = (str(exc) or type(exc).__name__)[:512]
            retry_delay = _schedule_zap_retry(
                payment_hash,
                failed_item,
                error=detail,
            )
            updates[payment_hash] = failed_item
            print(
                f"[Zap] processing failed hash={payment_hash[-12:]}: "
                f"{detail}; retry_in={retry_delay:.1f}s",
                flush=True,
            )

    _merge_pending_zap_updates(updates, originals)
    for digest, queued in updates.items():
        if (digest in remote_ready and not queued.get("notification_skipped")
                and not queued.get("dm_event") and digest not in _notification_jobs
                and len(_notification_jobs) < 3):
            task = asyncio.create_task(_prepare_remote_dm(digest, queued))
            _notification_jobs[digest] = task
            # A task cancelled before its coroutine starts never runs finally.
            task.add_done_callback(lambda done, key=digest: _notification_jobs.pop(key,None)
                                   if _notification_jobs.get(key) is done else None)
    if any(update.get("local_receipt_verified") or update.get("dm_local_staged") for update in updates.values()):
        if (relay := getattr(app.state, "local_nwc_relay", None)) and relay.enabled and relay.receipt_url():
            await relay.refresh_access()


async def _zap_publisher_loop():
    while True:
        NOSTR_ZAP_WAKE_EVENT.clear()
        try:
            await _process_pending_zaps_once()
        except Exception as exc:
            print("zap loop error", exc, flush=True)

        try:
            await asyncio.wait_for(
                NOSTR_ZAP_WAKE_EVENT.wait(),
                timeout=NOSTR_ZAP_POLL_INTERVAL,
            )
        except asyncio.TimeoutError:
            pass


def _companion_delivery_allowed(payment_hash):
    backend_id, separator, _ = payment_hash.partition(':')
    if separator and payment_hash.startswith(backend_id+':onchain:'):
        event_id=payment_hash.split(':',2)[2]
        return app.state.wallet_service.notification_allowed(event_id)
    if not separator:
        return lightning_backends.lnd_enabled(load_config())
    instance = lightning_backends.connected_phoenixd(load_config())
    return bool(instance and instance['id'] == backend_id)


async def _companion_push_loop():
    rate_task = None
    try:
        while True:
            COMPANION_PUSH_WAKE_EVENT.clear()
            try:
                private_key = _companion_vapid_private_key(create=False)
                if private_key:
                    if rate_task is None or rate_task.done():
                        rate_task=asyncio.create_task(companion_push.refresh_requested_rates(
                            DB_PATH, app.state.wallet_service.rates))
                    await companion_push.dispatch_due(
                        DB_PATH,
                        vapid_private_key=private_key,
                        vapid_subject=_companion_vapid_subject(),
                        allow_delivery=_companion_delivery_allowed,
                    )
            except Exception as exc:
                print(
                    f"[Companion push] delivery loop failed: {type(exc).__name__}",
                    flush=True,
                )
            try:
                await asyncio.wait_for(
                    COMPANION_PUSH_WAKE_EVENT.wait(),
                    timeout=5,
                )
            except asyncio.TimeoutError:
                pass
    finally:
        if rate_task is not None:
            rate_task.cancel()
            try:
                await rate_task
            except asyncio.CancelledError:
                pass


def _start_wallet_workers():
    for name, factory in (
        ('nostr_secret_store_task', _nostr_secret_store_unlock_loop),
        ('zap_task', _zap_publisher_loop),
        ('companion_push_task', _companion_push_loop),
        ('nwc_task', start_nwc_runtime),
    ):
        task = getattr(app.state, name, None)
        if task is None or task.done():
            setattr(app.state, name, asyncio.create_task(factory()))


def _start_local_nwc_relay(relay: LocalNwcRelay) -> None:
    if not relay.enabled:
        return
    try:
        occupied = any(
            item.get("relay_source") != "integrated"
            and relay.uses_endpoint(str(item.get("relay_url") or "").strip())
            for item in load_connection_metadata()
        )
    except (OSError, ValueError):
        relay.fail("nwc_metadata")
        return
    if occupied:
        relay.fail("external_endpoint")
        return
    relay.start()


@app.on_event("startup")
async def startup_background_tasks():
    init_db()
    nwc_budget.BudgetStore(_db_conn).ensure()
    nwc_budget.BudgetStore(_db_conn).recover_at_startup()
    # No background worker or request is running during this lifecycle phase.
    await _apply_privacy_cleanup_at_startup()
    companion_push.discard_legacy_phoenixd_deliveries(DB_PATH)
    cfg = load_config()
    nwc_history.backfill_incoming_zaps(_db_conn, cfg)
    relay = app.state.local_nwc_relay = LocalNwcRelay(
        cfg, relay_access_pairs, _own_zap_receipt_view, _own_zap_notification_view,
    )
    app.state.relay_control_lock = asyncio.Lock()
    _start_local_nwc_relay(relay)
    if MANAGE_LNDK:
        from backend.lndk_supervisor import LndkSupervisor

        app.state.lndk_supervisor = LndkSupervisor(_lnd_is_enabled, _lndk_verify_node)
        app.state.lndk_supervisor_task = asyncio.create_task(app.state.lndk_supervisor.run())
    phoenixd = lightning_backends.connected_phoenixd(cfg)
    if phoenixd:
        companion_push.phoenixd_push_start(DB_PATH, phoenixd['id'])
    else:
        paused = lightning_backends.state(cfg).get('phoenixd')
        if paused:
            companion_push.stop_phoenixd_deliveries(DB_PATH, paused['id'])
    # LND may still be starting after a host reboot. Do not delay the web app;
    # the background loop performs an immediate first sync and then retries.
    app.state.tx_sync_task = asyncio.create_task(_tx_history_sync_loop())
    if _lnd_is_enabled(cfg) or phoenixd:
        _start_wallet_workers()
    app.state.public_bip353_status = {
        "status": "checking",
        "address": "",
        "dns_name": "",
        "detail": "",
        "checked_at": int(time.time()),
    }
    app.state.public_bip353_check_task = asyncio.create_task(
        _check_public_bip353_record()
    )

    if _lnd_is_enabled(cfg) or phoenixd:
        print("[Lightning] Nostr unlock, zap, companion push and NWC workers scheduled", flush=True)
    else:
        print("[Lightning] No wallet configured; wallet workers disabled", flush=True)
    print("[BIP353 check] startup check scheduled", flush=True)


async def _lndk_verify_node():
    try:
        async with asyncio.timeout(2):
            _lnd_node_id(await _lnd_getinfo())
        return True
    except (HTTPException, httpx.HTTPError, TimeoutError, OSError, ValueError):
        return False


@app.on_event("shutdown")
async def shutdown_local_nwc_relay():
    if relay := getattr(app.state, "local_nwc_relay", None):
        await relay.close()


@app.get("/api/admin/relay/status")
async def api_admin_relay_status(request: StarletteRequest):
    require_pay_auth(request)
    relay = app.state.local_nwc_relay
    status = relay.status()
    address = _relay_address_for_request(relay, request)
    status["nwc_available"] = status["state"] == "ready" and bool(address)
    status["nwc_client_url"] = address
    status["public_verified"] = relay.public_verified
    status["use_public_address"] = relay.use_public_address
    status["private_probe_url"] = _private_relay_probe_target(relay, request)
    status["nwc_loopback_only"] = bool(address and not relay.advertised_client_url(local_request=False))
    try:
        has_external = any(item.get("relay_source") != "integrated" for item in load_connection_metadata())
    except (OSError, ValueError):
        has_external = False
    status["nwc_default_source"] = "external" if not relay.enabled and has_external else "integrated"
    return JSONResponse(status, headers=_no_store_headers())


def _relay_address_for_request(relay: LocalNwcRelay, request: StarletteRequest) -> str | None:
    local = (
        request.url.hostname in ("localhost", "127.0.0.1")
        and _client_ip(request) in ("127.0.0.1", "::1")
        and not any(h.startswith("x-forwarded-") or h in ("forwarded", "x-real-ip") for h in request.headers)
    )
    return relay.advertised_client_url(local_request=local)


def _private_relay_probe_target(relay, request):
    if relay is None:
        return None
    target = relay.private_probe_target()
    if not target or target != _relay_address_for_request(relay, request):
        return None
    # Cookies are scoped to hosts, not ports. Never send a diagnostic
    # WebSocket to the admin cookie's host. Browser checks actual location too.
    hosts = request.headers.getlist("host")
    admin_host = cookie_policy._authority_host(hosts[0]) if len(hosts) == 1 else None
    endpoint_host = cookie_policy._authority_host(urlsplit(target).netloc)
    if not admin_host or not endpoint_host or admin_host == endpoint_host:
        return None
    return target


def _private_relay_probe_origin(relay, request):
    target = _private_relay_probe_target(relay, request)
    if target:
        endpoint = urlsplit(target)
        return f"{endpoint.scheme}://{endpoint.netloc}"
    return None


@app.get("/api/admin/relay")
async def api_admin_relay_overview(request: StarletteRequest):
    require_pay_auth(request)
    relay = app.state.local_nwc_relay
    try:
        connections = [
            {"name": str(item.get("name") or ""), "backend_id": item.get("backend_id", lightning_backends.LND_ID),
             "enabled": bool(item.get("enabled", True))}
            for item in load_connection_metadata() if item.get("relay_source") == "integrated"
        ]
    except (OSError, ValueError):
        connections = None
    metrics = await relay.metrics()
    return JSONResponse({
        **relay.status(), "metrics": metrics, "khatru_revision": KHATRU_REVISION,
        "addresses": _relay_manager_addresses(relay, request),
        "connections": connections,
    }, headers=_no_store_headers())


class RelaySettingsRequest(BaseModel):
    enabled: StrictBool


class RelayProbeResult(BaseModel):
    proof: StrictStr = Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")


@app.post("/api/admin/relay/probe")
async def api_admin_relay_probe(request: StarletteRequest):
    require_pay_auth(request)
    relay = app.state.local_nwc_relay
    try:
        result = relay.begin_public_probe(_get_pay_session_token(request) or "")
    except ValueError:
        raise HTTPException(409, "Save a public WSS address and start the relay first.") from None
    return JSONResponse(result, headers=_no_store_headers())


@app.post("/api/admin/relay/probe/confirm")
async def api_admin_relay_probe_confirm(payload: RelayProbeResult, request: StarletteRequest):
    require_pay_auth(request)
    relay = app.state.local_nwc_relay
    verified = relay.confirm_public_probe(_get_pay_session_token(request) or "", payload.proof)
    return JSONResponse({"verified": verified}, headers=_no_store_headers())


class ExternalRelayDiagnosticRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: StrictStr = Field(min_length=1, max_length=300)


@app.post("/api/admin/relay/diagnose")
async def api_admin_relay_diagnose(payload: ExternalRelayDiagnosticRequest, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    result = await relay_diagnostics.diagnostics.check(_get_pay_session_token(request) or "", payload.url)
    return JSONResponse(result, headers=_no_store_headers())


@app.post("/api/admin/relay/private-probe")
async def api_admin_relay_private_probe(request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    relay = getattr(app.state, "local_nwc_relay", None)
    target = _private_relay_probe_target(relay, request)
    if not target:
        return JSONResponse({"status": "not_checkable"}, headers=_no_store_headers())
    try:
        result = relay.begin_private_probe(_get_pay_session_token(request) or "", target)
    except ValueError:
        result = {"status": "not_checkable"}
    return JSONResponse(result, headers=_no_store_headers())


@app.post("/api/admin/relay/private-probe/confirm")
async def api_admin_relay_private_probe_confirm(payload: RelayProbeResult, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    relay = getattr(app.state, "local_nwc_relay", None)
    target = _private_relay_probe_target(relay, request)
    verified = bool(relay and relay.confirm_private_probe(_get_pay_session_token(request) or "", target, payload.proof))
    return JSONResponse({"status": "private_reachable" if verified else "not_checkable",
                         "scope": "browser", "checked_at": int(time.time())}, headers=_no_store_headers())


class RelayClientAddressRequest(BaseModel):
    activate_relay: StrictBool = False
    client_url: str | None = Field(default=None, max_length=128)
    public_wss_url: str | None = Field(default=None, max_length=300)
    use_public_address: StrictBool | None = None
    shared_domain_enabled: StrictBool | None = None
    confirm_shared_relay_change: StrictBool = False
    own_receipts: StrictBool | None = None
    notifications: Literal["external", "both", "integrated", "disabled"] | None = None
    revision: str | None = Field(default=None, min_length=64, max_length=64)


def _shared_relay_candidate(cfg):
    # The HTTPS web endpoint, not the DNS/BIP353 or NIP-05 domain, is the
    # candidate. Never infer public exposure from a request/Host header.
    host = setup_config.startos_public_domain(get_lnurl_base_url(cfg))
    return f"wss://{host}{shared_relay.BASE}" if host else None


def _relay_first_setup_empty():
    try:
        if load_connection_metadata():
            return False
        with closing(sqlite3.connect(Path(DB_PATH).resolve().as_uri() + "?mode=ro", uri=True, timeout=0.1)) as conn:
            return not any(conn.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone()
                           for table in ("offer_history", "history_bip353", "tx_history", "backend_objects"))
    except (OSError, sqlite3.Error, ValueError, TypeError):
        return False


def _validate_relay_activation(cfg, relay, *, explicit, confirmed):
    if not confirmed:
        raise HTTPException(409, detail={"code": "relay.confirm_shared_change"})
    if not explicit or relay is None or not relay.client_port:
        raise HTTPException(422, detail={"code": "relay.address_invalid"})
    if cfg.get(RELAY_USE_PUBLIC_ADDRESS_KEY) is True:
        try:
            _validate_relay_public_address(relay, cfg.get(RELAY_PUBLIC_URL_KEY), required=True)
        except ValueError:
            raise HTTPException(422, detail={"code": "relay.address_invalid"}) from None


async def _activate_saved_relay(relay):
    # Caller holds the relay control lock and has durably saved explicit consent.
    relay.enabled = True
    if not relay.supervising:
        _start_local_nwc_relay(relay)
    await sync_local_nwc_runtime(relay)


def _shared_relay_fields(cfg, relay):
    # The first-domain suggestion must also work if the relay is unavailable.
    # No previously configured relay mode, domain, account activity or legacy
    # identity is eligible for automatic defaults.
    first_domain = bool(
            cfg.get("dns_mode") == "none" and "public_standard_offer" not in cfg
            and not any(_saved_cloudflare_config(cfg).values())
            and RELAY_ENABLED_KEY not in cfg
            and not any(key in cfg for key in (RELAY_PUBLIC_URL_KEY, RELAY_SHARED_DOMAIN_KEY,
                RELAY_USE_PUBLIC_ADDRESS_KEY, RELAY_CLIENT_URL_KEY, RELAY_OWN_RECEIPTS_KEY))
            and (cfg.get("lightning_backend") or {}).get("lifecycle_version") == backend_config.BACKEND_LIFECYCLE_VERSION
            and not any(cfg.get(k) for k in ("pending_zaps", "retired_payment_aliases", "setup_domains"))
            and isinstance(cfg.get("nostr") or {}, dict) and not (cfg.get("nostr") or {}).get("name_map")
            and not (NOSTR_NAME_MAP or LNURL_ALIAS_MAP)
            and (_setup_pristine(cfg, _setup_domain_values(cfg)) or
                 _startos_domain_prefill(cfg, setup_config.startos_public_domain(os.getenv("BOLT12_PAY_STARTOS_PRIMARY_URL", ""))))
            and _relay_first_setup_empty())
    return {
        "domain_first_setup": first_domain,
        "shared_domain_enabled": cfg.get(RELAY_SHARED_DOMAIN_KEY) is True,
        "shared_domain_candidate": _shared_relay_candidate(cfg),
        "shared_domain_supported": bool(relay and relay.shared_bridge.supported()),
        "relay_use_public_address": bool(relay.use_public_address if relay else cfg.get(RELAY_USE_PUBLIC_ADDRESS_KEY)),
        "relay_public_verified": bool(relay and relay.public_verified),
        "relay_enabled": bool(relay and relay.enabled),
        "relay_state": relay.status()["state"] if relay else "unavailable",
        "relay_private_address": relay.private_probe_target() if relay else None,
        "relay_own_receipts": cfg.get(RELAY_OWN_RECEIPTS_KEY) is True,
        "relay_first_setup": bool(first_domain and relay and not relay.enabled),
    }


def _validate_shared_relay_change(cfg, previous, relay, *, explicit, confirmed):
    old = previous.get(RELAY_SHARED_DOMAIN_KEY) is True
    enabled = cfg.get(RELAY_SHARED_DOMAIN_KEY) is True
    address_changed = cfg.get(RELAY_PUBLIC_URL_KEY) != previous.get(RELAY_PUBLIC_URL_KEY)
    changed = old != enabled or (enabled and address_changed)
    if changed:
        if not explicit or not confirmed:
            raise HTTPException(409, detail={"code": "relay.confirm_shared_change"})
        if enabled and (not relay or not relay.shared_bridge.supported()
                or not shared_relay.configured_origin(cfg.get(RELAY_PUBLIC_URL_KEY))
                or cfg.get(RELAY_PUBLIC_URL_KEY) != _shared_relay_candidate(cfg)):
            raise HTTPException(422, detail={"field": "public_wss_url", "code": "relay.shared_invalid"})
    # A preference change must not write an unusable address. Consent is
    # independent of new-NWC selection, so turning that off keeps marked pairs.
    if cfg.get(RELAY_USE_PUBLIC_ADDRESS_KEY) is True and previous.get(RELAY_USE_PUBLIC_ADDRESS_KEY) is not True:
        try:
            _validate_relay_public_address(relay, cfg.get(RELAY_PUBLIC_URL_KEY), required=True)
        except ValueError:
            raise HTTPException(422, detail={"field": "public_wss_url", "code": "relay.address_invalid"}) from None


def _relay_manager_addresses(relay, request):
    addresses = {**relay.addresses(), "effective_client_url": _relay_address_for_request(relay, request),
                 "private_probe_url": _private_relay_probe_target(relay, request)}
    cfg = load_config()
    addresses["revision"] = _setup_revision(cfg)
    addresses.update(_shared_relay_fields(cfg, relay))
    mode = zap_notifications.policy(cfg)["mode"]
    if mode != "external":
        addresses["notifications"] = mode
    if mode in zap_notifications.LOCAL_MODES:
        addresses["notification_url"] = relay.notification_url() if not zap_notifications.private_mode(cfg) else None
    if cfg.get(RELAY_OWN_RECEIPTS_KEY) is True:
        addresses["own_receipts"] = True
        is_private = str(cfg.get("payment_mode")).strip().lower() == "privacy"
        addresses["receipt_url"] = None if is_private else relay.receipt_url()
    return addresses


def _normalize_setup_relay_address(value):
    try:
        address = prospective_public_url(value)
    except ValueError:
        raise HTTPException(422, "Invalid public WebSocket address.") from None
    if value is not None and address is None:
        raise HTTPException(422, "Use null to clear the public WebSocket address.")
    return address


def _validate_relay_public_address(relay, public, *, required):
    if required:
        if relay is None:
            raise ValueError("Public WebSocket validation requires the integrated relay")
        relay.validate_public_client_address(public)


def _validate_setup_relay_address(cfg, previous, relay):
    public = cfg.get(RELAY_PUBLIC_URL_KEY)
    selection = cfg.get(RELAY_USE_PUBLIC_ADDRESS_KEY)
    override = previous.get(RELAY_CLIENT_URL_KEY)
    # Legacy selection can depend on equality with the old public URL.
    # Preserve that decision by requiring the Relay Manager for such a change.
    if selection is None and override and override.startswith("wss://"):
        matches = lambda value: bool(value and override.rstrip("/") == value.rstrip("/"))
        if matches(public) != matches(previous.get(RELAY_PUBLIC_URL_KEY)):
            raise HTTPException(409, "Change this legacy public selection in the Relay Manager.")
    required = (selection is True or cfg.get(RELAY_OWN_RECEIPTS_KEY) is True
                or zap_notifications.policy(previous)["mode"] in zap_notifications.LOCAL_MODES
                or bool(selection is None and relay and relay.use_public_address))
    try:
        _validate_relay_public_address(relay, public, required=required)
    except ValueError:
        raise HTTPException(422, "The current relay settings require a valid public WSS address.") from None


def _save_local_relay_fields(values: dict):
    def save(cfg):
        if all(type(cfg.get(key)) is type(value) and cfg.get(key) == value for key, value in values.items()):
            return False
        cfg.update(values)
        return True

    try:
        mutate_runtime_config(save)
    except (OSError, ValueError):
        raise HTTPException(503, "The relay setting could not be saved.") from None


async def _control_local_nwc_relay(enabled: bool | None):
    async with app.state.relay_control_lock:
        relay = app.state.local_nwc_relay
        if enabled is None:
            if not relay.enabled:
                raise HTTPException(409, "Enable the integrated relay before restarting it.")
            if relay.supervising and relay.status()["state"] == "ready":
                relay.restart()
            elif not relay.supervising:
                _start_local_nwc_relay(relay)
                await sync_local_nwc_runtime(relay)
        else:
            _save_local_relay_fields({RELAY_ENABLED_KEY: enabled})
            relay.enabled = enabled
            if not enabled:
                relay.invalidate_private_probe()
                relay.shared_bridge.invalidate()
            if enabled and not relay.supervising:
                _start_local_nwc_relay(relay)
            await sync_local_nwc_runtime(relay)
            if not enabled:
                await relay.close()
        return JSONResponse(relay.status(), headers=_no_store_headers())


@app.put("/api/admin/relay/settings")
async def api_admin_relay_settings(payload: RelaySettingsRequest, request: StarletteRequest):
    require_pay_auth(request)
    return await asyncio.shield(_control_local_nwc_relay(payload.enabled))


@app.post("/api/admin/relay/restart")
async def api_admin_relay_restart(request: StarletteRequest):
    require_pay_auth(request)
    return await asyncio.shield(_control_local_nwc_relay(None))


@app.put("/api/admin/relay/address")
async def api_admin_relay_address(payload: RelayClientAddressRequest, request: StarletteRequest):
    require_pay_auth(request)
    async with app.state.relay_control_lock:
        relay = app.state.local_nwc_relay
        use_public = payload.use_public_address
        try:
            public = prospective_public_url(payload.public_wss_url)
            if use_public is None:
                # Retain support for the previous address form.
                override = relay.validate_client_address(payload.client_url, public)
            previous_config = load_config()
            _check_setup_revision(previous_config, payload.revision)
            previous = zap_notifications.policy(previous_config)
            mode = payload.notifications if payload.notifications is not None else previous["mode"]
            own_receipts = (payload.own_receipts if payload.own_receipts is not None
                            else previous_config.get(RELAY_OWN_RECEIPTS_KEY))
            _validate_relay_public_address(relay, public, required=bool(
                use_public or own_receipts or mode in zap_notifications.LOCAL_MODES
            ))
        except ValueError:
            raise HTTPException(422, "Invalid relay address or public WSS selection.") from None

        changes = {RELAY_PUBLIC_URL_KEY: public, RELAY_USE_PUBLIC_ADDRESS_KEY: use_public}
        if payload.shared_domain_enabled is not None:
            changes[RELAY_SHARED_DOMAIN_KEY] = payload.shared_domain_enabled
        if use_public is None:
            changes[RELAY_CLIENT_URL_KEY] = override
        if payload.own_receipts is not None:
            changes[RELAY_OWN_RECEIPTS_KEY] = payload.own_receipts
        if payload.notifications is not None and (payload.notifications != previous["mode"]
                                                       or (mode in zap_notifications.LOCAL_MODES and not previous.get("epoch"))):
            changes[zap_notifications.POLICY_KEY] = (
                {"mode": mode} if mode not in zap_notifications.LOCAL_MODES
                else {"mode": mode, "epoch": previous.get("epoch") or secrets.token_hex(32)}
            )
        if (payload.shared_domain_enabled is not None or payload.activate_relay) and payload.revision is None:
            # New consent-bearing updates must not bypass the existing revision
            # guard. Legacy clients without the new field remain compatible.
            raise HTTPException(409, detail={"code": "setup.revision_conflict"})
        _validate_shared_relay_change({**previous_config, **changes}, previous_config, relay,
            explicit=payload.shared_domain_enabled is not None, confirmed=payload.confirm_shared_relay_change)
        if payload.activate_relay:
            _validate_relay_activation({**previous_config, **changes}, relay, explicit=use_public is not None,
                                       confirmed=payload.confirm_shared_relay_change)
            changes[RELAY_ENABLED_KEY] = True
        try:
            if any(previous_config.get(key) != value or key not in previous_config
                   for key, value in changes.items()):
                save_config({**previous_config, **changes}, expected_config=previous_config, strict_setup=True)
        except (OSError, ValueError):
            raise HTTPException(503, "The relay setting could not be saved.") from None
        if use_public is None:
            if relay.client_url_override != override:
                relay.invalidate_private_probe()
            relay.client_url_override = override
        relay.set_public_wss_url(public)
        if payload.shared_domain_enabled is not None:
            relay.set_shared_domain_selection(payload.shared_domain_enabled)
        if relay.public_address_selection is not use_public:
            relay.invalidate_private_probe()
        relay.public_address_selection = use_public
        if relay.shared_bridge.origin and not relay.shared_bridge.configured():
            relay.shared_bridge.invalidate()
        pending = False
        if payload.activate_relay and (not relay.enabled or not relay.supervising):
            try:
                await _activate_saved_relay(relay)
            except Exception:
                pending = True
        if relay.enabled and relay.status()["state"] == "ready":
            try:
                pending = not await asyncio.shield(relay.refresh_access()) or pending
            except Exception:
                # The settings are already persisted; do not claim a live policy update.
                pending = True
        return JSONResponse({**_relay_manager_addresses(relay, request), **({"relay_refresh_pending": True} if pending else {})}, headers=_no_store_headers())


@app.on_event("shutdown")
async def shutdown_lndk_supervisor():
    if supervisor := getattr(app.state, "lndk_supervisor", None):
        await supervisor.close()
        app.state.lndk_supervisor_task.cancel()
        app.state.lndk_supervisor = None

@app.get("/api/debug/invoices")
async def api_debug_invoices(request: StarletteRequest):
    require_pay_auth(request)
    return await _list_invoices()

@app.get("/api/debug/tx-history")
def debug_tx_history(request: StarletteRequest):
    require_pay_auth(request)
    return list_tx_history(limit=200)

@app.get("/api/debug/payments")
async def api_debug_payments(request: StarletteRequest):
    require_pay_auth(request)
    return await _list_payments()

def _activity_sort_key(item):
    date = (
        _activity_datetime(item.get("created_at"))
        or _activity_datetime(item.get("settled_at"))
    )
    return (
        date.timestamp() if date else 0,
        item.get("backend_id") or "",
        item.get("onchain_txid") or item.get("payment_hash") or "",
        item.get("direction") or "",
    )


def _activity_timestamp(created, settled):
    date = _activity_datetime(created) or _activity_datetime(settled)
    return date.timestamp() if date else 0


@contextmanager
def _history_refs(search="", wallet=None, *, activity_order=False, limit=None, offset=0):
    """One read snapshot; sort and page lightweight row references in SQLite."""
    where_sql, params = _history_filter(search, None, wallet)
    with closing(_db_conn()) as conn:
        conn.execute("BEGIN")
        _history_match_table(conn, where_sql, params)
        where_sql += (" AND " if where_sql else " WHERE ")
        where_sql += "NOT EXISTS (SELECT 1 FROM history_page_matches WHERE real_id = tx_history.rowid)"
        order = "tx_history.created_at DESC, tx_history.rowid ASC"
        if activity_order:
            conn.create_function("activity_timestamp", 2, _activity_timestamp, deterministic=True)
            order = ("activity_time DESC, COALESCE(tx_history.backend_id, '') DESC, "
                     "COALESCE(tx_history.payment_hash, '') DESC, "
                     "COALESCE(tx_history.direction, '') DESC, " + order)
        timestamp = ("activity_timestamp(tx_history.created_at, "
                     "COALESCE(NULLIF(real.settled_at, ''), tx_history.settled_at))"
                     if activity_order else "0")
        pagination = ""
        if limit is not None:
            pagination = " LIMIT ? OFFSET ?"
            params.extend([limit, offset])
        rows = conn.execute(f"""
            SELECT tx_history.rowid AS history_id, matches.real_id AS matched_id,
                   tx_history.backend_id, tx_history.payment_hash, tx_history.direction,
                   {timestamp} AS activity_time
            FROM tx_history
            LEFT JOIN history_page_matches AS matches ON matches.synthetic_id = tx_history.rowid
            LEFT JOIN tx_history AS real ON real.rowid = matches.real_id
            {where_sql}
            ORDER BY {order}{pagination}
        """, params)
        yield conn, rows


def _history_item_from_ref(conn, ref):
    item = _decode_history_row(conn.execute(
        "SELECT * FROM tx_history WHERE rowid = ?", (ref["history_id"],)
    ).fetchone())
    if ref["matched_id"] is not None:
        real = conn.execute("SELECT * FROM tx_history WHERE rowid = ?", (ref["matched_id"],)).fetchone()
        item = _merge_bolt12_history_item(item, _decode_history_row(real))
    return item


def list_activity_payments(limit, offset, search="", wallet=None):
    if offset > 2**63 - 1:
        return []
    with _history_refs(search, wallet, activity_order=True, limit=limit, offset=offset) as (conn, refs):
        return [_history_item_from_ref(conn, ref) for ref in refs]


def _merged_activity_refs(refs, transfers):
    def payment_refs():
        for ref in refs:
            yield ((ref["activity_time"], ref["backend_id"] or "", ref["payment_hash"] or "",
                    ref["direction"] or ""), False, ref)
    def transfer_refs():
        for item in transfers:
            yield (_activity_sort_key(item), True, item)
    # Python's stable merge keeps payments before transfers on an equal key.
    return merge(payment_refs(), transfer_refs(), key=lambda entry: entry[0], reverse=True)


def _combined_activity_page(search, wallet, transfers, limit, offset):
    page = []
    payment_offset = 0
    has_more = False
    with _history_refs(search, wallet, activity_order=True) as (conn, refs):
        for index, (_, transfer, item) in enumerate(_merged_activity_refs(refs, transfers)):
            if index < offset:
                payment_offset += not transfer
                continue
            if len(page) == limit:
                has_more = True
                break
            page.append(item if transfer else _history_item_from_ref(conn, item))
    return page, payment_offset, has_more


def _iter_export_history(wallet, transfers=None):
    """Decode only one payment at a time; do not retain raw history payloads."""
    with _history_refs(wallet=wallet, activity_order=transfers is not None) as (conn, refs):
        if transfers is None:
            for ref in refs:
                yield _history_item_from_ref(conn, ref)
        else:
            for _, transfer, item in _merged_activity_refs(refs, transfers):
                yield item if transfer else _history_item_from_ref(conn, item)


_COMBINED_ACTIVITY_CACHE_TTL = 20
_COMBINED_ACTIVITY_FAILURE_TTL = 15
_COMBINED_ACTIVITY_FAST_WAIT = 1
_COMBINED_ACTIVITY_EXPORT_WAIT = 5


def _combined_activity_identity(instance):
    return (
        str(instance.get("id") or ""),
        str(instance.get("node_id") or ""),
        str(instance.get("revision") or ""),
        str(instance.get("url") or ""),
    )


async def _refresh_combined_activity(entry, instance, service):
    try:
        result = await asyncio.wait_for(
            service.activity(instance["id"], limit=None),
            timeout=45,
        )
        current = lightning_backends.connected_phoenixd(load_config())
        if (
            not isinstance(result, dict)
            or not isinstance(result.get("items"), list)
            or result.get("backend_id") != instance["id"]
            or current != instance
        ):
            raise ValueError("Phoenixd activity identity changed")
        entry.update(
            result=result,
            checked_at=time.monotonic(),
            unavailable=False,
        )
        entry.pop("failed_at", None)
    except (
        HTTPException, httpx.HTTPError, ValueError,
        KeyError, OSError, asyncio.TimeoutError,
    ):
        entry.pop("result", None)
        entry.update(
            failed_at=time.monotonic(),
            unavailable=True,
        )
    finally:
        if entry.get("task") is asyncio.current_task():
            entry["task"] = None


async def _combined_activity_snapshot(instance, *, wait_for_refresh=False):
    """Reuse and coalesce the expensive, complete Phoenixd splice snapshot."""
    service = app.state.wallet_service
    cache = service.combined_activity_cache
    identity = _combined_activity_identity(instance)
    now = time.monotonic()
    entry = cache.setdefault(identity, {})
    result = entry.get("result")
    if (
        result is not None
        and result.get("explorer") is not None
        and service.deposits.preferences(result["network"]) != result["explorer"]
    ):
        # A changed or disabled explorer must not inherit the old snapshot.
        entry.pop("result")
        result = None

    while len(cache) > 4:
        cache.pop(next(iter(cache)))

    if result is not None and now - entry.get("checked_at", 0) < _COMBINED_ACTIVITY_CACHE_TTL:
        return result, bool(entry.get("unavailable"))

    task = entry.get("task")
    failed_at = entry.get("failed_at")
    if task is None and (
        failed_at is None
        or now - failed_at >= _COMBINED_ACTIVITY_FAILURE_TTL
    ):
        task = asyncio.create_task(
            _refresh_combined_activity(entry, dict(instance), service)
        )
        entry["task"] = task

    # A stale snapshot keeps pagination coherent while one background refresh
    # runs. An explicit CSV export may wait for that refresh; the five-second
    # UI poll never blocks normal Lightning history on a slow Phoenixd node.
    if result is not None and not wait_for_refresh:
        return result, bool(entry.get("unavailable"))

    if task is not None:
        try:
            await asyncio.wait_for(
                asyncio.shield(task),
                timeout=(_COMBINED_ACTIVITY_EXPORT_WAIT if wait_for_refresh
                         else _COMBINED_ACTIVITY_FAST_WAIT),
            )
        except asyncio.TimeoutError:
            return result, True

    return entry.get("result"), bool(entry.get("unavailable", True))


async def _combined_activity_transfers(
    search="", wallet=None, *, wait_for_transfers=False,
):
    """Fetch and sort transfers independently of persisted Lightning history."""

    if wallet == "lnd":
        return [], False, False

    cfg = load_config()
    instance = lightning_backends.connected_phoenixd(cfg)
    if not instance:
        paused = bool((cfg.get("lightning_backend") or {}).get("phoenixd"))
        return [], paused, paused

    instance = dict(instance)
    backend_id = instance["id"]
    result, unavailable = await _combined_activity_snapshot(
        instance,
        wait_for_refresh=wait_for_transfers,
    )
    if result is None or lightning_backends.connected_phoenixd(load_config()) != instance:
        return [], True, True

    watch = result.get("watch") or {}
    partial = bool(
        unavailable
        or result.get("native_history_error")
        or result.get("incoming_detail_available") is False
        or watch.get("partial")
        or watch.get("error")
    )

    query = str(search or "").strip().lower()
    transfers = []
    seen = set()

    for item in result.get("items", []):
        splice = item.get("splice") or {}

        incoming = (
            item.get("kind") == "swapin_deposit"
            and not splice.get("stale")
            and splice.get("stage") in {"pending", "confirmed"}
        )

        if not incoming and item.get("kind") != "splice_out":
            continue

        txid = str(item.get("txid") or "").lower()

        if not re.fullmatch(r"[a-f0-9]{64}", txid):
            continue

        if txid in seen:
            continue

        searchable = [
            txid,
            item.get("amount_sat"),
            item.get("recipient_amount_sat"),
            *[
                output.get("address")
                for output in item.get("outputs") or []
            ],
        ]

        if query and query not in " ".join(
            str(value or "") for value in searchable
        ).lower():
            continue

        seen.add(txid)

        transfers.append({
            "type": "transfer",
            "method": "splice_in" if incoming else "splice_out",
            "backend_id": backend_id,
            "direction": "incoming" if incoming else "outgoing",
            "payment_hash": None,
            "onchain_txid": txid,
            "amount_sat": item.get("amount_sat"),
            "fee_sat": None if incoming else item.get("fee_sat"),
            "created_at": item.get("timestamp"),
            "settled_at": None,
            "status": (
                splice.get("stage") if incoming
                else item.get("status")
            ),
            "amount_basis": item.get("amount_basis"),
            "history_partial": partial,
            "network": result.get("network"),
            "onchain": item,
        })

    return sorted(
        transfers,
        key=_activity_sort_key,
        reverse=True,
    ), partial, unavailable


@app.get("/api/tx-history")
async def api_get_tx_history_http(
    request: StarletteRequest,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    q: str = Query(default="", max_length=300),
    wallet: HistoryWallet | None = None,
    include_transfers: bool = False,
):
    if not include_transfers:
        return api_get_tx_history(request, limit, offset, q, wallet)

    require_pay_auth(request)
    transfers, partial, unavailable = await _combined_activity_transfers(q, wallet)
    page, payment_offset, has_more = await asyncio.to_thread(
        _combined_activity_page, q, wallet, transfers, limit, offset
    )

    transfer_revision = hashlib.sha256(json.dumps([
        partial,
        unavailable,
        [
            [
                item.get("backend_id"),
                item.get("onchain_txid"),
                item.get("created_at"),
            ]
            for item in transfers
        ],
    ], separators=(",", ":")).encode()).hexdigest()

    for item in page:
        if item.get("type") != "transfer":
            comment = companion_push.payment_notification_comment(item)
            if comment:
                item["notification_comment"] = comment

    return JSONResponse(
        {
            "items": page,
            "payment_offset": payment_offset,
            "payment_count": sum(
                item.get("type") != "transfer" for item in page
            ),
            "has_more": has_more,
            "transfers_partial": partial,
            "transfers_unavailable": unavailable,
            "transfer_revision": transfer_revision,
        },
        headers=_no_store_headers(),
    )


def api_get_tx_history(
    request: StarletteRequest,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    q: str = Query(default="", max_length=300),
    wallet: HistoryWallet | None = None,
):
    require_pay_auth(request)

    items = list_tx_history(
        limit=limit,
        offset=offset,
        search=q,
        wallet=wallet,
    )

    for item in items:
        comment = companion_push.payment_notification_comment(item)
        if comment:
            item["notification_comment"] = comment

    return JSONResponse(
        {
            "items": items,
            "has_more": len(items) == limit,
        },
        headers=_no_store_headers(),
    )

def _activity_datetime(value: Any) -> datetime | None:
    if not value:
        return None

    raw = str(value).strip()
    try:
        if re.fullmatch(r"\d+(?:\.\d+)?", raw):
            seconds = float(raw)
            if seconds <= 0:
                return None
            if seconds >= 1e17:
                seconds /= 1e9
            elif seconds >= 1e14:
                seconds /= 1e6
            elif seconds >= 1e11:
                seconds /= 1e3
            return datetime.fromtimestamp(seconds, timezone.utc)

        date = datetime.fromisoformat(raw)
        return date.replace(tzinfo=timezone.utc) if date.tzinfo is None else date.astimezone(timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None


def _csv_text(value: Any) -> str:
    # User-supplied memos, payer notes, and identifiers are spreadsheet text.
    text = str(value or "")
    if text.startswith(("\t", "\r", "\n")) or text.lstrip().startswith(("=", "+", "-", "@", "＝", "＋", "－", "＠")):
        return "'" + text
    return text


@app.get("/api/tx-history/export.csv")
async def api_export_tx_history_http(
    request: StarletteRequest,
    wallet: HistoryWallet | None = None,
    since: int | None = Query(default=None, ge=0),
    before: int | None = Query(default=None, ge=0),
    include_transfers: bool = False,
    currency: str | None = Query(default=None, pattern='^[a-z]{3}$'),
    provider: str = Query(default='kraken', pattern='^(kraken|coinbase|coingecko|auto)$'),
):
    require_pay_auth(request)
    from backend.wallet_rates import FIAT
    if currency is not None and currency not in FIAT:
        raise HTTPException(400, 'Unsupported fiat currency')
    if since is not None and before is not None and since >= before:
        raise HTTPException(422, "Invalid activity date range")
    if not include_transfers:
        return await asyncio.to_thread(_export_history_response, wallet, since, before, currency=currency, provider=provider)

    transfers, partial, unavailable = await _combined_activity_transfers(
        wallet=wallet,
        wait_for_transfers=True,
    )

    return await asyncio.to_thread(
        _export_history_response, wallet, since, before, transfers=transfers,
        include_transfers=True, currency=currency, provider=provider,
        transfers_partial=partial,
        transfers_unavailable=unavailable,
    )


def api_export_tx_history(
    request: StarletteRequest,
    wallet: HistoryWallet | None = None,
    since: int | None = Query(default=None, ge=0),
    before: int | None = Query(default=None, ge=0),
):
    require_pay_auth(request)
    if since is not None and before is not None and since >= before:
        raise HTTPException(422, "Invalid activity date range")

    return _export_history_response(wallet, since, before)


def _export_history_response(wallet, since, before, *, transfers=None, **options):
    # Close the SQLite read snapshot even if formatting fails.
    with closing(_iter_export_history(wallet, transfers)) as items:
        return _tx_history_csv_response(items, since, before, **options)


def _tx_history_csv_response(
    items, since, before, *,
    include_transfers=False,
    transfers_partial=False,
    transfers_unavailable=False,
    currency=None, provider='kraken',
):
    csv_file = StringIO(newline="")
    writer = csv.writer(csv_file)
    columns = [
        "created_at_utc", "settled_at_utc", "wallet", "backend_id", "direction",
        "amount_sat", "fee_sat", "method", "status", "payment_hash",
        "counterparty", "memo", "payer_note",
    ]
    if include_transfers:
        columns.extend([
            "entry_type", "onchain_txid", "amount_basis",
            "history_partial",
        ])
    if currency:
        columns.extend(['fiat_currency', 'fiat_day_utc', 'fiat_historical_value',
            'fiat_historical_rate', 'fiat_historical_source', 'fiat_rate_basis',
            'fiat_reference_at_utc', 'fiat_interval_seconds', 'fiat_time_basis',
            'fiat_historical_status', 'fiat_upgraded_from_json', 'fiat_transaction_at_utc'])
        from backend.wallet_fiat_history import HistoricalRates
        history_rates = HistoricalRates(app.state.wallet_service.rates)
    writer.writerow(columns)

    for item in items:
        created = _activity_datetime(item.get("created_at"))
        settled = _activity_datetime(item.get("settled_at"))
        date = created or settled
        if since is not None or before is not None:
            if date is None:
                continue
            timestamp = date.timestamp()
            if (since is not None and timestamp < since) or (before is not None and timestamp >= before):
                continue

        backend_id = item.get("backend_id") or lightning_backends.LND_ID
        raw = item.get("raw_json") or {}
        payment_hash = raw.get("lnd_payment_hash") or item.get("payment_hash")
        amount = item.get("amount_sat")
        if item.get("method") == "amp" and item.get("direction") == "incoming":
            payment_hash = raw.get("amp_set_id") or payment_hash
            msat = raw.get("amount_msat")
            if type(msat) is int:
                whole, fraction = divmod(msat, 1000)
                amount = f"{whole}.{fraction:03d}".rstrip("0").rstrip(".") if fraction else whole
        row = [
            created.isoformat() if created else "",
            settled.isoformat() if settled else "",
            "Phoenixd" if backend_id.startswith("phoenixd-") else "LND",
            _csv_text(backend_id),
            _csv_text(item.get("direction")),
            amount,
            item.get("fee_sat"),
            _csv_text(item.get("method")),
            _csv_text(item.get("status")),
            _csv_text(payment_hash),
            _csv_text(item.get("counterparty") or item.get("identifier")),
            _csv_text(item.get("memo")),
            _csv_text(item.get("payer_note")),
        ]

        if include_transfers:
            transfer = item.get("type") == "transfer"
            row.extend([
                "transfer" if transfer else "payment",
                _csv_text(item.get("onchain_txid")),
                _csv_text(item.get("amount_basis")),
                item.get("history_partial", "") if transfer else "",
            ])

        if currency:
            transfer = item.get('type') == 'transfer'
            valued = dict(item.get('onchain') or {}) if transfer else dict(item)
            if transfer:
                valued.update(backend_id=backend_id, network=item.get('network'))
            history_rates.annotate_cached(valued, currency, provider, onchain=transfer)
            quote = valued['fiat']
            ref = quote.get('reference_at')
            row.extend([quote.get('currency'), quote.get('day'), quote.get('value'),
                quote.get('rate'), quote.get('source'), quote.get('basis'),
                datetime.fromtimestamp(ref, timezone.utc).isoformat() if ref else '',
                quote.get('interval_seconds'), quote.get('time_basis'),
                'available' if quote['value'] is not None else 'pending' if quote['pending'] else 'unavailable',
                json.dumps(quote['upgraded_from'], separators=(',', ':')) if quote.get('upgraded_from') else '',
                datetime.fromtimestamp(quote['transaction_at'], timezone.utc).isoformat() if quote.get('transaction_at') else ''])
        writer.writerow(row)

    return Response(
        csv_file.getvalue().encode("utf-8-sig"),
        media_type="text/csv",
        headers={
            **_no_store_headers(),
            "Content-Disposition": 'attachment; filename="bolt12-pay-activity.csv"',
            **({
                "X-Activity-Transfers-Partial": str(transfers_partial).lower(),
                "X-Activity-Transfers-Unavailable": str(transfers_unavailable).lower(),
            } if include_transfers else {}),
        },
    )


@app.post("/api/admin/sync-tx-history")
async def api_sync_tx_history(request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)

    count = await sync_tx_history()

    return {
        "ok": True,
        "imported": count,
        "changed": bool(count),
    }


# ============================================================================
# Contacts
# ============================================================================

@app.get("/api/contacts")
async def api_contacts(request: StarletteRequest):
    require_pay_auth(request)
    return {
        "contacts": list_contacts()
    }

@app.post("/api/contacts")
async def api_create_contact(payload: dict, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)

    entries = payload.get("entries") or []
    prepared_entries = []
    default_assigned = False

    for entry in entries:
        identifier = str(entry.get("identifier") or "").strip()

        if not identifier:
            continue

        requested_default = bool(entry.get("isDefault", False))
        is_default = requested_default and not default_assigned

        if is_default:
            default_assigned = True

        prepared_entries.append({
            "type": str(entry.get("type") or "other"),
            "identifier": identifier,
            "label": str(entry.get("label") or "").strip(),
            "is_default": is_default,
        })

    if not prepared_entries:
        raise HTTPException(
            status_code=400,
            detail="at least one valid entry required",
        )

    if not default_assigned:
        prepared_entries[0]["is_default"] = True

    contact_id = create_contact(
        alias=str(payload.get("alias") or "").strip(),
        notes=str(payload.get("notes") or "").strip(),
    )

    for entry in prepared_entries:
        add_contact_entry(
            contact_id=contact_id,
            entry_type=entry["type"],
            identifier=entry["identifier"],
            label=entry["label"],
            is_default=entry["is_default"],
        )

    return {
        "ok": True,
        "contact_id": contact_id,
    }

@app.put("/api/contacts/{contact_id}")
async def api_update_contact(
    contact_id: int,
    payload: dict,
    request: StarletteRequest,
):
    require_pay_auth(request)
    _require_csrf(request)

    entries = payload.get("entries") or []
    prepared_entries = []
    default_assigned = False

    for entry in entries:
        identifier = str(entry.get("identifier") or "").strip()

        if not identifier:
            continue

        requested_default = bool(entry.get("isDefault", False))
        is_default = requested_default and not default_assigned

        if is_default:
            default_assigned = True

        prepared_entries.append({
            "type": str(entry.get("type") or "other"),
            "identifier": identifier,
            "label": str(entry.get("label") or "").strip(),
            "is_default": is_default,
        })

    if not prepared_entries:
        raise HTTPException(
            status_code=400,
            detail="at least one valid entry required",
        )

    if not default_assigned:
        prepared_entries[0]["is_default"] = True

    update_contact(
        contact_id=contact_id,
        alias=str(payload.get("alias") or "").strip(),
        notes=str(payload.get("notes") or "").strip(),
    )

    delete_contact_entries(contact_id)

    for entry in prepared_entries:
        add_contact_entry(
            contact_id=contact_id,
            entry_type=entry["type"],
            identifier=entry["identifier"],
            label=entry["label"],
            is_default=entry["is_default"],
        )

    return {
        "ok": True,
    }

@app.delete("/api/contacts/{contact_id}")
async def api_delete_contact(
    contact_id: int,
    request: StarletteRequest,
):
    require_pay_auth(request)
    _require_csrf(request)

    delete_contact_entries(contact_id)
    delete_contact(contact_id)

    return {
        "ok": True,
    }

@app.get("/api/history")
def api_get_offer_history(request: StarletteRequest, limit: int = 50):
    require_pay_auth(request)
    return {"items": list_manager_offer_history(limit)}


@app.post("/api/history")
@_serialize_offer_publication
async def api_add_offer_history_item(payload: dict, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)

    item_id = str(payload.get("id") or "").strip()
    offer = str(payload.get("offer") or "").strip()

    if not item_id:
        raise HTTPException(status_code=400, detail="id required")

    if not offer.startswith("lno"):
        raise HTTPException(status_code=400, detail="BOLT12 offer required")

    lightning_backends.bound(load_config(), _offer_backend_id(offer))
    save_offer_history_item(payload)

    return {"ok": True}


def _history_dns_delete_snapshot(conn, item_id=None, alias=None):
    clauses, params = [], []
    if item_id is not None:
        clauses.append("h.history_id=?")
        params.append(item_id)
    if alias is not None:
        clauses.append("h.alias=?")
        params.append(alias)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    rows = [dict(row) for row in conn.execute(
        "SELECT h.*, o.offer AS history_offer FROM history_bip353 h "
        "LEFT JOIN offer_history o ON h.history_id=o.id" + where + " ORDER BY h.alias", params)]
    offers = [] if alias is not None else [dict(row) for row in conn.execute(
        "SELECT * FROM offer_history" + (" WHERE id=?" if item_id is not None else "") +
        " ORDER BY id", (item_id,) if item_id is not None else ())]
    return rows, offers


def _history_dns_conflict(message):
    return HTTPException(409, {"code": "history_dns_ownership", "message": message})


def _history_dns_scope(cfg, entry, all_rows, *, confirmed_zone=""):
    cf = _require_cloudflare_config(_saved_cloudflare_config(cfg))
    name = str(entry.get("dns_name") or "").strip().lower().rstrip(".")
    address = str(entry.get("address") or "").strip().lower()
    offer = entry.get("published_offer") or entry.get("history_offer")
    try:
        expected_name = _public_bip353_dns_name(address, cf["zone_name"])
    except HTTPException:
        raise _history_dns_conflict("Saved DNS address is outside the configured zone. History retained.") from None
    if (expected_name != name or address.partition("@")[0] != entry["alias"]
            or not isinstance(offer, str) or not offer.startswith("lno") or offer != offer.strip()
            or not _valid_lnurl_hostname(address.partition("@")[2])
            or (entry.get("published_offer") and entry["published_offer"] != entry.get("history_offer"))):
        raise _history_dns_conflict("Saved DNS ownership cannot be verified. History retained.")
    same_name = lambda value: str(value or "").strip().lower().rstrip(".") == name
    standard = str(cfg.get("public_bolt12_address") or PUBLIC_BIP353_ADDRESS).strip().lower()
    if (same_name(standard.replace("@", ".user._bitcoin-payment.", 1))
            or any(same_name(item.get("dns_name")) for item in (cfg.get("aliases") or {}).values())
            or any(same_name(item.get("dns_name")) for item in cfg.get("bip353_publications") or [])
            or any(row["alias"] != entry["alias"] and same_name(row.get("dns_name")) for row in all_rows)):
        raise _history_dns_conflict("DNS name belongs to another local publication. History retained.")
    zone = entry.get("dns_zone_id")
    if not zone and not entry.get("published_offer"):
        if confirmed_zone != cf["zone_id"]:
            raise HTTPException(409, {"code": "history_dns_legacy_confirmation",
                "zone_id": cf["zone_id"], "zone_name": cf["zone_name"],
                "message": "Confirm verification of legacy publications in the current Cloudflare zone."})
        return name, offer, cf, True
    if zone != cf["zone_id"] or not entry.get("published_offer"):
        raise _history_dns_conflict("Saved Cloudflare zone or content does not match. History retained.")
    return name, offer, cf, False


async def _delete_history_publications(item_id=None, alias=None, *, delete_dns=True, confirm_legacy_dns=""):
    _assert_no_pending_privacy_cleanup()
    cfg = load_config()
    with _db_conn() as conn:
        snapshot = _history_dns_delete_snapshot(conn, item_id, alias)
        all_rows, _ = _history_dns_delete_snapshot(conn)
    rows, offers = snapshot
    if alias is not None and not rows:
        raise HTTPException(404, "Lightning Address not found")
    results = []
    if delete_dns and cfg.get("dns_mode") != "cloudflare" and any(
            entry.get("dns_zone_id") or entry.get("published_offer") for entry in rows):
        raise _history_dns_conflict("Cloudflare is no longer configured. History retained.")
    if delete_dns and cfg.get("dns_mode") == "cloudflare":
        # Preflight the entire batch before performing any destructive operation.
        scopes = [_history_dns_scope(cfg, entry, all_rows, confirmed_zone=confirm_legacy_dns) for entry in rows]
        bindings = []
        for entry, (name, offer, cf, legacy) in zip(rows, scopes):
            if not legacy:
                continue
            try:
                records = await _cloudflare_lookup_txt_records(name=name, cloudflare_config=cf)
            except (httpx.HTTPError, HTTPException):
                raise HTTPException(502, "Cloudflare verification failed. History retained.") from None
            expected = _normalize_dns_txt_record(build_bip353_txt_value(offer))
            if not any(str(r.get("name", "")).lower().rstrip(".") == name
                       and r.get("type") == "TXT"
                       and _normalize_dns_txt_record(str(r.get("content", ""))) == expected for r in records):
                raise _history_dns_conflict("Legacy DNS content cannot be verified. History retained.")
            bindings.append((cf["zone_id"], offer, entry["history_id"], entry["alias"]))
        def check_config():
            current = load_config()
            if (current.get("dns_mode") != cfg.get("dns_mode") or
                    _saved_cloudflare_config(current) != _saved_cloudflare_config(cfg)):
                raise HTTPException(409, "Cloudflare configuration changed. History retained.")
            return current
        if bindings:
            check_config()
            with _db_conn() as conn:
                conn.execute("BEGIN IMMEDIATE")
                if _history_dns_delete_snapshot(conn, item_id, alias) != snapshot:
                    raise HTTPException(409, "History changed. Retry the operation.")
                conn.executemany("UPDATE history_bip353 SET dns_zone_id=?, published_offer=? "
                                 "WHERE history_id=? AND alias=?", bindings)
                snapshot = _history_dns_delete_snapshot(conn, item_id, alias)
            rows, offers = snapshot
        for entry in rows:
            current = check_config()
            with _db_conn() as conn:
                if _history_dns_delete_snapshot(conn, item_id, alias) != snapshot:
                    raise HTTPException(409, "History changed. Retry the operation.")
                all_rows, _ = _history_dns_delete_snapshot(conn)
            name, offer, cf, _ = _history_dns_scope(current, entry, all_rows)
            try:
                result = await _cloudflare_delete_txt_record(name=name, cloudflare_config=cf,
                                                              expected_offers={offer}, recheck=True)
            except (httpx.HTTPError, HTTPException):
                raise HTTPException(502, "Cloudflare DNS deletion failed. History retained; retry is safe.") from None
            if result.get("retained_bolt12"):
                raise _history_dns_conflict("DNS record changed or conflicts with another payment record. History retained.")
            results.append(result)
        check_config()
    # Keep every ownership row until the entire operation succeeds. Do not remove
    # rows added or changed while waiting for the DNS provider.
    with _db_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if _history_dns_delete_snapshot(conn, item_id, alias) != snapshot:
            raise HTTPException(409, "History changed. Retry the operation.")
        conn.executemany("DELETE FROM history_bip353 WHERE history_id=? AND alias=?",
                         [(entry["history_id"], entry["alias"]) for entry in rows])
        conn.executemany("DELETE FROM offer_history WHERE id=?", [(item["id"],) for item in offers])
    return len(rows), results


@app.delete("/api/history/{item_id}")
@_serialize_offer_publication
async def api_delete_offer_history_item(item_id: str, request: StarletteRequest,
                                        delete_dns: bool = True, confirm_legacy_dns: str = ""):
    require_pay_auth(request)
    _require_csrf(request)
    count, results = await _delete_history_publications(item_id, delete_dns=delete_dns,
                                                        confirm_legacy_dns=confirm_legacy_dns)
    return {"ok": True, "deleted_bip353": count, "dns_deleted": results}


@app.delete("/api/history")
@_serialize_offer_publication
async def api_clear_offer_history(request: StarletteRequest, delete_dns: bool = True,
                                  confirm_legacy_dns: str = "", unpublished_only: bool = True):
    require_pay_auth(request)
    _require_csrf(request)
    if unpublished_only:
        _assert_no_pending_privacy_cleanup()
        return {"ok": True, "cleared": _clear_unlinked_offer_history(), "deleted_bip353": 0, "dns_deleted": []}
    count, results = await _delete_history_publications(delete_dns=delete_dns,
                                                        confirm_legacy_dns=confirm_legacy_dns)
    return {"ok": True, "deleted_bip353": count, "dns_deleted": results}

@app.post("/api/history/{item_id}/publish-bip353")
@_serialize_offer_publication
async def api_publish_history_bip353(
    item_id: str,
    payload: PublishHistoryBIP353Request,
    request: StarletteRequest,
):
    require_pay_auth(request)
    _require_csrf(request)
    _check_cloudflare_rate_limit(request)

    item = get_offer_history_item(item_id)

    if not item:
        raise HTTPException(status_code=404, detail="History item not found")

    offer = str(item.get("offer") or "").strip()

    if not offer.startswith("lno"):
        raise HTTPException(status_code=400, detail="BOLT12 offer required")

    alias_name = _normalize_alias_name(payload.alias)

    dns_name = _alias_dns_name(alias_name)
    dns_content = build_bip353_txt_value(offer)

    cfg = load_config()
    lightning_backends.bound(cfg, _offer_backend_id(offer))

    _assert_no_pending_privacy_cleanup()
    previous = get_history_bip353_by_alias(alias_name)
    if previous and (previous["history_id"] != item_id or previous["dns_name"] != dns_name):
        raise HTTPException(409, "History publication already belongs to another offer or DNS name")
    if not previous:
        _assert_alias_name_available(cfg, alias_name)
    cf = None
    dns_result = None
    address = f"{alias_name}@{dns_name.split('.user._bitcoin-payment.', 1)[1]}"
    if cfg.get("dns_mode") == "cloudflare":
        cf = _require_cloudflare_config(_saved_cloudflare_config(cfg))
        if _public_bip353_dns_name(address, cf["zone_name"]) != dns_name:
            raise _history_dns_conflict("Publication is outside the configured zone")
        if previous:
            with _db_conn() as conn:
                rows, _ = _history_dns_delete_snapshot(conn)
            entry = next((row for row in rows if row["alias"] == alias_name), None)
            if entry is None:
                raise HTTPException(409, "History changed. Retry the operation.")
            _history_dns_scope(cfg, entry, rows, confirmed_zone=cf["zone_id"])
        records = await _cloudflare_lookup_txt_records(name=dns_name, cloudflare_config=cf)
        expected = _normalize_dns_txt_record(dns_content)
        def exact_record(values):
            return (len(values) == 1 and values[0].get("type") == "TXT"
                    and str(values[0].get("name", "")).lower().rstrip(".") == dns_name
                    and _normalize_dns_txt_record(str(values[0].get("content", ""))) == expected)
        if records:
            if not exact_record(records):
                raise _history_dns_conflict("Existing DNS content does not match the history offer")
            dns_result = records[0]
        else:
            dns_result = await _cloudflare_upsert_txt_record(
                name=dns_name, content=dns_content, cloudflare_config=cf, existing_records=[],
            )
            records = await _cloudflare_lookup_txt_records(name=dns_name, cloudflare_config=cf)
            if not exact_record(records):
                raise _history_dns_conflict("Created DNS record could not be verified; retry publication")
        current = load_config()
        if (current.get("dns_mode") != "cloudflare" or _saved_cloudflare_config(current) != cf
                or _alias_dns_name(alias_name) != dns_name):
            raise _history_dns_conflict("Cloudflare configuration changed during publication")
    elif previous and previous.get("dns_zone_id"):
        raise _history_dns_conflict("Previous Cloudflare publication must be retained")
    save_history_bip353(
        history_id=item_id,
        alias=alias_name,
        address=address,
        dns_name=dns_name,
        dns_zone_id=cf["zone_id"] if cf else None,
        published_offer=offer if cf else None,
        expected_offer=offer,
    )
    return {
        "ok": True,
        "address": address,
        "dns_name": dns_name,
        "dns_content": dns_content,
        "dns_result": dns_result,
    }

@app.delete("/api/history-bip353/{history_id}/{alias}")
@_serialize_offer_publication
async def api_delete_history_bip353(history_id: str, alias: str, request: StarletteRequest,
                                    delete_dns: bool = True, confirm_legacy_dns: str = ""):
    require_pay_auth(request)
    _require_csrf(request)
    _, results = await _delete_history_publications(history_id, alias, delete_dns=delete_dns,
                                                     confirm_legacy_dns=confirm_legacy_dns)
    return {"ok": True, "dns_deleted": results[0] if results else None}

@app.get("/api/admin/nostr-status")
async def api_admin_nostr_status(request: StarletteRequest):
    if _is_pay_ui_enabled() and not _is_pay_session_valid(request):
        raise HTTPException(status_code=401, detail="Authentication required")
    return _get_nostr_admin_status()


@app.post("/api/admin/nostr-secret-store/reset")
async def api_admin_nostr_secret_store_reset(request: StarletteRequest):
    if _is_pay_ui_enabled() and not _is_pay_session_valid(request):
        raise HTTPException(status_code=401, detail="Authentication required")
    if _is_pay_ui_enabled():
        _require_csrf(request)
    metadata = _load_json_file(SECRETS_JSON_PATH).get("_encryption")
    lnd = lightning_backends.lnd_state(load_config())
    if (not lnd["enabled"] or lnd.get("revision")
            or isinstance(metadata, dict) and metadata.get("provider") == "local-file-v1"):
        raise HTTPException(409, "Restore the local Nostr encryption key and store from backup. Reset is unavailable.")
    if NOSTR_SECRET_STORE_STATUS.get("state") != "error":
        raise HTTPException(
            status_code=409,
            detail="The encrypted Nostr key store is not in an error state",
        )
    try:
        await _reset_nostr_secret_store_for_current_lnd()
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail="The encrypted Nostr key store could not be initialized",
        ) from exc
    return {"ok": True, "status": _get_nostr_admin_status()}



class NostrSecretStoreLockedError(RuntimeError):
    pass


class NostrSecretStoreKeyError(RuntimeError):
    pass


def _set_nostr_secret_store_status(
    state: str,
    *,
    encrypted: Optional[bool] = None,
    detail: str = "",
) -> None:
    NOSTR_SECRET_STORE_STATUS["state"] = state
    if encrypted is not None:
        NOSTR_SECRET_STORE_STATUS["encrypted"] = encrypted
    NOSTR_SECRET_STORE_STATUS["detail"] = detail
    NOSTR_SECRET_STORE_STATUS["updated_at"] = int(time.time())


def _nostr_secret_store_public_status() -> dict[str, Any]:
    status = dict(NOSTR_SECRET_STORE_STATUS)
    metadata = _load_json_file(SECRETS_JSON_PATH).get('_encryption') or {}
    status['provider'] = metadata.get('provider', '') if isinstance(metadata, dict) else ''
    status["locked"] = NOSTR_SECRET_STORE_KEY is None
    status["server_key_from_environment"] = bool(
        str(os.getenv("NOSTR_SERVER_PRIVKEY") or "").strip()
    )
    status["notify_key_from_environment"] = bool(
        str(os.getenv("NOSTR_NOTIFY_NSEC") or "").strip()
    )
    return status


def _load_secret_store_raw() -> dict[str, Any]:
    if SECRETS_JSON_PATH.is_symlink():
        raise NostrSecretStoreKeyError("The Nostr secret store must be a regular file")
    if not SECRETS_JSON_PATH.exists():
        return {}
    try:
        data = json.loads(SECRETS_JSON_PATH.read_text(encoding="utf-8"))
    except Exception as exc:
        raise NostrSecretStoreKeyError("The Nostr secret store cannot be read") from exc
    if not isinstance(data, dict):
        raise NostrSecretStoreKeyError("The Nostr secret store has an invalid format")
    return data


def _write_owner_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink():
        raise NostrSecretStoreKeyError("The Nostr secret store must be a regular file")
    encoded = json.dumps(data, indent=2, sort_keys=True).encode("utf-8")
    fd, temporary = tempfile.mkstemp(prefix=".nostr-store-", dir=path.parent)
    temp_path = Path(temporary)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, path)
        directory_fd = os.open(
            path.parent,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
        )
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        try:
            temp_path.unlink()
        except FileNotFoundError:
            pass


def _write_secret_store_raw(data: dict[str, Any]) -> None:
    _write_owner_json(SECRETS_JSON_PATH, data)


def _secret_b64encode(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _secret_b64decode(value: Any, label: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise NostrSecretStoreKeyError(f"Missing encrypted {label}")
    try:
        return base64.b64decode(value, validate=True)
    except Exception as exc:
        raise NostrSecretStoreKeyError(f"Invalid encrypted {label}") from exc


def _derive_nostr_secret_store_key(shared_key: bytes, salt: bytes) -> bytes:
    if len(shared_key) != 32 or len(salt) < 16:
        raise NostrSecretStoreKeyError("Invalid LND encryption key material")
    extract = hmac.new(salt, shared_key, hashlib.sha256).digest()
    return hmac.new(
        extract,
        NOSTR_SECRET_STORE_INFO + b"\x01",
        hashlib.sha256,
    ).digest()


def _encrypt_nostr_secret(value: str, key: bytes, field: str) -> dict[str, Any]:
    nonce = os.urandom(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(f"bolt12-pay:{field}:v1".encode("utf-8"))
    ciphertext, tag = cipher.encrypt_and_digest(value.encode("utf-8"))
    return {
        "version": 1,
        "algorithm": "AES-256-GCM",
        "nonce": _secret_b64encode(nonce),
        "ciphertext": _secret_b64encode(ciphertext),
        "tag": _secret_b64encode(tag),
    }


def _decrypt_nostr_secret(payload: Any, key: bytes, field: str) -> str:
    if not isinstance(payload, dict):
        raise NostrSecretStoreKeyError(f"Invalid encrypted {field}")
    if payload.get("version") != 1 or payload.get("algorithm") != "AES-256-GCM":
        raise NostrSecretStoreKeyError(f"Unsupported encrypted {field}")
    nonce = _secret_b64decode(payload.get("nonce"), f"{field} nonce")
    ciphertext = _secret_b64decode(payload.get("ciphertext"), f"{field} value")
    tag = _secret_b64decode(payload.get("tag"), f"{field} tag")
    if len(nonce) != 12 or len(tag) != 16:
        raise NostrSecretStoreKeyError(f"Invalid encrypted {field}")
    try:
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        cipher.update(f"bolt12-pay:{field}:v1".encode("utf-8"))
        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
        return plaintext.decode("utf-8")
    except Exception as exc:
        raise NostrSecretStoreKeyError(
            "The Nostr secret store belongs to another LND node or is damaged"
        ) from exc


def _logical_secrets_from_raw(
    raw: dict[str, Any],
    key: Optional[bytes],
    *,
    include_plaintext_for_migration: bool = False,
) -> dict[str, Any]:
    logical = {
        name: value
        for name, value in raw.items()
        if name != "_encryption"
        and not name.endswith("_encrypted")
        and name not in NOSTR_SECRET_FIELDS
    }
    for field in NOSTR_SECRET_FIELDS:
        encrypted_name = f"{field}_encrypted"
        if key is not None and encrypted_name in raw:
            logical[field] = _decrypt_nostr_secret(raw[encrypted_name], key, field)
        elif include_plaintext_for_migration and raw.get(field) not in (None, ""):
            logical[field] = raw[field]
    return logical


def _serialize_secret_store(
    logical: dict[str, Any],
    raw: dict[str, Any],
    metadata: dict[str, Any],
    key: bytes,
) -> dict[str, Any]:
    if any(name.endswith("_encrypted") and name[:-10] not in NOSTR_SECRET_FIELDS for name in raw):
        raise NostrSecretStoreKeyError("The Nostr secret store contains unsupported encrypted fields")
    stored = {
        name: value
        for name, value in raw.items()
        if name != "_encryption"
        and not name.endswith("_encrypted")
        and name not in NOSTR_SECRET_FIELDS
    }
    stored.update(
        {
            name: value
            for name, value in logical.items()
            if name not in NOSTR_SECRET_FIELDS
        }
    )
    stored["_encryption"] = metadata
    for field in NOSTR_SECRET_FIELDS:
        value = logical.get(field)
        if value not in (None, ""):
            stored[f"{field}_encrypted"] = _encrypt_nostr_secret(
                str(value), key, field
            )
    return stored


def load_secrets() -> dict:
    try:
        raw = _load_secret_store_raw()
        return _logical_secrets_from_raw(raw, NOSTR_SECRET_STORE_KEY)
    except NostrSecretStoreKeyError:
        return {}


def save_secrets(data: dict) -> None:
    if NOSTR_SECRET_STORE_KEY is None:
        raise NostrSecretStoreLockedError(
            "Nostr key encryption is not unlocked yet"
        )
    raw = _load_secret_store_raw()
    metadata = raw.get("_encryption")
    if not isinstance(metadata, dict):
        raise NostrSecretStoreLockedError("Nostr key encryption is not initialized")
    stored = _serialize_secret_store(
        data,
        raw,
        metadata,
        NOSTR_SECRET_STORE_KEY,
    )
    _write_secret_store_raw(stored)


def _companion_vapid_private_key(*, create: bool = False) -> str:
    field = companion_push.VAPID_PRIVATE_KEY_FIELD
    private_key = str(
        _get_secret("COMPANION_VAPID_PRIVATE_KEY", field, default="") or ""
    ).strip()
    if private_key or not create:
        return private_key
    if NOSTR_SECRET_STORE_KEY is None:
        raise NostrSecretStoreLockedError(
            "Waiting for encrypted companion keys to unlock"
        )
    private_key = companion_push.generate_vapid_private_key()
    secrets_data = load_secrets()
    secrets_data[field] = private_key
    save_secrets(secrets_data)
    return private_key


def _companion_vapid_subject() -> str:
    candidate = str(get_lnurl_base_url() or "").strip()
    parsed = urlparse(candidate)
    if parsed.scheme == "https" and parsed.hostname:
        port = f":{parsed.port}" if parsed.port else ""
        return f"https://{parsed.hostname}{port}"
    return "mailto:admin@localhost"


async def _request_lnd_nostr_shared_key(ephemeral_pubkey: bytes) -> bytes:
    _require_lnd_enabled()
    if not LND_REST_URL:
        raise RuntimeError("LND REST is not configured")
    if len(ephemeral_pubkey) != 33:
        raise NostrSecretStoreKeyError("Invalid Nostr encryption public key")
    headers = {
        "Grpc-Metadata-macaroon": _read_macaroon_hex(LND_MACAROON_PATH),
        "Content-Type": "application/json",
    }
    async with httpx.AsyncClient(
        timeout=LND_REST_TIMEOUT,
        verify=_lnd_rest_verify_setting(),
    ) as client:
        response = await client.post(
            f"{LND_REST_URL}/v2/signer/sharedkey",
            headers=headers,
            json={"ephemeral_pubkey": _secret_b64encode(ephemeral_pubkey)},
        )
    response.raise_for_status()
    try:
        payload = response.json()
    except Exception as exc:
        raise RuntimeError("LND returned an unreadable shared-key response") from exc
    shared_key = _secret_b64decode(
        payload.get("shared_key") if isinstance(payload, dict) else None,
        "LND shared key",
    )
    if len(shared_key) != 32:
        raise NostrSecretStoreKeyError("LND returned an invalid shared key")
    return shared_key


def _collect_legacy_nostr_config(logical: dict[str, Any], cfg: dict[str, Any]) -> bool:
    changed = False
    for field in ("nostr_server_privkey", "nostr_notify_nsec"):
        legacy_value = cfg.get(field)
        if (legacy_value not in (None, "") and logical.get(field) not in (None, "")
                and legacy_value != logical[field]):
            continue  # Conflicting keys require explicit recovery.
        if (
            logical.get(field) in (None, "")
            and legacy_value not in (None, "")
        ):
            logical[field] = legacy_value
        if field in cfg:
            cfg.pop(field, None)
            changed = True
    return changed


def _remove_migrated_nostr_config(original, cleaned):
    removed = {key: original[key] for key in ("nostr_server_privkey", "nostr_notify_nsec")
               if key in original and key not in cleaned}
    if not removed:
        return

    def mutate(cfg):
        for key, value in removed.items():
            if key in cfg and cfg[key] != value:
                raise HTTPException(409, "Legacy Nostr configuration changed during migration")
        changed = False
        for key in removed:
            if key in cfg:
                del cfg[key]
                changed = True
        return changed
    mutate_runtime_config(mutate)


def _store_key(metadata: dict[str, Any], shared_key: bytes) -> bytes:
    if metadata.get("version") != NOSTR_SECRET_STORE_VERSION:
        raise NostrSecretStoreKeyError("Unsupported Nostr encryption version")
    salt = _secret_b64decode(metadata.get("salt"), "encryption salt")
    key = _derive_nostr_secret_store_key(shared_key, salt)
    if _decrypt_nostr_secret(metadata.get("check"), key, "__check__") != NOSTR_SECRET_STORE_CHECK:
        raise NostrSecretStoreKeyError("The Nostr secret store belongs to another node or is damaged")
    return key


def _verify_local_nostr_store() -> None:
    from backend.local_secret_key import load_key

    raw = _load_secret_store_raw()
    metadata = raw.get("_encryption")
    if not isinstance(metadata, dict) or metadata.get("provider") != "local-file-v1":
        raise NostrSecretStoreKeyError("The migrated local Nostr store is missing.")
    key = _store_key(metadata, load_key(CONFIG_DIR / "nostr-master.key", existing_store=True))
    _logical_secrets_from_raw(raw, key)


async def _rewrap_nostr_store_for_lnd_deactivation() -> None:
    """Commit the local envelope first. Either envelope can unlock while LND is enabled."""
    global NOSTR_SECRET_STORE_KEY
    from backend.local_secret_key import load_key
    from backend.nwc import secure_client_secrets

    raw = _load_secret_store_raw()
    metadata = raw.get("_encryption")
    local = isinstance(metadata, dict) and metadata.get("provider") == "local-file-v1"
    old_key = None
    if local:
        local_material = load_key(CONFIG_DIR / "nostr-master.key", existing_store=True)
        old_key = _store_key(metadata, local_material)
    elif isinstance(metadata, dict) and metadata.get("provider") == NOSTR_SECRET_STORE_PROVIDER:
        public_key = _secret_b64decode(metadata.get("ephemeral_pubkey"), "LND binding public key")
        # Authenticate the original envelope using the configured node, even
        # if a key was cached before the node connection changed.
        old_key = _store_key(metadata, await _request_lnd_nostr_shared_key(public_key))
    elif "_encryption" in raw or any(name.endswith("_encrypted") for name in raw):
        raise NostrSecretStoreKeyError("Unsupported Nostr secret store format")
    values = _logical_secrets_from_raw(raw, old_key, include_plaintext_for_migration=True)
    cfg = load_config()
    for field in NOSTR_SECRET_FIELDS:
        other = cfg.get(field) or raw.get(field)
        if other and field in values and other != values[field]:
            raise NostrSecretStoreKeyError("Conflicting legacy Nostr keys; restore the original keys")
    original_cfg = copy.deepcopy(cfg)
    clean_config = _collect_legacy_nostr_config(values, cfg)
    signer = str(os.getenv("NOSTR_SERVER_PRIVKEY") or values.get("nostr_server_privkey") or "").strip()
    signer_pubkey = _derive_pubkey_from_privkey_hex(signer)
    if signer and not signer_pubkey:
        raise NostrSecretStoreKeyError("Invalid Nostr signer")
    notify_key = str(os.getenv("NOSTR_NOTIFY_NSEC") or values.get("nostr_notify_nsec") or "").strip()
    if notify_key:
        _normalize_nsec_to_hex(notify_key)
    if not local:
        local_material = load_key(CONFIG_DIR / "nostr-master.key")
        salt = os.urandom(32)
        key = _derive_nostr_secret_store_key(local_material, salt)
        metadata = {
            "version": NOSTR_SECRET_STORE_VERSION,
            "provider": "local-file-v1",
            "ephemeral_pubkey": _secret_b64encode(PrivateKey().public_key.format(compressed=True)),
            "salt": _secret_b64encode(salt),
            "check": _encrypt_nostr_secret(NOSTR_SECRET_STORE_CHECK, key, "__check__"),
        }
    else:
        key = old_key
    # Client keys are separate from the NWC signer. Verify their identities
    # and preserve the connections and wallet ownership byte for byte logically.
    secure_client_secrets(signer_pubkey)
    stored = _serialize_secret_store(values, raw, metadata, key)
    try:
        _write_secret_store_raw(stored)
    finally:
        # replace() may already have succeeded if directory fsync failed.
        if _load_secret_store_raw() == stored:
            NOSTR_SECRET_STORE_KEY = key
    disk = _load_secret_store_raw()
    disk_key = _store_key(
        disk["_encryption"], load_key(CONFIG_DIR / "nostr-master.key", existing_store=True)
    )
    if disk != stored or _logical_secrets_from_raw(disk, disk_key) != values:
        raise NostrSecretStoreKeyError("Could not verify the migrated Nostr secret store")
    if clean_config:
        _remove_migrated_nostr_config(original_cfg, cfg)
    _set_nostr_secret_store_status("unlocked", encrypted=True,
                                  detail="Nostr keys are encrypted and unlocked by a local application key")


async def _unlock_nostr_secret_store_once() -> None:
    global NOSTR_SECRET_STORE_KEY

    async with NOSTR_SECRET_STORE_LOCK:
        if NOSTR_SECRET_STORE_KEY is not None:
            return

        raw = _load_secret_store_raw()
        metadata = raw.get("_encryption")
        is_existing_store = isinstance(metadata, dict)
        local_provider = 'local-file-v1'
        cfg = load_config()
        settings = lightning_backends.state(cfg)
        lnd = settings["lnd"]
        local_required = lnd.get("local_key_required", bool(lnd.get("revision")))
        if local_required and (
            not is_existing_store or metadata.get("provider") != local_provider
        ):
            raise NostrSecretStoreKeyError(
                "The migrated local Nostr store is missing or unreadable. Restore the app backup."
            )
        # Early dual-backend tests may have initialized an empty LND-bound
        # envelope. With no encrypted payload, there is no identity to migrate
        # or decrypt; a standalone installation can initialize its local key.
        # An envelope containing ANY encrypted data must keep its original key.
        if (is_existing_store and metadata.get('version') == NOSTR_SECRET_STORE_VERSION
                and metadata.get('provider') == NOSTR_SECRET_STORE_PROVIDER
                and not _lnd_is_configured()
                and lightning_backends.lnd_enabled(load_config())
                and not any(name.endswith('_encrypted') and value not in (None, '')
                            for name, value in raw.items())):
            raw = {name: value for name, value in raw.items() if name != '_encryption'}
            metadata = None
            is_existing_store = False
        local_mode = (
            metadata.get('provider') == local_provider if is_existing_store
            else bool(settings.get("lifecycle_version")) or not _lnd_is_enabled(cfg)
        )

        if is_existing_store:
            if (
                metadata.get("version") != NOSTR_SECRET_STORE_VERSION
                or metadata.get("provider") not in {NOSTR_SECRET_STORE_PROVIDER, local_provider}
            ):
                raise NostrSecretStoreKeyError(
                    "The Nostr secret store uses an unsupported encryption format"
                )
            ephemeral_pubkey = _secret_b64decode(
                metadata.get("ephemeral_pubkey"), "LND binding public key"
            )
            salt = _secret_b64decode(metadata.get("salt"), "encryption salt")
        else:
            ephemeral_key = PrivateKey()
            ephemeral_pubkey = ephemeral_key.public_key.format(compressed=True)
            salt = os.urandom(32)
            metadata = {
                "version": NOSTR_SECRET_STORE_VERSION,
                "provider": local_provider if local_mode else NOSTR_SECRET_STORE_PROVIDER,
                "ephemeral_pubkey": _secret_b64encode(ephemeral_pubkey),
                "salt": _secret_b64encode(salt),
            }

        if len(ephemeral_pubkey) != 33 or len(salt) < 16:
            raise NostrSecretStoreKeyError("Invalid Nostr encryption metadata")

        if local_mode:
            from backend.local_secret_key import load_key
            try:
                shared_key = load_key(CONFIG_DIR / 'nostr-master.key', existing_store=is_existing_store)
            except RuntimeError as exc:
                raise NostrSecretStoreKeyError(str(exc)) from None
        else:
            async with _lnd_access():
                shared_key = await _request_lnd_nostr_shared_key(ephemeral_pubkey)
        encryption_key = _derive_nostr_secret_store_key(shared_key, salt)

        if is_existing_store:
            check_value = _decrypt_nostr_secret(
                metadata.get("check"), encryption_key, "__check__"
            )
            if check_value != NOSTR_SECRET_STORE_CHECK:
                raise NostrSecretStoreKeyError(
                    "The Nostr secret store belongs to another LND node or is damaged"
                )
        else:
            metadata["check"] = _encrypt_nostr_secret(
                NOSTR_SECRET_STORE_CHECK,
                encryption_key,
                "__check__",
            )

        logical = _logical_secrets_from_raw(
            raw,
            encryption_key,
            include_plaintext_for_migration=True,
        )
        cfg = load_config()
        original_cfg = copy.deepcopy(cfg)
        clean_config = _collect_legacy_nostr_config(logical, cfg)
        stored = _serialize_secret_store(
            logical,
            raw,
            metadata,
            encryption_key,
        )
        _write_secret_store_raw(stored)
        legacy_cleanup_error = False
        try:
            if clean_config:
                _remove_migrated_nostr_config(original_cfg, cfg)
        except Exception:
            # The encrypted copy is already safe. Retry legacy cleanup on the
            # next application start without withholding notification access.
            legacy_cleanup_error = True

        NOSTR_SECRET_STORE_KEY = encryption_key
        provider_detail = 'a local application key' if local_mode else 'LND'
        _set_nostr_secret_store_status(
            "unlocked",
            encrypted=True,
            detail=(
                f"Nostr keys are encrypted and unlocked by {provider_detail}; legacy config cleanup will retry after restart"
                if legacy_cleanup_error
                else f"Nostr keys are encrypted and unlocked by {provider_detail}"
            ),
        )


async def _nostr_secret_store_unlock_loop() -> None:
    while NOSTR_SECRET_STORE_KEY is None:
        try:
            await _unlock_nostr_secret_store_once()
        except NostrSecretStoreKeyError as exc:
            _set_nostr_secret_store_status(
                "error",
                encrypted=bool(
                    _load_json_file(SECRETS_JSON_PATH).get("_encryption")
                ),
                detail=str(exc),
            )
            print(f"[Nostr keys] {exc}", flush=True)
            await asyncio.sleep(60)
            continue
        except Exception:
            _set_nostr_secret_store_status(
                "waiting_for_lnd",
                encrypted=bool(
                    _load_json_file(SECRETS_JSON_PATH).get("_encryption")
                ),
                detail="Waiting for encrypted Nostr keys to unlock",
            )
            await asyncio.sleep(10)
            continue

        print("[Nostr keys] encrypted secret store unlocked", flush=True)
        try:
            await reload_nwc_runtime()
        except Exception as exc:
            print(f"[NWC] reload after Nostr key unlock failed: {exc}", flush=True)


async def _reset_nostr_secret_store_for_current_lnd() -> None:
    global NOSTR_SECRET_STORE_KEY

    try:
        raw = _load_secret_store_raw()
    except NostrSecretStoreKeyError:
        raw = {}
    preserved = {
        name: value
        for name, value in raw.items()
        if name != "_encryption"
        and not name.endswith("_encrypted")
        and name not in NOSTR_SECRET_FIELDS
    }
    _write_secret_store_raw(preserved)
    NOSTR_SECRET_STORE_KEY = None
    _set_nostr_secret_store_status(
        "starting",
        encrypted=False,
        detail="Creating a new encrypted Nostr key store for this LND node",
    )
    await _unlock_nostr_secret_store_once()
    await reload_nwc_runtime()


def _initialize_nostr_notification_keys(nsec: str) -> bool:
    secrets_data = load_secrets()
    existing_server_privkey = str(
        _get_secret("NOSTR_SERVER_PRIVKEY", "nostr_server_privkey", default="")
        or ""
    ).strip().lower()

    server_signer_created = False
    if not existing_server_privkey:
        secrets_data["nostr_server_privkey"] = _generate_nostr_private_key_hex()
        server_signer_created = True

    secrets_data["nostr_notify_nsec"] = nsec
    save_secrets(secrets_data)
    return server_signer_created



@app.post("/api/admin/nostr-notify-key")
async def api_admin_nostr_notify_key(request: StarletteRequest):
    if _is_pay_ui_enabled() and not _is_pay_session_valid(request):
        raise HTTPException(status_code=401, detail="Authentication required")
    if _is_pay_ui_enabled():
        _require_csrf(request)

    data = await request.json()
    nsec = str(data.get("notify_nsec") or "").strip()

    if not nsec:
        raise HTTPException(status_code=400, detail="notify_nsec is required")

    try:
        _normalize_nsec_to_hex(nsec)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid nsec")

    if NOSTR_SECRET_STORE_KEY is None:
        raise HTTPException(
            status_code=503,
            detail="Waiting for encrypted Nostr keys to unlock",
        )

    server_signer_created = _initialize_nostr_notification_keys(nsec)
    if zap_notifications.policy(load_config())["mode"] in zap_notifications.LOCAL_MODES:
        if relay := getattr(app.state, "local_nwc_relay", None):
            await asyncio.shield(relay.refresh_access())
    return {
        "ok": True,
        "server_signer_created": server_signer_created,
        "status": _get_nostr_admin_status(),
    }


def _notify_key_removal_availability(configured):
    if str(os.getenv("NOSTR_NOTIFY_NSEC") or "").strip():
        return "environment"
    if NOSTR_SECRET_STORE_KEY is None:
        return "locked"
    if load_config().get("nostr_notify_nsec"):
        return "legacy"
    return "available" if configured else "missing"


class NotifyKeyRemoval(setup_config.SetupInput):
    confirmed: StrictBool
    pubkey: str = Field(pattern=r"^[0-9a-f]{64}$")


@app.post("/api/admin/nostr-notify-key/remove")
async def api_admin_nostr_notify_key_remove(payload: NotifyKeyRemoval, request: StarletteRequest):
    require_pay_auth(request)
    _require_csrf(request)
    _assert_no_pending_privacy_cleanup()
    if not payload.confirmed:
        raise HTTPException(422, detail={"code":"notification_key.confirm_required"})
    async with NOSTR_SECRET_STORE_LOCK:
        require_pay_auth(request)
        _assert_no_pending_privacy_cleanup()
        availability = _notify_key_removal_availability(True)
        if availability != "available":
            raise HTTPException(409,detail={"code":"notification_key."+availability},headers=_no_store_headers())
        try:
            raw = _load_secret_store_raw()
            key = NOSTR_SECRET_STORE_KEY
            # Strict verification; never reconstruct the store from a
            # fail-open logical projection. Leave all other byte values intact.
            logical = _logical_secrets_from_raw(raw, key)
            if raw.get("nostr_notify_nsec"):
                raise HTTPException(409,detail={"code":"notification_key.legacy"})
            current = logical.get("nostr_notify_nsec")
            if not current or _derive_pubkey_from_privkey_hex(_normalize_nostr_private_key(current)) != payload.pubkey:
                raise HTTPException(409,detail={"code":"notification_key.changed"})
            raw.pop("nostr_notify_nsec_encrypted")
            _write_secret_store_raw(raw)
        except (NostrSecretStoreKeyError, OSError, ValueError, KeyError):
            raise HTTPException(503,detail={"code":"notification_key.failed"},headers=_no_store_headers()) from None
    # The existing fallback to the app notification signer and access policy
    # remains unchanged. Never roll back or re-save another private key.
    try:
        refreshed = await _refresh_nostr_identity_access()
    except Exception:
        refreshed = False
    return JSONResponse({"ok":True,"access_refreshed":bool(refreshed),
        "status":_get_nostr_admin_status()},headers=_no_store_headers())


@app.post("/api/admin/nostr-server-key/generate")
async def api_admin_nostr_server_key_generate(request: StarletteRequest):
    if _is_pay_ui_enabled() and not _is_pay_session_valid(request):
        raise HTTPException(status_code=401, detail="Authentication required")
    if _is_pay_ui_enabled():
        _require_csrf(request)

    if str(os.getenv("NOSTR_SERVER_PRIVKEY") or "").strip():
        raise HTTPException(
            status_code=409,
            detail=(
                "The app signer is managed by NOSTR_SERVER_PRIVKEY and cannot "
                "be regenerated in the UI"
            ),
        )

    if NOSTR_SECRET_STORE_KEY is None:
        raise HTTPException(
            status_code=503,
            detail="Waiting for encrypted Nostr keys to unlock",
        )

    privkey_hex = _generate_nostr_private_key_hex()
    secrets_data = load_secrets()
    secrets_data["nostr_server_privkey"] = privkey_hex
    save_secrets(secrets_data)

    if relay := getattr(app.state, "local_nwc_relay", None):
        await asyncio.shield(relay.refresh_access())
    return {"ok": True, "status": _get_nostr_admin_status()}

@app.get("/api/debug/pending-zaps")
def debug_zaps(request: StarletteRequest):
    require_pay_auth(request)
    return _get_pending_zaps()



@app.post("/api/admin/nwc/unlock")
async def api_admin_nwc_unlock(payload: NwcUnlockRequest, request: StarletteRequest):
    require_pay_auth(request)

    password = (payload.password or "").strip()
    if not password:
        raise HTTPException(status_code=401, detail="Password required")

    configured_hash = _get_ui_password_hash()
    if not configured_hash:
        raise HTTPException(status_code=400, detail="No Pay UI password configured")

    ip = _client_ip(request)
    locked, remaining, valid, _ = await _password_attempt_async(ip, password, configured_hash)
    if locked:
        raise HTTPException(
            status_code=429,
            detail=f"Too many password attempts. Try again in {remaining}s.",
        )
    if not valid:
        raise HTTPException(status_code=401, detail="Invalid password")

    if configured_hash != _get_ui_password_hash():
        raise HTTPException(409, "Password changed. Please sign in again.")
    require_pay_auth(request)

    with _UI_SESSION_LOCK:
        pay_token = _get_pay_session_token(request)
        token, _ = _issue_nwc_session(configured_hash, pay_token)
        # Re-unlock replaces this browser's previous NWC token, not other sessions.
        _remove_ui_session(NWC_SESSIONS, _get_nwc_session_token(request))
        cookie_expiry = PAY_SESSIONS[pay_token]["expires_at"]
        resp = JSONResponse({"ok": True, **_nwc_session_snapshot(NWC_SESSIONS[token])},
                            headers=_no_store_headers())
    cookie_policy.set_ui_cookie(
        resp, NWC_COOKIE_NAME, token, secure=_secure_ui_cookies(request),
        max_age=max(0, cookie_expiry - int(time.time())),
    )
    return resp


@app.post("/api/admin/nwc/lock")
async def api_admin_nwc_lock(request: StarletteRequest):
    require_pay_auth(request)

    token = _read_nwc_session_token(request)
    _remove_ui_session(NWC_SESSIONS, token)

    resp = JSONResponse({"ok": True}, headers=_no_store_headers())
    cookie_policy.delete_ui_cookie(resp, NWC_COOKIE_NAME, secure=_secure_ui_cookies(request))
    return resp

def _nwc_session_snapshot(meta: dict) -> dict:
    return {"expires_in": max(0, meta["expires_at"] - time.time()),
            "timeout_minutes": meta["timeout_minutes"],
            "session_revision": meta["session_revision"]}


def _current_nwc_session(request: StarletteRequest) -> dict:
    # Called under the session lock so logout/expiry cannot race a renewal.
    require_nwc_auth(request)
    return NWC_SESSIONS[_get_nwc_session_token(request)]


@app.get("/api/admin/nwc/session")
def api_admin_nwc_session(request: StarletteRequest):
    with _UI_SESSION_LOCK:
        return JSONResponse(_nwc_session_snapshot(_current_nwc_session(request)),
                            headers=_no_store_headers())


@app.post("/api/admin/nwc/activity")
def api_admin_nwc_activity(request: StarletteRequest):
    with _UI_SESSION_LOCK:
        meta = _current_nwc_session(request)
        now = int(time.time())
        # Bounded write frequency even if several tabs report activity.
        if meta["timeout_minutes"] and now - meta["last_activity_at"] >= 5:
            meta["last_activity_at"] = now
            _set_nwc_expiry(meta, PAY_SESSIONS[meta["pay_session_token"]], meta["timeout_minutes"])
        elif not meta["timeout_minutes"]:
            # Record actual activity for a subsequent change back to a finite timeout.
            meta["last_activity_at"] = now
        return JSONResponse(_nwc_session_snapshot(meta), headers=_no_store_headers())


@app.patch("/api/admin/nwc/auto-lock")
def api_admin_nwc_auto_lock(payload: NwcAutoLockRequest, request: StarletteRequest):
    if payload.minutes not in NWC_AUTO_LOCK_OPTIONS:
        raise HTTPException(422, "Invalid NWC auto-lock duration")
    with _UI_SESSION_LOCK:
        meta = _current_nwc_session(request)
        def change(cfg):
            current_hash = str(cfg.get("ui_password_hash", "")).strip() or (
                _hash_password(PAY_UI_PASSWORD) if PAY_UI_PASSWORD else "")
            if current_hash != meta["password_hash"] or meta["expires_at"] <= time.time():
                raise HTTPException(401, "NWC unlock required")
            cfg[backend_config.NWC_AUTO_LOCK_KEY] = payload.minutes
            return True
        # Use the dedicated atomic config mutation; do not overwrite other settings.
        try:
            mutate_runtime_config(change)
        except (OSError, ValueError):
            # A failure after rename can leave the new value on disk. Do not
            # retain an unlock under potentially superseded security settings.
            NWC_SESSIONS.clear()
            raise HTTPException(503, "NWC auto-lock setting could not be confirmed") from None
        now = int(time.time())
        _prune_ui_sessions(PAY_SESSIONS, now)
        _prune_ui_sessions(NWC_SESSIONS, now)
        caller_live = NWC_SESSIONS.get(_get_nwc_session_token(request)) is meta
        if caller_live:
            meta["last_activity_at"] = now
        for token, session in list(NWC_SESSIONS.items()):
            parent = PAY_SESSIONS.get(session.get("pay_session_token"))
            if not parent:
                NWC_SESSIONS.pop(token, None)
                continue
            _set_nwc_expiry(session, parent, payload.minutes)
        _prune_ui_sessions(NWC_SESSIONS, now)
        if not caller_live:
            raise HTTPException(401, "NWC unlock required")
        return JSONResponse(_nwc_session_snapshot(meta), headers=_no_store_headers())


def _augment_nwc_budget_info(item: dict[str, Any]) -> dict[str, Any]:
    limits = item.get("limits") or {}
    usage = nwc_budget.BudgetStore(_db_conn).read_summary(item)

    budget_limit_sat = nwc_budget.periodic_limit_sat(limits)
    budget_spent_sat = int(usage.get("spent_sat") or 0)
    budget_remaining_sat = None if budget_limit_sat is None else max(budget_limit_sat - budget_spent_sat, 0)

    item["budget_limit_sat"] = budget_limit_sat or 0
    item["budget_spent_sat"] = budget_spent_sat
    item["budget_remaining_sat"] = budget_remaining_sat

    return item

@app.get("/api/admin/nwc/connections")
async def api_admin_nwc_connections(request: StarletteRequest):
    require_pay_auth(request)
    require_nwc_auth(request)

    try:
        items = list_nwc_connections()
    except (OSError, RuntimeError, ValueError):
        raise HTTPException(503, "NWC client keys could not be unlocked. Restore the local key and connections from backup.") from None
    current_signer = _nostr_server_pubkey_hex()
    statuses = relay_activation_statuses(
        items, getattr(app.state, "local_nwc_relay", None), load_config(), current_signer,
        control_busy=app.state.relay_control_lock.locked(),
    )
    out = []
    pending_pair = getattr(app.state, "pending_integrated_nwc_pair", None)
    for item in items:
        if pending_pair is not None and item.get("id") == pending_pair:
            continue
        item_copy = dict(item)
        stored_signer = str(item.get("wallet_service_pubkey") or "").strip().lower()
        item_copy["signer_mismatch"] = bool(
            current_signer and stored_signer
            and stored_signer != current_signer.lower()
        )
        try:
            item_copy = _augment_nwc_budget_info(item_copy)
        except (OSError, sqlite3.Error, ValueError, KeyError):
            raise HTTPException(503, 'Durable NWC budget unavailable. Restore the complete app data; usage was not reset.') from None
        item_copy["relay_activation_status"] = statuses[item["id"]]
        # Preserve the existing authorized record contract. Do not generate a
        # presentation URI while activation is unconfirmed.
        item_copy["uri"] = (build_nwc_uri(item_copy)
            if statuses[item["id"]] in ("configured", "disabled") else "")
        item_copy["client_secret_masked"] = (
            item_copy.get("client_secret", "")[:8] + "…" if item_copy.get("client_secret") else ""
        )
        out.append(item_copy)
    with _UI_SESSION_LOCK:
        require_nwc_auth(request)
        session = NWC_SESSIONS.get(_get_nwc_session_token(request))
        lease = _nwc_session_snapshot(session) if session else {"expires_in": 0}
    return JSONResponse({"connections": out, **lease}, headers=_no_store_headers())


async def _ensure_nostr_server_key_for_nwc(*, for_zaps=False) -> str:
    """Bootstrap only the internal signer, without requiring a profile nsec."""
    existing = _nostr_server_pubkey_hex()
    if existing:
        return existing
    try:
        await _unlock_nostr_secret_store_once()
    except NostrSecretStoreKeyError as exc:
        _set_nostr_secret_store_status('error', encrypted=True, detail=str(exc))
        raise HTTPException(503, f'Cannot unlock the existing Nostr key store: {exc}') from None
    except Exception:
        _set_nostr_secret_store_status(
            'waiting_for_lnd', encrypted=True,
            detail='The existing Nostr key store needs its original LND to unlock.',
        )
        raise HTTPException(503, 'The existing Nostr key store needs its original LND to unlock. '
                            'Its keys have been preserved; do not reset them to create NWC.') from None
    async with NOSTR_SECRET_STORE_LOCK:
        existing = _nostr_server_pubkey_hex()
        if existing:
            return existing
        if list_nwc_connections():
            raise HTTPException(409, 'Existing NWC connections have no available server key. '
                                'Restore the original key store before creating a connection.')
        if for_zaps:
            pending = load_config().get("pending_zaps") or {}
            if not isinstance(pending, dict) or any(not _zap_is_terminal(item) for item in pending.values()):
                raise HTTPException(409, 'Restore the original signer for pending Zap receipts.')
        # Read strictly: never turn an unreadable key store into an empty one.
        values = _logical_secrets_from_raw(_load_secret_store_raw(), NOSTR_SECRET_STORE_KEY)
        values['nostr_server_privkey'] = _generate_nostr_private_key_hex()
        save_secrets(values)
        return _nostr_server_pubkey_hex()


# All NWC store mutations serialize with relay configuration/lifecycle changes.
# Also available for direct route calls without running the application lifespan.
app.state.relay_control_lock = asyncio.Lock()


async def _create_external_nwc_pair(relay, payload, request, wallet_service_pubkey):
    async with app.state.relay_control_lock:
        require_nwc_auth(request)
        if relay and relay.enabled and relay.uses_endpoint(payload.relay_url.strip()):
            raise HTTPException(409, "Select the integrated relay explicitly to use this endpoint.")
        item = _store_nwc_pair(payload, wallet_service_pubkey, payload.relay_url)
        await reload_nwc_runtime()
        return item


@app.post("/api/admin/nwc/connections")
async def api_admin_nwc_connections_create(
    payload: NwcConnectionCreateRequest,
    request: StarletteRequest,
):
    require_pay_auth(request)
    require_nwc_auth(request)

    try:
        nwc_budget.validate_payment_budget(payload.allow_pay_invoice, {
            "budget_period": payload.budget_period,
            "budget_amount_sat": payload.budget_amount_sat,
        })
    except nwc_budget.BudgetEditInvalid as exc:
        raise HTTPException(422, str(exc)) from None

    relay = getattr(app.state, "local_nwc_relay", None)
    if payload.relay_source == "integrated":
        if relay is None:
            raise HTTPException(503, "relay.nwc_start_failed")
        if not _relay_address_for_request(relay, request):
            raise HTTPException(409, "relay.nwc_address_unavailable")
    elif relay and relay.enabled and relay.uses_endpoint(payload.relay_url.strip()):
        raise HTTPException(409, "Select the integrated relay explicitly to use this endpoint.")
    backend_id = lightning_backends.nwc_creation_backend(
        load_config(), payload.backend_id, lnd_configured=_lnd_is_configured())
    payload = payload.model_copy(update={"backend_id": backend_id})
    wallet_service_pubkey = await _ensure_nostr_server_key_for_nwc()
    if payload.relay_source == "integrated":
        # Keep the transaction and its lifecycle lock together if the request disconnects.
        item = await asyncio.shield(_create_integrated_nwc_pair(relay, payload, request, wallet_service_pubkey))
    else:
        item = await asyncio.shield(_create_external_nwc_pair(relay, payload, request, wallet_service_pubkey))
    return {"ok": True, "connection": {**item, "uri": build_nwc_uri(item)}}


async def _create_integrated_nwc_pair(relay, payload, request, wallet_service_pubkey):
    async with app.state.relay_control_lock:
        require_nwc_auth(request)
        relay_url = _relay_address_for_request(relay, request)
        if not relay_url:
            raise HTTPException(409, "relay.nwc_address_unavailable")
        existing = sum(relay.owns_connection(item) for item in load_connection_metadata())
        if existing >= MAX_CONNECTIONS_PER_SUBSCRIPTION:
            raise HTTPException(409, "The integrated relay has reached its NWC connection limit.")

        activating = not relay.enabled
        if activating and relay.legacy_loopback:
            raise HTTPException(503, "relay.nwc_start_failed")
        item = None
        try:
            if activating:
                relay.enabled = True
            if relay.status()["state"] != "ready":
                if not relay.supervising:
                    _start_local_nwc_relay(relay)
                try:
                    ready = relay.supervising and await asyncio.wait_for(relay.wait_ready(), timeout=16)
                except TimeoutError:
                    ready = False
                if not ready:
                    raise HTTPException(503, "relay.nwc_start_failed")

            require_nwc_auth(request)
            item = _store_nwc_pair(payload, wallet_service_pubkey, relay_url, relay=relay)
            app.state.pending_integrated_nwc_pair = item["id"]
            await reload_nwc_runtime()
            client = None if relay.legacy_loopback else item["client_pubkey"]
            if not await relay.refresh_access(required_client=client):
                raise HTTPException(503, "relay.nwc_pair_failed")
            require_nwc_auth(request)
            if activating:
                _save_local_relay_fields({RELAY_ENABLED_KEY: True})
            return item
        except BaseException:
            try:
                if item is not None:
                    delete_nwc_connection(item["id"])
                    if not activating:
                        await reload_nwc_runtime()
            finally:
                if activating:
                    relay.enabled = False
                    await relay.close()
                    await sync_local_nwc_runtime(relay)
            raise
        finally:
            app.state.pending_integrated_nwc_pair = None


def _store_nwc_pair(payload, wallet_service_pubkey, relay_url, *, relay=None):
    cfg = load_config()
    backend_id = lightning_backends.nwc_creation_backend(
        cfg, payload.backend_id, lnd_configured=_lnd_is_configured())
    shared_ingress = bool(relay and relay.shared_bridge.issue_for(relay_url))
    if relay and relay.shared_bridge.origin == relay_url and not shared_ingress:
        raise HTTPException(409, "relay.nwc_address_unavailable")
    return create_nwc_connection(
        backend_id=backend_id,
        wallet_service_pubkey=wallet_service_pubkey,
        name=payload.name,
        relay_url=relay_url,
        integrated_relay=relay is not None,
        relay_runtime_url=relay.url if relay else None,
        secured_relay=relay is not None and not relay.legacy_loopback,
        shared_relay_ingress=shared_ingress,
        allow_get_info=payload.allow_get_info,
        allow_get_balance=payload.allow_get_balance,
        allow_pay_invoice=payload.allow_pay_invoice,
        max_payment_sat=payload.max_payment_sat,
        budget_period=payload.budget_period,
        budget_amount_sat=payload.budget_amount_sat,
    )


def _nwc_edit_fields(payload):
    return {
        "name": payload.name,
        "permissions": {
            "get_info": payload.allow_get_info,
            "get_balance": payload.allow_get_balance,
            "pay_invoice": payload.allow_pay_invoice,
        },
        "limits": {
            "max_payment_sat": payload.max_payment_sat,
            "budget_period": payload.budget_period,
            "budget_amount_sat": payload.budget_amount_sat,
        },
    }


@app.patch("/api/admin/nwc/connections/{connection_id}")
async def api_admin_nwc_connections_edit(
    connection_id: str, payload: NwcConnectionEditRequest, request: StarletteRequest,
):
    require_pay_auth(request)
    require_nwc_auth(request)

    async with app.state.relay_control_lock:
        require_nwc_auth(request)
        try:
            nwc_budget.BudgetStore(_db_conn).edit_connection(
                connection_id, revision=payload.revision, **_nwc_edit_fields(payload),
            )
        except KeyError:
            raise HTTPException(404, "NWC connection not found") from None
        except nwc_budget.BudgetEditConflict:
            raise HTTPException(409, "NWC settings changed. Reload the connection before editing.") from None
        except nwc_budget.BudgetEditInvalid as exc:
            raise HTTPException(422, str(exc)) from None
        except (OSError, sqlite3.Error, ValueError):
            raise HTTPException(503, "NWC connection settings could not be updated safely.") from None
        return JSONResponse({"ok": True}, headers=_no_store_headers())


@app.post("/api/admin/nwc/connections/{connection_id}/toggle")
async def api_admin_nwc_connections_toggle(connection_id: str, request: StarletteRequest):
    require_pay_auth(request)
    require_nwc_auth(request)

    item = await asyncio.shield(_mutate_nwc_connection(connection_id, request, toggle=True))
    return {"ok": True, "connection": {
        **item,
        "uri": build_nwc_uri(item),
        "limits": item.get("limits", {
            "max_payment_sat": 1000,
            "daily_budget_sat": 5000
        })
    }}


@app.delete("/api/admin/nwc/connections/{connection_id}")
async def api_admin_nwc_connections_delete(connection_id: str, request: StarletteRequest):
    require_pay_auth(request)
    require_nwc_auth(request)

    await asyncio.shield(_mutate_nwc_connection(connection_id, request, toggle=False))
    return {"ok": True}


async def _mutate_nwc_connection(connection_id, request, *, toggle):
    async with app.state.relay_control_lock:
        require_nwc_auth(request)
        try:
            item = (toggle_nwc_connection(connection_id) if toggle
                    else delete_nwc_connection(connection_id))
        except KeyError:
            raise HTTPException(404, "NWC connection not found") from None
        await reload_nwc_runtime()
        return item


def _nwc_relay_target(payload, item, relay, request, *, require_shared_ready=True):
    url = payload.relay_url
    try:
        _validate_nostr_relay_url(url, 2048)
        if "\\" in url:
            raise ValueError("invalid relay URL")
        # Use the same WebSocket URI parser the NWC runtime uses.
        from websockets.uri import parse_uri
        parse_uri(url)
    except (ValueError, UnicodeError, websockets.exceptions.InvalidURI):
        raise HTTPException(422, "Invalid NWC relay address.") from None

    if payload.relay_source == "external":
        # A private external relay is an authorized configuration, not a
        # public diagnostic target. Never probe arbitrary addresses here.
        def authority(value):
            # Compare equivalent IP literals without a DNS query (including
            # Docker's mapped IPv6 and legacy numeric loopback spellings).
            import ipaddress
            import socket
            parts = urlsplit(value)
            host = (parts.hostname or "").rstrip(".")
            try:
                address = ipaddress.ip_address(host)
            except ValueError:
                try:
                    address = ipaddress.IPv4Address(socket.inet_aton(host))
                except OSError:
                    address = None
            if address is not None:
                address = getattr(address, "ipv4_mapped", None) or address
                host = "localhost" if address.is_loopback or address.is_unspecified else str(address)
            return host, parts.port or (443 if parts.scheme == "wss" else 80)

        reserved = []
        if relay:
            reserved.extend((relay.url, relay.local_client_address, relay.public_wss_url,
                             relay.shared_bridge.origin))
        if item.get("relay_source") == "integrated":
            reserved.extend((item.get("relay_url"), item.get("relay_runtime_url")))
        if ((relay and relay.uses_endpoint(url))
                or any(authority(endpoint) == authority(url) for endpoint in reserved if endpoint)):
            raise HTTPException(409, "Select the integrated relay explicitly to use this endpoint.")
        if item.get("relay_source") != "integrated" and item.get("relay_url") == url:
            return relay_assignment(item)
        return {"relay_url": url}

    if relay is None or url != _relay_address_for_request(relay, request):
        raise HTTPException(409, "relay.nwc_address_unavailable")
    target = {"relay_url": url, "relay_source": "integrated"}
    if relay.url != url:
        target["relay_runtime_url"] = relay.url
    if not relay.legacy_loopback:
        target["relay_access"] = PAIR_RELAY_ACCESS
        if relay.shared_bridge.origin == url:
            if require_shared_ready and not relay.shared_bridge.issue_for(url):
                raise HTTPException(409, "relay.nwc_address_unavailable")
            target["shared_relay_ingress"] = "shared-domain-v1"
    if (item.get("relay_source") == "integrated" and relay.owns_connection(item)
            and item.get("relay_url") == url
            and item.get("relay_access") == target.get("relay_access")
            and item.get("shared_relay_ingress") == target.get("shared_relay_ingress")):
        # A secured pair belongs to the instance, not its historical runtime port.
        return relay_assignment(item)
    if relay.legacy_loopback and item.get("relay_source") == "integrated":
        raise HTTPException(409, "The legacy loopback relay cannot revoke a previous client address.")
    if not relay.owns_connection(item) and sum(
        relay.owns_connection(other) for other in load_connection_metadata()
    ) >= MAX_CONNECTIONS_PER_SUBSCRIPTION:
        raise HTTPException(409, "The integrated relay has reached its NWC connection limit.")
    return target


@app.post("/api/admin/nwc/connections/{connection_id}/relay")
async def api_admin_nwc_connections_reassign(
    connection_id: str, payload: NwcRelayReassignmentRequest, request: StarletteRequest,
):
    require_pay_auth(request)
    require_nwc_auth(request)
    _require_csrf(request)
    return await asyncio.shield(_reassign_nwc_connection(connection_id, payload, request))


async def _reassign_nwc_connection(connection_id, payload, request):
    async with app.state.relay_control_lock:
        # LND deactivation can rewrap the global Nostr/NWC store. Its existing
        # maintenance gate also applies to a Phoenix-bound pair's metadata.
        with lightning_backends.lnd_operation():
            return await _reassign_nwc_connection_locked(connection_id, payload, request)


async def _reassign_nwc_connection_locked(connection_id, payload, request):
    relay = getattr(app.state, "local_nwc_relay", None)
    settings = _nwc_edit_fields(payload.settings) if payload.settings is not None else None

    def validate(*, require_shared_ready=True):
        require_nwc_auth(request)
        try:
            item = get_nwc_connection(connection_id)
        except (OSError, ValueError, RuntimeError, KeyError):
            raise HTTPException(503, "NWC connection could not be read safely.") from None
        if item is None:
            raise HTTPException(404, "NWC connection not found")
        if item.get("settings_revision", 0) != payload.revision:
            raise HTTPException(409, "NWC settings changed. Reload the connection before editing.")
        signer = _nostr_server_pubkey_hex()
        if not signer or item.get("wallet_service_pubkey") != signer:
            raise HTTPException(409, "Restore the original NWC signer before changing the relay.")
        client = _derive_pubkey_from_privkey_hex(item.get("client_secret") or "")
        if not client or client != item.get("client_pubkey"):
            raise HTTPException(409, "Restore the original NWC client key before changing the relay.")
        if settings is not None:
            try:
                nwc_budget.validate_connection_edit(item, permissions=settings["permissions"],
                                                    limits=settings["limits"])
            except nwc_budget.BudgetEditInvalid as exc:
                raise HTTPException(422, str(exc)) from None
        target = _nwc_relay_target(payload, item, relay, request,
                                   require_shared_ready=require_shared_ready)
        if (require_shared_ready and payload.relay_source == "integrated"
                and item.get("enabled", True) and relay_assignment(item) != target
                and relay.status()["state"] != "ready"):
            raise HTTPException(503, "relay.nwc_start_failed")
        return item, target

    old, target = validate(require_shared_ready=False)
    activating = bool(payload.relay_source == "integrated" and old.get("enabled", True)
                      and relay and not relay.enabled and relay_assignment(old) != target)
    activation_saved = False

    def persist_activation():
        nonlocal activation_saved
        _save_local_relay_fields({RELAY_ENABLED_KEY: True})
        activation_saved = True

    try:
        if activating:
            if relay.legacy_loopback:
                raise HTTPException(503, "relay.nwc_start_failed")
            relay.enabled = True
        if (payload.relay_source == "integrated" and old.get("enabled", True)
                and relay.enabled and relay.status()["state"] != "ready"):
            if not relay.supervising:
                _start_local_nwc_relay(relay)
            try:
                ready = relay.supervising and await asyncio.wait_for(relay.wait_ready(), timeout=16)
            except TimeoutError:
                ready = False
            if not ready:
                raise HTTPException(503, "relay.nwc_start_failed")
        current, status = await reassign_nwc_relay(
            connection_id, payload.revision, validate, relay,
            activate=persist_activation if activating else None, settings=settings,
        )
    finally:
        if activating and not activation_saved:
            # The config write may have renamed before reporting a failure.
            relay.enabled = load_config().get(RELAY_ENABLED_KEY) is True
            if not relay.enabled:
                await relay.close()
                await sync_local_nwc_runtime(relay)

    # A session may expire while draining an in-flight wallet operation.
    # Only an authenticated caller receives the updated pairing URI.
    require_nwc_auth(request)
    ok = status in ("changed", "unchanged")
    target_saved = current is not None and relay_assignment(current) == target
    if settings is not None:
        relay_changed = relay_assignment(old) != target
        changed = relay_changed or not nwc_settings_match(old, settings)
        target_saved = (target_saved and nwc_settings_match(current, settings)
                        and current.get("settings_revision", 0) == payload.revision + int(changed)
                        and current.get("relay_generation", 0) == old.get("relay_generation", 0) + int(relay_changed)
                        and current.get("enabled", True) == old.get("enabled", True))
        # Never report a partially matching record as the complete target.
        stored_state = "target" if target_saved else "previous" if current == old else "unknown"
    else:
        stored_state = "unknown" if current is None else "target" if target_saved else "previous"
    result = {"ok": ok, "status": status, "stored_state": stored_state}
    if current is not None:
        activation = relay_activation_statuses(
            [current], relay, load_config(), _nostr_server_pubkey_hex(),
        )[current["id"]]
        if status in ("store_unconfirmed", "store_unknown"):
            activation = "recovery_required"
        elif status == "runtime_pending" and activation != "recovery_required":
            activation = "pending"
        result["connection"] = {
            "id": current["id"], "enabled": current.get("enabled", True),
            "revision": current.get("settings_revision", 0),
            "relay_generation": current.get("relay_generation", 0),
            "relay_accept_after": current.get("relay_accept_after", 0),
            **relay_assignment(current), "uri": build_nwc_uri(current),
            "relay_activation_status": activation,
        }
        if settings is not None:
            result["connection"].update(name=current.get("name", "NWC Connection"), permissions=current.get("permissions") or {},
                                        limits=current.get("limits") or {})
    return JSONResponse(result, status_code=200 if ok else 503, headers=_no_store_headers())


# ===== END ZAP EVENTS =====


from .nwc_runtime import (
    start_nwc_runtime, reload_nwc_runtime, reconcile_nwc_budgets,
    sync_local_nwc_runtime, relay_access_pairs, reassign_nwc_relay, relay_activation_statuses, nwc_settings_match,
)

# Shared by Docker, Umbrel and StartOS; wallet details require the Pay session.
from backend.wallet import router as wallet_router
import sys as _sys
_wallet_api_router = wallet_router(_sys.modules[__name__])
app.include_router(_wallet_api_router)
