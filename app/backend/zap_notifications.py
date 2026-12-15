"""Opt-in relay projection of app-authorized, encrypted Zap notifications."""

import hashlib
import json
import re
import time

from .config import RELAY_NOTIFICATIONS_KEY as POLICY_KEY
from .bolt11_signatures import verify_invoice_signature


DEFAULT_MODE = "external"
LOCAL_MODES = ("both", "integrated")
EXTERNAL_MODES = ("external", "both")
MAX_EVENTS = 32
MAX_BYTES = 96 * 1024
MAX_CONTENT = 4096
MAX_RECIPIENTS = 256
LIFETIME = 7 * 86400
HEX64 = re.compile(r"[a-f0-9]{64}")


def planned_mode(item):
    # Only legacy jobs without a plan inherit the old external-only behavior.
    if "notification_delivery" not in item:
        return DEFAULT_MODE
    plan = item["notification_delivery"]
    return plan.get("mode") if isinstance(plan, dict) else None


def external_allowed(item, current):
    return current["mode"] in EXTERNAL_MODES and planned_mode(item) in EXTERNAL_MODES


def policy(cfg):
    value = cfg.get(POLICY_KEY)
    if isinstance(value, dict) and value.get("mode") == "disabled":
        return {"mode": "disabled"}
    if isinstance(value, dict) and value.get("mode") in LOCAL_MODES:
        epoch = value.get("epoch")
        return {"mode": value["mode"], "epoch": epoch if isinstance(epoch, str) and HEX64.fullmatch(epoch) else None}
    return {"mode": DEFAULT_MODE}


def private_mode(cfg):
    return str(cfg.get("payment_mode", "compatibility")).strip().lower() == "privacy"


def identity_recipient(identities, environment, alias):
    entry = identities.get(alias)
    reference = entry.get("zap_identity_alias") if isinstance(entry, dict) else None
    source = reference if isinstance(reference, str) and reference else alias
    profile = identities.get(source)
    profile = profile if isinstance(profile, dict) else {}
    return source, profile.get("nostr_pubkey") or environment.get(source, "")


def recipient_map(cfg, environment):
    recipients = dict(environment)
    identities = cfg.get("identity_map")
    if isinstance(identities, dict):
        for alias, item in identities.items():
            if not isinstance(item, dict) or not item.get("zap_enabled", True):
                recipients.pop(alias, None)
            else:
                _, pubkey = identity_recipient(identities, environment, alias)
                if pubkey or item.get("zap_identity_alias"):
                    recipients[alias] = pubkey
    return {alias: key.lower() for alias, key in recipients.items()
            if isinstance(key, str) and HEX64.fullmatch(key.lower())}


def recipient_matches(item, recipients):
    alias = item.get("identity_alias")
    return bool(isinstance(alias, str) and recipients.get(alias) == item.get("recipient_pubkey_hex")
                and alias in recipients)


def eligible_for_local(item, cfg, recipients):
    plan, current = item.get("notification_delivery"), policy(cfg)
    return (not private_mode(cfg) and isinstance(plan, dict) and plan.get("mode") in LOCAL_MODES
            and current["mode"] in LOCAL_MODES and current.get("epoch") is not None
            and plan.get("epoch") == current["epoch"]
            and recipient_matches(item, recipients))


def verified_settlement(item, invoice):
    """Check the original request, signed invoice and exact wallet settlement."""
    from bolt11 import decode
    from .app import _lnd_preimage_matches, _normalize_payment_hash, _parse_zap_request

    try:
        if item.get("is_zap") is not True or invoice.get("settled") is not True or invoice.get("state") != "SETTLED":
            return False
        original = item["zap_request_raw"]
        amount = item["amount_msat"]
        event = _parse_zap_request(original, item["recipient_pubkey_hex"], amount)
        if event != item["zap_request_event"] or event["pubkey"] != item["payer_pubkey_hex"]:
            return False
        request = item["payment_request"]
        if invoice.get("payment_request") != request:
            return False
        signed = decode(request)
        verify_invoice_signature(signed)
        payment_hash = _normalize_payment_hash(item["payment_hash"])
        actual_hash = _normalize_payment_hash(invoice.get("paymentHash") or invoice.get("r_hash"))
        received = (int(invoice["amt_paid_msat"]) if item.get("backend_id", "lnd-default") == "lnd-default"
                    else int(invoice["receivedSat"]) * 1000)
        return bool(payment_hash == signed.payment_hash == actual_hash and received >= amount
                    and signed.amount_msat == amount
                    and signed.description_hash == hashlib.sha256(original.encode()).hexdigest()
                    and _lnd_preimage_matches(invoice.get("r_preimage"), payment_hash))
    except Exception:
        return False


def event_matches(event, recipient, signer):
    from coincurve import PublicKeyXOnly
    from .app import _nostr_event_id_hex

    try:
        content = event["content"]
        return (event["kind"] == 4 and type(event["created_at"]) is int and event["pubkey"] == signer
                and event["tags"] == [["p", recipient]] and isinstance(content, str)
                and 0 < len(content) <= MAX_CONTENT and content.isascii() and "?iv=" in content
                and _nostr_event_id_hex(event) == event["id"]
                and PublicKeyXOnly(bytes.fromhex(signer)).verify(bytes.fromhex(event["sig"]), bytes.fromhex(event["id"])))
    except (ValueError, KeyError, TypeError, RecursionError):
        return False


def projection(cfg, signer, environment, now=None):
    current = policy(cfg)
    if not current.get("epoch") or private_mode(cfg) or not HEX64.fullmatch(signer or ""):
        return None
    recipients = recipient_map(cfg, environment)
    public_keys = sorted(set(recipients.values()))
    if len(public_keys) > MAX_RECIPIENTS:
        return None
    now = int(time.time()) if now is None else now
    jobs = cfg.get("pending_zaps") or {}
    if not isinstance(jobs, dict):
        return None
    events = {}
    for item in jobs.values():
        if (not isinstance(item, dict) or item.get("dm_local_staged") is not True
                or not eligible_for_local(item, cfg, recipients)):
            continue
        event = item.get("dm_event")
        if (isinstance(event, dict) and type(event.get("created_at")) is int
                and now - LIFETIME <= event["created_at"] <= now + 60
                and event_matches(event, item["recipient_pubkey_hex"], signer)):
            events[event["id"]] = event
    result, size = [], 0
    for event in sorted(events.values(), key=lambda event: (-event["created_at"], event["id"])):
        encoded = len(json.dumps(event, ensure_ascii=True, separators=(",", ":")))
        if len(result) >= MAX_EVENTS or size + encoded > MAX_BYTES:
            break
        result.append(event)
        size += encoded
    return {"epoch": current["epoch"], "signer": signer, "recipients": public_keys, "events": result}
