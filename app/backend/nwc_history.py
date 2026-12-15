"""NWC history projection and verified metadata on the existing wallet ledger."""

from contextlib import closing
import hashlib
import json
import os
import re
import sqlite3
import stat
from urllib.parse import unquote, urlsplit

from bolt11 import decode as decode_bolt11
from bolt11.exceptions import Bolt11Exception
from coincurve import PublicKeyXOnly
from fastapi import HTTPException


MAX_METADATA = 4096
MAX_PAGE_SIZE = 200
# NIP-04 base64 expands the plaintext. This leaves room below Khatru's
# existing 768 KiB ciphertext limit without returning a partial page.
MAX_HISTORY_PLAINTEXT = 512 * 1024
ZAP_EVENT_FIELDS = {"id", "pubkey", "created_at", "kind", "tags", "content", "sig"}
HISTORY_SCOPE = """
    backend_id = ? AND direction IN ('incoming', 'outgoing')
    AND length(payment_hash) = 64 AND payment_hash NOT GLOB '*[^0-9a-f]*'
"""
LIGHTNING_ADDRESS = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z0-9-]+")
JSON_WHITESPACE = re.compile(r"[ \t\r\n]*")
RAW_ZAP_REQUEST = object()
DIAGNOSTIC_PIPE = "/tmp/bolt12pay-wp4a1-observe.pipe"
RUNTIME_TRACE_PIPE = "/tmp/bolt12pay-wp4a2-runtime.pipe"


def init_history(conn):
    if not any(row[1] == "nwc_metadata_json" for row in conn.execute("PRAGMA table_info(tx_history)")):
        conn.execute("ALTER TABLE tx_history ADD COLUMN nwc_metadata_json TEXT")
    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_nwc_history_backend_time
        ON tx_history (backend_id, CAST(created_at AS INTEGER) DESC, direction, payment_hash)
    """)


def _encode_metadata(metadata):
    try:
        # Keep a byte bound as well as the NWC-06 character bound.
        encoded = json.dumps(metadata, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        return encoded if len(encoded.encode("utf-8")) <= MAX_METADATA else None
    except (ValueError, TypeError, RecursionError):
        return None


def read_metadata(value):
    if not value:
        return None
    try:
        metadata = json.loads(value)
        return metadata if isinstance(metadata, dict) and _encode_metadata(metadata) else None
    except (ValueError, TypeError, RecursionError):
        return None


def _safe_fields(metadata):
    result = {}
    if isinstance(metadata.get("comment"), str) and metadata["comment"]:
        result["comment"] = metadata["comment"]
    recipient = metadata.get("recipient_data")
    identifier = recipient.get("identifier") if isinstance(recipient, dict) else None
    if isinstance(identifier, str) and len(identifier) <= 254 and LIGHTNING_ADDRESS.fullmatch(identifier):
        result["recipient_data"] = {"identifier": identifier}
    return result


def _unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Duplicate JSON member")
    return fields


def _json_member(source, start, name, decoder):
    """Return the bounds of a single member without rewriting its value."""
    if source[start] != "{":
        return None
    position = JSON_WHITESPACE.match(source, start + 1).end()
    bounds = None
    while source[position] != "}":
        key, end = decoder.raw_decode(source, position)
        colon = JSON_WHITESPACE.match(source, end).end()
        start = JSON_WHITESPACE.match(source, colon + 1).end()
        _, end = decoder.raw_decode(source, start)
        if key == name:
            if bounds is not None:
                return None
            bounds = (start, end)
        position = JSON_WHITESPACE.match(source, end).end()
        if source[position] == ",":
            position = JSON_WHITESPACE.match(source, position + 1).end()
    return bounds


def raw_zap_request(plaintext):
    """Extract the original NWC-06 Zap object from an already parsed request."""
    decoder = json.JSONDecoder()
    start = JSON_WHITESPACE.match(plaintext).end()
    for member in ("params", "metadata", "nostr"):
        bounds = _json_member(plaintext, start, member, decoder)
        if bounds is None:
            return None
        start, end = bounds
        if member == "metadata" and len(plaintext[start:end].encode("utf-8")) > MAX_METADATA:
            return None
    return plaintext[start:end]


def _verified_request(raw, invoice, recipient="", *, diagnostic=None, unique_fields=False):
    from .app import _parse_zap_request

    description_hash = getattr(invoice, "description_hash", None)
    if not isinstance(raw, str) or not description_hash or not invoice.amount_msat:
        return None
    if hashlib.sha256(raw.encode("utf-8")).hexdigest() != description_hash:
        return None
    if diagnostic is not None:
        diagnostic.update(description_hash=True, reason="invalid_request")
    try:
        if unique_fields:
            json.loads(raw, object_pairs_hook=_unique_fields)
        event = _parse_zap_request(raw, recipient, int(invoice.amount_msat))
    except (HTTPException, ValueError, RecursionError):
        return None
    if set(event) != ZAP_EVENT_FIELDS or any(tag and tag[0] in {"anon", "-"} for tag in event["tags"]):
        if diagnostic is not None:
            diagnostic["reason"] = "protected_or_unsupported"
        return None
    for tag in event["tags"]:
        if tag and tag[0] == "relays":
            for url in tag[1:]:
                target = urlsplit(url)
                if target.query or "/nwc/" in unquote(target.path).lower():
                    if diagnostic is not None:
                        diagnostic["reason"] = "protected_or_unsupported"
                    return None
    target = next(tag[1] for tag in event["tags"] if len(tag) >= 2 and tag[0] == "p")
    if not re.fullmatch(r"[a-f0-9]{64}", target):
        return None
    return event


def payment_metadata(metadata, invoice, *, raw_zap=None, diagnostic=None):
    """Allowlist the metadata of an authorized NWC pay_invoice request."""
    if not isinstance(metadata, dict) or not _encode_metadata(metadata):
        if diagnostic is not None and isinstance(metadata, dict) and "nostr" in metadata:
            diagnostic["reason"] = "metadata_size_or_encoding"
        return None
    result = _safe_fields(metadata)
    if "nostr" in metadata:
        request = metadata["nostr"]
        if not isinstance(request, dict):
            return None
        if raw_zap == "":
            if diagnostic is not None:
                diagnostic["reason"] = "raw_metadata_invalid_or_oversize"
            return None
        if diagnostic is not None:
            diagnostic["reason"] = "description_hash_mismatch"
        event = _verified_request(raw_zap, invoice, diagnostic=diagnostic, unique_fields=True)
        if event is not None and event != request:
            return None
        # Clients transfer an object. Accept lossless JSON serializations only
        # when the actual invoice commitment proves the exact original bytes.
        if event is None:
            for separators, ensure_ascii in (((",", ":"), False), ((",", ":"), True),
                                             ((", ", ": "), False), ((", ", ": "), True)):
                raw = json.dumps(request, ensure_ascii=ensure_ascii, separators=separators)
                event = _verified_request(raw, invoice, diagnostic=diagnostic, unique_fields=True)
                if event is not None:
                    break
        if event is None:
            # Unknown or private zap metadata must not leak ancillary fields.
            return None
        result["nostr"] = event
    encoded = _encode_metadata(result) if result else None
    if diagnostic is not None and "nostr" in result:
        diagnostic["reason"] = "verified" if encoded else "metadata_size_or_encoding"
    return encoded


def same_app_zap(config, other_backend_id, invoice, payment_request):
    """Reuse only the published-form request for the exact invoice issued here."""
    jobs = config.get("pending_zaps")
    if not isinstance(jobs, dict):
        return None
    key = invoice.payment_hash if other_backend_id == "lnd-default" else f"{other_backend_id}:{invoice.payment_hash}"
    job = jobs.get(key)
    if (not isinstance(job, dict) or not job.get("is_zap")
            or job.get("backend_id", "lnd-default") != other_backend_id
            or job.get("payment_request") != payment_request
            or job.get("amount_msat") != invoice.amount_msat):
        return None
    recipient = job.get("recipient_pubkey_hex")
    if not isinstance(recipient, str) or not re.fullmatch(r"[a-f0-9]{64}", recipient):
        return None
    request = _verified_request(job.get("zap_request_raw"), invoice, recipient, unique_fields=True)
    return _encode_metadata({"nostr": request}) if request is not None else None


def open_diagnostic_pipe(path=DIAGNOSTIC_PIPE):
    """A local operator can observe one payment without enabling logs."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        status = os.fstat(fd)
        if stat.S_ISFIFO(status.st_mode) and status.st_uid == os.geteuid() and stat.S_IMODE(status.st_mode) == 0o600:
            return fd
    except OSError:
        pass
    os.close(fd)
    return None


def zap_diagnostic(metadata):
    from .app import _nostr_event_id_hex

    present = isinstance(metadata, dict) and "nostr" in metadata
    event = metadata.get("nostr") if present else None
    kind = isinstance(event, dict) and type(event.get("kind")) is int and event["kind"] == 9734
    valid_signature = False
    if kind and _encode_metadata(event):
        try:
            event_id = _nostr_event_id_hex(event)
            valid_signature = event_id == event["id"].lower() and PublicKeyXOnly(
                bytes.fromhex(event["pubkey"])
            ).verify(bytes.fromhex(event["sig"]), bytes.fromhex(event_id))
        except (ValueError, KeyError, TypeError, AttributeError):
            pass
    return {"received": present, "kind_9734": kind, "signature": valid_signature,
            "description_hash": False, "reason": "invalid_request" if present else "not_supplied"}


def send_diagnostic(fd, result, pair, payment_hash):
    _write_pipe(fd, {**result, "pair_id": pair.get("id"), "payment_hash": payment_hash})


def trace_runtime(event, **fields):
    fd = open_diagnostic_pipe(RUNTIME_TRACE_PIPE)
    if fd is not None:
        _write_pipe(fd, {"event": event, **fields})


def _write_pipe(fd, payload):
    try:
        os.write(fd, (json.dumps(payload, separators=(",", ":")) + "\n").encode())
    except (OSError, ValueError, TypeError):
        pass
    finally:
        os.close(fd)


def store_metadata(connect, backend_id, direction, payment_hash, metadata):
    if metadata is None:
        return False
    with closing(connect()) as conn, conn:
        return conn.execute("""
            UPDATE tx_history SET nwc_metadata_json = ?
            WHERE backend_id = ? AND direction = ? AND payment_hash = ?
            AND (nwc_metadata_json IS NULL OR
                 (CASE WHEN json_valid(nwc_metadata_json) THEN json_type(nwc_metadata_json, '$.nostr') END IS NULL
                  AND json_type(?, '$.nostr') = 'object'))
        """, (metadata, backend_id, direction, payment_hash, metadata)).rowcount == 1


def remember_incoming_zap(connect, job):
    """Retain the public request before the existing Zap worker prunes the job."""
    from .app import _normalize_payment_hash

    try:
        invoice = decode_bolt11(job["payment_request"])
        payment_hash = _normalize_payment_hash(job["payment_hash"])
        if invoice.payment_hash != payment_hash or invoice.amount_msat != job["amount_msat"]:
            return
        recipient = job["recipient_pubkey_hex"]
        if not isinstance(recipient, str) or not re.fullmatch(r"[a-f0-9]{64}", recipient):
            return
        event = _verified_request(job["zap_request_raw"], invoice, recipient)
        if event is None:
            return
        metadata = _safe_fields({"comment": job.get("comment"),
                                 "recipient_data": {"identifier": job.get("identifier")}})
        metadata["nostr"] = event
        store_metadata(connect, job.get("backend_id", "lnd-default"), "incoming",
                       payment_hash, _encode_metadata(metadata))
    except (sqlite3.Error, OSError, Bolt11Exception, KeyError, TypeError, ValueError):
        # History enrichment must never change invoice issuance or receipts.
        pass


def backfill_incoming_zaps(connect, cfg):
    jobs = cfg.get("pending_zaps")
    if isinstance(jobs, dict):
        for job in jobs.values():
            if isinstance(job, dict):
                remember_incoming_zap(connect, job)


def _number(params, name, default):
    value = params.get(name)
    if value is None:
        return default
    if type(value) is not int or not 0 <= value <= 2**63 - 1:
        raise ValueError(f"Invalid {name}")
    return value


def read_page(conn, backend_id, params, now):
    start = _number(params, "from", 0)
    end = _number(params, "until", now)
    limit = min(_number(params, "limit", 50), MAX_PAGE_SIZE)
    offset = _number(params, "offset", 0)
    direction = params.get("type")
    unpaid = params.get("unpaid")
    if direction not in (None, "incoming", "outgoing") or (unpaid is not None and type(unpaid) is not bool):
        raise ValueError("Invalid transaction type or unpaid filter")

    where = f"{HISTORY_SCOPE} AND CAST(created_at AS INTEGER) BETWEEN ? AND ?"
    values = [backend_id, start, end]
    if direction is not None:
        where += " AND direction = ?"
        values.append(direction)
    if not unpaid:
        where += " AND (direction = 'outgoing' OR status = 'settled')"

    # Count and page share one snapshot, including during backend refreshes.
    conn.execute("BEGIN")
    total, = conn.execute(f"SELECT count(*) FROM tx_history WHERE {where}", values).fetchone()
    rows = conn.execute(f"""
        SELECT * FROM tx_history WHERE {where}
        ORDER BY CAST(created_at AS INTEGER) DESC, direction ASC, payment_hash ASC
        LIMIT ? OFFSET ?
    """, [*values, limit, offset]).fetchall()
    return rows, total
