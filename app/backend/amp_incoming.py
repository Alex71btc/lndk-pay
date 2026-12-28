"""Native LND AMP settlement projection; no parent totals or HTLC secrets."""
import hashlib
import json
import re
import time

from backend import amp_invoices, companion_push
from backend.wallet_fiat_history import capture_current

BACKEND = "lnd-default"
HEX32 = re.compile(r"[0-9a-f]{64}")
NODE = re.compile(r"0[23][0-9a-f]{64}")


def init_db(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS amp_incoming_scan (
        backend_id TEXT PRIMARY KEY, node_id TEXT NOT NULL, network TEXT NOT NULL,
        notify_after INTEGER NOT NULL, cursor INTEGER NOT NULL DEFAULT 0
    )""")
    # Retain only a non-identifying role/time boundary after privacy cleanup.
    conn.execute("""CREATE TABLE IF NOT EXISTS incoming_history_privacy (
        backend_id TEXT PRIMARY KEY, deleted_through INTEGER NOT NULL
    )""")


def privacy_floor(conn):
    row = conn.execute("SELECT deleted_through FROM incoming_history_privacy WHERE backend_id=?",
                       (BACKEND,)).fetchone()
    return int(row[0]) if row else -1


def scan_state(conn, node_id, network, *, now=None):
    if not NODE.fullmatch(node_id) or network not in amp_invoices.CURRENCIES:
        raise ValueError("Invalid LND settlement backend identity")
    row = conn.execute("SELECT * FROM amp_incoming_scan WHERE backend_id=?", (BACKEND,)).fetchone()
    if row is None:
        conn.execute("INSERT OR IGNORE INTO amp_incoming_scan VALUES (?,?,?,?,0)",
                     (BACKEND, node_id, network, int(time.time()) if now is None else now))
        row = conn.execute("SELECT * FROM amp_incoming_scan WHERE backend_id=?", (BACKEND,)).fetchone()
    if (row["node_id"], row["network"]) != (node_id, network):
        raise ValueError("LND settlement backend identity changed")
    return dict(row)


def advance(conn, scan, cursor):
    if cursor == scan["cursor"]:
        return
    conn.execute("""UPDATE amp_incoming_scan SET cursor=?
        WHERE backend_id=? AND node_id=? AND network=? AND cursor=?""",
        (cursor, BACKEND, scan["node_id"], scan["network"], scan["cursor"]))


def _positive(value):
    if isinstance(value, bool) or not re.fullmatch(r"[0-9]+", str(value)):
        raise ValueError("Invalid native AMP settlement field")
    result = int(value)
    if not 0 < result <= 2**63 - 1:
        raise ValueError("Invalid native AMP settlement field")
    return result


def settlements(invoice, parent_hash, scan):
    states = invoice.get("amp_invoice_state", invoice.get("ampInvoiceState", {}))
    if not isinstance(states, dict) or not HEX32.fullmatch(parent_hash):
        raise ValueError("Invalid native AMP parent")
    for set_id, state in states.items():
        if not isinstance(state, dict):
            raise ValueError("Invalid native AMP set")
        if state.get("state") not in ("SETTLED", 1):
            continue
        if not HEX32.fullmatch(set_id):
            raise ValueError("Invalid native AMP set ID")
        stamp = _positive(state.get("settle_time"))
        index = _positive(state.get("settle_index"))
        msat = _positive(state.get("amt_paid_msat"))
        if stamp > 253402300799:
            raise ValueError("Invalid native AMP settlement time")
        if msat > 2_100_000_000_000_000_000:
            raise ValueError("Invalid native AMP settlement amount")
        # A payer-controlled Set-ID must not collide with an ordinary
        # invoice hash (or another node's Set-ID) in the shared history.
        identity = hashlib.sha256(
            f"bolt12-pay:incoming-amp:v1:{scan['node_id']}:{scan['network']}:{set_id}".encode()
        ).hexdigest()
        yield {
            "payment_hash": identity, "backend_id": BACKEND,
            "direction": "incoming", "type": "invoice", "method": "amp",
            "counterparty": "", "origin": "web", "amount_sat": msat // 1000 if msat % 1000 == 0 else msat / 1000,
            "fee_sat": None, "status": "settled", "memo": str(invoice.get("memo") or ""),
            "identifier": str(invoice.get("memo") or ""),
            "created_at": stamp, "settled_at": stamp,
            "raw_json": {"amp_set_id": set_id, "amp_invoice_hash": parent_hash,
                         "amp_settle_index": index, "amount_msat": msat},
        }


def store_parent(conn, invoice, parent_hash, scan):
    """One transaction: immutable history rows plus existing push outbox.

    Caller owns BEGIN IMMEDIATE and commit. No network or delivery occurs here.
    """
    items = list(settlements(invoice, parent_hash, scan))
    floor = privacy_floor(conn)
    count = 0
    queued = False
    for item in items:
        if item["settled_at"] <= floor:
            continue
        eligible = item["settled_at"] > max(scan["notify_after"], floor)
        item["raw_json"]["amp_historical_import"] = not eligible
        raw = json.dumps(item["raw_json"], sort_keys=True)
        existing = conn.execute("""SELECT raw_json FROM tx_history
            WHERE backend_id=? AND direction='incoming' AND payment_hash=?""",
            (BACKEND, item["payment_hash"])).fetchone()
        if existing:
            # Same Set-ID cannot be reassigned to a different parent or amount.
            if json.loads(existing[0] or "{}") != item["raw_json"]:
                raise ValueError("Conflicting native AMP settlement evidence")
            continue
        conn.execute("""INSERT INTO tx_history
            (payment_hash,backend_id,direction,type,method,counterparty,origin,
             amount_sat,fee_sat,status,memo,identifier,created_at,settled_at,raw_json)
            VALUES (:payment_hash,:backend_id,:direction,:type,:method,:counterparty,:origin,
             :amount_sat,:fee_sat,:status,:memo,:identifier,:created_at,:settled_at,:raw_json)""",
            {**item, "raw_json": raw})
        capture_current(conn, item)
        count += 1
        if eligible:
            queued = companion_push.queue_settled_payment_in_transaction(conn, item) or queued
    # Retain any old aggregate data for audit, but never count it as another
    # payment when native per-set evidence is available for that exact parent.
    if items and all(item["settled_at"] > floor for item in items):
        parent = conn.execute("""SELECT raw_json FROM tx_history
            WHERE backend_id=? AND direction='incoming' AND payment_hash=? AND status!='superseded'""",
            (BACKEND, parent_hash)).fetchone()
        if parent and amp_invoices.is_aggregate(json.loads(parent[0] or "{}")):
            conn.execute("""UPDATE tx_history SET status='superseded'
                WHERE backend_id=? AND direction='incoming' AND payment_hash=?""",
                (BACKEND, parent_hash))
    return count, queued
