"""LND AMP attempt journal. Local intent IDs and LND Set IDs are distinct.

Every send is fenced by a durable state transition before network handoff.
A submitted attempt without an authoritative Set ID is never inferred from
other payments or released on timeout. No wallet RPCs are performed here.
"""

import hashlib
import json
import re
import time
from contextlib import closing

from fastapi import HTTPException

LND_ID = "lnd-default"
FEE_LIMIT_SAT = 5000  # Existing direct BOLT11 RouterRPC ceiling.
ID = re.compile(r"[0-9a-f]{64}")
PENDING = ("prepared", "submitted", "in_flight")
PREFIX = "amp-outgoing-"
CODES = {
    "amp_confirmation_required": "Review and confirm this AMP payment again.",
    "amp_incompatible": "AMP invoices require a supported LND wallet.",
    "amp_invalid": "Invalid AMP invoice, amount, network or destination.",
    "amp_expired": "This AMP invoice has expired.",
    "amp_unresolved": "An AMP payment is unresolved. Check Lightning History; do not resend.",
    "amp_failed": "LND confirmed that the AMP payment failed.",
    "amp_out_of_scope": "AMP is supported only in the direct Wallet Manager payment flow.",
}


def error(code, status=409):
    return HTTPException(status, detail={"code": code, "message": CODES[code]})


def is_amp(invoice):
    features = invoice.features
    return bool(features and len(features.data) and features.data.uint & ((1 << 30) | (1 << 31)))


def fingerprint(invoice):
    return hashlib.sha256(invoice.strip().lower().encode("ascii")).hexdigest()


def attempt_id(token):
    if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
        raise error("amp_confirmation_required")
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def init_db(conn):
    conn.execute("""
        CREATE TABLE IF NOT EXISTS amp_payment_attempts (
            attempt_id TEXT PRIMARY KEY,
            backend_id TEXT NOT NULL,
            node_id TEXT NOT NULL,
            network TEXT NOT NULL,
            invoice_hash TEXT NOT NULL,
            invoice_fingerprint TEXT NOT NULL,
            amount_msat INTEGER NOT NULL,
            fee_limit_msat INTEGER NOT NULL,
            set_id TEXT UNIQUE,
            state TEXT NOT NULL CHECK(state IN
                ('prepared','submitted','in_flight','settled','failed')),
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            evidence_json TEXT NOT NULL DEFAULT '{}'
        )
    """)
    # Group by invoice hash, including attempts on an unexpectedly changed
    # node. An unresolved intent must not become payable through replacement.
    conn.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS idx_amp_one_unresolved
        ON amp_payment_attempts(backend_id, invoice_hash)
        WHERE state IN ('prepared','submitted','in_flight')
    """)
    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_amp_invoice_head
        ON amp_payment_attempts(backend_id, invoice_hash, created_at)
    """)


class Journal:
    def __init__(self, connect):
        self.connect = connect

    def get(self, aid):
        with closing(self.connect()) as conn:
            row = conn.execute("SELECT * FROM amp_payment_attempts WHERE attempt_id=?", (aid,)).fetchone()
            return dict(row) if row else None

    @staticmethod
    def _head(conn, invoice_hash):
        row = conn.execute("""SELECT * FROM amp_payment_attempts
            WHERE backend_id=? AND invoice_hash=? ORDER BY rowid DESC LIMIT 1""",
            (LND_ID, invoice_hash)).fetchone()
        return dict(row) if row else None

    def head(self, invoice_hash):
        with closing(self.connect()) as conn:
            return self._head(conn, invoice_hash)

    def by_history(self, key):
        with closing(self.connect()) as conn:
            if key.startswith(PREFIX):
                row = conn.execute("SELECT * FROM amp_payment_attempts WHERE attempt_id=?",
                                   (key[len(PREFIX):],)).fetchone()
            else:
                row = conn.execute("SELECT * FROM amp_payment_attempts WHERE set_id=?", (key,)).fetchone()
            return dict(row) if row else None

    @staticmethod
    def matches(row, spec):
        return all(row[key] == spec[key] for key in (
            "backend_id", "node_id", "network", "invoice_hash", "invoice_fingerprint",
            "amount_msat", "fee_limit_msat"))

    def begin(self, aid, spec, previous, invoice, memo):
        with closing(self.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM amp_payment_attempts WHERE attempt_id=?", (aid,)).fetchone()
            if row:
                if not self.matches(row, spec):
                    raise error("amp_confirmation_required")
                return dict(row), False
            head = self._head(conn, spec["invoice_hash"])
            if head and head["state"] in PENDING:
                raise error("amp_unresolved")
            if (head["attempt_id"] if head else None) != previous:
                raise error("amp_confirmation_required")
            now = int(time.time())
            conn.execute("""INSERT INTO amp_payment_attempts
                (attempt_id,backend_id,node_id,network,invoice_hash,invoice_fingerprint,
                 amount_msat,fee_limit_msat,state,created_at,updated_at)
                VALUES (?,?,?,?,?,?,?,?,'prepared',?,?)""",
                (aid, *(spec[key] for key in ("backend_id", "node_id", "network", "invoice_hash",
                  "invoice_fingerprint", "amount_msat", "fee_limit_msat")), now, now))
            row = dict(conn.execute("SELECT * FROM amp_payment_attempts WHERE attempt_id=?", (aid,)).fetchone())
            self._project(conn, row, invoice=invoice, memo=memo)
            return row, True

    def mark_submitted(self, aid):
        with closing(self.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            changed = conn.execute("""UPDATE amp_payment_attempts SET state='submitted', updated_at=?
                WHERE attempt_id=? AND state='prepared'""", (int(time.time()), aid)).rowcount
            if changed:
                row = dict(conn.execute("SELECT * FROM amp_payment_attempts WHERE attempt_id=?", (aid,)).fetchone())
                self._project(conn, row)
            return bool(changed)

    def abandon_prepared(self, aid):
        """CAS: only a never-handed-off prepared record can be safely closed."""
        with closing(self.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            changed = conn.execute("""UPDATE amp_payment_attempts
                SET state='failed', updated_at=?, evidence_json=?
                WHERE attempt_id=? AND state='prepared'""",
                (int(time.time()), '{"non_handoff":true}', aid)).rowcount
            if changed:
                row = dict(conn.execute("SELECT * FROM amp_payment_attempts WHERE attempt_id=?", (aid,)).fetchone())
                self._project(conn, row)
            return bool(changed)

    @staticmethod
    def _integer(value):
        if isinstance(value, bool) or not re.fullmatch(r"[0-9]{1,19}", str(value)):
            raise ValueError("Invalid LND integer")
        return int(value)

    @classmethod
    def _identity(cls, row, data):
        """Require authoritative exact stream/track identity, value and status."""
        sid = data.get("payment_hash")
        if not isinstance(sid, str) or not ID.fullmatch(sid) or sid == row["invoice_hash"]:
            raise ValueError("Invalid AMP Set ID")
        if row["set_id"] and row["set_id"] != sid:
            raise ValueError("Changed AMP Set ID")
        if fingerprint(data.get("payment_request", "")) != row["invoice_fingerprint"]:
            raise ValueError("Changed AMP invoice")
        if cls._integer(data.get("value_msat")) != row["amount_msat"]:
            raise ValueError("Changed AMP amount")
        status = str(data.get("status", "")).upper()
        status = {"1": "IN_FLIGHT", "2": "SUCCEEDED", "3": "FAILED", "4": "INITIATED"}.get(status, status)
        if status not in {"IN_FLIGHT", "INITIATED", "SUCCEEDED", "FAILED"}:
            raise ValueError("Unknown AMP status")
        return sid, status

    @classmethod
    def _evidence(cls, row, data):
        sid, status = cls._identity(row, data)
        evidence = {"status": status, "payment_hash": sid, "value_msat": str(row["amount_msat"])}
        if status == "SUCCEEDED":
            fee = cls._integer(data.get("fee_msat"))
            if fee > row["fee_limit_msat"] or data.get("payment_error") or str(
                    data.get("failure_reason") or "").upper() not in ("", "0", "NONE", "FAILURE_REASON_NONE"):
                raise ValueError("Invalid AMP settlement result")
            evidence["fee_msat"] = str(fee)
        for key in ("payment_index", "creation_time_ns"):
            if key in data:
                evidence[key] = str(cls._integer(data[key]))
        # Keep only resolved times for the existing historical-rate machinery;
        # never store AMP preimages or shares from the native response.
        if status == "SUCCEEDED":
            dates = []
            for htlc in data.get("htlcs") or []:
                if str(htlc.get("status")).upper() in ("SUCCEEDED", "1") and htlc.get("resolve_time_ns"):
                    dates.append(cls._integer(htlc["resolve_time_ns"]))
            if dates:
                evidence["htlcs"] = [{"status": "SUCCEEDED", "resolve_time_ns": str(max(dates))}]
        return sid, status, evidence

    def observe(self, aid, data):
        """Bind ID at the first trustworthy frame, then project atomically."""
        incomplete = False
        with closing(self.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM amp_payment_attempts WHERE attempt_id=?", (aid,)).fetchone()
            if not row or row["state"] == "prepared":
                raise ValueError("AMP attempt not submitted")
            sid, status = self._identity(row, data)
            try:
                sid, status, evidence = self._evidence(row, data)
            except (ValueError, TypeError, AttributeError):
                if row["state"] in ("settled", "failed"):
                    raise
                # Preserve exact Set ID even if terminal evidence is invalid.
                incomplete = True
                status = "IN_FLIGHT"
                evidence = {"status": status, "payment_hash": sid, "value_msat": str(row["amount_msat"])}
            if row["state"] in ("settled", "failed"):
                # No stale state may overwrite terminal evidence.
                if row["set_id"] != sid:
                    raise ValueError("Terminal AMP attempt mismatch")
                return dict(row)
            # If a passive LND history read reached this exact Set ID before
            # the stream, it may already exist under the canonical key.
            collision = conn.execute("""SELECT * FROM tx_history WHERE backend_id=?
                AND direction='outgoing' AND payment_hash=?""", (LND_ID, sid)).fetchone()
            if collision and row["set_id"] is None:
                raw = json.loads(collision["raw_json"] or "{}")
                self._evidence(row, raw)  # Only the same exact native payment can be merged.
                if collision["status"] in ("settled", "failed"):
                    sid, status, evidence = self._evidence(row, raw)
                    incomplete = False
            state = {"SUCCEEDED": "settled", "FAILED": "failed"}.get(status, "in_flight")
            conn.execute("""UPDATE amp_payment_attempts
                SET set_id=?, state=?, updated_at=?, evidence_json=? WHERE attempt_id=?""",
                (sid, state, int(time.time()), json.dumps(evidence), aid))
            row = dict(conn.execute("SELECT * FROM amp_payment_attempts WHERE attempt_id=?", (aid,)).fetchone())
            self._project(conn, row)
        if incomplete:
            raise ValueError("Incomplete AMP terminal evidence")
        return row

    @staticmethod
    def _project(conn, row, *, invoice=None, memo=None):
        provisional = PREFIX + row["attempt_id"]
        key = row["set_id"] or provisional
        old = conn.execute("""SELECT identifier,memo FROM tx_history WHERE backend_id=?
            AND direction='outgoing' AND payment_hash IN (?,?)
            ORDER BY payment_hash=? DESC LIMIT 1""", (LND_ID, provisional, key, provisional)).fetchone()
        if old:
            invoice, memo = old["identifier"], old["memo"]
        raw = json.loads(row["evidence_json"])
        raw.update({"amp_attempt_id": row["attempt_id"], "amp_state": row["state"],
                    "lnd_node_id": row["node_id"], "lnd_network": row["network"],
                    "invoice_hash": row["invoice_hash"], "value_msat": str(row["amount_msat"])})
        state = row["state"] if row["state"] in ("settled", "failed") else "pending"
        settled_at = None
        if state == "settled" and raw.get("htlcs"):
            settled_at = str(int(raw["htlcs"][0]["resolve_time_ns"]) // 1_000_000_000)
        conn.execute("""INSERT INTO tx_history
            (backend_id,direction,payment_hash,type,method,origin,amount_sat,status,
             memo,identifier,created_at,settled_at,fee_sat,raw_json)
            VALUES (?,'outgoing',?,'invoice','amp','web',?,?,?,?,?,?,?,?)
            ON CONFLICT(backend_id,direction,payment_hash) DO UPDATE SET
             type=excluded.type,method=excluded.method,origin=excluded.origin,
             amount_sat=excluded.amount_sat,status=excluded.status,
             memo=excluded.memo,identifier=excluded.identifier,created_at=excluded.created_at,
             settled_at=excluded.settled_at,fee_sat=excluded.fee_sat,raw_json=excluded.raw_json""",
            (LND_ID, key, row["amount_msat"] // 1000, state, memo or "", invoice or "",
             str(row["created_at"]), settled_at,
             int(raw["fee_msat"]) // 1000 if state == "settled" else None, json.dumps(raw)))
        if key != provisional:
            conn.execute("""DELETE FROM tx_history WHERE backend_id=? AND direction='outgoing'
                AND payment_hash=?""", (LND_ID, provisional))
