"""Native receiving AMP invoice validation, not settlement accounting."""
import re
import time

from bolt11 import decode

from backend import amp_payments
from backend.bolt11_signatures import verify_invoice_signature

DEFAULT_EXPIRY = 30 * 24 * 3600
MAX_EXPIRY = 365 * 24 * 3600
CURRENCIES = {"bitcoin": "bc", "mainnet": "bc", "testnet": "tb", "testnet3": "tb",
              "testnet4": "tb", "regtest": "bcrt", "signet": "tbs"}


def supported(info):
    # LND 0.14 introduced native reusable AMP invoices. Explicit invoices
    # do not require the separate accept-amp flag for spontaneous payments.
    version = re.match(r"^(\d+)\.(\d+)\.", str(info.get("version") or ""))
    features = info.get("features")
    return bool(version and tuple(map(int, version.groups())) >= (0, 14)
                and isinstance(features, dict)
                and any(str(bit) in ("30", "31") for bit in features))


def verify_created(request, payment_hash, *, node_id, network, amount_sat, memo, expiry):
    invoice = decode(request)
    verify_invoice_signature(invoice)
    if not amp_payments.is_amp(invoice):
        raise ValueError("Missing AMP feature")
    bits = invoice.features.data.uint
    if bits & (1 << 30) and bits & (1 << 31):
        raise ValueError("Conflicting AMP features")
    if (invoice.payment_hash != payment_hash or not amp_payments.ID.fullmatch(payment_hash)
            or not invoice.payment_secret or (invoice.payee or "").lower() != node_id
            or CURRENCIES.get(network) != invoice.currency
            or invoice.amount_msat != (None if amount_sat is None else amount_sat * 1000)
            or (invoice.description or "") != memo or invoice.description_hash
            or invoice.expiry != expiry or invoice.date + expiry <= time.time()):
        raise ValueError("AMP invoice does not match request")
    return invoice.date + expiry


def is_aggregate(invoice):
    """Recognize native AMP parent invoices, including historical records.

    LND's parent invoice hash is not a settlement identity. Never interpret
    its cumulative amount, state or preimage as an individual payment.
    """
    if not isinstance(invoice, dict):
        return False
    if invoice.get("is_amp") is True or invoice.get("isAmp") is True:
        return True
    if invoice.get("amp_invoice_state") or invoice.get("ampInvoiceState"):
        return True
    if any(isinstance(h, dict) and h.get("amp") for h in invoice.get("htlcs") or ()):
        return True
    features = invoice.get("features")
    if isinstance(features, dict) and features:
        if any(str(bit) in ("30", "31") for bit in features):
            return True
        # The native Invoice feature map is authoritative when present.
        return False
    request = invoice.get("payment_request") or invoice.get("paymentRequest")
    if request:
        try:
            return amp_payments.is_amp(decode(request))
        except Exception:
            pass
    return False
