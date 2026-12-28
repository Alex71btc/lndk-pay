"""Verify a decoded BOLT11 signature with libsecp256k1."""

from dataclasses import replace

from coincurve.ecdsa import deserialize_compact, serialize_compact, signature_normalize


def verify_invoice_signature(invoice, *, explicit_payee=False):
    """Verify against the payee selected by the BOLT11 decoder.

    The decoder already rejects high-S for an explicit payee. Callers with
    the original tag information can enforce that rule here as well.
    """
    signature = invoice.signature
    recovery_id = signature.recovery_flag
    if recovery_id not in range(4):
        raise ValueError("Invalid BOLT11 recovery ID")

    changed, normalized = signature_normalize(deserialize_compact(signature.sig))
    if changed:
        if explicit_payee:
            raise ValueError("Explicit payee requires a low-S signature")
        # Recovery used the original signature. For the additional ECDSA
        # check, normalize only a copy and keep its recovery parity coherent.
        signature = replace(
            signature,
            signature_data=serialize_compact(normalized) + bytes([recovery_id ^ 1]),
        )
    if not signature.verify(invoice.payee):
        raise ValueError("Invalid BOLT11 signature")


def verify_amountless_invoice(request, payment_hash):
    """Check that the newly enabled ordinary invoice path returned what was requested."""
    from bolt11 import decode

    invoice = decode(request)
    verify_invoice_signature(invoice)
    if (invoice.amount_msat is not None or invoice.payment_hash != payment_hash
            or (invoice.features and invoice.features.data.uint & ((1 << 30) | (1 << 31)))):
        raise ValueError("Expected an ordinary amountless BOLT11 invoice")
