"""Parse one BIP353 TXT RRset, independently of transport and DNSSEC.

This module does NOT authenticate DNS. The caller must enforce the DNSSEC
policy before using its result for a payment (WP6.3b).
"""
import re
from urllib.parse import parse_qsl, urlsplit


class PaymentRecordError(ValueError):
    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code


def _parse_payment_uri(raw: bytes) -> str:
    invalid = PaymentRecordError(422, "Invalid BIP353 payment record")
    if not raw or any(byte < 33 or byte > 126 for byte in raw):
        raise invalid
    text = raw.decode("ascii")
    if re.search(r"%(?![0-9a-fA-F]{2})", text) or "#" in text:
        raise invalid
    try:
        uri = urlsplit(text)
        fields = parse_qsl(uri.query, keep_blank_values=True, strict_parsing=True,
                           errors="strict", max_num_fields=64)
    except (UnicodeError, ValueError) as exc:
        raise invalid from exc
    if uri.scheme != "bitcoin" or uri.netloc or text[8:].startswith("//"):
        raise invalid
    keys = [key for key, _ in fields]
    if len(set(keys)) != len(keys) or any(key.startswith("req-") for key in keys):
        raise invalid
    offer = dict(fields).get("lno")
    if offer is None:
        raise PaymentRecordError(422, "BIP353 payment record has no supported BOLT12 offer")
    # Only a lexical check here. The selected Lightning backend validates the
    # actual BOLT12 offer. Do not strip or silently repair malformed input.
    if not re.fullmatch(r"lno1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]+", offer, re.I | re.ASCII):
        raise invalid
    if offer != offer.lower() and offer != offer.upper():
        raise invalid
    return offer.lower()


def select_offer(records) -> str | None:
    """Return the unique supported URI, or None when no payment RR exists.

    Concatenate character strings only within a single TXT RR. Ignore other
    TXT RRs, but count *all* bitcoin: RRs before interpreting their contents.
    """
    payment_records = []
    for record in records:
        try:
            raw = b"".join(record.strings)
        except (AttributeError, TypeError, ValueError) as exc:
            raise PaymentRecordError(422, "Invalid BIP353 TXT response") from exc
        if raw[:8].lower() == b"bitcoin:":
            payment_records.append(raw)
            if len(payment_records) > 1:
                raise PaymentRecordError(409, "Multiple BIP353 payment records")
    if not payment_records:
        return None
    return _parse_payment_uri(payment_records[0])
