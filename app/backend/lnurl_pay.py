"""Local LNURL-pay invoice integrity checks, separate from direct BOLT11 pay."""
import hashlib
import re
import time

from bech32 import CHARSET, bech32_decode
from bolt11 import decode
from coincurve.ecdsa import deserialize_compact, signature_normalize

from backend.payment_outcomes import PaymentRejected


def reject(reason):
    # Stable codes for the UI; never reflect a remote invoice or metadata.
    messages = {
        'invalid': 'LNURL returned an invalid invoice or signature. Payment was not sent.',
        'amount': 'LNURL invoice amount does not match the confirmed amount. Payment was not sent.',
        'metadata': 'LNURL invoice does not match the expected metadata. Payment was not sent.',
        'expired': 'LNURL invoice has expired. Payment was not sent.',
        'network': 'LNURL invoice uses a different Bitcoin network. Payment was not sent.',
        'network_unknown': 'Could not verify the payment wallet network. Payment was not sent.',
    }
    raise PaymentRejected(400, {'code': 'lnurl_invoice_' + reason, 'message': messages[reason]}) from None


def callback_invoice_response(response):
    """Keep remote callback errors distinct from local BOLT11 integrity errors."""
    try:
        data = response.json()
    except (ValueError, TypeError):
        data = None
    failed = response.status_code >= 400 or (isinstance(data, dict) and
        (str(data.get('status') or '').upper() == 'ERROR' or data.get('success') is False))
    if failed:
        error = data.get('error') if isinstance(data, dict) else None
        message = error.get('message') if isinstance(error, dict) else None
        inconsistent = message == 'Wallet returned inconsistent payment hashes'
        raise PaymentRejected(502, {
            'code': 'lnurl_service_invoice_hash' if inconsistent else 'lnurl_callback_http' if response.status_code >= 400 else 'lnurl_service_rejected',
            'http_status': response.status_code,
            'message': ('The receiving wallet returned inconsistent payment hashes. Payment was not sent.'
                        if inconsistent else f'LNURL callback returned HTTP {response.status_code}. Payment was not sent.'
                        if response.status_code >= 400 else 'LNURL service rejected the invoice request. Payment was not sent.'),
        })
    if not isinstance(data, dict) or not data.get('pr'):
        reject('invalid')
    return data


def _check_encoding(payment_request):
    """Reject ambiguities/truncation hidden by bolt11 2.0.0's decoder."""
    hrp, words = bech32_decode(payment_request)
    match = re.fullmatch(r'ln(bcrt|bc|tb)([0-9]+[munp]?)?', hrp or '')
    if not match or words is None or len(words) < 7 + 104:
        raise ValueError('Invalid invoice encoding')
    amount = match[2]
    if amount and amount.endswith('p') and int(amount[:-1]) % 10:
        raise ValueError('Sub-millisatoshi invoice')
    # Exactly one hash/secret/description binding, with unambiguous expiry/payee.
    counts = {}
    pos, end = 7, len(words) - 104
    while pos < end:
        if pos + 3 > end:
            raise ValueError('Truncated field')
        tag = CHARSET[words[pos]]
        size = words[pos + 1] * 32 + words[pos + 2]
        pos += 3
        if pos + size > end:
            raise ValueError('Truncated field')
        counts[tag] = counts.get(tag, 0) + 1
        expected = {'p': 52, 's': 52, 'h': 52, 'n': 53}.get(tag)
        if expected is not None and (size != expected or words[pos + size - 1] & (1 if tag == 'n' else 15)):
            raise ValueError('Invalid fixed field')
        pos += size
    if any(counts.get(tag) != 1 for tag in ('p', 's')):
        raise ValueError('Missing or duplicate required field')
    if counts.get('h', 0) + counts.get('d', 0) != 1:
        raise ValueError('Ambiguous description')
    if any(counts.get(tag, 0) > 1 for tag in ('n', 'x')):
        raise ValueError('Ambiguous payee or expiry')
    return bool(counts.get('n'))


def validate_invoice(payment_request, *, amount_msat, metadata, network):
    """Validate the signed invoice; verify the original metadata hash when present.

    LUD-06 also permits BOLT11 invoices containing a signed text description.
    Such invoices do not cryptographically bind the LNURL metadata. Never
    treat a present but mismatching hash as this compatibility case.
    """
    try:
        if not isinstance(payment_request, str):
            raise ValueError('Missing invoice')
        explicit_payee = _check_encoding(payment_request)
        invoice = decode(payment_request)
        # decode verifies against the explicit n tag or recovers the signer.
        # Check the result explicitly, including the compact recovery id.
        if invoice.signature.recovery_flag not in range(4) or not invoice.signature.verify(invoice.payee):
            raise ValueError('Invalid signature')
        if explicit_payee and signature_normalize(deserialize_compact(invoice.signature.sig))[0]:
            raise ValueError('Explicit payee requires a low-S signature')
    except Exception:
        reject('invalid')
    if type(amount_msat) is not int or amount_msat <= 0 or invoice.amount_msat != amount_msat:
        reject('amount')
    if not isinstance(metadata, str) or not metadata:
        reject('metadata')
    try:
        expected_hash = hashlib.sha256(metadata.encode('utf-8')).hexdigest()
    except (AttributeError, UnicodeError):
        reject('metadata')
    if invoice.description_hash is not None:
        if invoice.description_hash != expected_hash:
            reject('metadata')
    elif not isinstance(invoice.description, str):
        reject('invalid')
    # BOLT11 defaults to one hour when x is absent; x=0 must not use that default.
    expiry = invoice.expiry if invoice.expiry is not None else 3600
    if time.time() >= invoice.date + expiry:
        reject('expired')
    currency = {'bitcoin': 'bc', 'mainnet': 'bc', 'testnet': 'tb', 'testnet3': 'tb',
                'regtest': 'bcrt'}.get(str(network).lower())
    if currency is None:
        reject('network_unknown')
    if invoice.currency != currency:
        reject('network')
    return invoice
