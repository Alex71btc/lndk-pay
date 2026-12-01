"""Evidence of non-submission, shared by NWC and Phoenixd on-chain flows."""
from fastapi import HTTPException


class PaymentRejected(HTTPException):
    """A checked local rejection or definitive terminal backend failure."""


def phoenix_onchain_rejected(value, *, acceleration=False):
    # Only the explicit pre-submission fee rejection is definitive.
    # "no channel available" is ambiguous after splice handoff.
    if not isinstance(value, str):
        return False
    return acceleration and value.strip() == (
        'either the tx is already confirmed or has a higher feerate'
    )
