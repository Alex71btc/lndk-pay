"""Typed inputs and domain syntax for the existing setup configuration."""

from contextlib import contextmanager
import re
from typing import Literal
from urllib.parse import urlsplit

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictStr

from backend import cloudflare_zone, lnurl_egress

DomainField = Literal[
    "bip353_base_domain", "lnurl_base_domain", "lnurl_base_url",
    "cloudflare_zone_name", "nip05_domain",
]
DomainSource = Literal["inherited", "custom"]
DOMAIN_FIELDS = (
    "bip353_base_domain", "lnurl_base_domain", "lnurl_base_url",
    "cloudflare_zone_name", "nip05_domain",
)


class SetupInput(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)


class SetupAddressPrivacy(SetupInput):
    public_listing: StrictBool = False
    lnurl_wildcard: StrictBool = False
    show_standard_receiving_qr: StrictBool = False
    show_standard_offer: StrictBool = True
    show_standard_bip353: StrictBool = True
    show_standard_lnurl: StrictBool = True


class SetupCloudflare(SetupInput):
    zone_name: StrictStr = Field(default="", max_length=254)
    zone_id: StrictStr = Field(default="", max_length=128)


class SetupChanges(SetupInput):
    base_domain: StrictStr | None = Field(default=None, max_length=254)
    domain_sources: dict[DomainField, DomainSource] = Field(default_factory=dict)
    bip353_base_domain: StrictStr = Field(default="", max_length=254)
    lnurl_base_domain: StrictStr = Field(default="", max_length=254)
    lnurl_base_url: StrictStr = Field(default="", max_length=2048)
    nip05_domain: StrictStr = Field(default="", max_length=254)
    public_bolt12_address: StrictStr = Field(default="", max_length=320)
    public_lnurl_address: StrictStr = Field(default="", max_length=320)
    payment_mode: Literal["compatibility", "privacy"] = "compatibility"
    dns_mode: Literal["none", "manual", "cloudflare"] = "none"
    cloudflare: SetupCloudflare = Field(default_factory=SetupCloudflare)
    address_privacy: SetupAddressPrivacy = Field(default_factory=SetupAddressPrivacy)
    public_wss_url: StrictStr | None = Field(default=None, max_length=300)
    shared_domain_enabled: StrictBool | None = None
    relay_use_public_address: StrictBool | None = None
    confirm_shared_relay_change: StrictBool = False
    confirm_public_address_change: StrictBool = False


class SetupPatch(SetupChanges):
    activate_relay: StrictBool = False
    relay_own_receipts: StrictBool | None = None
    revision: StrictStr = Field(min_length=64, max_length=64)
    cloudflare_api_token: StrictStr = Field(default="", max_length=4096, repr=False)


class SetupPassword(SetupInput):
    revision: StrictStr = Field(min_length=64, max_length=64)
    password: StrictStr = Field(min_length=1, max_length=4096, repr=False)
    current_password: StrictStr = Field(default="", max_length=4096, repr=False)


class SetupCloudflareToken(SetupInput):
    revision: StrictStr = Field(min_length=64, max_length=64)
    api_token: StrictStr | None = Field(max_length=4096, repr=False)


def setup_error(status, message, field):
    return HTTPException(status, {"field": field, "message": message} if field else message)


@contextmanager
def field_error(field):
    try:
        yield
    except HTTPException as error:
        if not field or not isinstance(error.detail, str):
            raise
        raise setup_error(error.status_code, error.detail, field) from None


def domain_name(value: str, *, field=None) -> str:
    try:
        domain = value.strip().lower().rstrip(".").encode("idna").decode("ascii")
        if (len(domain) <= 253 and "." in domain and all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in domain.split(".")
        )):
            return domain
    except UnicodeError:
        pass
    raise setup_error(400, "Enter a domain without a scheme, port or path", field)


def startos_public_domain(value):
    """Eligible HTTPS origin only; this deliberately does not resolve or probe it."""
    try:
        lnurl_egress.checked_url(value)
        parts = urlsplit(value)
        if (parts.port not in (None, 443) or parts.netloc.endswith(":")
                or parts.path not in ("", "/") or "?" in value):
            return ""
        host = domain_name(parts.hostname)
        # Reject IP literals (including abbreviated/numeric URL host forms),
        # special-use suffixes and names without a known registrable suffix.
        if host.rsplit(".", 1)[-1] in {
            "local", "localhost", "internal", "lan", "home", "onion", "test",
            "invalid", "example", "localdomain", "alt", "arpa",
        } or not cloudflare_zone.candidates(host):
            return ""
        return host
    except (HTTPException, ValueError, TypeError):
        return ""
