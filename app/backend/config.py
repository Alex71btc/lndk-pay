import copy
import hashlib
import json
import os
import tempfile
from threading import RLock

from fastapi import HTTPException

CONFIG_PATH = os.getenv("APP_CONFIG_PATH", "/data/config.json")
_CONFIG_WRITE_LOCK = RLock()
_UNCHANGED = object()


DEFAULT_CONFIG = {
    "public_bolt12_address": "bolt12@pay.local",
    "bip353_base_domain": "",  # Empty on legacy installs: derive from the public address.
    "public_lnurl_address": "lnurl@pay.local",
    "lnurl_base_domain": "",
    "lnurl_base_url": "",
    "payment_mode": "compatibility",  # compatibility | privacy
    "allow_unsigned_bip353": False,  # Explicit outgoing-only exception; never disable validation.
    "dns_mode": "none",   # none | manual | cloudflare
    "ui_password_hash": "",
    "cloudflare": {
        "enabled": False,
        "zone_name": "",
        "zone_id": "",
        "api_token": ""
    },
    "lightning_backend": {"active": "lnd-default", "phoenixd": None},
    "aliases": {}
}

BACKEND_LIFECYCLE_VERSION = 1
NEW_ADDRESS_PRIVACY = {"public_listing": False, "lnurl_wildcard": False, "show_standard_receiving_qr": False}


def _deep_merge(defaults, current):
    if not isinstance(defaults, dict):
        return current

    merged = copy.deepcopy(defaults)
    for key, value in (current or {}).items():
        if key in merged and isinstance(merged[key], dict) and isinstance(value, dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def load_config():
    if not os.path.exists(CONFIG_PATH):
        return {**copy.deepcopy(DEFAULT_CONFIG), "address_privacy": dict(NEW_ADDRESS_PRIVACY)}

    with open(CONFIG_PATH, "r") as f:
        current = json.load(f)

    return _deep_merge(DEFAULT_CONFIG, current)


def save_config(cfg, *, expected_lnd_revision=_UNCHANGED):
    with _CONFIG_WRITE_LOCK:
        previous = load_config()
        old_lnd = (previous.get("lightning_backend") or {}).get("lnd") or {}
        new_lnd = (cfg.get("lightning_backend") or {}).get("lnd") or {}
        if expected_lnd_revision is not _UNCHANGED:
            if old_lnd.get("revision") != expected_lnd_revision:
                raise HTTPException(409, "The LND settings changed. Reload before saving.")
            # This write owns only lifecycle state and the legacy receiving pin.
            previous["lightning_backend"] = cfg["lightning_backend"]
            if not previous.get("public_receiving_backend_id") and cfg.get("public_receiving_backend_id"):
                previous["public_receiving_backend_id"] = cfg["public_receiving_backend_id"]
            cfg = previous
        elif old_lnd.get("revision") and old_lnd != new_lnd:
            raise HTTPException(409, "The LND settings changed. Reload before saving.")
        _write_config(cfg)



def initial_backend_setup_required(cfg):
    settings = cfg.get("lightning_backend") or {}

    # Existing installations retain their previous behaviour.
    if "lifecycle_version" not in settings:
        return False

    if settings.get("initial_backend_setup_completed"):
        return False

    # Compatibility with configurations created before this marker.
    lnd = settings.get("lnd") or {}
    return not bool(
        settings.get("active")
        or settings.get("phoenixd")
        or settings.get("detached_phoenixd")
        or lnd.get("node_id")
    )


def _remember_initial_backend_setup(cfg):
    settings = cfg.get("lightning_backend") or {}

    if (
        "lifecycle_version" in settings
        and not settings.get("initial_backend_setup_completed")
        and not initial_backend_setup_required(cfg)
    ):
        cfg = dict(cfg)
        cfg["lightning_backend"] = {
            **settings,
            "initial_backend_setup_completed": True,
        }

    return cfg


def _write_config(cfg):
    cfg = _remember_initial_backend_setup(cfg)
    os.makedirs(os.path.dirname(CONFIG_PATH), exist_ok=True)

    # Atomic, owner-only file: configuration contains backend API credentials.
    fd, temporary = tempfile.mkstemp(prefix=".config-", dir=os.path.dirname(CONFIG_PATH))
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(cfg, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, CONFIG_PATH)
        directory = os.open(os.path.dirname(CONFIG_PATH), os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def hash_ui_password(password: str) -> str:
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def initialize_ui_password(password: str) -> None:
    cfg = load_config()
    if str(cfg.get("ui_password_hash") or "").strip():
        return

    password = password.strip()
    if not password:
        raise ValueError("The initial BOLT12 Pay password is empty.")

    cfg["ui_password_hash"] = hash_ui_password(password)
    save_config(cfg)


def initialize_backend_lifecycle(defaults_path: str) -> None:
    """Seed a new install without rewriting any existing configuration."""
    with _CONFIG_WRITE_LOCK:
        if os.path.lexists(CONFIG_PATH):
            return
        cfg = {}
        if os.path.isfile(defaults_path):
            with open(defaults_path, encoding="utf-8") as defaults:
                cfg = json.load(defaults)
        cfg["address_privacy"] = dict(NEW_ADDRESS_PRIVACY)
        cfg["lightning_backend"] = {
            "lifecycle_version": BACKEND_LIFECYCLE_VERSION,
            "active": None,
            "lnd": {"enabled": False, "removed": True, "access_requested": False},
        }
        _write_config(cfg)
