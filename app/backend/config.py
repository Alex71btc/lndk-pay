import copy
import fcntl
import hashlib
import json
import os
import stat
import time
from contextlib import contextmanager
import tempfile
from threading import RLock

from fastapi import HTTPException

from backend import ui_password

CONFIG_PATH = os.getenv("APP_CONFIG_PATH", "/data/config.json")
_CONFIG_WRITE_LOCK = RLock()
_UNCHANGED = object()
NWC_AUTO_LOCK_KEY = "nwc_auto_lock_minutes"
RELAY_ENABLED_KEY = "local_nwc_relay_enabled"
RELAY_CLIENT_URL_KEY = "local_nwc_relay_client_url"
RELAY_PUBLIC_URL_KEY = "local_nwc_relay_public_wss_url"
RELAY_USE_PUBLIC_ADDRESS_KEY = "local_nwc_relay_use_public_address"
RELAY_SHARED_DOMAIN_KEY = "local_nwc_relay_shared_domain"
RELAY_OWN_RECEIPTS_KEY = "local_relay_own_zap_receipts"
RELAY_NOTIFICATIONS_KEY = "local_relay_zap_notifications"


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
NEW_ADDRESS_PRIVACY = {"public_listing": False, "lnurl_wildcard": False, "show_standard_receiving_qr": True}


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


# Dedicated evidence, independent of the legacy local "published" flag and
# Cloudflare publication metadata. Ordinary config writers do not own it.
PUBLIC_ALIAS_DNS_CHECKS = "public_bip353_alias_checks"
# Explicit NIP-39 transactions own these fields. Generic setup saves must
# neither forget a signed head nor restore a superseded relay scope.
NIP39_FIELDS = ("nip39_publication_relays", "nip39_publication_evidence")


def bip353_base_domain(cfg):
    """Existing explicit domain / address / environment precedence."""
    domain = str(cfg.get("bip353_base_domain", "")).strip().lower()
    if domain:
        return domain
    address = str(cfg.get("public_bolt12_address", "")).strip().lower()
    if "@" in address:
        return address.split("@", 1)[1]
    domain = os.environ.get("BIP353_BASE_DOMAIN", "").strip().lower()
    if domain:
        return domain
    address = os.environ.get("PUBLIC_BIP353_ADDRESS", "").strip().lower()
    return address.split("@", 1)[1] if "@" in address else ""


def alias_dns_binding(cfg, name):
    """Bind evidence to the exact offer and canonical effective payment name."""
    alias = (cfg.get("aliases") or {}).get(name)
    if not isinstance(alias, dict):
        return None
    offer = alias.get("last_offer")
    domain = bip353_base_domain({**DEFAULT_CONFIG, **cfg}) or str(cfg.get("lnurl_base_domain") or "").strip().lower() \
        or os.environ.get("LNURL_BASE_DOMAIN", "").strip().lower()
    if not isinstance(offer, str) or not offer.startswith("lno1") or not domain:
        return None
    return {
        "dns_name": f"{name.lower()}.user._bitcoin-payment.{domain}".rstrip("."),
        "offer_sha256": hashlib.sha256(offer.encode()).hexdigest(),
    }


def alias_dns_check(cfg, name):
    binding = alias_dns_binding(cfg, name)
    checks = cfg.get(PUBLIC_ALIAS_DNS_CHECKS)
    check = checks.get(name) if isinstance(checks, dict) else None
    if binding and isinstance(check, dict) and all(check.get(k) == v for k, v in binding.items()):
        return check
    return None


def _prune_alias_dns_checks(cfg):
    """Discard obsolete evidence on every atomic config update (including reverting later)."""
    if PUBLIC_ALIAS_DNS_CHECKS not in cfg:
        return
    effective = _deep_merge(DEFAULT_CONFIG, cfg)
    checks = cfg[PUBLIC_ALIAS_DNS_CHECKS]
    valid = {name: check for name, check in checks.items() if alias_dns_check(effective, name)} \
        if isinstance(checks, dict) else {}
    if valid:
        cfg[PUBLIC_ALIAS_DNS_CHECKS] = valid
    else:
        cfg.pop(PUBLIC_ALIAS_DNS_CHECKS, None)


@contextmanager
def config_write_transaction(path=None):
    """Cooperative cross-process lock; never hold across an await.

    Use a stable sibling inode because config.json itself is atomically replaced.
    All external writers must use this same contract. Do not remove the lock file.
    """
    path = os.path.abspath(os.fspath(CONFIG_PATH if path is None else path))
    directory = os.path.dirname(path)
    with _CONFIG_WRITE_LOCK:
        os.makedirs(directory, exist_ok=True)
        lock_path = os.path.join(directory, "." + os.path.basename(path) + ".lock")
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("Configuration lock must be a regular file")
            os.fchmod(fd, 0o600)
            deadline = time.monotonic() + 2.0
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise HTTPException(503, "Configuration is busy. Try again.") from None
                    time.sleep(0.01)
            yield
        finally:
            os.close(fd)


@contextmanager
def zap_identity_admission_guard(*, exclusive=False):
    """Shared by payable Zap admissions; exclusive only for identity removal.

    This is NOT the configuration write lock. Admissions can hold it across
    wallet awaits, while removal tries it without waiting. The stable sibling
    inode also protects cooperative workers in separate processes.
    """
    path = os.path.abspath(os.fspath(CONFIG_PATH))
    lock_path = os.path.join(os.path.dirname(path), "." + os.path.basename(path) + ".zap-admission.lock")
    fd = None
    try:
        try:
            fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("Zap admission lock must be a regular file")
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        except BlockingIOError:
            if exclusive:
                raise HTTPException(409, detail={"code": "zap.activation.remove_pending"}) from None
            raise HTTPException(503, "Nostr identity update in progress; retry") from None
        except OSError:
            detail = {"code": "zap.activation.remove_failed"} if exclusive else "Zap receipt queue unavailable"
            raise HTTPException(503, detail=detail) from None
        yield
    finally:
        if fd is not None:
            os.close(fd)


SETUP_CONFIG_FIELDS = frozenset({
    "ui_password_hash", "lightning_backend", "aliases",
    "public_receiving_backend_id", "bip353_publications",
    "public_bolt12_address", "public_lnurl_address", "bip353_base_domain",
    "lnurl_base_domain", "lnurl_base_url", "dns_mode", "cloudflare",
    "retired_payment_aliases", "public_standard_offer", "payment_mode",
    "address_privacy", "setup_domains", "nip05_domain", "allow_unsigned_bip353", "identity_map",
    RELAY_PUBLIC_URL_KEY, RELAY_CLIENT_URL_KEY, RELAY_USE_PUBLIC_ADDRESS_KEY, RELAY_SHARED_DOMAIN_KEY,
    RELAY_OWN_RECEIPTS_KEY, RELAY_NOTIFICATIONS_KEY, RELAY_ENABLED_KEY,
})


def _merge_setup_changes(previous, cfg, expected_config, *, strict_setup=False):
    """Compare the authorized snapshot and merge only fields the request changed."""
    changed = {
        key for key in cfg.keys() | expected_config.keys()
        if cfg.get(key, _UNCHANGED) != expected_config.get(key, _UNCHANGED)
    }
    # Ordinary writers merge independent changes. A setup draft also depends on
    # every setting displayed in, or used to validate, that draft.
    dependencies = changed | (SETUP_CONFIG_FIELDS if strict_setup else {
        "ui_password_hash", "lightning_backend", "aliases",
        "public_receiving_backend_id", "bip353_publications",
        "public_bolt12_address", "public_lnurl_address", "bip353_base_domain",
        "lnurl_base_domain", "lnurl_base_url", "dns_mode", "cloudflare",
        "retired_payment_aliases", "public_standard_offer", "payment_mode", "address_privacy",
        "setup_domains", "nip05_domain",
    })
    for key in dependencies:
        if previous.get(key, _UNCHANGED) != expected_config.get(key, _UNCHANGED):
            raise HTTPException(409, "Configuration changed. Reload Setup before saving.")
    merged = copy.deepcopy(previous)
    for key in changed:
        if key in cfg:
            merged[key] = cfg[key]
        else:
            merged.pop(key, None)
    return merged


def save_config(cfg, *, expected_lnd_revision=_UNCHANGED, expected_config=None,
                preserve_ui_password=False, strict_setup=False):
    with config_write_transaction():
        previous = load_config()
        if expected_config is not None:
            if expected_lnd_revision is not _UNCHANGED:
                # Explicit LND lifecycle authorization additionally requires the
                # original whole configuration, not just the LND revision.
                changed = {key for key in cfg.keys() | expected_config.keys()
                           if cfg.get(key, _UNCHANGED) != expected_config.get(key, _UNCHANGED)}
                if changed - {"lightning_backend", "public_receiving_backend_id"}:
                    raise ValueError("LND lifecycle cannot change unrelated fields")
            cfg = _merge_setup_changes(previous, cfg, expected_config, strict_setup=strict_setup)
        old_lnd = (previous.get("lightning_backend") or {}).get("lnd") or {}
        new_lnd = (cfg.get("lightning_backend") or {}).get("lnd") or {}
        if expected_lnd_revision is not _UNCHANGED:
            if old_lnd.get("revision") != expected_lnd_revision:
                raise HTTPException(409, "The LND settings changed. Reload before saving.")
            if expected_config is None:
                raise ValueError("LND lifecycle requires an original configuration snapshot")
        elif old_lnd.get("revision") and old_lnd != new_lnd:
            raise HTTPException(409, "The LND settings changed. Reload before saving.")
        if preserve_ui_password:
            # A normal runtime writer does not own the credential. In particular,
            # an old snapshot must not restore a superseded password.
            cfg = {**cfg, "ui_password_hash": previous.get("ui_password_hash", "")}
            # Dedicated field transactions own these fields. A generic save
            # must not drop a newly queued zap or restore migrated plaintext.
            for key in (
                "identity_map", "pending_zaps", "nostr_server_privkey", "nostr_notify_nsec",
                RELAY_ENABLED_KEY, RELAY_CLIENT_URL_KEY, RELAY_PUBLIC_URL_KEY, RELAY_USE_PUBLIC_ADDRESS_KEY, RELAY_SHARED_DOMAIN_KEY,
                RELAY_OWN_RECEIPTS_KEY, RELAY_NOTIFICATIONS_KEY,
            ):
                if key in previous:
                    cfg[key] = previous[key]
                else:
                    cfg.pop(key, None)
        # Only the authenticated NWC security settings transaction owns this
        # field, including when a setup draft predates a timeout change.
        cfg = dict(cfg)
        if NWC_AUTO_LOCK_KEY in previous:
            cfg[NWC_AUTO_LOCK_KEY] = previous[NWC_AUTO_LOCK_KEY]
        else:
            cfg.pop(NWC_AUTO_LOCK_KEY, None)
        # Rebase independently committed public DNS checks; a stale writer
        # must neither drop new evidence nor restore old evidence.
        if PUBLIC_ALIAS_DNS_CHECKS in previous:
            cfg[PUBLIC_ALIAS_DNS_CHECKS] = previous[PUBLIC_ALIAS_DNS_CHECKS]
        else:
            cfg.pop(PUBLIC_ALIAS_DNS_CHECKS, None)
        for field in NIP39_FIELDS:
            if field in previous:
                cfg[field] = copy.deepcopy(previous[field])
            else:
                cfg.pop(field, None)
        _prune_alias_dns_checks(cfg)
        cfg = _remember_initial_backend_setup(cfg)
        _write_config(cfg)
        # Return the committed snapshot for a multi-step lifecycle operation.
        # Do not rebase a later step on a concurrent writer's state.
        return copy.deepcopy(cfg)


def save_runtime_config(cfg, *, expected_lnd_revision=_UNCHANGED, expected_config=None, strict_setup=False):
    """Runtime saves can change credentials only with an authorized snapshot."""
    return save_config(cfg, expected_lnd_revision=expected_lnd_revision,
                       expected_config=expected_config, preserve_ui_password=expected_config is None,
                       strict_setup=strict_setup)



def mutate_runtime_config(mutate):
    """Apply a synchronous field mutation to the current config under the lock.

    This API is not authorized to change credentials or backend lifecycle state.
    Callbacks must not perform I/O, await, or recursively acquire the config lock.
    Return True to commit; False to leave the on-disk file untouched.
    """
    def guarded(current, existed):
        if not existed:
            current.update(copy.deepcopy(DEFAULT_CONFIG))
            current["address_privacy"] = dict(NEW_ADDRESS_PRIVACY)
        protected = {key: copy.deepcopy(current[key]) for key in
                     ("ui_password_hash", "lightning_backend") if key in current}
        if not mutate(current):
            return False
        for key in ("ui_password_hash", "lightning_backend"):
            if (key in current) != (key in protected) or (key in protected and current[key] != protected[key]):
                raise ValueError("Runtime mutation cannot change credentials or backend lifecycle")
        return True
    return update_raw_config(CONFIG_PATH, guarded)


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


def update_raw_config(path, mutate):
    """Apply a synchronous field mutation to the latest on-disk JSON.

    Unlike load_config(), this does not add defaults to an existing file.
    The callback receives (config, existed), returning True only to commit.
    Invalid JSON is never treated as an empty configuration.
    """
    path = os.path.abspath(os.fspath(path))
    with config_write_transaction(path):
        if os.path.islink(path):
            raise ValueError("Configuration must not be a symlink")
        existed = os.path.lexists(path)
        if existed:
            with open(path, encoding="utf-8") as handle:
                current = json.load(handle)
        else:
            current = {}
        if not isinstance(current, dict):
            raise ValueError("Configuration must be a JSON object")
        if not mutate(current, existed):
            return False
        _prune_alias_dns_checks(current)
        _atomic_write_config(path, current)
        return True


def _write_config(cfg):
    _atomic_write_config(CONFIG_PATH, _remember_initial_backend_setup(cfg))


def _atomic_write_config(path, cfg):
    path = os.path.abspath(os.fspath(path))
    os.makedirs(os.path.dirname(path), exist_ok=True)

    # Atomic, owner-only file: configuration contains backend API credentials.
    fd, temporary = tempfile.mkstemp(prefix=".config-", dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(cfg, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, path)
        directory = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def hash_ui_password(password: str) -> str:
    """Legacy deterministic hash for environment-only auth and compatibility.

    Never use this helper for newly persisted credentials.
    """
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def migrate_ui_password_hash(expected_hash: str, replacement: str) -> bool:
    """CAS a verified persisted legacy credential; preserve all other fields.

    The caller must have verified the password and derived its replacement
    outside the config lock, through the shared runtime KDF admission gate.
    """
    if not ui_password.is_legacy_hash(expected_hash) or not ui_password.is_argon_hash(replacement):
        raise ValueError("Invalid password migration profile")

    def migrate(current, existed):
        if not existed or str(current.get("ui_password_hash") or "").strip() != expected_hash:
            return False
        current["ui_password_hash"] = replacement
        return True

    return update_raw_config(CONFIG_PATH, migrate)


def initialize_ui_password(password: str) -> None:
    with config_write_transaction():
        cfg = load_config()
        if str(cfg.get("ui_password_hash") or "").strip():
            return

        password = password.strip()
        if not password:
            raise ValueError("The initial BOLT12 Pay password is empty.")

        cfg["ui_password_hash"] = ui_password.create_ui_password_hash(password)
        _write_config(cfg)


def initialize_backend_lifecycle(defaults_path: str) -> None:
    """Seed a new install without rewriting any existing configuration."""
    with config_write_transaction():
        if os.path.lexists(CONFIG_PATH):
            return
        cfg = {}
        if os.path.isfile(defaults_path):
            with open(defaults_path, encoding="utf-8") as defaults:
                cfg = json.load(defaults)
        cfg["address_privacy"] = dict(NEW_ADDRESS_PRIVACY)
        cfg[RELAY_NOTIFICATIONS_KEY] = {"mode": "disabled"}
        cfg["lightning_backend"] = {
            "lifecycle_version": BACKEND_LIFECYCLE_VERSION,
            "active": None,
            "lnd": {"enabled": False, "removed": True, "access_requested": False},
        }
        _write_config(cfg)
