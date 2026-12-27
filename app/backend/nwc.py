from __future__ import annotations

import json
import hashlib
import hmac
import os
import secrets
import time
import tempfile
import uuid
from pathlib import Path
from typing import Any

from coincurve import PrivateKey

NWC_CONNECTIONS_PATH = Path(os.getenv('APP_DATA_DIR', '/data')) / 'config/nwc_connections.json'
DEFAULT_NWC_RELAY = "wss://relay.getalby.com/v1"
PAIR_RELAY_ACCESS = "pair-v1"


def _ensure_parent(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)


def _derive_nostr_pubkey_from_privkey_hex(privkey_hex: str) -> str:
    raw = bytes.fromhex(privkey_hex)
    pub_uncompressed = PrivateKey(raw).public_key.format(compressed=False)
    return pub_uncompressed[1:33].hex()


def _read_store() -> list[dict[str, Any]]:
    if NWC_CONNECTIONS_PATH.is_symlink():
        raise ValueError("The NWC connection store must be a regular file")
    try:
        stored = json.loads(NWC_CONNECTIONS_PATH.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    if not isinstance(stored, list) or not all(isinstance(item, dict) for item in stored):
        raise ValueError("Invalid NWC connection store")
    return stored


def _load_raw(*, metadata_only=False) -> list[dict[str, Any]]:
    stored = _read_store()
    key = None
    for item in stored:
        if metadata_only:
            item.pop("client_secret", None)
            item.pop("client_secret_encrypted", None)
            continue
        if "client_secret_encrypted" in item:
            from backend.app import _decrypt_nostr_secret
            if key is None:
                key = _client_key(existing=True)
            item["client_secret"] = _decrypt_nostr_secret(
                item.pop("client_secret_encrypted"), key, _client_field(item)
            )
    return stored


def load_connection_metadata():
    return _load_raw(metadata_only=True)


def _client_field(item):
    return f"nwc-client:{item['id']}:{item.get('backend_id', 'lnd-default')}"


def _client_key(*, existing=False):
    import hashlib
    import hmac
    from backend.app import CONFIG_DIR, _load_secret_store_raw
    from backend.local_secret_key import load_key
    metadata = _load_secret_store_raw().get("_encryption")
    local_envelope = isinstance(metadata, dict) and metadata.get("provider") == "local-file-v1"
    master = load_key(CONFIG_DIR / "nostr-master.key", existing_store=existing or local_envelope)
    return hmac.new(master, b"bolt12-pay:nwc-client-keys:v1", hashlib.sha256).digest()


def _save_raw(items: list[dict[str, Any]]) -> None:
    from backend.app import _encrypt_nostr_secret
    stored = []
    key = _client_key() if items else None
    for item in items:
        encoded = dict(item)
        encoded["client_secret_encrypted"] = _encrypt_nostr_secret(
            encoded.pop("client_secret"), key, _client_field(item)
        )
        stored.append(encoded)
    _write_store(stored)


def _write_store(stored: list[dict[str, Any]]) -> None:
    _ensure_parent(NWC_CONNECTIONS_PATH)
    fd, temporary = tempfile.mkstemp(prefix='.nwc-', dir=NWC_CONNECTIONS_PATH.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            json.dump(stored, handle, ensure_ascii=False, indent=2)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, NWC_CONNECTIONS_PATH)
        from backend.local_secret_key import _fsync_directory
        _fsync_directory(NWC_CONNECTIONS_PATH.parent)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def secure_client_secrets(signer_pubkey: str) -> None:
    items = _load_raw()
    if not items:
        return
    for item in items:
        if (not signer_pubkey or signer_pubkey != item.get("wallet_service_pubkey")
                or _derive_nostr_pubkey_from_privkey_hex(item["client_secret"]) != item.get("client_pubkey")):
            raise ValueError("The original NWC identities could not be verified")
    _save_raw(items)
    if _load_raw() != items:
        raise ValueError("Could not verify the encrypted NWC connections")


def _find_connection_index(items: list[dict[str, Any]], connection_id: str) -> int:
    for index, item in enumerate(items):
        if item.get("id") == connection_id:
            return index
    return -1


def list_nwc_connections() -> list[dict[str, Any]]:
    return _load_raw()


def get_nwc_connection(connection_id: str) -> dict[str, Any] | None:
    items = list_nwc_connections()
    index = _find_connection_index(items, connection_id)
    return items[index] if index >= 0 else None


def create_nwc_connection(
    *,
    wallet_service_pubkey: str,
    name: str,
    relay_url: str,
    allow_get_info: bool,
    allow_get_balance: bool,
    allow_pay_invoice: bool,
    max_payment_sat: int,
    budget_period: str,
    budget_amount_sat: int,
    backend_id: str = 'lnd-default',
    integrated_relay: bool = False,
    relay_runtime_url: str | None = None,
    secured_relay: bool = False,
    shared_relay_ingress: bool = False,
) -> dict[str, Any]:
    now = int(time.time())
    client_secret = secrets.token_hex(32)
    client_pubkey = _derive_nostr_pubkey_from_privkey_hex(client_secret)

    item = {
        'backend_id': backend_id,
        "id": str(uuid.uuid4()),
        "name": name.strip() or "NWC Connection",
        "relay_url": (relay_url or DEFAULT_NWC_RELAY).strip(),
        "wallet_service_pubkey": wallet_service_pubkey.strip().lower(),
        "client_secret": client_secret,
        "client_pubkey": client_pubkey,
        "permissions": {
            "get_info": bool(allow_get_info),
            "get_balance": bool(allow_get_balance),
            "pay_invoice": bool(allow_pay_invoice),
        },
        "limits": {
            "max_payment_sat": int(max_payment_sat),
            "budget_period": str(budget_period or "none").strip().lower(),
            "budget_amount_sat": int(budget_amount_sat or 0),
        },
        "enabled": True,
        "created_at": now,
    }
    if integrated_relay:
        item["relay_source"] = "integrated"
        if secured_relay:
            item["relay_access"] = PAIR_RELAY_ACCESS
            if shared_relay_ingress:
                item["shared_relay_ingress"] = "shared-domain-v1"
        if relay_runtime_url and relay_runtime_url != item["relay_url"]:
            item["relay_runtime_url"] = relay_runtime_url

    items = list_nwc_connections()
    items.append(item)
    _save_raw(items)
    return item


def edit_nwc_connection(
    connection_id: str, *, name: str, permissions: dict, limits: dict, revision: int, carry: dict,
    assignment=None, relay_cutoff=None,
) -> dict:
    from backend.nwc_budget import BudgetEditConflict
    # Called by BudgetStore with its write lock held. Preserve the existing
    # secret envelope, pair identifiers and legacy usage. Relay metadata is
    # untouched unless a validated combined assignment is explicitly supplied.
    items = _read_store()
    index = _find_connection_index(items, connection_id)
    if index < 0:
        raise KeyError("NWC connection not found")
    item = items[index]
    if item.get("settings_revision", 0) != revision:
        raise BudgetEditConflict("NWC settings changed")
    item["settings_revision"] = revision + 1
    if carry:
        item["budget_carry_windows"] = carry
    else:
        item.pop("budget_carry_windows", None)
    item["name"] = name.strip() or "NWC Connection"
    item["permissions"] = {**(item.get("permissions") or {}), **permissions}
    item["limits"] = {**(item.get("limits") or {}), **limits}
    if assignment is not None and relay_assignment(item) != assignment:
        _apply_relay_assignment(item, assignment, relay_cutoff())
    _write_store(items)
    return item


# Only these fields describe a connection's relay assignment. The generation
# fences stale workers and the per-generation capability revokes old local URIs.
RELAY_ASSIGNMENT_FIELDS = ("relay_url", "relay_source", "relay_runtime_url",
                           "relay_access", "shared_relay_ingress")


def relay_assignment(item):
    return {key: item[key] for key in RELAY_ASSIGNMENT_FIELDS if key in item}


def relay_binding(item):
    return (item.get("id"), item.get("client_pubkey"), item.get("wallet_service_pubkey"),
            item.get("backend_id", "lnd-default"), item.get("relay_generation", 0),
            item.get("relay_accept_after", 0), tuple(sorted(relay_assignment(item).items())))


def confirm_relay_store():
    """Re-establish directory durability after a lost rename acknowledgement."""
    from backend.local_secret_key import _fsync_directory
    _fsync_directory(NWC_CONNECTIONS_PATH.parent)


def replace_relay_assignment(connection_id, *, revision, assignment, accept_after):
    """CAS and atomic raw-store replacement; never decrypt or rewrap a secret."""
    from backend.nwc_budget import BudgetEditConflict
    items = _read_store()
    index = _find_connection_index(items, connection_id)
    if index < 0:
        raise KeyError(connection_id)
    item = items[index]
    if item.get("settings_revision", 0) != revision:
        raise BudgetEditConflict("NWC settings changed")
    if relay_assignment(item) == assignment:
        return
    _apply_relay_assignment(item, assignment, accept_after)
    item["settings_revision"] = revision + 1
    _write_store(items)


def _apply_relay_assignment(item, assignment, accept_after):
    for field in RELAY_ASSIGNMENT_FIELDS:
        item.pop(field, None)
    item.update(assignment)
    item["relay_generation"] = item.get("relay_generation", 0) + 1
    # Never reduce an earlier fence (e.g. a second switch during the clock window).
    item["relay_accept_after"] = max(item.get("relay_accept_after", 0), accept_after)


def relay_access_token(item: dict[str, Any]) -> str:
    message = b"bolt12-pay:relay-pair:v1:" + item["id"].encode("ascii")
    if generation := item.get("relay_generation", 0):
        message += b":generation:" + str(generation).encode("ascii")
    return hmac.new(
        bytes.fromhex(item["client_secret"]),
        message,
        hashlib.sha256,
    ).hexdigest()


def build_nwc_uri(item: dict[str, Any]) -> str:
    from urllib.parse import quote

    wallet_service_pubkey = str(item.get("wallet_service_pubkey") or "").strip()
    relay_url = str(item.get("relay_url") or "").strip()
    client_secret = str(item.get("client_secret") or "").strip()

    if not wallet_service_pubkey or not relay_url or not client_secret:
        raise ValueError("Incomplete NWC connection")
    if item.get("relay_source") == "integrated" and item.get("relay_access") == PAIR_RELAY_ACCESS:
        relay_url = f"{relay_url.rstrip('/')}/nwc/{relay_access_token(item)}"

    return (
        f"nostr+walletconnect://{wallet_service_pubkey}"
        f"?relay={quote(relay_url, safe='')}"
        f"&secret={client_secret}"
    )


def toggle_nwc_connection(connection_id: str) -> dict[str, Any]:
    # Authenticate/decrypt as before; do not mutate a locked store.
    current = get_nwc_connection(connection_id)
    if current is None:
        raise KeyError("NWC connection not found")
    items = _read_store()
    index = _find_connection_index(items, connection_id)
    if index < 0:
        raise KeyError("NWC connection not found")
    item = items[index]
    item["enabled"] = not bool(item.get("enabled", True))
    item["settings_revision"] = item.get("settings_revision", 0) + 1
    _write_store(items)
    return {**current, "enabled": item["enabled"], "settings_revision": item["settings_revision"]}


def delete_nwc_connection(connection_id: str) -> None:
    items = list_nwc_connections()
    index = _find_connection_index(items, connection_id)

    if index < 0:
        raise KeyError("NWC connection not found")

    del items[index]
    _save_raw(items)


def update_nwc_connection_usage(connection_id: str, period_key: str, spent_sat: int) -> dict[str, Any]:
    items = list_nwc_connections()
    index = _find_connection_index(items, connection_id)

    if index < 0:
        raise KeyError("NWC connection not found")

    item = items[index]
    item["usage"] = {
        "period_key": str(period_key),
        "spent_sat": int(spent_sat),
    }

    _save_raw(items)
    return item


def load_connections() -> list[dict[str, Any]]:
    return list_nwc_connections()
