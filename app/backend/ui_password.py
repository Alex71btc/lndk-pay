"""UI credential encoding and verification with a fixed Argon2id profile."""
import hashlib
import hmac
import re
import secrets

from argon2.exceptions import VerificationError
from argon2.low_level import Type, hash_secret, verify_secret

# Only this explicitly supported PHC profile is admitted to the native KDF.
# Two simultaneous calls at the application admission gate use 64 MiB of
# Argon2 working memory in total (plus normal library/thread overhead).
MEMORY_KIB = 32768
TIME_COST = 3
PARALLELISM = 1
MAX_CONCURRENT = 2
_LEGACY = re.compile(r"[0-9a-f]{64}")
_ARGON = re.compile(
    rf"\$argon2id\$v=19\$m={MEMORY_KIB},t={TIME_COST},p={PARALLELISM}"
    r"\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}"
)


def is_legacy_hash(encoded: str) -> bool:
    return _LEGACY.fullmatch(encoded) is not None


def create_ui_password_hash(password: str) -> str:
    """Use only at bootstrap or inside the shared runtime KDF admission gate."""
    return hash_secret(
        password.encode("utf-8"), secrets.token_bytes(16),
        time_cost=TIME_COST, memory_cost=MEMORY_KIB, parallelism=PARALLELISM,
        hash_len=32, type=Type.ID, version=19,
    ).decode("ascii")


def is_argon_hash(encoded: str) -> bool:
    return _ARGON.fullmatch(encoded) is not None


def verify_ui_password(password: str, encoded: str) -> bool:
    """Verify legacy SHA-256 or the bounded Argon2id profile, never write."""
    if is_legacy_hash(encoded):
        try:
            return hmac.compare_digest(
                hashlib.sha256(password.encode("utf-8")).hexdigest(), encoded
            )
        except UnicodeError:
            return False
    if not is_argon_hash(encoded):
        return False
    try:
        return verify_secret(encoded.encode("ascii"), password.encode("utf-8"), Type.ID)
    except (VerificationError, UnicodeError):
        return False
