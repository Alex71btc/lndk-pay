"""Offline Cloudflare zone suggestions, not provider ownership verification."""
import json
from functools import lru_cache
from pathlib import Path


@lru_cache(maxsize=1)
def _rules():
    path = Path(__file__).resolve().parents[1] / "assets" / "cloudflare-zone-rules.js"
    try:
        # The same immutable data is delivered to the browser. Never execute it.
        literal = path.read_text(encoding="utf-8").split(
            "globalThis.Bolt12CloudflareSuffixRules = ", 1
        )[1].strip().removesuffix(";")
        return frozenset(json.loads(literal))
    except (OSError, ValueError, IndexError, TypeError):
        return frozenset()  # No guess if the list is unavailable.


def candidates(domain):
    """Return possible zones from the registrable domain to the receiving host.

    Unlike the PSL's implicit wildcard, unknown suffixes require operator input.
    Includes private suffixes; exceptions take precedence over wildcard rules.
    """
    labels = domain.lower().rstrip(".").split(".")
    if len(labels) < 2 or not all(labels):
        return []
    rules = _rules()
    length = 0
    for i in range(len(labels)):
        suffix = ".".join(labels[i:])
        if "!" + suffix in rules:
            length = len(labels) - i - 1
            break
        if suffix in rules:
            length = max(length, len(labels) - i)
        if i and "*." + suffix in rules:
            length = max(length, len(labels) - i + 1)
    if not length or length >= len(labels):
        return []
    return [".".join(labels[i:]) for i in range(len(labels) - length - 1, -1, -1)]


def automatic_zone(domain, previous_zone):
    """Preserve a compatible saved zone, including a delegated subdomain."""
    if previous_zone and (domain == previous_zone or domain.endswith("." + previous_zone)):
        return previous_zone
    return next(iter(candidates(domain)), "")
