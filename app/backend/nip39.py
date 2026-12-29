"""Explicit, on-demand NIP-39 claim editing; only saved NIP-05 endpoints are verified.

Only authenticated callers with a saved identity and matching existing signer
may publish. Relay reads use the public, DNS-pinned Zap transport.
"""
import asyncio
import hashlib
import json
import re
import time
from urllib.parse import urlsplit

import coincurve
import websockets
from backend import lnurl_egress
from pydantic import BaseModel, ConfigDict, Field
from typing import Literal

from backend.zap_relay_security import connect_public_zap_relay

KIND = 10011
PLATFORMS = ("github", "twitter", "mastodon", "telegram", "bluesky", "discord")
MAX_RELAYS = 8
DEFAULT_RELAYS = ("wss://relay.primal.net", "wss://relay.damus.io", "wss://nos.lol", "wss://offchain.pub")
RELAY_KEY = "nip39_publication_relays"
EVIDENCE_KEY = "nip39_publication_evidence"
MAX_TAGS = 256
MAX_EVENT_BYTES = 48 * 1024
READ_SECONDS = 8
NIP05_SECONDS = 8
NIP05_NAME = re.compile(r"[a-z0-9._-]{1,64}")
HEX64 = re.compile(r"[0-9a-f]{64}")
DIGITS = r"[1-9][0-9]{0,31}"
CHANNEL = r"[A-Za-z0-9_]{1,64}"
DOMAIN_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
DOMAIN = re.compile(rf"(?:{DOMAIN_LABEL}\.)+[a-z](?:[a-z0-9-]{{0,61}}[a-z0-9])")
# One bounded interactive operation per process, no queued network jobs.
operation_lock = asyncio.Lock()


class Read(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    alias: str = Field(min_length=1, max_length=128)


class Change(Read):
    revision: str = Field(pattern=r"^[0-9a-f]{64}$")
    action: Literal["add", "edit", "remove"]
    index: int | None = Field(default=None, ge=0, lt=MAX_TAGS)
    platform: str = Field(default="", max_length=32)
    identity: str = Field(default="", max_length=256)
    proof: str = Field(default="", max_length=1024)
    confirmed: bool
    partial_confirmed: bool = False


class AddressRead(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    address: str = Field(min_length=3, max_length=320)


class AddressChange(AddressRead):
    revision: str = Field(pattern=r"^[0-9a-f]{64}$")
    action: Literal["add", "remove"]
    confirmed: bool
    partial_confirmed: bool = False


class ExternalComplete(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    token: str = Field(pattern=r"^[0-9a-f]{64}$", repr=False)
    method: Literal["browser", "nsec", "bunker", "connected", "session"]
    signed: dict | None = Field(default=None, repr=False)
    nsec: str = Field(default="", max_length=128, repr=False)
    bunker: str = Field(default="", max_length=2048, repr=False)
    connection: str = Field(default="", max_length=64, repr=False)



class OnboardPreview(AddressRead):
    revision: str = Field(pattern=r"^[0-9a-f]{64}$")
    method: Literal["browser", "nsec", "bunker", "existing", "session"]
    connection: str = Field(default="", max_length=64, repr=False)
    pubkey: str = Field(default="", max_length=128)
    identity_alias: str = Field(default="", max_length=64)
    nsec: str = Field(default="", max_length=128, repr=False)
    bunker: str = Field(default="", max_length=2048, repr=False)


class OnboardConfirm(AddressRead):
    token: str = Field(pattern=r"^[0-9a-f]{64}$", repr=False)
    confirmed: bool


class OnboardCancel(AddressRead):
    token: str = Field(pattern=r"^[0-9a-f]{64}$", repr=False)


class RelaySelection(Read):
    relays: list[str] = Field(min_length=2, max_length=MAX_RELAYS)
    previous: list[str] = Field(min_length=2, max_length=MAX_RELAYS)
    confirmed: bool


def publication_relays(values, *, minimum=2, maximum=MAX_RELAYS):
    """Separate explicitly scoped public WSS destinations, never credentials."""
    if not isinstance(values, (list, tuple)) or not minimum <= len(values) <= maximum:
        raise ValueError("invalid scope")
    result = []
    hosts = set()
    for value in values:
        if (not isinstance(value, str) or not value.isascii() or len(value) > 512
                or any(c.isspace() or ord(c) <= 32 or ord(c) == 127 for c in value)
                or any(c in value for c in ("?", "#", "%", "\\"))):
            raise ValueError("invalid relay")
        parts = urlsplit(value)
        host = parts.hostname or ""
        if (parts.scheme != "wss" or not _domain(host)
                or parts.netloc.lower() != host or parts.port is not None
                or any(part in (".", "..") for part in parts.path.split("/"))):
            raise ValueError("invalid relay")
        url = "wss://" + host + parts.path.rstrip("/")
        if host in hosts:
            raise ValueError("duplicate host")
        hosts.add(host)
        result.append(url)
    return result

def _domain(value):
    return bool(len(value) <= 253 and DOMAIN.fullmatch(value)
                and value.rsplit(".", 1)[-1] not in
                {"local", "localhost", "internal", "lan", "onion", "invalid", "test", "example"})


def nip05_tag(domain, name):
    """LA Wallet-compatible proposed extension, not a general URL input."""
    if (not isinstance(domain, str) or not isinstance(name, str)
            or not _domain(domain) or not NIP05_NAME.fullmatch(name)):
        raise ValueError("invalid NIP-05 identifier")
    return ["i", "nip05:" + domain, name]


def nip05_claim(tag):
    """Recognize canonical claims; preserve malformed/future forms as unknown."""
    if (len(tag) < 3 or tag[0] != "i" or not isinstance(tag[1], str)
            or not tag[1].startswith("nip05:") or not isinstance(tag[2], str)
            or not tag[1].isascii() or not tag[2].isascii()):
        return None
    try:
        # Normalize known identity components for comparisons only. The
        # original event tag and any extension fields remain untouched.
        return nip05_tag(tag[1][6:].lower(), tag[2].lower())
    except ValueError:
        return None


def _unique_json(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


async def verify_nip05(tag, pubkey):
    """Check only the server-derived HTTPS well-known endpoint, no redirects.

    Reuse LNURL's DNS validation, IP pinning, TLS hostname, no-env-proxy
    and bounded body transport, without its redirect-following wrapper.
    No untrusted response, URL, credential or exception reaches the UI.
    """
    if nip05_claim(tag) != tag or not HEX64.fullmatch(pubkey):
        return "invalid_proof"
    domain, name = tag[1][6:], tag[2]
    try:
        url = lnurl_egress.checked_url(
            f"https://{domain}/.well-known/nostr.json?name={name}")
        async with asyncio.timeout(NIP05_SECONDS):
            response = await lnurl_egress._request_hop(url, timeout=NIP05_SECONDS)
        if response.status_code != 200:
            return "proof_unavailable"
        data = json.loads(response.content, object_pairs_hook=_unique_json)
        if not isinstance(data, dict) or not isinstance(data.get("names"), dict):
            return "invalid_proof"
        return "verified" if data["names"].get(name) == pubkey else "invalid_proof"
    except (ValueError, RecursionError):
        return "invalid_proof"
    except Exception:
        return "proof_unavailable"


def _text(value):
    if (not value or not value.isascii()
            or any(ord(char) <= 32 or ord(char) == 127 for char in value)):
        raise ValueError("invalid claim")
    return value


def claim_tag(platform, identity, proof):
    """Validate canonical platform IDs or exact HTTPS proof URL shapes."""
    identity = _text(identity.strip()).lower()
    proof = _text(proof.strip())
    if platform in ("github", "twitter", "bluesky", "discord"):
        identity = identity.removeprefix("@")
    if platform == "github":
        valid = re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?", identity)
        hosts, prefix, pattern = {"gist.github.com"}, f"/{identity}/", r"[0-9a-fA-F]{1,64}"
    elif platform == "twitter":
        valid = re.fullmatch(r"[a-z0-9_]{1,15}", identity)
        hosts, prefix, pattern = {"twitter.com", "x.com", "www.twitter.com", "www.x.com"}, f"/{identity}/status/", DIGITS
    elif platform == "mastodon":
        host, sep, user = identity.partition("/@")
        valid = sep and _domain(host) and re.fullmatch(r"[a-z0-9_][a-z0-9_.-]{0,63}", user)
        hosts, prefix, pattern = {host}, f"/@{user}/", DIGITS
    elif platform == "telegram":
        valid = re.fullmatch(DIGITS, identity)
        hosts, prefix, pattern = {"t.me", "telegram.me"}, "/", rf"{CHANNEL}/{DIGITS}"
    elif platform == "bluesky":
        valid = _domain(identity)
        hosts, prefix, pattern = {"bsky.app"}, f"/profile/{identity}/post/", r"[A-Za-z0-9._~:-]{1,512}"
    elif platform == "discord":
        valid = re.fullmatch(r"[a-z0-9_.]{2,32}", identity) and ".." not in identity
        hosts, prefix, pattern = {"discord.com", "www.discord.com"}, "/channels/", rf"{DIGITS}/{DIGITS}/{DIGITS}"
    else:
        raise ValueError("invalid platform")
    if not valid:
        raise ValueError("invalid identity")
    if "://" in proof:
        url = urlsplit(proof)
        # Exact authority and path, no credentials, port, queries, fragments,
        # escaped segments, path traversal, or alternate schemes.
        if (url.scheme != "https" or url.netloc.lower() not in hosts
                or "?" in proof or "#" in proof or "%" in proof or "\\" in proof
                or not url.path.lower().startswith(prefix.lower())):
            raise ValueError("invalid proof URL")
        proof = url.path[len(prefix):]
    if not re.fullmatch(pattern, proof) or proof in (".", ".."):
        raise ValueError("invalid proof")
    if platform == "github":
        proof = proof.lower()
    return ["i", f"{platform}:{identity}", proof]


def event_digest(event):
    return hashlib.sha256(json.dumps(
        [0, event["pubkey"], event["created_at"], event["kind"], event["tags"], event["content"]],
        ensure_ascii=False, separators=(",", ":"), allow_nan=False,
    ).encode()).hexdigest()


def validate_event(event, pubkey):
    """Reject unverifiable/oversized events, never treat them as absence."""
    if (not isinstance(event, dict) or event.get("pubkey") != pubkey
            or type(event.get("kind")) is not int or event["kind"] not in (0, KIND)
            or type(event.get("created_at")) is not int
            or not 0 <= event["created_at"] <= int(time.time()) + 60
            or not isinstance(event.get("content"), str)
            or not isinstance(event.get("tags"), list) or len(event["tags"]) > MAX_TAGS):
        raise ValueError("invalid event")
    for tag in event["tags"]:
        # NIP-39 permits object proofs; preserve them verbatim if signature
        # validation succeeds. All other fields follow the NIP-01 string form.
        if (not isinstance(tag, list) or not tag or len(tag) > 32
                or any(not isinstance(value, str) and not
                       (index == 2 and tag[0] == "i" and isinstance(value, dict))
                       for index, value in enumerate(tag))):
            raise ValueError("invalid tag")
    if (len(json.dumps(event, ensure_ascii=False, allow_nan=False).encode()) > MAX_EVENT_BYTES
            or not isinstance(event.get("id"), str) or not HEX64.fullmatch(event["id"])
            or event_digest(event) != event["id"]
            or not isinstance(event.get("sig"), str) or not re.fullmatch(r"[0-9a-f]{128}", event["sig"])
            or not coincurve.PublicKeyXOnly(bytes.fromhex(pubkey)).verify(
                bytes.fromhex(event["sig"]), bytes.fromhex(event["id"]))):
        raise ValueError("invalid signature")
    return {field: event[field] for field in ("id","pubkey","created_at","kind","tags","content","sig")}


async def read_relay(relay, pubkey, diagnostic=None, *, kind=KIND):
    """Query one kind. Retain verified evidence even without EOSE."""
    code = "relay_unreachable"
    observed = {}
    async def read():
        nonlocal code
        connection = await connect_public_zap_relay(relay, open_timeout=3, close_timeout=1)
        async with connection as ws:
            await ws.send(json.dumps(["REQ", "nip39",
                                      {"authors": [pubkey], "kinds": [kind], "limit": 1}]))
            code = "relay_eose"
            for _ in range(32):
                raw = await ws.recv()
                code = "relay_invalid"
                msg = json.loads(raw, object_pairs_hook=_unique_json)
                if not isinstance(msg, list) or not msg:
                    raise ValueError("invalid relay frame")
                if msg[:2] == ["EOSE", "nip39"]:
                    if len(observed) > 1:
                        code = "relay_conflict"
                        raise ValueError("conflicting newest event versions")
                    return {kind: next(iter(observed.values()))} if observed else {}
                if msg[:2] == ["CLOSED", "nip39"]:
                    code = "relay_closed"
                    raise ValueError("subscription closed")
                if msg[:2] == ["EVENT", "nip39"]:
                    if len(msg) != 3:
                        raise ValueError("invalid event frame")
                    event = validate_event(msg[2], pubkey)
                    if event["kind"] != kind:
                        raise ValueError("unexpected event kind")
                    # Retain all newest candidates, including a tie. Older
                    # copies are not a conflict once a newer version is seen.
                    if observed and event["created_at"] > next(iter(observed.values()))["created_at"]:
                        observed.clear()
                    if not observed or event["created_at"] == next(iter(observed.values()))["created_at"]:
                        observed[event["id"]] = event
                code = "relay_eose"
            raise ValueError("frame limit")
    try:
        result = await asyncio.wait_for(read(), READ_SECONDS)
        code = "relay_ok"
        return result
    except websockets.exceptions.InvalidStatusCode as exc:
        code = "relay_http_503" if exc.status_code == 503 else "relay_handshake"
        return None
    except websockets.exceptions.ConnectionClosed:
        code = "relay_closed"
        return None
    except Exception:
        return None
    finally:
        if diagnostic is not None:
            diagnostic["status"] = code
            diagnostic["_events"] = list(observed.values())


def identity_tags(event):
    return [tag for tag in (event or {}).get("tags", []) if tag[0] == "i"]


def _fingerprint(value):
    return hashlib.sha256(json.dumps(value, separators=(",", ":"), ensure_ascii=False,
                                     sort_keys=True).encode()).hexdigest()


def editable(tag):
    return nip05_claim(tag) is not None or (len(tag) >= 3 and tag[0] == "i" and isinstance(tag[1], str)
            and tag[1].partition(":")[0] in PLATFORMS and ":" in tag[1]
            and isinstance(tag[2], str))


def validated_evidence(record, pubkey):
    """Never silently discard malformed persisted evidence."""
    if not isinstance(record, dict) or set(record) - {"head", "head_confirmed", "pending", "conflict_at", "acks", "pending_relays"}:
        raise ValueError("invalid publication evidence")
    record = dict(record)
    for field in ("head", "pending"):
        if record.get(field) is not None:
            event = validate_event(record[field], pubkey)
            if event["kind"] != KIND:
                raise ValueError("invalid publication evidence")
            record[field] = event
    if "conflict_at" in record and (type(record["conflict_at"]) is not int or record["conflict_at"] < 0):
        raise ValueError("invalid publication evidence")
    if "head_confirmed" in record and (type(record["head_confirmed"]) is not bool
                                     or not record.get("head")):
        raise ValueError("invalid publication evidence")
    if "pending_relays" in record:
        publication_relays(record["pending_relays"])
    if "acks" in record:
        acks = record["acks"]
        if (not isinstance(acks, dict) or set(acks) != {"event_id","accepted","total","relays"}
                or not record.get("head") or acks["event_id"] != record["head"]["id"]
                or not isinstance(acks["accepted"], list) or type(acks["total"]) is not int
                or not 1 <= len(acks["accepted"]) <= acks["total"] <= MAX_RELAYS
                or not all(isinstance(value, str) for value in acks["accepted"])
                or len(publication_relays(acks["relays"])) != acks["total"]
                or not set(acks["accepted"]).issubset(acks["relays"])
                or len(set(acks["accepted"])) != len(acks["accepted"])):
            raise ValueError("invalid ACK evidence")
    return dict(record)


def snapshot(context, replies, evidence=None, diagnostics=None, legacy_replies=None):
    """Evaluate the newest signed head, not a union of historical claims.

    Returns the view, event, tags and the evidence to persist before exposing
    a writable revision. Incomplete events are evidence, not complete reads.
    """
    evidence = validated_evidence(evidence or {}, context["pubkey"])
    updated = dict(evidence)
    diagnostics = diagnostics or [{} for _ in replies]
    current = {row[KIND]["id"]: row[KIND] for row in replies if row and KIND in row}
    for diag in diagnostics:
        for event in diag.get("_events", []):
            current[event["id"]] = event
    for field in ("head", "pending"):
        if event := evidence.get(field):
            current[event["id"]] = event
    newest = max((event["created_at"] for event in current.values()), default=-1)
    candidates = {key: event for key, event in current.items() if event["created_at"] == newest}
    event = next(iter(candidates.values()), None)
    if len(candidates) > 1:
        updated["conflict_at"] = max(newest, updated.get("conflict_at", -1))
    conflict = len(candidates) > 1 or ("conflict_at" in updated and updated["conflict_at"] >= newest)
    complete = sum(row is not None for row in replies)
    copies = sum(bool(event and row and row.get(KIND, {}).get("id") == event["id"]) for row in replies)
    full = complete == len(replies)
    # A pending event alone is not a confirmed publication. A fresh complete
    # readback of that exact event (or a strictly newer head) reconciles it.
    pending = evidence.get("pending")
    if event and not conflict:
        known = evidence.get("head")
        prior_confirmed = bool(known and known["id"] == event["id"] and evidence.get("head_confirmed"))
        confirmed_head = prior_confirmed or bool(copies and (full or copies >= 2))
        if pending and copies and newest >= pending["created_at"]:
            # Exact signed readback is evidence of delivery even when the
            # original ACK was lost. Subsequent mutation still needs quorum.
            confirmed_head = confirmed_head or event["id"] == pending["id"]
            updated.pop("pending", None)
            updated.pop("pending_relays", None)
        if not pending or newest > pending["created_at"] or copies:
            updated["head"] = event
            updated["head_confirmed"] = confirmed_head
            if updated.get("acks", {}).get("event_id") != event["id"]:
                updated.pop("acks", None)
        if copies and newest > updated.get("conflict_at", -1):
            updated.pop("conflict_at", None)
    legacy_replies = legacy_replies or []
    legacy = {row[0]["id"]: row[0] for row in legacy_replies if row and 0 in row}
    for diag in diagnostics:
        for value in diag.get("legacy_partial", []):
            legacy[value["id"]] = value
    legacy_claims = {_fingerprint(identity_tags(value)) for value in legacy.values()}
    legacy_ok = not legacy_replies or all(row is not None for row in legacy_replies)
    legacy_complete = sum(row is not None and legacy_row is not None
                          for row, legacy_row in zip(replies, legacy_replies))
    if legacy_replies:
        complete = legacy_complete
        full = complete == len(replies)
    copied_legacy = not event and any(identity_tags(value) for value in legacy.values())
    invalid = any(d.get("status") in ("relay_invalid", "relay_conflict") for d in diagnostics)
    partial_first = not event and not full and not copied_legacy and not evidence
    known = evidence.get("head")
    known_match = bool(event and known and event["id"] == known["id"] and evidence.get("head_confirmed"))
    safe_head = bool(copies and (full or copies >= 2 or known_match))
    # No first publication when legacy claims were seen but the legacy read
    # is incomplete. Empty partial reads require an independent explicit consent.
    state = "ready"
    if conflict or len(legacy_claims) > 1:
        state = "conflict"
    elif updated.get("pending"):
        state = "pending"
    elif invalid or complete < 2:
        state = "incomplete"
    elif event and not safe_head:
        state = "incomplete"
    elif not event and (legacy_complete < 2 or (not legacy_ok and copied_legacy) or (not full and not partial_first)):
        state = "incomplete"
    tags = event["tags"] if event else next((identity_tags(value) for value in legacy.values()), [])
    def unique_claims(events):
        result = {}
        for value in events:
            for tag in identity_tags(value):
                result[_fingerprint(tag)] = tag
        return list(result.values())
    if conflict:
        tags = unique_claims(candidates.values())
    claims = [{"index": index, "tag": tag, "editable": editable(tag), "nip05": nip05_claim(tag) is not None}
              for index, tag in enumerate(tags) if tag[0] == "i"]
    # A revision identifies the actual signed head, identity and relay scope.
    # Availability and action-specific permission are evaluated independently
    # at every mutation, so a safe full/partial transition is not a conflict.
    # Only removal gets the new partial-read exception. Two fresh matching
    # EOSE responses must identify the newest signed head, not merely two
    # completed subscriptions or a single match to a cached local head.
    can_remove = state == "ready" and (full or bool(event and copies >= 2))
    revision = _fingerprint([context, event["id"] if event else None, state,
                             copied_legacy, _fingerprint(tags),
                             updated.get("pending", {}).get("id"), updated.get("conflict_at")])
    return {"state": state, "revision": revision, "claims": claims,
            "legacy": unique_claims(legacy.values()), "copy_legacy": copied_legacy,
            "has_event": bool(event), "event_copies": copies, "read_ok": complete,
            "full_read": full, "partial_first": partial_first,
            "can_edit": state == "ready" and full, "can_remove": can_remove,
            "pending": bool(updated.get("pending"))}, event, tags, updated


def change_event(event, tags, change, *, address_tag=None, created_at=None):
    """One explicit operation, preserve other tags, extensions and content."""
    tags = list(tags)
    if address_tag is not None:
        # Only the dedicated address endpoint may create these claims; the
        # exact (domain, name) pair matters, not just the indexed domain.
        if nip05_claim(address_tag) != address_tag:
            raise ValueError("invalid NIP-05 identifier")
        matches = [i for i, old in enumerate(tags) if nip05_claim(old) == address_tag]
        if change.action == "add":
            if matches and event:
                raise ValueError("claim already present")
            if not matches:
                tags.append(address_tag)
        elif change.action == "remove" and len(matches) == 1:
            del tags[matches[0]]
        else:
            raise ValueError("ambiguous claim")
    elif change.action == "add":
        if change.index is not None:
            raise ValueError("unexpected index")
    elif change.index is None or change.index >= len(tags) or not editable(tags[change.index]):
        raise ValueError("invalid index")
    if address_tag is not None:
        pass
    elif change.action == "remove":
        if change.platform or change.identity or change.proof:
            raise ValueError("unexpected fields")
        del tags[change.index]
    else:
        if change.action == "edit" and nip05_claim(tags[change.index]) is not None:
            raise ValueError("NIP-05 claims are not editable as external proofs")
        tag = claim_tag(change.platform, change.identity, change.proof)
        if any(index != change.index and len(old) >= 2 and old[0] == "i"
               and old[1].lower() == tag[1] for index, old in enumerate(tags)):
            raise ValueError("duplicate identity")
        if change.action == "edit":
            tags[change.index] = tag + tags[change.index][3:]
        else:
            tags.append(tag)
    now = int(time.time()) if created_at is None else created_at
    if event and now <= event["created_at"]:
        raise RuntimeError("event timestamp conflict")
    content = event["content"] if event else ""
    if len(tags) > MAX_TAGS or len(json.dumps([tags, content], ensure_ascii=False).encode()) > MAX_EVENT_BYTES - 1024:
        raise ValueError("event limit")
    return {"kind": KIND, "created_at": now, "tags": tags, "content": content}
