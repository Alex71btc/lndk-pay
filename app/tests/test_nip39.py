"""Synthetic NIP-39 claims, real signatures/API/relay wire protocol, no network."""
import asyncio
import copy
import json
import os
import subprocess
import sys
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

import httpx
from backend import app as owner, config, nip39

PRIVATE = "31" * 32
OTHER_PRIVATE = "32" * 32
PUB = owner._derive_pubkey_from_privkey_hex(PRIVATE)
OTHER = owner._derive_pubkey_from_privkey_hex(OTHER_PRIVATE)
R1 = "wss://first.example.org"
R2 = "wss://second.example.org"
READ = "/api/admin/nip39/read"
PUBLISH = "/api/admin/nip39/publish"
CLAIM = ["i", "github:alice", "abcdef"]
UNKNOWN = ["i", "future/provider:alice", {"reference": "anything"}, "extension"]


class ClaimTests(unittest.TestCase):
    def test_six_formats_and_matching_urls(self):
        cases = [
            ("github", "Alice", "https://gist.github.com/ALICE/ABcd", "alice", "abcd"),
            ("twitter", "@Alice", "https://x.com/Alice/status/12345", "alice", "12345"),
            ("mastodon", "mastodon.social/@Alice", "https://mastodon.social/@alice/12345", "mastodon.social/@alice", "12345"),
            ("telegram", "123456", "https://t.me/nostr_group/42", "123456", "nostr_group/42"),
            ("bluesky", "Alice.bsky.social", "https://bsky.app/profile/alice.bsky.social/post/3kabc", "alice.bsky.social", "3kabc"),
            ("discord", "Alice.1", "https://discord.com/channels/123/456/789", "alice.1", "123/456/789"),
        ]
        for platform, user, url, normalized, proof in cases:
            with self.subTest(platform=platform):
                expected = ["i", platform + ":" + normalized, proof]
                self.assertEqual(nip39.claim_tag(platform, user, url), expected)
                self.assertEqual(nip39.claim_tag(platform, user, proof), expected)

    def test_manipulated_urls_and_invalid_identity_formats(self):
        invalid = [
            ("github", "alice", "https://evil.example/abcdef"),
            ("github", "alice", "https://gist.github.com@evil.example/alice/abcdef"),
            ("github", "alice", "https://gist.github.com/bob/abcdef"),
            ("github", "alice", "https://gist.github.com:443/alice/abcdef"),
            ("github", "alice", "https://gist.github.com/alice/abcdef?foo=bar"),
            ("github", "alice", "https://gist.github.com/alice/abcdef#fragment"),
            ("github", "alice", "https://gist.github.com/alice/%61bc"),
            ("github", "alice", "javascript:alert(1)"),
            ("github", "alice", "<img src=x onerror=alert(1)>"),
            ("github", "alice/../bob", "abcdef"),
            ("twitter", "alice", "https://x.com/bob/status/123"),
            ("mastodon", "127.0.0.1/@alice", "123"),
            ("mastodon", "example.local/@alice", "123"),
            ("mastodon", "mastodon.social/@alice", "https://evil.example/@alice/123"),
            ("telegram", "username", "channel/123"),
            ("telegram", "123", "https://t.me/c/123/42"),
            ("bluesky", "alice.bsky.social", ".."),
            ("bluesky", "alice.bsky.social", "https://bsky.app/profile/bob.bsky.social/post/123"),
            ("discord", "alice", "@me/123/456"),
            ("discord", "alice", "https://discord.com/channels/1/2/3/4"),
            ("anything", "alice", "123"),
        ]
        for args in invalid:
            with self.subTest(args=args), self.assertRaises(ValueError):
                nip39.claim_tag(*args)

    def test_signed_event_verification_and_limits(self):
        event = owner._sign_nostr_event_with_privkey({
            "kind": nip39.KIND, "created_at": int(time.time()) - 1,
            "content": "", "tags": [CLAIM, UNKNOWN, ["alt", "preserve"]],
        }, PRIVATE)
        self.assertEqual(nip39.validate_event(event, PUB), event)
        self.assertEqual(nip39.validate_event({**event,"unsigned_metadata":"not part of signature"},PUB),event)
        for changes in ({"sig": "00"*64}, {"pubkey": OTHER}, {"created_at": int(time.time())+61},
                        {"content": "changed"}, {"tags": [["i"]]*257}):
            with self.subTest(changes=list(changes)), self.assertRaises(ValueError):
                nip39.validate_event({**event, **changes}, PUB)


class FakeSocket:
    """Synthetic relay supporting REQ, EOSE and matching EVENT/OK."""
    def __init__(self, owner_test, relay):
        self.test = owner_test
        self.relay = relay
        self.frames = []
    async def __aenter__(self):
        return self
    async def __aexit__(self, *args):
        return False
    async def send(self, raw):
        frame = json.loads(raw)
        self.test.wire.append((self.relay, frame))
        if frame[0] == "REQ":
            expected = self.test.expected_pubkey
            kind = frame[2]["kinds"][0]
            self.test.assertIn(kind, (0,nip39.KIND))
            self.test.assertEqual(frame[1:], ["nip39",
                {"authors": [expected], "kinds": [kind], "limit": 1}])
            if self.relay in self.test.broken:
                self.frames = [["CLOSED", "nip39", "synthetic"]]
                return
            self.frames = [["EVENT", "nip39", event] for event in self.test.events[self.relay].values() if event["kind"] == kind]
            self.frames.append(["EOSE", "nip39"])
            if self.test.change_during_read:
                self.test.change_during_read()
                self.test.change_during_read = None
        elif frame[0] == "EVENT":
            event = frame[1]
            nip39.validate_event(event, self.test.expected_pubkey)
            accepted = self.relay not in self.test.reject
            if accepted:
                self.test.events[self.relay][nip39.KIND] = event
            self.frames = [["NOTICE", "ignored"], ["OK", event["id"], accepted, "synthetic"]]
        else:
            raise AssertionError("unexpected outbound frame")
    async def recv(self):
        return json.dumps(self.frames.pop(0))


class Nip39ApiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        cfg = root / "config.json"
        self.enterContext(patch.object(config, "CONFIG_PATH", cfg))
        self.enterContext(patch.multiple(owner, APP_DATA_DIR=root, CONFIG_DIR=root,
            CONFIG_JSON_PATH=cfg, DB_PATH=root/"wallet.db", PAY_UI_PASSWORD="", PAY_SESSIONS={},
            NWC_SESSIONS={}, NOSTR_NAME_MAP={}, _LOGIN_FAILURES={}, _LOGIN_LOCKOUTS={}, LOGIN_FAILURE_DELAY_MS=0))
        config.save_config({"payment_mode": "compatibility", "identity_map": {
            "alice": {"nostr_pubkey": PUB, "relays": [R1, R2]},
            "shared": {"zap_identity_alias": "alice", "zap_managed": True},
            "other": {"nostr_pubkey": OTHER, "relays": [R1, R2]},
        }})
        config.mutate_runtime_config(lambda cfg: cfg.update({nip39.RELAY_KEY: [R1,R2]}) or True)
        config.initialize_ui_password("synthetic-nip39-password")
        self.enterContext(patch.object(owner, "_get_secret", side_effect=lambda env, *args, **kw:
            PRIVATE if env == "NOSTR_NOTIFY_NSEC" else kw.get("default")))
        self.client = await self.enterAsyncContext(httpx.AsyncClient(
            transport=httpx.ASGITransport(app=owner.app), base_url="https://setup.invalid"))
        response = await self.client.post("/api/auth/login", json={"password": "synthetic-nip39-password"})
        self.assertEqual(response.status_code, 200, response.text)
        self.csrf = {"X-CSRF-Token": self.client.cookies["csrf_token"]}
        self.events = {R1: {}, R2: {}}
        self.wire = []
        self.broken = set()
        self.reject = set()
        self.expected_pubkey = PUB
        self.change_during_read = None
        self.enterContext(patch.object(owner, "_nip39_plans", {}))
        self.enterContext(patch.object(owner, "_nip39_onboard_records", {}))
        self.enterContext(patch.object(owner, "_nip39_central", {}))
        self.addCleanup(lambda: [owner._nip39_central_drop(key) for key in list(owner._nip39_central)])
        self.addCleanup(lambda: [owner._nip39_onboard_drop(token) for token in list(owner._nip39_onboard_records)])
        self.now = int(time.time())
        self.enterContext(patch.object(nip39, "time", SimpleNamespace(time=lambda: self.now)))
        async def open_relay(relay, **kwargs):
            self.assertIn(relay, self.events)
            return FakeSocket(self, relay)
        self.transport = self.enterContext(patch.object(nip39, "connect_public_zap_relay", side_effect=open_relay))
        self.publisher = self.enterContext(patch.object(owner, "connect_public_zap_relay", side_effect=open_relay))

    def signed(self, tags, kind=nip39.KIND, content="", private=PRIVATE, timestamp=None):
        return owner._sign_nostr_event_with_privkey({
            "kind": kind, "created_at": self.now - 2 if timestamp is None else timestamp,
            "content": content, "tags": tags,
        }, private)

    def install(self, event, relays=(R1,R2)):
        for relay in relays:
            self.events[relay][event["kind"]] = event

    async def read(self, alias="alice"):
        result = await self.client.post(READ, headers=self.csrf, json={"alias": alias})
        self.assertEqual(result.status_code, 200, result.text)
        self.assertIn("no-store", result.headers["cache-control"])
        return result.json()

    async def change(self, draft, **fields):
        self.now += 1
        body = {"alias": draft["alias"], "revision": draft["revision"], "confirmed": True,
                "action": "add", "platform": "github", "identity": "alice", "proof": "abcdef"}
        body.update(fields)
        return await self.client.post(PUBLISH, headers=self.csrf, json=body)

    def published(self):
        return [frame[1] for _, frame in self.wire if frame[0] == "EVENT"]

    async def test_real_wire_add_edit_remove_preserves_unknown_and_extensions(self):
        start = self.signed([UNKNOWN, ["alt", "do not replace"], ["i", "twitter:bob", "123", "extension"]], content="keep")
        self.install(start)
        before = config.load_config()
        view = await self.read("shared")
        self.assertEqual(view["source"], "alice")
        self.assertEqual(view["npub"], owner._hex_pubkey_to_npub(PUB))
        self.assertTrue(view["can_sign"])
        self.assertFalse(view["claims"][0]["editable"])
        result = await self.change(view)
        self.assertEqual(result.json(), {"status": "published", "accepted": 2, "total": 2, "relay_results":[{"status":"relay_ack"}]*2})
        event = self.events[R1][nip39.KIND]
        self.assertEqual(event["tags"], start["tags"] + [CLAIM])
        self.assertEqual(event["content"], "keep")
        self.assertEqual(event["pubkey"], PUB)
        self.assertEqual(event, self.events[R2][nip39.KIND])
        view = await self.read()
        result = await self.change(view, action="edit", index=2, platform="twitter", identity="bob", proof="456")
        self.assertEqual(result.json()["status"], "published")
        self.assertEqual(self.events[R1][nip39.KIND]["tags"][2], ["i", "twitter:bob", "456", "extension"])
        view = await self.read()
        result = await self.change(view, action="remove", index=3, platform="", identity="", proof="")
        self.assertEqual(result.json()["status"], "published")
        self.assertEqual(self.events[R1][nip39.KIND]["tags"], [UNKNOWN, ["alt", "do not replace"], ["i","twitter:bob","456","extension"]])
        self.assertEqual({k:v for k,v in config.load_config().items() if k != nip39.EVIDENCE_KEY}, before)

    async def test_last_claim_removal_publishes_empty_replacement(self):
        self.install(self.signed([CLAIM]))
        view = await self.read()
        response = await self.change(view, action="remove", index=0, platform="", identity="", proof="")
        self.assertEqual(response.json()["status"], "published")
        self.assertEqual(self.events[R1][nip39.KIND]["tags"], [])

    async def test_legacy_claim_carry_over_explicit_and_kind0_unchanged(self):
        old = self.signed([UNKNOWN, ["i", "twitter:bob", "123"], ["p", OTHER]], kind=0, content='{"name":"synthetic"}')
        self.install(old)
        view = await self.read()
        self.assertTrue(view["copy_legacy"])
        self.assertEqual(len(view["legacy"]), 2)
        self.assertFalse(self.published())
        response = await self.change(view)
        self.assertEqual(response.json()["status"], "published")
        self.assertEqual(self.events[R1][0], old)
        self.assertEqual(self.events[R1][nip39.KIND]["tags"], old["tags"][:2] + [CLAIM])

    async def test_external_identity_without_matching_signer_is_read_only(self):
        self.expected_pubkey = OTHER
        view = await self.read("other")
        self.assertFalse(view["can_sign"])
        self.assertEqual(view["signer_diagnostic"]["notification"],"other")
        self.assertEqual(view["signer_diagnostic"]["app"],"missing")
        self.assertNotIn(PRIVATE,str(view))
        result = await self.change(view)
        self.assertEqual(result.status_code, 409)
        self.assertEqual(result.json()["detail"]["code"], "nip39.no_signer")
        self.assertFalse(self.published())

    async def test_unauthenticated_csrf_and_confirmation_rejected(self):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=owner.app),
                                     base_url="https://setup.invalid") as anonymous:
            response = await anonymous.post(READ, json={"alias": "alice"})
            self.assertEqual(response.status_code, 401)
        response = await self.client.post(READ, json={"alias": "alice"})
        self.assertEqual(response.status_code, 403)
        self.assertFalse(self.wire)
        view = await self.read()
        response = await self.change(view, confirmed=False)
        self.assertEqual(response.status_code, 422)
        response = await self.change(view, confirmed=1)
        self.assertEqual(response.status_code, 422)
        response = await self.change(view, private_key="do-not-echo")
        self.assertEqual(response.status_code, 422)
        self.assertNotIn("do-not-echo", response.text)
        self.assertFalse(self.published())

    async def test_conflict_incomplete_and_invalid_signature_are_not_absence(self):
        self.install(self.signed([CLAIM]), (R1,))
        self.install(self.signed([UNKNOWN], timestamp=self.now-2), (R2,))
        view = await self.read()
        self.assertEqual(view["state"], "conflict")
        self.assertEqual(len(view["claims"]), 2)
        self.assertEqual((await self.change(view)).status_code, 409)
        self.broken.add(R2)
        self.assertEqual((await self.read())["state"], "conflict")
        self.broken.clear()
        self.events[R2][nip39.KIND]["sig"] = "00"*64
        self.assertEqual((await self.read())["state"], "conflict")
        self.assertFalse(self.published())

    async def test_stale_revision_and_changed_profile_block_signing(self):
        view = await self.read()
        self.install(self.signed([UNKNOWN]))
        response = await self.change(view)
        self.assertEqual(response.json()["detail"]["code"], "nip39.stale")
        view = await self.read()
        def reassign():
            cfg = config.load_config()
            cfg["identity_map"]["alice"]["nostr_pubkey"] = OTHER
            config.save_config(cfg)
        self.change_during_read = reassign
        response = await self.change(view)
        self.assertEqual(response.json()["detail"]["code"], "nip39.stale")
        self.assertFalse(self.published())

    async def test_partial_ack_confirmed_without_automatic_retry(self):
        self.install(self.signed([UNKNOWN]))
        view = await self.read()
        self.reject.add(R2)
        response = await self.change(view)
        self.assertEqual(response.json(), {"status": "published", "accepted": 1, "total": 2,
                                          "relay_results":[{"status":"relay_ack"},{"status":"relay_no_ack"}]})
        self.assertEqual(len(self.published()), 2)
        self.assertEqual((await self.read())["state"], "ready")
        self.assertEqual((await self.change(view)).status_code, 409)
        self.assertEqual(len(self.published()), 2)

    async def test_duplicate_invalid_proof_unknown_edit_future_timestamp(self):
        self.install(self.signed([CLAIM, UNKNOWN, ["alt", "github:alice", "unrelated"]]))
        view = await self.read()
        self.assertEqual((await self.change(view)).status_code, 422)
        self.assertEqual((await self.change(view, identity="bob", proof="https://evil.invalid/bob/ab")).status_code, 422)
        self.assertEqual((await self.change(view, action="remove", index=1, platform="", identity="", proof="")).status_code, 422)
        self.assertEqual((await self.change(view, action="remove", index=2, platform="", identity="", proof="")).status_code, 422)
        self.install(self.signed([CLAIM], timestamp=self.now+30))
        view = await self.read()
        result = await self.change(view, identity="bob")
        self.assertEqual(result.json()["detail"]["code"], "nip39.timestamp")
        self.assertFalse(self.published())

    async def test_privacy_and_insecure_relay_scope_do_not_connect(self):
        cfg = config.load_config()
        cfg["payment_mode"] = "privacy"
        config.save_config(cfg)
        result = await self.client.post(READ, headers=self.csrf, json={"alias":"alice"})
        self.assertEqual(result.json()["detail"]["code"], "nip39.private_mode")
        cfg["payment_mode"] = "compatibility"
        cfg["identity_map"]["alice"]["relays"] = ["ws://localhost:9000"]
        config.save_config(cfg)
        # Publication scope, not the identity's receipt relay, is validated.
        config.mutate_runtime_config(lambda raw: raw.update({nip39.RELAY_KEY:["ws://localhost:9000",R2]}) or True)
        result = await self.client.post(READ, headers=self.csrf, json={"alias":"alice"})
        self.assertEqual(result.json()["detail"]["code"], "nip39.relay_scope")
        self.assertFalse(self.wire)

    async def test_same_pubkey_profiles_use_separate_publication_scope(self):
        cfg = config.load_config()
        cfg["identity_map"]["alice"]["relays"] = [R1]
        cfg["identity_map"]["also-alice"] = {"nostr_pubkey": PUB, "relays": [R2]}
        config.save_config(cfg)
        view = await self.read("shared")
        self.assertEqual(view["relays"], [R1, R2])

    async def test_ordinary_identity_save_never_reads_or_publishes_claims(self):
        result = await self.client.post("/api/identity-config", headers=self.csrf, json={
            "alias": "alice", "nostr_pubkey": PUB, "relays": [R1,R2],
            "nip05_enabled": True, "zap_enabled": False,
        })
        self.assertEqual(result.status_code, 200, result.text)
        self.assertFalse(self.wire)

    async def test_app_signer_used_only_if_matching_selected_identity(self):
        def secret(env, *args, **kwargs):
            return {"NOSTR_NOTIFY_NSEC": OTHER_PRIVATE, "NOSTR_SERVER_PRIVKEY": PRIVATE}.get(env, kwargs.get("default"))
        with patch.object(owner, "_get_secret", side_effect=secret):
            view = await self.read()
            self.assertTrue(view["can_sign"])
            self.assertEqual(view["signer_diagnostic"]["app"],"match")
            self.assertEqual(view["signer_diagnostic"]["notification"],"other")
            self.assertNotIn(PRIVATE,str(view))
            result = await self.change(view)
            self.assertEqual(result.json()["status"], "published")
        self.assertTrue(all(event["pubkey"] == PUB for event in self.published()))

    async def test_ambiguous_environment_mapping_is_not_reinterpreted(self):
        with patch.object(owner, "NOSTR_NAME_MAP", "alice:legacy"):
            result = await self.client.post(READ, headers=self.csrf, json={"alias":"alice"})
        self.assertEqual(result.json()["detail"]["code"], "nip39.profile_conflict")
        self.assertFalse(self.wire)

    async def test_two_complete_partial_first_requires_consent_and_no_ack_persists(self):
        r3 = "wss://third.example.org"
        self.events[r3] = {}
        config.mutate_runtime_config(lambda raw: raw.update({nip39.RELAY_KEY:[R1,R2,r3]}) or True)
        self.broken.add(r3)
        view = await self.read()
        self.assertEqual(view["state"], "ready")
        self.assertTrue(view["partial_first"])
        self.assertFalse(view["can_edit"])
        self.assertEqual((await self.change(view)).json()["detail"]["code"], "nip39.partial_consent")
        self.assertFalse(self.published())
        self.reject.update((R1,R2,r3))
        response = await self.change(view, partial_confirmed=True)
        self.assertEqual(response.json(), {"status":"unconfirmed","accepted":0,"total":3,"relay_results":[{"status":"relay_no_ack"}]*3})
        self.assertEqual(len({event["id"] for event in self.published()}),1)
        persisted = config.load_config()[nip39.EVIDENCE_KEY][PUB]["pending"]
        self.assertEqual((await self.read("shared"))["state"],"pending")
        self.assertEqual(len(self.published()),3)
        # Simulate the original send delivered but its response was lost.
        self.install(persisted, (R1,R2))
        current = await self.read()
        self.assertEqual(current["state"], "ready")
        self.assertTrue(current["has_event"])
        self.assertFalse(current["pending"])
        self.assertEqual(config.load_config()[nip39.EVIDENCE_KEY][PUB]["head"], persisted)

    async def test_newest_head_retained_across_reload_and_older_copies(self):
        old = self.signed([CLAIM, UNKNOWN], timestamp=self.now-3)
        newer = self.signed([UNKNOWN], timestamp=self.now-2)
        self.install(old,(R1,))
        self.install(newer,(R2,))
        current = await self.read()
        self.assertEqual(current["state"],"ready")
        self.assertEqual([c["tag"] for c in current["claims"]],[UNKNOWN])
        self.assertEqual(config.load_config()[nip39.EVIDENCE_KEY][PUB]["head"],newer)
        self.install(old)
        stale = await self.read("shared")
        self.assertEqual(stale["state"],"incomplete")
        self.assertEqual([c["tag"] for c in stale["claims"]],[UNKNOWN])
        self.assertEqual((await self.change(stale)).status_code,409)
        self.assertFalse(self.published())

    def four_relays(self):
        r3, r4 = "wss://third.example.org", "wss://fourth.example.org"
        self.events.update({r3: {}, r4: {}})
        config.mutate_runtime_config(lambda raw: raw.update({nip39.RELAY_KEY:[R1,R2,r3,r4]}) or True)
        return r3, r4

    async def test_manager_published_requires_matching_confirmed_head(self):
        self.setup_addresses()
        def badge(alias="alice"):
            return owner._manager_identity_status(config.load_config(),alias,None)["nostr_published"]
        self.assertFalse(badge())
        draft = await self.address_read()
        self.reject.add(R2)
        result = await self.address_change(draft)
        self.assertEqual(result.json()["accepted"],1)
        self.assertTrue(badge())
        self.assertFalse(badge("shared"))
        cfg = config.load_config()
        record = cfg[nip39.EVIDENCE_KEY][draft["pubkey"]]
        record["pending"] = record["head"]
        record["pending_relays"] = draft["relays"]
        config.mutate_runtime_config(lambda raw: raw.update({nip39.EVIDENCE_KEY:cfg[nip39.EVIDENCE_KEY]}) or True)
        self.assertFalse(badge())

    async def test_partial_removal_address_three_of_four_preserves_event(self):
        self.setup_addresses()
        r3, r4 = self.four_relays()
        draft = await self.address_read()
        tag = draft["address_tag"]
        other = ["i","nip05:id.example.net","another"]
        extension = ["x","extension","keep"]
        head = self.signed([tag, UNKNOWN, other, extension], content="keep content")
        self.install(head, (R1,R2,r3,r4))
        self.broken.add(r4)
        self.reject.add(r4)
        view = await self.address_read()
        self.assertEqual(view["event_copies"],3)
        self.assertEqual(view["read_ok"],3)
        self.assertFalse(view["can_edit"])
        self.assertTrue(view["can_remove"])
        response = await self.address_change(view, action="remove")
        self.assertEqual(response.status_code,200,response.text)
        self.assertEqual(response.json()["status"],"published")
        self.assertEqual(response.json()["accepted"],3)
        self.assertEqual(response.json()["total"],4)
        self.assertEqual(len({event["id"] for event in self.published()}),1)
        for relay in (R1,R2,r3):
            event = self.events[relay][nip39.KIND]
            self.assertEqual(event["tags"],[UNKNOWN,other,extension])
            self.assertEqual(event["content"],"keep content")
        self.assertEqual(self.events[r4][nip39.KIND],head)
        refreshed = await self.address_read()
        self.assertFalse(owner._manager_identity_status(config.load_config(),"alice",None)["nostr_published"])
        self.assertEqual(refreshed["claim_count"],0)
        self.assertEqual(refreshed["event_copies"],3)

    async def test_partial_removal_generic_requires_two_fresh_matches(self):
        r3,r4 = self.four_relays()
        old = self.signed([CLAIM,UNKNOWN],timestamp=self.now-4)
        head = self.signed([CLAIM,UNKNOWN,["alt","new"]])
        self.install(head,(R1,R2,r3,r4))
        self.assertTrue((await self.read())["can_remove"])
        self.install(old,(R2,r3,r4))
        self.broken.update((r3,r4))
        view = await self.read()
        self.assertEqual(view["state"],"ready") # known head may support an add
        self.assertEqual(view["event_copies"],1)
        self.assertEqual(view["read_ok"],2)
        self.assertFalse(view["can_remove"])
        self.assertEqual((await self.change(view,action="remove",index=0,platform="",identity="",proof="")).json()["detail"]["code"],"nip39.remove_unconfirmed")
        self.assertFalse(self.published())
        self.install(head,(R2,))
        quorum = await self.read()
        self.assertTrue(quorum["can_remove"])
        self.assertFalse(quorum["can_edit"])
        self.assertEqual((await self.change(quorum,action="edit",index=0)).json()["detail"]["code"],"nip39.incomplete")
        self.install(old,(R2,))
        self.assertEqual((await self.change(quorum,action="remove",index=0,platform="",identity="",proof="")).status_code,409)
        self.assertFalse(self.published())
        self.install(head,(R2,))
        view = await self.read()
        response = await self.change(view,action="remove",index=0,platform="",identity="",proof="")
        self.assertEqual(response.status_code,200,response.text)
        self.assertEqual(self.events[R1][nip39.KIND]["tags"],[UNKNOWN,["alt","new"]])

    async def test_partial_removal_blocked_by_newer_head_or_pending(self):
        r3,r4 = self.four_relays()
        old = self.signed([CLAIM,UNKNOWN],timestamp=self.now-4)
        head = self.signed([CLAIM,UNKNOWN,["alt","new"]])
        self.install(head,(R1,R2,r3,r4))
        await self.read()
        self.install(old,(R1,R2))
        self.broken.update((r3,r4))
        view = await self.read()
        self.assertFalse(view["can_remove"])
        self.assertFalse(self.published())
        self.install(head,(R1,R2))
        view = await self.read()
        self.assertTrue(view["can_remove"])
        self.reject.update((R1,R2,r3,r4))
        response = await self.change(view,action="remove",index=0,platform="",identity="",proof="")
        self.assertEqual(response.json()["status"],"unconfirmed")
        after = await self.read()
        self.assertEqual(after["state"],"pending")
        self.assertFalse(after["can_remove"])
        count = len(self.published())
        self.assertEqual((await self.change(after,action="remove",index=0,platform="",identity="",proof="")).json()["detail"]["code"],"nip39.pending")
        self.assertEqual(len(self.published()),count)

    async def test_relay_scope_change_explicit_no_zap_or_nwc_edits(self):
        before = config.load_config()
        endpoint = "/api/admin/nip39/relays"
        body = {"alias":"alice","previous":[R1,R2],"relays":list(nip39.DEFAULT_RELAYS),"confirmed":True}
        self.assertEqual((await self.client.post(endpoint,json=body)).status_code,403)
        self.assertEqual((await self.client.post(endpoint,headers=self.csrf,json={**body,"relays":[R1,R1+"/other"]})).status_code,422)
        self.assertEqual((await self.client.post(endpoint,headers=self.csrf,json=body)).status_code,200)
        after = config.load_config()
        self.assertEqual(after.pop(nip39.RELAY_KEY),list(nip39.DEFAULT_RELAYS))
        before.pop(nip39.RELAY_KEY)
        self.assertEqual(after,before)
        self.assertEqual((await self.client.post(endpoint,headers=self.csrf,json=body)).status_code,409)
        self.assertFalse(self.wire)

    async def test_incomplete_newer_event_is_not_discarded(self):
        r3 = "wss://third.example.org"
        self.events[r3] = {}
        config.mutate_runtime_config(lambda raw: raw.update({nip39.RELAY_KEY:[R1,R2,r3]}) or True)
        old = self.signed([CLAIM,UNKNOWN], timestamp=self.now-3)
        new = self.signed([UNKNOWN], timestamp=self.now-2)
        self.install(old)
        self.install(new,(r3,))
        original = self.transport.side_effect
        async def open_relay(relay, **kwargs):
            socket = await original(relay, **kwargs)
            if relay == r3:
                recv = socket.recv
                async def no_eose():
                    message = json.loads(await recv())
                    if message[0] == "EOSE":
                        return json.dumps(["CLOSED","nip39","synthetic"])
                    return json.dumps(message)
                socket.recv = no_eose
            return socket
        self.transport.side_effect = open_relay
        view = await self.read()
        self.assertEqual(view["state"],"incomplete")
        self.assertEqual(view["read_ok"],2)
        self.assertEqual([claim["tag"] for claim in view["claims"]],[UNKNOWN])
        self.assertEqual(config.load_config()[nip39.EVIDENCE_KEY][PUB]["head"],new)
        self.assertFalse(config.load_config()[nip39.EVIDENCE_KEY][PUB]["head_confirmed"])
        self.assertEqual((await self.change(view)).status_code,409)
        self.assertFalse(self.published())

    async def test_http503_diagnostic_not_empty_response(self):
        with patch.object(nip39,"connect_public_zap_relay",AsyncMock(
                side_effect=nip39.websockets.exceptions.InvalidStatusCode(503, {}))):
            diagnostic = {}
            self.assertIsNone(await nip39.read_relay(R1,PUB,diagnostic))
        self.assertEqual(diagnostic["status"],"relay_http_503")

    async def test_persistent_pending_and_head_in_fresh_process(self):
        self.install(self.signed([UNKNOWN]))
        view = await self.read()
        self.reject.update((R1,R2))
        response = await self.change(view)
        self.assertEqual(response.json()["status"],"unconfirmed")
        record = config.load_config()[nip39.EVIDENCE_KEY][PUB]
        self.assertEqual(record["pending"]["tags"],[UNKNOWN,CLAIM])
        # New interpreter: no reuse of in-process locks, mocks or memory.
        script = """
import sys
from backend import config, nip39
pubkey = sys.argv[1]
record = config.load_config()[nip39.EVIDENCE_KEY][pubkey]
view, event, tags, updated = nip39.snapshot({"pubkey":pubkey,"relays":[sys.argv[2],sys.argv[3]]}, [{},{}], record)
assert record["pending"]["id"] == event["id"]
assert view["pending"] and view["state"] == "pending"
assert updated["head"]["id"] == record["head"]["id"]
"""
        env = {**os.environ,"APP_CONFIG_PATH":str(config.CONFIG_PATH)}
        result = await asyncio.to_thread(subprocess.run,[sys.executable,"-B","-c",script,PUB,R1,R2],
                                          env=env,capture_output=True,text=True,timeout=15)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(len(self.published()),2)

    async def test_stale_generic_setup_save_cannot_discard_evidence(self):
        before = config.load_config()
        self.install(self.signed([UNKNOWN]))
        await self.read()
        head = config.load_config()[nip39.EVIDENCE_KEY][PUB]
        config.save_config(before)
        self.assertEqual(config.load_config()[nip39.EVIDENCE_KEY][PUB],head)
        self.assertEqual(config.load_config()[nip39.RELAY_KEY],[R1,R2])

    async def test_newer_local_evidence_between_snapshot_and_signing_blocks(self):
        self.install(self.signed([UNKNOWN]))
        view = await self.read()
        evidence = config.load_config()[nip39.EVIDENCE_KEY][PUB]
        head = evidence["head"]
        newer = self.signed([UNKNOWN,["alt","externally changed"]],timestamp=self.now)
        config.mutate_runtime_config(lambda raw: raw[nip39.EVIDENCE_KEY].update(
            {PUB:{"head":newer,"head_confirmed":True}}) or True)
        context = owner._nip39_context("alice")
        change = nip39.Change(alias="alice",revision=view["revision"],action="add",
            platform="github",identity="alice",proof="abcdef",confirmed=True)
        with patch.object(owner,"_sign_nostr_event_with_privkey") as sign:
            with self.assertRaises(owner.HTTPException) as err:
                await owner._nip39_send(context,head,head["tags"],change,PRIVATE,evidence)
            self.assertEqual(err.exception.detail["code"],"nip39.stale")
            sign.assert_not_called()
        self.assertFalse(self.published())

    async def test_real_transport_rejects_private_dns_for_read_and_write(self):
        from backend import zap_relay_security as security
        event = self.signed([CLAIM])
        with (
            patch.object(nip39, "connect_public_zap_relay", security.connect_public_zap_relay),
            patch.object(owner, "connect_public_zap_relay", security.connect_public_zap_relay),
            patch.object(security, "_resolve_relay_addresses", AsyncMock(return_value=["8.8.8.8", "127.0.0.1"])),
            patch.object(security, "_NoRedirectConnect") as connect,
        ):
            self.assertIsNone(await nip39.read_relay(R1, PUB))
            result = await owner._publish_nostr_event_to_relay(R1, event)
            self.assertFalse(result["accepted"])
            connect.assert_not_called()

    async def test_busy_rejects_second_operation(self):
        async with nip39.operation_lock:
            result = await self.client.post(READ, headers=self.csrf, json={"alias":"alice"})
            self.assertEqual(result.status_code, 429)
        self.assertFalse(self.wire)

    async def test_missing_eose_and_timeout_fail_closed(self):
        async def no_eose():
            return json.dumps(["NOTICE", "synthetic"])
        socket = FakeSocket(self, R1)
        socket.recv = no_eose
        with patch.object(nip39, "connect_public_zap_relay", AsyncMock(return_value=socket)):
            self.assertIsNone(await nip39.read_relay(R1, PUB))
        async def stalled():
            await asyncio.sleep(10)
        socket.recv = stalled
        with patch.object(nip39, "connect_public_zap_relay", AsyncMock(return_value=socket)), patch.object(nip39, "READ_SECONDS", .01):
            self.assertIsNone(await nip39.read_relay(R1, PUB))

    def setup_addresses(self):
        cfg = config.load_config()
        cfg.update({
            "lnurl_base_domain": "pay.example.com", "lnurl_base_url": "https://pay.example.com",
            "nip05_domain": "id.example.net", "public_lnurl_address": "alice@pay.example.com",
            "public_receiving_backend_id": owner.lightning_backends.LND_ID,
            "lightning_backend": {"active": owner.lightning_backends.LND_ID, "lnd": {"enabled": True}},
            "aliases": {"shared": {"backend_id": owner.lightning_backends.LND_ID},
                        "other": {"backend_id": owner.lightning_backends.LND_ID}},
        })
        cfg["identity_map"]["alice"]["nip05_enabled"] = True
        cfg["identity_map"]["shared"].update(nip05_enabled=True, nip05_use_zap_identity=True)
        cfg["identity_map"]["other"]["nip05_enabled"] = True
        config.save_config(cfg)
        # Real public transport is tested below separately; never access a live website.
        self.proof = self.enterContext(patch.object(nip39, "verify_nip05",
                                                    AsyncMock(return_value="verified")))

    async def address_read(self, address="alice@pay.example.com"):
        response = await self.client.post(READ.replace("/read", "/address/read"),
                                          headers=self.csrf, json={"address": address})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn("no-store", response.headers["cache-control"])
        return response.json()

    async def address_change(self, draft, **fields):
        self.now += 1
        body = {"address": draft["address"], "revision": draft["revision"],
                "confirmed": True, "action": "add"}
        body.update(fields)
        return await self.client.post(PUBLISH.replace("/publish", "/address/publish"),
                                      headers=self.csrf, json=body)

    async def prepare_external(self, view, **fields):
        self.now += 1
        body = {"address":view["address"], "revision":view["revision"],
                "action":"add", "confirmed":True, **fields}
        return await self.client.post("/api/admin/nip39/address/prepare", headers=self.csrf, json=body)

    async def complete_external(self, plan, **fields):
        return await self.client.post("/api/admin/nip39/address/complete",
            headers={**self.csrf, "Origin":"https://setup.invalid"},
            json={"token":plan["token"], **fields})

    async def test_safe_availability_fluctuation_does_not_change_revision(self):
        self.setup_addresses()
        r3, r4 = self.four_relays()
        self.install(self.signed([CLAIM, UNKNOWN]), (R1,R2,r3,r4))
        draft = await self.address_read()
        self.broken.add(r4)
        partial = await self.address_read()
        self.assertEqual(draft["revision"], partial["revision"])
        response = await self.address_change(draft)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["status"], "published")
        self.assertIn(UNKNOWN, self.published()[-1]["tags"])

    async def test_first_publication_availability_requires_fresh_consent(self):
        self.setup_addresses()
        r3,r4 = self.four_relays()
        draft = await self.address_read()
        self.broken.add(r4)
        result = await self.address_change(draft)
        self.assertEqual(result.status_code, 409, result.text)
        self.assertEqual(result.json()["detail"]["code"], "nip39.partial_consent")
        result = await self.address_change(draft, partial_confirmed=True)
        self.assertEqual(result.status_code, 200, result.text)

    async def test_browser_signature_exact_event_without_local_key_and_remove(self):
        self.setup_addresses()
        r3,r4 = self.four_relays()
        self.install(self.signed([CLAIM, UNKNOWN], content="preserve"),(R1,R2,r3,r4))
        with patch.object(owner,"_get_secret",return_value=""):
            draft = await self.address_read()
            self.assertFalse(draft["can_sign"])
            response = await self.prepare_external(draft)
            self.assertEqual(response.status_code,200,response.text)
            plan = response.json()
            signed = owner._sign_nostr_event_with_privkey(plan["event"],PRIVATE)
            self.broken.add(r4)
            result = await self.complete_external(plan, method="browser", signed=signed)
            self.assertEqual(result.status_code,200,result.text)
            self.assertEqual(result.json()["status"],"published")
            self.assertIn(UNKNOWN,signed["tags"])
            self.assertEqual(signed["content"],"preserve")
            replay = await self.complete_external(plan, method="browser", signed=signed)
            self.assertEqual(replay.status_code,409)
            view = await self.address_read()
            plan = (await self.prepare_external(view, action="remove")).json()
            signed = owner._sign_nostr_event_with_privkey(plan["event"],PRIVATE)
            result = await self.complete_external(plan,method="browser",signed=signed)
            self.assertEqual(result.status_code,200,result.text)
            self.assertEqual(signed["tags"],[CLAIM,UNKNOWN])

    async def test_external_plan_auth_csrf_expiry_and_redacted_validation(self):
        self.setup_addresses()
        view = await self.address_read()
        url = "/api/admin/nip39/address/prepare"
        body = {"address":view["address"],"revision":view["revision"],"confirmed":True,"action":"add"}
        result = await self.client.post(url,json=body)
        self.assertEqual(result.status_code,403)
        plan = (await self.prepare_external(view)).json()
        signed = owner._sign_nostr_event_with_privkey(plan["event"],PRIVATE)
        # Another authenticated session must not consume this session's token.
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=owner.app),
                                     base_url="https://setup.invalid") as other:
            await other.post("/api/auth/login",json={"password":"synthetic-nip39-password"})
            result = await other.post("/api/admin/nip39/address/complete",
                headers={"X-CSRF-Token":other.cookies["csrf_token"]},
                json={"token":plan["token"],"method":"browser","signed":signed})
            self.assertEqual(result.status_code,409)
        self.assertIn(plan["token"],owner._nip39_plans)
        result = await self.client.post("/api/admin/nip39/address/complete",headers=self.csrf,
            json={"token":plan["token"],"method":"nsec","nsec":"sensitive-fixture"*30})
        self.assertEqual(result.status_code,422)
        self.assertNotIn("sensitive-fixture",result.text)
        owner._nip39_plans[plan["token"]]["expires"]=0
        result = await self.complete_external(plan,method="browser",signed=signed)
        self.assertEqual(result.status_code,409)
        self.assertFalse(self.published())

    async def test_external_signature_cannot_change_identity_or_content(self):
        self.setup_addresses()
        view = await self.address_read()
        for private, edits in [(OTHER_PRIVATE,{}),(PRIVATE,{"content":"unauthorized"})]:
            plan = (await self.prepare_external(view)).json()
            signed = owner._sign_nostr_event_with_privkey({**plan["event"],**edits},private)
            result = await self.complete_external(plan,method="browser",signed=signed)
            self.assertEqual(result.status_code,422,result.text)
        self.assertFalse(self.published())

    async def test_external_approval_rechecks_shared_identity_head(self):
        self.setup_addresses()
        view = await self.address_read()
        plan = (await self.prepare_external(view)).json()
        signed = owner._sign_nostr_event_with_privkey(plan["event"],PRIVATE)
        self.install(self.signed([UNKNOWN],timestamp=self.now))
        result = await self.complete_external(plan,method="browser",signed=signed)
        self.assertEqual(result.status_code,409,result.text)
        self.assertFalse(self.published())

    async def test_temporary_nsec_only_over_https_and_not_persisted(self):
        self.setup_addresses()
        import bech32
        key = bech32.bech32_encode("nsec",bech32.convertbits(bytes.fromhex(PRIVATE),8,5))
        with patch.object(owner,"_get_secret",return_value=""):
            view = await self.address_read()
            plan = (await self.prepare_external(view)).json()
            result = await self.client.post("/api/admin/nip39/address/complete",headers=self.csrf,
                json={"token":plan["token"],"method":"nsec","nsec":key})
            self.assertEqual(result.status_code,403)
            result = await self.complete_external(plan,method="nsec",nsec=key)
            self.assertEqual(result.status_code,200,result.text)
            self.assertNotIn(key,str(config.load_config()))
            self.assertNotIn(PRIVATE,str(config.load_config()))
            self.assertFalse(owner._nip39_plans)

    async def test_bunker_returns_exact_event_without_saving_link(self):
        self.setup_addresses()
        view = await self.address_read()
        plan = (await self.prepare_external(view)).json()
        signed = owner._sign_nostr_event_with_privkey(plan["event"],PRIVATE)
        link = "bunker://synthetic-one-use"
        with patch.object(owner.nip46_signer,"sign_bunker",AsyncMock(return_value=signed)) as signer:
            result = await self.complete_external(plan,method="bunker",bunker=link)
            self.assertEqual(result.status_code,200,result.text)
            signer.assert_awaited_once_with(link,plan["event"])
        self.assertNotIn(link,str(config.load_config()))

    def new_address(self):
        self.setup_addresses()
        cfg = config.load_config()
        cfg["aliases"]["fresh"] = {"backend_id":owner.lightning_backends.LND_ID}
        config.save_config(cfg)
        return "fresh@pay.example.com"

    async def onboard_preview(self, view, **fields):
        return await self.client.post("/api/admin/nip39/address/onboard-preview",
            headers={**self.csrf,"Origin":"https://setup.invalid"},
            json={"address":view["address"],"revision":view["revision"],**fields})

    async def onboard_confirm(self, view, proposal, confirmed=True):
        return await self.client.post("/api/admin/nip39/address/onboard-confirm",headers=self.csrf,
            json={"address":view["address"],"token":proposal["token"],"confirmed":confirmed})

    async def central(self, action, **fields):
        return await self.client.post("/api/admin/nip39/connection/"+action,
            headers={**self.csrf,"Origin":"https://setup.invalid"},json=fields)

    async def test_expert_uses_matching_session_and_rechecks_after_signing(self):
        linked=(await self.central("start",method="browser",pubkey=PUB)).json()
        for change in (False,True):
            view=await self.read("shared")
            self.assertEqual(view["session_signer"]["id"],linked["connection"])
            body={"alias":"shared","confirmed":True,"revision":view["revision"],
                  "action":"add","platform":"github","identity":"alice" if not change else "alice2","proof":"abcdef"}
            self.now+=1
            reply=await self.client.post("/api/admin/nip39/prepare",json=body,
                  headers={**self.csrf,"X-Nostr-Connection":linked["connection"]})
            self.assertEqual(reply.status_code,200,reply.text)
            plan=reply.json()
            signed=owner._sign_nostr_event_with_privkey(plan["event"],PRIVATE)
            if change:
                await self.central("end",connection=linked["connection"])
            result=await self.complete_external(plan,method="session",connection=linked["connection"],signed=signed)
            self.assertEqual(result.status_code,409 if change else 200,result.text)
        self.assertEqual(len(self.published()),2)

    async def test_auto_qr_first_open_times_out_then_exact_second_eose(self):
        from urllib.parse import urlsplit, parse_qs
        from test_nip46_signer import PairPeer, PUB as USER
        signer=owner.nip46_signer
        self.assertEqual(signer.PAIR_RELAYS[0],"wss://relay.nip46.com")
        offer=signer.pairing_offer
        generated=[]
        sent=asyncio.Event()
        release=asyncio.Event()
        scanned=asyncio.Event()
        class Live(PairPeer):
            async def recv(self):
                if self.frames[0][0]=="EOSE":
                    sent.set()
                    await release.wait()
                else:
                    await scanned.wait()
                return await super().recv()
        def issue(*args,**kwargs):
            generated.append(offer(*args,**kwargs))
            return generated[-1]
        async def open_socket(relay,**kwargs):
            if relay==signer.PAIR_RELAYS[0]:
                raise asyncio.TimeoutError()
            return Live(generated[-1][1])
        with patch.object(signer,"pairing_offer",side_effect=issue),patch.object(
                signer,"connect_public_zap_relay",side_effect=open_socket):
            start=await self.central("start",method="qr",relay="auto")
            self.assertEqual(start.status_code,200)
            await asyncio.wait_for(sent.wait(),2)
            self.assertNotIn("qr",(await self.central("status?offer=1")).json())
            release.set()
            for _ in range(10):
                data=(await self.central("status?offer=1")).json()
                if "uri" in data: break
                await asyncio.sleep(.01)
            self.assertEqual(len(generated),2)
            self.assertNotEqual(generated[0][0].pubkey,generated[1][0].pubkey)
            self.assertNotEqual(generated[0][1],generated[1][1])
            self.assertEqual(data["uri"],generated[1][2])
            self.assertEqual(parse_qs(urlsplit(data["uri"]).query)["relay"],[signer.PAIR_RELAYS[1]])
            self.assertTrue(data["qr"].startswith("data:image/svg+xml;base64,"))
            record=next(iter(owner._nip39_central.values()))
            scanned.set()
            await asyncio.wait_for(record["task"],2)
            self.assertEqual((await self.central("status")).json()["pubkey"],USER)

    async def test_central_qr_ready_only_after_eose_and_reload(self):
        import asyncio
        signals=[asyncio.Event() for _ in range(3)]
        async def handshake(client,secret,relay,progress):
            progress("subscribed")
            signals[0].set()
            await signals[1].wait()
            progress("ready")
            progress("unmatched")
            signals[2].set()
            await asyncio.Future()
        with patch.object(owner.nip46_signer,"await_pairing",side_effect=handshake):
            start=(await self.central("start",method="qr")).json()
            await signals[0].wait()
            before=(await self.central("status?offer=1")).json()
            self.assertNotIn("uri",before)
            self.assertEqual(before["phase"],"subscribed")
            signals[1].set()
            await signals[2].wait()
            for _ in range(2):
                after=(await self.central("status?offer=1")).json()
                self.assertEqual(after["phase"],"ready")
                self.assertEqual(after["connection"],start["connection"])
                self.assertTrue(after["uri"].startswith("nostrconnect://"))
                self.assertTrue(after["qr"].startswith("data:image/svg+xml;base64,"))
                self.assertNotIn("secret",json.dumps(after["diagnosis"]))
            self.assertNotIn("uri",(await self.central("status")).json())
            await self.central("end",connection=start["connection"])
            self.assertEqual((await self.central("status?offer=1")).json(),{"state":"disconnected"})

    async def test_central_browser_new_identity_reuse_switch_and_disconnect(self):
        address = self.new_address()
        before = config.load_config()
        response = await self.central("start",method="browser",pubkey=PUB)
        self.assertEqual(response.status_code,200,response.text)
        connection = response.json()["connection"]
        self.assertEqual(config.load_config(),before)
        self.assertEqual((await self.central("status")).json()["connection"],connection)
        view = await self.address_read(address)
        proposal = (await self.onboard_preview(view,method="session",connection=connection)).json()
        self.assertEqual((await self.onboard_confirm(view,proposal)).status_code,200)
        for target in (address,"alice@pay.example.com"):
            view = await self.address_read(target)
            plan = (await self.prepare_external(view)).json()
            signed = owner._sign_nostr_event_with_privkey(plan["event"],PRIVATE)
            result = await self.complete_external(plan,method="session",connection=connection,signed=signed)
            self.assertEqual(result.status_code,200,result.text)
            self.assertEqual(result.json()["status"],"published")
        view = await self.address_read(address)
        plan = (await self.prepare_external(view,action="remove")).json()
        signed = owner._sign_nostr_event_with_privkey(plan["event"],PRIVATE)
        changed = (await self.central("start",method="browser",pubkey=OTHER)).json()
        self.assertNotEqual(changed["connection"],connection)
        self.assertEqual((await self.complete_external(plan,method="session",connection=connection,signed=signed)).status_code,409)
        # An outdated cancel can't disconnect the newly selected signer.
        self.assertEqual((await self.central("end",connection=connection)).json()["connection"],changed["connection"])
        self.assertEqual((await self.central("end",connection=changed["connection"])).json()["state"],"disconnected")
        self.assertEqual(config.load_config()["identity_map"]["fresh"]["zap_identity_alias"],"alice")

    async def test_central_session_auth_csrf_expiry_and_stale_onboarding(self):
        address = self.new_address()
        url = "/api/admin/nip39/connection/start"
        self.assertEqual((await self.client.post(url,json={"method":"browser","pubkey":PUB})).status_code,403)
        linked = (await self.central("start",method="browser",pubkey=PUB)).json()
        view = await self.address_read(address)
        proposal = (await self.onboard_preview(view,method="session",connection=linked["connection"])).json()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=owner.app),base_url="https://setup.invalid") as other:
            self.assertIn((await other.post(url,json={"method":"browser","pubkey":PUB})).status_code,(401,403))
            await other.post("/api/auth/login",json={"password":"synthetic-nip39-password"})
            result = await other.post("/api/admin/nip39/connection/status",
                headers={"X-CSRF-Token":other.cookies["csrf_token"]},json={})
            self.assertEqual(result.json()["state"],"disconnected")
        await self.central("end",connection=linked["connection"])
        self.assertEqual((await self.onboard_confirm(view,proposal)).status_code,409)
        linked=(await self.central("start",method="browser",pubkey=PUB)).json()
        next(iter(owner._nip39_central.values()))["expires"]=0
        self.assertEqual((await self.central("status")).json()["state"],"disconnected")
        self.assertFalse(self.published())

    async def test_central_qr_pairing_and_remote_reuse_with_real_encrypted_peer(self):
        from test_nip46_signer import PairPeer, PUB as REMOTE_USER
        address = self.new_address()
        self.expected_pubkey = REMOTE_USER
        original=owner.nip46_signer.pairing_offer
        peers=[]
        def offer(relay):
            session, secret, uri=original(relay)
            peers.append(PairPeer(secret))
            return session,secret,uri
        async def open_socket(*args,**kwargs): return peers[0]
        with patch.object(owner.nip46_signer,"pairing_offer",side_effect=offer),patch.object(owner.nip46_signer,"connect_public_zap_relay",side_effect=open_socket):
            reply=await self.central("start",method="qr")
            self.assertEqual(reply.status_code,200,reply.text)
            data=reply.json()
            self.assertNotIn("uri", data)
            self.assertNotIn("qr", data)
            self.assertGreater(data["pair_remaining"],295)
            self.assertIn("no-store",reply.headers["cache-control"])
            record=next(iter(owner._nip39_central.values()))
            if record.get("task"):
                await record["task"]
            linked=(await self.central("status")).json()
            self.assertEqual(linked["pubkey"],REMOTE_USER)
            self.assertNotIn("uri",linked)
            view=await self.address_read(address)
            proposal=(await self.onboard_preview(view,method="session",connection=linked["connection"])).json()
            self.assertEqual((await self.onboard_confirm(view,proposal)).status_code,200)
            for action in ("add","remove"):
                view=await self.address_read(address)
                plan=(await self.prepare_external(view,action=action)).json()
                result=await self.complete_external(plan,method="session",connection=linked["connection"])
                self.assertEqual(result.status_code,200,result.text)
                self.assertEqual(result.json()["status"],"published")
            self.assertEqual(peers[0].methods.count("sign_event"),2)
            self.assertEqual(len(peers[0].clients),1)
            await self.central("end",connection=linked["connection"])
            self.assertFalse(owner._nip39_central)

    async def test_central_disconnect_during_remote_signature_blocks_publication(self):
        import asyncio
        from test_nip46_signer import LINK
        self.setup_addresses()
        entered=asyncio.Event()
        release=asyncio.Event()
        async def sign(connection,unsigned,**kw):
            entered.set()
            await release.wait()
            return owner._sign_nostr_event_with_privkey(unsigned,PRIVATE)
        with patch.object(owner.nip46_signer,"discover_bunker",return_value={"pubkey":PUB}),patch.object(owner.nip46_signer,"sign_connected",side_effect=sign):
            start=await self.central("start",method="bunker",bunker=LINK)
            self.assertEqual(start.status_code,200,start.text)
            record=next(iter(owner._nip39_central.values()))
            if record.get("task"):
                await record["task"]
            linked=(await self.central("status")).json()
            view=await self.address_read()
            plan=(await self.prepare_external(view)).json()
            task=asyncio.create_task(self.complete_external(plan,method="session",connection=linked["connection"]))
            await asyncio.wait_for(entered.wait(),2)
            await self.central("end",connection=linked["connection"])
            release.set()
            result=await task
            self.assertEqual(result.status_code,409,result.text)
            self.assertFalse(self.published())

    async def test_reserved_lightning_name_explained_without_route_changes(self):
        before=config.load_config()
        for name in ("pay","admin","app"):
            result=await self.client.post("/api/alias",headers=self.csrf,
                json={"name":name,"kind":"lnurl","backend_id":owner.lightning_backends.LND_ID})
            self.assertEqual(result.status_code,400,result.text)
            self.assertEqual(result.json()["detail"]["code"],"alias.reserved_name")
        self.assertEqual(config.load_config(),before)

    async def test_central_cancel_pending_and_admin_logout(self):
        import asyncio
        began=asyncio.Event()
        async def wait(*args):
            began.set()
            await asyncio.sleep(10)
        with patch.object(owner.nip46_signer,"await_pairing",side_effect=wait):
            linked=(await self.central("start",method="qr")).json()
            await began.wait()
            record=next(iter(owner._nip39_central.values()))
            task=record["task"]
            await self.central("end",connection=linked["connection"])
            with self.assertRaises(asyncio.CancelledError):
                await task
            self.assertFalse(owner._nip39_central)
        await self.central("start",method="browser",pubkey=PUB)
        await self.client.post("/api/auth/logout")
        await asyncio.sleep(0)
        self.assertFalse(owner._nip39_central)

    async def test_full_fresh_browser_onboarding_publish_and_remove(self):
        address = self.new_address()
        private = "33"*32
        pubkey = owner._derive_pubkey_from_privkey_hex(private)
        self.expected_pubkey = pubkey
        before = config.load_config()
        view = await self.address_read(address)
        self.assertEqual(view["state"],"onboarding")
        self.assertEqual(view["nip05_address"],"fresh@id.example.net")
        result = await self.onboard_preview(view,method="browser",pubkey=pubkey)
        self.assertEqual(result.status_code,200,result.text)
        proposal = result.json()
        self.assertEqual(config.load_config(),before)
        self.assertFalse(self.published())
        self.assertEqual((await self.onboard_confirm(view,proposal,False)).status_code,422)
        self.assertEqual(config.load_config(),before)
        result = await self.onboard_confirm(view,proposal)
        self.assertEqual(result.status_code,200,result.text)
        after = config.load_config()
        entry = after["identity_map"]["fresh"]
        self.assertEqual(entry["nostr_pubkey"],pubkey)
        self.assertFalse(entry["zap_enabled"])
        self.assertTrue(entry["nip05_enabled"])
        self.assertEqual({k:v for k,v in after["identity_map"].items() if k!="fresh"},before["identity_map"])
        self.assertFalse(self.published())
        view = await self.address_read(address)
        self.assertFalse(view["can_sign"])
        self.assertEqual(view["proof_status"],"verified")
        plan = (await self.prepare_external(view)).json()
        result = await self.complete_external(plan,method="browser",signed=owner._sign_nostr_event_with_privkey(plan["event"],private))
        self.assertEqual(result.json()["status"],"published",result.text)
        view = await self.address_read(address)
        plan = (await self.prepare_external(view,action="remove")).json()
        result = await self.complete_external(plan,method="browser",signed=owner._sign_nostr_event_with_privkey(plan["event"],private))
        self.assertEqual(result.json()["status"],"published",result.text)
        self.assertEqual(self.events[R1][nip39.KIND]["tags"],[])

    async def test_full_fresh_amber_onboarding_single_link_and_publication(self):
        from test_nip46_signer import Peer, LINK, PUB as REMOTE_USER
        address = self.new_address()
        self.expected_pubkey = REMOTE_USER
        view = await self.address_read(address)
        peer = Peer(expected=None)
        async def open_socket(*args,**kwargs): return peer
        with patch.object(owner.nip46_signer,"connect_public_zap_relay",side_effect=open_socket):
            result = await self.onboard_preview(view,method="bunker",bunker=LINK)
            self.assertEqual(result.status_code,200,result.text)
            proposal = result.json()
            self.assertEqual(peer.methods,["connect","get_public_key"])
            result = await self.onboard_confirm(view,proposal)
            self.assertEqual(result.status_code,200,result.text)
            connection = result.json()["connection"]
            view = await self.address_read(address)
            plan = (await self.prepare_external(view)).json()
            result = await self.complete_external(plan,method="connected",connection=connection)
            self.assertEqual(result.status_code,200,result.text)
            self.assertEqual(result.json()["status"],"published")
            self.assertEqual(peer.methods,["connect","get_public_key","get_public_key","sign_event"])
            self.assertEqual(len(peer.clients),1)
            self.assertNotIn(connection,owner._nip39_onboard_records)
        self.assertNotIn(LINK,str(config.load_config()))

    async def test_existing_profile_selection_preserves_shared_mapping_and_uses_external(self):
        address = self.new_address()
        before = config.load_config()
        view = await self.address_read(address)
        result = await self.onboard_preview(view,method="existing",identity_alias="alice")
        self.assertEqual(result.status_code,200,result.text)
        result = await self.onboard_confirm(view,result.json())
        self.assertEqual(result.status_code,200,result.text)
        entry = config.load_config()["identity_map"]["fresh"]
        self.assertEqual(entry["zap_identity_alias"],"alice")
        self.assertTrue(entry["nip05_use_zap_identity"])
        self.assertFalse(entry["zap_enabled"])
        self.assertEqual(config.load_config()["identity_map"]["alice"],before["identity_map"]["alice"])
        view = await self.address_read(address)
        self.assertTrue(view["can_sign"])
        plan = (await self.prepare_external(view)).json()
        result = await self.complete_external(plan,method="browser",signed=owner._sign_nostr_event_with_privkey(plan["event"],PRIVATE))
        self.assertEqual(result.json()["status"],"published",result.text)

    async def test_onboard_nsec_confirm_cancel_and_concurrent_identity_change(self):
        import bech32
        address = self.new_address()
        key = bech32.bech32_encode("nsec",bech32.convertbits(bytes.fromhex(OTHER_PRIVATE),8,5))
        before = config.load_config()
        view = await self.address_read(address)
        result = await self.onboard_preview(view,method="nsec",nsec=key)
        self.assertEqual(result.status_code,200,result.text)
        proposal = result.json()
        self.assertEqual(config.load_config(),before)
        self.assertNotIn(key,str(owner._nip39_onboard_records))
        result = await self.client.post("/api/admin/nip39/address/onboard-cancel",headers=self.csrf,
            json={"address":address,"token":proposal["token"]})
        self.assertEqual(result.status_code,200)
        self.assertEqual((await self.onboard_confirm(view,proposal)).status_code,409)
        self.assertEqual(config.load_config(),before)
        result = await self.onboard_preview(view,method="nsec",nsec=key)
        proposal = result.json()
        config.mutate_runtime_config(lambda cfg:cfg["identity_map"].update({"fresh":{"nostr_pubkey":PUB}}) or True)
        result = await self.onboard_confirm(view,proposal)
        self.assertEqual(result.status_code,409,result.text)
        self.assertEqual(config.load_config()["identity_map"]["fresh"]["nostr_pubkey"],PUB)
        self.assertFalse(self.published())

    async def test_onboarding_preview_session_address_csrf_and_expiry(self):
        address = self.new_address()
        before = config.load_config()
        view = await self.address_read(address)
        endpoint = "/api/admin/nip39/address/onboard-preview"
        body = {"address":address,"revision":view["revision"],"method":"browser","pubkey":OTHER}
        self.assertEqual((await self.client.post(endpoint,json=body)).status_code,403)
        result = await self.onboard_preview(view,method="browser",pubkey=OTHER)
        self.assertEqual(result.status_code,200,result.text)
        proposal = result.json()
        token = proposal["token"]
        action = {"address":address,"token":token,"confirmed":True}
        confirm = "/api/admin/nip39/address/onboard-confirm"
        self.assertEqual((await self.client.post(confirm,json=action)).status_code,403)
        self.assertEqual((await self.client.post(confirm,headers=self.csrf,
            json={**action,"address":"alice@pay.example.com"})).status_code,409)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=owner.app),
                                     base_url="https://setup.invalid") as other:
            self.assertIn((await other.post(confirm,json=action)).status_code,(401,403))
            await other.post("/api/auth/login",json={"password":"synthetic-nip39-password"})
            result = await other.post(confirm,
                headers={"X-CSRF-Token":other.cookies["csrf_token"]},json=action)
            self.assertEqual(result.status_code,409)
        self.assertIn(token,owner._nip39_onboard_records)
        self.assertEqual((await self.onboard_confirm(view,proposal,confirmed=False)).status_code,422)
        owner._nip39_onboard_records[token]["expires"] = 0
        self.assertEqual((await self.onboard_confirm(view,proposal)).status_code,409)
        self.assertEqual(config.load_config(),before)
        self.assertFalse(self.published())

    async def test_existing_identity_enable_only_and_public_verification_still_required(self):
        self.setup_addresses()
        cfg = config.load_config()
        cfg["identity_map"]["alice"]["nip05_enabled"] = False
        config.save_config(cfg)
        before = config.load_config()["identity_map"]["alice"]
        view = await self.address_read()
        self.assertEqual(view["state"],"onboarding")
        bad = await self.onboard_preview(view,method="browser",pubkey=OTHER)
        self.assertEqual(bad.status_code,409)
        result = await self.onboard_preview(view,method="existing")
        self.assertEqual(result.status_code,200,result.text)
        result = await self.onboard_confirm(view,result.json())
        self.assertEqual(result.status_code,200,result.text)
        self.assertEqual(config.load_config()["identity_map"]["alice"],{**before,"nip05_enabled":True})
        self.proof.return_value = "proof_unavailable"
        view = await self.address_read()
        failure = await self.prepare_external(view)
        self.assertEqual(failure.status_code,409)
        self.assertFalse(self.published())

    async def test_initialize_unused_nip05_domain_only_with_consent(self):
        address = self.new_address()
        cfg = config.load_config()
        cfg["identity_map"] = {}
        cfg["nip05_domain"] = ""
        config.save_config(cfg)
        view = await self.address_read(address)
        self.assertTrue(view["new_domain"])
        self.assertEqual(view["nip05_address"],address)
        result = await self.onboard_preview(view,method="browser",pubkey=PUB)
        self.assertEqual(result.status_code,200,result.text)
        self.assertEqual(config.load_config()["nip05_domain"],"")
        result = await self.onboard_confirm(view,result.json())
        self.assertEqual(result.status_code,200,result.text)
        self.assertEqual(config.load_config()["nip05_domain"],"pay.example.com")

    async def test_onboarding_does_not_change_shared_domain_or_dangling_reference(self):
        address = self.new_address()
        cfg = config.load_config()
        cfg["nip05_domain"] = ""
        config.save_config(cfg)
        response = await self.client.post("/api/admin/nip39/address/read",headers=self.csrf,json={"address":address})
        self.assertEqual(response.json()["detail"]["code"],"nip39.onboard_domain_shared")
        cfg["nip05_domain"] = "id.example.net"
        cfg["identity_map"]["shared"]["zap_identity_alias"] = "fresh"
        config.save_config(cfg)
        response = await self.client.post("/api/admin/nip39/address/read",headers=self.csrf,json={"address":address})
        self.assertEqual(response.json()["detail"]["code"],"nip39.profile_conflict")
        self.assertFalse(self.published())

    async def test_address_two_names_shared_key_and_multiple_domains_preserve_other_claims(self):
        self.setup_addresses()
        other_domain = ["i", "nip05:old.example.org", "alice", "extension"]
        start = self.signed([UNKNOWN, CLAIM, other_domain, ["alt", "preserve"]], content="unchanged")
        self.install(start)
        before = config.load_config()
        alice = await self.address_read()
        self.assertEqual(alice["nip05_address"], "alice@id.example.net")
        self.assertEqual(alice["address_tag"], ["i", "nip05:id.example.net", "alice"])
        self.assertEqual(alice["pubkey"], PUB)
        self.proof.assert_awaited_with(alice["address_tag"], PUB)
        self.assertFalse(self.published(), "preview does not sign")
        self.assertEqual((await self.address_change(alice)).json()["status"], "published")
        shared = await self.address_read("shared@pay.example.com")
        self.assertEqual(shared["source"], "alice")
        self.assertEqual(shared["pubkey"], PUB)
        self.assertEqual(shared["nip05_address"], "shared@id.example.net")
        self.assertEqual((await self.address_change(shared)).json()["status"], "published")
        event = self.events[R1][nip39.KIND]
        self.assertEqual(event["tags"], start["tags"] + [alice["address_tag"], shared["address_tag"]])
        self.assertEqual(event["kind"], 10011)
        self.assertEqual(event["content"], start["content"])
        self.assertEqual(event, self.events[R2][nip39.KIND])
        view = await self.address_read()
        self.assertEqual(view["claim_count"], 1)
        self.assertEqual(view["event_copies"], 2)
        count = len(self.published())
        self.assertEqual((await self.address_change(view)).json()["status"], "unchanged")
        self.assertEqual(len(self.published()), count)
        self.assertEqual((await self.address_change(view, action="remove")).json()["status"], "published")
        self.assertEqual(self.events[R1][nip39.KIND]["tags"], start["tags"] + [shared["address_tag"]])
        self.assertEqual({k:v for k,v in config.load_config().items() if k != nip39.EVIDENCE_KEY}, before)

    async def test_address_invalid_proof_mismatch_missing_signer_blocks(self):
        self.setup_addresses()
        self.proof.return_value = "invalid_proof"
        view = await self.address_read()
        self.assertEqual(view["proof_status"], "invalid_proof")
        self.assertEqual((await self.address_change(view)).json()["detail"]["code"], "nip39.invalid_proof")
        self.proof.return_value = "verified"
        self.expected_pubkey = OTHER
        view = await self.address_read("other@pay.example.com")
        self.assertFalse(view["can_sign"])
        self.assertEqual((await self.address_change(view)).json()["detail"]["code"], "nip39.no_signer")
        cfg = config.load_config()
        cfg["identity_map"]["shared"]["nostr_pubkey"] = OTHER
        config.save_config(cfg)
        result = await self.client.post(READ.replace("/read", "/address/read"),
                                        headers=self.csrf, json={"address": "shared@pay.example.com"})
        self.assertEqual(result.json()["detail"]["code"], "nip39.nip05_mismatch")
        self.assertFalse(self.published())

    async def test_address_stale_domain_proof_and_partial_ack(self):
        self.setup_addresses()
        view = await self.address_read()
        cfg = config.load_config()
        cfg["nip05_domain"] = "new.example.org"
        config.save_config(cfg)
        self.assertEqual((await self.address_change(view)).json()["detail"]["code"], "nip39.stale")
        view = await self.address_read()
        self.reject.add(R2)
        response = await self.address_change(view)
        self.assertEqual(response.json(), {"status": "published", "accepted": 1, "total": 2,
                                          "relay_results":[{"status":"relay_ack"},{"status":"relay_no_ack"}]})
        self.assertEqual(len(self.published()), 2)
        # One relay has a new event and the other no event. A complete read
        # can find it, but never claims all copies or resends automatically.
        current = await self.address_read()
        self.assertEqual(current["claim_count"], 1)
        self.assertEqual(current["event_copies"], 1)
        self.assertEqual((await self.address_change(current)).json()["status"], "unchanged")
        self.assertEqual(len(self.published()), 2)

    async def test_address_legacy_claim_copied_once_no_kind0_write(self):
        self.setup_addresses()
        legacy = self.signed([["i","nip05:id.example.net","alice"], UNKNOWN], kind=0, content="{}")
        self.install(legacy)
        view = await self.address_read()
        self.assertEqual(view["claim_count"], 0)
        self.assertTrue(view["copy_legacy"])
        response = await self.address_change(view)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(self.events[R1][nip39.KIND]["tags"], legacy["tags"])
        self.assertEqual(self.events[R1][0], legacy)

    async def test_address_api_auth_csrf_no_arbitrary_url_or_claim(self):
        self.setup_addresses()
        endpoint = READ.replace("/read", "/address/read")
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=owner.app),
                                     base_url="https://setup.invalid") as anonymous:
            response = await anonymous.post(endpoint, json={"address":"alice@pay.example.com"})
            self.assertEqual(response.status_code, 401)
        self.assertEqual((await self.client.post(endpoint,json={"address":"alice@pay.example.com"})).status_code,403)
        result = await self.client.post(endpoint, headers=self.csrf, json={"address":"alice@evil.example.com"})
        self.assertEqual(result.json()["detail"]["code"], "nip39.address_unavailable")
        result = await self.client.post(endpoint, headers=self.csrf, json={"address":"alice@pay.example.com", "url":"https://evil.example.com"})
        self.assertEqual(result.status_code,422)
        self.assertNotIn("evil.example.com",result.text)
        self.proof.assert_not_awaited()
        view = await self.address_read()
        self.assertEqual((await self.address_change(view, confirmed=False)).status_code,422)
        self.assertFalse(self.published())

    async def test_address_concurrent_mapping_change_during_proof(self):
        self.setup_addresses()
        view = await self.address_read()
        async def change_domain(*args):
            cfg = config.load_config()
            cfg["nip05_domain"] = "replacement.example.org"
            config.save_config(cfg)
            return "verified"
        self.proof.side_effect = change_domain
        result = await self.address_change(view)
        self.assertEqual(result.json()["detail"]["code"], "nip39.stale")
        self.assertFalse(self.published())

    async def test_address_relay_diagnostic_closed_and_invalid(self):
        self.setup_addresses()
        self.broken.add(R2)
        view = await self.address_read()
        self.assertEqual(view["state"], "incomplete")
        self.assertEqual(view["relay_results"], [{"status":"relay_ok"}, {"status":"relay_closed"}])
        self.assertEqual((await self.address_change(view)).json()["detail"]["code"], "nip39.incomplete")
        self.broken.clear()
        event = self.signed([CLAIM])
        event["sig"] = "00"*64
        self.install(event, (R2,))
        view = await self.address_read()
        self.assertEqual(view["relay_results"][1]["status"], "relay_invalid")
        self.assertFalse(self.published())

    async def test_address_claim_generic_remove_only(self):
        self.setup_addresses()
        tag = ["i","nip05:OLD.example.org","Alice","extra"]
        self.install(self.signed([tag,UNKNOWN]))
        view = await self.read()
        self.assertTrue(view["claims"][0]["nip05"])
        self.assertTrue(view["claims"][0]["editable"])
        self.assertEqual((await self.change(view,action="edit",index=0)).status_code,422)
        self.assertEqual((await self.change(view,platform="nip05",identity="evil.example.com",proof="alice")).status_code,422)
        result = await self.change(view,action="remove",index=0,platform="",identity="",proof="")
        self.assertEqual(result.json()["status"],"published")
        self.assertEqual(self.events[R1][nip39.KIND]["tags"],[UNKNOWN])

    async def test_address_existing_case_variant_and_duplicate_ambiguity(self):
        self.setup_addresses()
        tag = ["i","nip05:ID.example.net","Alice","extension"]
        self.install(self.signed([tag, UNKNOWN]))
        view = await self.address_read()
        self.assertEqual(view["claim_count"], 1)
        self.assertEqual((await self.address_change(view)).json()["status"],"unchanged")
        self.install(self.signed([tag, view["address_tag"], UNKNOWN]))
        view = await self.address_read()
        self.assertEqual(view["claim_count"], 2)
        self.assertEqual((await self.address_change(view,action="remove")).json()["detail"]["code"],
                         "nip39.ambiguous_claim")
        self.assertFalse(self.published())

    async def test_diagnostic_no_relays_unreachable_timeout_and_privacy(self):
        self.setup_addresses()
        cfg = config.load_config()
        cfg["identity_map"]["alice"]["relays"] = []
        config.save_config(cfg)
        endpoint = READ.replace("/read","/address/read")
        config.mutate_runtime_config(lambda raw: raw.update({nip39.RELAY_KEY: []}) or True)
        reply = await self.client.post(endpoint,headers=self.csrf,json={"address":"alice@pay.example.com"})
        self.assertEqual(reply.json()["detail"]["code"], "nip39.relay_scope")
        self.proof.assert_not_awaited()
        config.mutate_runtime_config(lambda raw: raw.update({nip39.RELAY_KEY: [R1,R2]}) or True)
        cfg["identity_map"]["alice"]["relays"] = [R1,R2]
        config.save_config(cfg)
        with patch.object(nip39,"connect_public_zap_relay",AsyncMock(side_effect=OSError("private detail"))):
            view = await self.address_read()
            self.assertEqual(view["relay_results"],[{"status":"relay_unreachable"}]*2)
            self.assertNotIn("private detail",json.dumps(view))
        socket = FakeSocket(self,R1)
        async def stalled():
            await asyncio.sleep(10)
        socket.recv = stalled
        diagnostic = {}
        with patch.object(nip39,"connect_public_zap_relay",AsyncMock(return_value=socket)), \
                patch.object(nip39,"READ_SECONDS",.01):
            self.assertIsNone(await nip39.read_relay(R1,PUB,diagnostic))
        self.assertEqual(diagnostic,{"status":"relay_eose","_events":[]})
        cfg["payment_mode"] = "privacy"
        config.save_config(cfg)
        reply = await self.client.post(endpoint,headers=self.csrf,json={"address":"alice@pay.example.com"})
        self.assertEqual(reply.json()["detail"]["code"],"nip39.private_mode")
        self.assertFalse(self.published())


class Nip05ProofTests(unittest.IsolatedAsyncioTestCase):
    async def test_pinned_https_exact_path_pubkey_and_redirect(self):
        tag = nip39.nip05_tag("id.example.net","alice")
        from backend import lnurl_egress
        with patch.object(lnurl_egress, "_request_hop", AsyncMock()) as hop:
            hop.return_value = httpx.Response(200,json={"names":{"alice":PUB}})
            self.assertEqual(await nip39.verify_nip05(tag,PUB),"verified")
            self.assertEqual(str(hop.call_args.args[0]),"https://id.example.net/.well-known/nostr.json?name=alice")
            for body in ({"names":{"alice":OTHER}},{"names":{"bob":PUB}},{"names":[]},[]):
                hop.return_value = httpx.Response(200,json=body)
                self.assertEqual(await nip39.verify_nip05(tag,PUB),"invalid_proof")
            hop.return_value = httpx.Response(200,content='{"names":{"alice":"'+OTHER+'","alice":"'+PUB+'"}}')
            self.assertEqual(await nip39.verify_nip05(tag,PUB),"invalid_proof")
            hop.return_value = httpx.Response(302,headers={"location":"https://evil.example.com/"})
            count = hop.await_count
            self.assertEqual(await nip39.verify_nip05(tag,PUB),"proof_unavailable")
            self.assertEqual(hop.await_count,count+1)
            for domain in ("localhost","127.0.0.1","example.local","id.example.net:443","example.net/evil"):
                with self.assertRaises(ValueError):
                    nip39.nip05_tag(domain,"alice")

    async def test_real_transport_mixed_private_and_pinned_tls(self):
        from backend import lnurl_egress
        tag = nip39.nip05_tag("id.example.net","alice")
        with patch.object(lnurl_egress,"_resolve",AsyncMock(return_value=["8.8.8.8","::ffff:127.0.0.1"])), \
                patch.object(lnurl_egress.httpx,"AsyncClient") as client:
            self.assertEqual(await nip39.verify_nip05(tag,PUB),"proof_unavailable")
            client.assert_not_called()
        # Real request-hop policy, mock only the underlying HTTP transport.
        captured = {}
        class FakeClient:
            def __init__(self, **options):
                captured.update(options)
            async def __aenter__(self): return self
            async def __aexit__(self,*args): return False
            def stream(self, method,url,**options):
                captured.update(method=method,url=str(url),**options)
                class Response:
                    async def __aenter__(self):
                        return httpx.Response(200,json={"names":{"alice":PUB}})
                    async def __aexit__(self,*args): return False
                return Response()
        with patch.object(lnurl_egress,"_resolve",AsyncMock(return_value=["8.8.8.8","::ffff:8.8.8.8"])), \
                patch.object(lnurl_egress.httpx,"AsyncClient",FakeClient):
            self.assertEqual(await nip39.verify_nip05(tag,PUB),"verified")
        self.assertEqual(captured["url"],"https://8.8.8.8/.well-known/nostr.json?name=alice")
        self.assertEqual(captured["headers"]["Host"],"id.example.net")
        self.assertEqual(captured["extensions"]["sni_hostname"],"id.example.net")
        self.assertFalse(captured["follow_redirects"])
        self.assertFalse(captured["trust_env"])


if __name__ == "__main__":
    unittest.main()
