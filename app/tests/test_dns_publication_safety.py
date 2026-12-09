"""Cloudflare publication must never blindly replace another TXT record."""
import asyncio
import copy
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx
from fastapi import HTTPException
from backend import app as owner, lightning_backends

CF = {"enabled": True, "zone_id": "zone", "zone_name": "example.com", "api_token": "fixture"}
NAME = "tip.user._bitcoin-payment.wallet.example.com"
OLD = "lno1old"
NEW = "lno1new"


def record(offer=OLD, **changes):
    return {"id": "record", "type": "TXT", "name": NAME,
            "content": owner.build_bip353_txt_value(offer), "ttl": 1, **changes}


class PublicationWriterTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.lookup = self.enterContext(patch.object(owner, "_cloudflare_lookup_txt_records", AsyncMock()))
        self.calls = []
        self.response = {"success": True, "result": record(NEW)}
        client = httpx.AsyncClient
        def respond(request):
            self.calls.append((request.method, request.url.path))
            return httpx.Response(200, json=self.response)
        self.enterContext(patch.object(owner.httpx, "AsyncClient", side_effect=lambda **kw:
                                       client(transport=httpx.MockTransport(respond), **kw)))

    async def publish(self, records=None, **changes):
        kwargs = dict(name=NAME, content=owner.build_bip353_txt_value(NEW), cloudflare_config=CF)
        if records is not None:
            kwargs["existing_records"] = records
        kwargs.update(changes)
        return await owner._cloudflare_upsert_txt_record(**kwargs)

    async def test_unqualified_conflict_is_never_overwritten(self):
        self.lookup.return_value = [record()]
        with self.assertRaises(HTTPException) as error:
            await self.publish()
        self.assertEqual(error.exception.status_code, 409)
        self.assertEqual(self.calls, [])

    async def test_exact_retry_is_read_only(self):
        self.lookup.return_value = [record(NEW)]
        self.assertEqual(await self.publish(), record(NEW))
        self.assertEqual(self.calls, [])

    async def test_empty_name_is_created(self):
        self.lookup.return_value = []
        await self.publish([])
        self.assertEqual(self.calls, [("POST", "/client/v4/zones/zone/dns_records")])

    async def test_reviewed_record_is_replaced(self):
        self.lookup.return_value = [record()]
        await self.publish([record()])
        self.assertEqual(self.calls, [("PUT", "/client/v4/zones/zone/dns_records/record")])

    async def test_record_appearing_after_empty_snapshot_is_retained(self):
        self.lookup.return_value = [record()]
        with self.assertRaises(HTTPException):
            await self.publish([])
        self.assertEqual(self.calls, [])

    async def test_changed_or_removed_record_requires_new_review(self):
        for current in ([], [record("lno1external")], [record(id="other")], [record(ttl=300)]):
            self.lookup.return_value = current
            with self.subTest(current=current), self.assertRaises(HTTPException):
                await self.publish([record()])
        self.assertEqual(self.calls, [])

    async def test_multiple_foreign_or_invalid_records_are_not_replaced(self):
        for records in (
            [record(), record(id="second")],
            [record(content="verification=foreign")],
            [record(content="bitcoin:?lno=lno1old&lightning=extra")],
            [record(type="A")], [record(name="elsewhere.example.com")],
            [record(id="../other")],
        ):
            self.lookup.return_value = records
            with self.subTest(records=records), self.assertRaises(HTTPException):
                await self.publish(records)
        self.assertEqual(self.calls, [])

    async def test_outside_zone_never_reaches_provider(self):
        with self.assertRaises(HTTPException):
            await self.publish(name="tip.user._bitcoin-payment.other.example.org")
        self.lookup.assert_not_awaited()
        self.assertEqual(self.calls, [])

    async def test_provider_error_does_not_expose_raw_response(self):
        self.lookup.return_value = []
        self.response = {"success": False, "errors": ["synthetic-sensitive-marker"]}
        with self.assertRaises(HTTPException) as error:
            await self.publish([])
        self.assertEqual(error.exception.status_code, 502)
        self.assertNotIn("synthetic-sensitive-marker", str(error.exception.detail))


class AliasRefreshSafetyTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.cfg = {"dns_mode": "cloudflare", "cloudflare": copy.deepcopy(CF),
                    "aliases": {"tip": {"published": True, "last_offer": OLD,
                                        "dns_name": NAME, "dns_zone_id": CF["zone_id"],
                                        "dns_content": owner.build_bip353_txt_value(OLD),
                                        "backend_id": "lnd-default", "description": "Tip"}}}
        def save(value, *, expected_config):
            self.assertEqual(expected_config, self.cfg)
            self.cfg = copy.deepcopy(value)
        for key, value in {
            "load_config": lambda: copy.deepcopy(self.cfg),
            "save_config": save,
            "require_pay_auth": lambda _: None,
            "_require_csrf": lambda _: None,
            "_assert_no_pending_privacy_cleanup": lambda: None,
            "_assert_bip353_name_available": lambda *_: None,
            "_alias_dns_name": lambda _: NAME,
            "list_all_history_bip353": lambda: [],
            "PUBLIC_BIP353_ADDRESS": "",
            "_build_alias_response": lambda name, alias: alias,
        }.items():
            self.enterContext(patch.object(owner, key, value))
        self.enterContext(patch.object(lightning_backends, "CONFIG_LOCK", asyncio.Lock()))
        self.lookup = self.enterContext(patch.object(owner, "_lookup_receiving_txt", AsyncMock(return_value=[record()])))
        self.upsert = self.enterContext(patch.object(owner, "_cloudflare_upsert_txt_record", AsyncMock()))
        self.create = self.enterContext(patch.object(owner, "_create_bound_offer",
                                                      AsyncMock(return_value=SimpleNamespace(offer=NEW))))

    async def refresh(self):
        return await owner.refresh_alias_offer("tip", None)

    async def test_owned_record_can_be_refreshed_and_zone_retained(self):
        await self.refresh()
        self.upsert.assert_awaited_once_with(name=NAME, content=owner.build_bip353_txt_value(NEW),
                                            cloudflare_config=CF, existing_records=[record()])
        self.assertEqual(self.cfg["aliases"]["tip"]["last_offer"], NEW)
        self.assertEqual(self.cfg["aliases"]["tip"]["dns_zone_id"], CF["zone_id"])

    async def test_external_replacement_is_rejected_before_offer_creation(self):
        self.lookup.return_value = [record("lno1external")]
        with self.assertRaises(HTTPException):
            await self.refresh()
        self.create.assert_not_awaited()
        self.upsert.assert_not_awaited()
        self.assertEqual(self.cfg["aliases"]["tip"]["last_offer"], OLD)

    async def test_legacy_record_requires_existing_repair_flow(self):
        del self.cfg["aliases"]["tip"]["dns_zone_id"]
        with self.assertRaises(HTTPException):
            await self.refresh()
        self.create.assert_not_awaited()
        self.upsert.assert_not_awaited()

    async def test_known_other_zone_cannot_be_refreshed_even_if_name_empty(self):
        self.cfg["aliases"]["tip"]["dns_zone_id"] = "previous-zone"
        self.lookup.return_value = []
        with self.assertRaises(HTTPException):
            await self.refresh()
        self.create.assert_not_awaited()
        self.upsert.assert_not_awaited()

    async def test_dns_change_during_offer_creation_is_rejected(self):
        self.lookup.side_effect = [[record()], [record("lno1external")]]
        with self.assertRaises(HTTPException):
            await self.refresh()
        self.upsert.assert_not_awaited()
        self.assertEqual(self.cfg["aliases"]["tip"]["last_offer"], OLD)

    async def test_disabled_dns_does_not_discard_recorded_publication(self):
        self.cfg["dns_mode"] = "manual"
        with self.assertRaises(HTTPException):
            await self.refresh()
        self.create.assert_not_awaited()
        self.upsert.assert_not_awaited()
