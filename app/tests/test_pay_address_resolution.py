import unittest
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException

import backend.app as app_module


class PayAddressResolutionTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        # Resolver/CLI calls are mocks here; avoid a real executor thread just
        # to invoke them (also works in restricted test environments).
        async def inline_to_thread(function, *args):
            return function(*args)
        patcher = patch.object(app_module.asyncio, "to_thread", new=inline_to_thread)
        patcher.start()
        self.addCleanup(patcher.stop)

    async def test_reports_both_bolt12_and_lnurl(self):
        lnurl_metadata = {
            "callback": "https://example.com/lnurl/callback",
            "minSendable": 1_000,
            "maxSendable": 2_000_000,
            "commentAllowed": 120,
            "metadata": '[["text/plain","Phoenix address"]]',
        }

        with (
            patch.object(
                app_module,
                "_resolve_payment_bip353_address",
                return_value="lno1testoffer",
            ),
            patch.object(
                app_module,
                "_fetch_lnurl_metadata_from_url",
                new=AsyncMock(return_value=lnurl_metadata),
            ),
        ):
            result = await app_module._resolve_pay_address_methods(
                "alice@example.com"
            )

        self.assertEqual(result["available_methods"], ["bolt12", "lnurl"])
        self.assertEqual(result["bolt12"]["resolved_offer"], "lno1testoffer")
        self.assertEqual(result["lnurl"]["min_sat"], 1)
        self.assertEqual(result["lnurl"]["max_sat"], 2_000)
        self.assertEqual(result["lnurl"]["description"], "Phoenix address")

    async def test_reports_lnurl_when_bip353_is_missing(self):
        with (
            patch.object(
                app_module,
                "_resolve_payment_bip353_address",
                side_effect=HTTPException(status_code=404, detail="no record"),
            ),
            patch.object(
                app_module,
                "_fetch_lnurl_metadata_from_url",
                new=AsyncMock(
                    return_value={
                        "callback": "https://example.com/lnurl/callback",
                    }
                ),
            ),
        ):
            result = await app_module._resolve_pay_address_methods(
                "alice@example.com"
            )

        self.assertEqual(result["available_methods"], ["lnurl"])
        self.assertFalse(result["bolt12"]["available"])
        self.assertEqual(result["bolt12"]["error"], "no record")

    async def test_rejects_lnurl_metadata_without_callback(self):
        with (
            patch.object(
                app_module,
                "_resolve_payment_bip353_address",
                return_value="lno1testoffer",
            ),
            patch.object(
                app_module,
                "_fetch_lnurl_metadata_from_url",
                new=AsyncMock(return_value={"minSendable": 1_000}),
            ),
        ):
            result = await app_module._resolve_pay_address_methods(
                "alice@example.com"
            )

        self.assertEqual(result["available_methods"], ["bolt12"])
        self.assertFalse(result["lnurl"]["available"])
        self.assertIn("missing callback", result["lnurl"]["error"])

    async def test_dnssec_failure_never_hands_off_to_either_backend_or_auto_lnurl(self):
        for instance in (None, {"id": "phoenixd-test"}):
            for reason in ("bogus", "insecure_unclassified", "unavailable"):
                with (
                    self.subTest(instance=instance, reason=reason),
                    patch.object(app_module, "require_pay_auth"),
                    patch.object(app_module, "_require_csrf"),
                    patch.object(app_module, "ALLOW_PAY_OFFER", True),
                    patch.object(app_module.lightning_backends, "selected", return_value=instance),
                    patch.object(app_module.bip353_dnssec, "resolve", side_effect=app_module.bip353_dnssec.ResolutionError(reason, reason)),
                    patch.object(app_module, "_submit_lnd_offer", AsyncMock()) as lnd,
                    patch.object(app_module, "_phoenix_backend") as phoenix,
                    patch.object(app_module, "_pay_address_via_lnurl", AsyncMock()) as lnurl,
                    patch.object(app_module, "_resolve_lnurl_invoice", AsyncMock()) as invoice,
                ):
                    for mode in ("auto", "bolt12"):
                        with self.assertRaises(HTTPException):
                            await app_module.pay_address(app_module.PayAddressRequest(target="alice@example.com", amount_sat=21, payment_method=mode), object())
                    with self.assertRaises(HTTPException):
                        await app_module.pay_offer(app_module.PayOfferRequest(offer="alice@example.com", amount_sat=21), object())
                    lnd.assert_not_awaited()
                    phoenix.assert_not_called()
                    lnurl.assert_not_awaited()
                    invoice.assert_not_awaited()

    async def test_preview_requires_explicit_lnurl_on_validation_failure(self):
        for reason in ("bogus", "insecure_unclassified", "unavailable"):
            with (
                self.subTest(reason=reason),
                patch.object(app_module.bip353_dnssec, "resolve", side_effect=app_module.bip353_dnssec.ResolutionError(reason, reason)),
                patch.object(app_module, "_fetch_lnurl_metadata_from_url", AsyncMock(return_value={"callback": "https://example.com/callback"})),
            ):
                result = await app_module._resolve_pay_address_methods("alice@example.com")
                self.assertEqual(result["available_methods"], ["lnurl"])
                self.assertTrue(result["bolt12"]["requires_explicit_lnurl"])
                self.assertEqual(result["bolt12"]["error_code"], "bip353_" + reason)
                self.assertFalse(result["bolt12"]["available"])
                self.assertEqual(result["bolt12"]["resolved_offer"], "")

    async def test_unsigned_preview_requires_policy_and_payment_context(self):
        from backend.bip353_dnssec import PaymentCandidate, UnsignedConfirmations
        target = "alice@example.com"
        request = SimpleNamespace(cookies={app_module.PAY_UI_COOKIE_NAME: "test-session"})
        cfg = {"allow_unsigned_bip353": True}
        with (patch.object(app_module, "require_pay_auth"),
              patch.object(app_module, "_require_csrf") as csrf,
              patch.object(app_module, "load_config", return_value=cfg),
              patch.object(app_module, "_unsigned_confirmations", UnsignedConfirmations()),
              patch.object(app_module, "_resolve_compatible_bip353_candidate", return_value=PaymentCandidate("lno1qqqq", "unsigned_delegation")) as candidate,
              patch.object(app_module, "_resolve_payment_bip353_address", side_effect=HTTPException(422, "strict")) as strict,
              patch.object(app_module, "_fetch_lnurl_metadata_from_url", AsyncMock(side_effect=HTTPException(404, "no LNURL")))):
            preview = await app_module.resolve_pay_address(app_module.ResolvePayAddressRequest(target=target), request)
            self.assertIn("no-store", preview.headers["cache-control"])
            data = json.loads(preview.body)["bolt12"]
            self.assertTrue(data["requires_unsigned_confirmation"])
            self.assertNotIn("unsigned_confirmation", data)
            payload = app_module.ResolvePayAddressRequest(target=target, amount_sat=21, backend_id="lnd-default")
            preview = await app_module.resolve_pay_address(payload, request)
            self.assertEqual(len(json.loads(preview.body)["bolt12"]["unsigned_confirmation"]), 43)
            csrf.assert_called_once_with(request)
            cfg["allow_unsigned_bip353"] = False
            preview = await app_module.resolve_pay_address(payload, request)
            self.assertFalse(json.loads(preview.body)["bolt12"]["available"])
            strict.assert_called_once_with(target)
            self.assertEqual(candidate.call_count, 2)
            for value in (None, False, 1, "true", "false"):
                self.assertFalse(app_module._allow_unsigned_bip353({"allow_unsigned_bip353": value}))

    async def test_unsigned_confirmation_cannot_change_target_amount_wallet_or_offer_or_replay(self):
        from backend.bip353_dnssec import PaymentCandidate, UnsignedConfirmations
        target, offer = "alice@example.com", "lno1qqqq"
        request = SimpleNamespace(cookies={app_module.PAY_UI_COOKIE_NAME: "test-session"})
        other_request = SimpleNamespace(cookies={app_module.PAY_UI_COOKIE_NAME: "other-session"})
        for backend_id, instance in (("lnd-default", None), ("phoenixd-test", {"id":"phoenixd-test"})):
            cfg = {"allow_unsigned_bip353": True, "lightning_backend": {"active":backend_id, "phoenixd":instance}}
            store = UnsignedConfirmations()
            payload = app_module.PayAddressRequest(target=target, amount_sat=21, backend_id=backend_id,
                                                    payment_method="bolt12", payer_note="note")
            def fresh_token():
                return payload.model_copy(update={"unsigned_confirmation": store.issue(
                    app_module._unsigned_binding(request, payload, cfg), offer)})
            with (self.subTest(backend=backend_id), patch.object(app_module, "require_pay_auth"),
                  patch.object(app_module, "_require_csrf"), patch.object(app_module, "load_config", return_value=cfg),
                  patch.object(app_module.lightning_backends, "selected", return_value=instance),
                  patch.object(app_module, "_unsigned_confirmations", store),
                  patch.object(app_module, "_resolve_compatible_bip353_candidate", return_value=PaymentCandidate(offer, "unsigned_delegation")) as candidate,
                  patch.object(app_module, "_resolve_payment_bip353_address", side_effect=HTTPException(422, "strict")),
                  patch.object(app_module, "_submit_lnd_offer", AsyncMock(return_value="paid")) as lnd,
                  patch.object(app_module, "_phoenix_backend") as phoenix,
                  patch.object(app_module, "_pay_address_via_lnurl", AsyncMock()) as lnurl,
                  patch.object(app_module, "_resolve_lnurl_invoice", AsyncMock()) as invoice):
                phoenix.return_value.pay_offer = AsyncMock(return_value={"payment_hash":"test"})
                with self.assertRaises(HTTPException):
                    await app_module.pay_address(payload, request)
                confirmed = fresh_token()
                for field, value in (("target", "bob@example.com"), ("amount_sat", 22),
                                     ("backend_id", "other-wallet"), ("payer_note", "changed"),
                                     ("payment_method", "auto"), ("payment_method", "lnurl")):
                    with self.assertRaises(HTTPException):
                        await app_module.pay_address(confirmed.model_copy(update={field:value}), request)
                with self.assertRaises(HTTPException):
                    await app_module.pay_address(confirmed, other_request)
                owner = instance if instance else cfg["lightning_backend"].setdefault("lnd", {})
                owner["revision"] = "changed"
                with self.assertRaises(HTTPException):
                    await app_module.pay_address(confirmed, request)
                owner.pop("revision")
                cfg["allow_unsigned_bip353"] = False
                with self.assertRaises(HTTPException):
                    await app_module.pay_address(confirmed, request)
                cfg["allow_unsigned_bip353"] = True
                candidate.return_value = PaymentCandidate("lno1zzzz", "unsigned_delegation")
                with self.assertRaises(HTTPException):
                    await app_module.pay_address(confirmed, request)
                candidate.return_value = PaymentCandidate(offer, "unsigned_delegation")
                with self.assertRaises(HTTPException):
                    await app_module.pay_address(confirmed, request)  # consumed on mismatch
                for status in ("bogus", "unavailable", "insecure_unclassified"):
                    candidate.side_effect = HTTPException(422, status)
                    with self.assertRaises(HTTPException):
                        await app_module.pay_address(fresh_token(), request)
                candidate.side_effect = None
                lnd.assert_not_awaited()
                phoenix.assert_not_called()
                invoice.assert_not_awaited()
                lnurl.assert_not_awaited()
                confirmed = fresh_token()
                result = await app_module.pay_address(confirmed, request)
                self.assertEqual(result.resolved_offer, offer)
                with self.assertRaises(HTTPException):
                    await app_module.pay_address(confirmed, request)
                if instance:
                    phoenix.return_value.pay_offer.assert_awaited_once_with(offer, 21, "note", target)
                    lnd.assert_not_awaited()
                else:
                    lnd.assert_awaited_once_with(offer, 21, "note", target)
                    phoenix.assert_not_called()

    async def test_forced_lnurl_skips_bolt12_resolution(self):
        expected = app_module.PayOfferResponse(
            resolved_offer="alice@example.com",
            raw_output='{"mode":"lnurl"}',
        )
        payload = app_module.PayAddressRequest(
            target="alice@example.com",
            amount_sat=21,
            payment_method="lnurl",
        )

        with (
            patch.object(app_module, "require_pay_auth"),
            patch.object(app_module, "_require_csrf"),
            patch.object(
                app_module,
                "_pay_address_via_lnurl",
                new=AsyncMock(return_value=expected),
            ) as pay_lnurl,
            patch.object(app_module, "_normalize_offer_or_hrn") as resolve_bolt12,
        ):
            result = await app_module.pay_address(payload, object())

        self.assertEqual(result, expected)
        pay_lnurl.assert_awaited_once_with(payload)
        resolve_bolt12.assert_not_called()

    async def test_forced_bolt12_never_falls_back_to_lnurl(self):
        payload = app_module.PayAddressRequest(
            target="alice@example.com",
            amount_sat=21,
            payment_method="bolt12",
        )

        with (
            patch.object(app_module, "require_pay_auth"),
            patch.object(app_module, "_require_csrf"),
            patch.object(
                app_module,
                "_normalize_offer_or_hrn",
                side_effect=HTTPException(status_code=404, detail="no record"),
            ),
            patch.object(
                app_module,
                "_pay_address_via_lnurl",
                new=AsyncMock(),
            ) as pay_lnurl,
        ):
            with self.assertRaises(HTTPException) as raised:
                await app_module.pay_address(payload, object())

        self.assertEqual(raised.exception.status_code, 404)
        pay_lnurl.assert_not_awaited()

    async def test_legacy_auto_mode_keeps_lnurl_fallback(self):
        expected = app_module.PayOfferResponse(
            resolved_offer="alice@example.com",
            raw_output='{"mode":"lnurl"}',
        )
        payload = app_module.PayAddressRequest(
            target="alice@example.com",
            amount_sat=21,
        )

        with (
            patch.object(app_module, "require_pay_auth"),
            patch.object(app_module, "_require_csrf"),
            patch.object(
                app_module,
                "_normalize_offer_or_hrn",
                side_effect=HTTPException(status_code=404, detail="no record"),
            ),
            patch.object(
                app_module,
                "_pay_address_via_lnurl",
                new=AsyncMock(return_value=expected),
            ) as pay_lnurl,
        ):
            result = await app_module.pay_address(payload, object())

        self.assertEqual(result, expected)
        pay_lnurl.assert_awaited_once_with(payload)


if __name__ == "__main__":
    unittest.main()
