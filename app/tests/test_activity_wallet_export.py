import asyncio
import csv
import io
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

import backend.app as app_module


class CombinedActivityCacheTests(unittest.IsolatedAsyncioTestCase):
    async def test_slow_phoenixd_does_not_block_lightning_history_or_duplicate_work(self):
        blocker = asyncio.Event()

        async def slow_activity(*_args, **_kwargs):
            await blocker.wait()

        service = SimpleNamespace(
            combined_activity_cache={},
            activity=AsyncMock(side_effect=slow_activity),
        )
        payment = {
            "backend_id": "lnd-default",
            "direction": "incoming",
            "payment_hash": "known-lightning-payment",
            "created_at": "1767225600",
        }
        instance = {"id": "phoenixd-test", "revision": "one"}

        with (
            patch.object(app_module.app.state, "wallet_service", service),
            patch.object(app_module, "_read_tx_history", return_value=[payment]),
            patch.object(app_module, "load_config", return_value={}),
            patch.object(
                app_module.lightning_backends,
                "connected_phoenixd",
                return_value=instance,
            ),
            patch.object(app_module, "_COMBINED_ACTIVITY_FAST_WAIT", 0.01),
        ):
            first = await asyncio.wait_for(
                app_module._combined_activity_items(), timeout=0.2,
            )
            second = await asyncio.wait_for(
                app_module._combined_activity_items(), timeout=0.2,
            )

        self.assertEqual(first[0], [payment])
        self.assertTrue(first[1])
        self.assertTrue(first[2])
        self.assertEqual(second[0], [payment])
        self.assertEqual(service.activity.await_count, 1)

        task = next(iter(service.combined_activity_cache.values()))["task"]
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task


class ActivityWalletExportTests(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.object(app_module, "DB_PATH", Path(temp) / "activity.db"))
        self.enterContext(patch.object(app_module, "APP_DATA_DIR", Path(temp)))
        app_module.init_db()
        app_module.app.state.wallet_service.combined_activity_cache.clear()
        self.client = TestClient(app_module.app)
        self.addCleanup(self.client.close)

    def save(self, payment_hash, backend_id, direction="outgoing", **fields):
        app_module.save_tx_history_item({
            "payment_hash": payment_hash,
            "backend_id": backend_id,
            "direction": direction,
            "type": "payment",
            "method": "bolt11",
            "amount_sat": 21,
            "fee_sat": 1,
            "status": "settled",
            "created_at": "1767225600",
            **fields,
        })

    def test_filter_search_and_pagination(self):
        self.save("shared", "lnd-default", memo="match")
        self.save("shared", "phoenixd-a", "incoming", memo="match")
        self.save("second", "phoenixd-b", memo="match", created_at="1767225601")
        self.save("unrelated", "phoenixd-b", memo="other", created_at="1767225602")

        with patch.object(app_module, "require_pay_auth"):
            first = self.client.get("/api/tx-history?wallet=phoenixd&q=match&limit=1").json()
            second = self.client.get("/api/tx-history?wallet=phoenixd&q=match&limit=1&offset=1").json()
            lnd = self.client.get("/api/tx-history?wallet=lnd").json()

        self.assertEqual(first["items"][0]["backend_id"], "phoenixd-b")
        self.assertTrue(first["has_more"])
        self.assertEqual(second["items"][0]["backend_id"], "phoenixd-a")
        self.assertEqual([item["backend_id"] for item in lnd["items"]], ["lnd-default"])

    def test_export_includes_entire_history_both_legs_and_safe_text(self):
        self.save("shared", "lnd-default", memo="  =1+2")
        self.save("shared", "phoenixd-a", "incoming", payer_note="Danke, Alex\n👋", fee_sat=None)
        for number in range(201):
            self.save(f"earlier-{number}", "lnd-default", created_at="1767225599")

        with patch.object(app_module, "require_pay_auth") as require_auth:
            response = self.client.get("/api/tx-history/export.csv")
            window = self.client.get("/api/tx-history/export.csv?since=1767225600&before=1767225601")
            phoenix = self.client.get("/api/tx-history/export.csv?wallet=phoenixd")
            invalid = self.client.get("/api/tx-history/export.csv?since=1767225601&before=1767225600")

        # Checked once by the API middleware and once by the handler itself.
        self.assertEqual(require_auth.call_count, 8)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.headers["cache-control"].startswith("no-store"))
        self.assertIn("attachment", response.headers["content-disposition"])
        self.assertEqual(invalid.status_code, 422)

        def read(result):
            return list(csv.DictReader(io.StringIO(result.content.decode("utf-8-sig"), newline="")))

        self.assertEqual(len(read(response)), 203)
        rows = {row["direction"]: row for row in read(window)}
        self.assertEqual(set(rows), {"incoming", "outgoing"})
        self.assertEqual(rows["outgoing"]["payment_hash"], rows["incoming"]["payment_hash"])
        self.assertEqual(rows["outgoing"]["memo"], "'  =1+2")
        self.assertEqual(rows["incoming"]["payer_note"], "Danke, Alex\n👋")
        self.assertEqual(rows["incoming"]["fee_sat"], "")
        self.assertEqual(rows["incoming"]["created_at_utc"], "2026-01-01T00:00:00+00:00")
        self.assertEqual([row["wallet"] for row in read(phoenix)], ["Phoenixd"])

    def test_bolt12_export_keeps_real_hash_and_matching_incoming_row(self):
        self.save("bolt12-outgoing-test", "lnd-default", method="bolt12", fee_sat=None)
        self.save("shared", "lnd-default", fee_sat=4)
        self.save("shared", "lnd-default", "incoming", type="invoice", fee_sat=None)

        with patch.object(app_module, "require_pay_auth"):
            response = self.client.get("/api/tx-history/export.csv?wallet=lnd")

        rows = list(csv.DictReader(io.StringIO(response.content.decode("utf-8-sig"))))
        self.assertEqual({row["direction"] for row in rows}, {"incoming", "outgoing"})
        outgoing = next(row for row in rows if row["direction"] == "outgoing")
        self.assertEqual(outgoing["payment_hash"], "shared")
        self.assertEqual(outgoing["method"], "bolt12")
        self.assertEqual(outgoing["fee_sat"], "4")


    def test_combined_splice_pagination_and_export(self):
        backend = "phoenixd-test"

        self.save("normal-lnd", "lnd-default",
                  created_at="1767225700")
        self.save("normal-phoenix", backend,
                  created_at="1767225650")

        transfers = [
            {
                "txid": f"{number + 1:064x}",
                "kind": "splice_out" if number % 2 else "swapin_deposit",
                "amount_sat": 10000 + number,
                "fee_sat": 20,
                "timestamp": 1767225600 + number,
                "status": "confirmed",
                "splice": {"stage": "confirmed"},
                "outputs": [],
            }
            for number in range(125)
        ]

        result = {
            "backend_id": backend,
            "network": "mainnet",
            "items": transfers,
            "incoming_detail_available": False,
        }

        activity = AsyncMock(return_value=result)

        with (
            patch.object(app_module, "require_pay_auth"),
            patch.object(app_module, "load_config", return_value={}),
            patch.object(
                app_module.lightning_backends,
                "connected_phoenixd",
                return_value={"id": backend},
            ),
            patch.object(
                app_module.app.state.wallet_service,
                "activity", activity,
            ),
        ):
            pages = [
                self.client.get(
                    "/api/tx-history?include_transfers=true"
                    f"&limit=50&offset={offset}"
                ).json()
                for offset in (0, 50, 100)
            ]

            self.assertEqual(
                [len(page["items"]) for page in pages],
                [50, 50, 27],
            )

            self.assertEqual(
                [page["has_more"] for page in pages],
                [True, True, False],
            )

            self.assertEqual(
                [page["payment_offset"] for page in pages],
                [0, 1, 2],
            )
            self.assertEqual(
                [page["payment_count"] for page in pages],
                [1, 1, 0],
            )

            async def annotate(items, *_args, **_kwargs):
                return [
                    dict(item, fiat={"value": f"{item['backend_id']}-quote"})
                    for item in items
                ]

            with patch.object(app_module.app.state.wallet_service.rates,
                              "annotate", side_effect=annotate):
                for page, payment_hash in zip(pages[:2], ("normal-lnd", "normal-phoenix")):
                    fiat = self.client.get("/api/wallet/fiat-history", params={
                        "activity_order": True,
                        "currency": "eur",
                        "offset": page["payment_offset"],
                        "limit": page["payment_count"],
                    }).json()["items"]
                    payment = next(item for item in page["items"] if item["type"] != "transfer")
                    self.assertEqual(len(fiat), 1)
                    self.assertEqual(fiat[0]["payment_hash"], payment_hash)
                    self.assertEqual(fiat[0]["backend_id"], payment["backend_id"])
                    self.assertEqual(fiat[0]["direction"], payment["direction"])

            combined = [
                item for page in pages for item in page["items"]
            ]

            timestamps = [
                int(item["created_at"]) for item in combined
            ]

            self.assertEqual(
                timestamps, sorted(timestamps, reverse=True)
            )

            splice_rows = [
                item for item in combined
                if item["type"] == "transfer"
            ]

            self.assertEqual(len(splice_rows), 125)
            self.assertEqual(
                len({row["onchain_txid"] for row in splice_rows}),
                125,
            )
            self.assertTrue(all(
                row["payment_hash"] is None for row in splice_rows
            ))

            phoenix = self.client.get(
                "/api/tx-history?include_transfers=true"
                "&wallet=phoenixd&limit=200"
            ).json()

            self.assertEqual(len(phoenix["items"]), 126)

            calls_before = activity.await_count

            lnd = self.client.get(
                "/api/tx-history?include_transfers=true&wallet=lnd"
            ).json()

            self.assertEqual(len(lnd["items"]), 1)
            self.assertEqual(activity.await_count, calls_before)

            search = self.client.get(
                "/api/tx-history?include_transfers=true&q=10124"
            ).json()

            self.assertEqual(len(search["items"]), 1)
            self.assertEqual(
                search["items"][0]["amount_sat"], 10124
            )

            response = self.client.get(
                "/api/tx-history/export.csv?include_transfers=true"
            )

            rows = list(csv.DictReader(io.StringIO(
                response.content.decode("utf-8-sig")
            )))

            self.assertEqual(len(rows), 127)

            csv_transfers = [
                row for row in rows
                if row["entry_type"] == "transfer"
            ]

            self.assertEqual(len(csv_transfers), 125)
            self.assertEqual(
                {row["onchain_txid"] for row in csv_transfers},
                {row["onchain_txid"] for row in splice_rows},
            )
            self.assertTrue(all(
                row["payment_hash"] == "" for row in csv_transfers
            ))
            self.assertEqual(
                response.headers["X-Activity-Transfers-Partial"],
                "true",
            )

            activity.assert_awaited_with(backend, limit=None)
            self.assertEqual(
                activity.await_count, 1,
                "paging, search, and export reuse one complete splice snapshot",
            )

            revision = pages[0]["transfer_revision"]

            self.assertTrue(all(
                page["transfer_revision"] == revision
                for page in pages
            ))

            app_module.app.state.wallet_service.combined_activity_cache.clear()
            activity.side_effect = OSError("Simulated offline backend")

            offline = self.client.get(
                "/api/tx-history?include_transfers=true"
            ).json()

            self.assertTrue(offline["transfers_unavailable"])
            self.assertTrue(offline["transfers_partial"])
            self.assertEqual(len(offline["items"]), 2)
            self.assertNotEqual(offline["transfer_revision"], revision)
            calls_after_failure = activity.await_count
            offline_again = self.client.get(
                "/api/tx-history?include_transfers=true"
            ).json()
            self.assertTrue(offline_again["transfers_unavailable"])
            self.assertEqual(
                activity.await_count, calls_after_failure,
                "the five-second poll observes the Phoenixd failure backoff",
            )
            offline_export = self.client.get("/api/tx-history/export.csv?include_transfers=true")
            self.assertEqual(offline_export.headers["X-Activity-Transfers-Unavailable"], "true")
            self.assertEqual(offline_export.headers["X-Activity-Transfers-Partial"], "true")
            self.assertEqual(len(list(csv.DictReader(io.StringIO(
                offline_export.content.decode("utf-8-sig"),
            )))), 2)

            app_module.app.state.wallet_service.combined_activity_cache.clear()
            activity.side_effect = None

            recovered = self.client.get(
                "/api/tx-history?include_transfers=true"
            ).json()

            self.assertFalse(recovered["transfers_unavailable"])
            self.assertEqual(recovered["transfer_revision"], revision)
            self.assertEqual(len(recovered["items"]), 50)
            self.assertTrue(recovered["has_more"])

            transfers[0]["splice"]["stale"] = True
            app_module.app.state.wallet_service.combined_activity_cache.clear()
            changed = self.client.get(
                "/api/tx-history?include_transfers=true"
            ).json()
            self.assertNotEqual(
                changed["transfer_revision"], revision,
                "a splice that is no longer verified invalidates pagination",
            )
