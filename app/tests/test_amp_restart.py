"""Actual abrupt process exits and restart; all LND transport is synthetic."""
import asyncio
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

import httpx
from fastapi import HTTPException

from test_amp_payments import amp, backend, config, amp_invoice, owner_request, frame, INFO, SET_A


async def worker(root, phase, recovery):
    backend.APP_DATA_DIR = root
    backend.DB_PATH = root / "bolt12pay.db"
    config.CONFIG_PATH = str(root / "config.json")
    backend.LND_REST_URL = "https://lnd.invalid"
    backend.init_db()
    config.save_config({"lightning_backend": {"active": "lnd-default"}})
    journal = amp.Journal(backend._db_conn)
    actual_client = httpx.AsyncClient
    req = owner_request()
    manifest = root / "intent.json"

    async def transport(request):
        assert request.url.path == "/v2/router/send"
        with (root / "handoffs").open("a") as out:
            out.write("send\n")
            out.flush()
            os.fsync(out.fileno())
        if recovery:
            raise AssertionError("Unexpected second native send")
        assert journal.get(aid)["state"] == "submitted"
        if phase == "handoff":
            os._exit(73)
        return httpx.Response(200, text="\n".join(json.dumps({"result": x}) for x in
            (frame(invoice, status="IN_FLIGHT"), frame(invoice))))

    with patch.object(backend, "require_pay_auth"), \
         patch.object(backend, "_lnd_getinfo", AsyncMock(return_value=INFO)), \
         patch.object(backend, "_read_macaroon_hex", return_value="abcd"), \
         patch.object(backend.httpx, "AsyncClient", side_effect=lambda **kw:
             actual_client(transport=httpx.MockTransport(transport), **kw)):
        if not recovery:
            invoice = amp_invoice()
            p = backend.PayBolt11Request(invoice=invoice, backend_id="lnd-default")
            prepared = json.loads((await backend.prepare_amp_payment(p, req)).body)
            p.amp_confirmation = prepared["amp_confirmation"]
            p.amp_previous_attempt = prepared["amp_previous_attempt"]
            aid = amp.attempt_id(p.amp_confirmation)
            manifest.write_text(p.model_dump_json())
            orig_begin, orig_mark, orig_observe = amp.Journal.begin, amp.Journal.mark_submitted, amp.Journal.observe

            def begin(self, *args, **kwargs):
                result = orig_begin(self, *args, **kwargs)
                if phase == "prepared":
                    os._exit(73)
                return result

            def mark(self, *args, **kwargs):
                result = orig_mark(self, *args, **kwargs)
                if phase == "submitted":
                    os._exit(73)
                return result

            def observe(self, key, data):
                if phase == "received" or (phase == "terminal_before" and data["status"] == "SUCCEEDED"):
                    os._exit(73)
                result = orig_observe(self, key, data)
                if phase == "known" or (phase == "terminal_after" and data["status"] == "SUCCEEDED"):
                    os._exit(73)
                return result

            with patch.object(amp.Journal, "begin", begin), patch.object(amp.Journal, "mark_submitted", mark), \
                 patch.object(amp.Journal, "observe", observe):
                await backend.pay_bolt11(p, req)
            raise AssertionError("Expected crash")

        p = backend.PayBolt11Request.model_validate_json(manifest.read_text())
        invoice, aid = p.invoice, amp.attempt_id(p.amp_confirmation)
        row = journal.get(aid)
        state = {"prepared": "prepared", "submitted": "submitted", "handoff": "submitted",
                 "received": "submitted", "known": "in_flight", "terminal_before": "in_flight",
                 "terminal_after": "settled"}[phase]
        assert row["state"] == state, row["state"]
        assert row["set_id"] == (SET_A if state in ("in_flight", "settled") else None)
        history, = backend.list_tx_history()
        assert history["payment_hash"] == (row["set_id"] or amp.PREFIX + aid)
        assert history["raw_json"]["amp_state"] == state
        key = history["payment_hash"]
        with patch.object(backend, "_track_lnd_payment", AsyncMock(return_value=(False, frame(invoice)))) as track:
            if state == "prepared":
                assert await backend._check_pending_amp_payment(key, INFO) == "lnd_reconcile_failed"
                track.assert_not_awaited()
                assert journal.get(aid)["state"] == "failed"
            elif state == "submitted":
                assert await backend._check_pending_amp_payment(key, INFO) == "amp_reconcile_unknown"
                track.assert_not_awaited()
                try:
                    await backend.prepare_amp_payment(p, req)
                except HTTPException as exc:
                    assert exc.detail["code"] == "amp_unresolved"
                else:
                    raise AssertionError("New attempt allowed while outcome unknown")
            elif state == "in_flight":
                assert await backend._check_pending_amp_payment(key, INFO) == "lnd_reconcile_settled"
                track.assert_awaited_once_with(SET_A)
            else:
                assert await backend._check_pending_amp_payment(key, INFO) == "lnd_reconcile_changed"
                track.assert_not_awaited()
        if state in ("in_flight", "settled"):
            result = json.loads((await backend.pay_bolt11(p, req)).raw_output)
            assert result["payment_result"]["payment_hash"] == SET_A
            assert len(backend.list_tx_history()) == 1
        else:
            try:
                await backend.pay_bolt11(p, req)
            except HTTPException as exc:
                assert exc.detail["code"] == ("amp_failed" if state == "prepared" else "amp_unresolved")
            else:
                raise AssertionError("Unexpected success")
        handoffs = root / "handoffs"
        assert (handoffs.read_text().splitlines() if handoffs.exists() else []) == (
            [] if phase in ("prepared", "submitted") else ["send"])


class AmpRestartTests(unittest.TestCase):
    def test_interruption_boundaries(self):
        for phase in ("prepared", "submitted", "handoff", "received", "known",
                      "terminal_before", "terminal_after"):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as tmp:
                command = [sys.executable, __file__, tmp, phase]
                env = {**os.environ, "APP_DATA_DIR": tmp, "APP_CONFIG_PATH": tmp+"/config.json",
                       "CONFIG_JSON_PATH": tmp+"/config.json", "PYTHONDONTWRITEBYTECODE": "1"}
                crashed = subprocess.run(command+["crash"], env=env, capture_output=True, timeout=30)
                self.assertEqual(crashed.returncode, 73, crashed.stderr.decode())
                restarted = subprocess.run(command+["recover"], env=env, capture_output=True, timeout=30)
                self.assertEqual(restarted.returncode, 0, restarted.stderr.decode())


if __name__ == "__main__":
    if len(sys.argv) == 4:
        asyncio.run(worker(Path(sys.argv[1]), sys.argv[2], sys.argv[3] == "recover"))
    else:
        unittest.main()
