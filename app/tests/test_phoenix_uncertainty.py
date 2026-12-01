"""Phoenixd response uncertainty. No live daemon, credentials or funds."""
import asyncio
import sqlite3
import unittest
from unittest.mock import AsyncMock, patch

import httpx
from fastapi import HTTPException

from backend import wallet
from backend.payment_outcomes import phoenix_onchain_rejected
from tests import test_wallet as fixtures, test_wallet_acceleration as bump_fixtures


class PhoenixUncertaintyTests(unittest.IsolatedAsyncioTestCase):
    setUp = fixtures.WalletTests.setUp
    respond = bump_fixtures.AccelerationTests.respond
    seed = bump_fixtures.AccelerationTests.seed
    request = fixtures.WalletTests.request
    phoenix = fixtures.WalletTests.phoenix
    bump_request = bump_fixtures.AccelerationTests.bump_request
    confirm_request = bump_fixtures.AccelerationTests.confirm_request

    async def quote(self, **changes):
        return await self.service.prepare(self.request(backend_id=fixtures.INSTANCE['id'], utxos=None, **changes))

    async def bump_quote(self, client):
        self.seed()
        txid = '34' * 32
        client.get_info.return_value['channels'] = [{'state': 'Normal', 'channelId': 'ab' * 32, 'fundingTxId': txid}]
        self.history = {'network': 'mainnet', 'items': [
            {'txid': txid, 'kind': 'splice_out', 'status': 'pending', 'fee_sat': 143}]}
        self.enterContext(patch.object(self.service, 'activity', AsyncMock(side_effect=lambda *a, **k: self.history)))
        return await self.service.accelerations.prepare(self.bump_request(
            backend_id=fixtures.INSTANCE['id'], txid=txid, budget_sat=None, outpoint=None))

    def test_only_exact_known_pre_submission_replies_are_definitive(self):
        self.assertFalse(phoenix_onchain_rejected('no channel available'))
        self.assertFalse(phoenix_onchain_rejected('no channel available', acceleration=True))
        self.assertTrue(phoenix_onchain_rejected('either the tx is already confirmed or has a higher feerate', acceleration=True))
        for value in ('already confirmed or higher feerate', 'error', 'Failure(unknown)', '', None,
                      {'error': 'no channel available'}, 'no channel available: proxy timeout'):
            self.assertFalse(phoenix_onchain_rejected(value, acceleration=True))

    async def test_unrecognized_success_is_unknown_and_blocks_send_and_fee_bump(self):
        client = await self.phoenix()
        client.send_to_address.return_value = 'unrecognized successful response'
        quote = await self.quote()
        result = await self.service.confirm(quote['token'], fixtures.INSTANCE['id'])
        self.assertEqual((result['status'], result['error']), ('unknown', 'wallet.uncertain_send'))
        with self.assertRaises(HTTPException):
            await self.quote(request_id='different-request-01')
        with self.assertRaises(HTTPException):
            await self.service.accelerations.prepare(wallet.AccelerationPrepareRequest(
                request_id='blocked-bump-00000001', fee_rate=5,
                backend_id=fixtures.INSTANCE['id'], txid='34' * 32, budget_sat=None, outpoint=None))
        await self.service.confirm(quote['token'], fixtures.INSTANCE['id'])
        client.send_to_address.assert_awaited_once()

    async def test_malformed_reply_types_are_unknown(self):
        client = await self.phoenix()
        for index, value in enumerate((None, {}, [], 123, '', 'not-a-txid', 'z' * 64)):
            with self.subTest(value=value):
                # Reset only the synthetic fixture between independent cases.
                with self.service.owner._db_conn() as db:
                    db.execute('DELETE FROM wallet_intents')
                client.send_to_address.return_value = value
                quote = await self.quote(request_id='malformed-fixture-' + str(index))
                result = await self.service.confirm(quote['token'], fixtures.INSTANCE['id'])
                self.assertEqual(result['status'], 'unknown')

    async def test_ambiguous_no_channel_reply_remains_unknown(self):
        client = await self.phoenix()
        client.send_to_address.return_value = 'no channel available'
        quote = await self.quote()
        result = await self.service.confirm(quote['token'], fixtures.INSTANCE['id'])
        self.assertEqual(result['status'], 'unknown')
        with self.assertRaises(HTTPException):
            await self.quote(request_id='different-request-01')
        client.send_to_address.assert_awaited_once()

    async def test_timeout_and_intermediary_http_errors_remain_unknown(self):
        client = await self.phoenix()
        request = httpx.Request('POST', 'https://phoenix.fixture/sendtoaddress')
        errors = [httpx.ReadTimeout('accepted, reply lost')] + [httpx.HTTPStatusError('intermediary',
            request=request, response=httpx.Response(status, request=request)) for status in (400, 401, 403, 429, 502)]
        for index, error in enumerate(errors):
            with self.subTest(error=type(error).__name__, status=getattr(error, 'response', None)):
                with self.service.owner._db_conn() as db:
                    db.execute('DELETE FROM wallet_intents')
                client.send_to_address.side_effect = error
                quote = await self.quote(request_id='http-error-fixture-' + str(index))
                self.assertEqual((await self.service.confirm(quote['token'], fixtures.INSTANCE['id']))['status'], 'unknown')

    async def test_restart_never_repeats_a_possibly_accepted_send(self):
        client = await self.phoenix()
        client.send_to_address.return_value = 'unknown response'
        quote = await self.quote()
        await self.service.confirm(quote['token'], fixtures.INSTANCE['id'])
        self.service = wallet.WalletService(self.service.owner)
        self.assertEqual((await self.service.confirm(quote['token'], fixtures.INSTANCE['id']))['status'], 'unknown')
        with self.assertRaises(HTTPException):
            await self.quote(request_id='different-request-01')
        client.send_to_address.assert_awaited_once()

    async def test_competing_confirmations_submit_only_once(self):
        client = await self.phoenix()
        quote = await self.quote()
        started, finish = asyncio.Event(), asyncio.Event()
        async def send(*args):
            started.set()
            await finish.wait()
            return 'unknown response'
        client.send_to_address.side_effect = send
        first = asyncio.create_task(self.service.confirm(quote['token'], fixtures.INSTANCE['id']))
        await started.wait()
        second = await self.service.confirm(quote['token'], fixtures.INSTANCE['id'])
        self.assertIn(second['status'], {'sending', 'unknown'})
        finish.set()
        self.assertEqual((await first)['status'], 'unknown')
        client.send_to_address.assert_awaited_once()

    async def test_cancellation_after_handoff_is_persisted_as_unknown(self):
        client = await self.phoenix()
        client.send_to_address.side_effect = asyncio.CancelledError()
        quote = await self.quote()
        with self.assertRaises(asyncio.CancelledError):
            await self.service.confirm(quote['token'], fixtures.INSTANCE['id'])
        self.assertEqual(self.service.read(quote['token'])['status'], 'unknown')

    async def test_unknown_phoenix_does_not_block_independent_lnd(self):
        client = await self.phoenix()
        client.send_to_address.return_value = 'unknown response'
        quote = await self.quote()
        await self.service.confirm(quote['token'], fixtures.INSTANCE['id'])
        self.cfg['lightning_backend']['active'] = 'lnd-default'
        lnd = await self.service.prepare(self.request(request_id='independent-lnd-0001'))
        self.assertEqual(lnd['status'], 'prepared')

    async def test_unknown_fee_reply_is_persistent_and_blocks_both_operations(self):
        client = await self.phoenix()
        quote = await self.bump_quote(client)
        client.bump_fee.return_value = 'unrecognized fee response'
        result = await self.service.accelerations.confirm(self.confirm_request(quote, accept_unknown_fee=True))
        self.assertEqual((result['status'], result['error']), ('unknown', 'wallet.bump_uncertain'))
        await self.service.accelerations.confirm(self.confirm_request(quote, accept_unknown_fee=True))
        with self.assertRaises(HTTPException):
            await self.quote()
        with self.assertRaises(HTTPException):
            await self.service.accelerations.prepare(self.bump_request(
                backend_id=fixtures.INSTANCE['id'], txid='34' * 32, request_id='different-request-01'))
        client.bump_fee.assert_awaited_once()
        restarted = wallet.WalletService(self.service.owner)
        with self.assertRaises(HTTPException):
            restarted.accelerations.assert_certain(fixtures.INSTANCE['id'])

    async def test_parent_confirmation_cannot_resolve_unknown_phoenix_fee_bump(self):
        client = await self.phoenix()
        quote = await self.bump_quote(client)
        client.bump_fee.return_value = 'unknown'
        await self.service.accelerations.confirm(self.confirm_request(quote, accept_unknown_fee=True))
        self.history['items'][0]['status'] = 'confirmed'
        self.assertEqual((await self.service.accelerations.status(fixtures.INSTANCE['id'], quote['token']))['status'], 'unknown')
        ctx = await self.service.context(fixtures.INSTANCE['id'])
        self.service.accelerations.annotate(ctx, self.history['items'])
        self.assertEqual(self.service.accelerations.read(quote['token'])['status'], 'unknown')

    async def test_fee_timeout_http_error_and_cancellation_remain_unknown(self):
        client = await self.phoenix()
        quote = await self.bump_quote(client)
        request = httpx.Request('POST', 'https://phoenix.fixture/bumpfee')
        for error in (httpx.ReadTimeout('lost'), httpx.HTTPStatusError('intermediary', request=request,
                         response=httpx.Response(400, request=request)), asyncio.CancelledError()):
            with self.subTest(error=type(error).__name__):
                # Restore the independent synthetic quote, not an administrative API.
                self.service.accelerations.update(quote['token'], status='prepared')
                client.bump_fee.side_effect = error
                if isinstance(error, asyncio.CancelledError):
                    with self.assertRaises(asyncio.CancelledError):
                        await self.service.accelerations.confirm(self.confirm_request(quote, accept_unknown_fee=True))
                else:
                    await self.service.accelerations.confirm(self.confirm_request(quote, accept_unknown_fee=True))
                self.assertEqual(self.service.accelerations.read(quote['token'])['status'], 'unknown')

    async def test_exact_known_fee_rejection_is_failed(self):
        client = await self.phoenix()
        quote = await self.bump_quote(client)
        client.bump_fee.return_value = 'either the tx is already confirmed or has a higher feerate'
        result = await self.service.accelerations.confirm(self.confirm_request(quote, accept_unknown_fee=True))
        self.assertEqual(result['status'], 'failed')
