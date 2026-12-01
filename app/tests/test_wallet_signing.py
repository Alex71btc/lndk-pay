"""Node identity signatures are explicit, wallet-bound and never payments."""
import base64
import json
import unittest
from unittest.mock import patch

import httpx
from fastapi import HTTPException

import backend.app as app_module
from backend import wallet
from tests import test_wallet as fixtures


class SigningTests(unittest.IsolatedAsyncioTestCase):
    setUp=fixtures.WalletTests.setUp
    phoenix=fixtures.WalletTests.phoenix

    def respond(self,request):
        if request.url.path=='/v1/signmessage':
            self.calls.append((request.method,request.url.path,json.loads(request.content)))
            return httpx.Response(getattr(self,'sign_status',200),json={'signature':getattr(self,'signature','y'*104)})
        return fixtures.WalletTests.respond(self,request)

    async def test_exact_unicode_whitespace_and_node_identity(self):
        message='  TunnelSats challenge ä\nDo not trim.  '
        result=await self.service.sign_message('lnd-default',message)
        self.assertEqual((result['message'],result['node_id'],result['signature']),(message,fixtures.NODE,'y'*104))
        sent=[call for call in self.calls if call[1]=='/v1/signmessage']
        self.assertEqual(sent,[('POST','/v1/signmessage',{'msg':base64.b64encode(message.encode()).decode(),'single_hash':False})])
        self.assertFalse(any(call[1] in {'/v2/wallet/tx','/v1/channels/transactions'} for call in self.calls))

    async def test_message_size_permission_and_malformed_signature(self):
        for message in ('','ä'*9000):
            with self.assertRaises(HTTPException):await self.service.sign_message('lnd-default',message)
        self.sign_status=403
        with self.assertRaises(HTTPException) as error:await self.service.sign_message('lnd-default','challenge')
        self.assertEqual(error.exception.detail['code'],'wallet.sign_permission')
        self.sign_status=200;self.signature='<unsafe>'
        with self.assertRaises(HTTPException):await self.service.sign_message('lnd-default','challenge')

    async def test_phoenix_selection_does_not_silently_sign_with_lnd(self):
        await self.phoenix()
        with self.assertRaises(HTTPException):await self.service.sign_message(fixtures.INSTANCE['id'],'challenge')
        self.assertFalse(any(call[1]=='/v1/signmessage' for call in self.calls))

    async def test_api_requires_auth_csrf_and_rejects_backend_overrides(self):
        client=self.original_factory(transport=httpx.ASGITransport(app=app_module.app),base_url='http://testserver');self.addAsyncCleanup(client.aclose)
        payload={'backend_id':'lnd-default','message':'challenge'}
        with patch.object(app_module,'_is_pay_ui_configured',return_value=True),patch.object(app_module,'_is_pay_session_valid',return_value=False):
            self.assertEqual((await client.post('/api/wallet/sign-message',json=payload)).status_code,401)
        with patch.object(app_module,'require_pay_auth'):
            self.assertEqual((await client.post('/api/wallet/sign-message',json=payload)).status_code,403)
            client.cookies.set('csrf_token','fixture');headers={'X-CSRF-Token':'fixture'}
            result=await client.post('/api/wallet/sign-message',json=payload,headers=headers)
            self.assertEqual(result.status_code,200,result.text)
            self.assertTrue(result.headers['cache-control'].startswith('no-store'))
            self.assertEqual((await client.post('/api/wallet/sign-message',json={**payload,'single_hash':True},headers=headers)).status_code,422)
