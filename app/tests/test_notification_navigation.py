"""Companion links survive login and retain their event's wallet ownership."""
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs,urlsplit,quote

from starlette.requests import Request
import backend.app as app_module
from tests import test_wallet as fixtures


class NotificationNavigationTests(unittest.IsolatedAsyncioTestCase):
    setUp=fixtures.WalletTests.setUp
    respond=fixtures.WalletTests.respond
    phoenix=fixtures.WalletTests.phoenix

    async def test_event_and_filters_survive_auth_redirect(self):
        def request(target):
            parsed=urlsplit(target)
            return Request({'type':'http','method':'GET','scheme':'http','server':('testserver',80),
                'path':parsed.path,'query_string':parsed.query.encode(),'headers':[]})
        target='/pay?view=onchain&event='+'e'*64
        with patch.object(app_module,'_is_pay_ui_configured',return_value=True),patch.object(app_module,'_is_pay_session_valid',return_value=False):
            response=app_module.pay_page(request(target))
        self.assertEqual(response.status_code,307)
        query=parse_qs(urlsplit(response.headers['location']).query)
        self.assertEqual(query,{'next':[target]},'the nested ampersand belongs to next, not the login URL')
        with patch.object(app_module,'_is_pay_ui_configured',return_value=True),patch.object(app_module,'_is_pay_session_valid',return_value=True):
            result=app_module.pay_login_page(request(response.headers['location']))
            self.assertEqual(result.headers['location'],target)
            for bad in ['https://example.com/pay','//example.com/pay','/\\example.com/pay','https://[']:
                result=app_module.pay_login_page(request('/pay-login?next='+quote(bad,safe='')))
                self.assertEqual(result.headers['location'],'/pay')

    async def test_lnd_event_opens_while_phoenix_is_active(self):
        ctx=await self.service.context('lnd-default')
        self.service.notifications.observe(ctx,[],now=100)
        txid='ab'*32
        self.service.notifications.observe(ctx,[{'txid':txid,'kind':'onchain','direction':'outgoing',
            'amount_sat':10000,'recipient_amount_sat':9847,'fee_sat':153,'status':'pending','timestamp':101}],now=101)
        event=self.service.notifications.feed(0,lambda _:True)['items'][0]
        self.transactions=[{'tx_hash':txid,'amount':'-10000','total_fees':'153','num_confirmations':3,'time_stamp':'101'}]
        await self.phoenix()
        result=await self.service.notification_detail(event['id'])
        self.assertEqual(result['backend_id'],'lnd-default')
        self.assertEqual((result['items'][0]['txid'],result['items'][0]['status']),(txid,'confirmed'))
        self.assertEqual(self.cfg['lightning_backend']['active'],fixtures.INSTANCE['id'],'opening details does not change the spending wallet')
