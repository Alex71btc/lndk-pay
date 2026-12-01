import unittest
from unittest.mock import AsyncMock, patch

import httpx

from backend import wallet_fees


RATES = {'fastestFee': 5.2, 'halfHourFee': 3, 'hourFee': 1.2, 'economyFee': 0.4, 'minimumFee': 0.1}


class FeeTests(unittest.IsolatedAsyncioTestCase):
    def test_sources_preserve_network_proxy_and_http_and_remove_ui_locale(self):
        for network,path in [('mainnet',''),('testnet','testnet/'),('testnet4','testnet4/'),('signet','signet/')]:
            self.assertEqual(wallet_fees.fee_source(network),f'https://mempool.space/{path}api/v1/fees/recommended')
        self.assertEqual(wallet_fees.fee_source('mainnet','http://192.168.1.2:3006/de/'),
                         'http://192.168.1.2:3006/api/v1/fees/recommended')
        self.assertEqual(wallet_fees.fee_source('mainnet','https://node.local/mempool/de/'),
                         'https://node.local/mempool/api/v1/fees/recommended')
        self.assertEqual(wallet_fees.fee_source('testnet','https://node.local/de/testnet/'),
                         'https://node.local/testnet/api/v1/fees/recommended')
        self.assertEqual(wallet_fees.fee_source('regtest','http://localhost:3006/'),
                         'http://localhost:3006/api/v1/fees/recommended')

    def test_invalid_sources_and_missing_regtest_explorer_are_rejected(self):
        for value in ['javascript:alert(1)','file:///tmp/data','//example.com','https://user:secret@example.com/',
                      'https://example.com/?key=secret','https://example.com/#fragment','http://example.com:99999/',
                      'http://example.com/\napi/','http://example.com\\path']:
            with self.subTest(value=value),self.assertRaises(ValueError):
                wallet_fees.fee_source('mainnet',value)
        with self.assertRaises(ValueError): wallet_fees.fee_source('regtest')

    async def test_cache_separates_sources_networks_and_refresh_and_rounds_up(self):
        cache=wallet_fees.FeeCache();cache.fetch=AsyncMock(return_value=RATES)
        with patch.object(wallet_fees.time,'time',return_value=1000):
            quote=await cache.get('mainnet')
            self.assertEqual(quote['rates']['fast'],{'rate':'5.2','fee_rate':6})
            self.assertEqual(quote['rates']['economy'],{'rate':'0.4','fee_rate':1})
            self.assertEqual(quote['minimum_rate'],'0.1')
            self.assertEqual(await cache.get('mainnet'),quote);self.assertEqual(cache.fetch.await_count,1)
            await cache.get('mainnet',refresh=True);self.assertEqual(cache.fetch.await_count,2)
            await cache.get('mainnet','http://mempool.local/');await cache.get('testnet','http://mempool.local/')
            self.assertEqual(cache.fetch.await_count,4)
        with patch.object(wallet_fees.time,'time',return_value=1061):
            await cache.get('mainnet');self.assertEqual(cache.fetch.await_count,5)

    async def test_failed_private_source_never_falls_back_to_public(self):
        cache=wallet_fees.FeeCache();cache.fetch=AsyncMock(side_effect=httpx.ConnectError('offline'))
        with self.assertRaises(httpx.ConnectError): await cache.get('mainnet','http://private.local/')
        cache.fetch.assert_awaited_once_with('http://private.local/api/v1/fees/recommended')
        self.assertEqual(cache.cache,{})

    async def test_invalid_fee_responses_are_not_cached(self):
        for invalid in [0,-1,True,'NaN','Infinity',10001,None,{}]:
            cache=wallet_fees.FeeCache();cache.fetch=AsyncMock(return_value={**RATES,'fastestFee':invalid})
            with self.subTest(value=invalid),self.assertRaises(httpx.DecodingError): await cache.get('mainnet')
            self.assertEqual(cache.cache,{})
        cache=wallet_fees.FeeCache();cache.fetch=AsyncMock(return_value={'fastestFee':1})
        with self.assertRaises(httpx.DecodingError): await cache.get('mainnet')

    async def test_transport_uses_fixed_read_only_endpoint_without_wallet_credentials(self):
        original=httpx.AsyncClient
        def respond(request):
            self.assertEqual(request.method,'GET')
            self.assertEqual(str(request.url),'http://mempool.local/api/v1/fees/recommended')
            for name in ('authorization','cookie','grpc-metadata-macaroon'):
                self.assertNotIn(name,request.headers)
            return httpx.Response(200,json=RATES)
        with patch.object(wallet_fees.httpx,'AsyncClient',side_effect=lambda **kw:
                          original(transport=httpx.MockTransport(respond),**kw)) as factory:
            quote=await wallet_fees.FeeCache().get('mainnet','http://mempool.local/de/')
            self.assertEqual(quote['rates']['medium']['fee_rate'],3)
            self.assertFalse(factory.call_args.kwargs['trust_env'])
            self.assertFalse(factory.call_args.kwargs['follow_redirects'])

    async def test_transport_rejects_redirects_oversized_and_non_json_data(self):
        original=httpx.AsyncClient
        for result in [httpx.Response(302,headers={'location':'http://other.local/'}),
                       httpx.Response(200,content=b'x'*32769),httpx.Response(200,content=b'<html>login</html>')]:
            with self.subTest(status=result.status_code),patch.object(wallet_fees.httpx,'AsyncClient',side_effect=lambda **kw:
                          original(transport=httpx.MockTransport(lambda request:result),**kw)):
                with self.assertRaises(httpx.HTTPError): await wallet_fees.FeeCache().get('mainnet')
