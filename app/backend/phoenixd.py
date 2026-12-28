"""HTTP transport for Phoenixd invoices, offers and LNURL operations."""
from contextlib import asynccontextmanager
from copy import copy
from urllib.parse import urlsplit

import httpx


class PhoenixdClient:
    def __init__(self, base_url: str, password: str):
        url = urlsplit(base_url)
        if (
            url.scheme not in {"http", "https"} or not url.hostname
            or url.username is not None or url.password is not None
            or url.query or url.fragment
        ):
            raise ValueError("Invalid Phoenixd server URL")
        if not password.strip():
            raise ValueError("A Phoenixd HTTP password is required")
        self._base_url = base_url.rstrip("/")
        self._auth = httpx.BasicAuth("", password)

    def _http_client(self):
        return httpx.AsyncClient(
            base_url=self._base_url, auth=self._auth, follow_redirects=False, trust_env=False,
            timeout=httpx.Timeout(90, connect=5),
        )

    @asynccontextmanager
    async def history_session(self):
        # Scope the connection pool to one read-only scan. The original client
        # remains independent, and cancellation closes the pool.
        async with self._http_client() as http:
            scoped = copy(self)
            scoped._history_http = http
            yield scoped

    async def _request(self, method: str, path: str, **kwargs):
        pooled = getattr(self, '_history_http', None)
        if pooled is not None:
            if method != 'GET' or path not in {'payments/incoming', 'payments/outgoing'}:
                raise ValueError('History session only supports history reads')
            return await self._request_with(pooled, method, path, **kwargs)
        async with self._http_client() as client:
            return await self._request_with(client, method, path, **kwargs)

    @staticmethod
    async def _request_with(client, method: str, path: str, **kwargs):
        response = await client.request(method, path, **kwargs)
        response.raise_for_status()
        if path in {'sendtoaddress','bumpfee'}:
            # A hexadecimal TXID consisting only of digits is still text.
            return response.text.strip()
        # Phoenixd returns these two successful endpoints as plain text.
        if path in {'createoffer', 'getoffer', 'lnurlauth'}:
            try:
                return response.json()
            except ValueError:
                return response.text.strip()
        return response.json()

    async def create_invoice(self, amount_sat: int | None, description: str, *, expiry: int | None = None, description_hash: str | None = None) -> dict:
        # Phoenixd represents an amountless invoice by omitting the form field.
        data = {} if amount_sat is None else {"amountSat": amount_sat}
        if description_hash:
            data['descriptionHash'] = description_hash
        else:
            data['description'] = description
        if expiry is not None:
            data["expirySeconds"] = expiry
        return await self._request("POST", "createinvoice", data=data)

    async def pay_invoice(self, invoice: str, amount_sat: int | None = None) -> dict:
        data = {"invoice": invoice}
        if amount_sat is not None:
            data["amountSat"] = str(amount_sat)
        return await self._request("POST", "payinvoice", data=data)

    async def list_incoming(self, *, limit: int = 20, offset: int = 0) -> list[dict]:
        return await self._request("GET", "payments/incoming", params={
            "limit": limit, "offset": offset, "all": "true",
        })

    async def list_outgoing(self, *, limit: int = 20, offset: int = 0, from_ms: int | None = None) -> list[dict]:
        params = {
            "limit": limit, "offset": offset, "all": "true",
        }
        if from_ms is not None:
            params['from'] = from_ms
        return await self._request("GET", "payments/outgoing", params=params)

    async def get_info(self) -> dict:
        return await self._request("GET", "getinfo")

    async def get_balance(self) -> dict:
        return await self._request('GET', 'getbalance')

    async def get_swapin_address(self) -> dict:
        return await self._request('GET', 'getswapinaddress')

    async def probe_onchain_send(self):
        # An empty form cannot send: amountSat, address and feerate are required.
        # Phoenixd checks full-access authentication before parsing the form.
        return await self._request('POST', 'sendtoaddress', data={}, headers={'Content-Type': 'application/x-www-form-urlencoded'})

    async def send_to_address(self, address, amount_sat, fee_rate):
        return await self._request('POST', 'sendtoaddress', data={
            'address': address, 'amountSat': str(amount_sat), 'feerateSatByte': str(fee_rate),
        })

    async def bump_fee(self, fee_rate):
        return await self._request('POST','bumpfee',data={'feerateSatByte':str(fee_rate)})

    async def get_incoming(self, payment_hash: str) -> dict:
        return await self._request('GET', f'payments/incoming/{payment_hash}')

    async def get_outgoing(self, payment_hash: str) -> dict:
        return await self._request("GET", f"payments/outgoingbyhash/{payment_hash}")

    async def create_offer(self, amount_sat=None, description=None):
        data = {}
        if amount_sat is not None:
            data['amountSat'] = amount_sat
        if description:
            data['description'] = description
        return await self._request('POST', 'createoffer', data=data)

    async def decode_offer(self, offer):
        return await self._request('POST', 'decodeoffer', data={'offer': offer})

    async def pay_offer(self, offer, amount_sat, message=None):
        data = {'offer': offer, 'amountSat': amount_sat}
        if message:
            data['message'] = message
        return await self._request('POST', 'payoffer', data=data)

    async def lnurl_withdraw(self, lnurl):
        return await self._request('POST', 'lnurlwithdraw', data={'lnurl': lnurl})

    async def lnurl_auth(self, lnurl):
        return await self._request('POST', 'lnurlauth', data={'lnurl': lnurl})
