import shutil
import sqlite3
import ssl
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import AsyncMock

from backend import wallet_tls,wallet_fees
from tests.certificate_fixtures import certificates,handshake


@unittest.skipUnless(shutil.which('openssl'),'openssl is required for disposable TLS fixtures')
class ExplorerTlsTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.material=certificates()
        for name,text in self.material.items():(self.root/name).write_text(text)
        self.server=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.server.load_cert_chain(self.root/'leaf.crt',self.root/'leaf.key')
        with self.db() as conn:wallet_tls.init_db(conn)
        self.trust=wallet_tls.ExplorerTrust(self.db)

    @contextmanager
    def db(self):
        conn=sqlite3.connect(self.root/'tls.db');conn.row_factory=sqlite3.Row
        try:
            with conn:yield conn
        finally:conn.close()

    def test_ca_enables_verified_private_https_and_survives_restart(self):
        source='https://node.local:63832/'
        with self.assertRaises(ssl.SSLCertVerificationError):handshake(self.trust.context('mainnet',source),self.server)
        self.trust.set('mainnet',source,self.material['ca.crt'])
        context=self.trust.context('mainnet',source)
        self.assertEqual(context.verify_mode,ssl.CERT_REQUIRED);self.assertTrue(context.check_hostname)
        self.assertGreater(len(context.get_ca_certs()),1,'public roots remain available')
        handshake(context,self.server)
        handshake(context,self.server,'127.0.0.1')
        restarted=wallet_tls.ExplorerTrust(self.db)
        handshake(restarted.context('mainnet',source),self.server)
        self.assertEqual(restarted.fingerprint('mainnet',source),self.trust.fingerprint('mainnet',source))

    def test_trust_is_scoped_to_network_host_port_and_saved_path(self):
        source='https://node.local:63832/'
        self.trust.set('mainnet',source,self.material['ca.crt'])
        for network,other in [('testnet',source),('mainnet','https://other.local:63832/'),
                              ('mainnet','https://node.local:8443/'),('mainnet','https://node.local:63832/explorer/')]:
            with self.subTest(network=network,source=other),self.assertRaises(ssl.SSLCertVerificationError):
                handshake(self.trust.context(network,other),self.server)

    def test_hostname_mismatch_and_removed_ca_still_fail_verification(self):
        source='https://node.local:63832/'
        self.trust.set('mainnet',source,self.material['ca.crt'])
        with self.assertRaises(ssl.SSLCertVerificationError):handshake(self.trust.context('mainnet',source),self.server,'wrong.local')
        self.trust.set('mainnet',source,None)
        self.assertIsNone(self.trust.fingerprint('mainnet',source))
        with self.assertRaises(ssl.SSLCertVerificationError):handshake(self.trust.context('mainnet',source),self.server)

    def test_only_one_public_ca_certificate_is_accepted(self):
        source='https://node.local:63832/'
        for invalid in [self.material['leaf.crt'],self.material['leaf.key'],self.material['ca.crt']*2,
                        'not a certificate','x'*32769,self.material['ca.crt']+self.material['leaf.key']]:
            with self.subTest(value=invalid[:28]),self.assertRaises(ValueError):self.trust.set('mainnet',source,invalid)
        with self.assertRaises(ValueError):self.trust.set('mainnet','http://node.local/',self.material['ca.crt'])
        self.assertEqual(self.trust.context('mainnet','http://node.local/'),True)
        self.assertIsNone(self.trust.fingerprint('mainnet',source))

    async def test_fee_transport_uses_same_trust_and_does_not_reuse_removed_ca_quote(self):
        source='https://node.local:63832/'
        self.trust.set('mainnet',source,self.material['ca.crt'])
        cache=wallet_fees.FeeCache(tls=self.trust)
        cache.fetch=AsyncMock(return_value={'fastestFee':3,'halfHourFee':2,'hourFee':1,'economyFee':1})
        await cache.get('mainnet',source)
        context=cache.fetch.await_args.kwargs['verify']
        handshake(context,self.server)
        self.assertEqual(cache.fetch.await_args.args[0],source+'api/v1/fees/recommended')
        self.trust.set('mainnet',source,None)
        await cache.get('mainnet',source)
        self.assertEqual(cache.fetch.await_count,2)
        with self.assertRaises(ssl.SSLCertVerificationError):handshake(cache.fetch.await_args.kwargs['verify'],self.server)
