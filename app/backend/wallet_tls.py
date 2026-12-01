"""Additional public CA certificate scoped to one explorer and Bitcoin network."""
import hashlib
import re
import ssl
import time

import certifi

from backend import wallet_fees


def init_db(conn):
    conn.execute('''CREATE TABLE IF NOT EXISTS wallet_explorer_certificates (
        network TEXT NOT NULL, source TEXT NOT NULL, certificate TEXT NOT NULL,
        fingerprint TEXT NOT NULL, created_at INTEGER NOT NULL,
        PRIMARY KEY (network,source))''')


def source_base(network, source):
    base = wallet_fees.fee_source(network,source).removesuffix('api/v1/fees/recommended')
    if not base.startswith('https://'):
        raise ValueError('Certificate requires HTTPS')
    return base


def parse_certificate(value):
    if not isinstance(value,str) or len(value.encode('utf-8'))>32768:
        raise ValueError('Invalid CA certificate')
    pem = value.lstrip('\ufeff').strip()+'\n'
    if not re.fullmatch(r'-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----\n',pem):
        raise ValueError('One public PEM certificate is required')
    try:
        der = ssl.PEM_cert_to_DER_cert(pem)
        probe = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        probe.load_verify_locations(cadata=pem)
        if probe.get_ca_certs(binary_form=True)!=[der]:
            raise ValueError('A CA certificate is required')
    except (ValueError,ssl.SSLError) as exc:
        raise ValueError('Invalid CA certificate') from exc
    return pem,hashlib.sha256(der).hexdigest()


class ExplorerTrust:
    def __init__(self, db):
        self.db = db
        self.contexts = {}

    def read(self, network, source):
        if not source or not source.startswith('https://'):
            return None
        base = source_base(network,source)
        with self.db() as conn:
            row = conn.execute('SELECT certificate,fingerprint FROM wallet_explorer_certificates WHERE network=? AND source=?',
                               (network,base)).fetchone()
        return dict(row) if row else None

    def fingerprint(self, network, source):
        return (self.read(network,source) or {}).get('fingerprint')

    def set(self, network, source, certificate):
        base = source_base(network,source)
        parsed = parse_certificate(certificate) if certificate is not None else None
        with self.db() as conn:
            if parsed is None:
                conn.execute('DELETE FROM wallet_explorer_certificates WHERE network=? AND source=?',(network,base))
            else:
                pem,fingerprint = parsed
                conn.execute('''INSERT INTO wallet_explorer_certificates (network,source,certificate,fingerprint,created_at)
                    VALUES (?,?,?,?,?) ON CONFLICT(network,source) DO UPDATE SET
                    certificate=excluded.certificate,fingerprint=excluded.fingerprint,created_at=excluded.created_at''',
                    (network,base,pem,fingerprint,int(time.time())))
        self.contexts.clear()

    def context(self, network, source):
        if not source.startswith('https://'):
            return True  # HTTP has no TLS context; never pass ssl= to ws://.
        base = source_base(network,source)
        row = self.read(network,base)
        key = (network,base,(row or {}).get('fingerprint'))
        if key not in self.contexts:
            context = ssl.create_default_context(cafile=certifi.where())
            if row:
                context.load_verify_locations(cadata=row['certificate'])
            if len(self.contexts)>=64:
                self.contexts.clear()
            self.contexts[key] = context
        return self.contexts[key]
