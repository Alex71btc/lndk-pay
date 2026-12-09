import ctypes.util
import os
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path

import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.rdatatype
import dns.rrset
from cryptography.hazmat.primitives.asymmetric import ec

from backend.bip353_dnssec import NativeResolver, ProbeError, classify, resolve_with, payment_names, ResolutionError, Result, resolve
from unittest.mock import Mock, patch
from backend.bip353_dnssec import (prove_exact_unsigned_delegation, _strong_key, load_root_anchors, StrongChain,
                                     resolve_candidate_with, PaymentCandidate, resolve_candidate, UnsignedConfirmations)


class DotTransportTests(unittest.TestCase):
    def test_deployment_default_and_explicit_transport(self):
        from backend import bip353_dnssec as d
        with patch.object(d, 'NativeResolver') as native:
            with patch.dict(os.environ, {}, clear=True):
                d._resolver_for_deployment('anchor')
                native.assert_called_once_with('anchor')
            native.reset_mock()
            with patch.dict(os.environ, {
                'BOLT12_PAY_DNSSEC_TRANSPORT': 'dot',
                'BOLT12_PAY_DNSSEC_DOT_ADDRESS': '9.9.9.9',
                'BOLT12_PAY_DNSSEC_DOT_HOSTNAME': 'dns.quad9.net',
            }, clear=True):
                d._resolver_for_deployment('anchor')
                native.assert_called_once_with('anchor', mode='dot',
                    dot_address='9.9.9.9', dot_hostname='dns.quad9.net')
            native.reset_mock()
            with patch.dict(os.environ, {'BOLT12_PAY_DNSSEC_TRANSPORT': 'plain'}, clear=True):
                with self.assertRaises(ProbeError):
                    d._resolver_for_deployment('anchor')
                native.assert_not_called()

    def test_dot_endpoint_validation(self):
        from backend.bip353_dnssec import _dot_forward_address
        self.assertEqual(_dot_forward_address('1.1.1.1', 'Cloudflare-DNS.com'),
                         '1.1.1.1@853#cloudflare-dns.com')
        self.assertEqual(_dot_forward_address('2606:4700:4700::1111', 'cloudflare-dns.com'),
                         '2606:4700:4700::1111@853#cloudflare-dns.com')
        for address, hostname in [
            (None, 'dns.example'), ('1.1.1.1', None), ('dns.example', 'dns.example'),
            ('1.1.1.1@53', 'dns.example'), ('1.1.1.1\nforward-first: yes', 'dns.example'),
            ('1.1.1.1', 'dns.example\nforward-first: yes'), ('1.1.1.1', 'dns.example#other'),
            ('1.1.1.1', '1.1.1.1'), ('1.1.1.1', '*.example.com'),
            ('0.0.0.0', 'dns.example'), ('ff02::1', 'dns.example'), ('fe80::1%eth0', 'dns.example'),
        ]:
            with self.subTest(address=address, hostname=hostname), self.assertRaises(ProbeError):
                _dot_forward_address(address, hostname)

    def test_dot_config_is_tls_only_and_has_mandatory_identity(self):
        from backend import bip353_dnssec as d
        resolver = object.__new__(NativeResolver)
        resolver.ctx = 1
        resolver.lib = Mock()
        captured = []
        def configure(ctx, path):
            captured.append(Path(path.decode()).read_text())
            return 0
        resolver.lib.ub_ctx_config.side_effect = configure
        with tempfile.TemporaryDirectory() as tmp:
            ca = Path(tmp) / 'ca.pem'
            ca.write_text('test CA')
            with patch.object(d, 'DOT_CA_BUNDLE', str(ca)):
                resolver._configure_dot('1.1.1.1@853#cloudflare-dns.com')
                self.assertEqual(captured, [
                    f'server:\n    tls-cert-bundle: "{ca}"\n'
                    'forward-zone:\n    name: "."\n'
                    '    forward-tls-upstream: yes\n    forward-first: no\n'
                    '    forward-addr: 1.1.1.1@853#cloudflare-dns.com\n'
                ])
                resolver.lib.ub_ctx_config.side_effect = None
                resolver.lib.ub_ctx_config.return_value = -1
                with self.assertRaises(ProbeError):
                    resolver._configure_dot('1.1.1.1@853#cloudflare-dns.com')
            with patch.object(d, 'DOT_CA_BUNDLE', str(ca) + '.missing'):
                with self.assertRaises(ProbeError):
                    resolver._configure_dot('1.1.1.1@853#cloudflare-dns.com')

    def test_worker_configuration_failure_is_closed(self):
        import contextlib
        import io
        import json
        from backend import bip353_dnssec as d
        out = io.StringIO()
        with patch.dict(os.environ, {'BOLT12_PAY_DNSSEC_TRANSPORT': 'dot'}, clear=True), \
                contextlib.redirect_stdout(out):
            d._worker('alice@example.com', allow_unsigned=True)
        self.assertEqual(json.loads(out.getvalue()), {'status': 'unavailable'})


    def test_native_dot_validates_tls_and_signed_dns(self):
        # Entirely local signed synthetic root and TLS server; no public DNS.
        if not ctypes.util.find_library('unbound'):
            if os.environ.get('BOLT12_REQUIRE_NATIVE_DNSSEC_TESTS') == '1':
                self.fail('libunbound required')
            self.skipTest('libunbound not installed')
        import datetime
        import ssl
        import struct
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.x509.oid import NameOID
        from backend import bip353_dnssec as d
        root = dns.name.root
        private = ec.generate_private_key(ec.SECP256R1())
        key = dns.dnssec.make_dnskey(private.public_key(), 13, flags=257)
        keys = dns.rrset.from_rdata(root, 300, key)
        owner = dns.name.from_text('test-payment.')
        txt = dns.rrset.from_text(owner, 300, 'IN', 'TXT', '"bitcoin:?lno=lno1qqqq"')
        changed = dns.rrset.from_text(owner, 300, 'IN', 'TXT', '"bitcoin:?lno=lno1pppp"')
        def sign(rr):
            return dns.rrset.from_rdata(rr.name, rr.ttl,
                        dns.dnssec.sign(rr, private, root, key, lifetime=3600))
        key_sig, txt_sig = sign(keys), sign(txt)
        state = {'tampered': False, 'queries': 0}
        tls_key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'dns.example')])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(tls_key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=1))
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .add_extension(x509.SubjectAlternativeName([x509.DNSName('dns.example')]), critical=False)
                .sign(tls_key, hashes.SHA256()))
        with tempfile.TemporaryDirectory() as tmp:
            anchor = Path(tmp) / 'root.key'
            anchor.write_text(f'. IN DNSKEY {key}\n')
            ca = Path(tmp) / 'cert.pem'
            ca.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            pem = Path(tmp) / 'key.pem'
            pem.write_bytes(tls_key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(str(ca), str(pem))
            class Handler(socketserver.BaseRequestHandler):
                def handle(self):
                    try:
                        self.request.settimeout(3)
                        with context.wrap_socket(self.request, server_side=True) as conn, conn.makefile('rb') as stream:
                            while True:
                                header = stream.read(2)
                                if len(header) != 2:
                                    return
                                packet = stream.read(struct.unpack('!H', header)[0])
                                q = dns.message.from_wire(packet)
                                r = dns.message.make_response(q)
                                r.flags |= dns.flags.AA | dns.flags.RA | dns.flags.AD
                                question = q.question[0]
                                state['queries'] += 1
                                if question.name == root and question.rdtype == dns.rdatatype.DNSKEY:
                                    r.answer.extend([keys, key_sig])
                                elif question.name == owner and question.rdtype == dns.rdatatype.TXT:
                                    r.answer.extend([changed if state['tampered'] else txt, txt_sig])
                                else:
                                    r.set_rcode(dns.rcode.REFUSED)
                                wire = r.to_wire()
                                conn.sendall(struct.pack('!H', len(wire)) + wire)
                    except (OSError, EOFError):
                        pass
            with socketserver.ThreadingTCPServer(('127.0.0.1', 0), Handler) as server:
                server.daemon_threads = True
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    with patch.object(d, 'DOT_CA_BUNDLE', str(ca)), \
                            patch.object(d, 'DOT_PORT', server.server_address[1]):
                        def resolver(hostname):
                            r = NativeResolver(anchor, mode='dot', dot_address='127.0.0.1',
                                               dot_hostname=hostname)
                            r._option('do-not-query-localhost:', 'no')  # test-only
                            return r
                        with resolver('dns.example') as r:
                            self.assertEqual(resolve_with(r, [owner]), 'lno1qqqq')
                        state['tampered'] = True
                        with resolver('dns.example') as r:
                            with self.assertRaises(ResolutionError) as error:
                                resolve_with(r, [owner])
                            self.assertEqual(error.exception.status, 'bogus')
                        state['tampered'] = False
                        count = state['queries']
                        with resolver('wrong.example') as r:
                            with self.assertRaises(ResolutionError) as error:
                                resolve_with(r, [owner])
                            self.assertEqual(error.exception.status, 'unavailable')
                        self.assertEqual(state['queries'], count)
                finally:
                    server.shutdown()
                    thread.join()


class ProbeTests(unittest.TestCase):
    def test_classification(self):
        cases = [((1, 0, 0, 1, 1), 'secure'), ((1, 0, 0, 0, 0), 'secure_absence'),
                 ((1, 0, 3, 0, 0), 'secure_absence'), ((0, 1, 2, 0, 0), 'bogus'),
                 ((0, 0, 0, 1, 1), 'insecure_unclassified'),
                 ((0, 0, 2, 0, 0), 'unavailable'), ((1, 0, 3, 1, 1), 'unavailable'),
                 ((1, 0, 0, 1, 0), 'unavailable')]
        for (secure, bogus, rcode, havedata, count), status in cases:
            with self.subTest(status=status):
                self.assertEqual(classify(secure=secure, bogus=bogus, rcode=rcode,
                                          havedata=havedata, count=count), status)

    def test_insecure_or_bogus_never_uses_legacy(self):
        for status in ('bogus', 'insecure_unclassified', 'unavailable'):
            resolver = Mock()
            resolver.query.return_value = Result(status, 'NOERROR', 0)
            with self.assertRaises(ResolutionError) as error:
                resolve_with(resolver, payment_names('alice@example.com'))
            self.assertEqual(error.exception.status, status)
            resolver.query.assert_called_once()

    def test_bare_authenticated_absence_flag_does_not_permit_legacy(self):
        resolver = Mock(anchors=())
        resolver.query.return_value = Result('secure_absence', 'NXDOMAIN', 0)
        with self.assertRaises(ResolutionError) as error:
            resolve_with(resolver, payment_names('alice@example.com'))
        self.assertEqual(error.exception.status, 'bogus')
        resolver.query.assert_called_once()

    def test_unsigned_candidate_is_explicit_and_never_uses_unauthenticated_alias_or_absence(self):
        names = payment_names('alice@example.com')
        owner, domain = names[0], dns.name.from_text('example.com.')
        def message_for(*rrsets):
            m = dns.message.make_response(dns.message.make_query(owner, 'TXT'))
            m.answer.extend(rrsets)
            return dns.message.from_wire(m.to_wire())
        txt = dns.rrset.from_text(owner, 300, 'IN', 'TXT', '"bitcoin:?lno=lno1qqqq"')
        alias = dns.rrset.from_text(owner, 300, 'IN', 'CNAME', 'outside.test.')
        other = dns.rrset.from_text('outside.test.', 300, 'IN', 'TXT', '"bitcoin:?lno=lno1qqqq"')
        no_offer = dns.rrset.from_text(owner, 300, 'IN', 'TXT', '"v=spf1"')
        cases = [(Result('insecure_unclassified', 'NOERROR', 1, message_for(txt)), True),
                 (Result('insecure_unclassified', 'NOERROR', 1, message_for(alias, other)), False),
                 (Result('insecure_unclassified', 'NOERROR', 0, message_for()), False),
                 (Result('insecure_unclassified', 'NOERROR', 1, message_for(no_offer)), False),
                 (Result('bogus', 'NOERROR', 1, message_for(txt)), False),
                 (Result('unavailable', 'SERVFAIL', 0), False)]
        for result, accepted in cases:
            with self.subTest(status=result.status, accepted=accepted):
                resolver = Mock()
                resolver.query.return_value = result
                with patch('backend.bip353_dnssec.prove_exact_unsigned_delegation', return_value=True):
                    if accepted:
                        self.assertEqual(resolve_candidate_with(resolver, names, unsigned_domain=domain),
                                         PaymentCandidate('lno1qqqq', 'unsigned_delegation'))
                    else:
                        with self.assertRaises(ResolutionError):
                            resolve_candidate_with(resolver, names, unsigned_domain=domain)
                resolver.query.assert_called_once()
        resolver = Mock()
        resolver.query.return_value = cases[0][0]
        with patch('backend.bip353_dnssec.prove_exact_unsigned_delegation', return_value=False):
            with self.assertRaises(ResolutionError):
                resolve_candidate_with(resolver, names, unsigned_domain=domain)

    def test_worker_unsigned_result_requires_explicit_opt_in(self):
        import json
        result = Mock(stdout=json.dumps({'status':'unsigned_delegation','offer':'lno1qqqq'}).encode())
        with patch('backend.bip353_dnssec.subprocess.run', return_value=result):
            with self.assertRaises(ResolutionError):
                resolve('alice@example.com')
            self.assertEqual(resolve_candidate('alice@example.com', allow_unsigned=True),
                             PaymentCandidate('lno1qqqq', 'unsigned_delegation'))

    def test_unsigned_confirmation_store_is_bounded_expiring_and_one_use(self):
        store = UnsignedConfirmations(capacity=1, ttl=120)
        binding = ('session', 'alice@example.com', 21, 'lnd-default', '', 'node', 'revision')
        with patch('backend.bip353_dnssec.time.monotonic', return_value=100):
            token = store.issue(binding, 'lno1qqqq')
            self.assertEqual(len(token), 43)
            with self.assertRaises(ProbeError):
                store.issue(binding, 'lno1qqqq')
            for i, value in enumerate(binding):
                wrong = list(binding)
                wrong[i] = 'different'
                self.assertIsNone(store.consume(token, tuple(wrong)))
            self.assertEqual(store.consume(token, binding), store.fingerprint('lno1qqqq'))
            self.assertIsNone(store.consume(token, binding))
            token = store.issue(binding, 'lno1qqqq')
        with patch('backend.bip353_dnssec.time.monotonic', return_value=220):
            self.assertIsNone(store.consume(token, binding))
            self.assertNotEqual(store.issue(binding, 'lno1qqqq'), token)

    def test_worker_failure_is_closed(self):
        import subprocess
        with patch('backend.bip353_dnssec.subprocess.run', side_effect=subprocess.TimeoutExpired('worker', 25)):
            with self.assertRaises(ResolutionError) as error:
                resolve('alice@example.com')
        self.assertEqual(error.exception.status, 'unavailable')

    def test_no_root_anchor(self):
        with tempfile.TemporaryDirectory() as d:
            anchor = Path(d)/'key'
            with self.assertRaises(ProbeError):
                NativeResolver(anchor)
            anchor.write_text('; empty\n')
            with self.assertRaises(ProbeError):
                NativeResolver(anchor)

    def test_exact_unsigned_proof_rejects_nonsecure_or_missing_data(self):
        for status, rcode in [('bogus', 'NOERROR'), ('insecure_unclassified', 'NOERROR'),
                              ('unavailable', 'SERVFAIL'), ('secure', 'NOERROR'),
                              ('secure_absence', 'NXDOMAIN'), ('secure_absence', 'NOERROR')]:
            resolver = Mock()
            resolver.query.return_value = Result(status, rcode, 0)
            self.assertFalse(prove_exact_unsigned_delegation(resolver, 'example.'))
            resolver.query.assert_called_once()

    def test_strong_key_policy(self):
        from cryptography.hazmat.primitives.asymmetric import rsa
        key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        self.assertTrue(_strong_key(dns.dnssec.make_dnskey(key.public_key(), 8, flags=257)))
        self.assertFalse(_strong_key(dns.dnssec.make_dnskey(key.public_key(), 5, flags=257)))
        # Synthetic malformed/undersized RSA DNSKEY: exponent 65537, modulus 2.
        weak = dns.rdata.from_text(1, dns.rdatatype.DNSKEY, '257 3 8 AwEA AQI=')
        self.assertFalse(_strong_key(weak))

    def test_anchor_file_policy(self):
        root = dns.name.root
        private = ec.generate_private_key(ec.SECP256R1())
        key = dns.dnssec.make_dnskey(private.public_key(), 13, flags=257)
        ds = dns.dnssec.make_ds(root, key, 'SHA256')
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'key'
            path.write_text(f'. IN DNSKEY {key}\n. IN DS {ds}\n')
            self.assertEqual(set(load_root_anchors(path)), {key, ds})
            for extra in [f'child. IN DS {ds}', '. IN DS 12345 5 2 ' + '00'*32,
                          '. IN DS 12345 8 1 ' + '00'*20, '. IN TXT "not an anchor"']:
                with self.subTest(extra=extra):
                    path.write_text(f'. IN DNSKEY {key}\n{extra}\n')
                    with self.assertRaises(ProbeError):
                        load_root_anchors(path)

    def test_strong_chain_uses_real_signatures_and_parent_ds(self):
        # Cryptographically signed multi-zone fixture with a transport stub.
        # Force the transport's secure flag even in bad cases, so the extra
        # policy must demonstrate the chain independently.
        from cryptography.hazmat.primitives.asymmetric import rsa
        root, parent, leaf, owner = map(dns.name.from_text,
                                       ['.', 'test.', 'wallet.test.', 'alice.wallet.test.'])
        for variant in ('valid', 'weak_parent', 'wrong_ds', 'tampered', 'wrong_root', 'expired'):
            with self.subTest(variant=variant):
                signers = {}
                responses = {}
                for name in (root, parent, leaf):
                    weak = name == parent and variant == 'weak_parent'
                    private = (rsa.generate_private_key(public_exponent=65537, key_size=1024)
                               if weak else ec.generate_private_key(ec.SECP256R1()))
                    key = dns.dnssec.make_dnskey(private.public_key(), 5 if weak else 13, flags=257)
                    signers[name] = private, key
                def add(rr, signer, *, expired=False):
                    private, key = signers[signer]
                    opts = {'inception': 1000000000, 'expiration': 1000003600} if expired else {'lifetime': 3600}
                    sig = dns.dnssec.sign(rr, private, signer, key,
                                          policy=dns.dnssec.allow_all_policy, **opts)
                    q = dns.message.make_query(rr.name, rr.rdtype)
                    m = dns.message.make_response(q)
                    m.answer.extend([rr, dns.rrset.from_rdata(rr.name, rr.ttl, sig)])
                    responses[(rr.name, rr.rdtype)] = Result('secure', 'NOERROR', len(rr), dns.message.from_wire(m.to_wire()))
                    return m
                for name, (_, key) in signers.items():
                    add(dns.rrset.from_rdata(name, 300, key), name)
                for child, signer in [(parent, root), (leaf, parent)]:
                    key = signers[child][1]
                    if child == leaf and variant == 'wrong_ds':
                        key = signers[root][1]
                    ds = dns.dnssec.make_ds(child, key, 'SHA256', policy=dns.dnssec.allow_all_policy)
                    add(dns.rrset.from_rdata(child, 300, ds), signer)
                rr = dns.rrset.from_text(owner, 300, 'IN', 'TXT', '"bitcoin:?lno=lno1qqqq"')
                message = add(rr, leaf, expired=variant == 'expired')
                if variant == 'tampered':
                    rr = dns.rrset.from_text(owner, 300, 'IN', 'TXT', '"bitcoin:?lno=lno1zzzz"')
                    message.answer[0] = rr
                root_key = signers[leaf if variant == 'wrong_root' else root][1]
                # Production anchors are DS records; test a DS-pinned root.
                anchor = dns.dnssec.make_ds(root, root_key, 'SHA256')
                resolver = Mock(anchors=(anchor,))
                resolver.query.side_effect = lambda name, typ: responses[(name, dns.rdatatype.RdataType.make(typ))]
                chain = StrongChain(resolver, [anchor])
                self.assertEqual(chain.verify_exact(rr, message.answer), variant == 'valid')
                if variant == 'tampered':
                    responses[(owner, dns.rdatatype.TXT)] = Result('secure', 'NOERROR', 1, message)
                if variant == 'valid':
                    self.assertEqual(resolve_with(resolver, [owner]), 'lno1qqqq')
                else:
                    with self.assertRaises(ResolutionError) as error:
                        resolve_with(resolver, [owner])
                    self.assertEqual(error.exception.status, 'bogus')

    def test_payment_response_requires_strong_alias_and_denial_paths(self):
        # Secure flag deliberately supplied by the stub. A valid final TXT
        # cannot compensate for a weak or tampered step in the alias chain.
        from cryptography.hazmat.primitives.asymmetric import rsa
        root = dns.name.root
        private = ec.generate_private_key(ec.SECP256R1())
        key = dns.dnssec.make_dnskey(private.public_key(), 13, flags=257)
        weak_private = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        weak_key = dns.dnssec.make_dnskey(weak_private.public_key(), 5, flags=256)
        keys = dns.rrset.from_rdata(root, 300, key, weak_key)

        def sign(rr, weak=False):
            sig = dns.dnssec.sign(rr, weak_private if weak else private, root,
                                  weak_key if weak else key, lifetime=3600,
                                  policy=dns.dnssec.allow_all_policy)
            return dns.rrset.from_rdata(rr.name, rr.ttl, sig)

        def response(name, rdtype, answer=(), authority=()):
            m = dns.message.make_response(dns.message.make_query(name, rdtype))
            m.answer.extend(answer)
            m.authority.extend(authority)
            return dns.message.from_wire(m.to_wire())

        key_result = Result('secure', 'NOERROR', 2, response(root, 'DNSKEY', (keys, sign(keys))))
        alias = dns.rrset.from_text('alias.', 300, 'IN', 'CNAME', 'payment.')
        txt = dns.rrset.from_text('payment.', 300, 'IN', 'TXT', '"bitcoin:?lno=lno1qqqq"')
        dname = dns.rrset.from_text('alias-tree.', 300, 'IN', 'DNAME', 'target-tree.')
        forged = dns.rrset.from_text('alice.alias-tree.', 300, 'IN', 'CNAME', 'payment.')
        denial = dns.rrset.from_text('missing.', 300, 'IN', 'NSEC', 'z. A RRSIG NSEC')
        soa = dns.rrset.from_text('.', 300, 'IN', 'SOA', 'ns. hostmaster. 1 60 60 60 60')
        wildcard = dns.rrset.from_text('*.example.', 300, 'IN', 'TXT', '"bitcoin:?lno=lno1qqqq"')
        expanded = dns.rrset.from_rdata(dns.name.from_text('alice.example.'), 300, *wildcard)
        expanded_sig = dns.rrset.from_rdata(expanded.name, 300, *sign(wildcard))
        cases = [
            ('weak_alias', alias.name, (alias, sign(alias, weak=True), txt, sign(txt)), (), 'secure'),
            ('unsigned_alias', alias.name, (alias, txt, sign(txt)), (), 'secure'),
            ('forged_dname', forged.name, (dname, sign(dname), forged, txt, sign(txt)), (), 'secure'),
            ('weak_denial', denial.name, (), (soa, sign(soa), denial, sign(denial, weak=True)), 'secure_absence'),
            ('missing_denial', denial.name, (), (soa, sign(soa)), 'secure_absence'),
            ('unsupported_wildcard', expanded.name, (expanded, expanded_sig), (), 'secure'),
        ]
        for label, name, answer, authority, status in cases:
            with self.subTest(label=label):
                result = Result(status, 'NOERROR', int(status == 'secure'), response(name, 'TXT', answer, authority))
                resolver = Mock(anchors=(key,))
                def lookup(qname, typ):
                    if (qname, str(typ)) == (root, 'DNSKEY'):
                        return key_result
                    self.assertEqual((qname, str(typ)), (name, 'TXT'))
                    return result
                resolver.query.side_effect = lookup
                with self.assertRaises(ResolutionError) as error:
                    resolve_with(resolver, [name, txt.name])
                self.assertEqual(error.exception.status, 'bogus')

    def test_positive_wildcard_requires_matching_strong_denial(self):
        import base64
        from cryptography.hazmat.primitives.asymmetric import rsa
        root = dns.name.root
        private = ec.generate_private_key(ec.SECP256R1())
        key = dns.dnssec.make_dnskey(private.public_key(), 13, flags=257)
        weak_private = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        weak_key = dns.dnssec.make_dnskey(weak_private.public_key(), 5, flags=256)
        keys = dns.rrset.from_rdata(root, 300, key, weak_key)

        def sign(rr, weak=False):
            sig = dns.dnssec.sign(rr, weak_private if weak else private, root,
                                  weak_key if weak else key, lifetime=3600,
                                  policy=dns.dnssec.allow_all_policy)
            return dns.rrset.from_rdata(rr.name, rr.ttl, sig)

        def result(name, rdtype, answer, authority=()):
            message = dns.message.make_response(dns.message.make_query(name, rdtype))
            message.answer.extend(answer)
            message.authority.extend(authority)
            return Result('secure', 'NOERROR', len(answer[0]), dns.message.from_wire(message.to_wire()))

        key_result = result(root, 'DNSKEY', [keys, sign(keys)])
        wildcard = dns.rrset.from_text('*.example.', 300, 'IN', 'TXT', '"bitcoin:?lno=lno1qqqq"')
        owner = dns.name.from_text('alice.example.')
        expanded = dns.rrset.from_rdata(owner, 300, *wildcard)
        expanded_sig = dns.rrset.from_rdata(owner, 300, *sign(wildcard))
        denial = dns.rrset.from_text('a.example.', 300, 'IN', 'NSEC', 'z.example. A RRSIG NSEC')
        unrelated = dns.rrset.from_text('b.example.', 300, 'IN', 'NSEC', 'z.example. A RRSIG NSEC')
        endpoint = dns.rrset.from_text('a.example.', 300, 'IN', 'NSEC', 'alice.example. A RRSIG NSEC')
        ent = dns.rrset.from_text('a.example.', 300, 'IN', 'NSEC', 'child.alice.example. A RRSIG NSEC')
        tampered = dns.rrset.from_text('a.example.', 300, 'IN', 'NSEC', 'y.example. A RRSIG NSEC')
        hash_value = int.from_bytes(base64.b32hexdecode(dns.dnssec.nsec3_hash(owner, b'', 0, 1)), 'big')
        prev = base64.b32hexencode(((hash_value-1) % (1<<160)).to_bytes(20,'big')).decode()
        nxt = base64.b32hexencode(((hash_value+1) % (1<<160)).to_bytes(20,'big')).decode()
        nsec3 = dns.rrset.from_text(prev+'.', 300, 'IN', 'NSEC3', f'1 0 0 - {nxt} A')
        optout = dns.rrset.from_text(prev+'.', 300, 'IN', 'NSEC3', f'1 1 0 - {nxt} A')
        for label, proof, expected in [
                ('nsec', (denial, sign(denial)), True),
                ('nsec3', (nsec3, sign(nsec3)), True),
                ('missing', (), False), ('weak', (denial, sign(denial, weak=True)), False),
                ('unrelated', (unrelated, sign(unrelated)), False),
                ('endpoint', (endpoint, sign(endpoint)), False),
                ('empty_nonterminal', (ent, sign(ent)), False),
                ('tampered', (tampered, sign(denial)), False),
                ('optout', (optout, sign(optout)), False)]:
            with self.subTest(case=label):
                resolver = Mock(anchors=(key,))
                resolver.query.side_effect = lambda name, typ: (key_result if name == root else
                    result(owner, 'TXT', [expanded, expanded_sig], proof))
                if expected:
                    self.assertEqual(resolve_with(resolver, [owner]), 'lno1qqqq')
                else:
                    with self.assertRaises(ResolutionError):
                        resolve_with(resolver, [owner])

    def test_native_positive_wildcard(self):
        if not ctypes.util.find_library('unbound'):
            if os.environ.get('BOLT12_REQUIRE_NATIVE_DNSSEC_TESTS') == '1':
                self.fail('libunbound is required for native DNSSEC tests')
            self.skipTest('libunbound not installed; run native tests in application image')
        import base64
        root = dns.name.root
        private = ec.generate_private_key(ec.SECP256R1())
        key = dns.dnssec.make_dnskey(private.public_key(), 13, flags=257)
        keys = dns.rrset.from_rdata(root, 300, key)
        def sign(rr):
            return dns.rrset.from_rdata(rr.name, rr.ttl,
                        dns.dnssec.sign(rr, private, root, key, lifetime=3600))
        owner = dns.name.from_text('alice.example.')
        wildcard = dns.rrset.from_text('*.example.', 300, 'IN', 'TXT', '"bitcoin:?lno=lno1qqqq"')
        expanded = dns.rrset.from_rdata(owner, 300, *wildcard)
        signature = dns.rrset.from_rdata(owner, 300, *sign(wildcard))
        denial = dns.rrset.from_text('*.example.', 300, 'IN', 'NSEC', 'z.example. TXT RRSIG NSEC')
        hash_value = int.from_bytes(base64.b32hexdecode(dns.dnssec.nsec3_hash(owner, b'', 0, 1)), 'big')
        prev = base64.b32hexencode(((hash_value-1) % (1<<160)).to_bytes(20,'big')).decode()
        nxt = base64.b32hexencode(((hash_value+1) % (1<<160)).to_bytes(20,'big')).decode()
        nsec3 = dns.rrset.from_text(prev+'.', 300, 'IN', 'NSEC3', f'1 0 0 - {nxt} A')
        state = {'proof': denial}
        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                packet, sock = self.request
                q = dns.message.from_wire(packet)
                r = dns.message.make_response(q)
                r.flags |= dns.flags.AA | dns.flags.RA | dns.flags.AD
                question = q.question[0]
                if question.name == root and question.rdtype == dns.rdatatype.DNSKEY:
                    r.answer.extend([keys, sign(keys)])
                elif question.name == owner and question.rdtype == dns.rdatatype.TXT:
                    r.answer.extend([expanded, signature])
                    if state['proof'] is not None:
                        r.authority.extend([state['proof'], sign(state['proof'])])
                else:
                    r.set_rcode(dns.rcode.REFUSED)
                sock.sendto(r.to_wire(), self.client_address)
        with tempfile.TemporaryDirectory() as d, socketserver.UDPServer(('127.0.0.1',0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                anchor = Path(d)/'key'
                anchor.write_text(f'. IN DNSKEY {key}\n')
                forward = f'127.0.0.1@{server.server_address[1]}'
                for proof in (denial, nsec3, None):
                    with self.subTest(proof=proof):
                        state['proof'] = proof
                        with NativeResolver(anchor, _test_forward=forward) as r:
                            result = r.query(owner, 'TXT')
                            if proof is not None:
                                self.assertEqual(result.status, 'secure', (result.summary(), str(result.message)))
                                self.assertEqual(resolve_with(r, [owner]), 'lno1qqqq')
                            else:
                                with self.assertRaises(ResolutionError):
                                    resolve_with(r, [owner])
            finally:
                server.shutdown()
                thread.join()

    def test_native_exact_delegation_proofs(self):
        if not ctypes.util.find_library('unbound'):
            if os.environ.get('BOLT12_REQUIRE_NATIVE_DNSSEC_TESTS') == '1':
                self.fail('libunbound is required for native DNSSEC tests')
            self.skipTest('libunbound not installed; run native tests in application image')
        root = dns.name.root
        private = ec.generate_private_key(ec.SECP256R1())
        key = dns.dnssec.make_dnskey(private.public_key(), 13, flags=257)
        keys = dns.rrset.from_rdata(root, 300, key)
        soa = dns.rrset.from_text('.', 300, 'IN', 'SOA', 'ns. hostmaster. 1 60 60 60 60')
        cut = dns.name.from_text('unsigned.')
        owner = dns.name.from_text('alice.user._bitcoin-payment.unsigned.')
        payment = dns.rrset.from_text(owner, 300, 'IN', 'TXT', '"bitcoin:?lno=lno1qqqq"')
        nsec = dns.rrset.from_text(cut, 300, 'IN', 'NSEC', 'z. NS RRSIG NSEC')
        not_cut = dns.rrset.from_text(cut, 300, 'IN', 'NSEC', 'z. TXT RRSIG NSEC')
        tampered = dns.rrset.from_text(cut, 300, 'IN', 'NSEC', 'z. NS RRSIG NSEC AAAA')
        ds = dns.rrset.from_text(cut, 300, 'IN', 'DS', '12345 253 2 ' + '00'*32)
        hashed = dns.dnssec.nsec3_hash(cut, b'', 0, 1)
        nsec3 = dns.rrset.from_text(hashed+'.', 300, 'IN', 'NSEC3',
                                   '1 0 0 - ' + '0'*32 + ' NS')
        # A signed covering Opt-Out interval is not an exact delegation proof.
        root_hash = dns.dnssec.nsec3_hash(root, b'', 0, 1)
        optout = dns.rrset.from_text(root_hash+'.', 300, 'IN', 'NSEC3',
                                    f'1 1 0 - {root_hash} NS SOA DNSKEY RRSIG')
        def sign(rr):
            return dns.rrset.from_rdata(rr.name, rr.ttl,
                        dns.dnssec.sign(rr, private, root, key, lifetime=3600))
        sigs = {label: sign(rr) for label, rr in [('key', keys), ('soa', soa),
                ('nsec', nsec), ('not_cut', not_cut), ('ds', ds), ('nsec3', nsec3),
                ('optout', optout)]}
        state = {'case': 'nsec'}
        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                packet, sock = self.request
                q = dns.message.from_wire(packet)
                r = dns.message.make_response(q)
                r.flags |= dns.flags.AA | dns.flags.RA | dns.flags.AD
                question = q.question[0]
                if question.name == root and question.rdtype == dns.rdatatype.DNSKEY:
                    r.answer.extend([keys, sigs['key']])
                elif question.name == owner and question.rdtype == dns.rdatatype.TXT:
                    r.answer.append(payment)
                elif question.name == cut and question.rdtype == dns.rdatatype.DS:
                    case = state['case']
                    if case == 'ds':
                        r.answer.extend([ds, sigs['ds']])
                    else:
                        rr = {'nsec': nsec, 'not_cut': not_cut, 'tampered': tampered,
                              'nsec3': nsec3, 'optout': optout}[case]
                        signature = sigs['nsec' if case == 'tampered' else case]
                        r.authority.extend([soa, sigs['soa'], rr, signature])
                else:
                    r.set_rcode(dns.rcode.REFUSED)
                sock.sendto(r.to_wire(), self.client_address)
        with tempfile.TemporaryDirectory() as d, socketserver.UDPServer(('127.0.0.1',0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                anchor = Path(d)/'key'
                anchor.write_text(f'. IN DNSKEY {key}\n')
                forward = f'127.0.0.1@{server.server_address[1]}'
                for case, expected in [('nsec', True), ('nsec3', True), ('not_cut', False),
                                       ('ds', False), ('tampered', False), ('optout', False)]:
                    with self.subTest(case=case):
                        state['case'] = case
                        with NativeResolver(anchor, _test_forward=forward) as r:
                            result = r.query(cut, 'DS')
                            self.assertEqual(prove_exact_unsigned_delegation(r, cut), expected,
                                             (case, result.summary(), str(result.message)))
                            if expected:
                                with self.assertRaises(ResolutionError):
                                    resolve_with(r, [owner])
                                self.assertEqual(resolve_candidate_with(r, [owner], unsigned_domain=cut),
                                                 PaymentCandidate('lno1qqqq', 'unsigned_delegation'))
                            else:
                                with self.assertRaises(ResolutionError):
                                    resolve_candidate_with(r, [owner], unsigned_domain=cut)
            finally:
                server.shutdown()
                thread.join()

    def test_real_native_validation_and_forged_ad_bit(self):
        if not ctypes.util.find_library('unbound'):
            if os.environ.get('BOLT12_REQUIRE_NATIVE_DNSSEC_TESTS') == '1':
                self.fail('libunbound is required for native DNSSEC tests')
            self.skipTest('libunbound not installed; run native tests in application image')
        # Isolated synthetic root, not an Internet trust anchor. No public DNS.
        private = ec.generate_private_key(ec.SECP256R1())
        key = dns.dnssec.make_dnskey(private.public_key(), 'ECDSAP256SHA256', flags=257)
        root = dns.name.root
        keys = dns.rrset.from_rdata(root, 300, key)
        txt = dns.rrset.from_text('test-payment.', 300, 'IN', 'TXT', '"bitcoin:?lno=lno1qqqq"')
        changed = dns.rrset.from_text('test-payment.', 300, 'IN', 'TXT', '"bitcoin:?lno=lno1zzzz"')
        def sign(rr):
            return dns.rrset.from_rdata(rr.name, rr.ttl,
                        dns.dnssec.sign(rr, private, root, key, lifetime=3600))
        key_sig, txt_sig = sign(keys), sign(txt)
        alias = dns.rrset.from_text('alias-payment.', 300, 'IN', 'CNAME', 'test-payment.')
        nsec = dns.rrset.from_text('test-payment.', 300, 'IN', 'NSEC', 'z. TXT RRSIG NSEC')
        soa = dns.rrset.from_text('.', 300, 'IN', 'SOA', 'ns. hostmaster. 1 60 60 60 60')
        alias_sig, nsec_sig, soa_sig = sign(alias), sign(nsec), sign(soa)
        dname = dns.rrset.from_text('alias-tree.', 300, 'IN', 'DNAME', 'payment-tree.')
        synth = dns.rrset.from_text('alice.alias-tree.', 300, 'IN', 'CNAME', 'alice.payment-tree.')
        dest = dns.rrset.from_text('alice.payment-tree.', 300, 'IN', 'TXT', '"bitcoin:?lno=lno1qqqq"')
        dname_sig, dest_sig = sign(dname), sign(dest)
        absent = dns.name.from_text('missing-payment.')
        denial = dns.rrset.from_text(absent, 300, 'IN', 'NSEC', 'z. A RRSIG NSEC')
        denial_sig = sign(denial)
        state = {'tampered': False, 'queries': []}
        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                packet, sock = self.request
                q = dns.message.from_wire(packet)
                r = dns.message.make_response(q)
                r.flags |= dns.flags.AA | dns.flags.RA | dns.flags.AD
                question = q.question[0]
                state['queries'].append((str(question.name), question.rdtype))
                if question.name == root and question.rdtype == dns.rdatatype.DNSKEY:
                    r.answer.extend([keys, key_sig])
                elif question.name == txt.name and question.rdtype == dns.rdatatype.TXT:
                    r.answer.extend([changed if state['tampered'] else txt, txt_sig])
                elif question.name == alias.name and question.rdtype == dns.rdatatype.TXT:
                    r.answer.extend([alias, alias_sig, txt, txt_sig])
                elif question.name == synth.name and question.rdtype == dns.rdatatype.TXT:
                    r.answer.extend([dname, dname_sig, synth, dest, dest_sig])
                elif question.name == dest.name and question.rdtype == dns.rdatatype.TXT:
                    r.answer.extend([dest, dest_sig])
                elif question.name == absent and question.rdtype == dns.rdatatype.TXT:
                    r.authority.extend([soa, soa_sig, denial, denial_sig])
                elif question.name == txt.name and question.rdtype == dns.rdatatype.A:
                    r.authority.extend([soa, soa_sig, nsec, nsec_sig])
                else:
                    r.set_rcode(dns.rcode.REFUSED)
                sock.sendto(r.to_wire(), self.client_address)
        with tempfile.TemporaryDirectory() as d, socketserver.UDPServer(('127.0.0.1',0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                anchor = Path(d)/'key'
                anchor.write_text(f'. IN DNSKEY {key}\n')
                forward = f'127.0.0.1@{server.server_address[1]}'
                with NativeResolver(anchor, _test_forward=forward) as r:
                    result = r.query('test-payment.', 'TXT')
                    self.assertEqual(result.status, 'secure', (result.summary(),state['queries']))
                    self.assertEqual(result.count, 1)
                    chain = StrongChain(r, r.anchors)
                    self.assertTrue(chain.verify_exact(result.message.resolve_chaining().answer, result.message.answer))
                    self.assertEqual(resolve_with(r, [txt.name]), 'lno1qqqq')
                    self.assertEqual(r.query('alias-payment.', 'TXT').status, 'secure')
                    self.assertEqual(resolve_with(r, [alias.name]), 'lno1qqqq')
                    dresult = r.query(synth.name, 'TXT')
                    self.assertEqual(dresult.status, 'secure', (dresult.summary(), str(dresult.message)))
                    self.assertEqual(resolve_with(r, [synth.name]), 'lno1qqqq')
                    nresult = r.query(absent, 'TXT')
                    self.assertEqual(nresult.status, 'secure_absence', (nresult.summary(), str(nresult.message)))
                    self.assertEqual(resolve_with(r, [absent, txt.name]), 'lno1qqqq')
                    self.assertEqual(r.query('test-payment.', 'A').status, 'secure_absence')
                state['tampered'] = True
                with NativeResolver(anchor, _test_forward=forward) as r:
                    result = r.query('test-payment.', 'TXT')
                    self.assertEqual(result.status, 'bogus', (result.summary(),state['queries']))
                    with self.assertRaises(ResolutionError):
                        resolve_with(r, [txt.name])
            finally:
                server.shutdown()
                thread.join()


if __name__ == '__main__':
    unittest.main()
