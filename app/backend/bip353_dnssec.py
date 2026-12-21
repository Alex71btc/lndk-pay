"""Strict BIP353 payment resolver, using libunbound's local DNSSEC validation.

No trust in the system resolver or remote AD bit. A short-lived worker bounds
native work and prevents a stalled lookup from blocking the application.
Unsigned compatibility is opt-in and returns an explicitly unauthenticated
candidate; the payment API must separately authorize its use.
"""
import base64
import ctypes as C
import ctypes.util
from dataclasses import dataclass
import json
import ipaddress
import os
import tempfile
import hashlib
import hmac
import secrets
import time
from pathlib import Path
import subprocess
import sys
import re
import threading

import dns.message
import dns.dnssec
import dns.name
import dns.rdatatype
import dns.rdataset
import dns.rcode
import dns.flags


class ProbeError(RuntimeError):
    pass


class UBResult(C.Structure):
    # Public struct ub_result in libunbound(3), not a private library struct.
    _fields_ = [
        ('qname', C.c_char_p), ('qtype', C.c_int), ('qclass', C.c_int),
        ('data', C.POINTER(C.c_void_p)), ('len', C.POINTER(C.c_int)),
        ('canonname', C.c_char_p), ('rcode', C.c_int),
        ('answer_packet', C.c_void_p), ('answer_len', C.c_int),
        ('havedata', C.c_int), ('nxdomain', C.c_int), ('secure', C.c_int),
        ('bogus', C.c_int), ('why_bogus', C.c_char_p),
        ('was_ratelimited', C.c_int), ('ttl', C.c_int),
    ]


@dataclass(frozen=True)
class Result:
    status: str
    rcode: str
    count: int
    message: object = None

    def summary(self):
        return {'status': self.status, 'rcode': self.rcode, 'records': self.count}


def classify(*, secure, bogus, rcode, havedata, count):
    if bogus:
        return 'bogus'
    if rcode not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
        return 'unavailable'
    if (rcode == dns.rcode.NXDOMAIN and havedata) or bool(count) != bool(havedata):
        return 'unavailable'
    if secure:
        return 'secure' if havedata else 'secure_absence'
    # Insecure is deliberately NOT called unsigned: unsupported algorithms,
    # unsigned delegations and other conditions require further distinction.
    return 'insecure_unclassified'


# Deployment-owned settings only: never accept a forwarder from a payment,
# DNS response, HTTP request or untrusted application configuration.
DOT_CA_BUNDLE = '/etc/ssl/certs/ca-certificates.crt'
DOT_PORT = 853


def _dot_forward_address(address, hostname):
    if not isinstance(address, str) or not isinstance(hostname, str):
        raise ProbeError('DoT requires an IP address and TLS hostname')
    try:
        ip = ipaddress.ip_address(address)
    except ValueError as exc:
        raise ProbeError('invalid DoT IP address') from exc
    if getattr(ip, 'scope_id', None) is not None or ip.is_unspecified or ip.is_multicast:
        raise ProbeError('invalid DoT IP address')
    # Strict ASCII DNS name, no config syntax, escapes or IP-only TLS identity.
    if (len(hostname) > 253 or '.' not in hostname or
            any(not re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', label)
                for label in hostname.split('.')) or
            not re.search(r'[a-zA-Z]', hostname.rsplit('.', 1)[-1])):
        raise ProbeError('invalid DoT TLS hostname')
    return f'{ip}@{DOT_PORT}#{hostname.lower()}'


def _resolver_for_deployment(anchor):
    mode = os.environ.get('BOLT12_PAY_DNSSEC_TRANSPORT', 'recursive')
    if mode == 'recursive':
        return NativeResolver(anchor)
    if mode == 'dot':
        return NativeResolver(
            anchor, mode='dot',
            dot_address=os.environ.get('BOLT12_PAY_DNSSEC_DOT_ADDRESS'),
            dot_hostname=os.environ.get('BOLT12_PAY_DNSSEC_DOT_HOSTNAME'),
        )
    raise ProbeError('unknown transport mode')


class NativeResolver:
    def __init__(self, anchor, mode='recursive', *, dot_address=None, dot_hostname=None, _test_forward=None):
        self.ctx = None
        if mode not in ('recursive', 'dot') or (_test_forward is not None and mode != 'recursive'):
            raise ProbeError('invalid transport mode')
        forward = _dot_forward_address(dot_address, dot_hostname) if mode == 'dot' else None
        path = Path(anchor)
        self.anchors = load_root_anchors(path)
        name = ctypes.util.find_library('unbound')
        if not name:
            raise ProbeError('libunbound missing')
        self.lib = C.CDLL(name)
        ptr = C.c_void_p
        result_ptr = C.POINTER(UBResult)
        for fn, args, restype in [
            ('ub_ctx_create', [], ptr), ('ub_ctx_delete', [ptr], None),
            ('ub_ctx_set_option', [ptr, C.c_char_p, C.c_char_p], C.c_int),
            ('ub_ctx_add_ta_file', [ptr, C.c_char_p], C.c_int),
            ('ub_ctx_set_fwd', [ptr, C.c_char_p], C.c_int),
            ('ub_resolve', [ptr, C.c_char_p, C.c_int, C.c_int, C.POINTER(result_ptr)], C.c_int),
            ('ub_resolve_free', [result_ptr], None),
        ]:
            f = getattr(self.lib, fn)
            f.argtypes, f.restype = args, restype
        self.ctx = self.lib.ub_ctx_create()
        if not self.ctx:
            raise ProbeError('libunbound context failed')
        try:
            for k, v in [('module-config:', 'validator iterator'),
                         ('val-permissive-mode:', 'no'),
                         ('harden-dnssec-stripped:', 'yes'),
                         ('val-sig-skew-min:', '0'), ('val-sig-skew-max:', '0'),
                         ('qname-minimisation:', 'yes'),
                         ('verbosity:', '0'),
                         ('msg-cache-size:', '1m'), ('rrset-cache-size:', '2m'),
                         ('key-cache-size:', '1m')]:
                self._option(k, v)
            self._check(self.lib.ub_ctx_add_ta_file(self.ctx, str(path).encode()), 'trust anchor')
            if _test_forward is not None:
                self._option('do-not-query-localhost:', 'no')
                self._check(self.lib.ub_ctx_set_fwd(self.ctx, _test_forward.encode()), 'test forwarder')
            elif mode == 'dot':
                self._configure_dot(forward)
        except BaseException:
            self.close()
            raise

    def _configure_dot(self, forward):
        # Do not use the platform resolver or a plaintext fallback. The TLS
        # name is mandatory, in addition to the system CA trust bundle.
        ca = Path(DOT_CA_BUNDLE)
        if not ca.is_file() or not ca.stat().st_size:
            raise ProbeError('DoT CA bundle missing or empty')
        configure = self.lib.ub_ctx_config
        configure.argtypes = [C.c_void_p, C.c_char_p]
        configure.restype = C.c_int
        # Only the validated numeric address and DNS hostname are interpolated.
        config = (
            f'server:\n    tls-cert-bundle: "{DOT_CA_BUNDLE}"\n'
            'forward-zone:\n    name: "."\n'
            '    forward-tls-upstream: yes\n    forward-first: no\n'
            f'    forward-addr: {forward}\n'
        )
        with tempfile.TemporaryDirectory(prefix='bolt12-dnssec-') as tmp:
            path = Path(tmp) / 'unbound.conf'
            path.write_text(config, encoding='ascii')
            self._check(configure(self.ctx, str(path).encode()), 'DoT configuration')

    @staticmethod
    def _check(code, label):
        if code:
            raise ProbeError(f'{label} failed ({code})')

    def _option(self, k, v):
        self._check(self.lib.ub_ctx_set_option(self.ctx, k.encode(), v.encode()), k)

    def close(self):
        if self.ctx:
            self.lib.ub_ctx_delete(self.ctx)
            self.ctx = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def query(self, name, rdtype):
        name = dns.name.from_text(name) if isinstance(name, str) else name
        rdtype = dns.rdatatype.RdataType.make(rdtype)
        result = C.POINTER(UBResult)()
        try:
            self._check(self.lib.ub_resolve(self.ctx, name.to_text().encode('ascii'), int(rdtype), 1,
                                            C.byref(result)), 'lookup')
            if not result:
                raise ProbeError('empty resolver result')
            r = result.contents
            rcode = dns.rcode.to_text(r.rcode)
            if r.bogus:
                return Result('bogus', rcode, 0)
            if r.rcode not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
                return Result('unavailable', rcode, 0)
            if not r.answer_packet or not 12 <= r.answer_len <= 65535:
                raise ProbeError('missing or invalid DNS packet')
            message = dns.message.from_wire(C.string_at(r.answer_packet, r.answer_len))
            if (not message.flags & dns.flags.QR or message.flags & dns.flags.TC
                    or message.rcode() != r.rcode or len(message.question) != 1
                    or message.question[0].name != name or message.question[0].rdtype != rdtype
                    or message.question[0].rdclass != 1):
                raise ProbeError('response question or status mismatch')
            answer = message.resolve_chaining().answer
            count = len(answer) if answer is not None else 0
            status = classify(secure=r.secure, bogus=r.bogus, rcode=r.rcode,
                              havedata=r.havedata, count=count)
            # Cross-check the selected RRset against the RDATA returned by
            # libunbound, not an arbitrary answer-section record. This does not
            # make unsigned data authenticated. TXT and
            # DNSKEY RDATA have no compressed names and can be compared byte-for-byte.
            if ((status == 'secure' and rdtype in (dns.rdatatype.TXT, dns.rdatatype.DNSKEY))
                    or (status == 'insecure_unclassified' and r.havedata and rdtype == dns.rdatatype.TXT)):
                if not r.data or not r.len or count > 256:
                    raise ProbeError('invalid validated RDATA')
                values = []
                for i in range(count):
                    if not r.data[i] or not 1 <= r.len[i] <= 65535:
                        raise ProbeError('invalid validated RDATA length')
                    values.append(C.string_at(r.data[i], r.len[i]))
                if r.data[count] or sorted(values) != sorted(item.to_wire() for item in answer):
                    raise ProbeError('validated RDATA mismatch')
            return Result(status, rcode, count, message)
        finally:
            if result:
                self.lib.ub_resolve_free(result)


def _bitmap_has(record, rdtype):
    window, bit = divmod(int(rdtype), 256)
    octet, offset = divmod(bit, 8)
    return any(w == window and octet < len(bits) and
               bits[octet] & (0x80 >> offset) for w, bits in record.windows)


def _strong_key(key):
    if int(key.algorithm) not in (8, 10, 13, 14, 15, 16):
        return False
    if int(key.algorithm) in (8, 10):
        # RFC 3110 RSA DNSKEY: one-byte exponent length, or zero followed
        # by a two-byte length, then exponent and unsigned modulus.
        raw = key.key
        if not raw:
            return False
        start = 1 if raw[0] else 3
        if len(raw) < start:
            return False
        exp_len = raw[0] if start == 1 else int.from_bytes(raw[1:3], 'big')
        if not exp_len or start + exp_len >= len(raw):
            return False
        return int.from_bytes(raw[start + exp_len:], 'big').bit_length() >= 1024
    return True



def load_root_anchors(path):
    """Accept only supported root anchors from the trusted image package.

    This is a format/policy check, not an authenticity check of the file itself.
    Package/image provenance is the source of trust; never learn anchors from DNS.
    """
    try:
        import dns.zone
        path = Path(path)
        if not path.is_file() or not 1 <= path.stat().st_size <= 65536:
            raise ProbeError('root trust anchor missing or invalid size')
        zone = dns.zone.from_text('$TTL 3600\n' + path.read_text(), origin='.',
                                  relativize=False, check_origin=False)
        anchors = []
        for name, dataset in zone.iterate_rdatasets():
            if name != dns.name.root or dataset.rdclass != 1:
                raise ProbeError('non-root trust anchor')
            for record in dataset:
                if dataset.rdtype == dns.rdatatype.DNSKEY:
                    if not _strong_key(record) or record.protocol != 3 or not record.flags & 256:
                        raise ProbeError('unsupported root DNSKEY')
                elif dataset.rdtype == dns.rdatatype.DS:
                    if int(record.algorithm) not in (8, 10, 13, 14, 15, 16) or (
                            int(record.digest_type) not in (2, 4)):
                        raise ProbeError('unsupported root DS')
                else:
                    raise ProbeError('unexpected root anchor record')
                anchors.append(record)
        if not 1 <= len(anchors) <= 16:
            raise ProbeError('invalid root trust anchor count')
        return tuple(anchors)
    except ProbeError:
        raise
    except Exception as exc:
        raise ProbeError('root trust anchor could not be parsed') from exc


class StrongChain:
    """Independently establish a strong signature path for exact RRsets.

    Uses dnspython's signature/DS implementations, not new cryptography. Unbound
    remains responsible for DNS resolution and denial/alias semantics.
    The additional policy checks exact signed RRsets, including DNAME
    synthesis and the denial records returned by the native validator.
    Positive wildcard expansions also require a strong same-zone denial proof.
    """
    def __init__(self, resolver, anchors):
        self.resolver = resolver
        self.anchors = tuple(anchors)
        self.keys = {}
        self.active = set()
        self.queries = 0

    def _answer(self, name, rdtype):
        self.queries += 1
        if self.queries > 48:
            raise ProbeError('strong proof query limit')
        result = self.resolver.query(name, rdtype)
        if result.status != 'secure' or result.message is None:
            raise ProbeError('strong proof requires secure data')
        rr = result.message.resolve_chaining().answer
        if (rr is None or rr.name != name or rr.rdtype != dns.rdatatype.RdataType.make(rdtype)
                or rr.rdclass != 1 or not 1 <= len(rr) <= 64 or len(rr) != result.count):
            raise ProbeError('invalid strong proof RRset')
        return rr, result.message.answer

    @staticmethod
    def _signatures(rr, section, *, expanded=False):
        if len(section) > 64:
            raise ProbeError('strong proof section limit')
        found = [sig for signatures in section if signatures.name == rr.name
                 and signatures.rdclass == 1 and signatures.rdtype == dns.rdatatype.RRSIG
                 and signatures.covers == rr.rdtype for sig in signatures]
        if len(found) > 16:
            raise ProbeError('strong proof signature limit')
        labels = len(rr.name.labels) - 1
        if rr.name.is_wild():
            labels -= 1
        return [sig for sig in found if int(sig.algorithm) in (8, 10, 13, 14, 15, 16)
                and (sig.labels == labels or (expanded and 0 <= sig.labels < labels))]

    @staticmethod
    def _verify(rr, sig, keys):
        if not keys:
            return False
        try:
            dns.dnssec.validate_rrsig(rr, sig, {sig.signer: dns.rdataset.from_rdata_list(rr.ttl, keys)})
            return True
        except (dns.exception.DNSException, ValueError, ImportError):
            return False

    @staticmethod
    def _matches(name, key, anchors):
        for record in anchors:
            if record.rdtype == dns.rdatatype.DNSKEY and record == key:
                return True
            if record.rdtype == dns.rdatatype.DS and int(record.digest_type) in (2, 4):
                try:
                    if dns.dnssec.make_ds(name, key, record.digest_type, validating=True) == record:
                        return True
                except (dns.exception.DNSException, ValueError):
                    continue
        return False

    def zone_keys(self, name):
        if name in self.keys:
            return self.keys[name]
        if name in self.active or len(self.active) >= 16:
            raise ProbeError('strong proof recursion limit')
        self.active.add(name)
        try:
            rr, section = self._answer(name, 'DNSKEY')
            candidates = [k for k in rr if _strong_key(k) and k.protocol == 3 and k.flags & 256
                          and not k.flags & 128]
            if name == dns.name.root:
                anchors = self.anchors
            else:
                ds, ds_section = self._answer(name, 'DS')
                if not self.verify_exact(ds, ds_section, parent_only=True):
                    raise ProbeError('no strong parent DS signature')
                anchors = tuple(ds)
            trusted = [k for k in candidates if self._matches(name, k, anchors)]
            if not any(sig.signer == name and self._verify(rr, sig, trusted)
                       for sig in self._signatures(rr, section)):
                raise ProbeError('no strong DNSKEY signature path')
            self.keys[name] = candidates
            return candidates
        finally:
            self.active.remove(name)

    def verify_exact(self, rr, section, *, parent_only=False):
        for sig in self._signatures(rr, section):
            if (not rr.name.is_subdomain(sig.signer)
                    or (parent_only and sig.signer == rr.name)):
                continue
            try:
                if self._verify(rr, sig, self.zone_keys(sig.signer)):
                    return True
            except ProbeError:
                continue
        return False

    @staticmethod
    def _covers(start, end, target):
        # Open circular interval; the owner and next owner themselves exist.
        if target == start or target == end:
            return False
        return start < target < end if start < end else target > start or target < end

    def _wildcard_proven(self, rr, sig, authority):
        # RFC 4035 5.3.4 / RFC 5155 8.8. The wildcard signature supplies
        # the candidate closest encloser; a same-zone authenticated denial
        # must exclude the next closer name. Unbound must ALSO have validated
        # the complete answer (including denial semantics and zone cuts).
        closest = dns.name.Name(rr.name.labels[-(sig.labels + 1):])
        next_closer = dns.name.Name(rr.name.labels[-(sig.labels + 2):])
        if not closest.is_subdomain(sig.signer):
            return False
        for proof in authority:
            if (proof.rdclass != 1 or len(proof) != 1 or
                    proof.rdtype not in (dns.rdatatype.NSEC, dns.rdatatype.NSEC3)):
                continue
            item = next(iter(proof))
            if proof.rdtype == dns.rdatatype.NSEC:
                if (not proof.name.is_subdomain(sig.signer) or
                        not item.next.is_subdomain(sig.signer) or
                        item.next.is_subdomain(next_closer) or
                        (_bitmap_has(item, dns.rdatatype.NS) and
                         not _bitmap_has(item, dns.rdatatype.SOA) and
                         next_closer.is_subdomain(proof.name)) or
                        (_bitmap_has(item, dns.rdatatype.DNAME) and
                         next_closer.is_subdomain(proof.name))):
                    continue
                covers = self._covers(proof.name, item.next, next_closer)
            else:
                # No Opt-Out or unknown flags: such intervals cannot prove
                # the absence of an unsigned delegation. Bound hash work.
                if (item.algorithm != 1 or item.flags != 0 or item.iterations > 150 or
                        proof.name.parent() != sig.signer or len(item.next) != 20):
                    continue
                try:
                    start = base64.b32hexdecode(proof.name.labels[0].upper())
                    target = base64.b32hexdecode(dns.dnssec.nsec3_hash(
                        next_closer, item.salt, item.iterations, item.algorithm))
                except ValueError:
                    continue
                covers = len(start) == 20 and self._covers(start, item.next, target)
            if covers and any(p.signer == sig.signer and self._verify(
                    proof, p, self.zone_keys(sig.signer))
                    for p in self._signatures(proof, authority)):
                return True
        return False

    def verify_positive(self, rr, answer, authority):
        if self.verify_exact(rr, answer):
            return True
        if rr.rdtype not in (dns.rdatatype.TXT, dns.rdatatype.CNAME) or rr.name.is_wild():
            return False
        for sig in self._signatures(rr, answer, expanded=True):
            if sig.labels >= len(rr.name.labels) - 1 or not rr.name.is_subdomain(sig.signer):
                continue
            try:
                if (self._verify(rr, sig, self.zone_keys(sig.signer)) and
                        self._wildcard_proven(rr, sig, authority)):
                    return True
            except ProbeError:
                continue
        return False

    def verify_response(self, result, name):
        """Require strong signatures for the actual TXT resolution path.

        Only accept a response already classified secure by libunbound. The
        native validator checks zone cuts, DNS alias and denial semantics;
        this independent policy never authorizes a result it rejected.
        Require the returned proof RRsets themselves to have strong paths.
        Fail closed if the native packet does not contain those RRsets.
        """
        message = result.message
        if (result.status not in ('secure', 'secure_absence') or message is None
                or len(message.question) != 1 or message.question[0].name != name
                or message.question[0].rdtype != dns.rdatatype.TXT
                or message.question[0].rdclass != 1 or len(message.answer) > 64
                or len(message.authority) > 64):
            return False
        path = message.resolve_chaining()
        current = name
        for cname in path.cnames:
            if cname.name != current or cname.rdclass != 1 or len(cname) != 1:
                return False
            target = next(iter(cname)).target
            # DNAME processing synthesizes an unsigned CNAME. Authorize that
            # CNAME only through the exact signed DNAME and exact suffix rewrite.
            dnames = [rr for rr in message.answer if rr.rdtype == dns.rdatatype.DNAME
                      and rr.name != current and current.is_subdomain(rr.name)]
            if dnames:
                if len(dnames) != 1:
                    return False
                dname = dnames[0]
                if (dname.rdclass != 1 or len(dname) != 1 or not
                        self.verify_exact(dname, message.answer)):
                    return False
                rewritten = current.relativize(dname.name).concatenate(next(iter(dname)).target)
                if rewritten != target:
                    return False
            elif not self.verify_positive(cname, message.answer, message.authority):
                return False
            current = target
        if current != path.canonical_name:
            return False
        if result.status == 'secure':
            rr = path.answer
            return (rr is not None and rr.name == current and rr.rdclass == 1
                    and rr.rdtype == dns.rdatatype.TXT and 1 <= len(rr) <= 64
                    and len(rr) == result.count and self.verify_positive(rr, message.answer, message.authority))
        if path.answer is not None or result.count != 0:
            return False
        # Native validation supplies the denial semantics. Require a strong
        # path for every supplied denial RRset and SOA; never trust a bare
        # secure_absence flag or permit a legacy fallback on missing proof.
        denials = [rr for rr in message.authority if rr.rdtype in
                   (dns.rdatatype.NSEC, dns.rdatatype.NSEC3)]
        soas = [rr for rr in message.authority if rr.rdtype == dns.rdatatype.SOA]
        if not denials or len(soas) != 1 or not current.is_subdomain(soas[0].name):
            return False
        return all(rr.rdclass == 1 and len(rr) == 1 and
                   self.verify_exact(rr, message.authority) for rr in denials + soas)


def prove_exact_unsigned_delegation(resolver, name):
    """Check a single candidate cut; never equate generic insecure with unsigned.

    Requires authenticated DS NODATA and an independently verified, exact
    parent-zone NSEC/NSEC3 bitmap with NS present and DS/SOA absent. An
    Opt-Out covering interval, NXDOMAIN, wildcard, or unsupported algorithm
    cannot establish this result. This is intentionally conservative and
    requires a strong parent-zone signature chain to the trusted root.
    """
    name = dns.name.from_text(name) if isinstance(name, str) else name
    if not name.is_absolute() or name == dns.name.root:
        return False
    try:
        result = resolver.query(name, 'DS')
        if (result.status != 'secure_absence' or result.rcode != 'NOERROR'
                or result.count != 0 or result.message is None):
            return False
        message = result.message
        if message.answer or len(message.authority) > 64:
            return False
        chain = StrongChain(resolver, resolver.anchors)
        for rr in message.authority:
            if rr.rdclass != 1 or len(rr) != 1 or rr.rdtype not in (
                    dns.rdatatype.NSEC, dns.rdatatype.NSEC3):
                continue
            record = next(iter(rr))
            if (not _bitmap_has(record, dns.rdatatype.NS)
                    or _bitmap_has(record, dns.rdatatype.DS)
                    or _bitmap_has(record, dns.rdatatype.SOA)):
                continue
            for signatures in message.authority:
                if (signatures.name != rr.name or signatures.rdclass != 1
                        or signatures.rdtype != dns.rdatatype.RRSIG
                        or signatures.covers != rr.rdtype or len(signatures) > 16):
                    continue
                for sig in signatures:
                    signer = sig.signer
                    if (signer == name or not name.is_subdomain(signer)
                            or sig.labels != len(rr.name.labels) - 1
                            or int(sig.algorithm) not in (8, 10, 13, 14, 15, 16)):
                        continue
                    if rr.rdtype == dns.rdatatype.NSEC:
                        if rr.name != name:
                            continue
                    else:
                        # Only an exact hashed owner is accepted, not a
                        # covering interval (including NSEC3 Opt-Out).
                        if record.algorithm != 1 or record.flags not in (0, 1) or record.iterations > 150:
                            continue
                        hashed = dns.dnssec.nsec3_hash(name, record.salt,
                                                      record.iterations, record.algorithm)
                        if rr.name != dns.name.from_text(hashed, origin=signer):
                            continue
                    try:
                        if chain._verify(rr, sig, chain.zone_keys(signer)):
                            return True
                    except ProbeError:
                        continue
        return False
    except (ProbeError, dns.exception.DNSException, ValueError, TypeError, ImportError):
        return False



# Only fixed application-owned settings are used in payment resolution.
ROOT_ANCHOR = '/usr/share/dns/root.key'
TIMEOUT_SECONDS = 25
_SLOTS = threading.BoundedSemaphore(2)


class ResolutionError(ValueError):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


ERRORS = {
    'bogus': 'BIP353 DNSSEC validation failed',
    'insecure_unclassified': 'BIP353 address is not DNSSEC authenticated',
    'unavailable': 'BIP353 DNSSEC validation unavailable',
    'missing': 'No BIP353 payment record found',
    'invalid': 'Invalid human-readable address format',
    'ambiguous': 'Multiple BIP353 payment records',
    'invalid_record': 'Invalid or unsupported BIP353 payment record',
}


def payment_names(address):
    # DNS names must be constructed as labels, not arbitrary DNS presentation
    # strings containing escape sequences or embedded dots in the username.
    if not isinstance(address, str) or len(address) > 254 or address.count('@') != 1:
        raise ResolutionError('invalid', ERRORS['invalid'])
    user, domain = address.lower().split('@')
    if not re.fullmatch(r'[a-z0-9_+-]{1,63}', user):
        raise ResolutionError('invalid', ERRORS['invalid'])
    if '.' not in domain or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                               for label in domain.split('.')):
        raise ResolutionError('invalid', ERRORS['invalid'])
    try:
        return [dns.name.from_text(f'{user}.user._bitcoin-payment.{domain}.'),
                dns.name.from_text(f'{user}._bitcoin-payment.{domain}.')]
    except (ValueError, dns.exception.DNSException) as exc:
        raise ResolutionError('invalid', ERRORS['invalid']) from exc


@dataclass(frozen=True)
class PaymentCandidate:
    offer: str
    status: str


def _unsigned_candidate(resolver, name, result, domain):
    # The exception is deliberately narrow: exact positive TXT at the original
    # owner, below an authenticated unsigned cut at the address domain itself.
    # Never follow an unauthenticated alias or an insecure negative answer.
    if (domain is None or not name.is_subdomain(domain) or name == domain
            or result.rcode != 'NOERROR' or result.message is None
            or not 1 <= result.count <= 64):
        return None
    message = result.message
    path = message.resolve_chaining()
    rr = path.answer
    if (path.canonical_name != name or path.cnames or rr is None or rr.name != name
            or rr.rdtype != dns.rdatatype.TXT or rr.rdclass != 1
            or len(rr) != result.count or len(message.answer) != 1):
        return None
    if not prove_exact_unsigned_delegation(resolver, domain):
        return None
    return rr


def resolve_candidate_with(resolver, names, *, unsigned_domain=None):
    from backend.bip353_records import select_offer, PaymentRecordError
    chain = None
    for name in names:
        result = resolver.query(name, 'TXT')
        if result.status == 'insecure_unclassified' and unsigned_domain is not None:
            records = _unsigned_candidate(resolver, name, result, unsigned_domain)
            if records is None:
                raise ResolutionError(result.status, ERRORS[result.status])
            status = 'unsigned_delegation'
        elif result.status in ('secure', 'secure_absence'):
            if chain is None:
                chain = StrongChain(resolver, resolver.anchors)
            if not chain.verify_response(result, name):
                raise ResolutionError('bogus', ERRORS['bogus'])
            if result.status == 'secure_absence':
                continue
            records = result.message.resolve_chaining().answer
            status = 'secure'
        else:
            raise ResolutionError(result.status, ERRORS.get(result.status, ERRORS['unavailable']))
        try:
            offer = select_offer(records)
        except PaymentRecordError as exc:
            code = 'ambiguous' if exc.status_code == 409 else 'invalid_record'
            raise ResolutionError(code, ERRORS[code]) from exc
        if offer is not None:
            if status == 'unsigned_delegation' and len(offer) > 4096:
                raise ResolutionError('invalid_record', ERRORS['invalid_record'])
            return PaymentCandidate(offer, status)
        if status != 'secure':
            # Unauthenticated absence is not a basis for a legacy/LNURL fallback.
            raise ResolutionError('insecure_unclassified', ERRORS['insecure_unclassified'])
    raise ResolutionError('missing', ERRORS['missing'])


def resolve_with(resolver, names):
    return resolve_candidate_with(resolver, names).offer


class UnsignedConfirmations:
    """Bounded, one-use confirmations for an explicit unauthenticated payment.

    This is not a DNS trust assertion. Bind the exact session, recipient, amount,
    wallet, note and displayed offer; no persisted grants or automatic retries.
    """
    def __init__(self, *, capacity=128, ttl=120):
        self.capacity = capacity
        self.ttl = ttl
        self._entries = {}
        self._lock = threading.Lock()

    @staticmethod
    def fingerprint(value):
        return hashlib.sha256(json.dumps(value, ensure_ascii=False,
            separators=(',', ':')).encode('utf-8')).hexdigest()

    def issue(self, binding, offer):
        now = time.monotonic()
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._entries = {key: val for key, val in self._entries.items() if val[0] > now}
            if len(self._entries) >= self.capacity:
                raise ProbeError('unsigned confirmation capacity reached')
            self._entries[token] = (now + self.ttl, self.fingerprint(binding), self.fingerprint(offer))
        return token

    def consume(self, token, binding):
        with self._lock:
            value = self._entries.get(token)
            if not value:
                return None
            expires, expected, offer_digest = value
            if expires <= time.monotonic():
                self._entries.pop(token, None)
                return None
            if not hmac.compare_digest(expected, self.fingerprint(binding)):
                return None
            self._entries.pop(token, None)
            return offer_digest


def _worker(address, allow_unsigned=False, canonical_only=False):
    try:
        names = payment_names(address)
        if canonical_only:
            names = names[:1]
        domain = dns.name.from_text(address.lower().split('@')[1] + '.') if allow_unsigned else None
        with _resolver_for_deployment(ROOT_ANCHOR) as resolver:
            candidate = resolve_candidate_with(resolver, names, unsigned_domain=domain)
            result = {'status': candidate.status, 'offer': candidate.offer}
    except ResolutionError as exc:
        result = {'status': exc.status}
    except Exception:
        result = {'status': 'unavailable'}
    print(json.dumps(result), flush=True)


def resolve_candidate(address, *, allow_unsigned=False, canonical_only=False):
    payment_names(address)  # Reject malformed names before starting a worker.
    if not _SLOTS.acquire(blocking=False):
        raise ResolutionError('unavailable', ERRORS['unavailable'])
    try:
        args = [sys.executable, '-m', 'backend.bip353_dnssec', address]
        if canonical_only is True:
            args.append('canonical-only')
            allow_unsigned = False
        elif allow_unsigned is True:
            args.append('allow-unsigned')
        completed = subprocess.run(
            args, cwd=Path(__file__).resolve().parent.parent,
            capture_output=True, timeout=TIMEOUT_SECONDS, check=True,
        )
        if len(completed.stdout) > 70000:
            raise ValueError('oversized worker result')
        data = json.loads(completed.stdout)
        status = data['status']
        if status == 'secure' or (status == 'unsigned_delegation' and allow_unsigned is True):
            offer = data.get('offer')
            if isinstance(offer, str) and re.fullmatch(r'lno1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]+', offer):
                return PaymentCandidate(offer, status)
            raise ValueError('invalid worker offer')
        raise ResolutionError(status if status in ERRORS else 'unavailable', ERRORS.get(status, ERRORS['unavailable']))
    except ResolutionError:
        raise
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        raise ResolutionError('unavailable', ERRORS['unavailable']) from exc
    finally:
        _SLOTS.release()


def resolve(address):
    return resolve_candidate(address).offer


def resolve_publication(address):
    # Verify the canonical TXT owner only, never the legacy fallback or unsigned exception.
    return resolve_candidate(address, canonical_only=True).offer


if __name__ == '__main__':
    _worker(sys.argv[1], sys.argv[2:] == ['allow-unsigned'], sys.argv[2:] == ['canonical-only'])
