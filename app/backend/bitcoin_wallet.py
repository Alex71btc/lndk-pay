"""Small bounded Bitcoin/BIP21/PSBT decoder used to verify wallet responses.

No amounts are calculated with binary floating point. Signing stays in LND.
"""
import base64
import hashlib
import re
from decimal import Decimal
from io import BytesIO
from urllib.parse import urlsplit, parse_qsl, unquote

MAX_MONEY = 21_000_000 * 100_000_000


def sha256d(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def take(stream, size):
    if size > 4_000_000:
        raise ValueError('Oversized Bitcoin data')
    raw = stream.read(size)
    if len(raw) != size:
        raise ValueError('Truncated Bitcoin data')
    return raw


def compact(stream):
    value = take(stream, 1)[0]
    if value < 253:
        return value
    width = {253: 2, 254: 4, 255: 8}[value]
    result = int.from_bytes(take(stream, width), 'little')
    if result < {253: 253, 254: 65536, 255: 2**32}[value]:
        raise ValueError('Non-canonical compact integer')
    return result


def varbytes(stream):
    return take(stream, compact(stream))


def transaction(raw):
    stream = BytesIO(raw)
    version = take(stream, 4)
    witness = raw[4:6] == b'\x00\x01'
    if witness:
        take(stream, 2)
    body_start = stream.tell()
    count = compact(stream)
    if not 0 < count <= 10000:
        raise ValueError('Invalid input count')
    inputs = []
    for _ in range(count):
        txid = take(stream, 32)[::-1].hex()
        index = int.from_bytes(take(stream, 4), 'little')
        script = varbytes(stream)
        sequence = take(stream, 4)
        inputs.append({'outpoint': f'{txid}:{index}', 'script': script.hex(), 'sequence': sequence.hex()})
    count = compact(stream)
    if not 0 < count <= 10000:
        raise ValueError('Invalid output count')
    outputs = []
    for _ in range(count):
        amount = int.from_bytes(take(stream, 8), 'little')
        if amount > MAX_MONEY:
            raise ValueError('Invalid output amount')
        outputs.append({'amount_sat': amount, 'script': varbytes(stream).hex()})
    body_end = stream.tell()
    if witness:
        for _ in inputs:
            for _ in range(compact(stream)):
                varbytes(stream)
    locktime = take(stream, 4)
    if stream.read(1):
        raise ValueError('Trailing Bitcoin data')
    stripped = version + raw[body_start:body_end] + locktime
    return {'inputs': inputs, 'outputs': outputs, 'version': version.hex(), 'locktime': locktime.hex(),
            'txid': sha256d(stripped)[::-1].hex(), 'vsize': (len(stripped) * 3 + len(raw) + 3) // 4}


def psbt(encoded):
    stream = BytesIO(base64.b64decode(encoded, validate=True))
    if take(stream, 5) != b'psbt\xff':
        raise ValueError('Invalid PSBT')
    def mapping():
        entries = {}
        while True:
            key = varbytes(stream)
            if not key:
                return entries
            if key in entries:
                raise ValueError('Duplicate PSBT key')
            entries[key] = varbytes(stream)
    globals_ = mapping()
    tx = transaction(globals_[b'\x00'])
    total = 0
    input_values = []
    for inp in tx['inputs']:
        data = mapping()
        if b'\x01' in data:
            utxo = BytesIO(data[b'\x01'])
            amount = int.from_bytes(take(utxo, 8), 'little')
            varbytes(utxo)
            if utxo.read(1):
                raise ValueError('Invalid witness UTXO')
        elif b'\x00' in data:
            previous = transaction(data[b'\x00'])
            txid, index = inp['outpoint'].split(':')
            if previous['txid'] != txid:
                raise ValueError('Mismatched previous transaction')
            amount = previous['outputs'][int(index)]['amount_sat']
        else:
            raise ValueError('Missing PSBT input value')
        if not 0 <= amount <= MAX_MONEY:
            raise ValueError('Invalid input value')
        total += amount
        input_values.append(amount)
    for _ in tx['outputs']:
        mapping()
    if stream.read(1):
        raise ValueError('Trailing PSBT data')
    tx['fee_sat'] = total - sum(o['amount_sat'] for o in tx['outputs'])
    if not 0 <= tx['fee_sat'] <= MAX_MONEY:
        raise ValueError('Invalid fee')
    tx['input_values'] = input_values
    return tx


def address_script(address, network):
    if network not in {'mainnet', 'testnet', 'testnet4', 'signet', 'regtest'}:
        raise ValueError('Unknown Bitcoin network')
    if address.lower().startswith(('bc1', 'tb1', 'bcrt1')):
        if address != address.lower() and address != address.upper():
            raise ValueError('Mixed-case Bitcoin address')
        address = address.lower()
        hrp, data = address.rsplit('1', 1)
        expected = 'bc' if network == 'mainnet' else 'bcrt' if network == 'regtest' else 'tb'
        if hrp != expected or len(address) > 90 or len(data) < 7:
            raise ValueError('Address belongs to a different network')
        alphabet = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'
        values = [alphabet.index(c) for c in data]
        chk = 1
        for value in [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + values:
            top = chk >> 25
            chk = (chk & 0x1ffffff) << 5 ^ value
            for index, generator in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)):
                if top >> index & 1:
                    chk ^= generator
        version = values[0]
        if version > 16 or chk != (1 if version == 0 else 0x2bc830a3):
            raise ValueError('Invalid address checksum')
        bits = acc = 0
        program = bytearray()
        for value in values[1:-6]:
            acc = (acc << 5) | value
            bits += 5
            if bits >= 8:
                bits -= 8
                program.append((acc >> bits) & 255)
        if bits >= 5 or (acc << (8-bits)) & 255 or not 2 <= len(program) <= 40 or (version == 0 and len(program) not in (20, 32)):
            raise ValueError('Invalid witness program')
        return bytes([0 if version == 0 else version+80, len(program)]) + program
    alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
    if not 26 <= len(address) <= 35:
        raise ValueError('Invalid Bitcoin address')
    number = 0
    for char in address:
        number = number * 58 + alphabet.index(char)
    decoded = b'\0' * (len(address) - len(address.lstrip('1'))) + number.to_bytes((number.bit_length()+7)//8, 'big')
    if len(decoded) != 25 or sha256d(decoded[:-4])[:4] != decoded[-4:]:
        raise ValueError('Invalid address checksum')
    pkh, sh = (0, 5) if network == 'mainnet' else (111, 196)
    if decoded[0] == pkh:
        return b'\x76\xa9\x14' + decoded[1:21] + b'\x88\xac'
    if decoded[0] == sh:
        return b'\xa9\x14' + decoded[1:21] + b'\x87'
    raise ValueError('Address belongs to a different network')


def dust_limit(script):
    """Default relay dust floor for a validated payment script, in sats."""
    raw = bytes.fromhex(script)
    witness = len(raw) >= 4 and raw[0] in (0, *range(81, 97)) and raw[1] == len(raw) - 2
    return 3 * (8 + 1 + len(raw) + (67 if witness else 148))


def decode_payment_target(target, network):
    """Validate an address/BIP21 without preparing or sending a transaction."""
    if not isinstance(target, str) or len(target) > 2000:
        raise ValueError('Invalid Bitcoin target')
    address = target.strip()
    amount = None
    lightning = None
    if address.lower().startswith('bitcoin:'):
        if re.search(r'%(?![a-fA-F0-9]{2})', address):
            raise ValueError('Invalid BIP21 encoding')
        uri = urlsplit(address)
        if uri.netloc or uri.fragment:
            raise ValueError('Invalid BIP21 URI')
        address = unquote(uri.path)
        pairs = parse_qsl(uri.query, keep_blank_values=True)
        params = dict(pairs)
        if len(params) != len(pairs) or any(k.startswith('req-') for k in params):
            raise ValueError('Unsupported BIP21 parameters')
        if 'lightning' in params and 'lno' in params:
            raise ValueError('Ambiguous Lightning parameters')
        lightning = params.get('lightning', params.get('lno'))
        if lightning is not None:
            lightning = re.sub(r'^lightning:', '', lightning, flags=re.I)
            if not re.fullmatch(r'(?:lnbc|lntb|lnbcrt|lno1)[a-zA-Z0-9]+', lightning, re.I):
                raise ValueError('Invalid Lightning target')
            prefix = 'lnbc' if network == 'mainnet' else 'lnbcrt' if network == 'regtest' else 'lntb'
            if not lightning.lower().startswith('lno1') and not lightning.lower().startswith(prefix):
                raise ValueError('Lightning invoice belongs to a different network')
            if network == 'mainnet' and lightning.lower().startswith('lnbcrt'):
                raise ValueError('Lightning invoice belongs to a different network')
        if 'amount' in params:
            if not re.fullmatch(r'\d+(?:\.\d{1,8})?', params['amount']):
                raise ValueError('Invalid BIP21 amount')
            amount = int(Decimal(params['amount']) * 100_000_000)
            if not 0 < amount <= MAX_MONEY:
                raise ValueError('Invalid BIP21 amount')
    script = address_script(address, network)
    address = address.lower() if address.lower().startswith(('bc1', 'tb1', 'bcrt1')) else address
    return {'address': address, 'amount_sat': amount, 'script': script.hex(), 'lightning': lightning}


def payment_target(target, amount_sat, network):
    decoded = decode_payment_target(target, network)
    if decoded['amount_sat'] is not None:
        if amount_sat is not None and amount_sat != decoded['amount_sat']:
            raise ValueError('BIP21 amount differs from entered amount')
        amount_sat = decoded['amount_sat']
    if isinstance(amount_sat, bool) or not isinstance(amount_sat, int) or not 0 < amount_sat <= MAX_MONEY:
        raise ValueError('Invalid Bitcoin amount')
    return decoded['address'], amount_sat, decoded['script']
