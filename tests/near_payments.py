"""Offline test payments. Expired or dummy chain state, no RPC or broadcast."""
import base64
import hashlib
import struct

from keepkeylib import messages_ethereum_pb2 as eth, messages_ripple_pb2 as xrp
from keepkeylib import messages_ton_pb2 as ton, messages_solana_pb2 as sol
from keepkeylib import messages_tron_pb2 as trx, types_pb2 as t
from keepkeylib.tools import b58decode

EVM = dict(eth=1, base=8453, op=10, arb=42161, pol=137, bnb=56, avax=43114,
           gno=100, abs=2741, bera=80094, monad=143, xlayer=196, plasma=9745,
           adi=36900, scroll=534352, usdceth=1, usdcbase=8453, usdcop=10)


def script_type(path):
    return {49: t.SPENDP2SHWITNESS, 84: t.SPENDWITNESS, 86: t.SPENDTAPROOT}.get(
        path[0] & 0x7fffffff if path else 0, t.SPENDADDRESS)


def ata(owner, program, mint):
    # The first off-curve PDA, independently of the firmware's Ed25519 code.
    p = 2**255 - 19
    d = -121665 * pow(121666, p-2, p) % p
    associated = b58decode('ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL', 32)
    for bump in reversed(range(256)):
        h = hashlib.sha256(owner + program + mint + bytes([bump]) +
                           associated + b'ProgramDerivedAddress').digest()
        y = int.from_bytes(h, 'little') & (2**255 - 1)
        if pow((y*y-1)*(d*y*y+1), (p-1)//2, p) == p-1:
            return h
    raise ValueError('No ATA')


def ton_payment(path, dest, amount):
    def cell(bits, child=b''):
        size = len(bits)
        padded = (bits + '1' + '0'*7)[:(size+7)//8*8]
        data = int(padded, 2).to_bytes(len(padded)//8, 'big')
        ref = bytes(2) + child if child else b''
        return hashlib.sha256(bytes([bool(child), size//8+len(data)]) + data + ref).digest()

    n = (amount.bit_length()+7)//8
    account = int.from_bytes(base64.urlsafe_b64decode(dest)[1:34], 'big')
    tx = ton.TonSignTx(address_n=path, to_address=dest, seqno=1,
                       expire_at=1700000000, bounce=True, amount=amount)
    internal = cell('011000' + '100' + format(account, '0264b') +
                    f'{n:04b}{amount:0{8*n}b}' + '0'*107)
    tx.raw_tx = cell(f'{698983191:032b}{tx.expire_at:032b}{tx.seqno:032b}{3:016b}', internal)
    return tx


def tron_payment(path, sender, dest, amount, token):
    def var(n):
        return bytes([n]) if n < 128 else bytes([128 | (n & 127)]) + var(n >> 7)

    def field(tag, value):
        if isinstance(value, int):
            return var(tag << 3) + var(value)
        return var(tag << 3 | 2) + var(len(value)) + value

    payload = field(1, b58decode(sender, 25)[:21])
    target = b58decode(dest, 25)[:21]
    if token:
        payload += field(2, b58decode('TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t', 25)[:21])
        payload += field(4, bytes.fromhex('a9059cbb') + bytes(12) + target[1:] + amount.to_bytes(32, 'big'))
    else:
        payload += field(2, target) + field(3, amount)
    url = b'type.googleapis.com/protocol.' + (b'TriggerSmartContract' if token else b'TransferContract')
    contract = field(1, 31 if token else 1) + field(2, field(1, url) + field(2, payload))
    raw = (field(1, b'\xab\xcd') + field(4, b'B'*8) + field(8, 1700000000000) +
           field(11, contract) + field(14, 1699999990000))
    return trx.TronSignTx(address_n=path, raw_data=raw + (field(18, 30000000) if token else b''))


def payment(source, path, terms):
    dest, sender, amount = terms['depositAddress'], terms['refundTo'], int(terms['amount'])
    if source in EVM:
        tx = eth.EthereumSignTx(address_n=path, chain_id=EVM[source], nonce=b'\x1f'+b'\xff'*6,
                                gas_price=b'\x77\x35\x94\x00', gas_limit=b'R\x08', type=0,
                                to=bytes.fromhex(dest[2:]), value=amount.to_bytes((amount.bit_length()+7)//8, 'big'))
        if source.startswith('usdc'):
            tx.data_initial_chunk = bytes.fromhex('a9059cbb') + bytes(12) + tx.to + amount.to_bytes(32, 'big')
            tx.data_length = 68
            tx.value = b''
            tx.gas_limit = b'\x01\x38\x80'
            asset = terms['originAsset']
            tx.to = (b58decode(asset.rsplit('_', 1)[1], 20) if source == 'usdcop'
                     else bytes.fromhex(asset.split('-0x')[1][:40]))
        return tx
    if source == 'xrp':
        return xrp.RippleSignTx(address_n=path, fee=100, sequence=25, flags=0x80000000,
                                payment=xrp.RipplePayment(amount=amount, destination=dest))
    if source in ('trx', 'usdttrx'):
        return tron_payment(path, sender, dest, amount, source != 'trx')
    if source == 'ton':
        return ton_payment(path, dest, amount)
    if source in ('sol', 'usdcsol'):
        owner, key = b58decode(dest, 32), b58decode(sender, 32)
        if source == 'sol':
            raw = bytes([0, 1, 0, 1, 3]) + key + owner + bytes(64)
            raw += bytes([1, 2, 2, 0, 1, 12]) + struct.pack('<IQ', 2, amount)
        else:
            mint = b58decode('EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', 32)
            program = b58decode('TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA', 32)
            raw = bytes([0, 1, 0, 2, 5]) + key + b'0'*32 + ata(owner, program, mint) + mint + program
            raw += bytes(32) + bytes([1, 4, 4, 1, 3, 2, 0, 10, 12]) + struct.pack('<QB', amount, 6)
        return sol.SolanaSignTx(address_n=path, raw_tx=raw)
    raise ValueError(source)
