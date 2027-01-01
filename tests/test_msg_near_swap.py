"""Unfunded historical 1Click orders for the public emulator wallet only."""
import hashlib
import json
import re
import struct
from pathlib import Path
from unittest.mock import patch

import common
from keepkeylib import messages_pb2 as proto, types_pb2 as t
from keepkeylib.client import CallException
from near_payments import payment, script_type

ORDERS = json.loads((Path(__file__).parent / 'fixtures/near-swap-orders.json').read_text())
COINS = {'btc': 'Bitcoin', 'bch': 'BitcoinCash', 'doge': 'Dogecoin',
         'ltc': 'Litecoin', 'dash': 'Dash', 'zec': 'Zcash'}
DECIMALS = dict.fromkeys(COINS, 8)
DECIMALS.update(eth=18, base=18, ton=9, sol=9, xrp=6, trx=6, near=24,
                usdcsol=6, usdcbase=6, ua=8, zecext=8)
SYMBOLS = dict(ua='ZEC', zecext='ZEC', ton='GRAM', near='nep141:wrap.near',
               base='ETH', arb='ETH', op='ETH', gno='xDAI', usdceth='USDC', usdcsol='USDC', usdttrx='USDT', usdtton='USDT')


def units(raw, places):
    n = raw.zfill(places + 1)
    return (n[:-places] + '.' + n[-places:]).rstrip('0').rstrip('.')


NETWORKS = dict(base='Base', usdcbase='Base', arb='Arbitrum', op='Optimism',
                usdcop='Optimism', gno='Gnosis', bnb='BNB Chain', pol='Polygon',
                avax='Avalanche')


def account(path, asset):
    if len(path) == 3 and path[1] == 0x80000000 + 607:
        return "m/44'/607'/%d'" % (path[2] & 0x7fffffff)
    return {0: 'Bitcoin', 2: 'Litecoin', 3: 'Dogecoin', 5: 'Dash', 60: NETWORKS.get(asset, 'Ethereum'),
            133: 'Zcash', 144: 'Ripple', 145: 'BitcoinCash', 195: 'TRON',
            501: 'Solana', 607: 'TON'}[path[1] & 0x7fffffff] + ' Account #0'


def deposit_pages(name):
    """The verified deposit page(s): order review shows them first, and a
    payment of exactly that amount there shows them instead of its own page."""
    q, source = ORDERS[name]['terms'], name.split('-')[0]
    amount = q['amountInFormatted']
    if '.' in amount:
        amount = amount.rstrip('0').rstrip('.')
    symbol = (q['originAsset'] if source in ('usdcbase', 'usdcop') else
              SYMBOLS.get(source, source.upper()))
    body = '~ Verified deposit\nSend %s %s' % (amount, symbol)
    if source in NETWORKS:
        body += ' on ' + NETWORKS[source]
    address = q['depositAddress']
    texts = ([body, address] if source in ('usdcbase', 'usdcop')
             else [body + '\n' + address])
    return [('NEAR 1CLICK', text) for text in texts]


REFUSAL = (t.Failure_ActionCancelled, 'Refused: not the signed 1Click payment')
REFUSED = ('This request does not match the signed 1Click order. '
           'Nothing is signed.')


def utxo(client, coin, path, address, amount):
    # Synthetic previous output paying this wallet. No explorer or live funds.
    value = amount + 10000
    key = client.get_public_node(path, coin_name=coin).node.public_key
    digest = hashlib.new('ripemd160', hashlib.sha256(key).digest()).digest()
    script = b'\x76\xa9\x14' + digest + b'\x88\xac'
    prev = t.TransactionType(version=1, lock_time=0)
    prev.inputs.add(prev_hash=bytes(32), prev_index=0xffffffff,
                    script_sig=b'\x01\x01', sequence=0xffffffff)
    prev.bin_outputs.add(amount=value, script_pubkey=script)
    raw = (struct.pack('<IB', 1, 1) + bytes(32) + b'\xff'*4 + b'\x02\x01\x01' +
           b'\xff'*4 + struct.pack('<BQB', 1, value, len(script)) + script + bytes(4))
    txid = hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1]
    inp = t.TxInputType(address_n=path, prev_hash=txid, prev_index=0,
                        script_type=script_type(path), amount=value)
    out = t.TxOutputType(address=address, amount=amount, script_type=t.PAYTOADDRESS)

    def sign():
        with patch.object(client, 'tx_api') as api:
            api.get_tx.return_value = prev
            return client.sign_tx(coin, [inp], [out])
    return sign


class TestNearSwap(common.KeepKeyTest):
    def setUp(self):
        super().setUp()
        self.requires_fullFeature()
        self.requires_firmware('7.17.0')
        self.requires_release_capability('near-swap-order')
        self.requires_release_capability('near-swap-matched')
        self.setup_mnemonic_allallall()

    def capture(self, action):
        pages = []
        original = self.client.callback_ButtonRequest

        def capture(btn):
            pages.append(self.client.debug.read_confirm_text())
            return original(btn)

        with patch.object(self.client, 'callback_ButtonRequest', capture):
            result = action()
        # Reassemble the renderer's numbered pages, checking sequence and title.
        screens = []
        while pages:
            title, body = pages.pop(0)
            numbered = re.fullmatch(r'(.*) 1/(\d+)', title)
            if numbered:
                title, n = numbered.groups()
                for i in range(2, int(n) + 1):
                    page, more = pages.pop(0)
                    self.assertEqual(page, f'{title} {i}/{n}')
                    body += more
            screens.append((title, body))
        return screens, result

    def load(self, order):
        p, r = order['payout'], order['refund']
        proof = json.dumps(order['terms'], separators=(',', ':'), sort_keys=True).encode()
        screens, result = self.capture(lambda: self.client.near_swap_order(
            proof, bytes.fromhex(order['signature']), p, script_type(p), r, script_type(r)))
        self.assertIsInstance(result, proto.Success)
        return screens

    def test_reviews(self):
        self.assertEqual(len(ORDERS), 48)
        for name, order in ORDERS.items():
            with self.subTest(pair=name):
                source, dest = name.split('-')[:2]
                if dest.startswith('btc'):
                    dest = 'btc'
                q = order['terms']
                p = order['payout']
                symbol = (q['destinationAsset'] if dest == 'usdcbase' else
                          SYMBOLS.get(dest, dest.upper()))
                if dest in NETWORKS:
                    symbol += ' on ' + NETWORKS[dest]
                body = 'Receive min %s %s\n' % (units(q['minAmountOut'], DECIMALS[dest]), symbol)
                if p:
                    body += '~ ' + account(p, dest) + '\n'
                title = 'NEAR SWAP PAYOUT' if p else 'PAYOUT NOT THIS KEEPKEY'
                refund = 'Refund ~ ' + account(order['refund'], source)
                if dest == 'zecext':
                    expected = [(title, body + q['recipient'] + '\n' + refund)]
                else:
                    texts = ([body.rstrip('\n'), q['recipient']] if dest == 'usdcbase'
                             else [body + q['recipient']])
                    expected = [(title, text) for text in texts] + [('NEAR SWAP REFUND', refund)]
                self.assertEqual(self.load(order), deposit_pages(name) + expected)
        external = dict(ORDERS['eth-ua'], refund=[])
        self.assertEqual(self.load(external)[-1], ('REFUND NOT THIS KEEPKEY',
                                                  external['terms']['refundTo']))

    def signer(self, name, delta=0):
        order = ORDERS[name]
        q, path, source = order['terms'], order['refund'], name.split('-')[0]
        amount = int(q['amount']) + delta
        if source in COINS:
            return utxo(self.client, COINS[source], path, q['depositAddress'], amount)
        msg = payment(source, path, dict(q, amount=str(amount)))
        return lambda: self.client.call(msg)

    def assertSigned(self, source, result):
        # The signer's terminal reply carries its whole signature.
        if source in COINS:
            signatures, serialized = result
            self.assertTrue(serialized)
            self.assertTrue(signatures and all(signatures))
            return
        kind = {'xrp': 'RippleSignedTx', 'trx': 'TronSignedTx',
                'usdttrx': 'TronSignedTx', 'ton': 'TonSignedTx',
                'sol': 'SolanaSignedTx', 'usdcsol': 'SolanaSignedTx'}.get(
                    source, 'EthereumTxRequest')
        self.assertEqual(type(result).__name__, kind)
        if kind == 'EthereumTxRequest':
            self.assertTrue(result.HasField('signature_v'))
            self.assertEqual((len(result.signature_r), len(result.signature_s)),
                             (32, 32))
        elif kind == 'RippleSignedTx':
            sig = result.signature  # DER: SEQUENCE of two INTEGERs
            self.assertTrue(len(sig) >= 8 and sig[0] == 0x30 and
                            sig[1] + 2 == len(sig), sig.hex())
            self.assertTrue(result.serialized_tx)
        else:
            self.assertEqual(len(result.signature),
                             65 if kind == 'TronSignedTx' else 64)

    def test_deposits(self):
        # Sign once per source asset, including tokens absent from the device table.
        sources = {name.split('-')[0]: name for name in ORDERS}
        del sources['usdtton']  # review only, the device has no jetton transfer form
        sources['eth'] = 'eth-zec'
        for source, name in sources.items():
            with self.subTest(pair=name):
                order = ORDERS[name]
                sign = self.signer(name)
                baseline, result = self.capture(sign)
                self.assertTrue(baseline)
                self.assertSigned(source, result)
                self.load(order)
                pages, signed = self.capture(sign)
                self.assertSigned(source, signed)
                self.assertEqual(signed, result)
                expected = deposit_pages(name)
                start = pages.index(expected[0])
                end = start + len(expected)
                self.assertEqual(pages[start:end], expected)
                # The deposit page replaced the signer's own output page.
                rest = pages[:start] + pages[end:]
                replaced = [i for i in range(len(baseline))
                            if baseline[:i] + baseline[i + 1:] == rest]
                self.assertTrue(replaced, (rest, baseline))
                self.assertIn('Send ', ''.join(baseline[replaced[0]]))
                self.assertEqual(self.capture(sign)[0], baseline)

    def test_different_amount(self):
        # One unit more or less to the deposit is refused before any
        # signature, and the order is gone afterwards.
        for name in ('btc-eth', 'zec-eth', 'eth-zec', 'pol-eth', 'usdceth-zec',
                     'usdcbase-btc', 'sol-zec', 'usdcsol-eth', 'trx-eth',
                     'usdttrx-eth', 'xrp-eth', 'ton-eth'):
            for delta in (1, -1):
                with self.subTest(pair=name, delta=delta):
                    sign = self.signer(name, delta)
                    self.load(ORDERS[name])
                    failure = []

                    def refused():
                        with self.assertRaises(CallException) as e:
                            sign()
                        failure.append(e.exception.args[:2])
                    pages, _ = self.capture(refused)
                    self.assertEqual(failure, [REFUSAL])
                    self.assertRefused(pages)
                    pages, _ = self.capture(sign)
                    self.assertNotIn('NEAR 1CLICK', [title for title, _ in pages])

    def assertRefused(self, pages):
        # No deposit page; the device's last page says why it refused.
        self.assertNotIn('NEAR 1CLICK', [title for title, _ in pages])
        self.assertEqual(pages[-1], ('NEAR 1CLICK REFUSED', REFUSED))

    def refuse(self, order, sign):
        # Refused before any signature, and both the device and its reply say why.
        self.load(order)
        failure = []

        def refused():
            with self.assertRaises(CallException) as e:
                sign()
            failure.append(e.exception.args[:2])
        pages, _ = self.capture(refused)
        self.assertEqual(failure, [REFUSAL])
        self.assertRefused(pages)

    def test_different_asset(self):
        # The order's amount in another asset of its chain, to its deposit, is
        # refused: a token for a coin order and the coin for a token order,
        # even a token whose payment key the device does not know (USDT on
        # TON).
        usdc = ORDERS['usdceth-zec']['terms']['originAsset']
        for name, source in (('eth-zec', 'usdceth'), ('usdceth-zec', 'eth'),
                             ('sol-zec', 'usdcsol'), ('usdcsol-eth', 'sol'),
                             ('trx-eth', 'usdttrx'), ('usdttrx-eth', 'trx'),
                             ('usdtton-eth', 'ton')):
            with self.subTest(pair=name, paid=source):
                order = ORDERS[name]
                msg = payment(source, order['refund'], dict(order['terms'], originAsset=usdc))
                self.refuse(order, lambda: self.client.call(msg))

    def test_other_moves(self):
        # Data sent to the deposit is not a plain payment of the order: refused.
        order = ORDERS['eth-zec']
        msg = payment('eth', order['refund'], order['terms'])
        msg.data_initial_chunk, msg.data_length = b'\x00', 1
        self.refuse(order, lambda: self.client.call(msg))

    def test_respelled_deposit(self):
        # Another spelling of the deposit is refused, not signed as some other
        # address: letter case, or a destination tag it was not given.
        order = ORDERS['btc-eth']
        q = order['terms']
        self.refuse(order, utxo(self.client, 'Bitcoin', order['refund'],
                                q['depositAddress'].upper(), int(q['amount'])))
        order = ORDERS['xrp-eth']
        msg = payment('xrp', order['refund'], order['terms'])
        msg.payment.destination_tag = 7
        self.refuse(order, lambda: self.client.call(msg))

    def test_wrong_recipient(self):
        for name in ('eth-zec', 'usdceth-zec', 'sol-zec', 'usdcsol-eth',
                     'trx-eth', 'usdttrx-eth', 'ton-eth'):
            order = ORDERS[name]
            q = order['terms']
            msg = payment(name.split('-')[0], order['refund'], dict(q, depositAddress=q['refundTo']))
            self.load(order)
            pages, _ = self.capture(lambda: self.client.call(msg))
            self.assertFalse(any('NEAR 1CLICK' in title for title, _ in pages))

        # Even if the outer contract is the deposit, the token goes elsewhere.
        order = ORDERS['usdceth-zec']
        q = order['terms']
        msg = payment('usdceth', order['refund'], dict(q, depositAddress=q['refundTo']))
        msg.to = bytes.fromhex(q['depositAddress'][2:])
        self.load(order)
        pages, _ = self.capture(lambda: self.client.call(msg))
        self.assertFalse(any('NEAR 1CLICK' in title for title, _ in pages))
