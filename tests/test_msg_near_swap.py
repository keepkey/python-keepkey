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
    return {0: 'Bitcoin', 2: 'Litecoin', 3: 'Dogecoin', 5: 'Dash', 60: NETWORKS.get(asset, 'Ethereum'),
            133: 'Zcash', 144: 'Ripple', 145: 'BitcoinCash', 195: 'TRON',
            501: 'Solana', 607: 'TON'}[path[1] & 0x7fffffff] + ' Account #0'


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
                self.assertEqual(self.load(order), expected)
        external = dict(ORDERS['eth-ua'], refund=[])
        self.assertEqual(self.load(external)[-1], ('REFUND NOT THIS KEEPKEY',
                                                  external['terms']['refundTo']))

    def test_deposits(self):
        # Sign once per source asset, including tokens absent from the device table.
        sources = {name.split('-')[0]: name for name in ORDERS}
        del sources['usdtton']  # review only, the device has no jetton transfer form
        sources['eth'] = 'eth-zec'
        for source, name in sources.items():
            with self.subTest(pair=name):
                order = ORDERS[name]
                q, path = order['terms'], order['refund']
                address = q['depositAddress']
                if source in COINS:
                    sign = utxo(self.client, COINS[source], path, address, int(q['amount']))
                else:
                    msg = payment(source, path, q)
                    sign = lambda: self.client.call(msg)
                baseline, result = self.capture(sign)
                self.assertTrue(baseline)
                self.load(order)
                pages, signed = self.capture(sign)
                self.assertEqual(signed, result)
                amount = q['amountInFormatted']
                if '.' in amount:
                    amount = amount.rstrip('0').rstrip('.')
                symbol = (q['originAsset'] if source in ('usdcbase', 'usdcop') else
                          SYMBOLS.get(source, source.upper()))
                body = '~ Verified deposit\nSend %s %s' % (amount, symbol)
                expected = ([body, address] if source in ('usdcbase', 'usdcop')
                            else [body + '\n' + address])
                start = pages.index(('NEAR 1CLICK', expected[0]))
                end = start + len(expected)
                self.assertEqual(pages[start:end], [('NEAR 1CLICK', text) for text in expected])
                self.assertEqual(pages[:start] + pages[end:], baseline)
                self.assertEqual(self.capture(sign)[0], baseline)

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
