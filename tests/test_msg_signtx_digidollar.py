# This file is part of the KeepKey project.
#
# This library is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License version 3
# as published by the Free Software Foundation.
#
# This library is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Lesser General Public License for more details.
#
# You should have received a copy of the License along with this library.
# If not, see <https://www.gnu.org/licenses/lgpl-3.0.html>.
"""SignTx signs DigiDollar transfers and refuses what could lose DigiDollar.

A zero-value taproot output is how DigiByte carries DigiDollar, and a plain
transaction that spends one burns it. A version whose low 16 bits are 0x0770
marks a DigiDollar transaction. The taproot sighash names no chain, so both
are refused under any coin name, except a DigiByte transfer (0x02000770) on
firmware that reports digidollar-transfer: it proves each carrier input's
cents from its previous transaction and shows the DigiDollar it sends.

The transfers below were signed by this firmware on the "all" seed and are
pinned byte for byte. Their previous transactions are in txcache, captured
with getrawtransaction from two regtest nodes running DigiByte Core v9.26.5
(protocol 92605, /DigiByte:9.26.5/, built from tag v9.26.5, commit
05b50e229db5a3d1fb316c77f3f6c62efa879b96; digibyted sha256
07394a34e97fdd9c69343deea87518a52cb642345f9184f0a8eabf13df95d794):

  T1 df1f1187...288432  Core's senddigidollar: $10.00 to m/86'/20'/0'/0/0
     (output 0), $40.00 change, DGB change, record "DD" 2 1000 4000.
  T2 a0659521...a428ef  5 DGB to m/86'/20'/0'/0/1 (output 1).
     Both in regtest block 703,
     f381493f6ed03313ac252d31f7ece8525f9c4ebf09e3f93d3566ee25b07f83e6.
  T3 5499febe...b85ca2  T3_HEX below, $3.00 to node B with $7.00 change:
     testmempoolaccept allowed (vsize 276, fee 0.1 DGB), then
     sendrawtransaction and generatetoaddress 1 (after setmockoracleprice
     500000 on both nodes) mined it in block 704,
     2736053058c845d00b6c18fdd0ddb81bc241b8546614f2b2ec6b3ecf16df3a26.
     Node B's getdigidollarbalance went from 0 to 300.
  T4 e585c4cd...8a5e8c  T4_HEX below, spends T3's $7.00 change (its second
     carrier): $2.00 to node B, $5.00 change. Accepted the same way and
     mined in block 705,
     611b789ca3b6ba84f1d7417c6ca7ed318aeca8ff010990afb1360941bcba413c;
     node B's balance went from 300 to 500. Core counts T3's record against
     its carriers in order, so accepting T4 is Core reading $7.00 at the
     KeepKey change carrier.

CASE2_HEX and CASE3_HEX were allowed by testmempoolaccept at height 703 and
not broadcast: they spend the same coins as T3.
"""

import copy
import time
import unittest
from binascii import hexlify, unhexlify

import common
import oled_text
import keepkeylib.messages_pb2 as proto
import keepkeylib.types_pb2 as proto_types
from keepkeylib.client import CallException
from keepkeylib.tools import parse_path
from keepkeylib.tx_api import TxApiDigiByte, TxApiInsight
import tx_fixture_manifest

DD_TRANSFER_VERSION = 0x02000770
SETTLE_SECONDS = 0.5

T1 = 'df1f1187eb512d32ab7de905b4e9fd33d00c752e87dc1b2e0b6ccdd18b288432'
T2 = 'a0659521d3c791295a1e11fb627aee731abc303d641ab133dbd01dc51da428ef'
T3 = '5499febe89f4950cc68c99e6276c099cf8578d7d510f1fe38308acfb23b85ca2'
# Node B's RD2hcAww1zr6VrCsGfPvX5xGM2zkqgsV6M4ehZ1PMUBytkzEsE7U, re-encoded
# with the mainnet DD prefix the device takes.
NODE_B = 'DD2NDda9r8SzYkhdcRTM4RMEBTBpxe5UmAnu3CJPntq84eW7ed2L'
NODE_B_KEY = unhexlify(
    '9454ea5716d6e24baed347f03ca855d5795be4de896a4d91ed97902e199a5ac2')
DGB_PAYEE = 'dgb1p0acv0zyr0quqa25cwrgup4qzpuyxetpgrg780aatel98au6yr9zqhay4x8'

T3_HEX = unhexlify(
    '700700020001023284288bd1cd6c0b2e1bdc872e750cd033fde9b405e97dab322d51'
    'eb87111fdf0000000000ffffffffef28a41dc51dd0db33b11a643d30bc1a73ee7a62'
    'fb111e5a2991c7d3219565a00100000000ffffffff04000000000000000022512094'
    '54ea5716d6e24baed347f03ca855d5795be4de896a4d91ed97902e199a5ac2000000'
    '00000000002251207403e38c97dffcc75a0af60fc12f40735d14d6910c0a3c5544da'
    '1cea96ccb85680ce341d00000000225120f3cce28a6a3aa84369a51dcae430b3c367'
    '37b325fdc7500554b16572cd8921b800000000000000000c6a0244440102022c0102'
    'bc0201408747f83d3f892e75ae7cdbbddb3437e84a8e0886c34fa676d0a7f57e45d1'
    'dac337bc8831449fcb0732ddcaa3379b8aa31f4123a8a7b855603d6fce04b275daf7'
    '01407a4974328de287f6f295b3f82d713df311001ab269dc6f00963f57858519682b'
    '9c2fa5ce23a5a5dd9248c9138f8cafd78e343a2b76dd0fed9521a2096ecb2a160000'
    '0000'
)
CASE2_HEX = unhexlify(
    '700700020001023284288bd1cd6c0b2e1bdc872e750cd033fde9b405e97dab322d51'
    'eb87111fdf0000000000ffffffffef28a41dc51dd0db33b11a643d30bc1a73ee7a62'
    'fb111e5a2991c7d3219565a00100000000ffffffff03000000000000000022512094'
    '54ea5716d6e24baed347f03ca855d5795be4de896a4d91ed97902e199a5ac280ce34'
    '1d00000000225120f3cce28a6a3aa84369a51dcae430b3c36737b325fdc7500554b1'
    '6572cd8921b80000000000000000096a024444010202e8030140e8eb864bcc6071d0'
    '486c642a45ec3b87a74fde59ee8d4d80f6df98eba2dc25c3c351b302f13d028b4493'
    'bd69f359bce8644d67a220123dfdd5785098b2d808600140a1b8d94f3d90aaf80098'
    'd944748bcaf06c1a23325265b51231a2114f5ea982945609d78ad1b041482632f474'
    '145f50a00fd9eef502ae8b6db87172162f04e29900000000'
)
CASE3_HEX = unhexlify(
    '700700020001023284288bd1cd6c0b2e1bdc872e750cd033fde9b405e97dab322d51'
    'eb87111fdf0000000000ffffffffef28a41dc51dd0db33b11a643d30bc1a73ee7a62'
    'fb111e5a2991c7d3219565a00100000000ffffffff04000000000000000022512074'
    '03e38c97dffcc75a0af60fc12f40735d14d6910c0a3c5544da1cea96ccb856000000'
    '00000000002251209454ea5716d6e24baed347f03ca855d5795be4de896a4d91ed97'
    '902e199a5ac280ce341d00000000225120f3cce28a6a3aa84369a51dcae430b3c367'
    '37b325fdc7500554b16572cd8921b800000000000000000c6a024444010202bc0202'
    '2c0101406e30b38834644ee85830b80b85929044bcfc3b65804fc545cdd09b79f14c'
    '931e7cdc189e72a109577b728937becaed7db9892c9de569eb9955122f347adc4c07'
    '0140e8b49ba7779e763620839c0e0a510d326762234500d9c1ecb7a7992b3ec0764e'
    '1b51343f96738b942f1279706d9db7dd6e049dff4a76228f8d435ddebacf0cdb0000'
    '0000'
)
T4_HEX = unhexlify(
    '70070002000102a25cb823fbac0883e31f0f517d8d57f89c096c27e6998cc60c95f4'
    '89befe99540100000000ffffffffa25cb823fbac0883e31f0f517d8d57f89c096c27'
    'e6998cc60c95f489befe99540200000000ffffffff04000000000000000022512094'
    '54ea5716d6e24baed347f03ca855d5795be4de896a4d91ed97902e199a5ac2000000'
    '0000000000225120fa2fdd093f343fb4c3dea923f514e731f39c9f25a7997f463dfd'
    'ed8a4621a65900389c1c00000000225120a3f5555a487679fd3072de53f89c7469b9'
    '81869ed938f2fb543666bcfef7a63a00000000000000000c6a024444010202c80002'
    'f401014009442516483ab02f150065b2fefeff535982be074b316c964551cd864631'
    'b515c2d14c77da9c24fa63fd080977693437e78a3fae770467bf8063b20acbfd86c7'
    '0140a70e51b8721cb25ad1b48683dc39ae0fbd2ca60d82a9ca4290535f3e9066a47f'
    'c60dc3686328cddaa3379bc13d2ca182d55c81088bf293a63e68e8ef2df6064c0000'
    '0000'
)


class TestMsgSigntxDigidollar(common.KeepKeyTest):

    def setUp(self):
        super(TestMsgSigntxDigidollar, self).setUp()
        self.requires_fullFeature()
        self.requires_firmware('7.17.0')
        self.requires_release_capability('digidollar-address')
        self.setup_mnemonic_allallall()
        self.home = self._settled_layout()

    def _settled_layout(self):
        layout = bytes(self.client.debug.read_layout())
        for _ in range(20):
            time.sleep(SETTLE_SECONDS)
            current = bytes(self.client.debug.read_layout())
            if current == layout:
                return layout
            layout = current
        self.fail("screen never stopped changing")

    def _sign_tx(self, coin, version=2):
        return self.client.call_raw(proto.SignTx(
            coin_name=coin, inputs_count=1, outputs_count=1, version=version))

    def _taproot_input(self, path, amount):
        return self.client.call_raw(proto.TxAck(tx=proto_types.TransactionType(
            inputs=[proto_types.TxInputType(
                address_n=parse_path(path), prev_hash=b'\x11' * 32,
                prev_index=0, amount=amount,
                script_type=proto_types.SPENDTAPROOT)])))

    def _assert_refused(self, resp, message):
        """A Failure, nothing continues the transaction, and home is shown."""
        self.assertIsInstance(resp, proto.Failure)
        self.assertEqual(resp.code, proto_types.Failure_Other)
        self.assertEqual(resp.message, message)
        self.assertEqual(self._settled_layout(), self.home)
        resp = self._taproot_input("86'/20'/0'/0/0", 1000)
        self.assertIsInstance(resp, proto.Failure)
        self.assertEqual(resp.message, 'Signing not in progress')

    def test_digidollar_version_is_refused(self):
        cases = [('Bitcoin', DD_TRANSFER_VERSION)]
        cases += [('DigiByte', v) for v in (0x01000770, 0x03000770, 0x02010770)]
        if 'digidollar-transfer' not in self.firmware_capabilities():
            cases.append(('DigiByte', DD_TRANSFER_VERSION))
        for coin, version in cases:
            self._assert_refused(self._sign_tx(coin, version),
                                 'DigiDollar transactions are not supported')

    def test_zero_value_taproot_input_is_refused(self):
        for coin, path in (('DigiByte', "86'/20'/0'/0/0"),
                           ('Bitcoin', "86'/0'/0'/0/0"),
                           ('Bitcoin', "86'/20'/0'/0/0")):
            resp = self._sign_tx(coin)
            self.assertIsInstance(resp, proto.TxRequest)
            self.assertEqual(resp.request_type, proto_types.TXINPUT)
            self._assert_refused(self._taproot_input(path, 0),
                                 'Zero-value input may hold DigiDollar')

    def test_one_satoshi_taproot_input_is_accepted(self):
        """Control: the refusal is about the zero value, not the input."""
        self.assertIsInstance(self._sign_tx('DigiByte'), proto.TxRequest)
        resp = self._taproot_input("86'/20'/0'/0/0", 1)
        self.assertIsInstance(resp, proto.TxRequest)
        self.assertEqual(resp.request_type, proto_types.TXOUTPUT)
        self.assertIsInstance(self.client.call_raw(proto.Cancel()),
                              proto.Failure)

    # Transfers.

    def _transfer(self):
        self.requires_release_capability('digidollar-transfer')
        self.client.set_tx_api(TxApiDigiByte)

    def _sign(self, inputs, outputs, tx_api=None, version=DD_TRANSFER_VERSION,
              decline=None, screens=None, debug_processor=None, frames=None):
        """Sign a transfer, pressing no on the `decline` screen; returns
        (screens, serialized tx). Pass `screens` to keep them on a refusal,
        and `frames` to keep each screen's framebuffer."""
        if tx_api is not None:
            self.client.set_tx_api(tx_api)
        if screens is None:
            screens = []
        press = self.client.callback_ButtonRequest

        def record(msg):
            screens.append((msg.code, self.client.debug.read_confirm_text()))
            if frames is not None:
                frames.append(self.client._read_oled_after_settle())
            if msg.code == decline:
                self.client.debug.press_no()
                return proto.ButtonAck()
            return press(msg)

        self.client.callback_ButtonRequest = record
        try:
            _, serialized = self.client.sign_tx(
                'DigiByte', inputs, outputs, version=version,
                debug_processor=debug_processor)
        finally:
            del self.client.callback_ButtonRequest
        return screens, serialized

    def _assert_sign_refused(self, inputs, outputs, message, tx_api=None,
                             code=proto_types.Failure_Other, **sign):
        with self.assertRaises(CallException) as ctx:
            self._sign(inputs, outputs, tx_api, **sign)
        self.assertEqual(tuple(ctx.exception.args), (code, message))
        self.assertEqual(self._settled_layout(), self.home)
        resp = self._taproot_input("86'/20'/0'/0/0", 1000)
        self.assertIsInstance(resp, proto.Failure)
        self.assertEqual(resp.message, 'Signing not in progress')

    def _assert_signed(self, raw, expected, carriers):
        """Parse strictly: one 64-byte key-path signature per input, nothing
        left over, and the bytes Core accepted."""
        pos = [0]

        def take(n):
            self.assertLessEqual(pos[0] + n, len(raw))
            pos[0] += n
            return raw[pos[0] - n:pos[0]]

        def varint():
            first = take(1)[0]
            self.assertLess(first, 0xfd)
            return first

        self.assertEqual(take(4), b'\x70\x07\x00\x02')
        self.assertEqual(take(2), b'\x00\x01')
        n_in = varint()
        for _ in range(n_in):
            take(36)
            self.assertEqual(varint(), 0)
            take(4)
        scripts = []
        for _ in range(varint()):
            amount = int.from_bytes(take(8), 'little')
            scripts.append((amount, take(varint())))
        for _ in range(n_in):
            self.assertEqual(varint(), 1)
            self.assertEqual(varint(), 64)
            take(64)
        self.assertEqual(take(4), b'\x00' * 4)
        self.assertEqual(pos[0], len(raw))
        self.assertEqual(
            [s[:2] for a, s in scripts if a == 0 and len(s) == 34],
            [b'\x51\x20'] * carriers)
        self.assertEqual(hexlify(raw), hexlify(expected))

    @staticmethod
    def _input(path, txid, index, amount):
        return proto_types.TxInputType(
            address_n=parse_path(path), prev_hash=unhexlify(txid),
            prev_index=index, amount=amount,
            script_type=proto_types.SPENDTAPROOT)

    @staticmethod
    def _payee(address=NODE_B, amount=0):
        return proto_types.TxOutputType(
            address=address, amount=amount,
            script_type=proto_types.PAYTOADDRESS)

    @staticmethod
    def _change(path, amount):
        return proto_types.TxOutputType(
            address_n=parse_path(path), amount=amount,
            script_type=proto_types.PAYTOTAPROOT)

    @staticmethod
    def _record(*cents):
        body = b'\x02DD\x01\x02'
        for c in cents:  # minimal CScriptNum pushes: zero is empty
            n = c.to_bytes(c.bit_length() // 8 + 1, 'little') if c else b''
            body += bytes([len(n)]) + n
        return proto_types.TxOutputType(
            amount=0, script_type=proto_types.PAYTOOPRETURN,
            op_return_data=body)

    def _inputs(self):
        return [self._input("86'/20'/0'/0/0", T1, 0, 0),
                self._input("86'/20'/0'/0/1", T2, 1, 500000000)]

    def _screens(self, sent, change, dgb_change, fee='0.1 DGB'):
        screens = [(proto_types.ButtonRequest_ConfirmOutput,
                    ('DigiDollar', 'Send %s to\n%s' % (sent, NODE_B)))]
        if change:
            screens.append((proto_types.ButtonRequest_ConfirmOutput,
                            ('DigiDollar change',
                             '%s stays in this wallet' % change)))
        screens.append((proto_types.ButtonRequest_ConfirmOutput,
                        ('DigiByte change',
                         '%s stays in this wallet' % dgb_change)))
        screens.append((proto_types.ButtonRequest_SignTx,
                        ('DigiDollar', 'Send %s? DigiByte network fee %s' %
                         (sent, fee))))
        return screens

    def test_transfer_with_change(self):
        """T3: $3.00 of T1's $10.00 to node B, $7.00 back to the wallet. The
        payee screen shows the whole address. Declining the last screen
        cancels and ends the signer; the same transfer then signs."""
        self._transfer()
        outputs = [self._payee(), self._change("86'/20'/0'/1/0", 0),
                   self._change("86'/20'/0'/1/1", 490000000),
                   self._record(300, 700)]
        expected = self._screens('$3.00', '$7.00', '4.9 DGB')
        screens = []
        self._assert_sign_refused(
            self._inputs(), outputs, 'Signing cancelled by user.',
            code=proto_types.Failure_ActionCancelled,
            decline=proto_types.ButtonRequest_SignTx, screens=screens)
        self.assertEqual(screens, expected)
        frames = []
        screens, raw = self._sign(self._inputs(), outputs, frames=frames)
        self.assertEqual(screens, expected)
        self.assertTrue(oled_text.shows_address(frames[0], NODE_B))
        self._assert_signed(raw, T3_HEX, 2)
        self.assertIn(b'\x51\x20' + NODE_B_KEY, raw)

    def test_exact_transfer(self):
        """All $10.00 to node B: no DigiDollar change and no DigiDollar
        change screen."""
        self._transfer()
        screens, raw = self._sign(self._inputs(), [
            self._payee(), self._change("86'/20'/0'/1/1", 490000000),
            self._record(1000)])
        self.assertEqual(screens, self._screens('$10.00', None, '4.9 DGB'))
        self._assert_signed(raw, CASE2_HEX, 1)

    def test_change_before_payee(self):
        """The record follows the carriers in order, wherever the payee is."""
        self._transfer()
        screens, raw = self._sign(self._inputs(), [
            self._change("86'/20'/0'/1/0", 0), self._payee(),
            self._change("86'/20'/0'/1/1", 490000000), self._record(700, 300)])
        self.assertEqual(screens, self._screens('$3.00', '$7.00', '4.9 DGB'))
        self._assert_signed(raw, CASE3_HEX, 2)

    def test_spends_keepkey_change(self):
        """T4: T3's change carrier is T3's second, so it proves $7.00."""
        self._transfer()
        screens, raw = self._sign([
            self._input("86'/20'/0'/1/0", T3, 1, 0),
            self._input("86'/20'/0'/1/1", T3, 2, 490000000)], [
            self._payee(), self._change("86'/20'/0'/1/2", 0),
            self._change("86'/20'/0'/1/3", 480000000), self._record(200, 500)])
        self.assertEqual(screens, self._screens('$2.00', '$5.00', '4.8 DGB'))
        self._assert_signed(raw, T4_HEX, 2)

    def test_fee_over_threshold(self):
        """A fee above the usual rate plus Core's 0.1 DGB floor is warned
        about, naming that floor, after the change screens and before the
        last screen, and declining it stops the transfer. Outside a transfer
        there is no floor: a 0.01 DGB fee is warned about with the usual
        text."""
        self._transfer()
        outputs = [self._payee(), self._change("86'/20'/0'/1/0", 0),
                   self._change("86'/20'/0'/1/1", 480000000),
                   self._record(300, 700)]
        fee = proto_types.ButtonRequest_FeeOverThreshold
        warning = 'Really spend %s on fees? %s500 sat/byte.'
        floor = ('DigiDollar transfer fees should be less than 0.1 DGB '
                 'plus ')
        usual = ('Except in times of high network congestion, fees should '
                 'be less than ')
        screens, _ = self._sign(self._inputs(), outputs)
        expected = self._screens('$3.00', '$7.00', '4.8 DGB', fee='0.2 DGB')
        expected.insert(3, (fee, ('Confirm Fee', warning % ('0.2 DGB',
                                                             floor))))
        self.assertEqual(screens, expected)
        cancelled = 'Fee over threshold. Signing cancelled.'
        self._assert_sign_refused(
            self._inputs(), outputs, cancelled,
            code=proto_types.Failure_ActionCancelled, decline=fee)
        screens = []
        self._assert_sign_refused(
            [self._input("86'/20'/0'/0/1", T2, 1, 500000000)],
            [self._payee(DGB_PAYEE, 499000000)], cancelled,
            code=proto_types.Failure_ActionCancelled, version=2, decline=fee,
            screens=screens)
        self.assertEqual(screens[-1],
                         (fee, ('Confirm Fee', warning % ('0.01 DGB', usual))))

    def _variant(self, txid, mutate):
        """T1 changed by `mutate`, under the txid of its own bytes unless
        mutate keeps it, served by a TxApi of its own."""
        data = TxApiDigiByte.fetch_json(None, 'tx', txid)
        data = copy.deepcopy(data)
        keep = mutate(data)
        if not keep:
            raw = tx_fixture_manifest.serialize_insight_transaction(
                data, 'insight_digibyte')
            data['txid'], _ = tx_fixture_manifest.transaction_id(
                'insight_digibyte', raw)

        class Api(TxApiInsight):
            def fetch_json(self, url, resource, resourceid):
                if resourceid not in (data['txid'], T2):
                    raise AssertionError(resourceid)
                if resourceid == T2:
                    return TxApiDigiByte.fetch_json(url, resource, resourceid)
                return copy.deepcopy(data)

        return data['txid'], Api('insight_digibyte', None)

    def test_refuses_unproven_inputs(self):
        self._transfer()
        outputs = [self._payee(), self._change("86'/20'/0'/1/1", 490000000),
                   self._record(1000)]

        def version(v):
            def mutate(data):
                data['version'] = v
            return mutate

        def record_first(data):
            data['vout'].insert(0, data['vout'].pop())

        def tamper(data):
            data['vout'][3]['scriptPubKey']['hex'] = '6a024444010202881302a00f'
            return True

        cases = [
            ('mint source', version(0x01000770), 0,
             'DigiDollar input not proven'),
            ('redeem source', version(0x03000770), 0,
             'DigiDollar input not proven'),
            ('plain source', version(2), 0, 'DigiDollar input not proven'),
            ('record before the carrier', record_first, 1,
             'DigiDollar input not proven'),
            ('record changed, txid kept', tamper, 0,
             'Encountered invalid prevhash 2'),
        ]
        for name, mutate, index, message in cases:
            with self.subTest(name):
                txid, api = self._variant(T1, mutate)
                self._assert_sign_refused(
                    [self._input("86'/20'/0'/0/0", txid, index, 0),
                     self._input("86'/20'/0'/0/1", T2, 1, 500000000)],
                    outputs, message, api)
        with self.subTest('a DigiByte output spent as a carrier'):
            # T3's output 2 is its 4.9 DGB change, claimed here as a
            # zero-value carrier from a transfer.
            self._assert_sign_refused(
                [self._input("86'/20'/0'/1/0", T3, 1, 0),
                 self._input("86'/20'/0'/1/1", T3, 2, 0)],
                [self._payee(), self._record(700)],
                'Input amount does not match prevout', TxApiDigiByte,
                code=proto_types.Failure_SyntaxError)
        with self.subTest('one input proves nothing'):
            self._assert_sign_refused(
                [self._input("86'/20'/0'/0/0", T1, 0, 0)],
                [self._payee(), self._record(1000)],
                'DigiDollar amounts do not balance')

    def test_refuses_other_outputs(self):
        self._transfer()
        dd_change = self._change("86'/20'/0'/1/0", 0)
        dgb_change = self._change("86'/20'/0'/1/1", 490000000)
        foreign = self._change("86'/20'/1'/1/0", 0)
        invalid = 'Invalid DigiDollar transfer'
        cases = [
            ('unbalanced record',
             [self._payee(), dd_change, dgb_change, self._record(300, 600)],
             'DigiDollar amounts do not balance'),
            ('one amount for two carriers',
             [self._payee(), dd_change, dgb_change, self._record(1000)],
             invalid),
            ('99 cents',
             [self._payee(), dd_change, dgb_change, self._record(99, 901)],
             invalid),
            ('10,000,001 cents',
             [self._payee(), dgb_change, self._record(10000001)], invalid),
            ('record not last',
             [self._payee(), self._record(1000), dgb_change], invalid),
            ('second payee',
             [self._payee(), self._payee(), dgb_change, self._record(500, 500)],
             invalid),
            ('DigiByte payee',
             [self._payee(DGB_PAYEE, 100000000),
              self._change("86'/20'/0'/1/1", 390000000), self._record(1000)],
             invalid),
            ('change to another account',
             [self._payee(), foreign, dgb_change, self._record(300, 700)],
             invalid),
        ]
        for name, outputs, message in cases:
            with self.subTest(name):
                self._assert_sign_refused(self._inputs(), outputs, message)

    def test_refuses_duplicate_payment(self):
        """The same DigiDollar payment from other inputs is the duplicate
        warning's case, as for any coin: $3.00 to node B from T1 and T2,
        then $3.00 to node B from T3's outputs."""
        self._transfer()
        self._sign(self._inputs(), [
            self._payee(), self._change("86'/20'/0'/1/0", 0),
            self._change("86'/20'/0'/1/1", 490000000), self._record(300, 700)])
        screens = []
        self._assert_sign_refused(
            [self._input("86'/20'/0'/1/0", T3, 1, 0),
             self._input("86'/20'/0'/1/1", T3, 2, 490000000)],
            [self._payee(), self._change("86'/20'/0'/1/2", 0),
             self._change("86'/20'/0'/1/3", 480000000), self._record(300, 400)],
            'Transaction cancelled', code=proto_types.Failure_ActionCancelled,
            screens=screens)
        self.assertEqual(screens[0][0], proto_types.ButtonRequest_ConfirmOutput)
        self.assertEqual(screens[1][0], proto_types.ButtonRequest_Other)
        self.assertEqual(screens[1][1][0], 'Possible duplicate payment')
        self.assertEqual(len(screens), 2)

    def test_outputs_changed_after_review_are_refused(self):
        """Phase 2 sends the outputs again to be serialized. A record (or any
        output) that differs from the reviewed one would give a transaction
        whose outputs are not the ones signed: refused before any witness.
        A payee that no longer compiles is refused the same way, with the
        compile error."""
        self._transfer()
        outputs = [self._payee(), self._change("86'/20'/0'/1/0", 0),
                   self._change("86'/20'/0'/1/1", 490000000),
                   self._record(300, 700)]
        # NODE_B with its last character changed: a bad checksum.
        bad_payee = self._payee(NODE_B[:-1] + ('M' if NODE_B[-1] != 'M'
                                               else 'N'))
        cases = [
            ('record changed', 3, self._record(700, 300),
             proto_types.Failure_SyntaxError,
             'Transaction has changed during signing'),
            ('payee does not compile', 0, bad_payee,
             proto_types.Failure_Other, 'Failed to compile output'),
        ]
        for name, changed_index, changed, code, message in cases:
            with self.subTest(name):
                seen = []
                requests = []

                def replay(req, msg):
                    # Every request, before filtering: none may carry a
                    # signature or a witness.
                    requests.append(req)
                    if (req.details.tx_hash or
                            req.request_type != proto_types.TXOUTPUT):
                        return msg
                    index = req.details.request_index
                    seen.append(index)
                    if index == changed_index and seen.count(index) == 2:
                        msg.outputs[0].CopyFrom(changed)
                    return msg

                self._assert_sign_refused(
                    self._inputs(), outputs, message, code=code,
                    debug_processor=replay)
                self.assertEqual(seen, [0, 1, 2, 3] + list(
                    range(changed_index + 1)))
                for req in requests:
                    self.assertFalse(req.serialized.HasField('signature'))
                    self.assertFalse(
                        req.serialized.HasField('signature_index'))
                # The changed output was the last request answered: the
                # Failure came straight back for it.
                last = requests[-1]
                self.assertEqual(last.request_type, proto_types.TXOUTPUT)
                self.assertFalse(last.details.tx_hash)
                self.assertEqual(last.details.request_index, changed_index)
        # Control: replaying the reviewed outputs signs T3.
        _, raw = self._sign(self._inputs(), outputs, debug_processor=lambda r, m: m)
        self._assert_signed(raw, T3_HEX, 2)

    def test_fee_threshold_counts_digidollar_outputs(self):
        """The firmware estimates T3's weight as 1104 (the mined T3 weighs
        1102, vsize 276), its DD payee and record included, so the warning
        starts above 1104 * 500000 / 4000 sat plus the 0.1 DGB floor,
        10,138,000 sat. The transactions signed here are T3 with less DGB
        change: a fee of 10,138,000 sat is not warned about, one satoshi more
        is."""
        self._transfer()
        fee = proto_types.ButtonRequest_FeeOverThreshold
        for change, warned in ((500000000 - 10138000, False),
                               (500000000 - 10138001, True)):
            with self.subTest(warned=warned):
                screens, _ = self._sign(self._inputs(), [
                    self._payee(), self._change("86'/20'/0'/1/0", 0),
                    self._change("86'/20'/0'/1/1", change),
                    self._record(300, 700)])
                self.assertEqual(warned, fee in [code for code, _ in screens])


if __name__ == '__main__':
    unittest.main()
