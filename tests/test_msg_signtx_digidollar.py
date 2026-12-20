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
"""SignTx refuses what could lose DigiDollar.

A zero-value taproot output is how DigiByte carries DigiDollar, and a plain
transaction that spends one burns it. A version whose low 16 bits are 0x0770
marks a DigiDollar transaction, which this firmware does not review yet. The
taproot sighash names no chain, so both are refused under any coin name.

Every request has a single input, so no previous transaction is streamed.
"""

import time
import unittest

import common
import keepkeylib.messages_pb2 as proto
import keepkeylib.types_pb2 as proto_types
from keepkeylib.tools import parse_path

DD_TRANSFER_VERSION = 0x02000770
SETTLE_SECONDS = 0.5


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
        for coin in ('DigiByte', 'Bitcoin'):
            self._assert_refused(
                self._sign_tx(coin, DD_TRANSFER_VERSION),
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


if __name__ == '__main__':
    unittest.main()
