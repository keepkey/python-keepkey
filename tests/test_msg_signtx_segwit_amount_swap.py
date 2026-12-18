# This file is part of the KeepKey project.
#
# Copyright (C) 2026 KeepKey
#
# This library is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
"""A segwit-v0 signature commits to one input's amount only, and the device
used to take those amounts from the host. A host could therefore ask twice for
the same payment over the same two coins, tell the truth about a different coin
each time, and keep one valid signature from each: together they spend both
coins, and the difference from what the screens said goes to the fee.

Before 7.17 the device remembers the last payment it approved, and the same
payment over the same coins with different claimed amounts is refused. From
7.17, with two or more inputs, the device streams every input's previous
transaction and refuses a claimed amount that differs from the funding output,
so neither half of the swap is signed.
"""

import unittest

import common

from keepkeylib import types_pb2 as proto_types
from keepkeylib.client import CallException
from keepkeylib.tools import parse_path
from keepkeylib.tx_api import TxApiTestnet

# Testnet transactions funding 84'/1'/0'/0/0 (tb1qkvwu9g3k2pdxewfqr7syz89r3gj557l3uuf9r9)
# and 84'/1'/0'/0/1 (tb1qldlynaqp0hy4zc2aag3pkenzvxy65saesxw3wd) of the "all" mnemonic.
COIN_A = bytes.fromhex(
    '6dc105e0d5336117363d1e748b1d3b1b13c7ea695a387c1aea97efb0dc20c121')
COIN_B = bytes.fromhex(
    '65b768dacccfb209eebd95a1fb80a04f1dd6a3abc6d7b41d5e9d9f91605b37d9')
AMOUNT_A = 180063
AMOUNT_B = 10000
PAYMENT = AMOUNT_A + AMOUNT_B - 1000

# Made-up outpoints for firmware before 7.17: it never asks for a segwit
# input's previous transaction, which is the point, so no fixture is involved.
FAKE_COIN_A = bytes([0xA1]) * 32
FAKE_COIN_B = bytes([0xB2]) * 32
FAKE_PAYMENT = 2000000000


class TestMsgSigntxSegwitAmountSwap(common.KeepKeyTest):

    def _sign(self, amount_a, amount_b):
        inputs = [
            proto_types.TxInputType(
                address_n=parse_path("84'/1'/0'/0/0"), amount=amount_a,
                prev_hash=COIN_A, prev_index=1,
                script_type=proto_types.SPENDWITNESS),
            proto_types.TxInputType(
                address_n=parse_path("84'/1'/0'/0/1"), amount=amount_b,
                prev_hash=COIN_B, prev_index=0,
                script_type=proto_types.SPENDWITNESS),
        ]
        outputs = [proto_types.TxOutputType(
            address='mhRx1CeVfaayqRwq5zgRQmD7W5aWBfD5mC', amount=PAYMENT,
            script_type=proto_types.PAYTOADDRESS)]
        return self.client.sign_tx('Testnet', inputs, outputs)

    def _sign_fake(self, amount_a, amount_b):
        inputs = [
            proto_types.TxInputType(
                address_n=parse_path("84'/1'/0'/0/0"), amount=amount_a,
                prev_hash=FAKE_COIN_A, prev_index=0,
                script_type=proto_types.SPENDWITNESS),
            proto_types.TxInputType(
                address_n=parse_path("84'/1'/0'/0/1"), amount=amount_b,
                prev_hash=FAKE_COIN_B, prev_index=1,
                script_type=proto_types.SPENDWITNESS),
        ]
        outputs = [proto_types.TxOutputType(
            address='mhRx1CeVfaayqRwq5zgRQmD7W5aWBfD5mC', amount=FAKE_PAYMENT,
            script_type=proto_types.PAYTOADDRESS)]
        return self.client.sign_tx('Testnet', inputs, outputs)

    def test_same_payment_with_swapped_input_amounts_is_refused(self):
        self.requires_firmware("7.14.3")
        self.requires_firmware_below("7.17.0")
        self.setup_mnemonic_allallall()

        # Coin A really holds 15 BTC and coin B 20. First the host is honest
        # about A and understates B so the fee reads as one satoshi.
        self._sign_fake(1500000000, 500000001)

        # Asking again with the same claims is an ordinary retry.
        self._sign_fake(1500000000, 500000001)

        # Now honest about B, understating A. The screens would be the same
        # payment with the same one-satoshi fee.
        with self.assertRaises(CallException):
            self._sign_fake(1, 2000000000)

    def test_swapped_input_amounts_are_refused_against_prevouts(self):
        self.requires_firmware("7.17.0")
        self.setup_mnemonic_allallall()
        self.client.set_tx_api(TxApiTestnet)

        # The true amounts sign, and asking again is an ordinary retry.
        self._sign(AMOUNT_A, AMOUNT_B)
        self._sign(AMOUNT_A, AMOUNT_B)

        # Honest about A, understating B so the fee reads as one satoshi.
        with self.assertRaisesRegex(CallException,
                                    'Input amount does not match prevout'):
            self._sign(AMOUNT_A, AMOUNT_B - 999)

        # Honest about B, understating A: the same screens, the other half.
        with self.assertRaisesRegex(CallException,
                                    'Input amount does not match prevout'):
            self._sign(AMOUNT_A - 999, AMOUNT_B)


if __name__ == '__main__':
    unittest.main()
