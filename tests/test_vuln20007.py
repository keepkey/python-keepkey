# This file is part of the Keepkey project.
#
# Copyright (C) 2020 Shapeshift and contributors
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

import common

from binascii import hexlify, unhexlify
import unittest

from keepkeylib import ckd_public as bip32
from common import KeepKeyTest

from keepkeylib import messages_pb2 as proto
from keepkeylib import types_pb2 as proto_types
from keepkeylib.client import CallException
from keepkeylib.tools import parse_path
from keepkeylib import tx_api

def Vuln20007TrapPrevent(client):
    ###################################################################################
    # vuln-20007 fix: 
    # Fix for this vuln prevents KK from signing sequential identical txs.
    # Insert this dummy tx between tests that use sequential identical txs to prevent trapping.
    TxApiSaved = client.get_tx_api()
    client.set_tx_api(tx_api.TxApiBitcoin)
    # tx: d5f65ee80147b4bcc70b75e4bbf2d7382021b871bd8867ef8fa525ef50864882
    # input 0: 0.0039 BTC
    inp = proto_types.TxInputType(address_n=[0],  # 14LmW5k4ssUrtbAB4255zdqv3b4w1TuX9e
                     # amount=390000,
                     prev_hash=unhexlify('d5f65ee80147b4bcc70b75e4bbf2d7382021b871bd8867ef8fa525ef50864882'),
                     prev_index=0,
                     )
    out = proto_types.TxOutputType(address='1MJ2tj2ThBE62zXbBYA5ZaN3fdve5CPAz1',
                      amount=390000 - 10000,
                      script_type=proto_types.PAYTOADDRESS,
                      )
    with client: 
        client.set_expected_responses([
            proto.TxRequest(request_type=proto_types.TXINPUT, details=proto_types.TxRequestDetailsType(request_index=0)),
            proto.TxRequest(request_type=proto_types.TXMETA, details=proto_types.TxRequestDetailsType(tx_hash=unhexlify("d5f65ee80147b4bcc70b75e4bbf2d7382021b871bd8867ef8fa525ef50864882"))),
            proto.TxRequest(request_type=proto_types.TXINPUT, details=proto_types.TxRequestDetailsType(request_index=0, tx_hash=unhexlify("d5f65ee80147b4bcc70b75e4bbf2d7382021b871bd8867ef8fa525ef50864882"))),
            proto.TxRequest(request_type=proto_types.TXINPUT, details=proto_types.TxRequestDetailsType(request_index=1, tx_hash=unhexlify("d5f65ee80147b4bcc70b75e4bbf2d7382021b871bd8867ef8fa525ef50864882"))),
            proto.TxRequest(request_type=proto_types.TXOUTPUT, details=proto_types.TxRequestDetailsType(request_index=0, tx_hash=unhexlify("d5f65ee80147b4bcc70b75e4bbf2d7382021b871bd8867ef8fa525ef50864882"))),
            proto.TxRequest(request_type=proto_types.TXOUTPUT, details=proto_types.TxRequestDetailsType(request_index=0)),
            proto.ButtonRequest(code=proto_types.ButtonRequest_ConfirmOutput),
            proto.ButtonRequest(code=proto_types.ButtonRequest_SignTx),
            proto.TxRequest(request_type=proto_types.TXINPUT, details=proto_types.TxRequestDetailsType(request_index=0)),
            proto.TxRequest(request_type=proto_types.TXOUTPUT, details=proto_types.TxRequestDetailsType(request_index=0)),
            proto.TxRequest(request_type=proto_types.TXOUTPUT, details=proto_types.TxRequestDetailsType(request_index=0)),
            proto.TxRequest(request_type=proto_types.TXFINISHED),
        ])
        client.sign_tx('Bitcoin', [inp, ], [out, ])
    client.set_tx_api(TxApiSaved)

def _req(request_type, index=None, tx_hash=None):
    details = proto_types.TxRequestDetailsType()
    if index is not None:
        details.request_index = index
    if tx_hash is not None:
        details.tx_hash = tx_hash
    return proto.TxRequest(request_type=request_type, details=details)


def _amount_proof(tx_hash):
    # Every previous transaction here has one input and two outputs.
    return [
        _req(proto_types.TXMETA, tx_hash=tx_hash),
        _req(proto_types.TXINPUT, 0, tx_hash),
        _req(proto_types.TXOUTPUT, 0, tx_hash),
        _req(proto_types.TXOUTPUT, 1, tx_hash),
    ]


class TestVuln20007(KeepKeyTest):

    def test_vuln(self):
      self.requires_firmware("6.4.1")
      self.requires_firmware_below("7.17.0")

      PREVHASH_1 = unhexlify("b6973acd5876ba8b050ae2d4c7d8b5c710ee4879af938be3c2c61a262f1730e0")
      PREVHASH_2 = unhexlify("3a3322e60f2f4c55394fe05dddacafd6e55ff6d40859fd98d64adefc8c169ac8")
      PREVHASH_3 = unhexlify("d58af7adaf3f04a0d5d30c145e8cfb48e863f49c8de594a8927c19c460fee9a3")
      PREVHASH_4 = unhexlify("3b586fcc54424f1df5669828f9d828e888298669a50a5983fd0d71e7f4d38110")

      self.setup_mnemonic_vuln20007()

      inp1 = proto_types.TxInputType(
                       # amount=150.0
                       address_n=parse_path("m/49'/1'/0'/0/0"),
                       prev_hash=PREVHASH_1,
                       amount=15000000000,
                       prev_index=1,
                       script_type=proto_types.SPENDP2SHWITNESS,
                       )
      inp2 = proto_types.TxInputType(
                       # amount=50.00000001,
                       address_n=parse_path("m/49'/1'/0'/0/1"),
                       prev_hash=PREVHASH_2,
                       amount=5000000001,
                       prev_index=1,
                       script_type=proto_types.SPENDP2SHWITNESS,
                       )
      inp3 = proto_types.TxInputType(
                       # amount=0.00000001,
                       address_n=parse_path("m/49'/1'/0'/0/2"),
                       prev_hash=PREVHASH_3,
                       amount=1,
                       prev_index=1,
                       script_type=proto_types.SPENDP2SHWITNESS,
                       )
      inp4 = proto_types.TxInputType(
                       # amount=,
                       address_n=parse_path("m/49'/1'/0'/0/3"),
                       prev_hash=PREVHASH_4,
                       amount=20000000000,
                       prev_index=1,
                       script_type=proto_types.SPENDP2SHWITNESS,
                       )

      out = proto_types.TxOutputType(address='2NA62MxEdTcBhSBN51QjD4LEam2J34ufotY',
                        amount=2000000000,
                        script_type=proto_types.PAYTOADDRESS,
                        )

      self.client.set_tx_api(tx_api.TxApiTestnet)

      with self.client:
        self.client.set_expected_responses([
            proto.TxRequest(request_type=proto_types.TXINPUT, details=proto_types.TxRequestDetailsType(request_index=0)),
            proto.TxRequest(request_type=proto_types.TXINPUT, details=proto_types.TxRequestDetailsType(request_index=1)),
            proto.TxRequest(request_type=proto_types.TXOUTPUT, details=proto_types.TxRequestDetailsType(request_index=0)),
            proto.ButtonRequest(code=proto_types.ButtonRequest_ConfirmOutput),
            proto.ButtonRequest(code=proto_types.ButtonRequest_FeeOverThreshold),
            proto.ButtonRequest(code=proto_types.ButtonRequest_SignTx),
            proto.TxRequest(request_type=proto_types.TXINPUT, details=proto_types.TxRequestDetailsType(request_index=0)),
            proto.TxRequest(request_type=proto_types.TXINPUT, details=proto_types.TxRequestDetailsType(request_index=1)),
            proto.TxRequest(request_type=proto_types.TXOUTPUT, details=proto_types.TxRequestDetailsType(request_index=0)),
            proto.TxRequest(request_type=proto_types.TXINPUT, details=proto_types.TxRequestDetailsType(request_index=0)),
            proto.TxRequest(request_type=proto_types.TXINPUT, details=proto_types.TxRequestDetailsType(request_index=1)),
            proto.TxRequest(request_type=proto_types.TXFINISHED),
        ])
        (signatures, serialized_tx) = self.client.sign_tx('Testnet', [inp1, inp2], [out, ])

      with self.client:
        self.client.set_expected_responses([
            proto.TxRequest(request_type=proto_types.TXINPUT, details=proto_types.TxRequestDetailsType(request_index=0)),
            proto.TxRequest(request_type=proto_types.TXINPUT, details=proto_types.TxRequestDetailsType(request_index=1)),
            proto.TxRequest(request_type=proto_types.TXOUTPUT, details=proto_types.TxRequestDetailsType(request_index=0)),
            proto.ButtonRequest(code=proto_types.ButtonRequest_ConfirmOutput),
            proto.ButtonRequest(code=proto_types.ButtonRequest_Other),
            proto.Failure(code=proto_types.Failure_ActionCancelled),
        ])
        self.assertRaises(CallException, self.client.sign_tx, 'Testnet', [inp3, inp4], [out, ])

    def test_vuln_refused_by_amount_proof(self):
      self.requires_firmware("7.17.0")

      # Testnet transactions paying 10000 sat each to m/49'/1'/0'/0/0 and
      # m/49'/1'/0'/0/1 of the vuln-20007 mnemonic.
      PREVHASH_1 = unhexlify("b6973acd5876ba8b050ae2d4c7d8b5c710ee4879af938be3c2c61a262f1730e0")
      PREVHASH_2 = unhexlify("3a3322e60f2f4c55394fe05dddacafd6e55ff6d40859fd98d64adefc8c169ac8")
      AMOUNT = 10000

      self.setup_mnemonic_vuln20007()

      def inputs(amount_1, amount_2):
        return [
          proto_types.TxInputType(
                       address_n=parse_path("m/49'/1'/0'/0/0"),
                       prev_hash=PREVHASH_1,
                       amount=amount_1,
                       prev_index=1,
                       script_type=proto_types.SPENDP2SHWITNESS,
                       ),
          proto_types.TxInputType(
                       address_n=parse_path("m/49'/1'/0'/0/1"),
                       prev_hash=PREVHASH_2,
                       amount=amount_2,
                       prev_index=1,
                       script_type=proto_types.SPENDP2SHWITNESS,
                       ),
        ]

      self.client.set_tx_api(tx_api.TxApiTestnet)

      # The original attack claims 150 and 50.00000001 BTC for these coins.
      # The device now proves each amount from its funding transaction and
      # refuses before any output is shown.
      out = proto_types.TxOutputType(address='2NA62MxEdTcBhSBN51QjD4LEam2J34ufotY',
                        amount=2000000000,
                        script_type=proto_types.PAYTOADDRESS,
                        )
      with self.client:
        self.client.set_expected_responses(
            [_req(proto_types.TXINPUT, 0)] + _amount_proof(PREVHASH_1) +
            [proto.Failure(code=proto_types.Failure_SyntaxError)])
        with self.assertRaisesRegex(CallException, 'Input amount does not match prevout'):
          self.client.sign_tx('Testnet', inputs(15000000000, 5000000001), [out, ])

      # A false claim on the second input is refused as well.
      with self.client:
        self.client.set_expected_responses(
            [_req(proto_types.TXINPUT, 0)] + _amount_proof(PREVHASH_1) +
            [_req(proto_types.TXINPUT, 1)] + _amount_proof(PREVHASH_2) +
            [proto.Failure(code=proto_types.Failure_SyntaxError)])
        with self.assertRaisesRegex(CallException, 'Input amount does not match prevout'):
          self.client.sign_tx('Testnet', inputs(AMOUNT, 5000000001), [out, ])

      # The duplicate-payment warning still guards honest amounts: paying the
      # same output again from a different coin needs an unplug first.
      out = proto_types.TxOutputType(address='2NA62MxEdTcBhSBN51QjD4LEam2J34ufotY',
                        amount=AMOUNT - 1000,
                        script_type=proto_types.PAYTOADDRESS,
                        )
      inp1, inp2 = inputs(AMOUNT, AMOUNT)
      with self.client:
        self.client.set_expected_responses([
            _req(proto_types.TXINPUT, 0),
            _req(proto_types.TXOUTPUT, 0),
            proto.ButtonRequest(code=proto_types.ButtonRequest_ConfirmOutput),
            proto.ButtonRequest(code=proto_types.ButtonRequest_SignTx),
            _req(proto_types.TXINPUT, 0),
            _req(proto_types.TXOUTPUT, 0),
            _req(proto_types.TXINPUT, 0),
            proto.TxRequest(request_type=proto_types.TXFINISHED),
        ])
        self.client.sign_tx('Testnet', [inp1, ], [out, ])

      with self.client:
        self.client.set_expected_responses([
            _req(proto_types.TXINPUT, 0),
            _req(proto_types.TXOUTPUT, 0),
            proto.ButtonRequest(code=proto_types.ButtonRequest_ConfirmOutput),
            proto.ButtonRequest(code=proto_types.ButtonRequest_Other),
            proto.Failure(code=proto_types.Failure_ActionCancelled),
        ])
        self.assertRaises(CallException, self.client.sign_tx, 'Testnet', [inp2, ], [out, ])


if __name__ == '__main__':
    unittest.main()
