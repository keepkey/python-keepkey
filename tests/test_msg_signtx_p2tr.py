# This file is part of the KEEPKEY project.
#
# Copyright (c) 2025 markrypto
# Copyright (C) 2012-2016 Marek Palatinus <slush@satoshilabs.com>
# Copyright (C) 2012-2016 Pavol Rusnak <stick@satoshilabs.com>
#
# This library is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This library is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Lesser General Public License for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with this library.  If not, see <http://www.gnu.org/licenses/>.
#
# The script has been modified for KeepKey Device.

import unittest
import common
import binascii
import itertools

import keepkeylib.messages_pb2 as proto
import keepkeylib.types_pb2 as proto_types
from keepkeylib.tools import parse_path
from keepkeylib.client import CallException
from keepkeylib import tx_api


# Mainnet transactions funding bc1qkkr2uvry034tsj4p52za2pg42ug4pxg5qfxyfa,
# m/84h/0h/0h/0/0 of the test mnemonic. With two inputs, firmware 7.17 streams
# each one to prove its amount before approving the fee.
TXHASH_52853e = bytes.fromhex(
    "52853ed0aa815a55f25a08b56146cfbdb8f7e9295a12fa386dff55fd0d6fa8de"
)

TXHASH_8f5675 = bytes.fromhex(
    "8f5675627210e74ad26e27badba48c81490d3f271efa1eda72ff171065c6bd4a"
)

def request_input(n: int, tx_hash: bytes = None) -> proto.TxRequest:
  return proto.TxRequest(
    request_type=proto_types.TXINPUT,
    details=proto_types.TxRequestDetailsType(request_index=n, tx_hash=tx_hash),
  )


def request_meta(tx_hash: bytes) -> proto.TxRequest:
  return proto.TxRequest(
    request_type=proto_types.TXMETA,
    details=proto_types.TxRequestDetailsType(tx_hash=tx_hash),
  )


def request_output(n: int, tx_hash: bytes = None) -> proto.TxRequest:
  return proto.TxRequest(
    request_type=proto_types.TXOUTPUT,
    details=proto_types.TxRequestDetailsType(request_index=n, tx_hash=tx_hash),
  )

def request_finished() -> proto.TxRequest:
  return proto.TxRequest(request_type=proto_types.TXFINISHED)


class TestMsgSigntx(common.KeepKeyTest):
  
  def test_send_p2tr_only(self):

    self.setup_mnemonic_nopin_nopassphrase()
    
    inp1 = proto_types.TxInputType(
      address_n=parse_path("m/84h/0h/0h/0/0"),
      amount=20000,
      prev_hash=TXHASH_52853e,
      prev_index=0,
      script_type=proto_types.InputScriptType.SPENDWITNESS,
    )
    inp2 = proto_types.TxInputType(
      address_n=parse_path("m/84h/0h/0h/0/0"),
      amount=2000,
      prev_hash=TXHASH_8f5675,
      prev_index=0,
      script_type=proto_types.InputScriptType.SPENDWITNESS,
    )

    out1 = proto_types.TxOutputType(
      # 86'/1'/1'/0/0
      address="bc1plsk660nud549q0p5hnlc0ldvgvxxaamcek68r8zsgp9xmhjypp4s2d4xdc",
      amount=21000,
      script_type=proto_types.OutputScriptType.PAYTOTAPROOT,
    )
    
    # Older firmware takes the SegWit amounts from the host unproven.
    proves_amounts = self.firmware_at_least("7.17.0")

    def amount_proof(tx_hash, outputs):
      if not proves_amounts:
        return []
      return ([request_meta(tx_hash), request_input(0, tx_hash)] +
              [request_output(i, tx_hash) for i in range(outputs)])

    self.client.set_tx_api(tx_api.TxApiBitcoin)
    with self.client:
      self.client.set_expected_responses(
        [request_input(0)] + amount_proof(TXHASH_52853e, 2) +
        [request_input(1)] + amount_proof(TXHASH_8f5675, 3) +
        [
          request_output(0),
          proto.ButtonRequest(code=proto_types.ButtonRequest_ConfirmOutput),
          proto.ButtonRequest(code=proto_types.ButtonRequest_SignTx),
          request_input(0),
          request_input(1),
          request_output(0),
          request_input(0),
          request_input(1),
          request_finished(),
        ]
      )
      (signatures, serialized_tx) = self.client.sign_tx('Bitcoin', [inp1, inp2, ], [out1, ])
      self.assertEqual(binascii.hexlify(serialized_tx), "01000000000102dea86f0dfd55ff6d38fa125a29e9f7b8bdcf4661b5085af2555a81aad03e85520000000000ffffffff4abdc6651017ff72da1efa1e273f0d49818ca4dbba276ed24ae710726275568f0000000000ffffffff010852000000000000225120fc2dad3e7c6d2a503c34bcff87fdac430c6ef778cdb4719c50404a6dde44086b024730440220736658409c5af505b903b241eb4d33c75479a1c9da0ecb7846fe6be56d610f2b0220453605d3a856bd38700458c395f568b5fd3c2266e1c789e739abeec7272e4d4b012103940149b62893ed8ca405da2c989fce46964ff77b7f2a2f554abfdf1cd746092102483045022100940bac3c5b13be32f2a837b2648ccb5cc75c0161e39b6aa7a94a4e8277ab1cac02204f72fccb7cea8e96a03c88c38821fe51e11e110dff6632e4bccd6677c4514ab1012103940149b62893ed8ca405da2c989fce46964ff77b7f2a2f554abfdf1cd746092100000000")


if __name__ == '__main__':
    unittest.main()

