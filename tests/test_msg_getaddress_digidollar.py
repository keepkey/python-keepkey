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
"""DigiDollar receive addresses.

A DigiDollar address ("DD...") is Base58Check of the version bytes 52 85 and
the 32-byte BIP-86 output key, which is also the witness program of the
key's dgb1p address (DigiByte Core v9.26.5, src/base58.cpp). GetAddress with
digidollar set returns it for DigiByte m/86'/20'/account'/{0,1}/index only.
"""

import unittest
from unittest import mock

import common
import keepkeylib.ckd_public as bip32
import keepkeylib.messages_pb2 as proto
import keepkeylib.types_pb2 as proto_types
from keepkeylib.client import CallException
from keepkeylib.tools import b58encode, btc_hash, parse_path

# m/86'/20'/0'/0/0 on "all" x12, recomputed from the mnemonic by a
# stdlib-only BIP-39/32/86 derivation, never taken from this firmware.
VECTOR_PATH = "86'/20'/0'/0/0"
VECTOR_DD = 'DD2U8s5LVSRvkrvtwhDknHnSEYdrYYGfdc1CKG2w6Lwk1f69rU1P'
VECTOR_TAPROOT = \
    'dgb1p58zdqarzqw0l6jvfp25gxds5dc4qw6htt839svj4vju4a29y35ashaquhf'

BECH32 = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'
BECH32M_CONST = 0x2bc830a3


def _polymod(values):
    gen = (0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)
    chk = 1
    for value in values:
        top = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ value
        for i in range(5):
            if (top >> i) & 1:
                chk ^= gen[i]
    return chk


def taproot_program(address, hrp='dgb'):
    """The witness program of a bech32m witness-version-1 address (BIP-350).
    Raises ValueError, also under python -O."""
    sep = address.rindex('1')
    if address[:sep] != hrp:
        raise ValueError('wrong prefix: ' + address)
    data = [BECH32.index(c) for c in address[sep + 1:]]
    expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    if _polymod(expanded + data) != BECH32M_CONST:
        raise ValueError('bad checksum: ' + address)
    if data[0] != 1:
        raise ValueError('not witness version 1: ' + address)
    acc = bits = 0
    program = bytearray()
    for value in data[1:-6]:
        acc = (acc << 5) | value
        bits += 5
        if bits >= 8:
            bits -= 8
            program.append((acc >> bits) & 0xff)
    if bits >= 5 or acc & ((1 << bits) - 1):
        raise ValueError('bad padding: ' + address)
    if len(program) != 32:
        raise ValueError('not 32 bytes: ' + address)
    return bytes(program)


def _bech32m(hrp, data):
    """Encode 5-bit `data` with a bech32m checksum (BIP-350), to build
    vectors the decoder must refuse for reasons other than the checksum."""
    expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    poly = _polymod(expanded + data + [0] * 6) ^ BECH32M_CONST
    check = [(poly >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + '1' + ''.join(BECH32[d] for d in data + check)


def _to_5bit(program):
    acc = bits = 0
    out = []
    for byte in program:
        acc = (acc << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            out.append((acc >> bits) & 31)
    if bits:
        out.append((acc << (5 - bits)) & 31)
    return out


def dd_address(program):
    payload = b'\x52\x85' + program
    return b58encode(payload + btc_hash(payload)[:4])


class TestMsgGetaddressDigidollar(common.KeepKeyTest):

    def setUp(self):
        super(TestMsgGetaddressDigidollar, self).setUp()
        self.requires_fullFeature()
        self.requires_firmware('7.17.0')
        self.requires_release_capability('digidollar-address')
        self.setup_mnemonic_allallall()

    def _get(self, path, coin='DigiByte', script_type=proto_types.SPENDTAPROOT,
             show_display=False, multisig=None, digidollar=True):
        return self.client.get_address(coin, path, show_display, multisig,
                                       script_type=script_type,
                                       digidollar=digidollar)

    def test_vector(self):
        path = parse_path(VECTOR_PATH)
        self.assertEqual(self._get(path), VECTOR_DD)
        # Without the flag: the ordinary taproot address of the same key.
        self.assertEqual(self._get(path, digidollar=False), VECTOR_TAPROOT)
        self.assertEqual(dd_address(taproot_program(VECTOR_TAPROOT)),
                         VECTOR_DD)

    def test_reference_decoder_refuses_bad_addresses(self):
        """The decoder the vectors rest on checks without assert."""
        self.assertEqual(len(taproot_program(VECTOR_TAPROOT)), 32)
        last = 'q' if VECTOR_TAPROOT[-1] != 'q' else 'p'
        for bad in (VECTOR_TAPROOT[:-1] + last,
                    'btc' + VECTOR_TAPROOT[3:]):
            with self.assertRaises(ValueError):
                taproot_program(bad)
        # Valid checksums, refused for what they encode.
        program = taproot_program(VECTOR_TAPROOT)
        data = _to_5bit(program)
        self.assertEqual(_bech32m('dgb', [1] + data), VECTOR_TAPROOT)
        padded = data[:-1] + [data[-1] | 1]
        for bad, reason in (
                (_bech32m('dgb', [2] + data), 'not witness version 1'),
                (_bech32m('dgb', [1] + padded), 'bad padding'),
                (_bech32m('dgb', [1] + _to_5bit(program[:31])),
                 'not 32 bytes')):
            with self.assertRaisesRegex(ValueError, reason):
                taproot_program(bad)

    def test_client_requires_the_capability(self):
        """Firmware without capability 40 would ignore the flag and answer
        with the dgb1p address: the client refuses to ask it, sending
        nothing. The wire values are pinned: capabilities 40 and 41, and the
        flag as GetAddress field 6."""
        self.assertEqual(proto.Features.CAPABILITY_DIGIDOLLAR_ADDRESS, 40)
        self.assertEqual(proto.Features.CAPABILITY_DIGIDOLLAR_TRANSFER, 41)
        self.assertEqual(
            proto.GetAddress(digidollar=True).SerializeToString(), b'\x30\x01')
        caps = self.client.features.capabilities
        saved = list(caps)
        del caps[:]
        caps.extend(c for c in saved
                    if c != proto.Features.CAPABILITY_DIGIDOLLAR_ADDRESS)
        try:
            with mock.patch.object(self.client, 'call') as call:
                with self.assertRaisesRegex(
                        RuntimeError,
                        '^Firmware does not support DigiDollar addresses$'):
                    self._get(parse_path(VECTOR_PATH))
            self.assertFalse(call.called)
        finally:
            del caps[:]
            caps.extend(saved)
        # Control: the same request with the capability.
        self.assertEqual(self._get(parse_path(VECTOR_PATH)), VECTOR_DD)

    def test_matches_the_taproot_output_key(self):
        """For receive and change, indices 0-4: the DD address encodes the
        witness program of the device's own dgb1p address."""
        seen = set()
        for chain in (0, 1):
            for index in range(5):
                path = parse_path("86'/20'/0'/%d/%d" % (chain, index))
                taproot = self._get(path, digidollar=False)
                address = self._get(path)
                self.assertEqual(len(address), 52)
                self.assertEqual(address, dd_address(taproot_program(taproot)))
                seen.add(address)
        self.assertEqual(len(seen), 10)

    def test_show_display(self):
        texts = []
        press = self.client.callback_ButtonRequest

        def record(msg):
            texts.append(self.client.debug.read_confirm_text())
            return press(msg)

        self.client.callback_ButtonRequest = record
        try:
            address = self.assert_shows_address(
                lambda: self._get(parse_path(VECTOR_PATH), show_display=True),
                VECTOR_DD)
        finally:
            del self.client.callback_ButtonRequest
        self.assertEqual(address, VECTOR_DD)
        self.assertEqual(
            texts, [('Derivation', "DigiDollar m/86'/20'/0'/0/0"),
                    ('Address', VECTOR_DD), ('Address QR', VECTOR_DD)])

    def test_refusals(self):
        node = bip32.deserialize(
            'xpub661MyMwAqRbcF1zGijBb2K6x9YiJPh58xpcCeLvTxMX6spkY3PcpJ4ABcCyWfskq5DDxM3e6Ez5ePCqG5bnPUXR4wL8TZWyoDaUdiWW7bKy')
        multisig = proto_types.MultisigRedeemScriptType(
            pubkeys=[proto_types.HDNodePathType(node=node, address_n=[])],
            signatures=[b''], m=1)
        cases = [
            ('Bitcoin', dict(path="86'/0'/0'/0/0", coin='Bitcoin')),
            ('Bitcoin, DigiByte path', dict(path=VECTOR_PATH, coin='Bitcoin')),
            ('SPENDWITNESS', dict(path="84'/20'/0'/0/0",
                                  script_type=proto_types.SPENDWITNESS)),
            ('SPENDWITNESS at 86\'', dict(path=VECTOR_PATH,
                                         script_type=proto_types.SPENDWITNESS)),
            ('84\' taproot', dict(path="84'/20'/0'/0/0")),
            ('chain 2', dict(path="86'/20'/0'/2/0")),
            ('hardened chain', dict(path="86'/20'/0'/0'/0")),
            ('hardened index', dict(path="86'/20'/0'/0/0'")),
            ('unhardened account', dict(path="86'/20'/0/0/0")),
            ('coin type 0\'', dict(path="86'/0'/0'/0/0")),
            ('4 levels', dict(path="86'/20'/0'/0")),
            ('6 levels', dict(path="86'/20'/0'/0/0/0")),
            ('multisig', dict(path=VECTOR_PATH, multisig=multisig)),
        ]
        shown = []
        press = self.client.callback_ButtonRequest

        def record(msg):
            shown.append(msg)
            return press(msg)

        self.client.callback_ButtonRequest = record
        try:
            for name, case in cases:
                path = parse_path(case.pop('path'))
                with self.assertRaises(CallException) as ctx:
                    self._get(path, show_display=True, **case)
                self.assertEqual(
                    (name, ctx.exception.args[0], ctx.exception.args[1]),
                    (name, proto_types.Failure_SyntaxError,
                     'Invalid DigiDollar address request'))
        finally:
            del self.client.callback_ButtonRequest
        self.assertEqual(shown, [])


if __name__ == '__main__':
    unittest.main()
