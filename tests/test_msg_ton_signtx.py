# This file is part of the KeepKey project.
#
# Copyright (C) 2025 KeepKey
#
# This library is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License version 3
# as published by the Free Software Foundation.

import pytest
import unittest

try:
    from keepkeylib import messages_ton_pb2 as _ton_msgs
    _has_ton = hasattr(_ton_msgs, 'TonGetAddress')
except Exception:
    _has_ton = False
import common
import binascii
import struct
import hashlib
import json
import os
import base64

from keepkeylib import messages_pb2 as messages
from keepkeylib import messages_ton_pb2 as ton_messages
from keepkeylib import types_pb2 as types
from keepkeylib.client import CallException
from keepkeylib.tools import parse_path

TON_PATH = "m/44'/607'/0'/0'/0'/0'"


def make_ton_address(workchain=0, hash_bytes=None, bounceable=True):
    """Build a base64url TON address string."""
    if hash_bytes is None:
        hash_bytes = b'\xAA' * 32
    tag = 0x11 if bounceable else 0x51
    raw = bytes([tag, workchain & 0xFF]) + hash_bytes
    crc = binascii.crc_hqx(raw, 0)
    raw += struct.pack('>H', crc)
    return base64.b64encode(raw).decode('ascii')


@unittest.skipUnless(_has_ton, "TON protobuf messages not available in this build")
class TestMsgTonSignTx(common.KeepKeyTest):

    def setUp(self):
        super().setUp()
        self.requires_firmware("7.14.0")
        self.requires_message("TonGetAddress")
        self.requires_message("TonGetAddress")

    def _verified_message(self, path=TON_PATH, memo_len=0):
        """A real WalletV4R2 body hash from the independent @ton/core oracle.

        Older firmware blind-signs this same hash under AdvancedMode. Native
        contact firmware verifies the fields before reviewing/signing it.
        """
        with open(os.path.join(os.path.dirname(__file__), 'ton_transfer_vectors.json')) as f:
            vectors = json.load(f)
        v = next(v for v in vectors if v['amount'] == '1000000000'
                 and v['workchain'] == 0 and v['bounce'] and len(v['memo']) == memo_len)
        return ton_messages.TonSignTx(
            address_n=parse_path(path), raw_tx=bytes.fromhex(v['hash']),
            to_address=v['address'], amount=int(v['amount']), seqno=v['seqno'],
            expire_at=v['expiry'], workchain=0, bounce=True, memo=v['memo'])

    def test_ton_get_address(self):
        """Test TON address derivation from device."""
        self.requires_fullFeature()
        self.setup_mnemonic_allallall()

        msg = ton_messages.TonGetAddress(
            address_n=parse_path(TON_PATH),
            show_display=False,
        )
        resp = self.client.call(msg)

        self.assertTrue(resp.raw_address is not None or resp.address is not None)

    def test_ton_sign_structured(self):
        """Test TON transfer with structured fields + raw_tx hash.

        The firmware requires raw_tx even when structured fields are present.
        Clear-sign mode activates when raw_tx is exactly 32 bytes (a SHA-256
        hash of the unsigned body cell tree).  The firmware reconstructs the
        cell tree from the structured fields and verifies the hash matches.

        This sends a 64-byte raw_tx, so it takes the blind path behind
        AdvancedMode and the unbound fields are not shown. A 32-byte raw_tx
        that does not match the fields is refused (TestMsgTonClearSign).
        """
        self.requires_fullFeature()
        self.setup_mnemonic_allallall()
        # 7.14.2 gates TonSignTx behind AdvancedMode: the device cannot parse
        # raw_tx, so every TonSignTx is a blind signature and must be disclosed
        # as one. This test exercises signing correctness, so it opts in
        # explicitly rather than the firmware relaxing the gate.
        self.client.apply_policy("AdvancedMode", 1)

        dest_addr = make_ton_address()

        # 64-byte raw_tx triggers blind-sign path (not 32-byte hash path)
        # Structured fields (to_address, amount) are used for display context
        raw_tx = hashlib.sha256(b'test-ton-structured').digest() * 2  # 64 bytes

        msg = ton_messages.TonSignTx(
            address_n=parse_path(TON_PATH),
            raw_tx=raw_tx,
            to_address=dest_addr,
            amount=1000000000,  # 1 TON in nanotons
            seqno=1,
            expire_at=1700000000,
            bounce=True,
        )
        resp = self.client.call(msg)

        self.assertEqual(len(resp.signature), 64)
        self.assertFalse(all(b == 0 for b in resp.signature))

    def test_ton_sign_with_memo(self):
        """Test TON transfer with a text memo (blind-sign path)."""
        self.requires_fullFeature()
        self.setup_mnemonic_allallall()
        # 7.14.2 gates TonSignTx behind AdvancedMode: the device cannot parse
        # raw_tx, so every TonSignTx is a blind signature and must be disclosed
        # as one. This test exercises signing correctness, so it opts in
        # explicitly rather than the firmware relaxing the gate.
        self.client.apply_policy("AdvancedMode", 1)

        dest_addr = make_ton_address()

        # raw_tx required; 64 bytes = blind-sign path with display context
        raw_tx = hashlib.sha256(b'test-ton-memo').digest() * 2

        msg = ton_messages.TonSignTx(
            address_n=parse_path(TON_PATH),
            raw_tx=raw_tx,
            to_address=dest_addr,
            amount=500000000,  # 0.5 TON
            seqno=2,
            expire_at=1700000000,
            memo="Hello TON!",
        )
        resp = self.client.call(msg)

        self.assertEqual(len(resp.signature), 64)

    def test_ton_sign_legacy_raw_tx(self):
        """Test legacy blind-sign with raw_tx field."""
        self.requires_fullFeature()
        self.setup_mnemonic_allallall()
        # 7.14.2 gates TonSignTx behind AdvancedMode: the device cannot parse
        # raw_tx, so every TonSignTx is a blind signature and must be disclosed
        # as one. This test exercises signing correctness, so it opts in
        # explicitly rather than the firmware relaxing the gate.
        self.client.apply_policy("AdvancedMode", 1)

        raw_tx = b'\x00' * 64

        msg = ton_messages.TonSignTx(
            address_n=parse_path(TON_PATH),
            raw_tx=raw_tx,
        )
        resp = self.client.call(msg)

        self.assertEqual(len(resp.signature), 64)

    def test_ton_sign_missing_fields_rejected(self):
        """Test that incomplete structured fields are rejected."""
        self.requires_fullFeature()
        self.setup_mnemonic_allallall()
        # Same 7.14.2 AdvancedMode gate as the signing tests above, but this is
        # a reject-path test: with the gate CLOSED the firmware refuses every
        # TonSignTx, so the assertion below would pass without the parser ever
        # validating anything. Opt in so the rejection proves what it claims.
        self.client.apply_policy("AdvancedMode", 1)

        msg = ton_messages.TonSignTx(
            address_n=parse_path(TON_PATH),
            to_address=make_ton_address(),
        )

        with pytest.raises(CallException):
            self.client.call(msg)

    def test_ton_sign_deterministic(self):
        """The same verified WalletV4R2 transfer has the same signature."""
        self.requires_fullFeature()
        self.setup_mnemonic_allallall()
        self.client.apply_policy("AdvancedMode", 1)  # older blind-only firmware
        msg = self._verified_message()
        self.assertEqual(self.client.call(msg).signature, self.client.call(msg).signature)

    def test_ton_sign_empty_raw_tx(self):
        """Empty raw_tx (0 bytes) should be rejected by firmware."""
        self.requires_fullFeature()
        self.setup_mnemonic_allallall()
        # Same 7.14.2 AdvancedMode gate as the signing tests above, but this is
        # a reject-path test: with the gate CLOSED the firmware refuses every
        # TonSignTx, so the assertion below would pass without the parser ever
        # validating anything. Opt in so the rejection proves what it claims.
        self.client.apply_policy("AdvancedMode", 1)

        msg = ton_messages.TonSignTx(
            address_n=parse_path(TON_PATH),
            raw_tx=b'',
        )

        with pytest.raises(CallException):
            self.client.call(msg)

    def test_ton_sign_oversized_raw_tx(self):
        """raw_tx of 1025 bytes exceeds proto max (1024) and should be rejected."""
        self.requires_fullFeature()
        self.setup_mnemonic_allallall()
        # Same 7.14.2 AdvancedMode gate as the signing tests above, but this is
        # a reject-path test: with the gate CLOSED the firmware refuses every
        # TonSignTx, so the assertion below would pass without the parser ever
        # validating anything. Opt in so the rejection proves what it claims.
        self.client.apply_policy("AdvancedMode", 1)

        raw_tx = b'\xAB' * 1025

        msg = ton_messages.TonSignTx(
            address_n=parse_path(TON_PATH),
            raw_tx=raw_tx,
        )

        with pytest.raises(CallException):
            self.client.call(msg)

    def test_ton_sign_with_empty_memo(self):
        """An empty comment binds to the independently built empty-body hash."""
        self.requires_fullFeature()
        self.setup_mnemonic_allallall()
        self.client.apply_policy("AdvancedMode", 1)
        self.assertEqual(len(self.client.call(self._verified_message(memo_len=0)).signature), 64)

    def test_ton_sign_with_long_memo(self):
        """A 120-byte comment binds to the independently built referenced cell."""
        self.requires_fullFeature()
        self.setup_mnemonic_allallall()
        self.client.apply_policy("AdvancedMode", 1)
        self.assertEqual(len(self.client.call(self._verified_message(memo_len=120)).signature), 64)

    def test_ton_sign_workchain_zero(self):
        """An explicit basechain recipient is checked against its body hash."""
        self.requires_fullFeature()
        self.setup_mnemonic_allallall()
        self.client.apply_policy("AdvancedMode", 1)
        response = self.client.call(self._verified_message())
        self.assertEqual(len(response.signature), 64)
        self.assertFalse(all(b == 0 for b in response.signature))

    def test_ton_sign_workchain_default(self):
        """Omitting workchain matches the explicit workchain in the address."""
        self.requires_fullFeature()
        self.setup_mnemonic_allallall()
        self.client.apply_policy("AdvancedMode", 1)
        msg = self._verified_message()
        explicit = self.client.call(msg)
        msg.ClearField('workchain')
        default = self.client.call(msg)
        self.assertEqual(default.signature, explicit.signature)

    def test_ton_sign_different_accounts(self):
        """The same signed transfer hash under different account keys differs."""
        self.requires_fullFeature()
        self.setup_mnemonic_allallall()
        self.client.apply_policy("AdvancedMode", 1)
        first = self.client.call(self._verified_message("m/44'/607'/0'/0'/0'/0'"))
        second = self.client.call(self._verified_message("m/44'/607'/1'/0'/0'/0'"))
        self.assertEqual(len(first.signature), 64)
        self.assertEqual(len(second.signature), 64)
        self.assertNotEqual(first.signature, second.signature)


# KeepKey Desktop's own WalletV4R2 transfer (txbuilder/ton.ts, @ton/core
# 0.63.1), also in keepkey-firmware unittests/firmware/ton_vectors.h. raw_tx
# is the hash of the signing cell those fields build.
DEPOSIT = dict(
    to_address="UQBjZfSchT4QhDmHCbd8XnUmBhwbnE7GVVwBKfUmCZ352WIU",
    amount=50000000,
    seqno=12,
    expire_at=1764460800,
    bounce=True,
    memo='deposit id 4417 "x" \\ ~',
)
DEPOSIT_HASH = bytes.fromhex(
    "715257f56426f68819d059778e865d2d3a66247caf7f71bdd86040eab120b0ab")


def ton_v4r2_raw_address(pubkey):
    """workchain:hash of the WalletV4R2 StateInit for `pubkey`, as
    TonGetAddress builds it."""
    data = hashlib.sha256(b'\x00\x51' + b'\x00' * 4 +
                          struct.pack('>I', 698983191) + pubkey +
                          b'\x40').digest()
    code = bytes.fromhex(
        "feb5ff6820e2ff0d9483e7e0d62c817d846789fb4ae580c878866d959dabd5c0")
    state = hashlib.sha256(b'\x02\x01\x34\x00\x07\x00\x00' + code +
                           data).digest()
    return "0:" + state.hex()


def slip10_ed25519_pubkey(mnemonic, path):
    """The ed25519 public key SLIP-10 derives at `path`."""
    import hmac
    from mnemonic import Mnemonic
    from Crypto.Signature import eddsa
    seed = Mnemonic.to_seed(mnemonic, passphrase='')
    i = hmac.new(b'ed25519 seed', seed, hashlib.sha512).digest()
    for index in path:
        i = hmac.new(i[32:], b'\x00' + i[:32] + struct.pack('>I', index),
                     hashlib.sha512).digest()
    return eddsa.import_private_key(i[:32]).public_key()


@unittest.skipUnless(_has_ton, "TON protobuf messages not available in this build")
class TestMsgTonClearSign(common.KeepKeyTest):
    """7.17 clear-signs a WalletV4R2 transfer: with a 32-byte raw_tx and the
    transfer fields, the device rebuilds the signing cell from the fields and
    refuses unless its hash is raw_tx, so what it shows is what it signs."""

    def setUp(self):
        super().setUp()
        self.requires_firmware("7.17.0")
        self.requires_fullFeature()
        self.setup_mnemonic_allallall()

    def _sign(self, policy, **fields):
        """Sign with AdvancedMode set to `policy`; return (response or
        CallException, settled screens, ButtonRequest codes)."""
        from test_msg_display_disclosure import ScreenRecorder
        self.client.apply_policy("AdvancedMode", policy)
        msg = ton_messages.TonSignTx(address_n=parse_path(TON_PATH),
                                     raw_tx=DEPOSIT_HASH, **fields)
        codes = []
        recorder = ScreenRecorder(self.client, answer=True)
        with recorder:
            answer = self.client.callback_ButtonRequest

            def record_code(req):
                codes.append(req.code)
                return answer(req)
            self.client.callback_ButtonRequest = record_code
            try:
                result = self.client.call(msg)
            except CallException as e:
                result = e
        return result, recorder.screens, codes

    def assertRefused(self, result, screens):
        self.assertIsInstance(result, CallException)
        self.assertEqual(result.args[0], types.Failure_SyntaxError)
        self.assertEqual(result.args[1],
                         "TON transfer fields do not match signed hash")
        self.assertFalse(screens, "a refused transfer showed a screen")

    def test_ton_clear_sign_desktop_transfer(self):
        """Desktop's transfer signs with AdvancedMode OFF after reviewing the
        full recipient, amount, memo, fees, seqno, expiry and bounce; the
        signature is the device's TON key over the signing-cell hash."""
        from oled_text import TITLE_FONT, find_line, find_text
        resp, screens, codes = self._sign(False, **DEPOSIT)
        self.assertNotIsInstance(resp, CallException, resp)

        self.assertEqual(codes, [types.ButtonRequest_ConfirmOutput] * 3 +
                         [types.ButtonRequest_SignTx])
        self.assertIsNotNone(find_line(screens[0], "TON TRANSFER", TITLE_FONT))
        self.assertEqual(find_text(screens, "Send 0.05 TON to\n%s" %
                                   DEPOSIT["to_address"]), 0)
        # The memo is signed free text: it is shown escaped, as every memo is.
        self.assertEqual(find_text(screens, DEPOSIT["memo"].replace(
            "\\", "\\x5C").replace(" ", "\\x20").replace("~", "\\x7E")), 1)
        self.assertEqual(find_text(
            screens,
            "Fees are additional. Send mode 3 ignores action errors."), 2)
        self.assertEqual(find_text(
            screens, "Seqno: 12\nExpires: 1764460800\nBounce: yes"), 3)

        # The signing key is the key of this device's TON wallet address.
        pubkey = slip10_ed25519_pubkey(self.mnemonic_all,
                                       parse_path(TON_PATH))
        raw = pubkey.export_key(format='raw')
        addr = self.client.call(ton_messages.TonGetAddress(
            address_n=parse_path(TON_PATH), show_display=False))
        self.assertEqual(addr.raw_address, ton_v4r2_raw_address(raw))
        from Crypto.Signature import eddsa
        self.assertEqual(len(resp.signature), 64)
        eddsa.new(pubkey, 'rfc8032').verify(DEPOSIT_HASH,
                                            bytes(resp.signature))

    def test_ton_clear_sign_refuses_host_amount_lie(self):
        """One nanoton more than the hashed amount is refused before any
        screen, even with AdvancedMode on."""
        lie = dict(DEPOSIT, amount=DEPOSIT["amount"] + 1)
        self.assertRefused(*self._sign(True, **lie)[:2])

    def test_ton_clear_sign_refuses_host_recipient_lie(self):
        """A different valid recipient (last account byte changed, CRC
        recomputed) is refused before any screen, even with AdvancedMode on."""
        raw = bytearray(base64.urlsafe_b64decode(DEPOSIT["to_address"]))
        # crc_hqx is TON's address CRC, so the changed address stays valid.
        self.assertEqual(bytes(raw[34:]), struct.pack(
            '>H', binascii.crc_hqx(bytes(raw[:34]), 0)))
        raw[33] ^= 1
        raw[34:] = struct.pack('>H', binascii.crc_hqx(bytes(raw[:34]), 0))
        other = base64.urlsafe_b64encode(bytes(raw)).decode('ascii')
        lie = dict(DEPOSIT, to_address=other)
        self.assertRefused(*self._sign(True, **lie)[:2])

    def test_ton_clear_sign_refuses_missing_seqno(self):
        """Without seqno the cell cannot be rebuilt: refused, no screen."""
        partial = dict(DEPOSIT)
        del partial["seqno"]
        self.assertRefused(*self._sign(True, **partial)[:2])


if __name__ == '__main__':
    unittest.main()
