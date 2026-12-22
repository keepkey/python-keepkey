# This file is part of the KeepKey project.
#
# Copyright (C) 2026 KeepKey
#
# This library is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
"""Uniswap on Base clear-signs end to end, with AdvancedMode off.

APPROVE_ENVELOPE and SWAP_ENVELOPE are the exact signedPayloads the deployed
ClearSign Worker returned on 2026-10-03 (source revision 77121a317) for the
Base USDC approve to Permit2 and for the Universal Router decoder entry with
USDC and USDbC identities. They are certified by the Base (8453) certificate
from the 2026-10-03 root ceremony. SWAP_CALLDATA is real Base transaction
0x81fa9e1f87d0b269986082edbdaebbf6c0b005918f389f6762601b47139d27e1 (PERMIT2_PERMIT + V3_SWAP_EXACT_IN, USDC -> USDbC).
"""

import unittest

import common
from keepkeylib.client import CallException
from keepkeylib.tools import parse_path
from oled_text import TITLE_FONT, find_line, shows
from test_msg_display_disclosure import ScreenRecorder

APPROVE_ENVELOPE = bytes.fromhex(
    "030101000021056b359b004b6565704b657920416c7068612037313600000000"
    "00000000000000000000000342f5f9704494b3f9bd72295eecaf29d783d23ea0"
    "2b2dc9f48abcd2e46d4850cfd3f4638bcd78bd822b88d56dc66bb34c167e3509"
    "597a8d3e86a37f14c5b89a504b04f2868e5fcb3ff93f317e2cae7b1cfca14955"
    "9a272a3ea713125d37757a980500002105833589fcd6edb6e08f4c7c32d4f71b"
    "54bda02913095ea7b30007617070726f766502075370656e6465720600000000"
    "0022d473030f116ddee9f6b43ac78ba30009416c6c6f77616e63650506045553"
    "4443060007556e6973776170454c65742074686520556e697377617020617070"
    "726f76616c20636f6e7472616374207370656e6420757020746f207b317d2066"
    "6f722074726164657320796f75207369676e01000000008087528a4f35ce9aff"
    "ca9aa2423523d70c508f88c69be9027d42fd9379a6fcb33e2cce6c7f2eb0d5bd"
    "46465ab67eb03ee46006804b9d42fccd530ea35c86078d9d1c")

SWAP_ENVELOPE = bytes.fromhex(
    "030101000021056b359b004b6565704b657920416c7068612037313600000000"
    "00000000000000000000000342f5f9704494b3f9bd72295eecaf29d783d23ea0"
    "2b2dc9f48abcd2e46d4850cfd3f4638bcd78bd822b88d56dc66bb34c167e3509"
    "597a8d3e86a37f14c5b89a504b04f2868e5fcb3ff93f317e2cae7b1cfca14955"
    "9a272a3ea713125d37757a9807000021053fc91a3afd70395cd496c647d5a6cc"
    "9d4b2b7fad3593564c0007657865637574650107556e697377617002833589fc"
    "d6edb6e08f4c7c32d4f71b54bda02913060455534443d9aaec86b65d86f6a7b5"
    "b1b0c42ffa531710b6ca060555534462430100000000801a02764ec9e5f453d8"
    "1ef1ec5eb3ca22504ff159cc414e78ffbe72ed68f595373b2335bf0a8e043e4b"
    "ec4951398b081d968961f8bc9ee6602274115f0903f27b1b")

SWAP_CALLDATA = bytes.fromhex(
    "3593564c00000000000000000000000000000000000000000000000000000000"
    "0000006000000000000000000000000000000000000000000000000000000000"
    "000000a000000000000000000000000000000000000000000000000000000000"
    "6ac1740a00000000000000000000000000000000000000000000000000000000"
    "000000020a000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000200000000000000000000000000000000000000000000000000000000"
    "0000004000000000000000000000000000000000000000000000000000000000"
    "000001c000000000000000000000000000000000000000000000000000000000"
    "00000160000000000000000000000000833589fcd6edb6e08f4c7c32d4f71b54"
    "bda02913000000000000000000000000ffffffffffffffffffffffffffffffff"
    "ffffffff00000000000000000000000000000000000000000000000000000000"
    "6ae8f9fc00000000000000000000000000000000000000000000000000000000"
    "000000140000000000000000000000003fc91a3afd70395cd496c647d5a6cc9d"
    "4b2b7fad00000000000000000000000000000000000000000000000000000000"
    "6ac1740400000000000000000000000000000000000000000000000000000000"
    "000000e000000000000000000000000000000000000000000000000000000000"
    "00000041e00cccc890d55b0ef26aca5cff2de292fef671a44effbc2a193aedce"
    "b46b392545d54a2b769516388081ab2300e7e1567c12bb9a060c0a0f89e5ca2b"
    "0b4041311b000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "00000100000000000000000000000000b0712964ddbaa3430dc0637f1ee4dd19"
    "279829e900000000000000000000000000000000000000000000000000000000"
    "015ef3c000000000000000000000000000000000000000000000000000000000"
    "0000b35000000000000000000000000000000000000000000000000000000000"
    "000000a000000000000000000000000000000000000000000000000000000000"
    "0000000100000000000000000000000000000000000000000000000000000000"
    "0000002b833589fcd6edb6e08f4c7c32d4f71b54bda02913000064d9aaec86b6"
    "5d86f6a7b5b1b0c42ffa531710b6ca0000000000000000000000000000000000"
    "00000000")

# Live Worker entry (2026-10-03, revision 2592e2570) for Universal Router 2.1.2
# with the USDC identity, and real Base transaction
# 0x30f15250e5cf168721146e10b5ee5348f65e13c18b91eae451f7a27459c7168e
# (PERMIT2_PERMIT + V3_SWAP_EXACT_IN + UNWRAP_WETH, USDC -> ETH): 1,146 bytes,
# past the first 1,024-byte chunk.
UR212_ENVELOPE = bytes.fromhex(
    "030101000021056b359b004b6565704b657920416c7068612037313600000000"
    "00000000000000000000000342f5f9704494b3f9bd72295eecaf29d783d23ea0"
    "2b2dc9f48abcd2e46d4850cfd3f4638bcd78bd822b88d56dc66bb34c167e3509"
    "597a8d3e86a37f14c5b89a504b04f2868e5fcb3ff93f317e2cae7b1cfca14955"
    "9a272a3ea713125d37757a980700002105d6145b2d3f379919e8cdeda7b97e37"
    "c4b2ca9c403593564c0007657865637574650107556e697377617001833589fc"
    "d6edb6e08f4c7c32d4f71b54bda02913060455534443010000000080a3e5938d"
    "7538555cb964d071fdd661717878436237a02a1b8a9db5e3f8ab2a2748e8e106"
    "2fed388480f70b2941ea79ab46c2511bf8a3b75ca0e29d146ce7ac7b1b")

USDC_TO_ETH_CALLDATA = bytes.fromhex(
    "3593564c00000000000000000000000000000000000000000000000000000000"
    "0000006000000000000000000000000000000000000000000000000000000000"
    "000000a000000000000000000000000000000000000000000000000000000000"
    "6ac1ce0e00000000000000000000000000000000000000000000000000000000"
    "000000030a000c00000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000300000000000000000000000000000000000000000000000000000000"
    "0000006000000000000000000000000000000000000000000000000000000000"
    "000001e000000000000000000000000000000000000000000000000000000000"
    "0000034000000000000000000000000000000000000000000000000000000000"
    "00000160000000000000000000000000833589fcd6edb6e08f4c7c32d4f71b54"
    "bda02913000000000000000000000000ffffffffffffffffffffffffffffffff"
    "ffffffff00000000000000000000000000000000000000000000000000000000"
    "6ae9540600000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000d6145b2d3f379919e8cdeda7b97e37c4"
    "b2ca9c4000000000000000000000000000000000000000000000000000000000"
    "6ac1ce0e00000000000000000000000000000000000000000000000000000000"
    "000000e000000000000000000000000000000000000000000000000000000000"
    "00000041bca0b1b572f6c49216e7bc80f764b2bd463f3648cceeb049139b082e"
    "b8cf25e12b39513398869adc3e19d6840a20537f762088699307da12d6b04804"
    "c8c4b3061b000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000014000000000000000000000000000000000000000000000000000000000"
    "0000000200000000000000000000000000000000000000000000000000000000"
    "019a954600000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "000000c000000000000000000000000000000000000000000000000000000000"
    "0000000100000000000000000000000000000000000000000000000000000000"
    "0000012000000000000000000000000000000000000000000000000000000000"
    "0000002b833589fcd6edb6e08f4c7c32d4f71b54bda029130000644200000000"
    "0000000000000000000000000000060000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "000000400000000000000000000000008212891ace49f6dd4a5951f287b93a9c"
    "970ee4740000000000000000000000000000000000000000000000000022f5e2"
    "7c87c9a0756e6978000001a104f16ff48000964c0000000c0100")

# Real Base transaction
# 0x2774799b4293d2bfed7c72948b5463b6ab634054dec92a9118cc54c68d5ca24b to
# Universal Router 2.1.2 (V4_SWAP: SWAP_EXACT_IN, SETTLE, TAKE; 0.0004 ETH ->
# USDC): 1,306 bytes, its TAKE past the first 1,024-byte chunk. Reviewed under
# UR212_ENVELOPE, whose router is listed for V4 with its own V4Router layout.
ETH_TO_USDC_V4_CALLDATA = bytes.fromhex(
    "3593564c00000000000000000000000000000000000000000000000000000000"
    "0000006000000000000000000000000000000000000000000000000000000000"
    "000000a000000000000000000000000000000000000000000000000000000000"
    "6ac2e36b00000000000000000000000000000000000000000000000000000000"
    "0000000110000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000100000000000000000000000000000000000000000000000000000000"
    "0000002000000000000000000000000000000000000000000000000000000000"
    "0000040000000000000000000000000000000000000000000000000000000000"
    "0000004000000000000000000000000000000000000000000000000000000000"
    "0000008000000000000000000000000000000000000000000000000000000000"
    "00000003070b0e00000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000300000000000000000000000000000000000000000000000000000000"
    "0000006000000000000000000000000000000000000000000000000000000000"
    "0000026000000000000000000000000000000000000000000000000000000000"
    "000002e000000000000000000000000000000000000000000000000000000000"
    "000001e000000000000000000000000000000000000000000000000000000000"
    "0000002000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "000000a000000000000000000000000000000000000000000000000000000000"
    "000001a000000000000000000000000000000000000000000000000000016bcc"
    "41e9000000000000000000000000000000000000000000000000000000000000"
    "00103f4400000000000000000000000000000000000000000000000000000000"
    "0000000100000000000000000000000000000000000000000000000000000000"
    "00000020000000000000000000000000833589fcd6edb6e08f4c7c32d4f71b54"
    "bda0291300000000000000000000000000000000000000000000000000000000"
    "0000017700000000000000000000000000000000000000000000000000000000"
    "0000000400000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "000000a000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000006000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000100000000000000000000000000000000000000000000000000000000"
    "00000060000000000000000000000000833589fcd6edb6e08f4c7c32d4f71b54"
    "bda02913000000000000000000000000cb92e89635f248caf7f92abdc7926107"
    "05c3004900000000000000000000000000000000000000000000000000000000"
    "00000000756e6978000001a1092ce0948000adcc96dc8a370100")
ETH_TO_USDC_V4_VALUE = 400000000000000

USDC = bytes.fromhex("833589fcd6edb6e08f4c7c32d4f71b54bda02913")
PERMIT2 = bytes.fromhex("000000000022d473030f116ddee9f6b43ac78ba3")
ROUTER = bytes.fromhex("3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad")
ROUTER_212 = bytes.fromhex("d6145b2d3f379919e8cdeda7b97e37c4b2ca9c40")
CLASSIFICATION_VERIFIED = 1
KEYID_DELEGATE = 0x80
# The fee screen names the chain off mainnet (7.15 ethereum_transactionTitle).
FEE_TITLE = "TX ON BASE"
# Gas limit 200,000 times 10,000,000 wei per gas on all four calls.
MAX_GAS = "up to 0.000002 ETH for gas?"
# From 7.17 a recipient other than the signing account is marked, as an
# ERC-7730 recipient is; the mark is the Recipient screen's second page.
NOT_THIS_WALLET = "NOT this wallet"


class TestEthereumCertifiedUniswap(common.KeepKeyTest):
    def setUp(self):
        super(TestEthereumCertifiedUniswap, self).setUp()
        self.requires_firmware("7.16.0")
        self.requires_message("EthereumTxMetadata")
        self.setup_mnemonic_allallall()

    def _sign(self, to, data, envelope, value=0):
        resp = self.client.ethereum_send_tx_metadata(
            signed_payload=envelope, metadata_version=3, key_id=KEYID_DELEGATE)
        self.assertEqual(resp.classification, CLASSIFICATION_VERIFIED)
        recorder = ScreenRecorder(self.client, answer=True,
                                  screenshot_group="eth-certified-uniswap")
        with recorder:
            sig = self.client.ethereum_sign_tx(
                n=parse_path("m/44'/60'/0'/0/0"), nonce=0,
                gas_price=10**7, gas_limit=200000, to=to, value=value, data=data,
                chain_id=8453)
        self.assertEqual(len(sig[1]), 32)
        return recorder.screens

    def assertScreens(self, screens, expected):
        """Check each review body and the final gas limit in screen order."""
        if len(screens) != len(expected):
            self.fail("%d screens, expected %d" % (len(screens), len(expected)))
        for i, (screen, (title, body)) in enumerate(zip(screens, expected)):
            if find_line(screen, title, TITLE_FONT) is None:
                self.fail("screen %d title is not %r" % (i, title))
            # The fee preamble varies with the call and firmware version.
            # Its cap and denomination fit together on the last line.
            matches = (find_line(screen, body) is not None if title == FEE_TITLE
                       else shows(screen, body))
            if not matches:
                self.fail("screen %d (%s) does not show %r" % (i, title, body))

    def test_unlimited_approve_to_permit2_names_uniswap_and_the_limit(self):
        data = (bytes.fromhex("095ea7b3") + b"\0" * 12 + PERMIT2 + b"\xff" * 32)
        screens = self._sign(USDC, data, APPROVE_ENVELOPE)
        # The certified review states the UNLIMITED allowance itself, so the
        # device's separate warning waits for it and is not shown (SRS-7.16
        # R-7.4; firmware ethereum.c unlimited_deferred).
        self.assertScreens(screens, [
            ("UNISWAP", "Let the Uniswap approval contract spend up to UNLIMITED "
                        "USDC for trades you sign"),
            ("LIMITS", "Can spend up to\nUNLIMITED USDC"),
            ("CONTRACT", "approve\n0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
            ("SPENDER", "0x000000000022D473030F116dDEE9F6B43aC78BA3"),
            ("KEEPKEY CLEARSIGN", "Described by KeepKey Alpha 716 A9531B9D\n"
                                  "certified by KeepKey"),
            (FEE_TITLE, MAX_GAS),
        ])

    def test_real_base_swap_reads_as_swap_with_limits_and_allowance(self):
        screens = self._sign(ROUTER, SWAP_CALLDATA, SWAP_ENVELOPE)
        self.assertScreens(screens, [
            ("UNISWAP", "Swap 23 USDC for at least 0.045904 USDbC"),
            ("LIMITS", "You spend\n23 USDC"),
            ("LIMITS", "Output at least\n0.045904 USDbC"),
            ("RECIPIENT", "Output goes to\n"
                          "0xB0712964dDbAa3430dC0637F1ee4dD19279829e9"),
            ("RECIPIENT", NOT_THIS_WALLET),
            ("ALLOWANCE", "This router may spend up to UNLIMITED USDC until "
                          "2026-11-02 UTC"),
            ("CONTRACT", "execute\n0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD"),
            ("KEEPKEY CLEARSIGN", "Described by KeepKey Alpha 716 A9531B9D\n"
                                  "certified by KeepKey"),
            (FEE_TITLE, MAX_GAS),
        ])

    def swapThenFee(self, review):
        """A swap past the first chunk is reviewed once every byte is in. From
        7.17 the fee screen follows it as the final confirm; 7.16.0 asked the
        fee first."""
        if self.firmware_at_least("7.17.0"):
            return review + [(FEE_TITLE, MAX_GAS)]
        return [(FEE_TITLE, MAX_GAS)] + review

    def test_token_to_eth_past_the_first_chunk_is_reviewed_after_the_last_byte(self):
        self.assertGreater(len(USDC_TO_ETH_CALLDATA), 1024)
        screens = self._sign(ROUTER_212, USDC_TO_ETH_CALLDATA, UR212_ENVELOPE)
        self.assertScreens(screens, self.swapThenFee([
            ("UNISWAP", "Swap 26.907974 USDC for at least 0.00984050230885008 ETH"),
            ("LIMITS", "You spend\n26.907974 USDC"),
            ("LIMITS", "Output at least\n0.00984050230885008 ETH"),
            ("RECIPIENT", "Output goes to\n"
                          "0x8212891AcE49f6dD4A5951f287b93A9C970ee474"),
            ("RECIPIENT", NOT_THIS_WALLET),
            ("ALLOWANCE", "This router may spend up to UNLIMITED USDC until "
                          "2026-11-03 UTC"),
            ("CONTRACT", "execute\n0xd6145b2D3F379919E8CdEda7B97e37c4b2Ca9c40"),
            ("KEEPKEY CLEARSIGN", "Described by KeepKey Alpha 716 A9531B9D\n"
                                  "certified by KeepKey"),
        ]))

    def test_token_to_eth_with_a_changed_tail_byte_is_not_the_reviewed_swap(self):
        data = bytearray(USDC_TO_ETH_CALLDATA)
        data[-33] ^= 0x01  # the unwrap minimum, past byte 1024
        screens = self._sign(ROUTER_212, bytes(data), UR212_ENVELOPE)
        self.assertFalse(any(shows(s, "0.00984050230885008 ETH") for s in screens))

    def test_real_v4_eth_to_usdc_is_reviewed_with_its_router_layout(self):
        self.assertGreater(len(ETH_TO_USDC_V4_CALLDATA), 1024)
        screens = self._sign(ROUTER_212, ETH_TO_USDC_V4_CALLDATA, UR212_ENVELOPE,
                             value=ETH_TO_USDC_V4_VALUE)
        self.assertScreens(screens, self.swapThenFee([
            ("UNISWAP", "Swap 0.0004 ETH for at least 1.064772 USDC"),
            ("LIMITS", "You spend\n0.0004 ETH"),
            ("LIMITS", "Output at least\n1.064772 USDC"),
            ("RECIPIENT", "Output goes to\n"
                          "0xCb92e89635F248CAF7F92abDC792610705c30049"),
            ("RECIPIENT", NOT_THIS_WALLET),
            ("CONTRACT", "execute\n0xd6145b2D3F379919E8CdEda7B97e37c4b2Ca9c40"),
            ("KEEPKEY CLEARSIGN", "Described by KeepKey Alpha 716 A9531B9D\n"
                                  "certified by KeepKey"),
        ]))

    def test_real_v4_paying_this_wallet_marks_the_recipient_as_this_wallet(self):
        # The same swap with its TAKE paying the signing account instead.
        other = bytes.fromhex("cb92e89635f248caf7f92abdc792610705c30049")
        self.assertEqual(ETH_TO_USDC_V4_CALLDATA.count(other), 1)
        me = bytes(self.client.ethereum_get_address(parse_path("m/44'/60'/0'/0/0")))
        screens = self._sign(ROUTER_212, ETH_TO_USDC_V4_CALLDATA.replace(other, me),
                             UR212_ENVELOPE, value=ETH_TO_USDC_V4_VALUE)
        self.assertScreens(screens, self.swapThenFee([
            ("UNISWAP", "Swap 0.0004 ETH for at least 1.064772 USDC"),
            ("LIMITS", "You spend\n0.0004 ETH"),
            ("LIMITS", "You receive at least\n1.064772 USDC"),
            ("RECIPIENT", "Output goes to\n"
                          "0x73d0385F4d8E00C5e6504C6030F47BF6212736A8"),
            ("RECIPIENT", "(this wallet)"),
            ("CONTRACT", "execute\n0xd6145b2D3F379919E8CdEda7B97e37c4b2Ca9c40"),
            ("KEEPKEY CLEARSIGN", "Described by KeepKey Alpha 716 A9531B9D\n"
                                  "certified by KeepKey"),
        ]))
        self.assertFalse(any(shows(s, NOT_THIS_WALLET) for s in screens))

    def test_real_v4_with_a_changed_take_currency_is_refused(self):
        data = bytearray(ETH_TO_USDC_V4_CALLDATA)
        self.assertEqual(data[1200:1220], USDC)  # TAKE's currency, past byte 1024
        data[1219] ^= 0x01
        resp = self.client.ethereum_send_tx_metadata(
            signed_payload=UR212_ENVELOPE, metadata_version=3,
            key_id=KEYID_DELEGATE)
        self.assertEqual(resp.classification, CLASSIFICATION_VERIFIED)
        recorder = ScreenRecorder(self.client, answer=True,
                                  screenshot_group="eth-certified-uniswap")
        # The swap's TAKE no longer takes its output: the certified entry
        # does not describe this call, which is refused, not shown.
        with self.assertRaises(CallException) as e:
            with recorder:
                self.client.ethereum_sign_tx(
                    n=parse_path("m/44'/60'/0'/0/0"), nonce=0,
                    gas_price=10**7, gas_limit=200000, to=ROUTER_212,
                    value=ETH_TO_USDC_V4_VALUE, data=bytes(data),
                    chain_id=8453)
        self.assertEqual(e.exception.args[1],
                         "Certified description invalid or not for this tx")
        self.assertFalse(any(shows(s, "1.064772 USDC")
                             for s in recorder.screens))


if __name__ == "__main__":
    unittest.main()
