# This file is part of the KeepKey project.
#
# Copyright (C) 2026 KeepKey
#
# This library is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License version 3
# as published by the Free Software Foundation.

"""Row 90: swaps.pro derives the Token-2022 confidential-balance keys from a
signature over "solana-conf-bal/v1" (spl-token-2022 confidentialTransferKeys:
the standard derivation signs exactly that text, the seed-scoped one signs it
followed by a seed). The device must say what the signature is, not call it
harmless plain text, and the signature must be the plain Ed25519 one the
derivation expects."""

import unittest

import common
from Crypto.Signature import eddsa
from keepkeylib import messages_solana_pb2 as solana
from keepkeylib.tools import parse_path
from oled_text import find_line, shows, TITLE_FONT
from test_msg_display_disclosure import ScreenRecorder

PATH = parse_path("m/44'/501'/0'/0'")
MESSAGE = b"solana-conf-bal/v1"
WARNING = ("Private-balance key. Anyone holding this signature can read all "
           "balances under this key. Never share it.")


class TestSolanaConfBalMessage(common.KeepKeyTest):

    def setUp(self):
        super(TestSolanaConfBalMessage, self).setUp()
        self.requires_fullFeature()
        # 7.15 introduced plain-text review. The specific private-key
        # warning arrived later, so retain the ordinary-text control on 7.15.
        self.requires_firmware("7.15.0")
        self.requires_message("SolanaSignMessage")
        self.setup_mnemonic_allallall()

    def _sign(self, message, group):
        recorder = ScreenRecorder(self.client, answer=True,
                                  screenshot_group=group)
        with recorder:
            resp = self.client.call(solana.SolanaSignMessage(
                address_n=PATH, message=message))
        return resp, recorder.screens

    def _assert_named(self, screens):
        self.assertTrue(
            any(find_line(sc, "PRIVATE KEY REQUEST", TITLE_FONT) is not None
                and shows(sc, WARNING) for sc in screens),
            "no Private Key Request screen with the whole warning")
        for sc in screens:
            self.assertIsNone(
                find_line(sc, "SOLANA MESSAGE", TITLE_FONT),
                "the derivation message was called harmless plain text")

    def _assert_signature(self, resp, message):
        eddsa.new(eddsa.import_public_key(bytes(resp.public_key)),
                  "rfc8032").verify(message, bytes(resp.signature))

    def test_standard_derivation_message(self):
        self.requires_firmware("7.17.0")
        self.client.apply_policy("AdvancedMode", False)
        resp, screens = self._sign(MESSAGE, "conf-bal-standard")
        self._assert_named(screens)
        self._assert_signature(resp, MESSAGE)

    def test_seed_scoped_derivation_message(self):
        self.requires_firmware("7.17.0")
        # A raw seed is not plain text: AdvancedMode gates it, and the review
        # still names it before the raw bytes.
        self.client.apply_policy("AdvancedMode", True)
        message = MESSAGE + bytes([0x00, 0xff, 0x10, 0x20])
        resp, screens = self._sign(message, "conf-bal-seeded")
        self._assert_named(screens)
        self._assert_signature(resp, message)

    def test_ordinary_text_is_not_named(self):
        self.client.apply_policy("AdvancedMode", False)
        _, screens = self._sign(b"hello from a dapp", "plain-text")
        for sc in screens:
            self.assertIsNone(find_line(sc, "PRIVATE KEY REQUEST", TITLE_FONT))
        # Control for the title search used above.
        self.assertTrue(any(find_line(sc, "SOLANA MESSAGE", TITLE_FONT)
                            is not None for sc in screens))


if __name__ == "__main__":
    unittest.main()
