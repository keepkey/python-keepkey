# This file is part of the TREZOR project.
#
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

import hashlib
import string
import unittest
import time
import common

from keepkeylib import messages_pb2 as proto
from keepkeylib import types_pb2 as proto_types
from keepkeylib.tools import parse_path
from mnemonic import Mnemonic


class TestDeviceRecovery(common.KeepKeyTest):
    def _cipher_at(self, request, word_pos, character_pos):
        self.assertIsInstance(request, proto.CharacterRequest)
        self.assertEqual((request.word_pos, request.character_pos),
                         (word_pos, character_pos))
        # Any permutation is valid. Every letter must be usable exactly once.
        cipher = self.client.debug.read_recovery_cipher()
        self.assertCountEqual(cipher, string.ascii_lowercase)
        return cipher

    def test_pin_passphrase(self):
        mnemonic = self.mnemonic12
        ret = self.client.call_raw(proto.RecoveryDevice(word_count=12,
                                   passphrase_protection=True,
                                   pin_protection=True,
                                   label='label',
                                   language='english',
                                   enforce_wordlist=True,
                                   use_character_cipher=True))

        self.assertIsInstance(ret, proto.PinMatrixRequest)
        self.client._capture_oled_after_animation(1.05, (192, 256, 0, 64))

        # Enter PIN for first time
        pin_encoded = self.client.debug.encode_pin(self.pin6)
        ret = self.client.call_raw(proto.PinMatrixAck(pin=pin_encoded))
        self.assertIsInstance(ret, proto.PinMatrixRequest)
        self.client._capture_oled_after_animation(1.05, (192, 256, 0, 64))

        # Enter PIN for second time
        pin_encoded = self.client.debug.encode_pin(self.pin6)
        ret = self.client.call_raw(proto.PinMatrixAck(pin=pin_encoded))

        # Reminder UI
        self.assertIsInstance(ret, proto.ButtonRequest)
        self.client._capture_oled_after_animation(0.35, (76, 256, 0, 64))
        self.client.debug.press_yes()
        ret = self.client.call_raw(proto.ButtonAck())

        mnemonic_words = mnemonic.split(' ')

        for index, word in enumerate(mnemonic_words):
            for position, character in enumerate(word):
                self.assertIsInstance(ret, proto.CharacterRequest)
                self.client._capture_oled_after_animation(
                    0.35, (76, 256, 0, 64))
                cipher = self._cipher_at(ret, index, position)

                encoded_character = cipher[ord(character) - 97]
                ret = self.client.call_raw(proto.CharacterAck(character=encoded_character))

                auto_completed = self.client.debug.read_recovery_auto_completed_word()

                if word == auto_completed:
                    if len(mnemonic_words) != index + 1:
                        ret = self.client.call_raw(proto.CharacterAck(character=' '))
                    break

        # Send final ack
        self.assertIsInstance(ret, proto.CharacterRequest)
        ret = self.client.call_raw(proto.CharacterAck(done=True))

        self.assertIsInstance(ret, proto.Success)
        self.assertEndsWith(ret.message, "Device recovered")

        # Mnemonic is the same
        self.client.init_device()
        self.assertEqual(self.client.debug.read_mnemonic(), self.mnemonic12)

        self.assertTrue(self.client.features.pin_protection)
        self.assertTrue(self.client.features.passphrase_protection)

        # Do passphrase-protected action, PassphraseRequest should be raised
        resp = self.client.call_raw(proto.Ping(passphrase_protection=True))
        self.assertIsInstance(resp, proto.PassphraseRequest)
        self.client.call_raw(proto.Cancel())

        self.client.clear_session()

        # Do PIN-protected action, PinRequest should be raised
        resp = self.client.call_raw(proto.Ping(pin_protection=True))
        self.assertIsInstance(resp, proto.PinMatrixRequest)
        self.client.call_raw(proto.Cancel())

    def test_nopin_nopassphrase(self):
        mnemonic = self.mnemonic12
        ret = self.client.call_raw(proto.RecoveryDevice(word_count=12,
                                   passphrase_protection=False,
                                   pin_protection=False,
                                   label='label',
                                   language='english',
                                   enforce_wordlist=True,
                                   use_character_cipher=True))

        # Reminder UI
        self.assertIsInstance(ret, proto.ButtonRequest)
        self.client._capture_oled_after_animation(0.35, (76, 256, 0, 64))
        self.client.debug.press_yes()
        ret = self.client.call_raw(proto.ButtonAck())

        mnemonic_words = mnemonic.split(' ')
        captured_cipher = False

        for index, word in enumerate(mnemonic_words):
            for position, character in enumerate(word):
                self.assertIsInstance(ret, proto.CharacterRequest)
                self.client._capture_oled_after_animation(
                    0.35, (76, 256, 0, 64))
                cipher = self._cipher_at(ret, index, position)
                if not captured_cipher:
                    # CharacterRequest is driven manually and never reaches
                    # callback_ButtonRequest(); capture only after DebugLink
                    # proves this is the active randomized cipher grid.
                    self.client.capture_oled()
                    captured_cipher = True

                encoded_character = cipher[ord(character) - 97]
                ret = self.client.call_raw(proto.CharacterAck(character=encoded_character))

                auto_completed = self.client.debug.read_recovery_auto_completed_word()

                if word == auto_completed:
                    if len(mnemonic_words) != index + 1:
                        ret = self.client.call_raw(proto.CharacterAck(character=' '))
                    break

        # Send final ack
        self.assertIsInstance(ret, proto.CharacterRequest)
        ret = self.client.call_raw(proto.CharacterAck(done=True))

        self.assertIsInstance(ret, proto.Success)
        self.assertEndsWith(ret.message, "Device recovered")

        # Mnemonic is the same
        self.client.init_device()
        self.assertEqual(self.client.debug.read_mnemonic(), self.mnemonic12)

        self.assertFalse(self.client.features.pin_protection)
        self.assertFalse(self.client.features.passphrase_protection)

        # Do passphrase-protected action, PassphraseRequest should NOT be raised
        resp = self.client.call_raw(proto.Ping(passphrase_protection=True))
        self.assertIsInstance(resp, proto.Success)

        # Do PIN-protected action, PinRequest should NOT be raised
        resp = self.client.call_raw(proto.Ping(pin_protection=True))
        self.assertIsInstance(resp, proto.Success)

    def test_character_fail(self):
        ret = self.client.call_raw(proto.RecoveryDevice(word_count=12,
                                   passphrase_protection=False,
                                   pin_protection=False,
                                   label='label',
                                   language='english',
                                   enforce_wordlist=True,
                                   use_character_cipher=True))

        # Reminder UI
        self.assertIsInstance(ret, proto.ButtonRequest)
        self.client.debug.press_yes()
        ret = self.client.call_raw(proto.ButtonAck())

        self.assertIsInstance(ret, proto.CharacterRequest)
        ret = self.client.call_raw(proto.CharacterAck(character='1'))
        self.assertIsInstance(ret, proto.Failure)
        self.assertEqual(ret.code, proto_types.Failure_SyntaxError)
        self.assertEndsWith(ret.message, "Character must be from a to z")

    def test_invalid_bip39_word_rejected(self):
        """Enter a non-BIP-39 word during cipher recovery and verify rejection.

        With enforce_wordlist=True, completing a word that isn't in the
        BIP-39 wordlist must return Failure immediately.
        The canonical 7.15 product includes per-word validation.
        """
        self.requires_firmware("7.15.0")
        ret = self.client.call_raw(proto.RecoveryDevice(word_count=12,
                                   passphrase_protection=False,
                                   pin_protection=False,
                                   label='label',
                                   language='english',
                                   enforce_wordlist=True,
                                   use_character_cipher=True))

        # Reminder UI
        self.assertIsInstance(ret, proto.ButtonRequest)
        self.client.debug.press_yes()
        ret = self.client.call_raw(proto.ButtonAck())

        # Enter two 'z' characters via cipher — "zz" is not a BIP-39 word
        for position in range(2):
            cipher = self._cipher_at(ret, 0, position)
            encoded_z = cipher[ord('z') - 97]
            ret = self.client.call_raw(proto.CharacterAck(character=encoded_z))

        # Complete the word by pressing space
        self.assertIsInstance(ret, proto.CharacterRequest)
        ret = self.client.call_raw(proto.CharacterAck(character=' '))

        # Firmware rejects immediately with Failure -- word not in BIP-39 wordlist
        self.assertIsInstance(ret, proto.Failure)
        self.assertEqual(ret.code, proto_types.Failure_SyntaxError)
        self.assertIn("Word not found", ret.message)

        # Capture the OLED rejection screen via DebugLink
        # The firmware renders "Word not in wordlist" before sending Failure
        import os as _os
        if _os.environ.get('KEEPKEY_SCREENSHOT') == '1' and self.client.debug:
            self.client._capture_oled()

    def test_backspace(self):
        mnemonic = self.mnemonic12
        ret = self.client.call_raw(proto.RecoveryDevice(word_count=12,
                                   passphrase_protection=False,
                                   pin_protection=False,
                                   label='label',
                                   language='english',
                                   enforce_wordlist=True,
                                   use_character_cipher=True))

        # Reminder UI
        self.assertIsInstance(ret, proto.ButtonRequest)
        self.client.debug.press_yes()
        ret = self.client.call_raw(proto.ButtonAck())

        mnemonic_words = mnemonic.split(' ')

        for index, word in enumerate(mnemonic_words):
            for position, character in enumerate(word):
                cipher = self._cipher_at(ret, index, position)

                encoded_character = cipher[ord(character) - 97]
                ret = self.client.call_raw(proto.CharacterAck(character=encoded_character))

                auto_completed = self.client.debug.read_recovery_auto_completed_word()

                if word == auto_completed:
                    if len(mnemonic_words) != index + 1:
                        ret = self.client.call_raw(proto.CharacterAck(character=' '))
                    break


        for character in mnemonic:
            self.assertIsInstance(ret, proto.CharacterRequest)
            ret = self.client.call_raw(proto.CharacterAck(delete=True))

        for index, word in enumerate(mnemonic_words):
            for position, character in enumerate(word):
                cipher = self._cipher_at(ret, index, position)

                encoded_character = cipher[ord(character) - 97]
                ret = self.client.call_raw(proto.CharacterAck(character=encoded_character))

                auto_completed = self.client.debug.read_recovery_auto_completed_word()

                if word == auto_completed:
                    if len(mnemonic_words) != index + 1:
                        ret = self.client.call_raw(proto.CharacterAck(character=' '))
                    break

        # Send final ack
        self.assertIsInstance(ret, proto.CharacterRequest)
        ret = self.client.call_raw(proto.CharacterAck(done=True))

        self.assertIsInstance(ret, proto.Success)
        self.assertEndsWith(ret.message, "Device recovered")

        # Mnemonic is the same
        self.client.init_device()
        self.assertEqual(self.client.debug.read_mnemonic(), self.mnemonic12)

        self.assertFalse(self.client.features.pin_protection)
        self.assertFalse(self.client.features.passphrase_protection)

        # Do passphrase-protected action, PassphraseRequest should NOT be raised
        resp = self.client.call_raw(proto.Ping(passphrase_protection=True))
        self.assertIsInstance(resp, proto.Success)

        # Do PIN-protected action, PinRequest should NOT be raised
        resp = self.client.call_raw(proto.Ping(pin_protection=True))
        self.assertIsInstance(resp, proto.Success)

    def test_reset_and_recover(self):
        for strength in (128, 192, 256):
            external_entropy = self.client._get_local_entropy()

            ret = self.client.call_raw(proto.ResetDevice(display_random=False,
                                                strength=strength,
                                                passphrase_protection=False,
                                                pin_protection=False,
                                                language='english',
                                                label='test'))

            # Provide entropy
            self.assertIsInstance(ret, proto.EntropyRequest)
            # Compute the expected words independently of the pages and the
            # stored mnemonic, using the two actual inputs to this reset.
            internal_entropy = self.client.debug.read_reset_entropy()
            self.assertEqual(len(internal_entropy), 32)
            digest = hashlib.sha256(internal_entropy + external_entropy).digest()
            expected = Mnemonic('english').to_mnemonic(digest[:strength // 8])
            resp = self.client.call_raw(proto.EntropyAck(entropy=external_entropy))

            # Explainer Dialog
            self.assertIsInstance(resp, proto.ButtonRequest)
            self.client.debug.press_yes()
            resp = self.client.call_raw(proto.ButtonAck())

            mnemonic = []
            while isinstance(resp, proto.ButtonRequest):
                words = self.client.debug.read_reset_word()
                # The debug build raises one ButtonRequest per physical
                # subpage, and every subpage of a word group reports the same
                # reset_word. Whether a group spills onto a second subpage
                # depends on glyph widths, so without this the random
                # mnemonic made the test flaky ("Invalid mnemonic").
                if not mnemonic or mnemonic[-1] != words:
                    mnemonic.append(words)
                self.client.debug.press_yes()
                # A subpage cannot finish on debug approval alone. Its own
                # ButtonAck is required; a stale ack from the prior subpage
                # must not release the next request prematurely.
                time.sleep(0.2)
                self.assertFalse(self.client.transport.ready_to_read(),
                    'backup page completed before its ButtonAck')
                resp = self.client.call_raw(proto.ButtonAck())

            self.assertIsInstance(resp, proto.Success,
                                  'reset completion at %d bits' % strength)
            self.assertEqual(resp.message, 'Device reset')
            mnemonic = ' '.join(mnemonic)
            self.assertEqual(len(mnemonic.split()), strength // 32 * 3)
            self.assertEqual(mnemonic, expected)
            self.assertEqual(self.client.debug.read_mnemonic(), expected)

            # wipe device
            ret = self.client.call_raw(proto.WipeDevice())
            self.assertIsInstance(ret, proto.ButtonRequest)
            self.client.debug.press_yes()
            ret = self.client.call_raw(proto.ButtonAck())
            self.assertIsInstance(ret, proto.Success)
            self.assertEqual(ret.message, 'Device wiped')

            # recover devce
            ret = self.client.call_raw(proto.RecoveryDevice(word_count=strength // 32 * 3,
                                   passphrase_protection=False,
                                   pin_protection=False,
                                   label='label',
                                   language='english',
                                   enforce_wordlist=True,
                                   use_character_cipher=True))

            # Reminder UI
            self.assertIsInstance(ret, proto.ButtonRequest)
            self.client.debug.press_yes()
            ret = self.client.call_raw(proto.ButtonAck())

            mnemonic_words = mnemonic.split(' ')

            for index, word in enumerate(mnemonic_words):
                for position, character in enumerate(word):
                    cipher = self._cipher_at(ret, index, position)

                    encoded_character = cipher[ord(character) - 97]
                    ret = self.client.call_raw(proto.CharacterAck(character=encoded_character))

                    auto_completed = self.client.debug.read_recovery_auto_completed_word()

                    if word == auto_completed:
                        if len(mnemonic_words) != index + 1:
                            ret = self.client.call_raw(proto.CharacterAck(character=' '))
                        break

            # Send final ack
            self.assertIsInstance(ret, proto.CharacterRequest)
            ret = self.client.call_raw(proto.CharacterAck(done=True))

            self.assertIsInstance(ret, proto.Success)
            self.assertEndsWith(ret.message, "Device recovered")

            self.client.init_device()
            self.assertEqual(self.client.debug.read_mnemonic(), expected)
            self.assertTrue(self.client.features.initialized)
            self.assertEqual(self.client.features.label, 'label')

            # wipe device
            ret = self.client.call_raw(proto.WipeDevice())
            self.assertIsInstance(ret, proto.ButtonRequest)
            self.client.debug.press_yes()
            ret = self.client.call_raw(proto.ButtonAck())
            self.assertIsInstance(ret, proto.Success)
            self.assertEqual(ret.message, 'Device wiped')

    def test_vuln1971(self):
        self.setup_mnemonic_allallall()

        self.assertEqual(self.client.get_address("Testnet", parse_path("49'/1'/0'/1/0"), True, None, script_type=proto_types.SPENDP2SHWITNESS), '2N1LGaGg836mqSQqiuUBLfcyGBhyZbremDX')

        # Previously, there weren't good checks on the expected state of the
        # recovery cipher state machine, which led to this case triggering an
        # out of bounds memory access, as well as setting the device's mnemonic
        # to "".
        self.client.call_raw(proto.CharacterAck(done=True))

        # The emulator, with ASan enabled, crashes on the out of bounds
        # memory access before even getting to the part where the empty
        # mnemonic is pushed into storage, but for posterity, let's make sure
        # we still get the correct address afterward:
        self.assertEqual(self.client.get_address("Testnet", parse_path("49'/1'/0'/1/0"), True, None, script_type=proto_types.SPENDP2SHWITNESS), '2N1LGaGg836mqSQqiuUBLfcyGBhyZbremDX')

    def test_wrong_number_of_words(self):
        def check_n_words(n):
            ret = self.client.call_raw(proto.RecoveryDevice(word_count=12,
                                       passphrase_protection=False,
                                       pin_protection=False,
                                       label='label',
                                       language='english',
                                       enforce_wordlist=True,
                                       use_character_cipher=True))

            # Reminder UI
            self.assertIsInstance(ret, proto.ButtonRequest)
            self.client.debug.press_yes()
            ret = self.client.call_raw(proto.ButtonAck())

            mnemonic_words = ['all'] * n

            for index, word in enumerate(mnemonic_words):
                if index >= 12:
                    self.assertIsInstance(ret, proto.Success)
                    self.assertEndsWith(ret.message, "Device recovered")
                    return

                for position, character in enumerate(word):
                    cipher = self._cipher_at(ret, index, position)

                    encoded_character = cipher[ord(character) - 97]
                    ret = self.client.call_raw(proto.CharacterAck(character=encoded_character))

                    auto_completed = self.client.debug.read_recovery_auto_completed_word()

                    if word == auto_completed:
                        if len(mnemonic_words) != index + 1:
                            ret = self.client.call_raw(proto.CharacterAck(character=' '))
                        break

            # Send final ack
            self.assertIsInstance(ret, proto.CharacterRequest)
            ret = self.client.call_raw(proto.CharacterAck(done=True))

            if n == 12:
                self.assertIsInstance(ret, proto.Success)
                self.assertEndsWith(ret.message, "Device recovered")
            else:
                self.assertIsInstance(ret, proto.Failure)
                self.assertEqual(ret.code, proto_types.Failure_SyntaxError)
                self.assertEndsWith(ret.message, "Not enough words entered")

        for n in [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]:
            check_n_words(n)

    def test_unknown_word_count_failure_aborts_recovery(self):
        """A terminal Failure must not leave the recovery stream live."""
        self.requires_firmware("7.14.2")

        ret = self.client.call_raw(proto.RecoveryDevice(
            passphrase_protection=False,
            pin_protection=False,
            label='label',
            language='english',
            enforce_wordlist=True,
            use_character_cipher=True,
        ))

        self.assertIsInstance(ret, proto.ButtonRequest)
        self.client.debug.press_yes()
        ret = self.client.call_raw(proto.ButtonAck())
        self.assertIsInstance(ret, proto.CharacterRequest)

        ret = self.client.call_raw(proto.CharacterAck(done=True))
        self.assertIsInstance(ret, proto.Failure)
        self.assertEqual(ret.code, proto_types.Failure_SyntaxError)
        self.assertEndsWith(ret.message, "12, 18 or 24)")

        # The Failure is a protocol boundary. A stale continuation from the
        # old ceremony must be rejected rather than resuming seed entry.
        ret = self.client.call_raw(proto.CharacterAck(character='a'))
        self.assertIsInstance(ret, proto.Failure)
        self.assertEqual(ret.code, proto_types.Failure_UnexpectedMessage)
        self.assertEndsWith(ret.message, "Not in Recovery mode")


if __name__ == '__main__':
    unittest.main()
