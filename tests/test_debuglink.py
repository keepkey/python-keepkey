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

import unittest
from itertools import cycle
from unittest.mock import Mock, call, patch

import common

from keepkeylib import messages_pb2 as proto
from keepkeylib.client import DebugLinkMixin
from keepkeylib.transport_udp import EmulatorNotResponding, UDPTransport


class TestConfirmationLayout(unittest.TestCase):
    """Exercise confirmation capture without a device."""

    def setUp(self):
        self.client = DebugLinkMixin()
        self.client.verbose = False
        self.client.debug = Mock()

    def test_waits_for_consecutive_nonblank_frames(self):
        previous = b'\x01' + bytes(2047)
        finished = bytes(2047) + b'\x80'
        frames = ([previous] + [bytes(2048)] * 3 + [finished] * 2 +
                  [previous] + [finished] * 3)
        self.client.debug.read_layout.side_effect = frames
        self.assertEqual(self.client._read_oled_after_settle(), finished)
        self.assertEqual(self.client.debug.read_layout.call_count, len(frames))

    @patch('keepkeylib.client.time')
    def test_blank_or_changing_frames_time_out(self, clock):
        for frames in ((b'',), (bytes(2048),), (b'a' * 2048, b'b' * 2048)):
            clock.monotonic.side_effect = (n / 10.0 for n in range(30))
            self.client.debug.read_layout.side_effect = cycle(frames)
            with self.assertRaisesRegex(RuntimeError, 'OLED confirmation did not settle'):
                self.client._read_oled_after_settle()

    @patch('keepkeylib.client.SCREENSHOT', True)
    def test_capture_reuses_the_settled_frame_before_pressing(self):
        first, second = b'a' * 2048, b'b' * 2048
        self.client.debug.read_layout.side_effect = [bytes(2048)] + [first] * 3
        self.client._capture_oled = self.client.debug.save
        self.client.callback_ButtonRequest(proto.ButtonRequest())
        self.client.callback_ButtonRequest(proto.ButtonRequest(), layout=second)
        expected = [call.read_layout()] * 4 + [
            call.save(first), call.press_button(True),
            call.save(second), call.press_button(True)]
        self.assertEqual(self.client.debug.mock_calls, expected)

    @patch('keepkeylib.client.SCREENSHOT', True)
    def test_private_capture_skips_an_omitted_layout(self):
        self.client.debug.read_layout.return_value = b''
        self.client.capture_oled()
        self.assertEqual(self.client.screenshot_id, 0)

    @patch('keepkeylib.client.SCREENSHOT', False)
    def test_disabled_capture_does_no_io(self):
        self.client.capture_oled()
        self.client.debug.read_layout.assert_not_called()

    @patch('keepkeylib.client.time')
    def test_udp_deadline_covers_partial_replies_and_restores_timeout(self, clock):
        with patch.object(UDPTransport, '_open'):
            transport = UDPTransport('127.0.0.1:11045')
        self.client.set_debuglink(transport)
        sock = transport.socket = Mock()
        sock.gettimeout.return_value = 60
        clock.monotonic.return_value = 0.0

        def first_packet(size):
            # DebugLinkState (102), with more bytes still to come.
            clock.monotonic.return_value = 2.1
            return b'?##\x00\x66\x00\x00\x08\x00' + bytes(size - 9)

        sock.recv.side_effect = first_packet
        with patch('keepkeylib.transport_udp.time', clock):
            with self.assertRaises(EmulatorNotResponding):
                self.client._read_oled_after_settle()
        sock.recv.assert_called_once_with(64)
        self.assertIn(call(2.0), sock.settimeout.call_args_list)
        sock.settimeout.assert_called_with(60)


class TestDebugLink(common.KeepKeyTest):

    def test_mnemonic(self):
        self.setup_mnemonic_nopin_nopassphrase()
        mnemonic = self.client.debug.read_mnemonic()
        self.assertEqual(mnemonic, self.mnemonic12)

    def test_node(self):
        self.setup_mnemonic_nopin_nopassphrase()
        node = self.client.debug.read_node()
        self.assertIsNotNone(node)

    def test_pin(self):
        self.setup_mnemonic_pin_passphrase()

        self.client.clear_session()

        # Manually trigger PinMatrixRequest
        resp = self.client.call_raw(proto.Ping(message='test', pin_protection=True))
        self.assertIsInstance(resp, proto.PinMatrixRequest)

        pin = self.client.debug.read_pin()
        self.assertEqual(pin[0], '1234')
        self.assertNotEqual(pin[1], '')

        pin_encoded = self.client.debug.read_pin_encoded()
        resp = self.client.call_raw(proto.PinMatrixAck(pin=pin_encoded))
        self.assertIsInstance(resp, proto.Success)

if __name__ == '__main__':
    unittest.main()
