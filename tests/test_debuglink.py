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

import socket
import time
import unittest
from contextlib import ExitStack
from itertools import cycle
from unittest.mock import Mock, call, patch

import common
from emulator_endpoints import is_owned_endpoint, owned_endpoint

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

    @patch('keepkeylib.client.time')
    def test_a_frame_read_after_the_deadline_is_not_accepted(self, clock):
        frame = b'a' * 2048
        now = [0.0]
        clock.monotonic.side_effect = lambda: now[0]

        def read_layout():
            if self.client.debug.read_layout.call_count == 3:
                now[0] = 2.01  # the third matching frame lands too late
            return frame

        self.client.debug.read_layout.side_effect = read_layout
        with self.assertRaisesRegex(RuntimeError, 'OLED confirmation did not settle'):
            self.client._read_oled_after_settle()
        self.assertEqual(self.client.debug.read_layout.call_count, 3)

    def test_confirmation_without_a_debug_link_is_refused(self):
        self.client.debug = None
        with self.assertRaisesRegex(
                RuntimeError, '^OLED confirmation requires a debug link$'):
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
        fresh = Mock()

        def reopen():
            transport.socket = fresh

        with patch('keepkeylib.transport_udp.time', clock), \
                patch.object(UDPTransport, '_open', side_effect=reopen):
            with self.assertRaises(EmulatorNotResponding):
                self.client._read_oled_after_settle()
        sock.recv.assert_called_once_with(64)
        sock.close.assert_called_once_with()
        self.assertEqual(transport.buffer, b'')
        self.assertIn(call(2.0), sock.settimeout.call_args_list)
        self.assertIs(transport.socket, fresh)
        fresh.settimeout.assert_called_with(60)

    @patch('keepkeylib.transport_udp.time')
    def test_udp_deadline_timeout_restores_nested_deadlines(self, clock):
        with patch.object(UDPTransport, '_open'):
            transport = UDPTransport('127.0.0.1:11045')
        sock = transport.socket = Mock()
        sock.gettimeout.return_value = 60
        sock.recv.side_effect = socket.timeout
        clock.monotonic.return_value = 0.0
        with transport.limit_io_until(5.0):
            with transport.limit_io_until(9.0):
                self.assertEqual(transport._deadline, 5.0)
                with self.assertRaisesRegex(
                        EmulatorNotResponding,
                        '^Timed out waiting for emulator response'):
                    transport._raw_read(1)
                sock.settimeout.assert_called_with(5.0)
            self.assertEqual(transport._deadline, 5.0)
            sock.settimeout.assert_called_with(60)
        self.assertIsNone(transport._deadline)

    @staticmethod
    def _timed_socket(timeout):
        """A mock socket whose gettimeout() reports its last settimeout()."""
        sock = Mock()
        state = {'timeout': timeout}
        sock.gettimeout.side_effect = lambda: state['timeout']
        sock.settimeout.side_effect = lambda value: state.update(timeout=value)
        return sock

    def test_udp_read_timeout_restores_the_replacement_socket(self):
        with patch.object(UDPTransport, '_open'):
            transport = UDPTransport('127.0.0.1:11045')
        sock = transport.socket = self._timed_socket(60)
        sock.recv.side_effect = socket.timeout

        def close():
            sock.settimeout.side_effect = OSError(9, 'Bad file descriptor')

        sock.close.side_effect = close
        fresh = Mock()

        def reopen():
            transport.socket = fresh

        with patch.object(UDPTransport, '_open', side_effect=reopen):
            with self.assertRaisesRegex(EmulatorNotResponding,
                                        '^No response from the emulator'):
                with transport.minimum_read_timeout(180):
                    transport._read()
        sock.settimeout.assert_called_once_with(180)
        self.assertIs(transport.socket, fresh)
        # The replacement inherits the raised timeout, then gets the original.
        self.assertEqual(fresh.settimeout.call_args_list, [call(180), call(60)])

    def test_udp_failed_reopen_keeps_the_emulator_error(self):
        with patch.object(UDPTransport, '_open'):
            transport = UDPTransport('127.0.0.1:11045')
        sock = transport.socket = self._timed_socket(60)
        # DebugLinkState (102) announcing 200 bytes; the rest never arrives.
        sock.recv.side_effect = [b'?##\x00\x66\x00\x00\x00\xc8' + bytes(55),
                                 socket.timeout]

        def close():
            sock.settimeout.side_effect = OSError(9, 'Bad file descriptor')

        sock.close.side_effect = close
        failure = OSError(24, 'Too many open files')
        with patch.object(UDPTransport, '_open', side_effect=failure):
            with self.assertRaisesRegex(
                    EmulatorNotResponding,
                    '^Timed out waiting for emulator response') as raised:
                with transport.minimum_read_timeout(180):
                    with transport.limit_io_until(time.monotonic() + 100):
                        transport._read()
        self.assertIs(raised.exception.__cause__, failure)
        self.assertEqual(transport.buffer, b'')
        self.assertIsNone(transport.socket)
        sock.close.assert_called_once_with()
        transport._close()  # a later close must not fail on the lost socket

    def test_udp_replacement_connects_before_the_old_socket_closes(self):
        # Freed first, the old port can be handed straight to the replacement,
        # and the abandoned reply's late datagrams then reach the next read.
        with patch.object(UDPTransport, '_open'):
            transport = UDPTransport('127.0.0.1:11045')
        sock = transport.socket = self._timed_socket(60)
        sock.recv.side_effect = socket.timeout
        events = []
        sock.close.side_effect = lambda: events.append('close old')
        fresh = Mock()
        fresh.connect.side_effect = lambda address: events.append('connect new')
        with patch.object(socket, 'socket', return_value=fresh):
            with self.assertRaises(EmulatorNotResponding):
                transport._read()
        self.assertEqual(events, ['connect new', 'close old'])
        self.assertIs(transport.socket, fresh)

    def test_udp_inner_deadline_shortens_then_restores_the_outer(self):
        with patch.object(UDPTransport, '_open'):
            transport = UDPTransport('127.0.0.1:11045')
        transport.socket = self._timed_socket(60)
        seen = []
        with transport.limit_io_until(9.0):
            seen.append(transport._deadline)
            with transport.limit_io_until(5.0):
                seen.append(transport._deadline)
            seen.append(transport._deadline)
        seen.append(transport._deadline)
        self.assertEqual(seen, [9.0, 5.0, 9.0, None])

    @patch('keepkeylib.transport_udp.time')
    def test_udp_reply_abandoned_at_the_deadline_does_not_prefix_the_next(
            self, clock):
        emulator = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(emulator.close)
        emulator.bind(('127.0.0.1', 0))
        emulator.settimeout(5)
        leases = ExitStack()
        self.addCleanup(leases.close)
        leases.enter_context(owned_endpoint(emulator.getsockname()))
        transport = UDPTransport('127.0.0.1:%d' % emulator.getsockname()[1])
        self.addCleanup(transport._close)
        transport.socket.settimeout(5)

        def request():
            transport._write(b'\0' * 8, None)
            _, sender = emulator.recvfrom(64)
            if not is_owned_endpoint(sender):
                leases.enter_context(owned_endpoint(sender))
            return sender

        def reply(sender, packet):
            # Like the emulator: answer the sender of the latest request.
            emulator.sendto(packet.ljust(64, b'\0'), sender)

        clock.monotonic.return_value = 0.0
        sender = request()
        # DebugLinkState (102) announcing 200 bytes. The whole reply is
        # queued, but the deadline expires after its first packet is read.
        reply(sender, b'?##\x00\x66\x00\x00\x00\xc8')
        for _ in range(3):
            reply(sender, b'?')
        clock.monotonic.side_effect = [0.0, 1.0]
        with transport.limit_io_until(0.5):
            with self.assertRaises(EmulatorNotResponding):
                transport._read()
        clock.monotonic.side_effect = None
        reply(request(), b'?##\x00\x02\x00\x00\x00\x00')  # Success, no body
        self.assertEqual(transport._read(), (2, b''))
        self.assertEqual(transport.socket.gettimeout(), 5)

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
