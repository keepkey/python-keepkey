# This file is part of the KeepKey project.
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

import unittest
import common

from keepkeylib import messages_pb2 as proto
from keepkeylib import types_pb2 as proto_types
from keepkeylib.client import CallException, PinException


class TestMsgSetPinFailureLimit(common.KeepKeyTest):
    """SetPinFailureLimit end to end: the owner confirms the policy on the
    device and enters the current PIN; wrong PINs then count toward a wipe,
    and the try that would erase the wallet needs the button."""

    def setUp(self):
        super(TestMsgSetPinFailureLimit, self).setUp()
        self.requires_firmware("7.17.0")
        self.requires_message("SetPinFailureLimit")

    def _wrong_pin(self, button=True):
        self.client.clear_session()
        self.client.setup_debuglink(button=button, pin_correct=False)
        with self.assertRaises(PinException) as ctx:
            self.client.ping('pin', pin_protection=True)
        self.client.setup_debuglink(button=True, pin_correct=True)
        return ctx.exception.args[0]

    def _initialized(self):
        return self.client.call_raw(proto.Initialize()).initialized

    def test_needs_a_pin(self):
        self.setup_mnemonic_nopin_nopassphrase()
        with self.assertRaises(CallException) as ctx:
            self.client.set_pin_failure_limit(3)
        self.assertEqual(ctx.exception.args[0], proto_types.Failure_ActionCancelled)
        self.assertEqual(ctx.exception.args[1], "Set a PIN first")

    def test_rejects_limit_above_max(self):
        self.setup_mnemonic_pin_nopassphrase()
        with self.assertRaises(CallException) as ctx:
            self.client.set_pin_failure_limit(17)
        self.assertEqual(ctx.exception.args[0], proto_types.Failure_SyntaxError)
        # The maximum itself is accepted, and 0 turns the policy off again.
        self.assertEqual(self.client.set_pin_failure_limit(16), "PIN attempt policy updated")
        self.assertEqual(self.client.set_pin_failure_limit(0), "PIN attempt policy updated")

    def test_limit_reached_wipes_and_last_try_needs_the_button(self):
        self.setup_mnemonic_pin_nopassphrase()
        self.client.set_pin_failure_limit(2)

        self.assertEqual(self._wrong_pin(), proto_types.Failure_PinInvalid)
        self.assertTrue(self._initialized())

        # Declining the last-try warning takes no attempt.
        self.assertEqual(self._wrong_pin(button=False), proto_types.Failure_PinCancelled)
        self.assertTrue(self._initialized())

        self.assertEqual(self._wrong_pin(), proto_types.Failure_PinInvalid)
        self.assertFalse(self._initialized())

    def test_declined_change_keeps_the_policy(self):
        self.setup_mnemonic_pin_nopassphrase()
        self.client.set_pin_failure_limit(1)

        self.client.setup_debuglink(button=False, pin_correct=True)
        with self.assertRaises(CallException) as ctx:
            self.client.set_pin_failure_limit(0)
        self.client.setup_debuglink(button=True, pin_correct=True)
        self.assertEqual(ctx.exception.args[0], proto_types.Failure_ActionCancelled)

        self.assertEqual(self._wrong_pin(), proto_types.Failure_PinInvalid)
        self.assertFalse(self._initialized())

    def test_turned_off_never_wipes(self):
        self.setup_mnemonic_pin_nopassphrase()
        self.client.set_pin_failure_limit(2)
        self.client.set_pin_failure_limit(0)

        for _ in range(2):
            self.assertEqual(self._wrong_pin(), proto_types.Failure_PinInvalid)
        self.assertTrue(self._initialized())
        self.client.clear_session()
        self.assertEqual(self.client.ping('pin', pin_protection=True), 'pin')


if __name__ == '__main__':
    unittest.main()
