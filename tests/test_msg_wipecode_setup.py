# A duress PIN (wipe code) erases the wallet when it is entered. One set on an
# empty device, before setup, guarded nothing and could equal the PIN chosen
# during setup; the first unlock of the new wallet then erased it.

import unittest
import common

from keepkeylib import messages_pb2 as proto
from keepkeylib import types_pb2 as proto_types


class TestMsgWipeCodeSetup(common.KeepKeyTest):

    def set_pin_on_empty_device(self, pin):
        ret = self.client.call_raw(proto.ChangePin())
        self.assertIsInstance(ret, proto.ButtonRequest)
        self.client.debug.press_yes()
        ret = self.client.call_raw(proto.ButtonAck())
        for _ in range(2):
            self.assertIsInstance(ret, proto.PinMatrixRequest)
            ret = self.client.call_raw(
                proto.PinMatrixAck(pin=self.client.debug.encode_pin(pin)))
        self.assertIsInstance(ret, proto.Success)

    def try_set_wipe_code(self, current_pin, wipe_code):
        """Answer whatever ChangeWipeCode asks for; return its final reply."""
        ret = self.client.call_raw(proto.ChangeWipeCode())
        pins = [current_pin, wipe_code, wipe_code]
        while True:
            if isinstance(ret, proto.ButtonRequest):
                self.client.debug.press_yes()
                ret = self.client.call_raw(proto.ButtonAck())
            elif isinstance(ret, proto.PinMatrixRequest) and pins:
                ret = self.client.call_raw(proto.PinMatrixAck(
                    pin=self.client.debug.encode_pin(pins.pop(0))))
            else:
                return ret

    def reset_with_pin(self, pin):
        ret = self.client.call_raw(proto.ResetDevice(strength=128,
                                                     pin_protection=True,
                                                     language='english',
                                                     label='test'))
        for _ in range(2):
            self.assertIsInstance(ret, proto.PinMatrixRequest)
            ret = self.client.call_raw(
                proto.PinMatrixAck(pin=self.client.debug.encode_pin(pin)))
        self.assertIsInstance(ret, proto.EntropyRequest)
        ret = self.client.call_raw(proto.EntropyAck(entropy=b'\x5a' * 32))
        while isinstance(ret, proto.ButtonRequest):
            self.client.debug.press_yes()
            ret = self.client.call_raw(proto.ButtonAck())
        self.assertIsInstance(ret, proto.Success)

    def test_wipe_code_needs_initialized_device(self):
        self.requires_firmware("7.17.0")
        self.set_pin_on_empty_device(self.pin4)

        ret = self.try_set_wipe_code(self.pin4, self.pin6)

        self.assertIsInstance(ret, proto.Failure)
        self.assertEqual(ret.code, proto_types.Failure_NotInitialized)
        features = self.client.call_raw(proto.Initialize())
        self.assertFalse(features.initialized)
        self.assertTrue(features.pin_protection)

    def test_setup_pin_equal_to_pre_setup_wipe_code_unlocks(self):
        self.requires_firmware("7.17.0")
        self.set_pin_on_empty_device(self.pin4)
        # Refused on fixed firmware; accepted by RC12 and earlier 7.17 builds.
        self.try_set_wipe_code(self.pin4, self.pin6)

        self.reset_with_pin(self.pin6)
        self.client.clear_session()

        ret = self.client.call_raw(proto.Ping(message='unlock',
                                              pin_protection=True))
        self.assertIsInstance(ret, proto.PinMatrixRequest)
        ret = self.client.call_raw(
            proto.PinMatrixAck(pin=self.client.debug.encode_pin(self.pin6)))
        self.assertIsInstance(ret, proto.Success)
        features = self.client.call_raw(proto.Initialize())
        self.assertTrue(features.initialized)
        self.assertTrue(features.pin_protection)


if __name__ == '__main__':
    unittest.main()
