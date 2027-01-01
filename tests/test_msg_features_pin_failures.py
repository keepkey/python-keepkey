# Features.pin_failures: the stored failed-PIN count, readable before any
# PIN request, so a host can warn about the 2^N second wait first.

import unittest
import common

from keepkeylib import messages_pb2 as proto
from keepkeylib.client import PinException


class TestFeaturesPinFailures(common.KeepKeyTest):

    def _features(self):
        # Reading Features must never ask for the PIN.
        with self.client:
            self.client.set_expected_responses([proto.Features()])
            return self.client.call(proto.GetFeatures())

    def _initialize(self):
        with self.client:
            self.client.set_expected_responses([proto.Features()])
            self.client.init_device()
        return self.client.features

    def _wrong_pin(self):
        self.client.setup_debuglink(button=True, pin_correct=False)
        self.assertRaises(PinException, self.client.ping, 'x',
                          pin_protection=True)

    def test_absent_without_pin(self):
        self.requires_firmware("7.17.0")
        self.setup_mnemonic_nopin_nopassphrase()
        for features in (self._features(), self._initialize()):
            self.assertFalse(features.pin_protection)
            self.assertFalse(features.HasField('pin_failures'))

    def test_counts_wrong_pins_and_resets_on_correct_pin(self):
        self.requires_firmware("7.17.0")
        self.setup_mnemonic_pin_nopassphrase()
        self.client.clear_session()

        features = self._features()
        self.assertTrue(features.HasField('pin_failures'))
        self.assertEqual(features.pin_failures, 0)

        # Two failures stay below the first wait (it starts above 2).
        self._wrong_pin()
        self.assertEqual(self._features().pin_failures, 1)
        self._wrong_pin()
        features = self._initialize()
        self.assertEqual(features.pin_failures, 2)
        self.assertFalse(features.pin_cached)

        self.client.setup_debuglink(button=True, pin_correct=True)
        self.assertEqual(self.client.ping('ok', pin_protection=True), 'ok')

        features = self._features()
        self.assertTrue(features.HasField('pin_failures'))
        self.assertEqual(features.pin_failures, 0)
        self.assertTrue(features.pin_cached)


if __name__ == '__main__':
    unittest.main()
