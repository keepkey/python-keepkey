"""The 1Click order wrapper, against a mocked transport. No device is used.

Every refused argument must stop before anything reaches the device.
"""
import unittest
from unittest.mock import Mock

from keepkeylib import messages_pb2 as proto
from keepkeylib.client import ProtocolMixin

PROOF, SIGNATURE = b'{"amount":"1"}', bytes(64)


class Client(ProtocolMixin):
    def __init__(self, capabilities, reply=None):
        self.features = proto.Features(capabilities=capabilities)
        self.transport = Mock()
        self.call = Mock(return_value=reply)


class TestNearSwapOrderClient(unittest.TestCase):
    def client(self, reply=None):
        return Client([proto.Features.CAPABILITY_NEAR_SWAP_ORDER], reply)

    def test_sends_one_order_and_returns_success(self):
        client = self.client(proto.Success())
        result = client.near_swap_order(PROOF, SIGNATURE, [-44, -60, 0x80000000, 0, 0],
                                        None, [1] * 8)
        self.assertIsInstance(result, proto.Success)
        msg = client.call.call_args[0][0]  # Python 3.6: no .args
        self.assertEqual((1, PROOF, SIGNATURE), (msg.version, msg.quote_projection,
                                                 msg.manager_signature))
        self.assertEqual([0x8000002c, 0x8000003c, 0x80000000, 0, 0],
                         list(msg.payout_address_n))
        self.assertEqual([1] * 8, list(msg.refund_address_n))

    def test_missing_capability_is_refused_before_the_device(self):
        client = Client([proto.Features.CAPABILITY_NEAR_SWAP_MATCHED])
        with self.assertRaisesRegex(RuntimeError, "does not support 1Click"):
            client.near_swap_order(PROOF, SIGNATURE)
        client.call.assert_not_called()

    def test_invalid_arguments_never_reach_the_device(self):
        for name, args in (
                ("empty proof", (b'', SIGNATURE)),
                ("long proof", (b'x' * 1537, SIGNATURE)),
                ("text proof", (PROOF.decode(), SIGNATURE)),
                ("short signature", (PROOF, bytes(63))),
                ("long signature", (PROOF, bytes(65))),
                ("text signature", (PROOF, '0' * 64)),
                ("long payout path", (PROOF, SIGNATURE, [0] * 9)),
                ("long refund path", (PROOF, SIGNATURE, (), None, [0] * 9))):
            with self.subTest(name):
                client = self.client(proto.Success())
                with self.assertRaisesRegex(ValueError, "Invalid 1Click proof or path"):
                    client.near_swap_order(*args)
                client.call.assert_not_called()

    def test_longest_proof_is_sent(self):
        client = self.client(proto.Success())
        client.near_swap_order(b'x' * 1536, SIGNATURE)
        client.call.assert_called_once()

    def test_unexpected_response_type_is_an_error(self):
        for reply in (proto.Failure(message="no"), proto.ButtonRequest(), None):
            with self.subTest(type(reply).__name__):
                client = self.client(reply)
                with self.assertRaisesRegex(RuntimeError, "Unexpected 1Click response"):
                    client.near_swap_order(PROOF, SIGNATURE)
                client.call.assert_called_once()


if __name__ == '__main__':
    unittest.main()
