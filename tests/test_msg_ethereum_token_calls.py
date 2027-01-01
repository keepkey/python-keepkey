"""Standard token calls on contracts the device does not list sign with
AdvancedMode off, behind a review that states every argument in full."""
import unittest

import common
from keepkeylib import messages_ethereum_pb2 as eth
from keepkeylib import messages_pb2 as proto
from keepkeylib import types_pb2 as types

PATH = [0x8000002C, 0x8000003C, 0x80000000, 0, 0]
TOKEN = bytes.fromhex("42" * 20)
A = "0x" + "24" * 20
B = "0x" + "11" * 20
# What declining the "NOT VERIFIED" warning returns.
BLOCKED = "Signing cancelled by user"


def word(value):
    if isinstance(value, str):
        value = int(value, 16)
    return value.to_bytes(32, "big")


def call(selector, *words):
    return bytes.fromhex(selector) + b"".join(word(w) for w in words)


# name -> (calldata, first review title, strings the screens must carry)
CALLS = {
    "transfer": (call("a9059cbb", A, 5), "Send",
                 ["Send 5 base units to", A]),
    "approve": (call("095ea7b3", A, 5), "Approve", ["amount or token ID: 5", A]),
    "grant all": (call("a22cb465", A, 1), "Approve ALL", ["move ALL", A]),
    "revoke all": (call("a22cb465", A, 0), "Revoke approval", ["Remove", A]),
    "transferFrom": (call("23b872dd", A, B, 7), "Token transfer",
                     [A, B, "token ID: 7"]),
    "safeTransferFrom": (call("42842e0e", A, B, 7), "NFT transfer",
                         [A, B, "Token ID: 7"]),
    "increaseAllowance": (call("39509351", A, 9), "Raise allowance",
                          [A, "base units: 9"]),
    "decreaseAllowance": (call("a457c2d7", A, 9), "Lower allowance",
                          [A, "base units: 9"]),
}


class TestMsgEthereumTokenCalls(common.KeepKeyTest):

    def setUp(self):
        super().setUp()
        self.requires_fullFeature()
        self.requires_firmware("7.17.0")
        if "unverified-tx-confirm" not in (self.firmware_capabilities() or ()):
            self.skipTest("Refusal messages changed with unverified-tx-confirm")
        self.setup_mnemonic_nopin_nopassphrase()
        self.client.apply_policy("AdvancedMode", 0)

    def _sign(self, data, value=0):
        response = self.client.call_raw(eth.EthereumSignTx(
            address_n=PATH, nonce=b"\x01", gas_price=b"\x14",
            gas_limit=b"\x01\x00\x00", to=TOKEN, chain_id=8453,
            value=value.to_bytes(1, "big") if value else b"",
            data_length=len(data), data_initial_chunk=data))
        screens = []
        while isinstance(response, proto.ButtonRequest):
            screens.append(self.client.debug.read_confirm_text())
            self.client.debug.press_yes()
            response = self.client.call_raw(proto.ButtonAck())
        return response, screens

    def test_each_call_signs_with_a_full_review(self):
        for name, (data, title, wanted) in CALLS.items():
            with self.subTest(name):
                response, screens = self._sign(data)
                self.assertIsInstance(response, eth.EthereumTxRequest,
                                      screens)
                self.assertTrue(response.HasField("signature_r"))
                self.assertTrue(screens[0][0].startswith(title), screens)
                text = "".join(body for _, body in screens)
                for part in wanted + ["0x" + "42" * 20]:
                    self.assertIn(part.lower(),
                                  text.replace("\n", " ").lower())
                self.assertNotIn("...", text)
                self.assertNotIn("Blocked", [t for t, _ in screens])

    def test_final_screen_names_what_is_sent(self):
        wanted = {"approve": "Send the approval change from your wallet",
                  "grant all": "Send the approval change from your wallet",
                  "revoke all": "Send the approval change from your wallet",
                  "increaseAllowance": "Send the approval change from your wallet",
                  "decreaseAllowance": "Send the approval change from your wallet",
                  "transfer": "Send the tokens from your wallet",
                  "transferFrom": "Send the request from your wallet",
                  "safeTransferFrom": "Send the request from your wallet"}
        for name, phrase in wanted.items():
            with self.subTest(name):
                response, screens = self._sign(CALLS[name][0])
                self.assertIsInstance(response, eth.EthereumTxRequest)
                last = [s for s in screens
                        if s[0].startswith(("Transaction", "Tx on"))]
                self.assertIn(phrase, "".join(b for _, b in last), screens)
                self.assertNotIn("the message", "".join(b for _, b in last))

    def test_large_amount_stays_whole_on_one_screen(self):
        for name, amount in (("approve", (1 << 255) - 1),
                             ("transferFrom", (1 << 256) - 1),
                             ("transfer", (1 << 256) - 1)):
            with self.subTest(name):
                data = bytearray(CALLS[name][0])
                data[-32:] = amount.to_bytes(32, "big")
                response, screens = self._sign(bytes(data))
                self.assertIsInstance(response, eth.EthereumTxRequest)
                holders = [b for _, b in screens if str(amount) in b]
                self.assertEqual(len(holders), 1)
                self.assertIn(str(amount), "".join(b for _, b in screens))

    def _assert_refused(self, data, value=0, message=BLOCKED):
        with self.declining_unverified():
            response, _ = self._sign(data, value)
        self.assertIsInstance(response, proto.Failure)
        self.assertEqual(response.message, message)

    def test_native_value_stays_blocked(self):
        for name, (data, _, _) in CALLS.items():
            with self.subTest(name):
                self._assert_refused(data, value=1)

    def test_malformed_calldata_stays_refused(self):
        for name, (data, _, _) in CALLS.items():
            # An allowance selector with a bad spender word is refused
            # outright, before the blind-signing gate.
            dirty = (dict(message="Malformed ERC20 approval")
                     if name in ("approve", "increaseAllowance") else {})
            with self.subTest(name, case="short"):
                if name in ("approve", "increaseAllowance"):
                    self._assert_refused(
                        data[:-1],
                        message="Approval requires at least 68 initial bytes")
                else:
                    self._assert_refused(data[:-1])
            with self.subTest(name, case="long"):
                self._assert_refused(data + b"\0" * 32)
            with self.subTest(name, case="dirty address"):
                self._assert_refused(data[:4] + b"\x01" + data[5:], **dirty)
        self._assert_refused(call("a22cb465", A, 2))
        self._assert_refused(
            call("23b872dd", A, int(B, 16) | (1 << 255), 7))

    def test_increase_approval_gets_the_allowance_policy(self):
        """increaseApproval(address,uint256) (d73dd623, OpenZeppelin 1.x)
        can grant everything, as approve() can."""
        data = call("d73dd623", A, 9)
        self._assert_refused(data[:4] + b"\x01" + data[5:],
                             message="Malformed ERC20 approval")
        self._assert_refused(
            data[:-1], message="Approval requires at least 68 initial bytes")
        # A first chunk that holds the selector, or only part of it, cannot
        # stream the words past the policy.
        for first in (2, 4, 67):
            with self.subTest(first=first):
                response = self.client.call_raw(eth.EthereumSignTx(
                    address_n=PATH, nonce=b"\x01", gas_price=b"\x14",
                    gas_limit=b"\x01\x00\x00", to=TOKEN, chain_id=8453,
                    data_length=len(data), data_initial_chunk=data[:first]))
                self.assertIsInstance(response, proto.Failure)
                self.assertEqual(response.message,
                                 "Approval requires at least 68 initial bytes")
        response, screens = self._sign(call("d73dd623", A, 1 << 255))
        self.assertIsInstance(response, eth.EthereumTxRequest)
        self.assertTrue(any(t.startswith("UNLIMITED approval")
                            for t, _ in screens), screens)

    def test_arbitrary_calls_stay_blocked(self):
        self._assert_refused(call("deadbeef", A, 5))
        # safeTransferFrom with a data argument is not reviewed natively
        self._assert_refused(call("b88d4fde", A, B, 7, 128, 0))


if __name__ == "__main__":
    unittest.main()
