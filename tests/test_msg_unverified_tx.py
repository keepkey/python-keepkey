"""With AdvancedMode off an unrecognised transaction is not refused: it signs
after a one-off "NOT VERIFIED" warning. Declining any screen yields no
signature (GH #433), and nothing stays unlocked."""
import unittest

import common
from keepkeylib import messages_ethereum_pb2 as eth
from keepkeylib import messages_pb2 as proto
from keepkeylib import messages_solana_pb2 as solana
from keepkeylib import messages_ton_pb2 as ton
from keepkeylib import messages_tron_pb2 as tron
from keepkeylib import types_pb2 as types
from keepkeylib.tools import b58decode, b58encode, parse_path

from test_msg_tron_signtx import (_field, _trc10_raw_data, _tron_address,
                                  _tron_raw, _uint, TRIGGER_URL)

TITLE = "NOT VERIFIED"
CONTRACT = bytes.fromhex("42" * 20)
PROGRAM = b"\x07" * 32


class TestMsgUnverifiedTx(common.KeepKeyTest):

    def setUp(self):
        super().setUp()
        self.requires_fullFeature()
        if "unverified-tx-confirm" not in (self.firmware_capabilities() or ()):
            self.skipTest("Firmware refuses unrecognised transactions")
        self.setup_mnemonic_allallall()
        self.client.apply_policy("AdvancedMode", 0)

    def _walk(self, request, decline_at=None):
        response = self.client.call_raw(request)
        screens = []
        while isinstance(response, proto.ButtonRequest):
            screens.append(self.client.debug.read_confirm_text())
            if len(screens) - 1 == decline_at:
                self.client.debug.press_no()
            else:
                self.client.debug.press_yes()
            response = self.client.call_raw(proto.ButtonAck())
        return response, screens

    def _assert_signed(self, response, signed, screens=None):
        self.assertIsInstance(response, signed, screens)
        if signed is eth.EthereumTxRequest:  # also the "send more data" reply
            self.assertTrue(response.HasField("signature_r"))
            self.assertTrue(response.HasField("signature_s"))
        else:
            self.assertTrue(response.signature)

    def _check(self, request, signed, wanted):
        """Sign, then decline each screen in turn, then compare with
        AdvancedMode on. Returns the AdvancedMode-off screen text."""
        response, screens = self._walk(request)
        self._assert_signed(response, signed, screens)
        titles = [title for title, _ in screens]
        self.assertTrue(any(t.startswith(TITLE) for t in titles), titles)
        text = "".join(body for _, body in screens).replace("\n", "")
        for part in wanted:
            self.assertIn(part.replace("\n", "").lower(), text.lower())
        self.assertNotIn("...", text)

        for index in range(len(screens)):
            with self.subTest(declined=titles[index]):
                response, _ = self._walk(request, decline_at=index)
                self.assertIsInstance(response, proto.Failure)

        # One-off: nothing was unlocked, so the warning comes again.
        response, again = self._walk(request)
        self._assert_signed(response, signed, again)
        self.assertEqual([t for t, _ in again], titles)

        self.client.apply_policy("AdvancedMode", 1)
        response, advanced = self._walk(request)
        self._assert_signed(response, signed, advanced)
        self.assertFalse(any(t.startswith(TITLE) for t, _ in advanced))
        self.client.apply_policy("AdvancedMode", 0)

    def test_ethereum(self):
        data = bytes.fromhex("deadbeef") + b"\x01" * 96
        request = eth.EthereumSignTx(
            address_n=parse_path("m/44'/60'/0'/0/0"), nonce=b"\x01",
            gas_price=b"\x14", gas_limit=b"\x01\x00\x00", to=CONTRACT,
            chain_id=1, value=b"\x05", data_length=len(data),
            data_initial_chunk=data)
        self._check(request, eth.EthereumTxRequest,
                    ["0x" + "42" * 20, "0xdeadbeef", "100 bytes", "5 Wei"])

    def test_solana(self):
        path = parse_path("m/44'/501'/0'/0'")
        signer = b58decode(self.client.call(
            solana.SolanaGetAddress(address_n=path)).address, 32)
        # one signer, one read-only program, one instruction with data
        raw = (b"\x01\x00\x01\x02" + signer + PROGRAM + b"\x22" * 32 +
               b"\x01\x01\x01\x00\x04abcd")
        self._check(solana.SolanaSignTx(address_n=path, raw_tx=raw),
                    solana.SolanaSignedTx,
                    [b58encode(PROGRAM), "%d bytes" % len(raw)])

    def _tron_owner(self):
        path = parse_path("m/44'/195'/0'/0/0")
        return path, _tron_raw(self.client.call(
            tron.TronGetAddress(address_n=path)).address)

    def test_tron_contract_call(self):
        path, owner = self._tron_owner()
        contract = b"\x41" + CONTRACT
        trigger = (_field(1, owner) + _field(2, contract) + _uint(3, 2000000) +
                   _field(4, bytes.fromhex("deadbeef") + b"\x01" * 32) +
                   _uint(5, 77) + _uint(6, 1002000))
        call = _uint(1, 31) + _field(2, _field(1, TRIGGER_URL) +
                                     _field(2, trigger))
        raw = (_field(1, b"\xab\xcd") + _field(4, b"\x42" * 8) +
               _uint(8, 1700000000000) + _field(11, call) +
               _uint(18, 30000000))
        self._check(tron.TronSignTx(address_n=path, raw_data=raw),
                    tron.TronSignedTx,
                    [_tron_address(contract), "0xdeadbeef", "36 bytes",
                     "2 TRX", "30 TRX", "77 base units", "1002000"])

    def test_tron_other_contract(self):
        path, owner = self._tron_owner()
        self._check(tron.TronSignTx(address_n=path,
                                    raw_data=_trc10_raw_data(owner)),
                    tron.TronSignedTx, ["Destination and amount unknown"])

    def test_ton_blind_hash_stays_gated(self):
        response, _ = self._walk(ton.TonSignTx(
            address_n=parse_path("m/44'/607'/0'"), raw_tx=b"\x5a" * 32))
        self.assertIsInstance(response, proto.Failure)
        self.assertEqual(response.message,
                         "Transaction signing disabled by policy")

    def _exec(self, operation, first=None):
        data = (bytes.fromhex("6a761202") + bytes(96) +
                operation.to_bytes(32, "big") + bytes(64))
        return eth.EthereumSignTx(
            address_n=parse_path("m/44'/60'/0'/0/0"), nonce=b"\x01",
            gas_price=b"\x14", gas_limit=b"\x01\x00\x00", to=CONTRACT,
            chain_id=1, data_length=len(data),
            data_initial_chunk=data[:first])

    def test_a_safe_delegatecall_has_its_own_warning(self):
        for operation, expected in ((0, False), (1, True)):
            response, screens = self._walk(self._exec(operation))
            self._assert_signed(response, eth.EthereumTxRequest, screens)
            self.assertEqual("DELEGATECALL" in [t for t, _ in screens],
                             expected)
        self._check(self._exec(1), eth.EthereumTxRequest, ["Runs other code"])

    def test_a_short_first_chunk_signs_nothing(self):
        # 3 bytes hide the selector in either mode.
        for advanced, first in ((0, 3), (1, 3), (0, 131)):
            with self.subTest(advanced=advanced, first=first):
                self.client.apply_policy("AdvancedMode", advanced)
                response, _ = self._walk(self._exec(1, first=first))
                self.assertIsInstance(response, proto.Failure)
                # A refusal of the request's shape, not the user declining.
                self.assertEqual(response.code, types.Failure_SyntaxError)
                self.assertEqual(
                    response.message,
                    "Data arrived in a shape the device will not sign")
        self.client.apply_policy("AdvancedMode", 0)

    def test_a_safe_delegatecall_is_warned_of_in_advanced_mode(self):
        """AdvancedMode skips the NOT VERIFIED warning, never the
        DELEGATECALL one (owner decision, 2026-12-21)."""
        self.client.apply_policy("AdvancedMode", 1)
        try:
            for operation, expected in ((0, False), (1, True)):
                response, screens = self._walk(self._exec(operation))
                self._assert_signed(response, eth.EthereumTxRequest, screens)
                titles = [t for t, _ in screens]
                self.assertFalse(any(t.startswith(TITLE) for t in titles))
                self.assertEqual("DELEGATECALL" in titles, expected)
            _, screens = self._walk(self._exec(1))
            at = [t for t, _ in screens].index("DELEGATECALL")
            self.assertIn("Runs other code as your Safe", screens[at][1])
            response, _ = self._walk(self._exec(1), decline_at=at)
            self.assertIsInstance(response, proto.Failure)
            self.assertEqual(response.code, types.Failure_ActionCancelled)
        finally:
            self.client.apply_policy("AdvancedMode", 0)

    def _stream(self, operation, first, decline_at=None):
        """A Safe exec whose first chunk stops before `operation`; the rest
        follows one byte at a time. Returns the last response and screens."""
        request = self._exec(operation, first)
        data = (bytes.fromhex("6a761202") + bytes(96) +
                operation.to_bytes(32, "big") + bytes(64))
        sent = first
        response = self.client.call_raw(request)
        screens = []
        while True:
            if isinstance(response, proto.ButtonRequest):
                screens.append(self.client.debug.read_confirm_text())
                if len(screens) - 1 == decline_at:
                    self.client.debug.press_no()
                else:
                    self.client.debug.press_yes()
                response = self.client.call_raw(proto.ButtonAck())
            elif (isinstance(response, eth.EthereumTxRequest) and
                  response.data_length):
                response = self.client.call_raw(
                    eth.EthereumTxAck(data_chunk=data[sent:sent + 1]))
                sent += 1
            else:
                return response, screens

    def test_a_streamed_safe_delegatecall_is_warned_of_in_advanced_mode(self):
        """AdvancedMode takes a first chunk of the selector alone, as ERC-7730
        hosts send it; a Safe exec's `operation` is then read as it streams
        and warned of before signing."""
        self.client.apply_policy("AdvancedMode", 1)
        try:
            for first in (4, 131):
                for operation, expected in ((0, False), (1, True)):
                    with self.subTest(first=first, operation=operation):
                        response, screens = self._stream(operation, first)
                        self.assertIsInstance(response, eth.EthereumTxRequest)
                        self.assertTrue(response.HasField("signature_r"))
                        titles = [t for t, _ in screens]
                        self.assertEqual("DELEGATECALL" in titles, expected)
                at = [t for t, _ in self._stream(1, first)[1]].index(
                    "DELEGATECALL")
                response, _ = self._stream(1, first, decline_at=at)
                self.assertIsInstance(response, proto.Failure)
                self.assertEqual(response.code, types.Failure_ActionCancelled)
        finally:
            self.client.apply_policy("AdvancedMode", 0)


if __name__ == "__main__":
    unittest.main()
