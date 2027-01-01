"""A Safe MultiSend batch submitted on-chain: every call is clear-signed."""
import common
from keepkeylib import erc7730, erc7730_compiler
from keepkeylib.erc7730_compiler import EXTENDED_CAPABILITIES
from keepkeylib import messages_ethereum_pb2 as eth
from keepkeylib import messages_pb2 as proto
from test_msg_ethereum_erc7730_runtime import ADDRESS, Erc7730Harness

PATH = [0x8000002C, 0x8000003C, 0x80000000, 0, 0]
USDC = bytes.fromhex("a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48")
RECIPIENT = "0x2222222222222222222222222222222222222222"
FORWARDER = bytes.fromhex("33" * 20)
TRANSFER_FORMAT = "transfer(address to,uint256 amount)"
TRANSFER_DESCRIPTOR = {"display": {"formats": {TRANSFER_FORMAT: {
    "intent": "Transfer", "fields": [
        {"path": "to", "label": "Recipient", "format": "addressName"},
        {"path": "amount", "label": "Amount", "format": "tokenAmount",
         "params": {"tokenPath": "@.to"}}]}}}}


class TestMsgEthereumErc7730SafeExecBatch(Erc7730Harness, common.KeepKeyTest):
    """The same MultiSend batch submitted on-chain: execTransaction calldata."""
    EXEC = ("execTransaction(address to,uint256 value,bytes data,"
            "uint8 operation,uint256 safeTxGas,uint256 baseGas,"
            "uint256 gasPrice,address gasToken,address refundReceiver,"
            "bytes signatures)")
    MULTISEND = bytes.fromhex("a238cbeb142c10ef7ad8442c6d1f9e89e07e7761")

    def setUp(self):
        super().setUp()
        self.requires_fullFeature()
        # 7.15 and 7.16 review ERC-7730 calls, but cannot walk a Safe
        # execTransaction MultiSend batch. Per-call review starts in 7.17.
        self.requires_firmware("7.17.0")
        self.requires_release_capability("erc7730-runtime-review")
        self.setup_mnemonic_abandon()
        self.client.apply_policy("AdvancedMode", 1)

    def _run(self, amounts=(1500000, 2500000), inner_operation=0, to=None,
             callee="to", amount_path="value", fields=None,
             value=0, gas_price=0, **walk):
        to = to or self.MULTISEND
        packed = b""
        for amount in amounts:
            call = (bytes.fromhex("a9059cbb") + bytes(12)
                    + bytes.fromhex(RECIPIENT[2:]) + amount.to_bytes(32, "big"))
            packed += (bytes([inner_operation]) + USDC + bytes(32)
                       + len(call).to_bytes(32, "big") + call)
        data = (bytes.fromhex("8d80ff0a") + (32).to_bytes(32, "big")
                + len(packed).to_bytes(32, "big") + packed
                + bytes(-len(packed) % 32))
        word = lambda n: n.to_bytes(32, "big")
        body = word(len(data)) + data + bytes(-len(data) % 32)
        signatures = word(65) + bytes([1]) * 65 + bytes(31)
        arguments = (bytes(12) + to + word(value) + word(320) + word(1)
                     + bytes(32 * 2) + word(gas_price) + bytes(32) + bytes(12) + self.MULTISEND
                     + word(320 + len(body)) + body
                     + signatures)
        outer = erc7730_compiler.compile_calldata(
            {"display": {"formats": {self.EXEC: {
                "intent": "Execute Safe batch", "fields": fields or [
                    {"path": "data", "label": "Safe call", "format": "calldata",
                     "params": {"calleePath": callee, "amountPath": amount_path,
                                "spenderPath": "@.to"}}]}}}},
            self.EXEC, 1, ADDRESS, capabilities=EXTENDED_CAPABILITIES)
        inner = erc7730_compiler.compile_calldata(
            TRANSFER_DESCRIPTOR, TRANSFER_FORMAT, 1, USDC)
        start = eth.EthereumSignTx(
            address_n=PATH, nonce=b"", gas_price=b"\x01",
            gas_limit=b"\xff\xff", to=ADDRESS, value=b"", chain_id=1,
            data_length=4 + len(arguments), data_initial_chunk=outer[38:42])
        baseline = self._walk(start, arguments=arguments)[0]
        self.assertTrue(baseline.HasField("signature_r"))
        outer_def = self._definition(outer, self._envelope(outer))
        entries = [outer_def, erc7730.Definition(
            self._envelope(inner), 1, 1, USDC, inner[38:42])]
        self._load_signer()
        erc7730.preload(self.client, outer_def)
        self._drop_setup_screenshots()
        result = self._walk(start, arguments=arguments,
                            catalog=erc7730.Catalog(entries), **walk)[0]
        return result, baseline, arguments

    def _assert_reviewed(self, amounts, **kwargs):
        result, baseline, _ = self._run(amounts, **kwargs)
        self.assertEqual((result.signature_r, result.signature_s),
                         (baseline.signature_r, baseline.signature_s))
        shown = [body for title, body in self._first_pages()
                 if title == "Inner field" and body.startswith("Amount")]
        self.assertEqual(shown, ["Amount:\n%s USDC" % (a / 1e6) for a in amounts])
        self.assertEqual(
            [body for title, body in self._first_pages() if title == "Safe batch"],
            ["Call %d of %d" % (i + 1, len(amounts)) for i in range(len(amounts))])

    def _assert_refused(self, message, **kwargs):
        result = self._run(**kwargs)[0]
        self.assertIsInstance(result, proto.Failure)
        self.assertEqual(result.message, message)

    def test_every_call_is_reviewed_in_order(self):
        self._assert_reviewed((1500000, 2500000))

    def test_calls_split_across_chunks_are_all_reviewed(self):
        self._assert_reviewed(tuple(1500000 + 1000000 * i for i in range(8)),
                              chunk_size=7)

    def test_inner_delegatecall_is_refused(self):
        self._assert_refused("DELEGATECALL cannot be clear-signed",
                             inner_operation=1)

    def test_delegatecall_to_another_contract_is_refused(self):
        self._assert_refused("DELEGATECALL cannot be clear-signed",
                             to=FORWARDER)

    def test_definition_cannot_name_a_callee_other_than_signed_to(self):
        self._assert_refused("Not the Safe's call",
                             to=FORWARDER, callee="refundReceiver")

    def test_definition_without_the_call_is_refused(self):
        self._assert_refused(
            "Safe call or refund not shown", to=FORWARDER,
            fields=[{"path": "safeTxGas", "label": "Gas", "format": "raw"}])

    def test_value_comes_from_the_signed_word(self):
        result = self._run(value=5, amount_path="safeTxGas")[0]
        self.assertTrue(result.HasField("signature_r"))

    def test_a_gas_refund_is_refused(self):
        self._assert_refused("Safe call or refund not shown", gas_price=1)

    def test_declining_a_call_signs_nothing(self):
        result = self._run(cancel_title="Inner field")[0]
        self.assertIsInstance(result, proto.Failure)


if __name__ == "__main__":
    unittest.main()
