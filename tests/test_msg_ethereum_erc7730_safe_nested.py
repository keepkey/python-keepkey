"""Safe nested calls on the real CoW TWAP batch, and ComposableCoW cancel.

Every byte below is a public mainnet record: the SafeTx is Ethereum Safe
0x849D52316331967b6fF1198e5E32A0eB168D039d nonce 2835 (Safe transaction
service, safeTxHash 0x3c900d0f931ba9ed8c0e289bd4ebd400f094adfeac45d91a7ab302fefee806d3),
a MultiSendCallOnly 1.3.0 batch of setFallbackHandler, setDomainVerifier,
approve and ComposableCoW.createWithContext (a TWAP order). Definitions are
signed by the emulator-only Safe test root (KK_CLEARSIGN_TEST_ROOT), never by
an issuer key; the signing account is the public test mnemonic.
"""
import copy
import hashlib
import os
import unittest

import common
from keepkeylib.erc7730_compiler import EXTENDED_CAPABILITIES
from keepkeylib import erc7730, erc7730_compiler
from keepkeylib import messages_ethereum_pb2 as eth
from keepkeylib import messages_pb2 as proto
from keepkeylib.signed_metadata import keccak256
from test_msg_ethereum_erc7730_runtime import Erc7730Harness
import test_msg_ethereum_erc7730_safe as safe_tests

SAFE_TEST_ROOT = "0288bbff17897c34aa5c0e92c2068f3396e3786fb0356f589417111db59016d147"
PATH = [0x8000002C, 0x8000003C, 0x80000000, 0, 0]
CHAIN = 1
SAFE = bytes.fromhex("849D52316331967b6fF1198e5E32A0eB168D039d")
MULTISEND_CALL_ONLY = "0x40A2aCCbd92BCA938b02010E17A5b8929b49130D"
COMPOSABLE_COW = bytes.fromhex("fdaFc9d1902f4e0b84f65F49f244b32b31013b74")
BATCH = bytes.fromhex(
    "8d80ff0a0000000000000000000000000000000000000000000000000000000000000020000000000000000000000000"
    "000000000000000000000000000000000000046400849d52316331967b6ff1198e5e32a0eb168d039d00000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000024f08a03230000000000000000000000002f55e8b20d0b9fefa187aa7d00b6cbe563605bf500849d"
    "52316331967b6ff1198e5e32a0eb168d039d000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000443365582cc078f884a2676e134574"
    "8b1feace7b0abee5d00ecadb6e574dcdd109a63e8943000000000000000000000000fdafc9d1902f4e0b84f65f49f244"
    "b32b31013b74001e2c4fb7ede391d116e6b41cd0608260e8801d59000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000000044095ea7b300"
    "0000000000000000000000c92e8bdf79f0507f65a392b0ab4667716bfe01100000000000000000000000000000000000"
    "0000000000005e29b7a8fac584000000fdafc9d1902f4e0b84f65f49f244b32b31013b74000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "000002640d0d980000000000000000000000000000000000000000000000000000000000000000800000000000000000"
    "0000000052ed56da04309aca4c3fecc595298d80c2f16bac000000000000000000000000000000000000000000000000"
    "000000000000024000000000000000000000000000000000000000000000000000000000000000010000000000000000"
    "000000006cf1e9ca41f7611def408122793c358a3d11e5a5000000000000000000000000000000000000000000000000"
    "0000019f5aabb80b00000000000000000000000000000000000000000000000000000000000000600000000000000000"
    "0000000000000000000000000000000000000000000001400000000000000000000000001e2c4fb7ede391d116e6b41c"
    "d0608260e8801d5900000000000000000000000090a2a4c76b5d8c0bc892a69ea28aa775a8f2dd480000000000000000"
    "00000000849d52316331967b6ff1198e5e32a0eb168d039d000000000000000000000000000000000000000000000003"
    "23157556bde453400000000000000000000000000000000000000000000000035e6595298fb3603f0000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000001e00000000000000000000000000000000000000000000000000000000000002d00000000000000000"
    "0000000000000000000000000000000000000000000000008253017d4b6544793a9d3a4ddbad05f2cdcc1b32a17b2e4d"
    "7fb5bfcfbe8c443400000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000")
NONCE = 2835
SAFE_TX_HASH = "0x3c900d0f931ba9ed8c0e289bd4ebd400f094adfeac45d91a7ab302fefee806d3"
ZERO = "0x" + "00" * 20

SET_FALLBACK = "setFallbackHandler(address handler)"
SET_VERIFIER = "setDomainVerifier(bytes32 domainSeparator,address verifier)"
TWAP = ("createWithContext((address handler,bytes32 salt,"
        "blob(address sellToken,address buyToken,address receiver,"
        "uint256 partSellAmount,uint256 minPartLimit,uint256 t0,uint256 n,"
        "uint256 t,uint256 span,bytes32 appData) staticInput) params,"
        "address factory,bytes data,bool dispatch)")
CREATE = ("create((address handler,bytes32 salt,"
          "blob(address sellToken,address buyToken,address receiver,"
          "uint256 partSellAmount,uint256 minPartLimit,uint256 t0,uint256 n,"
          "uint256 t,uint256 span,bytes32 appData) staticInput) params,bool dispatch)")
REMOVE = "remove(bytes32 singleOrderHash)"
APPROVE = "approve(address spender,uint256 amount)"
# The batch's sell token (CSPX, 18 decimals) is the tokens group's definition;
# here a per-token approve stands in for it, as the signer would write it.
SELL_TOKEN = bytes.fromhex("1e2c4fb7ede391d116e6b41cd0608260e8801d59")

TWAP_FIELDS = [
    {"path": "params.handler", "label": "Order handler", "format": "addressName"},
    {"path": "params.staticInput.sellToken", "label": "Sell token", "format": "addressName"},
    {"path": "params.staticInput.partSellAmount", "label": "Sell per part",
     "format": "tokenAmount", "params": {"tokenPath": "params.staticInput.sellToken"}},
    {"path": "params.staticInput.buyToken", "label": "Buy token", "format": "addressName"},
    {"path": "params.staticInput.minPartLimit", "label": "Min buy per part",
     "format": "tokenAmount", "params": {"tokenPath": "params.staticInput.buyToken"}},
    {"path": "params.staticInput.receiver", "label": "Receiver", "format": "addressName"},
    {"path": "params.staticInput.n", "label": "Number of parts", "format": "raw"},
    {"path": "params.staticInput.t", "label": "Seconds between parts", "format": "raw"},
    {"path": "params.staticInput.t0", "label": "Start time (0 = at mining)", "format": "raw"},
    {"path": "params.staticInput.span", "label": "Part window (0 = whole interval)", "format": "raw"},
    {"path": "params.staticInput.appData", "label": "App data", "format": "raw"},
    {"path": "params.salt", "label": "Salt", "format": "raw"},
]
DESCRIPTORS = {
    SET_FALLBACK: {"display": {"formats": {SET_FALLBACK: {
        "intent": "Set Safe fallback handler", "fields": [
            {"path": "handler", "label": "Handler", "format": "addressName"}]}}}},
    SET_VERIFIER: {"display": {"formats": {SET_VERIFIER: {
        "intent": "Set Safe domain verifier", "fields": [
            {"path": "domainSeparator", "label": "Domain separator", "format": "raw"},
            {"path": "verifier", "label": "Verifier", "format": "addressName"}]}}}},
    TWAP: {"display": {"formats": {TWAP: {
        "intent": "Create CoW TWAP order", "fields": TWAP_FIELDS + [
            {"path": "factory", "label": "Context factory", "format": "addressName"}]}}}},
    APPROVE: {"display": {"formats": {APPROVE: {
        "intent": "Approve CSPX", "fields": [
            {"path": "spender", "label": "Spender", "format": "addressName"},
            {"path": "amount", "label": "Amount", "format": "unit",
             "params": {"decimals": 18, "base": "CSPX"}}]}}}},
    CREATE: {"display": {"formats": {CREATE: {
        "intent": "Create CoW TWAP order", "fields": [
            f for f in TWAP_FIELDS]}}}},
    REMOVE: {"display": {"formats": {REMOVE: {
        "intent": "Stop CoW TWAP order", "fields": [
            {"path": "singleOrderHash", "label": "Order hash", "format": "raw"}]}}}},
}


def twap_doc():
    """The real SafeTx, as typed data."""
    fields = [("to", "address"), ("value", "uint256"), ("data", "bytes"),
              ("operation", "uint8"), ("safeTxGas", "uint256"),
              ("baseGas", "uint256"), ("gasPrice", "uint256"),
              ("gasToken", "address"), ("refundReceiver", "address"),
              ("nonce", "uint256")]
    return {"primaryType": "SafeTx", "types": {
        "EIP712Domain": [{"name": "chainId", "type": "uint256"},
                         {"name": "verifyingContract", "type": "address"}],
        "SafeTx": [{"name": n, "type": t} for n, t in fields]},
        "domain": {"chainId": CHAIN, "verifyingContract": "0x" + SAFE.hex()},
        "message": dict(to=MULTISEND_CALL_ONLY, value="0", data="0x" + BATCH.hex(),
                        operation=1, safeTxGas="0", baseGas="0", gasPrice="0",
                        gasToken=ZERO, refundReceiver=ZERO, nonce=str(NONCE))}


class Certified(object):
    """Signs definitions with the emulator-only Safe test root."""
    ROOT_KEY = safe_tests.TestBaseSafeIncident.ROOT_KEY
    DELEGATE_KEY = safe_tests.TestBaseSafeIncident.DELEGATE_KEY

    def _certificate(self, chain):
        from ecdsa import SigningKey, SECP256k1
        from ecdsa.util import sigencode_string_canonize
        root = SigningKey.from_string(self.ROOT_KEY, curve=SECP256k1)
        delegate = SigningKey.from_string(self.DELEGATE_KEY, curve=SECP256k1)
        self.assertEqual(root.verifying_key.to_string("compressed").hex(), SAFE_TEST_ROOT)
        body = (bytes([1, 1]) + chain.to_bytes(4, "big") +
                (1893456000).to_bytes(4, "big") + b"Safe TEST ONLY".ljust(32, b"\0") +
                delegate.verifying_key.to_string("compressed"))
        domain = bytes.fromhex(
            "8839401f8d0112b4348770ddace152e96fc5e5081aefeed6b5d8bef0d6ecdf66")
        return body + root.sign_digest_deterministic(
            keccak256(b"\x19\x01" + domain + keccak256(body)),
            hashfunc=hashlib.sha256, sigencode=sigencode_string_canonize)

    def _signed(self, program, chain, address=None):
        """A Definition the catalog serves for `address` (the zero-address
        any-address definitions are served for the real contract)."""
        envelope = erc7730.sign_envelope(
            program, self._certificate(chain), self.DELEGATE_KEY)
        return erc7730.Definition(
            envelope, program[7], chain,
            address if address is not None else program[18:38],
            program[38:42] if program[7] == 1 else program[38:70])

    def _calldata(self, signature, chain, address, any_address=False):
        return erc7730_compiler.compile_calldata(
            DESCRIPTORS[signature], signature, chain, address,
            capabilities=EXTENDED_CAPABILITIES, any_address=any_address)


class TestSafeNestedTwap(Certified, Erc7730Harness, common.KeepKeyTest):
    def setUp(self):
        super().setUp()
        self.requires_fullFeature()
        self.requires_structured_eip712()
        self.requires_release_capability("safe-typed-calls")
        if os.getenv("KK_CLEARSIGN_TEST_ROOT") != SAFE_TEST_ROOT:
            raise unittest.SkipTest("requires the emulator-only Safe test root")
        self.setup_mnemonic_abandon()
        self.client.apply_policy("AdvancedMode", 0)

    def _start(self):
        return eth.EthereumSignTypedData(address_n=PATH, primary_type="SafeTx",
                                         metamask_v4_compat=True)

    def _catalog(self, doc, skip=()):
        outer = self._signed(erc7730_compiler.compile_eip712(
            safe_tests.SAFE_DESCRIPTOR, doc, capabilities=EXTENDED_CAPABILITIES), CHAIN)
        entries = [outer]
        for signature, address, any_address in (
                (SET_FALLBACK, SAFE, False), (SET_VERIFIER, SAFE, False),
                (APPROVE, SELL_TOKEN, False), (TWAP, COMPOSABLE_COW, False)):
            if signature in skip:
                continue
            program = self._calldata(signature, CHAIN, address, any_address)
            entries.append(self._signed(program, CHAIN, address))
        erc7730.preload(self.client, outer)
        self._drop_setup_screenshots()
        return erc7730.Catalog(entries)

    def _sign(self, **kwargs):
        doc = twap_doc()
        result = self._walk(self._start(), doc=doc, catalog=self._catalog(doc, **kwargs),
                            max_steps=60000)[0]
        if os.getenv("KK_SAFE_NESTED_TRACE"):
            print("\n--- trace:", getattr(result, "message", type(result).__name__))
            for title, body in self.screens:
                print("   ", title, "|", body.replace("\n", " / "))
            print("    definition requests:", self.definition_requests)
        return doc, result

    def test_the_real_twap_batch_is_reviewed_call_by_call(self):
        baseline = self._walk(self._start(), doc=twap_doc(), max_steps=60000)[0]
        self.assertIsInstance(baseline, eth.EthereumTypedDataSignature)
        doc, result = self._sign()
        self.assertIsInstance(result, eth.EthereumTypedDataSignature, result)
        self.assertEqual(result.signature, baseline.signature)
        pages = self._first_pages()
        text = "\n".join("%s | %s" % page for page in pages)
        print("\n=== SCREENS (real CoW TWAP batch) ===\n" + text)
        bodies = [body.lower().replace("\n", "") for _, body in pages]
        joined = "\n".join(bodies)
        # row 7: the handler, whole
        self.assertIn("0x2f55e8b20d0b9fefa187aa7d00b6cbe563605bf5", joined)
        # row 8: domain verifier and the separator, whole
        self.assertIn("0xc078f884a2676e1345748b1feace7b0abee5d00ecadb6e574dcdd109a63e8943", joined)
        self.assertIn("0x" + COMPOSABLE_COW.hex(), joined)
        # row 9: every TWAP field comes out of the bytes
        for needle in ("0x6cf1e9ca41f7611def408122793c358a3d11e5a5",
                       "0x1e2c4fb7ede391d116e6b41cd0608260e8801d59",
                       "0x90a2a4c76b5d8c0bc892a69ea28aa775a8f2dd48",
                       "0x" + SAFE.hex(),
                       "0x52ed56da04309aca4c3fecc595298d80c2f16bac",
                       "0x8253017d4b6544793a9d3a4ddbad05f2cdcc1b32a17b2e4d7fb5bfcfbe8c4434"):
            self.assertIn(needle, joined)
        self.assertIn("Number of parts:\n30", "\n".join(b for _, b in pages))

    def test_the_twap_without_its_definition_is_refused(self):
        doc, result = self._sign(skip=(TWAP,))
        self.assertIsInstance(result, proto.Failure)
        self.assertEqual(result.message, "Inner call cannot be clear-signed")

    def test_the_domain_verifier_without_its_definition_is_refused(self):
        doc, result = self._sign(skip=(SET_VERIFIER,))
        self.assertIsInstance(result, proto.Failure)
        self.assertEqual(result.message, "Inner call cannot be clear-signed")

    def test_a_changed_twap_byte_during_the_inner_replay_is_refused(self):
        doc = twap_doc()
        catalog = self._catalog(doc)
        data = BATCH
        at = data.index(bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000001"
                                      "0000000000000000000000006cf1e9ca"))
        def change(current, walk, path):
            if walk >= 5:
                current["message"]["data"] = "0x" + (
                    data[:at + 31] + bytes([2]) + data[at + 32:]).hex()
        result = self._walk(self._start(), doc=doc, catalog=catalog,
                            typed_altered=change, max_steps=60000)[0]
        self.assertIsInstance(result, proto.Failure)


BATCH8 = os.getenv(
    "KK_BATCH8_JSON",
    "/Users/highlander/keepkey-toolchain/worker-b78/worker/shared/"
    "production-erc7730-batch8.json")


def batch8_programs(chain):
    """The compiled programs of signed issuer batch 8, by selector. Only the
    program bytes are used: the emulator test re-signs them with the Safe test
    root, so nothing here carries an issuer signature."""
    import json
    with open(BATCH8) as stream:
        entries = json.load(stream)["entries"]
    entry = [e for e in entries if e["scope"] == chain][0]
    return {bytes.fromhex(p["selector_or_type_hash"])[:4]: bytes.fromhex(p["program_hex"])
            for p in entry["programs"]}


class TestSafeBatch8OnTheRealBatch(Certified, Erc7730Harness, common.KeepKeyTest):
    """The signed batch 8 any-address programs, byte for byte, on the real
    SafeTx and on the same batch as execTransaction calldata."""
    EXEC = bytes.fromhex("6a761202")

    def setUp(self):
        super().setUp()
        self.requires_fullFeature()
        self.requires_structured_eip712()
        self.requires_release_capability("safe-typed-calls")
        if os.getenv("KK_CLEARSIGN_TEST_ROOT") != SAFE_TEST_ROOT:
            raise unittest.SkipTest("requires the emulator-only Safe test root")
        if not os.path.exists(BATCH8):
            raise unittest.SkipTest("batch 8 catalog JSON not available")
        self.setup_mnemonic_abandon()
        self.client.apply_policy("AdvancedMode", 0)
        self.programs = batch8_programs(CHAIN)

    def _inner(self):
        entries = []
        for signature, address, any_address in (
                (SET_VERIFIER, SAFE, True), (APPROVE, SELL_TOKEN, False),
                (TWAP, COMPOSABLE_COW, False)):
            entries.append(self._signed(
                self._calldata(signature, CHAIN, address, any_address), CHAIN, address))
        entries.append(self._signed(self.programs[bytes.fromhex("f08a0323")], CHAIN, SAFE))
        return entries

    def test_wildcard_exec_requires_advanced_mode(self):
        from keepkeylib.client import CallException
        with self.assertRaisesRegex(CallException, "AdvancedMode required for ERC-7730"):
            erc7730.preload(self.client, self._signed(self.programs[self.EXEC], CHAIN, SAFE))

    def test_batch8_fallback_handler_inside_the_real_typed_batch(self):
        self.client.apply_policy("AdvancedMode", 1)
        doc = twap_doc()
        outer = self._signed(erc7730_compiler.compile_eip712(
            safe_tests.SAFE_DESCRIPTOR, doc, capabilities=EXTENDED_CAPABILITIES), CHAIN)
        erc7730.preload(self.client, outer)
        self._drop_setup_screenshots()
        result = self._walk(
            eth.EthereumSignTypedData(address_n=PATH, primary_type="SafeTx",
                                      metamask_v4_compat=True),
            doc=doc, catalog=erc7730.Catalog([outer] + self._inner()),
            max_steps=60000)[0]
        self.assertIsInstance(result, eth.EthereumTypedDataSignature, result)
        pages = self._first_pages()
        print("\n=== SCREENS (typed SafeTx, batch 8 setFallbackHandler) ===\n" +
              "\n".join("%s | %s" % p for p in pages))
        self.assertIn(("Inner action", "Set fallback handler"), pages)

    def _exec_arguments(self):
        word = lambda n: n.to_bytes(32, "big")
        body = word(len(BATCH)) + BATCH + bytes(-len(BATCH) % 32)
        signatures = word(65) + bytes([1]) * 65 + bytes(31)
        return (bytes(12) + bytes.fromhex(MULTISEND_CALL_ONLY[2:]) + word(0) + word(320)
                + word(1) + bytes(32 * 5) + word(320 + len(body)) + body + signatures)

    def test_batch8_exec_transaction_calldata_of_the_real_batch(self):
        self.client.apply_policy("AdvancedMode", 1)
        arguments = self._exec_arguments()
        outer = self._signed(self.programs[self.EXEC], CHAIN, SAFE)
        erc7730.preload(self.client, outer)
        self._drop_setup_screenshots()
        start = eth.EthereumSignTx(
            address_n=PATH, nonce=b"", gas_price=b"\x01", gas_limit=b"\xff\xff",
            to=SAFE, value=b"", chain_id=CHAIN, data_length=4 + len(arguments),
            data_initial_chunk=self.EXEC)
        result = self._walk(start, arguments=arguments,
                            catalog=erc7730.Catalog([outer] + self._inner()),
                            max_steps=60000)[0]
        if isinstance(result, proto.Failure):
            print("\nFAILURE:", result.message)
            for title, body in self.screens:
                print("   ", title, "|", body.replace("\n", " / "))
        self.assertTrue(result.HasField("signature_r"), result)
        pages = self._first_pages()
        print("\n=== SCREENS (execTransaction calldata, batch 8) ===\n" +
              "\n".join("%s | %s" % p for p in pages))
        joined = "".join(body for _, body in pages).lower().replace("\n", "")
        self.assertIn("unknown contract. its behavior is not verified.", joined)
        self.assertIn("0x2f55e8b20d0b9fefa187aa7d00b6cbe563605bf5", joined)
        self.assertIn("0x6cf1e9ca41f7611def408122793c358a3d11e5a5", joined)


FIXTURES = os.getenv(
    "KK_SAFE_FIXTURES",
    "/Users/highlander/keepkey-toolchain/vault-cs-judge/projects/keepkey-vault/"
    "__tests__/fixtures/safe")
REPLAY_OUT = os.getenv("KK_SAFE_REPLAY_OUT")
BASE_USDC = bytes.fromhex("833589fcd6edb6e08f4c7c32d4f71b54bda02913")
TRANSFER = "transfer(address to,uint256 amount)"
USDC_DESCRIPTORS = {
    TRANSFER: {"display": {"formats": {TRANSFER: {
        "intent": "Transfer USDC", "fields": [
            {"path": "to", "label": "Recipient", "format": "addressName"},
            {"path": "amount", "label": "Amount", "format": "unit",
             "params": {"decimals": 6, "base": "USDC"}}]}}}},
    APPROVE: {"display": {"formats": {APPROVE: {
        "intent": "Approve USDC", "fields": [
            {"path": "spender", "label": "Spender", "format": "addressName"},
            {"path": "amount", "label": "Amount", "format": "unit",
             "params": {"decimals": 6, "base": "USDC"}}]}}}},
}


class TestRealSafeFixtures(Certified, Erc7730Harness, common.KeepKeyTest):
    """Real public SafeTx records (Safe transaction service, Ethereum and Base)
    against the signed batch 8 any-address programs."""

    def setUp(self):
        super().setUp()
        self.requires_fullFeature()
        self.requires_structured_eip712()
        self.requires_release_capability("safe-typed-calls")
        if os.getenv("KK_CLEARSIGN_TEST_ROOT") != SAFE_TEST_ROOT:
            raise unittest.SkipTest("requires the emulator-only Safe test root")
        if not (os.path.exists(BATCH8) and os.path.isdir(FIXTURES)):
            raise unittest.SkipTest("batch 8 JSON or Safe fixtures not available")
        self.setup_mnemonic_abandon()
        self.client.apply_policy("AdvancedMode", 0)

    def _fixture(self, name):
        import json
        with open(os.path.join(FIXTURES, name + ".json")) as stream:
            return json.load(stream)["typedData"]

    def _run(self, name, usdc=False, keep=None):
        doc = self._fixture(name)
        if keep is not None:
            doc = first_calls(doc, keep)
        chain = int(doc["domain"]["chainId"])
        safe = bytes.fromhex(doc["domain"]["verifyingContract"][2:])
        outer = self._signed(erc7730_compiler.compile_eip712(
            safe_tests.SAFE_DESCRIPTOR, doc, capabilities=EXTENDED_CAPABILITIES), chain)
        entries = [outer]
        for selector, program in batch8_programs(chain).items():
            entries.append(self._signed(program, chain, safe))
        if usdc:
            for signature in (TRANSFER, APPROVE):
                program = erc7730_compiler.compile_calldata(
                    USDC_DESCRIPTORS[signature], signature, chain, BASE_USDC,
                    capabilities=EXTENDED_CAPABILITIES)
                entries.append(self._signed(program, chain, BASE_USDC))
        erc7730.preload(self.client, outer)
        self._drop_setup_screenshots()
        result = self._walk(
            eth.EthereumSignTypedData(address_n=PATH, primary_type="SafeTx",
                                      metamask_v4_compat=True),
            doc=doc, catalog=erc7730.Catalog(entries), max_steps=80000)[0]
        text = "\n".join("%s | %s" % p for p in self.screens)
        if REPLAY_OUT:
            tag = name + ("-first%d" % keep if keep else "") + (
                "-usdc-defs" if usdc else "")
            with open(os.path.join(REPLAY_OUT, tag + ".txt"), "w") as out:
                out.write("result: %s\n%s\n" % (
                    getattr(result, "message", type(result).__name__), text))
        return result, "\n".join(body for _, body in self.screens)

    def test_owner_rotation_batch_is_fully_covered_by_batch_8(self):
        self.client.apply_policy("AdvancedMode", 1)
        result, shown = self._run("eth-owner-rotation")
        self.assertIsInstance(result, eth.EthereumTypedDataSignature, result)
        self.assertIn("Inner field", [t for t, _ in self.screens])
        self.assertEqual(
            [b for t, b in self.screens if t == "Safe batch"],
            ["Call %d of 8" % i for i in range(1, 9)])

    def test_single_owner_changes(self):
        self.client.apply_policy("AdvancedMode", 1)
        for name in ("eth-add-owner", "eth-swap-owner"):
            with self.subTest(name=name):
                result, _ = self._run(name)
                self.assertIsInstance(result, eth.EthereumTypedDataSignature, result)

    def test_native_send_shows_its_whole_context(self):
        result, shown = self._run("eth-native-send")
        self.assertIsInstance(result, eth.EthereumTypedDataSignature, result)
        self.assertIn("0xa5C629E04E563355c30885B62928fd6E03558548", shown.replace("\n", ""))
        self.assertIn("40 ETH", shown)

    def test_rejection_is_an_empty_self_send(self):
        result, _ = self._run("eth-rejection")
        self.assertIsInstance(result, eth.EthereumTypedDataSignature, result)

    def test_usdc_transfers_and_approve_batch_stops_at_the_unsigned_aave_call(self):
        result, shown = self._run("base-multisend-usdc-aave", usdc=True)
        self.assertIsInstance(result, proto.Failure)
        self.assertEqual(result.message, "Inner call cannot be clear-signed")
        self.assertEqual(
            [b for t, b in self.screens if t == "Safe batch"],
            ["Call 1 of 4", "Call 2 of 4", "Call 3 of 4", "Call 4 of 4"])
        self.assertIn("Approve USDC", [b for t, b in self.screens if t == "Inner action"])

    def test_permit2_swap_batch_needs_the_router_definitions(self):
        result, _ = self._run("base-multisend-permit2-swap", usdc=True)
        self.assertIsInstance(result, proto.Failure)
        self.assertEqual(result.message, "Inner call cannot be clear-signed")


    def test_token_calls_without_token_definitions_are_read_natively(self):
        """Row 82, round 2: no USDC definition. The two transfer()s and the
        approve() are read by the device itself; the Aave call (no
        definition) still ends the review."""
        result, shown = self._run("base-multisend-usdc-aave")
        self.assertIsInstance(result, proto.Failure)
        self.assertEqual(result.message, "Inner call cannot be clear-signed")
        transfers = [b for t, b in self.screens if t == "Token transfer"
                     and b.startswith("Sends")]
        self.assertEqual(len(transfers), 2)
        self.assertIn("0xdceb0Bb3311342e3ce9e49f57aFfCE9dEac40bA1".lower(),
                      shown.replace("\n", "").lower())
        self.assertEqual(len([b for t, b in self.screens
                              if t == "Token approval"
                              and b.startswith("Contract")]), 1)

    def test_plain_token_batch_signs_with_batch_8_alone(self):
        """Row 82: the real batch's first three calls (two USDC transfers
        and an approve, real bytes), re-packed without the Aave call: signed
        with batch 8 and no token definition. SYNTHETIC batch of real calls."""
        result, shown = self._run("base-multisend-usdc-aave", keep=3)
        self.assertIsInstance(result, eth.EthereumTypedDataSignature, result)
        self.assertEqual(
            [b for t, b in self.screens if t == "Safe batch"],
            ["Call 1 of 3", "Call 2 of 3", "Call 3 of 3"])
        self.assertEqual(len([b for t, b in self.screens
                              if t == "Token transfer"
                              and b.startswith("Sends")]), 2)
        self.assertNotIn("...", shown)


def first_calls(doc, keep):
    """The SafeTx with its MultiSend batch cut to its first `keep` calls."""
    import copy
    doc = copy.deepcopy(doc)
    data = bytes.fromhex(doc["message"]["data"][2:])
    assert data[:4] == bytes.fromhex("8d80ff0a")
    length = int.from_bytes(data[36:68], "big")
    packed, at, calls = data[68:68 + length], 0, []
    while at < len(packed):
        size = int.from_bytes(packed[at + 53:at + 85], "big")
        calls.append(packed[at:at + 85 + size])
        at += 85 + size
    kept = b"".join(calls[:keep])
    body = (32).to_bytes(32, "big") + len(kept).to_bytes(32, "big") + kept
    body += bytes(-len(body) % 32)
    doc["message"]["data"] = "0x8d80ff0a" + body.hex()
    return doc


class TestComposableCowCreate(Certified, Erc7730Harness, common.KeepKeyTest):
    """ComposableCoW.create(params, dispatch): the same TWAP, no context."""

    def setUp(self):
        super().setUp()
        self.requires_fullFeature()
        self.requires_release_capability("safe-typed-calls")
        if os.getenv("KK_CLEARSIGN_TEST_ROOT") != SAFE_TEST_ROOT:
            raise unittest.SkipTest("requires the emulator-only Safe test root")
        self.setup_mnemonic_abandon()
        self.client.apply_policy("AdvancedMode", 0)

    def _create(self, sell=None, buy=None):
        program = self._calldata(CREATE, CHAIN, COMPOSABLE_COW)
        definition = self._signed(program, CHAIN)
        erc7730.preload(self.client, definition)
        self._drop_setup_screenshots()
        # the real createWithContext arguments with the context factory and
        # trailing bytes dropped: params at 0x40, dispatch, the params tuple
        call = BATCH[BATCH.index(bytes.fromhex("0d0d9800")) + 4:]
        params = bytearray(call[128:128 + 32 * 3 + 32 + 320])
        if sell:
            params[128 + 12:128 + 32] = sell      # staticInput.sellToken
        if buy:
            params[160 + 12:160 + 32] = buy       # staticInput.buyToken
        arguments = (64).to_bytes(32, "big") + (1).to_bytes(32, "big") + bytes(params)
        start = eth.EthereumSignTx(
            address_n=PATH, nonce=b"", gas_price=b"\x01", gas_limit=b"\xff\xff",
            to=COMPOSABLE_COW, value=b"", chain_id=CHAIN,
            data_length=4 + len(arguments), data_initial_chunk=program[38:42])
        result = self._walk(start, envelope=definition.envelope, arguments=arguments)[0]
        self.assertTrue(result.HasField("signature_r"), result)
        return self._first_pages()

    def test_create_shows_every_twap_field(self):
        pages = self._create()
        print("\n=== SCREENS (ComposableCoW.create) ===\n" +
              "\n".join("%s | %s" % p for p in pages))
        self.assertIn("Number of parts:\n30", "\n".join(b for _, b in pages))

    def test_create_scales_amounts_of_tokens_the_device_knows(self):
        usdc = bytes.fromhex("a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48")
        weth = bytes.fromhex("c02aaa39b223fe8d0a0e5c4f27ead9083c756cc2")
        pages = self._create(sell=usdc, buy=weth)
        print("\n=== SCREENS (ComposableCoW.create, known tokens; the real order's "
              "amounts and times with USDC and WETH swapped in) ===\n" +
              "\n".join("%s | %s" % p for p in pages))
        shown = "\n".join(b for _, b in pages)
        self.assertIn("USDC", shown)
        self.assertIn("WETH", shown)


class TestComposableCowRemove(Certified, Erc7730Harness, common.KeepKeyTest):
    """ComposableCoW.remove(bytes32): the cancel of a TWAP order."""

    def setUp(self):
        super().setUp()
        self.requires_fullFeature()
        self.requires_release_capability("safe-typed-calls")
        if os.getenv("KK_CLEARSIGN_TEST_ROOT") != SAFE_TEST_ROOT:
            raise unittest.SkipTest("requires the emulator-only Safe test root")
        self.setup_mnemonic_abandon()
        self.client.apply_policy("AdvancedMode", 0)

    def test_remove_shows_the_whole_order_hash(self):
        program = self._calldata(REMOVE, CHAIN, COMPOSABLE_COW)
        definition = self._signed(program, CHAIN)
        erc7730.preload(self.client, definition)
        self._drop_setup_screenshots()
        order = bytes.fromhex("ab" * 32)
        start = eth.EthereumSignTx(
            address_n=PATH, nonce=b"", gas_price=b"\x01", gas_limit=b"\xff\xff",
            to=COMPOSABLE_COW, value=b"", chain_id=CHAIN,
            data_length=36, data_initial_chunk=program[38:42])
        result = self._walk(start, envelope=definition.envelope, arguments=order)[0]
        self.assertTrue(result.HasField("signature_r"), result)
        pages = self._first_pages()
        print("\n=== SCREENS (ComposableCoW.remove) ===\n" +
              "\n".join("%s | %s" % p for p in pages))
        joined = "".join(body for _, body in pages).lower().replace("\n", "")
        self.assertIn("0x" + order.hex(), joined)
        self.assertIn("Stop CoW TWAP order", "".join(b for _, b in pages) +
                      "".join(t for t, _ in pages))


if __name__ == "__main__":
    unittest.main()
