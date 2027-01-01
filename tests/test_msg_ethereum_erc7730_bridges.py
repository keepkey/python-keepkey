"""Certified ERC-7730 definitions for LI.FI Diamond swaps and bridges and
Relay depository deposits, replayed on the emulator with REAL calldata.

Each fixture is a transaction a live quote API (li.quest, api.relay.link) or
the chain itself produced; the definition is compiled by erc7730_compiler,
signed by the PUBLIC emulator-only test root of test_msg_ethereum_erc7730_safe
(KK_CLEARSIGN_TEST_ROOT=0288bbff...), never by any production issuer, and the
device is asked to sign. The screens read over DebugLink are asserted, and
written to $KK_REPLAY_OUT (one JSON file per fixture) when it is set.
"""
import hashlib
import json
import os
import unittest

import common
from keepkeylib import erc7730, erc7730_compiler
from keepkeylib import messages_ethereum_pb2 as eth
from keepkeylib import messages_pb2 as proto
from keepkeylib.signed_metadata import keccak256
from test_msg_ethereum_erc7730_runtime import Erc7730Harness
from test_msg_ethereum_erc7730_safe import TestBaseSafeIncident

import coverage_bridges_defs as defs

PATH = [0x8000002C, 0x8000003C, 0x80000000, 0, 0]
TEST_ROOT = "0288bbff17897c34aa5c0e92c2068f3396e3786fb0356f589417111db59016d147"
DATA = os.path.join(os.path.dirname(__file__), "data")


def certified_envelope(program, chain_id):
    """Sign `program` as a certified (root-chained) definition for one chain.
    Mirrors TestBaseSafeIncident._catalog: public test keys, test root only."""
    from ecdsa import SigningKey, SECP256k1
    from ecdsa.util import sigencode_string_canonize
    root = SigningKey.from_string(TestBaseSafeIncident.ROOT_KEY, curve=SECP256k1)
    delegate = SigningKey.from_string(TestBaseSafeIncident.DELEGATE_KEY,
                                      curve=SECP256k1)
    assert root.verifying_key.to_string("compressed").hex() == TEST_ROOT
    body = (bytes([1, 1]) + chain_id.to_bytes(4, "big") +
            (1893456000).to_bytes(4, "big") +
            b"Coverage TEST ONLY".ljust(32, b"\0") +
            delegate.verifying_key.to_string("compressed"))
    domain = bytes.fromhex(
        "8839401f8d0112b4348770ddace152e96fc5e5081aefeed6b5d8bef0d6ecdf66")
    certificate = body + root.sign_digest_deterministic(
        keccak256(b"\x19\x01" + domain + keccak256(body)),
        hashfunc=hashlib.sha256, sigencode=sigencode_string_canonize)
    return erc7730.sign_envelope(program, certificate,
                                 TestBaseSafeIncident.DELEGATE_KEY)


class BridgeReplay(Erc7730Harness, common.KeepKeyTest):
    def setUp(self):
        super().setUp()
        self.requires_fullFeature()
        self.requires_release_capability("safe-typed-calls")
        if os.getenv("KK_CLEARSIGN_TEST_ROOT") != TEST_ROOT:
            raise unittest.SkipTest("requires emulator-only test root")
        self.setup_mnemonic_abandon()
        self.client.apply_policy("AdvancedMode", 0)

    def replay(self, name, chain_id, to, value, data, signature, descriptor,
               trailing_data=False):
        """Returns (result, pages). `data` is the full calldata, selector
        first."""
        program = erc7730_compiler.compile_calldata(
            descriptor, signature, chain_id, to,
            capabilities=erc7730_compiler.EXTENDED_CAPABILITIES,
            trailing_data=trailing_data)
        selector = data[:4]
        self.assertEqual(program[38:42], selector)
        envelope = certified_envelope(program, chain_id)
        definition = erc7730.Definition(
            envelope, 1, chain_id, program[18:38], program[38:42])
        erc7730.preload(self.client, definition)
        self._drop_setup_screenshots()
        result = self._walk(eth.EthereumSignTx(
            address_n=PATH, nonce=b"", gas_price=b"\x01", gas_limit=b"\xff\xff",
            to=to if isinstance(to, bytes) else bytes.fromhex(to[2:]),
            value=value.to_bytes((value.bit_length() + 7) // 8, "big"),
            chain_id=chain_id, data_length=len(data),
            data_initial_chunk=selector),
            envelope=envelope, arguments=data[4:],
            catalog=erc7730.Catalog((definition,)))[0]
        pages = [(t, b) for t, b in self._first_pages()]
        out = os.environ.get("KK_REPLAY_OUT")
        if out:
            os.makedirs(out, exist_ok=True)
            with open(os.path.join(out, name + ".json"), "w") as handle:
                json.dump({"name": name, "chain": chain_id,
                           "to": "0x" + (to.hex() if isinstance(to, bytes)
                                          else to[2:]),
                           "value": value, "selector": "0x" + selector.hex(),
                           "data_len": len(data),
                           "signed": isinstance(result, eth.EthereumTxRequest)
                           and result.HasField("signature_r"),
                           "failure": None if isinstance(
                               result, eth.EthereumTxRequest)
                           else str(result).strip(),
                           "pages": pages}, handle, indent=1)
        return result, pages

    def _fixtures(self, filename):
        with open(os.path.join(DATA, filename)) as handle:
            return json.load(handle)


class TestLifiSwaps(BridgeReplay):
    def test_lifi_swaps(self):
        for fx in self._fixtures("lifi_swaps.json"):
            name = fx["name"]
            data = bytes.fromhex(fx["data"][2:])
            sig, desc = defs.lifi_swap_for(fx["function"])
            to = fx["to"]
            result, pages = self.replay(
                name, fx["chain"], to, int(fx.get("value", "0x0"), 16), data,
                sig, desc)
            self.assertIsInstance(result, eth.EthereumTxRequest, (name, str(result)))
            self.assertTrue(result.HasField("signature_r"), name)
            titles = [t for t, _ in pages]
            self.assertTrue(any(t.startswith("Verified by KeepKey")
                                for t in titles), (name, titles))


class TestRelayDeposits(BridgeReplay):
    BUILD = {"depositNative": defs.relay_deposit_native,
             "depositErc20": defs.relay_deposit_erc20}

    def test_relay_deposits(self):
        for fx in self._fixtures("relay_deposits.json"):
            if fx["function"] not in self.BUILD:
                continue
            name = fx["name"]
            data = bytes.fromhex(fx["data"][2:])
            sig, desc = self.BUILD[fx["function"]]()
            result, pages = self.replay(
                name, fx["chain"], fx["to"], int(fx.get("value", "0x0"), 16),
                data, sig, desc)
            self.assertIsInstance(result, eth.EthereumTxRequest,
                                  (name, str(result)))
            self.assertTrue(result.HasField("signature_r"), name)
            self.assertTrue(any(t.startswith("Verified by KeepKey")
                                for t, _ in pages), name)

    def test_router_multicall_cannot_hide_its_inner_calls(self):
        """Row 52. The router's multicall carries opaque swap calldata. No
        formatter can show it, and a definition that omitted it would hide
        what the calls do under a "Verified" description, so the device must
        refuse: an embedded call that cannot be clear-signed fails, and a
        raw bytes value too long to show fails (both measured here)."""
        fx = [f for f in self._fixtures("relay_deposits.json")
              if f["function"] == "multicall"][0]
        data = bytes.fromhex(fx["data"][2:])
        sig, desc = defs.relay_router_multicall()
        result, pages = self.replay(
            fx["name"], fx["chain"], fx["to"], int(fx["value"], 16), data,
            sig, desc, trailing_data=True)
        self.assertIsInstance(result, proto.Failure)
        self.assertEqual(result.message, "Value too long to clear-sign")


def _hex(address):
    return bytes.fromhex(address[2:]) if isinstance(address, str) else address


class TestRelayRouterNested(BridgeReplay):
    """Rows 52, 53. The router's calls clear-signed one by one: every call is
    an embedded call (formatter 13) reviewed against its own definition, at
    most ERC7730_EMBED_MAX_DEPTH deep and ERC7730_EMBED_MAX_CALLS in all. A
    call with no definition ends the review (fail closed, SRS R-1.4); the
    host's fallback is to resend with no definitions, which the device
    reviews as NOT VERIFIED. REAL calldata: api.relay.link, Base, 2026-12-10."""

    def _router_catalog(self, chain, outer, inners):
        entries = []
        for i, (sig, desc, address) in enumerate([outer] + list(inners)):
            # Relay appends a 32-byte tag after the router's arguments: the
            # device shows it as extra data.
            program = erc7730_compiler.compile_calldata(
                desc, sig, chain, address,
                capabilities=erc7730_compiler.EXTENDED_CAPABILITIES,
                trailing_data=i == 0)
            entries.append(erc7730.Definition(
                certified_envelope(program, chain), 1, chain, program[18:38],
                program[38:42]))
        return entries

    def nested(self, fx, outer, inners):
        data = bytes.fromhex(fx["data"][2:])
        value = int(fx["value"], 16)
        chain = fx["chain"]
        entries = self._router_catalog(chain, outer, inners)
        erc7730.preload(self.client, entries[0])
        self._drop_setup_screenshots()
        result = self._walk(eth.EthereumSignTx(
            address_n=PATH, nonce=b"", gas_price=b"\x01", gas_limit=b"\xff\xff",
            to=_hex(fx["to"]),
            value=value.to_bytes((value.bit_length() + 7) // 8, "big"),
            chain_id=chain, data_length=len(data),
            data_initial_chunk=data[:4]),
            envelope=entries[0].envelope, arguments=data[4:],
            catalog=erc7730.Catalog(entries), max_steps=60000)[0]
        pages = [(t, b) for t, b in self._first_pages()]
        out = os.environ.get("KK_REPLAY_OUT")
        if out:
            os.makedirs(out, exist_ok=True)
            with open(os.path.join(out, fx["name"] + "-" + str(len(inners)) +
                                   ".json"), "w") as handle:
                json.dump({"name": fx["name"], "chain": chain, "to": fx["to"],
                           "value": value, "data_len": len(data),
                           "inner_definitions": [a for _, _, a in inners],
                           "result": getattr(result, "message",
                                             type(result).__name__),
                           "pages": pages}, handle, indent=1)
        return result, pages

    def unverified(self, fx):
        """The host's fallback: no definition at all. Returns (result,
        screens)."""
        data = bytes.fromhex(fx["data"][2:])
        value = int(fx["value"], 16)
        response = self.client.call_raw(eth.EthereumSignTx(
            address_n=PATH, nonce=b"", gas_price=b"\x01", gas_limit=b"\xff\xff",
            to=_hex(fx["to"]),
            value=value.to_bytes((value.bit_length() + 7) // 8, "big"),
            chain_id=fx["chain"], data_length=len(data),
            data_initial_chunk=data[:1024]))
        offset, screens = 1024, []
        while True:
            if isinstance(response, proto.ButtonRequest):
                screens.append(self.client.debug.read_confirm_text())
                self.client.debug.press_yes()
                response = self.client.call_raw(proto.ButtonAck())
            elif (isinstance(response, eth.EthereumTxRequest) and
                  response.HasField("data_length") and response.data_length):
                chunk = data[offset:offset + response.data_length]
                offset += len(chunk)
                response = self.client.call_raw(eth.EthereumTxAck(
                    data_chunk=chunk))
            else:
                out = os.environ.get("KK_REPLAY_OUT")
                if out:
                    with open(os.path.join(out, fx["name"] + "-unverified.json"),
                              "w") as handle:
                        json.dump({"name": fx["name"], "result": type(
                            response).__name__, "pages": screens}, handle,
                            indent=1)
                return response, screens

    def _fx(self, function):
        return [f for f in self._fixtures("relay_router_quotes.json")
                if f["function"] == function][0]

    def _base_swap_inners(self):
        return [defs.relay_cleanup_native() + (defs.RELAY_ROUTER,),
                defs.kyber_swap() + (defs.KYBER_ROUTER,),
                defs.relay_cleanup_erc20s() + (defs.RELAY_ROUTER,)]

    def test_router_swap_every_inner_call_is_shown(self):
        fx = self._fx("multicall")
        result, pages = self.nested(
            fx, defs.relay_router_nested() + (defs.RELAY_ROUTER,),
            self._base_swap_inners())
        self.assertIsInstance(result, eth.EthereumTxRequest, str(result))
        self.assertTrue(result.HasField("signature_r"))
        intents = [b for t, b in pages if t == "Inner action"]
        self.assertEqual(intents, ["Router pays out native coin",
                                   "KyberSwap swap", "Router pays out tokens"])
        text = "\n".join(b for _, b in pages)
        # Fee to Relay's solver, the swap's floor and the payout, whole.
        for whole in ("0xf70DA97812CB96acDF810712Aa562db8dfA3dbEF",
                      "0x6131B5fAE19EA4f9D964eAc0408E4408b66337b5",
                      "0x7b3E9C1d5F8a2b4E6c0d9A1F3e5b7C9D2A4F6e81",
                      "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"):
            self.assertIn(whole.lower(), text.replace("\n", "").lower())
        self.assertNotIn("...", text)
        self.assertEqual(
            [t for t, _ in pages if t.startswith("Signer field")
             and t.endswith("of 3")][:1], ["Signer field 1 of 3"])

    def test_router_swap_without_the_swap_definition_fails_closed(self):
        fx = self._fx("multicall")
        inners = self._base_swap_inners()
        del inners[1]  # no KyberSwap definition
        result, pages = self.nested(
            fx, defs.relay_router_nested() + (defs.RELAY_ROUTER,), inners)
        self.assertIsInstance(result, proto.Failure)
        self.assertEqual(result.message, "Inner call cannot be clear-signed")
        # Nothing was signed; the host resends with no definition and the
        # device reviews it as NOT VERIFIED, then signs.
        response, screens = self.unverified(fx)
        self.assertTrue(response.HasField("signature_r"), str(response))
        self.assertIn("NOT VERIFIED", [t for t, _ in screens])

    def test_approval_proxy_route_reads_the_inner_approve_natively(self):
        """transferAndMulticall: call 1 is USDC.approve(0x AllowanceHolder)
        with no definition, read natively; call 3 (0x Settler route) has
        none and ends the review."""
        fx = self._fx("transferAndMulticall")
        result, pages = self.nested(
            fx, defs.relay_transfer_and_multicall() +
            (defs.RELAY_APPROVAL_PROXY,),
            [defs.relay_cleanup_native() + (defs.RELAY_ROUTER,),
             defs.relay_cleanup_erc20s() + (defs.RELAY_ROUTER,)])
        self.assertIsInstance(result, proto.Failure)
        self.assertEqual(result.message, "Inner call cannot be clear-signed")
        approval = [b for t, b in pages if t == "Token approval"]
        self.assertEqual(len(approval), 1)
        self.assertIn("0x0000000000001ff3684f28c67538d4d072c22734",
                      approval[0].replace("\n", "").lower())
        self.assertIn("Router pays out tokens",
                      [b for t, b in pages if t == "Inner action"])

    def test_swap_first_origins_fail_closed_at_the_opaque_leg(self):
        """Row 52 (Avalanche, Gnosis): the first call is a 0x or other
        aggregator route with no definition: refused before any later call."""
        for fx in self._fixtures("relay_deposits.json"):
            if fx["function"] != "multicall":
                continue
            fx = dict(fx, value=fx["value"])
            result, pages = self.nested(
                fx, defs.relay_router_nested() + (defs.RELAY_ROUTER,),
                [defs.relay_cleanup_erc20s() + (defs.RELAY_ROUTER,)])
            self.assertIsInstance(result, proto.Failure, fx["name"])
            self.assertEqual(result.message,
                             "Inner call cannot be clear-signed")
            self.assertEqual([b for t, b in pages if t == "Inner action"], [])


class TestLifiBridges(BridgeReplay):
    def test_lifi_bridges(self):
        for fx in self._fixtures("lifi_bridges.json"):
            name = fx["name"]
            data = bytes.fromhex(fx["data"][2:])
            sig, desc = defs.lifi_bridge(fx["signature"])
            result, pages = self.replay(
                name, fx["chain"], fx["to"], int(fx.get("value", "0x0"), 16),
                data, sig, desc)
            self.assertIsInstance(result, eth.EthereumTxRequest,
                                  (name, str(result)))
            self.assertTrue(result.HasField("signature_r"), name)


B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58decode32(text):
    value = 0
    for ch in text:
        value = value * 58 + B58.index(ch)
    raw = value.to_bytes(32, "big")
    pad = len(text) - len(text.lstrip("1"))
    assert raw[:pad] == bytes(pad)
    return raw


class TestSolanaAddressFormatter(BridgeReplay):
    """Formatter 15: a bytes32 shown as the full base58 Solana address."""
    SIG = "toSolana(bytes32 receiver,uint256 amount)"
    DESC = {"display": {"formats": {SIG: {
        "intent": "Bridge to Solana", "fields": [
            {"path": "receiver", "label": "Solana receiver",
             "format": "solanaAddress"},
            {"path": "amount", "label": "Amount", "format": "raw"}]}}}}
    CONTRACT = bytes.fromhex("33" * 20)
    # System program, the USDC mint, wrapped SOL, and a 43-character key.
    ADDRESSES = ("11111111111111111111111111111111",
                 "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
                 "So11111111111111111111111111111111111111112",
                  "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN")

    def _send(self, name, receiver_word):
        data = (keccak256(self.SIG.replace(" receiver", "").replace(
            " amount", "").encode())[:4] + receiver_word + (7).to_bytes(32, "big"))
        return self.replay(name, 1, self.CONTRACT, 0, data, self.SIG, self.DESC)

    def test_every_address_is_shown_whole_and_exact(self):
        for address in self.ADDRESSES:
            result, pages = self._send("solana-" + address[:8],
                                       b58decode32(address))
            self.assertTrue(result.HasField("signature_r"), address)
            fields = [b for t, b in pages if t == "Signer field"]
            self.assertEqual(fields[0], "Solana receiver:\n" + address)

    def test_a_narrower_bytes_value_is_refused_at_run_time(self):
        # bytes4 passes the preload class check (it is fixed bytes) but is
        # not an account: the device refuses to render a padded word.
        sig = "toSolana(bytes4 receiver,uint256 amount)"
        desc = {"display": {"formats": {sig: {
            "intent": "Bridge to Solana", "fields": [
                {"path": "receiver", "label": "Solana receiver",
                 "format": "solanaAddress"}]}}}}
        data = (keccak256(b"toSolana(bytes4,uint256)")[:4] +
                bytes.fromhex("11223344") + bytes(28) + (7).to_bytes(32, "big"))
        result, pages = self.replay("solana-bytes4", 1, self.CONTRACT, 0, data,
                                    sig, desc)
        self.assertIsInstance(result, proto.Failure)
        self.assertEqual(result.message, "Unable to format ERC-7730 field")
        self.assertEqual([t for t, _ in pages if t == "Signer field"], [])

    def test_a_uint256_value_is_refused_at_preload(self):
        sig = "toSolana(uint256 receiver)"
        desc = {"display": {"formats": {sig: {
            "intent": "Bridge to Solana", "fields": [
                {"path": "receiver", "label": "Solana receiver",
                 "format": "solanaAddress"}]}}}}
        with self.assertRaises(erc7730_compiler.DeviceCannotExecute):
            erc7730_compiler.compile_calldata(
                desc, sig, 1, self.CONTRACT,
                capabilities=erc7730_compiler.EXTENDED_CAPABILITIES)
        program = erc7730_compiler.compile_calldata(
            desc, sig, 1, self.CONTRACT, executable_only=False,
            capabilities=erc7730_compiler.EXTENDED_CAPABILITIES)
        envelope = certified_envelope(program, 1)
        result = self._raw_preload(envelope)
        self.assertIsInstance(result, proto.Failure)


class TestLifiEveryLiveSelector(BridgeReplay):
    """Every LI.FI entry point the deployed Diamond routes (DiamondLoupe
    facets() on eight chains, 2026-12-09) with synthetic calldata: proves
    each definition compiles, is accepted at preload and renders. Slow (one
    signing per selector): set KK_BRIDGE_SWEEP=1."""

    def test_sweep(self):
        if os.environ.get("KK_BRIDGE_SWEEP") != "1":
            raise unittest.SkipTest("set KK_BRIDGE_SWEEP=1")
        failures = []
        for fx in self._fixtures("lifi_selectors.json"):
            if fx["kind"] == "swap":
                sig, desc = defs.lifi_swap_for(fx["function"])
            else:
                sig, desc = defs.lifi_bridge(fx["signature"])
            data = defs.synthetic_calldata(sig)
            self.assertEqual(data[:4].hex(), fx["selector"][2:])
            chain = int(fx["chains"][0])
            result, pages = self.replay(
                "sweep-%s-%d" % (fx["function"], chain), chain,
                defs.LIFI_DIAMOND, 0, data, sig, desc)
            if not (isinstance(result, eth.EthereumTxRequest) and
                    result.HasField("signature_r")):
                failures.append((fx["function"], str(result)))
        self.assertEqual(failures, [])


NON_EVM_ADDRESS = "11f111f111f111f111f111f111f111f111f111f1"  # LI.FI's marker
SOLANA_CHAIN_ID = 1151111081099710


class TestMayanToSolana(BridgeReplay):
    """Row 27. Layout and selector are the live Mayan swapAndStart call
    (captured li.quest quote, Base to Arbitrum); the values are chosen: a
    Solana destination needs LI.FI's non-EVM marker as receiver and the
    account in MayanData.nonEVMReceiver. SYNTHETIC values, live layout."""
    RECEIVER = "HUfWeMBDAv2t2HiBZGYdbDkipZJLrwoba7hp2xSuFpiz"

    def test_the_solana_receiver_is_shown_whole(self):
        fx = [f for f in self._fixtures("lifi_bridges.json")
              if f["function"] == "swapAndStartBridgeTokensViaMayan"][0]
        sig, desc = defs.lifi_bridge(fx["signature"])
        data = defs.synthetic_calldata(sig, overrides={
            "destinationChainId": SOLANA_CHAIN_ID,
            "receiver": NON_EVM_ADDRESS,
            "nonEVMReceiver": b58decode32(self.RECEIVER)})
        result, pages = self.replay("lifi-mayan-to-solana", fx["chain"],
                                    fx["to"], 0, data, sig, desc)
        self.assertTrue(result.HasField("signature_r"))
        shown = dict((b.split(":\n")[0], b.split(":\n", 1)[1])
                     for t, b in pages if t == "Signer field")
        self.assertEqual(shown["Bridge receiver if Solana"], self.RECEIVER)
        self.assertEqual(shown["Destination chain"],
                         "label set by signer\nSolana (1151111081099710)")
        self.assertIn(NON_EVM_ADDRESS, shown["Receiver"].lower())
        self.assertEqual(shown["Bridge receiver (raw)"],
                         "0x" + b58decode32(self.RECEIVER).hex())
