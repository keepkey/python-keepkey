# This file is part of the KeepKey project.
#
# Copyright (C) 2026 KeepKey
#
# This library is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# Test coverage for THORChain EVM depositWithExpiry() selector recognition.
# The legacy deposit() selector (0x1fece7b4) was already handled; firmware
# 7.14.2 adds recognition of the modern depositWithExpiry() selector (0x44bc937b).

import unittest
import common
import binascii

import keepkeylib.messages_pb2 as proto
from keepkeylib.tools import parse_path


THOR_ROUTER = "d37bbe5744d730a1d98d8dc97c42f0ca46ad7146"  # ETH THORChain router
THOR_ROUTER_AVAX = "00dc6100103bc402d490aee3f9a5560cbd91f1d4"  # Avalanche C-Chain router
ETH_NATIVE  = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"  # sentinel for native ETH


def _build_deposit_calldata(memo):
    """Build deposit(address,address,uint256,string) calldata (legacy selector)."""
    selector    = bytes.fromhex("1fece7b4")
    vault       = bytes(12) + bytes.fromhex(THOR_ROUTER)
    asset       = bytes(32)  # address(0): the only native-ETH form the routers accept
    amount      = (500000000000000000).to_bytes(32, "big")     # 0.5 ETH
    memo_offset = (4 * 32).to_bytes(32, "big")                 # offset = 128
    memo_bytes  = memo.encode("ascii")
    memo_len    = len(memo_bytes).to_bytes(32, "big")
    pad         = ((len(memo_bytes) + 31) // 32) * 32
    memo_data   = memo_bytes + bytes(pad - len(memo_bytes))
    return selector + vault + asset + amount + memo_offset + memo_len + memo_data


def _build_deposit_with_expiry_calldata(memo, expiry=9999999999):
    """Build depositWithExpiry(address,address,uint256,string,uint256) calldata."""
    selector    = bytes.fromhex("44bc937b")
    vault       = bytes(12) + bytes.fromhex(THOR_ROUTER)
    asset       = bytes(32)  # address(0): the only native-ETH form the routers accept
    amount      = (500000000000000000).to_bytes(32, "big")     # 0.5 ETH
    memo_offset = (5 * 32).to_bytes(32, "big")                 # offset = 160 (after expiry)
    expiry_b    = expiry.to_bytes(32, "big")
    memo_bytes  = memo.encode("ascii")
    memo_len    = len(memo_bytes).to_bytes(32, "big")
    pad         = ((len(memo_bytes) + 31) // 32) * 32
    memo_data   = memo_bytes + bytes(pad - len(memo_bytes))
    return selector + vault + asset + amount + memo_offset + expiry_b + memo_len + memo_data


class TestMsgEthereumThorchainDeposit(common.KeepKeyTest):

    def test_deposit_legacy_selector(self):
        """Existing deposit() selector (0x1fece7b4) is recognized without AdvancedMode."""
        self.requires_fullFeature()
        self.requires_firmware("7.5.0")
        self.requires_release_capability('thor-deposit-review')
        self.setup_mnemonic_allallall()

        memo = "=:ETH.ETH:0xabcdef1234567890abcdef1234567890abcdef12:0:t:0"
        data = _build_deposit_calldata(memo)

        sig_v, sig_r, sig_s = self.client.ethereum_sign_tx(
            n=parse_path("m/44'/60'/0'/0/0"),
            nonce=1,
            gas_price=50000000000,
            gas_limit=300000,
            to=binascii.unhexlify(THOR_ROUTER),
            value=500000000000000000,
            chain_id=1,
            data=data,
        )
        self.assertIn(sig_v, [37, 38])  # EIP-155 with chain_id=1: v = 35 + chain_id*2 + recovery
        self.assertEqual(len(sig_r), 32)
        self.assertEqual(len(sig_s), 32)

    def test_deposit_with_expiry_selector(self):
        """Modern depositWithExpiry() selector (0x44bc937b) is recognized without AdvancedMode.

        Before 7.14.2 the firmware only matched the legacy 0x1fece7b4 selector.
        All modern THORChain routers use depositWithExpiry. Without this fix the
        device would fall through to the blind-sign gate and refuse to sign (or
        require AdvancedMode), breaking every EVM->THORChain swap.
        """
        self.requires_fullFeature()
        self.requires_firmware("7.14.2")
        self.requires_release_capability('thor-deposit-review')
        self.setup_mnemonic_allallall()

        memo = "=:ETH.ETH:0xabcdef1234567890abcdef1234567890abcdef12:0:t:0"
        data = _build_deposit_with_expiry_calldata(memo)

        # AdvancedMode is intentionally OFF — THORChain txs must sign without it.
        sig_v, sig_r, sig_s = self.client.ethereum_sign_tx(
            n=parse_path("m/44'/60'/0'/0/0"),
            nonce=2,
            gas_price=50000000000,
            gas_limit=300000,
            to=binascii.unhexlify(THOR_ROUTER),
            value=500000000000000000,
            chain_id=1,
            data=data,
        )
        self.assertIn(sig_v, [37, 38])  # EIP-155 with chain_id=1: v = 35 + chain_id*2 + recovery
        self.assertEqual(len(sig_r), 32)
        self.assertEqual(len(sig_s), 32)

    def test_deposit_with_expiry_non_thor_address_blind_sign_blocked(self):
        """depositWithExpiry to a non-THORChain address must not be auto-approved.

        The firmware only clears the blind-sign gate when msg->has_to && the
        deposit selector matches. Sending to an arbitrary address must still
        require AdvancedMode so unrelated contracts can't exploit the selector.
        """
        self.requires_fullFeature()
        self.requires_firmware("7.14.2")
        self.requires_release_capability('thor-deposit-review')
        self.setup_mnemonic_allallall()

        memo = "malicious memo"
        data = _build_deposit_with_expiry_calldata(memo)

        from keepkeylib.client import CallException
        import keepkeylib.types_pb2 as types

        # No AdvancedMode, random contract address — should be rejected
        with self.declining_unverified(), self.assertRaises(CallException):
            self.client.ethereum_sign_tx(
                n=parse_path("m/44'/60'/0'/0/0"),
                nonce=3,
                gas_price=50000000000,
                gas_limit=300000,
                to=binascii.unhexlify("1234567890123456789012345678901234567890"),
                value=0,
                chain_id=1,
                data=data,
            )

    def test_deposit_with_expiry_avalanche_router(self):
        """A THORChain deposit on Avalanche clear-signs — the router pin is
        (chain_id, address), not Ethereum-mainnet-only.

        Before the per-chain pin, thor_isThorchainTx only ever matched the
        mainnet router, so an AVAX->ETH swap fell into the AdvancedMode
        blind-sign gate and the device returned a bare ActionCancelled. The
        signature is ECDSA-recovered against the host-built EIP-155 pre-image,
        so a wrong digest, chain id, or key fails — not just a shape check.
        The native amount screen shows msg.value with the CHAIN's ticker
        (AVAX), never the mainnet pseudo-token's ETH label.
        """
        self.requires_fullFeature()
        self.requires_firmware("7.15.0")
        self.requires_release_capability('thor-deposit-review')
        self.setup_mnemonic_allallall()

        from keepkeylib.signed_metadata import eth_sighash_legacy, keccak256

        memo = "=:ETH.ETH:0xabcdef1234567890abcdef1234567890abcdef12:0:t:0"
        data = _build_deposit_with_expiry_calldata(memo)

        n = parse_path("m/44'/60'/0'/0/0")
        nonce, gas_price, gas_limit = 4, 50000000000, 300000
        to = binascii.unhexlify(THOR_ROUTER_AVAX)
        value = 500000000000000000  # 0.5 AVAX (native = msg.value)
        chain_id = 43114

        # AdvancedMode intentionally OFF — the deposit must clear-sign.
        sig_v, sig_r, sig_s = self.client.ethereum_sign_tx(
            n=n, nonce=nonce, gas_price=gas_price, gas_limit=gas_limit,
            to=to, value=value, chain_id=chain_id, data=data,
        )
        self.assertIn(sig_v, [2 * chain_id + 35, 2 * chain_id + 36])
        digest = eth_sighash_legacy(nonce, gas_price, gas_limit, to, value,
                                    data, chain_id)
        from ecdsa import VerifyingKey, SECP256k1, util
        rec = sig_v - (35 + 2 * chain_id)
        keys = VerifyingKey.from_public_key_recovery_with_digest(
            sig_r + sig_s, digest, SECP256k1, hashfunc=None,
            sigdecode=util.sigdecode_string,
        )
        signer = keccak256(keys[rec].to_string())[-20:]
        self.assertEqual(signer, self.client.ethereum_get_address(n))

    def test_deposit_unpinned_chain_blind_sign_blocked(self):
        """A deposit-shaped tx on a chain with NO pinned router must fall to
        the blind-sign gate — a router address borrowed onto an unpinned chain
        (where it may hold attacker code) cannot inherit the deposit UX."""
        self.requires_fullFeature()
        self.requires_firmware("7.15.0")
        self.requires_release_capability('thor-deposit-review')
        self.setup_mnemonic_allallall()

        from keepkeylib.client import CallException

        memo = "=:ETH.ETH:0xabcdef1234567890abcdef1234567890abcdef12:0:t:0"
        data = _build_deposit_with_expiry_calldata(memo)

        with self.declining_unverified(), self.assertRaises(CallException):
            self.client.ethereum_sign_tx(
                n=parse_path("m/44'/60'/0'/0/0"),
                nonce=5,
                gas_price=50000000000,
                gas_limit=300000,
                to=binascii.unhexlify(THOR_ROUTER),  # real mainnet router addr
                value=0,
                chain_id=56,  # BSC: no pinned router
                data=data,
            )


    # (router, chain_id) pins added with the BSC, Base and Arbitrum routers.
    NEW_ROUTER_PINS = [
        ("b30ec53f98ff5947ede720d32ac2da7e52a5f56b", 56),     # THORChain BSC
        ("00dc6100103bc402d490aee3f9a5560cbd91f1d4", 8453),   # THORChain Base
        ("700e97ef07219440487840dc472e7120a7ff11f4", 42161),  # Maya Arbitrum
    ]

    def test_deposit_new_routers_native_and_token(self):
        """Native and token deposits clear-sign on the BSC and Base THORChain
        routers and Maya's Arbitrum router, each on its own chain. Each
        signature is recovered against the EIP-155 pre-image."""
        self.requires_fullFeature()
        self.requires_firmware("7.15.0")
        self.requires_release_capability('thor-deposit-review')
        self.setup_mnemonic_allallall()

        from keepkeylib.signed_metadata import eth_sighash_legacy, keccak256
        from ecdsa import VerifyingKey, SECP256k1, util

        memo = "=:ETH.ETH:0xabcdef1234567890abcdef1234567890abcdef12:0:t:0"
        native = _build_deposit_with_expiry_calldata(memo)
        token = bytearray(native)
        token[4 + 32 + 12:4 + 64] = b"\x11" * 20  # asset = an ERC-20
        token = bytes(token)

        n = parse_path("m/44'/60'/0'/0/0")
        me = self.client.ethereum_get_address(n)
        nonce, gas_price, gas_limit = 6, 50000000000, 300000
        for router, chain_id in self.NEW_ROUTER_PINS:
            to = binascii.unhexlify(router)
            for data, value in ((native, 500000000000000000), (token, 0)):
                sig_v, sig_r, sig_s = self.client.ethereum_sign_tx(
                    n=n, nonce=nonce, gas_price=gas_price,
                    gas_limit=gas_limit, to=to, value=value,
                    chain_id=chain_id, data=data,
                )
                self.assertIn(sig_v, [2 * chain_id + 35, 2 * chain_id + 36])
                digest = eth_sighash_legacy(nonce, gas_price, gas_limit, to,
                                            value, data, chain_id)
                keys = VerifyingKey.from_public_key_recovery_with_digest(
                    sig_r + sig_s, digest, SECP256k1, hashfunc=None,
                    sigdecode=util.sigdecode_string,
                )
                rec = sig_v - (35 + 2 * chain_id)
                self.assertEqual(keccak256(keys[rec].to_string())[-20:], me)

    def test_deposit_new_routers_wrong_chain_blocked(self):
        """Each new router is pinned to its own chain only: the same address
        on another chain falls to the blind-sign gate."""
        self.requires_fullFeature()
        self.requires_firmware("7.15.0")
        self.requires_release_capability('thor-deposit-review')
        self.setup_mnemonic_allallall()

        from keepkeylib.client import CallException

        memo = "=:ETH.ETH:0xabcdef1234567890abcdef1234567890abcdef12:0:t:0"
        data = _build_deposit_with_expiry_calldata(memo)
        bsc, base, arb = (r for r, _ in self.NEW_ROUTER_PINS)
        for router, chain_id in ((bsc, 1), (bsc, 8453), (base, 1), (base, 56),
                                 (base, 42161), (arb, 1), (arb, 8453)):
            with self.declining_unverified(), self.assertRaises(
                    CallException,
                    msg="router %s chain %d" % (router, chain_id)):
                self.client.ethereum_sign_tx(
                    n=parse_path("m/44'/60'/0'/0/0"),
                    nonce=7,
                    gas_price=50000000000,
                    gas_limit=300000,
                    to=binascii.unhexlify(router),
                    value=500000000000000000,
                    chain_id=chain_id,
                    data=data,
                )

    def test_base_real_deposits_without_advanced_mode(self):
        """Replay the two Base swaps with their exact calldata and recover
        the emulator's signer; no AdvancedMode or metadata is supplied."""
        self.requires_fullFeature()
        self.requires_firmware("7.15.0")
        self.requires_release_capability('thor-deposit-review')
        self.setup_mnemonic_allallall()

        import json
        from pathlib import Path
        from keepkeylib.signed_metadata import eth_sighash_legacy, keccak256
        from keepkeylib.client import CallException
        from ecdsa import VerifyingKey, SECP256k1, util

        self.client.init_device()
        advanced = [p for p in self.client.features.policies
                    if p.policy_name == "AdvancedMode"]
        self.assertTrue(advanced, "AdvancedMode policy must be reported")
        self.assertFalse(advanced[0].enabled)
        vectors = json.loads((Path(__file__).parent / "fixtures" /
                              "base-thorchain-real-deposits.json").read_text())
        n = parse_path("m/44'/60'/0'/0/0")
        me = self.client.ethereum_get_address(n)
        for tx in vectors:
            with self.subTest(txid=tx["txid"]):
                data = bytes.fromhex(tx["data"][2:])
                to = bytes.fromhex(tx["to"][2:])
                sig_v, sig_r, sig_s = self.client.ethereum_sign_tx(
                    n=n, nonce=tx["nonce"], gas_price=tx["gas_price"],
                    gas_limit=tx["gas_limit"], to=to, value=tx["value"],
                    chain_id=tx["chain_id"], data=data,
                )
                self.assertIn(sig_v, [16941, 16942])
                digest = eth_sighash_legacy(
                    tx["nonce"], tx["gas_price"], tx["gas_limit"], to,
                    tx["value"], data, tx["chain_id"])
                keys = VerifyingKey.from_public_key_recovery_with_digest(
                    sig_r + sig_s, digest, SECP256k1, hashfunc=None,
                    sigdecode=util.sigdecode_string)
                self.assertEqual(keccak256(keys[sig_v - 16941].to_string())[-20:], me)
                # Avalanche shares the router identity; it is a valid pin.
                for dest, chain in ((b"\x11" * 20, 8453), (to, 1), (to, 56),
                                    (to, 42161)):
                    with self.declining_unverified(), self.assertRaises(CallException):
                        self.client.ethereum_sign_tx(
                            n=n, nonce=tx["nonce"], gas_price=tx["gas_price"],
                            gas_limit=tx["gas_limit"], to=dest, value=tx["value"],
                            chain_id=chain, data=data,
                        )

if __name__ == "__main__":
    unittest.main()
