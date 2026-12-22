# This file is part of the KeepKey project.
#
# Copyright (C) 2026 KeepKey
#
# This library is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License version 3
# as published by the Free Software Foundation.

"""Offline Solana review and blockhash refresh through the real wire handlers.

Use synthetic bare messages and the existing public Relay certificate. Never
fetch a blockhash or submit the result. Feature discovery must happen before
Start because even a GetFeatures poll consumes the pending review.
"""

import json
import struct

from Crypto.Signature import eddsa

from keepkeylib import messages_pb2 as proto
from keepkeylib import messages_solana_pb2 as solana
from keepkeylib import types_pb2 as types
from keepkeylib.client import CallException
from keepkeylib.tools import b58encode
from test_msg_display_disclosure import ScreenRecorder
import test_msg_solana_schema_v2 as relay
from test_msg_near_swap import ORDERS, REFUSAL, script_type


GENESIS = b'\x33' * 32
INITIAL = b'\x44' * 32
REFRESHED = b'\x55' * 32
DESTINATION = b'\x22' * 32
VAULT = b'\x66' * 32


class TestSolanaTwoStep(relay.SchemaReview):

    def setUp(self):
        super().setUp()
        self.requires_firmware("7.17.0")
        self.requires_release_capability("solana-two-step-signing")
        self.client.apply_policy("AdvancedMode", False)
        self.signer = self._signer()
        # The AdvancedMode policy prompt belongs to fixture setup.
        self.client.reset_screenshots()

    def _transfer(self, blockhash, v0=False, amount=1000000001):
        # Three static accounts. Only the fee payer signs. The v0 form has
        # an empty lookup table list. No transaction-level signature slots.
        raw = (b'\x80' if v0 else b'') + bytes([1, 0, 1, 3])
        raw += self.signer + DESTINATION + bytes(32) + blockhash
        raw += bytes([1, 2, 2, 0, 1, 12]) + struct.pack('<IQ', 2, amount)
        if v0:
            raw += b'\x00'
        return solana.SolanaSignTx(address_n=relay.PATH, raw_tx=raw)

    def _deposit(self, blockhash):
        # The v0 native deposit layout has five static keys. The certificate
        # describes the amount, 32-byte order ID and instruction account 3.
        keys = self.signer + VAULT + relay.RELAY_PROGRAM + b'\x77' * 32 + bytes(32)
        data = relay.RELAY_DISC + struct.pack('<Q', 996374000) + b'\xab' * 32
        raw = bytes([0x80, 1, 0, 3, 5]) + keys + blockhash
        raw += bytes([1, 2, 5, 3, 0, 0, 1, 4, len(data)]) + data + b'\x00'
        return solana.SolanaSignTx(
            address_n=relay.PATH, raw_tx=raw, schema_payload=relay.RELAY_SCHEMA,
            schema_signature=relay.RELAY_SCHEMA_SIG, schema_signer_key_id=128,
            clearsign_certificate=relay.CERT_501)

    def _start(self, request):
        with ScreenRecorder(self.client) as review:
            response = self.client.call(solana.SolanaReviewStart(
                transaction=request, genesis_hash=GENESIS))
        self.assertIsInstance(response, solana.SolanaRefreshRequest)
        self.assertEqual(len(response.challenge), 32)
        self.assertNotEqual(response.challenge, bytes(32))
        self.assertTrue(review.screens)
        self.assertNotShown(review.screens, "Sign this Solana transaction?")
        return response.challenge, review.screens

    def _finish(self, challenge, request):
        return solana.SolanaReviewFinish(
            transaction=request, challenge=challenge, genesis_hash=GENESIS)

    def _approve(self, request, original):
        with ScreenRecorder(self.client) as final:
            response = self.client.call(request)
        self.assertEqual(len(final.screens), 1)
        self.assertShows(final.screens, "SOLANA", "Sign reviewed Solana transaction?")
        self.assertIsInstance(response, solana.SolanaSignedTx)
        self.assertEqual(len(response.signature), 64)
        verifier = eddsa.new(eddsa.import_public_key(self.signer), "rfc8032")
        verifier.verify(request.transaction.raw_tx, response.signature)
        with self.assertRaises(ValueError):
            verifier.verify(original.raw_tx, response.signature)

    def _refused(self, request, code, prompts=0):
        with ScreenRecorder(self.client, answer=False) as review:
            with self.assertRaises(CallException) as error:
                self.client.call(request)
        self.assertEqual(error.exception.args[0], code)
        self.assertEqual(len(review.screens), prompts)

    def _send(self, v0):
        original = self._transfer(INITIAL, v0)
        challenge, shown = self._start(original)
        self.assertEqual(len(shown), 2)
        self.assertEqual(self.assertShows(
            shown, "INSTR 1/1", "Transfer from\n" + b58encode(self.signer)), 0)
        self.assertEqual(self.assertShows(
            shown, "INSTR 1/1", "Send 1.000000001 SOL to %s?" %
            b58encode(DESTINATION)), 1)
        finish = self._finish(challenge, self._transfer(REFRESHED, v0))
        self._approve(finish, original)
        self._refused(finish, types.Failure_UnexpectedMessage)

    def test_legacy_transfer(self):
        self._send(False)

    def test_v0_transfer(self):
        self._send(True)

    def test_certified_relay_deposit(self):
        original = self._deposit(INITIAL)
        challenge, shown = self._start(original)
        self._assertCertifiedDeposit(shown)
        self._approve(self._finish(challenge, self._deposit(REFRESHED)), original)

    def _assertCertifiedDeposit(self, shown):
        self.assertShows(shown, "LIMITS", "Network fee up to 0.000005000 SOL")
        self.assertShows(shown, "AMOUNT", "0.996374000 SOL")
        self.assertShows(shown, "VAULT", b58encode(VAULT))
        self.assertEqual(self.assertShows(
            shown, "KEEPKEY CLEARSIGN",
            "Described by KeepKey Vault A9531B9D\ncertified by KeepKey"),
            len(shown) - 1)

    def test_unchanged_blockhash_consumes_review(self):
        original = self._transfer(INITIAL)
        challenge, _ = self._start(original)
        self._refused(self._finish(challenge, original), types.Failure_SyntaxError)
        self._refused(self._finish(challenge, self._transfer(REFRESHED)),
                      types.Failure_UnexpectedMessage)

    def test_changed_amount_consumes_review(self):
        challenge, _ = self._start(self._transfer(INITIAL))
        changed = self._transfer(REFRESHED, amount=1000000002)
        self._refused(self._finish(challenge, changed), types.Failure_SyntaxError)
        self._refused(self._finish(challenge, self._transfer(REFRESHED)),
                      types.Failure_UnexpectedMessage)

    def test_feature_poll_cancels_review(self):
        challenge, _ = self._start(self._transfer(INITIAL))
        self.assertIsInstance(self.client.call(proto.GetFeatures()), proto.Features)
        self._refused(self._finish(challenge, self._transfer(REFRESHED)),
                      types.Failure_UnexpectedMessage)

    def test_decline_then_review_again(self):
        original = self._transfer(INITIAL)
        self._refused(solana.SolanaReviewStart(
            transaction=original, genesis_hash=GENESIS),
            types.Failure_ActionCancelled, prompts=1)
        challenge, screens = self._start(original)
        finish = self._finish(challenge, self._transfer(REFRESHED))
        self._refused(finish, types.Failure_ActionCancelled, prompts=1)
        self._refused(finish, types.Failure_UnexpectedMessage)
        fresh, retry = self._start(original)
        self.assertNotEqual(fresh, challenge)
        self.assertEqual(screens, retry)
        self._approve(self._finish(fresh, self._transfer(REFRESHED)), original)

    def _near_order(self, name):
        order = ORDERS[name]
        p, r = order['payout'], order['refund']
        proof = json.dumps(order['terms'], separators=(',', ':'), sort_keys=True).encode()
        self.client.near_swap_order(proof, bytes.fromhex(order['signature']),
                                    p, script_type(p), r, script_type(r))

    def test_near_sol_order_refuses_certified_review(self):
        # A Solana 1Click order is paid by a plain transfer to its deposit, so
        # a certified review while one is loaded is refused, and says why.
        # Another chain's order leaves the review alone. Discover features
        # first: a GetFeatures poll also clears a loaded order.
        self.requires_release_capability("near-swap-matched")
        self._near_order('sol-zec')
        with ScreenRecorder(self.client) as review:
            with self.assertRaises(CallException) as error:
                self.client.call(solana.SolanaReviewStart(
                    transaction=self._deposit(INITIAL), genesis_hash=GENESIS))
        self.assertEqual(error.exception.args[:2], REFUSAL)
        self.assertTrue(any(
            relay.find_line(screen, "NEAR 1CLICK REFUSED", relay.TITLE_FONT)
            is not None for screen in review.screens))
        self._near_order('eth-zec')
        original = self._deposit(INITIAL)
        challenge, shown = self._start(original)
        self._assertCertifiedDeposit(shown)
        self._approve(self._finish(challenge, self._deposit(REFRESHED)), original)
