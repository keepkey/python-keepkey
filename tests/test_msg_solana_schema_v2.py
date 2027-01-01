# This file is part of the KeepKey project.
#
# Copyright (C) 2026 KeepKey
#
# This library is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License version 3
# as published by the Free Software Foundation.

"""KKSOLSC1 schema v2 reviews, asserted by what the screen says.

Certified tier: the public Vault 501-scope certificate and its delegate's real
signature over the version 1 relayDepositNative schema (the fixture of
test_relay_certified_v0_no_lookup_proof_reaches_signer_check), applied to
messages built around this device's own key so the whole review runs; and the
delegate's signatures, from the deployed ClearSign Worker, over the SoltoshiDICE
join's version 2 schema and the SDICE token definition, applied to the real
join re-keyed to this device. A changed schema or schema signature, a
signature one byte short, a missing one, or the same delegate's certificate
for another scope, is refused before the first screen.

The certificate chains to the ALPHA ClearSign root (02de9231...dae7).
Production gets its own root key after the 7.15 re-release, not before, so
this certified tier is alpha-only. Every 7.16+ build embeds the root, so a
build that refuses the certificate FAILS this tier; it never skips.

Runtime tier: the CI signer, loaded into slots 2 and 3, signs the schema and
the token definitions.

ClearsignAttestor: the extra screen a version 2 TOKEN_AMOUNT costs the
operator before anything is attested.

Screens are read through oled_text: DebugLink returns pixels, not text, so the
expected text is rendered with the firmware's glyphs and found in the frame.
"""

import hashlib
import struct
import unittest

import common
import solana_schema_v4 as schema_v4
from Crypto.Signature import eddsa
from ecdsa import SECP256k1, SigningKey, VerifyingKey
from ecdsa.util import sigdecode_string, sigencode_string
from keepkeylib import messages_pb2 as proto
from keepkeylib import messages_solana_pb2 as solana
from keepkeylib import types_pb2 as proto_types
from keepkeylib.client import CallException
from keepkeylib import signed_metadata
from keepkeylib.tools import b58decode, b58encode, parse_path
from oled_text import TITLE_FONT, find_line, find_text, shows
from test_msg_display_disclosure import ScreenRecorder

PATH = parse_path("m/44'/501'/0'/0'")
ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

RELAY_PROGRAM = bytes.fromhex(
    "792689378ecd51d80406eb0caa3b62795beb10b6c5dc96bc2e0df03cbfee1abf")
RELAY_DISC = bytes.fromhex("0d9e0ddf5fd51c06")
RELAY_SCHEMA = bytes.fromhex(
    "4b4b534f4c53433101792689378ecd51d80406eb0caa3b62795beb10b6c5dc96"
    "bc2e0df03cbfee1abf080d9e0ddf5fd51c060c52656c6179204272696467650d"
    "6465706f7369744e6174697665020506416d6f756e7404054f72646572010305"
    "5661756c74")
RELAY_SCHEMA_SIG = bytes.fromhex(
    "801b309d284ae89287a21a6acbd5c63f999515f3ff6bf71d72a256485321b892"
    "7b7ebc3a26ace3df5551b85a68df8e9f1ef8eac220d85f4bfaa33d43b5349061")
CERT_501 = bytes.fromhex(
    "0101000001f56c68c8804b6565704b6579205661756c74000000000000000000"
    "000000000000000000000342f5f9704494b3f9bd72295eecaf29d783d23ea02"
    "b2dc9f48abcd2e46d4850cfa2753fac6068a45747a32a4a39f249af72b55370f"
    "3491913b7fb9a80207d619b3b4fca6750fc1fdc790da5562b42a351e12cde3c"
    "0f084056a24ca8d1bf2c36b5")
# The public alpha EVM-scope certificate: scope 1, alias "KeepKey Alpha 716",
# the same alpha root and the same delegate (0342f5f9...) as CERT_501. Fetched
# once on 2026-09-19 from the deployed ClearSign Worker, POST
# https://keepkey-clearsign.bithighlander.workers.dev/v1/evm/schema with the
# chainId 1 Relay bridgeDeposit shape (contract 0x4cd00e38...bc31, selector
# 0x49290c1c, calldataLength 68; keepkey-sdk tests/evm-clearsign/
# certified-relay-bridge-deposit.js): bytes [1:140] of its signedPayload.
CERT_SCOPE1 = bytes.fromhex(
    "0101000000016abc51004b6565704b657920416c706861203731360000000000"
    "000000000000000000000342f5f9704494b3f9bd72295eecaf29d783d23ea02b"
    "2dc9f48abcd2e46d4850cf1b0971669d2c9156e7bd1150a507640bf44b3ac888"
    "8d738543ce75deb21b4ecf12d5e07ce547c3854b134bad14ad32a990531c9b93"
    "2862a78b32b20f1a9b9d54")
SYSTEM = b"\0" * 32
COMPUTE_BUDGET = bytes.fromhex(
    "0306466fe5211732ffecadba72c39be7bc8ce5bbc5f7126b2c439b3a40000000")
DESTINATION = b"\x22" * 32

# SoltoshiDICE "Blackjack join", the real message and its version 2 schema
# (keepkey-firmware unittests/firmware/solana.cpp kSoltoshiJoinMessageHex and
# kSoltoshiJoinSchemaHex). Instructions: SetComputeUnitLimit, a System
# Transfer to the session key, the 82-byte join. Its three TOKEN_AMOUNTs read
# their mint from join account 3, message key 8: the SDICE mint.
SOLTOSHI_JOIN = bytes.fromhex(
    "0100060dec3979a4dc6b401bd045171a189f26856fab9eab75560214f972b2ed"
    "c164300f209892e406a5c1bf530d7721f4634090040c3fbe35df3834a2e80d97"
    "bee0620e635230d0ec6d2689ed9f0bf1da57e147ac13babc4430c5af1ade2e40"
    "c9cf3ee577e4b4511f351e94a764bde876019ec3523510049d3b50b3a8c70fd3"
    "8b6007f9847d3c28e2cbbff9e7c4f7cb6d6d71e5bc16d50aa6ed4ffe3aeae6a0"
    "d6c6eaa4a11b0a513ec5310074c9de56117aad169ab339ec9a544b3c4cf33a74"
    "d0cc37c6fc4da258d76a62aa6a0c641d34cefc33c97f0b9424c1678e26ee25b4"
    "c49b7bda00000000000000000000000000000000000000000000000000000000"
    "0000000038278241da03c70dd0fc885f7ad2123bad32b33a5402340739af8ae5"
    "d84cacef8b673cda2e293e0220ab3e01d2b58ed055c9c1b2762dd515612b10ca"
    "cd6e34360306466fe5211732ffecadba72c39be7bc8ce5bbc5f7126b2c439b3a"
    "40000000b0e08af4a4fcfad13ef8fcfd9dc70975eb6fc2e04a7c76611540a51c"
    "d5db9ed006ddf6e1ee758fde18425dbce46ccddab61afc4d83b90d27febdf928"
    "d8a18bfcf9adfb23cba734d5c630dc94ffe9bc6964e347bd3af8c3afb795b849"
    "cab5d927030a000502400d0300070200050c0200000080841e00000000000b09"
    "0002040803010c060952515600000000000000d4030000000000000100ca9a3b"
    "00000000a11b0a513ec5310074c9de56117aad169ab339ec9a544b3c4cf33a74"
    "d0cc37c6100e00000000000000ca9a3b0000000000ca9a3b00000000")
SOLTOSHI_SCHEMA = bytes.fromhex(
    "4b4b534f4c53433102b0e08af4a4fcfad13ef8fcfd9dc70975eb6fc2e04a7c7661"
    "1540a51cd5db9ed001510c536f6c746f736869444943450e426c61636b6a61636b"
    "206a6f696e080105526f756e6401085265766973696f6e02045365617406064275"
    "792d696e03030b53657373696f6e206b6579070a4578706972657320696e060941"
    "6c6c6f77616e63650306094d61782077616765720300")
SDICE_MINT = "4nCmpwne7hCoWTSpAd54uENmCgHJrHTyn4DMPCEMpump"
TOKEN_AMOUNT_LABELS = ("BUY-IN", "ALLOWANCE", "MAX WAGER")

# The deployed ClearSign Worker's certify response for that join (Worker
# source ee1488807): the Vault delegate's signature over SOLTOSHI_SCHEMA, and its
# KeepKeySolanaTokenDef/2 signature over the SDICE mint, Token-2022, 6 and
# "SDICE". Neither covers a transaction, so both apply to the join re-keyed
# to this device. The delegate is certified by CERT_501.
SOLTOSHI_SCHEMA_SIG = bytes.fromhex(
    "7302c703ce5fee498427bf87801384c21660f4d3451aef18549f2a31d8cd2561"
    "1d99c94afcaeafcbd6a8d04c3c1b49232a77a2b949451ba84ff217c590c14700")
SDICE_DEFINITION_SIG = bytes.fromhex(
    "36ed412ef38eb9ade9a7ac3e5b60841f9d032ea870c7886b87155c202f2ecfa1"
    "1fc87848280fea855881f9e34127fbd2dfb91c4ed556dbd54cd1fb18e279d41a")
# The join's decoded values (Vault __tests__/fixtures/solana/
# soltoshidice-blackjack-join.json).
SESSION_KEY = "BqtZ8PRQywD9Z5xXeB5112wtPG3xtj7TqF56hroicGjX"
# Every fractional place is shown (the definition says 6 decimals): trimming
# trailing zeros would hide the scale of the amount.
SDICE_TRUSTED = "1000 SDICE\n" + SDICE_MINT
SDICE_UNTRUSTED = "1000000000 base units of mint\n" + SDICE_MINT
# 1,000,000 micro-lamports x the join's 200,000-unit limit = 200,000 lamports.
JOIN_PRICE = 1000000
JOIN_MAX_FEE = "Max priority fee\n0.000200000 SOL"
# The firmware's refusals of a certified proof (fsm_msg_solana.h).
INCOMPLETE_PROOF = "Incomplete certified Solana ClearSign proof"
INVALID_CERTIFICATE = "Invalid certified Solana certificate"
SCHEMA_MISMATCH = "Certified Solana schema does not match transaction"
INVALID_LUT_PROOF = "Invalid certified Solana LUT proof"


def sign(preimage):
    """The CI signer (slot 3's key) over sha256(preimage)."""
    key = SigningKey.from_string(signed_metadata.TEST_PRIVATE_KEY,
                                 curve=SECP256k1)
    return key.sign_digest_deterministic(hashlib.sha256(preimage).digest(),
                                         hashfunc=hashlib.sha256,
                                         sigencode=sigencode_string)


def price(micro_lamports):
    return (4, [], bytes([3]) + struct.pack("<Q", micro_lamports))


def limit(units):
    return (4, [], bytes([2]) + struct.pack("<I", units))


RELAY_IX = (5, [0, 1, 1, 1],
            RELAY_DISC + struct.pack("<Q", 996374000) + b"\xAB" * 32)
TRANSFER_IX = (3, [0, 2], struct.pack("<I", 2) + struct.pack("<Q", 2000000))


def relay_message(signer, ixs):
    """Legacy message. Keys: signer, vault, transfer destination, System,
    ComputeBudget, Relay; the last three are readonly programs."""
    keys = [signer, b"\x66" * 32, DESTINATION, SYSTEM, COMPUTE_BUDGET,
            RELAY_PROGRAM]
    out = bytearray([1, 0, 3, len(keys)]) + b"".join(keys) + b"\xBB" * 32
    out.append(len(ixs))
    for program, accounts, data in ixs:
        out += bytes([program, len(accounts)]) + bytes(accounts)
        out += bytes([len(data)]) + data
    return bytes(out)


def soltoshi_join(signer, priced=False):
    """The join with account 0, its fee payer and only signer, set to
    `signer`. `priced` adds a SetComputeUnitPrice of JOIN_PRICE after the
    SetComputeUnitLimit; the real join sets none."""
    msg = bytearray(SOLTOSHI_JOIN)
    msg[4:36] = signer
    if priced:
        count_at = 4 + 32 * msg[3] + 32
        msg[count_at] += 1
        after_limit = count_at + 1 + 3 + 5  # program 10, no accounts, 5 bytes
        msg[after_limit:after_limit] = (bytes([10, 0, 9, 3]) +
                                        struct.pack("<Q", JOIN_PRICE))
    return bytes(msg)


def instruction_accounts(message):
    """Offset of each instruction's account-index list in a legacy message
    (every count here fits one compact-u16 byte)."""
    pos = 4 + 32 * message[3] + 32
    count, pos = message[pos], pos + 1
    offsets = []
    for _ in range(count):
        accounts = message[pos + 1]
        offsets.append(pos + 2)
        pos += 2 + accounts
        pos += 1 + message[pos]
    return offsets


def with_lookup(message, uses):
    """The legacy `message` as v0 with one lookup table that loads one
    writable key, which each (instruction, account slot) in `uses` names."""
    msg = bytearray(message)
    offsets = instruction_accounts(message)
    for ix, slot in uses:
        msg[offsets[ix] + slot] = message[3]  # the first loaded key
    return b"\x80" + bytes(msg) + b"\x01" + b"\x55" * 32 + b"\x01\x00\x00"


def sdice_definition(signature=SDICE_DEFINITION_SIG):
    return solana.SolanaTokenInfo(
        mint=b58decode(SDICE_MINT, 32), symbol="SDICE", decimals=6,
        signature=signature, signer_key_id=128)


def schema_v2(args):
    """A version 2 KKSOLSC1 payload for the Relay program, no accounts."""
    out = bytearray(b"KKSOLSC1\x02") + RELAY_PROGRAM + b"\x01\x0d"
    for text in (b"Attest Probe", b"join"):
        out += bytes([len(text)]) + text
    out.append(len(args))
    for arg_type, label, mint_account in args:
        out += bytes([arg_type, len(label)]) + label
        if mint_account is not None:
            out.append(mint_account)
    out.append(0)
    return bytes(out)


class SchemaReview(common.KeepKeyTest):

    def setUp(self):
        super(SchemaReview, self).setUp()
        self.requires_firmware("7.15.0")
        self.requires_fullFeature()
        self.setup_mnemonic_allallall()

    def _signer(self):
        address = self.client.call(solana.SolanaGetAddress(
            address_n=PATH, show_display=False)).address
        number = 0
        for char in address:
            number = number * 58 + ALPHABET.index(char)
        return number.to_bytes(32, "big")

    def _review(self, request, group):
        """Sign, returning (response, one settled frame per ButtonRequest)."""
        recorder = ScreenRecorder(self.client, answer=True,
                                  screenshot_group=group)
        with recorder:
            response = self.client.call(request)
        return response, recorder.screens

    def assertShows(self, screens, title, body):
        """Index of the first screen titled `title` (as the device uppercases
        it) whose body shows `body`."""
        for i, screen in enumerate(screens):
            if (find_line(screen, title, TITLE_FONT) is not None and
                    shows(screen, body)):
                return i
        self.fail("no screen titled %r shows %r" % (title, body))

    def assertNotShown(self, screens, body):
        self.assertIsNone(find_text(screens, body),
                          "unexpectedly shown: %r" % body)

    def assertRefused(self, request, message):
        """Refused with exactly `message`, before any screen, and no
        signature returned."""
        recorder = ScreenRecorder(self.client, answer=True)
        with recorder:
            try:
                response = self.client.call(request)
            except CallException as refused:
                failure = tuple(refused.args)
            else:
                self.fail("signed after %d screens, signature %s" % (
                    len(recorder.screens), bytes(response.signature).hex()))
        self.assertEqual(failure, (proto_types.Failure_SyntaxError, message))
        self.assertEqual(recorder.screens, [])



class TestSolanaSchemaCertified(SchemaReview):

    def setUp(self):
        super(TestSolanaSchemaCertified, self).setUp()
        # Certified schemas depend on the alpha root and remain 7.16-only.
        # Runtime schemas and attestor review are release 7.15 capabilities.
        self.requires_firmware("7.16.0")
        self.client.apply_policy("AdvancedMode", False)
        self._require_alpha_root()
        self.signer = self._signer()

    def _certified(self, raw):
        return solana.SolanaSignTx(
            address_n=PATH, raw_tx=raw, schema_payload=RELAY_SCHEMA,
            schema_signature=RELAY_SCHEMA_SIG, schema_signer_key_id=128,
            clearsign_certificate=CERT_501)

    def _require_alpha_root(self):
        """With the root, a proof for a message this device does not sign
        passes every certified check and fails at the signer check. setUp has
        already skipped firmware before 7.16.0 and the bitcoin-only variant;
        every build left embeds the root, so refusing the certificate is a
        failure. Skipping here once turned a build without the root into a
        green run. The certificate is issued by the alpha root, which stays
        alpha-only until production gets its own key after the 7.15
        re-release."""
        with self.assertRaises(CallException) as refused:
            self.client.call(self._certified(
                relay_message(b"\x11" * 32, [RELAY_IX])))
        if "Invalid certified Solana certificate" in str(refused.exception):
            self.fail("7.16+ firmware must embed the ClearSign root: this "
                      "build refused the alpha-root certificate CERT_501 "
                      "(%s)" % refused.exception)
        self.assertIn("Derived key is not a signer for this tx",
                      str(refused.exception))

    def test_certified_v1_schema_reviews_static_transfer_companion(self):
        self.requires_release_capability("solana-certified-review")
        send = "Also sends 0.002000000 SOL to\n%s" % b58encode(DESTINATION)
        base, base_screens = self._review(
            self._certified(relay_message(self.signer, [RELAY_IX])),
            "relay")
        self.assertEqual(len(base.signature), 64)
        self.assertNotShown(base_screens, send)
        # The runtime Identity screen ("... NOT verified by KeepKey.") is
        # never part of a certified review.
        self.assertFalse([s for s in base_screens
                          if find_line(s, "IDENTITY", TITLE_FONT)])

        response, screens = self._review(
            self._certified(relay_message(self.signer,
                                          [RELAY_IX, TRANSFER_IX])),
            "relay_transfer")
        self.assertEqual(len(response.signature), 64)
        # SRS-7.16 R-7.3: a companion transfer is a limit, in firmware words.
        self.assertShows(screens, "LIMITS",
                         "Also sends 0.002000000 SOL to\n%s" %
                         b58encode(DESTINATION))

    def test_certified_review_shows_priority_fee(self):
        """The network-fee bound is base fee (5,000 lamports per signature)
        plus the maximum priority fee: 1,000,000 micro-lamports x 200,000
        units = 200,000 lamports. The payer is named only when it is not
        this device's key (SRS-7.16 R-7.3)."""
        self.requires_release_capability("solana-certified-review")
        _, plain = self._review(
            self._certified(relay_message(self.signer,
                                          [limit(200000), RELAY_IX])),
            "relay_no_price")
        self.assertShows(plain, "LIMITS", "Network fee up to 0.000005000 SOL")

        response, priced = self._review(
            self._certified(relay_message(
                self.signer, [limit(200000), price(1000000), RELAY_IX])),
            "relay_price")
        self.assertEqual(len(response.signature), 64)
        self.assertShows(priced, "LIMITS", "Network fee up to 0.000205000 SOL")
        self.assertNotShown(priced, "paid by")

    def test_certified_duplicate_compute_budget_refused(self):
        for ixs in ([price(1), price(2), RELAY_IX],
                    [limit(1000), limit(2000), RELAY_IX]):
            with self.assertRaises(CallException) as refused:
                self.client.call(
                    self._certified(relay_message(self.signer, ixs)))
            # The parser refuses the message itself (7.15 rule), before any
            # certified check can run. The alpha line follows 7.16 here.
            self.assertIn("Malformed Solana transaction",
                          str(refused.exception))

    # The real SoltoshiDICE join, certified by the deployed ClearSign Worker.

    def _join_request(self, raw, token_info=()):
        return solana.SolanaSignTx(
            address_n=PATH, raw_tx=raw, schema_payload=SOLTOSHI_SCHEMA,
            schema_signature=SOLTOSHI_SCHEMA_SIG, schema_signer_key_id=128,
            clearsign_certificate=CERT_501, token_info=list(token_info))

    def _join_review(self, amount, priced=False):
        """Every screen of the join's certified review, in order, as (title,
        body). The real join sets no compute-unit price, so it has no Fee
        screens; its fee payer is the Transfer's funding account."""
        # SRS-7.16 R-7.4: summary, limits, (no side effects), details, who.
        # A v2 schema has no template or roles: the summary is the
        # instruction name and every value stays on a details screen.
        priority = (JOIN_PRICE * 200000 + 999999) // 1000000 if priced else 0
        fee = 5000 + priority
        screens = [
            ("SOLTOSHIDICE", "Blackjack join"),
            ("LIMITS", "Also sends 0.002000000 SOL to\n%s" % SESSION_KEY),
            ("LIMITS", "Network fee up to %d.%09d SOL" % (fee // 10**9,
                                                          fee % 10**9)),
            ("ROUND", "86"),
            ("REVISION", "980"),
            ("SEAT", "1"),
            ("BUY-IN", amount),
            ("SESSION KEY", SESSION_KEY),
            ("EXPIRES IN", "1 h"),
            ("ALLOWANCE", amount),
            ("MAX WAGER", amount),
            ("KEEPKEY CLEARSIGN",
             "Described by KeepKey Vault A9531B9D\ncertified by KeepKey"),
        ]
        return screens + [("SOLANA", "Sign this Solana transaction?")]

    def assertScreens(self, screens, expected):
        self.assertEqual(len(screens), len(expected))
        for i, (screen, (title, body)) in enumerate(zip(screens, expected)):
            self.assertIsNotNone(find_line(screen, title, TITLE_FONT),
                                 "screen %d is not titled %r" % (i, title))
            self.assertTrue(shows(screen, body),
                            "screen %d does not show %r" % (i, body))

    def assertSignedBy(self, response, message):
        """A 64-byte ed25519 signature by this device's key over `message`."""
        self.assertEqual(len(response.signature), 64)
        eddsa.new(eddsa.import_public_key(self.signer), "rfc8032").verify(
            message, bytes(response.signature))

    def test_certified_soltoshi_join_reviews_every_screen(self):
        """The Worker's schema and SDICE definition name every value of the
        join, AdvancedMode off. These frames are the report's evidence, so
        the setUp policy screen is dropped first."""
        self.requires_release_capability("solana-certified-review")
        raw = soltoshi_join(self.signer)
        self.client.reset_screenshots()
        response, screens = self._review(
            self._join_request(raw, [sdice_definition()]), None)
        self.assertScreens(screens, self._join_review(SDICE_TRUSTED))
        self.assertSignedBy(response, raw)

    def test_certified_soltoshi_join_priority_fee_names_fee_payer(self):
        """With a compute-unit price added, the network-fee bound includes
        the maximum priority fee; the payer is this key, so it is not named
        separately."""
        self.requires_release_capability("solana-certified-review")
        raw = soltoshi_join(self.signer, priced=True)
        response, screens = self._review(
            self._join_request(raw, [sdice_definition()]), "join_priced")
        self.assertScreens(screens,
                           self._join_review(SDICE_TRUSTED, priced=True))
        self.assertSignedBy(response, raw)

    def test_certified_soltoshi_join_untrusted_definition_shows_base_units(
            self):
        """No definition, or one with one byte of its signature changed: the
        three amounts are raw base units beside the mint, nothing else
        changes, and the join still signs."""
        self.requires_release_capability("solana-certified-review")
        raw = soltoshi_join(self.signer)
        response, missing = self._review(self._join_request(raw),
                                         "join_no_definition")
        self.assertScreens(missing, self._join_review(SDICE_UNTRUSTED))
        self.assertSignedBy(response, raw)

        signature = bytearray(SDICE_DEFINITION_SIG)
        signature[0] ^= 0x01
        response, flipped = self._review(
            self._join_request(raw, [sdice_definition(bytes(signature))]),
            "join_bad_definition")
        self.assertEqual(flipped, missing)
        self.assertSignedBy(response, raw)

    def test_certified_soltoshi_join_ignores_blind_sign_policy(self):
        """AdvancedMode on changes nothing: the same certified review, frame
        for frame, and never the Blind Sign screen."""
        self.requires_release_capability("solana-certified-review")
        raw = soltoshi_join(self.signer)
        request = self._join_request(raw, [sdice_definition()])
        _, off = self._review(request, "join_policy_off")
        self.client.apply_policy("AdvancedMode", True)
        response, on = self._review(request, "join_policy_on")
        self.assertEqual(on, off)
        self.assertScreens(on, self._join_review(SDICE_TRUSTED))
        self.assertFalse(any(find_line(screen, "BLIND SIGN", TITLE_FONT)
                             for screen in on))
        self.assertSignedBy(response, raw)

    # A proof that is not exactly what the delegate signed for Solana. The
    # join is the real one re-keyed to this device, with the SDICE
    # definition, so the proof is the only thing wrong. The delegate signs
    # sha256(schema), which carries no scope, so its schema signature
    # verifies under every certificate that names it; only the certificate's
    # scope binds it to Solana. The alpha root has publicly certified the
    # same delegate for scope 1 as well: CERT_SCOPE1.

    def test_certified_schema_signature_one_byte_changed_refused(self):
        signature = bytearray(SOLTOSHI_SCHEMA_SIG)
        signature[0] ^= 0x01
        request = self._join_request(soltoshi_join(self.signer),
                                     [sdice_definition()])
        request.schema_signature = bytes(signature)
        self.assertRefused(request, SCHEMA_MISMATCH)

    def test_certified_edited_schema_refused(self):
        """The instruction renamed under the delegate's original signature.
        The edit keeps the length, so the schema still parses and still
        applies to the join."""
        schema = SOLTOSHI_SCHEMA.replace(b"Blackjack join", b"Claim airdrop!")
        self.assertEqual(len(schema), len(SOLTOSHI_SCHEMA))
        self.assertNotEqual(schema, SOLTOSHI_SCHEMA)
        request = self._join_request(soltoshi_join(self.signer),
                                     [sdice_definition()])
        request.schema_payload = schema
        self.assertRefused(request, SCHEMA_MISMATCH)

    def test_certified_proof_without_schema_signature_refused(self):
        request = self._join_request(soltoshi_join(self.signer),
                                     [sdice_definition()])
        request.ClearField("schema_signature")
        self.assertRefused(request, INCOMPLETE_PROOF)

    def test_certified_wrong_scope_certificate_refused(self):
        """The delegate's real schema signature under its scope-1
        certificate, which only the scope check refuses."""
        self.assertEqual(CERT_SCOPE1[2:6], struct.pack(">I", 1))
        self.assertEqual(CERT_SCOPE1[42:75], CERT_501[42:75])
        request = self._join_request(soltoshi_join(self.signer),
                                     [sdice_definition()])
        request.clearsign_certificate = CERT_SCOPE1
        self.assertRefused(request, INVALID_CERTIFICATE)

    def test_certified_short_schema_signature_refused(self):
        """The delegate's signature without its last byte. That byte is 0x00,
        so the firmware's zeroed 64-byte field holds the real signature
        again; only the length check refuses it."""
        self.assertEqual(SOLTOSHI_SCHEMA_SIG[-1], 0)
        request = self._join_request(soltoshi_join(self.signer),
                                     [sdice_definition()])
        request.schema_signature = SOLTOSHI_SCHEMA_SIG[:63]
        self.assertRefused(request, SCHEMA_MISMATCH)

    # Lookup tables without a lookup proof (7.17): the join as a v0 message
    # whose lookup table supplies one account. The join is instruction 2,
    # its SDICE mint is account slot 3, and instruction 1 is the Transfer to
    # the session key.
    JOIN_IX, JOIN_MINT_SLOT, JOIN_HIDDEN_SLOT, TRANSFER_IX = 2, 3, 1, 1

    def test_certified_lookup_in_hidden_role_reviews_every_screen(self):
        """The lookup key fills an account the review never shows: the same
        certified review as the static join, AdvancedMode off, and the
        device signs the v0 message."""
        self.requires_firmware("7.17.0")
        self.requires_release_capability("solana-certified-review")
        raw = with_lookup(soltoshi_join(self.signer),
                          [(self.JOIN_IX, self.JOIN_HIDDEN_SLOT)])
        response, screens = self._review(
            self._join_request(raw, [sdice_definition()]), "join_lookup")
        self.assertScreens(screens, self._join_review(SDICE_TRUSTED))
        self.assertSignedBy(response, raw)

    def test_certified_lookup_supplying_a_shown_account_refused(self):
        """The SDICE mint every amount is shown in, taken from the lookup
        table: refused before any screen, never blind-signed."""
        self.requires_firmware("7.17.0")
        raw = with_lookup(soltoshi_join(self.signer),
                          [(self.JOIN_IX, self.JOIN_MINT_SLOT)])
        self.assertRefused(self._join_request(raw, [sdice_definition()]),
                           SCHEMA_MISMATCH)

    def test_certified_lookup_mixed_with_lookup_companion_refused(self):
        """A hidden lookup key in the join is fine, but the Transfer the
        review shows may not send to a lookup key."""
        self.requires_firmware("7.17.0")
        raw = with_lookup(soltoshi_join(self.signer),
                          [(self.JOIN_IX, self.JOIN_HIDDEN_SLOT),
                           (self.TRANSFER_IX, 1)])
        self.assertRefused(self._join_request(raw, [sdice_definition()]),
                           SCHEMA_MISMATCH)

    def test_certified_lookup_proof_when_sent_is_still_checked(self):
        """A lookup proof is optional, but one that is sent must verify: a
        bad one is refused, not ignored in favour of the proof-less rule,
        with or without a lookup table in the message."""
        self.requires_firmware("7.17.0")
        for raw in (with_lookup(soltoshi_join(self.signer),
                                [(self.JOIN_IX, self.JOIN_HIDDEN_SLOT)]),
                    soltoshi_join(self.signer)):
            request = self._join_request(raw, [sdice_definition()])
            request.lut_account.append(b"\x55" * 32)
            request.lut_signature = b"\x01" * 64
            request.lut_signer_key_id = 128
            self.assertRefused(request, INVALID_LUT_PROOF)


class TestSolanaSchemaRuntime(SchemaReview):

    def setUp(self):
        super(TestSolanaSchemaRuntime, self).setUp()
        self.requires_message("LoadClearsignSigner")
        self.requires_release_capability("solana-runtime-review")
        signed_metadata.assert_test_key_matches_slot3()
        self.client.apply_policy("AdvancedMode", True)
        self.signer = self._signer()

    def _load_signers(self):
        """Slots 2 and 3 hold the same CI key under different aliases."""
        for key_id, alias in ((3, "CI Test"), (2, "CI Two")):
            self.client.load_clearsign_signer(
                key_id=key_id,
                pubkey=signed_metadata.test_signer_compressed_pubkey(),
                alias=alias)

    def test_runtime_schema_refuses_transfer_companion(self):
        self._load_signers()
        request = solana.SolanaSignTx(
            address_n=PATH,
            raw_tx=relay_message(self.signer, [RELAY_IX, TRANSFER_IX]),
            schema_payload=RELAY_SCHEMA, schema_signature=sign(RELAY_SCHEMA),
            schema_signer_key_id=3)
        with self.assertRaises(CallException) as refused:
            self.client.call(request)
        self.assertIn("Invalid Solana instruction schema",
                      str(refused.exception))

        # Control: the same request without the Transfer is reviewed.
        request.raw_tx = relay_message(self.signer, [RELAY_IX])
        response, screens = self._review(request, "runtime_relay")
        self.assertEqual(len(response.signature), 64)
        self.assertShows(screens, "AMOUNT", "0.996374000 SOL")

    def test_version4_schema_is_certified_only(self):
        """Version 3 signs from a loaded signer; the same bytes marked
        version 4 are refused before any screen."""
        self.requires_firmware("7.16.0")
        self._load_signers()
        payload = bytearray(schema_v4.schema({
            "programId": b58encode(RELAY_PROGRAM),
            "discriminator": RELAY_DISC.hex(),
            "programName": "Relay Bridge", "instructionName": "depositNative",
            "args": [{"type": schema_v4.ARG_LAMPORTS, "label": "Amount",
                      "role": schema_v4.ROLE_SPEND_EXACT},
                     {"type": schema_v4.ARG_OPAQUE32, "label": "Order"}],
            "accounts": [{"index": 3, "label": "Vault"}]}, version=3))
        request = solana.SolanaSignTx(
            address_n=PATH, raw_tx=relay_message(self.signer, [RELAY_IX]),
            schema_payload=bytes(payload), schema_signature=sign(payload),
            schema_signer_key_id=3)
        response, _ = self._review(request, "runtime_version3")
        self.assertEqual(len(response.signature), 64)
        payload[8] = 4
        request.schema_payload = bytes(payload)
        request.schema_signature = sign(payload)
        self.assertRefused(request, "Invalid Solana instruction schema")

    def test_runtime_schema_cannot_rescue_malformed_transaction(self):
        self._load_signers()
        raw = relay_message(self.signer, [RELAY_IX])
        malformed = (
            raw + b"\x00",  # trailing bytes after a complete legacy instruction
            b"\x80" + raw,  # v0 message missing its lookup-table count
            b"\x80" + raw + b"\x01",  # truncated lookup-table entry
        )
        nonstandard_path = PATH[:3] + [0]
        for payload in malformed:
            for with_schema in (False, True):
                for path in (PATH, nonstandard_path):
                    with self.subTest(payload=payload.hex(), schema=with_schema,
                                      path=path):
                        request = solana.SolanaSignTx(
                            address_n=path, raw_tx=payload)
                        if with_schema:
                            request.schema_payload = RELAY_SCHEMA
                            request.schema_signature = sign(RELAY_SCHEMA)
                            request.schema_signer_key_id = 3
                        recorder = ScreenRecorder(self.client, answer=False)
                        with recorder, self.assertRaises(CallException) as refused:
                            self.client.call(request)
                        self.assertEqual(refused.exception.args[0],
                                         proto_types.Failure_SyntaxError)
                        self.assertIn("Malformed Solana transaction",
                                      str(refused.exception))
                        self.assertEqual(recorder.screens, [])

    def test_runtime_schema_requires_complete_valid_runtime_attestation(self):
        self._load_signers()
        valid = solana.SolanaSignTx(
            address_n=PATH, raw_tx=relay_message(self.signer, [RELAY_IX]),
            schema_payload=RELAY_SCHEMA, schema_signature=sign(RELAY_SCHEMA),
            schema_signer_key_id=3)
        variants = (
            ("schema_payload", None),
            ("schema_signature", None),
            ("schema_signer_key_id", None),
            ("schema_signature", valid.schema_signature[:63]),
            ("schema_signature", bytes([valid.schema_signature[0] ^ 1]) +
             valid.schema_signature[1:]),
            ("schema_payload", RELAY_SCHEMA + b"\x00"),
            ("schema_signer_key_id", 0),
            ("schema_signer_key_id", 256),
        )
        for field, value in variants:
            with self.subTest(field=field, value=value):
                request = solana.SolanaSignTx()
                request.CopyFrom(valid)
                if value is None:
                    request.ClearField(field)
                else:
                    setattr(request, field, value)
                recorder = ScreenRecorder(self.client, answer=False)
                with recorder, self.assertRaises(CallException) as refused:
                    self.client.call(request)
                self.assertEqual(refused.exception.args[0],
                                 proto_types.Failure_SyntaxError)
                self.assertIn("Invalid Solana instruction schema",
                              str(refused.exception))
                self.assertEqual(recorder.screens, [])

        # Initialize invalidates the runtime signer even though AdvancedMode
        # remains enabled; a previously valid schema cannot retain its trust.
        self.client.init_device()
        recorder = ScreenRecorder(self.client, answer=False)
        with recorder, self.assertRaises(CallException) as refused:
            self.client.call(valid)
        self.assertIn("Invalid Solana instruction schema", str(refused.exception))
        self.assertEqual(recorder.screens, [])

    def test_runtime_schema_identity_is_not_verified_by_keepkey(self):
        """The provider's schema opens with the EVM runtime Identity screen,
        word for word: the alias quoted, the key's fingerprint, and NOT
        verified by KeepKey. 7.16 showed the alias and fingerprint alone."""
        self.requires_firmware("7.17.0")
        self._load_signers()
        fp = hashlib.sha256(
            signed_metadata.test_signer_compressed_pubkey()).hexdigest()
        identity = ("'CI Test' (%s) describes this tx. NOT verified by "
                    "KeepKey." % fp[:16].upper())
        response, screens = self._review(solana.SolanaSignTx(
            address_n=PATH, raw_tx=relay_message(self.signer, [RELAY_IX]),
            schema_payload=RELAY_SCHEMA, schema_signature=sign(RELAY_SCHEMA),
            schema_signer_key_id=3), "runtime_identity")
        self.assertEqual(len(response.signature), 64)
        self.assertEqual(self.assertShows(screens, "IDENTITY", identity), 0)
        self.assertIsNone(find_line(screens[0], "SCHEMA SIGNER", TITLE_FONT))

    def _join(self):
        """The join with account 0 set to this device's key and the Transfer
        dropped: the runtime path refuses any Transfer companion."""
        msg = bytearray(SOLTOSHI_JOIN)
        msg[4:36] = self.signer
        at = 4 + 32 * msg[3] + 32
        self.assertEqual(msg[at], 3)
        ixs, q = [], at + 1
        for _ in range(3):
            start = q
            q += 2 + msg[q + 1]
            q += 1 + msg[q]
            ixs.append(bytes(msg[start:q]))
        self.assertEqual(q, len(msg))
        return bytes(msg[:at]) + b"\x02" + ixs[0] + ixs[2]

    def test_runtime_token_amount_trust_comes_from_the_schema_signer(self):
        """The schema is signed by slot 2. Slot 2's definition names and
        scales the three TOKEN_AMOUNTs and the mint stays on screen; the same
        definition from slot 3 verifies but is ignored, and the review is the
        one with no definition at all: raw base units and the mint."""
        raw = self._join()
        mint = raw[4 + 8 * 32:4 + 9 * 32]
        self.assertEqual(b58encode(mint), SDICE_MINT)
        definition = (b"KeepKeySolanaTokenDef/1" + mint +
                      struct.pack("<I", 6) + b"SDICE")

        def review(definition_slot, group):
            infos = []
            if definition_slot is not None:
                infos = [solana.SolanaTokenInfo(
                    mint=mint, symbol="SDICE", decimals=6,
                    signature=sign(definition),
                    signer_key_id=definition_slot)]
            self._load_signers()
            response, screens = self._review(solana.SolanaSignTx(
                address_n=PATH, raw_tx=raw, schema_payload=SOLTOSHI_SCHEMA,
                schema_signature=sign(SOLTOSHI_SCHEMA),
                schema_signer_key_id=2, token_info=infos), group)
            self.assertEqual(len(response.signature), 64)
            return screens

        trusted = SDICE_TRUSTED
        untrusted = "1000000000 base units of mint\n" + SDICE_MINT

        same = review(2, "join_schema_signer_definition")
        for label in TOKEN_AMOUNT_LABELS:
            self.assertShows(same, label, trusted)
        self.assertNotShown(same, untrusted)

        none = review(None, "join_no_definition")
        for label in TOKEN_AMOUNT_LABELS:
            self.assertShows(none, label, untrusted)
        self.assertNotShown(none, trusted)

        other = review(3, "join_other_slot_definition")
        self.assertEqual(other, none)


class TestClearsignAttestorTokenAmount(SchemaReview):

    def setUp(self):
        super(TestClearsignAttestorTokenAmount, self).setUp()
        self.requires_message("ClearsignAttestorSign")
        self.client.apply_policy("AdvancedMode", True)

    def _attest(self, payload, group):
        recorder = ScreenRecorder(self.client, answer=True,
                                  screenshot_group=group)
        with recorder:
            response = self.client.call(
                proto.ClearsignAttestorSign(payload=payload))
        return response, recorder.screens

    def test_v3_schema_with_roles_and_template_is_refused(self):
        """The attestor's screens show no roles or intent template, so it must
        not sign a v3 schema whose wording it never displayed."""
        self.requires_release_capability("solana-certified-review")
        payload = bytearray(b"KKSOLSC1\x03") + RELAY_PROGRAM + b"\x01\x0d"
        for text in (b"Attest Probe", b"join"):
            payload += bytes([len(text)]) + text
        payload += b"\x01" + bytes([1, len(b"Round")]) + b"Round" + b"\x00"
        payload += b"\x00"  # no accounts
        template = b"Join round {0}"
        payload += bytes([len(template)]) + template
        with self.assertRaises(CallException) as refused:
            self.client.call(proto.ClearsignAttestorSign(payload=bytes(payload)))
        self.assertIn("Attestor cannot review this schema version",
                      str(refused.exception))
        # Control: the same schema as v2 (no role, no template) is reviewable.
        response, _ = self._attest(schema_v2([(1, b"Round", None)]), "v2")
        self.assertEqual(len(response.signature), 64)

    def test_token_amount_mint_account_is_attested_before_signing(self):
        """A TOKEN_AMOUNT's mint account decides which token definition may
        name its amount, so the operator confirms it on its own screen right
        after the argument, before the attestation is signed. The same schema
        with a u64 there is the control: one screen fewer, nothing else
        different before or after."""
        # ClearsignAttestorSign alone does not mean schemas: a 7.15 build
        # answers it for address books only.
        self.requires_release_capability("solana-certified-review")
        token_payload = schema_v2([(6, b"Buy-in", 3)])
        u64_payload = schema_v2([(1, b"Buy-in", None)])

        response, token = self._attest(token_payload, "token_amount")
        _, u64 = self._attest(u64_payload, "u64")
        self.assertEqual(len(token), len(u64) + 1)

        arg = self.assertShows(token, "ATTEST SCHEMA",
                               "Arg 1: token amount (u64 LE)\nBuy-in")
        self.assertEqual(self.assertShows(token, "ATTEST SCHEMA",
                                          "Arg 1 token mint is\naccount #3"),
                         arg + 1)
        self.assertEqual(token[:arg], u64[:arg])
        self.assertEqual(token[arg + 2:], u64[arg + 1:])
        self.assertShows(u64, "ATTEST SCHEMA", "Arg 1: u64 LE\nBuy-in")
        self.assertNotShown(u64, "Arg 1 token mint is\naccount #3")

        # What was signed after those screens is this exact payload.
        key = VerifyingKey.from_string(bytes(response.public_key),
                                       curve=SECP256k1)
        self.assertTrue(key.verify_digest(
            bytes(response.signature),
            hashlib.sha256(token_payload).digest(),
            sigdecode=sigdecode_string))


if __name__ == "__main__":
    unittest.main()
