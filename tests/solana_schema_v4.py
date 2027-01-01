# This file is part of the KeepKey project.
#
# Copyright (C) 2026 KeepKey
#
# This library is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License version 3
# as published by the Free Software Foundation.

"""KKSOLSC1 version 4 schemas and KKSOLSCM bundles (authoring + test keys).

Authoring half: build a schema payload or a bundle from a spec dict. The spec
mirrors the Vault's SolanaSchemaSpec (programId, discriminator, programName,
instructionName, args, accounts, intent); it only adds the version 4 arg types.

Test half: the public TEST root and delegate used by the Safe tests (seeds
"Safe ClearSign TEST ROOT ONLY" / "... DELEGATE ONLY"). They certify nothing in
production: the emulator accepts the root only through KK_CLEARSIGN_TEST_ROOT.
The real issuer is never involved; every signature made here is a test one.
"""

import hashlib
import struct

from ecdsa import SECP256k1, SigningKey
from ecdsa.util import sigencode_string_canonize

ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

ARG_U64, ARG_U8, ARG_PUBKEY, ARG_OPAQUE32, ARG_LAMPORTS = 1, 2, 3, 4, 5
ARG_TOKEN_AMOUNT, ARG_DURATION = 6, 7
ARG_U16, ARG_I8, ARG_OPAQUE_FIXED, ARG_STRING, ARG_OPAQUE_TAIL = 8, 9, 10, 11, 12
ROLE_NONE, ROLE_SPEND_MAX, ROLE_RECEIVE_MIN, ROLE_SPEND_EXACT = 0, 1, 2, 3
ROLE_RECEIVE_EXACT, ROLE_CAP = 4, 5

TEST_ROOT_PUB = "0288bbff17897c34aa5c0e92c2068f3396e3786fb0356f589417111db59016d147"
_ROOT = SigningKey.from_string(
    hashlib.sha256(b"Safe ClearSign TEST ROOT ONLY").digest(), curve=SECP256k1)
_DELEGATE = SigningKey.from_string(
    hashlib.sha256(b"Safe ClearSign TEST DELEGATE ONLY").digest(), curve=SECP256k1)
CLEARSIGN_DOMAIN = bytes.fromhex(
    "8839401f8d0112b4348770ddace152e96fc5e5081aefeed6b5d8bef0d6ecdf66")


def b58decode(s, length=32):
    n = 0
    for c in s:
        n = n * 58 + ALPHABET.index(c)
    return n.to_bytes(length, "big")


def b58encode(b):
    n = int.from_bytes(b, "big")
    s = ""
    while n:
        n, r = divmod(n, 58)
        s = ALPHABET[r] + s
    return "1" * (len(b) - len(b.lstrip(b"\0"))) + s


def _keccak(data):
    from Crypto.Hash import keccak
    return keccak.new(digest_bits=256, data=data).digest()


def certificate(scope=501, alias=b"Solana TEST ONLY"):
    """139-byte ClearSign delegation certificate (flags: may suppress raw)."""
    assert _ROOT.verifying_key.to_string("compressed").hex() == TEST_ROOT_PUB
    body = (bytes([1, 1]) + struct.pack(">I", scope) +
            struct.pack(">I", 1893456000) + alias.ljust(32, b"\0") +
            _DELEGATE.verifying_key.to_string("compressed"))
    digest = _keccak(b"\x19\x01" + CLEARSIGN_DOMAIN + _keccak(body))
    return body + _ROOT.sign_digest_deterministic(
        digest, hashfunc=hashlib.sha256, sigencode=sigencode_string_canonize)


def delegate_sign(preimage):
    """Delegate's compact signature over sha256(preimage), as the firmware's
    clearsign_root_verify_delegate_attestation checks it."""
    return _DELEGATE.sign_digest_deterministic(
        hashlib.sha256(preimage).digest(), hashfunc=hashlib.sha256,
        sigencode=sigencode_string_canonize)


def token_definition(mint_b58, symbol, decimals, token_program_b58):
    """(mint bytes, signature) for "KeepKeySolanaTokenDef/2" || mint ||
    token_program || decimals(le32) || symbol, signed by the test delegate."""
    mint = b58decode(mint_b58)
    pre = (b"KeepKeySolanaTokenDef/2" + mint + b58decode(token_program_b58) +
           struct.pack("<I", decimals) + symbol.encode("ascii"))
    return mint, delegate_sign(pre)


def _text(out, s):
    raw = s.encode("ascii")
    assert 1 <= len(raw), s
    out.append(len(raw))
    out += raw


def schema(spec, version=4):
    """KKSOLSC1 payload for a spec."""
    out = bytearray(b"KKSOLSC1" + bytes([version]))
    out += b58decode(spec["programId"])
    disc = bytes.fromhex(spec["discriminator"])
    assert 1 <= len(disc) <= 8
    out.append(len(disc))
    out += disc
    assert len(spec["programName"]) <= 20, spec["programName"]
    assert len(spec["instructionName"]) <= 20, spec["instructionName"]
    _text(out, spec["programName"])
    _text(out, spec["instructionName"])
    args = spec.get("args", [])
    assert len(args) <= 8
    out.append(len(args))
    for a in args:
        assert len(a["label"]) <= 16, a["label"]
        out.append(a["type"])
        _text(out, a["label"])
        if a["type"] == ARG_TOKEN_AMOUNT:
            out.append(a["mintAccount"])
        if a["type"] == ARG_OPAQUE_FIXED:
            assert 1 <= a["width"] <= 64
            out.append(a["width"])
        if version >= 3:
            out.append(a.get("role", ROLE_NONE))
    accounts = spec.get("accounts", [])
    assert len(accounts) <= 4
    out.append(len(accounts))
    for a in accounts:
        assert len(a["label"]) <= 16, a["label"]
        out.append(a["index"])
        _text(out, a["label"])
    if version >= 3:
        intent = spec.get("intent")
        if intent:
            assert len(intent) <= 96, (len(intent), intent)
            _text(out, intent)
        else:
            out.append(0)
    return bytes(out)


def bundle(specs):
    assert 1 <= len(specs) <= 4
    out = bytearray(b"KKSOLSCM" + bytes([len(specs)]))
    for s in specs:
        p = schema(s)
        out += struct.pack("<H", len(p)) + p
    assert len(out) <= 768, len(out)
    return bytes(out)


def arg_width(a, ):
    return {ARG_U64: 8, ARG_U8: 1, ARG_PUBKEY: 32, ARG_OPAQUE32: 32,
            ARG_LAMPORTS: 8, ARG_TOKEN_AMOUNT: 8, ARG_DURATION: 8,
            ARG_U16: 2, ARG_I8: 1}.get(a["type"])
