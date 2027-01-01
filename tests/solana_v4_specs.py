# This file is part of the KeepKey project.
#
# Copyright (C) 2026 KeepKey
#
# This library is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License version 3
# as published by the Free Software Foundation.

"""Unsigned Solana definitions for the swaps.pro ledger rows (alpha, v4).

Every entry is a draft: nothing here is signed by the real issuer. Layouts are
tagged in the comment above each: MEASURED (checked against an on-chain IDL or
a real transaction), READ (taken from source/IDL text, not run on chain),
UNMEASURED (not checked against a real transaction yet).
"""

from solana_schema_v4 import (
    ARG_I8, ARG_LAMPORTS, ARG_OPAQUE32, ARG_OPAQUE_FIXED, ARG_OPAQUE_TAIL,
    ARG_STRING, ARG_TOKEN_AMOUNT, ARG_U16, ARG_U64, ARG_U8, ROLE_RECEIVE_EXACT,
    ROLE_RECEIVE_MIN, ROLE_SPEND_EXACT, ROLE_SPEND_MAX)

DBC = "dbcij3LWUppWqq96dh6gJWwBifmcGfLSB5D4DuSMaqN"
CPMM = "CPMMoo8L3F4NbTegBCKVNunggL7H1ZpdTHKxQB5qKP1C"
TOKEN_2022 = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
ZK_PROOF = "ZkE1Gama1Proof11111111111111111111111111111"
RECORD = "recr1L3PCGKLbckBqMNcJhuuyU1zgo8nBhfLVsJNwr5"
PAPERACID = "F4nzhG7BwcRgqc4ZrGc1sEREcQWQpwR3CNBsV5GEkbB1"
USDPR_MINT = "F2wxssLqsvoEDPk9RG7gds2UQn8jbjLHAZwe9vySxrBn"
LIFI_TX_ID = "3i5JeuZuUxeKtVysUnwQNGerJP2bSMX9fTFfS4Nxe3Br"
RELAY_DEPOSITORY = "99vQwtBwYtrqqD9YSXbdum3KBdxPAVxYTaQ3cfnJSrN2"


def A(index, label):
    return {"index": index, "label": label}


def arg(type_, label, **kw):
    d = {"type": type_, "label": label}
    d.update(kw)
    return d


_DBC = {"programId": DBC, "programName": "Meteora DBC"}

SPECS = {
    # Rows 85/86: IDL on chain (MEASURED, fixtures/meteora-dbc-onchain-idl.json).
    # create_config's ConfigParameters is a nested struct with a Vec; the four
    # accounts that matter are shown and the parameter block is a length and
    # SHA-256 (PARTIAL by design).
    "dbc_create_config": dict(
        _DBC, row=85, discriminator="c9cff3724b6f2fbd",
        instructionName="Create config",
        args=[arg(ARG_OPAQUE_TAIL, "Curve params")],
        accounts=[A(0, "Config"), A(1, "Fee claimer"), A(2, "Leftover to"),
                  A(3, "Quote mint")],
        intent="Create pool config"),
    # Name, symbol and URI are the creator's own text: the firmware refuses a
    # string inside the certified sentence and shows each quoted on its own
    # labelled screen.
    "dbc_create_pool_spl": dict(
        _DBC, row=86, discriminator="8c55d7b06636684f",
        instructionName="Create pool",
        args=[arg(ARG_STRING, "Name"), arg(ARG_STRING, "Symbol"),
              arg(ARG_STRING, "URI")],
        accounts=[A(0, "Config"), A(2, "Creator"), A(3, "Base mint"),
                  A(4, "Quote mint")],
        intent="Create a token on Meteora DBC"),
    "dbc_create_pool_t22": dict(
        _DBC, row=86, discriminator="a976334e916edc9b",
        instructionName="Create pool",
        args=[arg(ARG_STRING, "Name"), arg(ARG_STRING, "Symbol"),
              arg(ARG_STRING, "URI")],
        accounts=[A(0, "Config"), A(2, "Creator"), A(3, "Base mint"),
                  A(4, "Quote mint")],
        intent="Create a token on Meteora DBC"),
    # Rows 87/88: swap2 = SwapParameters2 {amount_0 u64, amount_1 u64, swap_mode
    # u8}. Direction is not in the data, so the amounts stay raw (PARTIAL):
    # mode 0 exact in (amount_1 = minimum out), 1 partial fill, 2 exact out
    # (amount_1 = maximum in). MEASURED on 76 mainnet swaps (fixtures).
    "dbc_swap2": dict(
        _DBC, row="87/88", discriminator="414b3f4ceb5b5b88",
        instructionName="Swap",
        args=[arg(ARG_U64, "Amount 0 raw"), arg(ARG_U64, "Amount 1 raw"),
              arg(ARG_U8, "Swap mode")],
        accounts=[A(2, "Pool"), A(7, "Base mint"), A(8, "Quote mint"),
                  A(9, "Payer")],
        intent="Swap: first amount {0}, second amount {1}, mode {2}"),
    # The launcher's first buy uses the older swap (SwapParameters: amount_in
    # u64, minimum_amount_out u64). MEASURED on a real create-pool + swap tx.
    "dbc_swap_v1": dict(
        _DBC, row=87, discriminator="f8c69e91e17587c8",
        instructionName="Swap (v1)",
        args=[arg(ARG_U64, "Amount in raw"), arg(ARG_U64, "Min out raw")],
        accounts=[A(2, "Pool"), A(7, "Base mint"), A(8, "Quote mint"),
                  A(9, "Payer")],
        intent="Swap {0} raw units in for at least {1} out"),
    # Rows 99/107: Raydium CPMM, pool 3ApmUxkE... (MEASURED, real mainnet tx
    # 2wCuxtzE...). Accounts 10/11 are the input and output mints, so both
    # amounts scale by the signed token definitions.
    "cpmm_swap_base_input": dict(
        programId=CPMM, programName="Raydium CPMM", row=107,
        discriminator="8fbe5adac41e33de", instructionName="Swap exact in",
        args=[arg(ARG_TOKEN_AMOUNT, "Amount in", mintAccount=10,
                  role=ROLE_SPEND_EXACT),
              arg(ARG_TOKEN_AMOUNT, "Min amount out", mintAccount=11,
                  role=ROLE_RECEIVE_MIN)],
        accounts=[A(3, "Pool")],
        intent="Swap {0} for at least {1}"),
    "cpmm_swap_base_output": dict(
        programId=CPMM, programName="Raydium CPMM", row=107,
        discriminator="37d96256a34ab4ad", instructionName="Swap exact out",
        args=[arg(ARG_TOKEN_AMOUNT, "Max amount in", mintAccount=10,
                  role=ROLE_SPEND_MAX),
              arg(ARG_TOKEN_AMOUNT, "Amount out", mintAccount=11,
                  role=ROLE_RECEIVE_EXACT)],
        accounts=[A(3, "Pool")],
        intent="Swap up to {0} for exactly {1}"),
    # Rows 91-94, 96 (READ: spl-token-2022 confidential-transfer instruction
    # layouts; UNMEASURED on mainnet: the ZK ElGamal proof program has no
    # mainnet transactions, so only the Transfer layout is captured, on devnet).
    # MEASURED on devnet 4JdhnLPd (row 91/92 case): account 2 is the proof
    # source (a context-state account, or the instructions sysvar when the
    # proof sits in the same transaction).
    "t22_conf_configure": dict(
        programId=TOKEN_2022, programName="Token-2022", row=91,
        discriminator="1b02", instructionName="Enable private bal",
        args=[arg(ARG_OPAQUE_FIXED, "Zero balance", width=36),
              arg(ARG_U64, "Max credits"), arg(ARG_I8, "Proof offset")],
        accounts=[A(0, "Token account"), A(1, "Mint"), A(2, "Proof source"),
                  A(3, "Authority")],
        intent="Enable private balance on a token account"),
    "t22_realloc_conf": dict(
        programId=TOKEN_2022, programName="Token-2022", row=92,
        discriminator="1d0500", instructionName="Add private ext",
        args=[],
        accounts=[A(0, "Token account"), A(1, "Rent payer"), A(3, "Owner")],
        intent="Make room on a token account for private balance"),
    "t22_conf_apply": dict(
        programId=TOKEN_2022, programName="Token-2022", row=93,
        discriminator="1b08", instructionName="Apply pending bal",
        args=[arg(ARG_U64, "Credit counter"),
              arg(ARG_OPAQUE_FIXED, "New balance", width=36)],
        accounts=[A(0, "Token account"), A(1, "Authority")],
        intent="Make pending private balance spendable"),
    "t22_conf_deposit": dict(
        programId=TOKEN_2022, programName="Token-2022", row=94,
        discriminator="1b05", instructionName="Hide balance",
        args=[arg(ARG_TOKEN_AMOUNT, "Amount", mintAccount=1,
                  role=ROLE_SPEND_EXACT), arg(ARG_U8, "Decimals")],
        accounts=[A(0, "Token account"), A(1, "Mint"), A(2, "Authority")],
        intent="Move {0} from public to private balance"),
    "t22_conf_withdraw": dict(
        programId=TOKEN_2022, programName="Token-2022", row=96,
        discriminator="1b06", instructionName="Reveal balance",
        args=[arg(ARG_TOKEN_AMOUNT, "Amount", mintAccount=1,
                  role=ROLE_RECEIVE_EXACT), arg(ARG_U8, "Decimals"),
              arg(ARG_OPAQUE_FIXED, "New balance", width=36),
              arg(ARG_I8, "Equality offset"), arg(ARG_I8, "Range offset")],
        accounts=[A(0, "Token account"), A(1, "Mint")],
        intent="Move {0} from private to public balance"),
    # Row 95 (MEASURED on devnet: 169 bytes = 2 + 36 + 64 + 64 + 3). The amount
    # is encrypted: the device cannot show it (PARTIAL ceiling).
    "t22_conf_transfer": dict(
        programId=TOKEN_2022, programName="Token-2022", row=95,
        discriminator="1b07", instructionName="Private transfer",
        args=[arg(ARG_OPAQUE_FIXED, "New src balance", width=36),
              arg(ARG_OPAQUE_FIXED, "Auditor lo", width=64),
              arg(ARG_OPAQUE_FIXED, "Auditor hi", width=64),
              arg(ARG_I8, "Equality off"), arg(ARG_I8, "Validity off"),
              arg(ARG_I8, "Range off")],
        accounts=[A(0, "From account"), A(1, "Mint"), A(2, "To account"),
                  A(6, "Authority")],
        intent="Private transfer; AMOUNT HIDDEN"),
    # Rows 97/98 (MEASURED on devnet fixtures; proof numbering READ).
    "zk_verify_equality": dict(
        programId=ZK_PROOF, programName="ZK ElGamal proof", row=97,
        discriminator="03", instructionName="Verify equality",
        args=[arg(ARG_OPAQUE_TAIL, "Proof")],
        accounts=[A(0, "Context state"), A(1, "Authority")],
        intent="Check a private-balance proof (no funds move)"),
    "zk_verify_range": dict(
        programId=ZK_PROOF, programName="ZK ElGamal proof", row=97,
        discriminator="07", instructionName="Verify range",
        args=[arg(ARG_OPAQUE_TAIL, "Proof ref")],
        accounts=[A(0, "Proof record"), A(1, "Context state"),
                  A(2, "Authority")],
        intent="Check a private-balance range proof (no funds move)"),
    # Row 91 (MEASURED on devnet 4JdhnLPd): VerifyPubkeyValidity, 1 + 96
    # bytes (ElGamal pubkey + proof), stored in a new context-state account.
    "zk_verify_pubkey": dict(
        programId=ZK_PROOF, programName="ZK ElGamal proof", row=91,
        discriminator="04", instructionName="Verify pubkey",
        args=[arg(ARG_OPAQUE_TAIL, "Proof")],
        accounts=[A(0, "Context state"), A(1, "Authority")],
        intent="Check your private-balance key proof (no funds move)"),
    "zk_verify_validity": dict(
        programId=ZK_PROOF, programName="ZK ElGamal proof", row=97,
        discriminator="0c", instructionName="Verify validity",
        args=[arg(ARG_OPAQUE_TAIL, "Proof")],
        accounts=[A(0, "Context state"), A(1, "Authority")],
        intent="Check a private-transfer proof (no funds move)"),
    "record_write": dict(
        programId=RECORD, programName="Record", row=97,
        discriminator="01", instructionName="Write record",
        args=[arg(ARG_OPAQUE_TAIL, "Record data")],
        accounts=[A(0, "Record account"), A(1, "Authority")],
        intent="Stage proof bytes in a record account (no funds move)"),
    "zk_close_context": dict(
        programId=ZK_PROOF, programName="ZK ElGamal proof", row=98,
        discriminator="00", instructionName="Close context",
        args=[],
        accounts=[A(0, "Context state"), A(1, "Rent goes to"),
                  A(2, "Authority")],
        intent="Close proof context; rent refunded"),
    "record_close": dict(
        programId=RECORD, programName="Record", row=98,
        discriminator="03", instructionName="Close record",
        args=[],
        accounts=[A(0, "Record account"), A(1, "Authority"),
                  A(2, "Rent goes to")],
        intent="Close record; rent refunded"),
}

# Row 26: LI.FI Solana-origin through Relay (MEASURED on mainnet: LI.FI's
# program 3i5Je... logs "LI.FI TX: 0x..." and takes only read-only accounts;
# Relay deposit_native layout from Relay's on-chain Anchor IDL). The depository
# and vault come from a lookup table, so they are not named; the destination
# chain and recipient sit behind the 32-byte order id (PARTIAL ceiling).
SPECS["lifi_tx_id"] = dict(
    programId=LIFI_TX_ID, programName="LI.FI", row=26, discriminator="00",
    instructionName="Tracking id", args=[arg(ARG_U64, "LI.FI tx id")],
    accounts=[], intent="Log a LI.FI tracking id")
SPECS["relay_deposit_native"] = dict(
    programId=RELAY_DEPOSITORY, programName="Relay", row=26,
    discriminator="0d9e0ddf5fd51c06", instructionName="Deposit SOL",
    args=[arg(ARG_LAMPORTS, "Amount", role=ROLE_SPEND_EXACT),
          arg(ARG_OPAQUE32, "Order id")],
    accounts=[A(1, "Sender"), A(2, "Depositor")],
    intent="Deposit {0} to Relay for a cross-chain order")

# Row 101 (existing signed v3 definition; the deposit tx replay below uses the
# same layout: disc f223c68952e1f2b6 + u8 coin + u64 raw units).
SPECS["paperacid_deposit"] = dict(
    programId=PAPERACID, programName="Perpetual Reserve", row=101,
    discriminator="f223c68952e1f2b6", instructionName="Deposit",
    args=[arg(ARG_U8, "0=USDC 1=USDPR"), arg(ARG_U64, "Raw units 6dp")],
    accounts=[A(2, "Credit custody"), A(3, "USDC from"), A(6, "USDPR from"),
              A(4, "USDC vault")],
    intent="Deposit {1} millionths of coin {0} (zero USDC, one USDPR) to your "
           "Reserve account")

# TEST ONLY: two instructions of a real mainnet bundle whose names the public
# chain does not give. Used to prove the bundle path on a real transaction;
# never a catalog candidate.
SPECS["testonly_pa_op_a"] = dict(
    programId=PAPERACID, programName="TESTONLY Reserve", row="106-test",
    discriminator="0ea36ee0b4dd5ed6", instructionName="Op 0ea36ee0",
    args=[arg(ARG_U64, "Raw u64")],
    accounts=[A(0, "Account 0")], intent=None)
SPECS["testonly_pa_op_b"] = dict(
    programId=PAPERACID, programName="TESTONLY Reserve", row="106-test",
    discriminator="03a4c06a775b7ae0", instructionName="Op 03a4c06a",
    args=[], accounts=[A(0, "Account 0")], intent=None)

# Rows 103-106 drafts that need the owner's IDL before they can be authored:
# discriminators are Anchor's sha256("global:<name>")[:8] (MEASURED by
# computation), argument layouts and labels are NOT available from the chain.
PAPERACID_PENDING = {
    "withdraw": ("b712469c946da122", "103", "u8 coin + u64 units (per work order)"),
    "withdraw_all": ("60f6a682e5322b46", "104", "no args? (unknown)"),
    "claim_owner": ("797297a50820dcef", "104", "no args? (unknown)"),
    "courier_withdraw": ("8befc940b59604b7", "104", "u8/u64 or none (unknown)"),
    "courier_withdraw_all": ("07332d7b61771d18", "104", "none? (unknown)"),
    "fund_courier": ("fcd0c356c83c7f68", "104", "u64? (unknown)"),
    "redeem": ("b80c569546c461e1", "105", "u64 shares (per work order)"),
    "open": ("e4dc9b47c7bd3c2d", "106",
             "u8, bool, u16, u8, u64, u16, u16, u64 (per gap doc)"),
}


def entries(*names):
    return [SPECS[n] for n in names]


USDC = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
TOKEN = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"

# name, fixture (solana_v4_real_txs.json), signer account index, specs (more
# than one = a KKSOLSCM bundle), token definitions (mint, symbol, decimals,
# token program). Every fixture is a real transaction: mainnet, except the
# devnet_* ones (the ZK ElGamal proof program has no mainnet transactions).
CASES = [
    ("row87-dbc-swap2-buy-4ix", "dbc_swap2_4ix", 0, ["dbc_swap2"], []),
    ("row87-dbc-swap2-wrap-6ix", "dbc_swap2_6ix", 0, ["dbc_swap2"], []),
    ("row88-dbc-swap2-7ix", "dbc_swap2_7ix", 0, ["dbc_swap2"], []),
    ("row85-dbc-create-config", "dbc_create_config", 0,
     ["dbc_create_config"], []),
    ("row86-87-dbc-create-pool-first-buy", "dbc_create_pool_t22_plus_swap", 0,
     ["dbc_create_pool_t22", "dbc_swap_v1"], []),
    ("row101-paperacid-deposit", "paperacid_deposit_single", 0,
     ["paperacid_deposit"], []),
    ("row106-paperacid-bundle", "paperacid_bundle3", 0,
     ["testonly_pa_op_a", "testonly_pa_op_b", "paperacid_deposit"], []),
    ("row107-raydium-usdc-to-usdpr-plus-deposit",
     "cpmm_usdc_to_usdpr_plus_deposit", 0,
     ["cpmm_swap_base_output", "paperacid_deposit"],
     [(USDC, "USDC", 6, TOKEN), (USDPR_MINT, "USDPR", 6, TOKEN_2022)]),
    ("row95-98-private-transfer-and-close", "devnet_36ATUJtB", 1,
     ["t22_conf_transfer", "zk_close_context", "record_close"], []),
    ("row97-stage-range-proof", "devnet_5hi32roN", 1,
     ["record_write", "zk_verify_range"], []),
    ("row97-stage-equality-proof", "devnet_2TKvfQZE", 1,
     ["zk_verify_equality"], []),
    ("row97-stage-validity-proof", "devnet_5uTzUkQg", 1,
     ["zk_verify_validity"], []),
    # Round 2: real devnet txs of the same confidential mint (rows 91-94).
    ("row91-92-enable-private-balance", "devnet_4JdhnLPd", 2,
     ["t22_realloc_conf", "zk_verify_pubkey", "t22_conf_configure"], []),
    ("row93-apply-pending-balance", "devnet_5QDiM6BX", 1,
     ["t22_conf_apply"], []),
    ("row94-deposit-to-private", "devnet_4ScQHRqM", 1,
     ["t22_conf_deposit"], []),
    # Row 26: real mainnet LI.FI SOL-origin txs over Relay, one lookup table
    # left unresolved (the depository and vault).
    ("row26-lifi-relay-native", "lifi_relay_native_2mLFWZaR", 0,
     ["lifi_tx_id", "relay_deposit_native"], []),
    ("row26-lifi-relay-native-two-fees", "lifi_relay_native_iHtePkBE", 0,
     ["lifi_tx_id", "relay_deposit_native"], []),
]
