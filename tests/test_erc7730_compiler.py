from __future__ import absolute_import

import hashlib
import json
import os
import subprocess
import struct
import tempfile

import pytest
import semver

import common

from keepkeylib.erc7730_compiler import (
    DEVICE_CAPABILITIES, EXTENDED_CAPABILITIES, HEADER_SIZE, SETTLE_FLAGS, SETTLEMENT,
    DeviceCannotExecute, compile_calldata,
    compile_eip712,
    device_refusal, eip712_encode_type, load_descriptor,
    parse_function_signature,
)
from keepkeylib.signed_metadata import keccak256


# CI sets KK_REQUIRE_ERC7730_EVIDENCE=1. There, a missing firmware validator or
# official registry is a FAILURE: these tests are reported as firmware and
# registry conformance evidence, and silently skipping that step would let a
# host-only compile masquerade as firmware acceptance. Elsewhere the absence is
# reported as an explicit skip, never as a pass.
REQUIRE_EVIDENCE = os.environ.get("KK_REQUIRE_ERC7730_EVIDENCE") == "1"


def _evidence_input(name):
    value = os.environ.get(name)
    if value:
        return value
    message = "%s is not configured" % name
    if REQUIRE_EVIDENCE:
        pytest.fail(message + " (required by KK_REQUIRE_ERC7730_EVIDENCE=1)")
    pytest.skip(message)


def _firmware_accepts(program):
    # The firmware under test must implement the interpreter the validator
    # is built from; it says so in Features.capabilities.
    reported = common.device_capabilities()
    if reported is not None and "erc7730-runtime-review" not in reported:
        pytest.skip("Staged release tree does not yet provide capability: "
                    "erc7730-runtime-review")
    validator = _evidence_input("ERC7730_FIRMWARE_VALIDATOR")
    with tempfile.NamedTemporaryFile() as compiled:
        compiled.write(program)
        compiled.flush()
        status = subprocess.call([validator, compiled.name],
                                 stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
        if status not in (0, 1):
            raise RuntimeError("firmware validator failed with status %d" % status)
        return status == 0


def _requires_firmware(version):
    """Skip a firmware-acceptance check on firmware older than `version`,
    whose validator refuses what this mirror (DEVICE_CAPABILITIES) accepts."""
    reported = common.device_firmware_version()
    if reported is not None and reported < semver.VersionInfo.parse(version):
        pytest.skip("Firmware version %s or higher is required" % version)


def _unchecked(compile, *args, **kwargs):
    return compile(*args, executable_only=False, **kwargs)


def _firmware_validate(program, refusal=None, capabilities=DEVICE_CAPABILITIES):
    """The device verifier accepts `program` exactly when the compiler's
    capability mirror does, and `refusal` names the expected reason (None
    for a program the device executes)."""
    assert device_refusal(program, capabilities) == refusal
    assert _firmware_accepts(program) == (refusal is None)


def _sections(program):
    count = program[178]
    offset = HEADER_SIZE
    result = {}
    for _ in range(count):
        kind = program[offset]
        length = struct.unpack(">I", program[offset + 1:offset + 5])[0]
        result[kind] = program[offset + 5:offset + 5 + length]
        offset += 5 + length
    assert offset == len(program)
    return result


def _rlp_item(data, offset=0):
    prefix = data[offset]
    if prefix <= 0x7f:
        return bytes([prefix]), offset + 1
    if prefix <= 0xb7:
        length = prefix - 0x80
        start = offset + 1
        return data[start:start + length], start + length
    if prefix <= 0xbf:
        width = prefix - 0xb7
        length = int.from_bytes(data[offset + 1:offset + 1 + width], "big")
        start = offset + 1 + width
        return data[start:start + length], start + length
    if prefix <= 0xf7:
        length = prefix - 0xc0
        start = offset + 1
    else:
        width = prefix - 0xf7
        length = int.from_bytes(data[offset + 1:offset + 1 + width], "big")
        start = offset + 1 + width
    end = start + length
    values = []
    while start < end:
        value, start = _rlp_item(data, start)
        values.append(value)
    assert start == end
    return values, end


def _ethereum_transaction(raw_hex):
    raw = bytes.fromhex(raw_hex[2:])
    typed = raw[0] in (1, 2, 3, 4)
    transaction, end = _rlp_item(raw, 1 if typed else 0)
    assert end == len(raw)
    if typed and raw[0] == 2:
        return int.from_bytes(transaction[0], "big"), transaction[5], transaction[7]
    if typed:
        raise ValueError("unsupported typed fixture")
    return None, transaction[3], transaction[5]


def test_parses_recursive_tuple_and_array_signature():
    name, root = parse_function_signature(
        "route((address token,uint256 amount)[] legs,address recipient)")
    assert name == "route"
    assert root.children[0].name == "legs"
    assert root.children[0].kind == 9
    assert root.children[0].children[0].children[1].name == "amount"


def test_compiles_deterministic_canonical_calldata_program():
    descriptor = {
        "$schema": "https://eips.ethereum.org/assets/eip-7730/erc7730-v2.schema.json",
        "context": {"contract": {"deployments": [
            {"chainId": 1,
             "address": "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45"}
        ]}},
        "display": {"formats": {
            "swapExactTokensForTokens(uint256 amountIn,uint256 amountOutMin,address[] path,address to)": {
                "intent": "Swap",
                "fields": [
                    {"path": "amountIn", "label": "Amount to Send",
                     "format": "tokenAmount",
                     "params": {"tokenPath": "path.[0]"}},
                    {"path": "amountOutMin", "label": "Minimum to Receive",
                     "format": "tokenAmount",
                     "params": {"tokenPath": "path.[-1]"}},
                    {"path": "to", "label": "Recipient",
                     "format": "addressName"},
                ],
            }
        }},
    }
    kwargs = dict(
        signature="swapExactTokensForTokens(uint256 amountIn,uint256 amountOutMin,address[] path,address to)",
        chain_id=1,
        address="0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45",
        token_records=[
            (1, "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2", "WETH", 18),
        ],
        network_records=[(1, "Ethereum", "ETH", 18)],
    )
    first = _unchecked(compile_calldata, descriptor, **kwargs)
    second = _unchecked(compile_calldata, descriptor, **kwargs)
    assert first == second
    assert first[:4] == b"C773"
    assert first[4:8] == bytes([1, 2, 0, 1])
    assert first[10:18] == struct.pack(">Q", 1)
    assert first[18:38] == bytes.fromhex(
        "68b3465833fb72a70ecdf485e0e4c7bd8665fc45")
    # Registry fixture has the four-argument router variant; the selector is
    # computed from its canonical ABI rather than copied from descriptor data.
    assert first[38:42].hex() == "472b43f3"
    assert first[42:70] == bytes(28)
    sections = _sections(first)
    assert set(sections) == {1, 2, 3, 6, 7, 8, 9}
    assert hashlib.sha256(first).digest() == hashlib.sha256(second).digest()
    assert len(first) < 16384
    _firmware_validate(first)


def test_compiles_official_uniswap_tuple_fixture_through_firmware():
    registry = _evidence_input("ERC7730_REGISTRY")
    path = os.path.join(
        registry, "registry", "uniswap", "calldata-UniswapV3Router02.json")
    with open(path, "r") as source:
        descriptor = json.load(source)
    tests_path = os.path.join(
        registry, "registry", "uniswap", "testsv2",
        "calldata-UniswapV3Router02.tests.json")
    with open(tests_path, "r") as source:
        fixtures = json.load(source)["tests"]
    signature = (
        "exactInputSingle((address tokenIn, address tokenOut, uint24 fee, "
        "address recipient, uint256 amountIn, uint256 amountOutMinimum, "
        "uint160 sqrtPriceLimitX96) params)")
    compiled = _unchecked(compile_calldata,
        descriptor, signature, 1,
        "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45",
        token_records=[
            (1, "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2", "WETH", 18),
            (1, "0xdac17f958d2ee523a2206206994597c13d831ec7", "USDT", 6),
        ],
        network_records=[(1, "Ethereum", "ETH", 18)],
    )
    assert compiled[38:42].hex() == "04e45aaf"
    chain_id, target, calldata = _ethereum_transaction(fixtures[1]["rawTx"])
    assert chain_id == 1
    assert target.hex() == "68b3465833fb72a70ecdf485e0e4c7bd8665fc45"
    assert calldata[:4] == compiled[38:42]
    assert fixtures[1]["txHash"] == (
        "0xb25281abb3e6bbfe18c746187522c2e915aa02fdb8175082005340e00c1f0b30")
    _firmware_validate(compiled)


def test_compiles_and_checks_exact_keepkey_sdk_thorchain_swap():
    fixture_path = os.path.join(
        os.path.dirname(__file__), "fixtures", "erc7730-thorchain-router-v3.json")
    with open(fixture_path, "r") as source:
        fixture = json.load(source)
    calldata = bytes.fromhex(fixture["data"][2:])
    expected = fixture["expected"]
    assert calldata[:4].hex() == expected["selector"]
    assert ("0x" + calldata[16:36].hex()) == expected["vault"]
    assert ("0x" + calldata[48:68].hex()) == expected["asset"]
    assert str(int.from_bytes(calldata[68:100], "big")) == expected["amount"]
    dynamic_offset = int.from_bytes(calldata[100:132], "big")
    memo_length = int.from_bytes(
        calldata[4 + dynamic_offset:4 + dynamic_offset + 32], "big")
    memo = calldata[4 + dynamic_offset + 32:
                    4 + dynamic_offset + 32 + memo_length].decode("utf-8")
    assert memo == expected["memo"]
    assert int(fixture["value"], 16) == int(expected["amount"])

    compiled = _unchecked(compile_calldata,
        fixture["descriptor"], fixture["signature"], fixture["chainId"],
        fixture["to"], network_records=[(1, "Ethereum", "ETH", 18)])
    assert compiled[38:42].hex() == expected["selector"]
    _firmware_validate(compiled)


def test_compiles_array_iteration_separator_and_optional_visibility():
    descriptor = {
        "display": {"formats": {
            "batch((address recipient,uint256 amount)[] items)": {
                "intent": "Batch transfer",
                "fields": [{
                    "path": "items.[].recipient",
                    "label": "Recipient",
                    "format": "addressName",
                    "separator": "Next recipient",
                    "visible": "optional",
                }],
            }
        }}
    }
    compiled = _unchecked(compile_calldata,
        descriptor,
        "batch((address recipient,uint256 amount)[] items)", 1,
        "0x1111111111111111111111111111111111111111")
    sections = _sections(compiled)
    assert 5 in sections
    display = sections[7]
    count = int.from_bytes(display[:2], "big")
    opcodes = [display[2 + i * 8] for i in range(count)]
    assert opcodes == [1, 7, 4, 8, 10]
    begin = display[10:18]
    end = display[26:34]
    assert int.from_bytes(begin[6:8], "big") == 3
    assert int.from_bytes(end[2:4], "big") == 1
    _firmware_validate(compiled)


def test_refuses_scalar_value_repeated_inside_iteration():
    descriptor = {"display": {"formats": {
        "batch(address[] recipients,address fallback)": {
            "intent": "Batch transfer",
            "fields": [
                {"path": "recipients.[]", "label": "Recipient",
                 "format": "addressName", "separator": "Next recipient"},
                {"path": "fallback", "label": "Fallback",
                 "format": "addressName"},
            ],
        }
    }}}
    program = bytearray(_unchecked(
        compile_calldata, descriptor,
        "batch(address[] recipients,address fallback)", 1,
        "0x1111111111111111111111111111111111111111"))
    _firmware_validate(bytes(program))
    # Replace the iterated formatter's path with the scalar formatter's path.
    # The display still contains an iteration, so the device must refuse it.
    offset = HEADER_SIZE
    while offset < len(program):
        kind = program[offset]
        length = struct.unpack_from(">I", program, offset + 1)[0]
        if kind == 6:
            start = offset + 5
            assert struct.unpack_from(">H", program, start)[0] == 2
            assert program[start + 7:start + 9] != program[start + 14:start + 16]
            program[start + 7:start + 9] = program[start + 14:start + 16]
            break
        offset += 5 + length
    else:
        pytest.fail("formatter section missing")
    _firmware_validate(bytes(program),
                       "a field reads another array than its iteration")


def test_refuses_nested_array_iteration_the_device_cannot_verify():
    # The device's catalog verifier accepts one "[]" step per path, so a
    # program iterating a nested array could never be loaded. The compiler
    # refuses it by name instead of emitting a program the device rejects.
    descriptor = {"display": {"formats": {
        "matrix(uint256[][] values)": {
            "intent": "Review matrix",
            "fields": [{"path": "values.[].[]", "label": "Value",
                        "format": "raw", "separator": "Next row"}],
        }
    }}}
    with pytest.raises(ValueError, match="iterates more than one array"):
        compile_calldata(
            descriptor, "matrix(uint256[][] values)", 1,
            "0x1111111111111111111111111111111111111111")


def test_token_amount_without_token_uses_firmware_raw_fallback():
    descriptor = {"display": {"formats": {
        "quote(uint256 amount)": {
            "intent": "Review quote",
            "fields": [{"path": "amount", "label": "Unknown token amount",
                        "format": "tokenAmount"}],
        }
    }}}
    compiled = _unchecked(compile_calldata,
        descriptor, "quote(uint256 amount)", 1,
        "0x1111111111111111111111111111111111111111")
    # With no token named the device can only show the raw integer, and its
    # verifier refuses a tokenAmount formatter without a token argument.
    formatter = _sections(compiled)[6]
    assert formatter[2:5] == bytes([1, 0, 1])
    assert formatter[5:9] == bytes([1, 1, 0, 0])
    _firmware_validate(compiled)


def test_compiles_typed_if_not_in_and_must_match_conditions():
    descriptor = {"display": {"formats": {
        "guard(uint256 mode,address recipient)": {
            "intent": "Guarded call",
            "fields": [
                {"path": "mode", "label": "Mode", "format": "raw",
                 "visible": {"ifNotIn": [0, 255]}},
                {"path": "recipient", "label": "Bound recipient",
                 "format": "addressName",
                 "visible": {"mustMatch": [
                     "0x2222222222222222222222222222222222222222"]}},
            ],
        }
    }}}
    compiled = _unchecked(compile_calldata,
        descriptor, "guard(uint256 mode,address recipient)", 1,
        "0x1111111111111111111111111111111111111111")
    sections = _sections(compiled)
    conditions = sections[5]
    assert int.from_bytes(conditions[:2], "big") == 2
    assert conditions[2] == 7
    assert conditions[10] == 8
    literals = sections[4]
    assert int.from_bytes(literals[:2], "big") == 5
    _firmware_validate(compiled,
                       "condition opcode 7 is not executed")


def test_compiles_interpolated_intent_and_metadata_enum():
    descriptor = {
        "metadata": {"enums": {"side": {"false": "Buy", "true": "Sell"}}},
        "display": {"formats": {
            "swap(bool selling,uint256 amount)": {
                "intent": "Swap",
                "interpolatedIntent": "Swap {amount} as {selling}",
                "fields": [
                    {"path": "selling", "label": "Side", "format": "enum",
                     "params": {"$ref": "$.metadata.enums.side"},
                     "visible": "always"},
                    {"path": "amount", "label": "Amount", "format": "raw",
                     "visible": "always"},
                ],
            }
        }}
    }
    compiled = _unchecked(compile_calldata,
        descriptor, "swap(bool selling,uint256 amount)", 1,
        "0x1111111111111111111111111111111111111111")
    sections = _sections(compiled)
    display = sections[7]
    count = int.from_bytes(display[:2], "big")
    opcodes = [display[2 + i * 8] for i in range(count)]
    assert opcodes == [1, 2, 3, 2, 3, 4, 4, 10]
    formatters = sections[6]
    assert int.from_bytes(formatters[:2], "big") == 2
    assert formatters[2] == 8
    literals = sections[4]
    assert int.from_bytes(literals[:2], "big") == 3
    _firmware_validate(compiled)


def test_compiles_nested_field_group_with_balanced_links():
    descriptor = {"display": {"formats": {
        "act((address owner,uint256 amount) details)": {
            "intent": "Grouped action",
            "fields": [{
                "path": "details", "label": "Details", "fields": [
                    {"path": "owner", "label": "Owner",
                     "format": "addressName"},
                    {"path": "amount", "label": "Amount", "format": "raw"},
                ],
            }],
        }
    }}}
    compiled = _unchecked(compile_calldata,
        descriptor, "act((address owner,uint256 amount) details)", 1,
        "0x1111111111111111111111111111111111111111")
    display = _sections(compiled)[7]
    count = int.from_bytes(display[:2], "big")
    instructions = [display[2 + i * 8:10 + i * 8] for i in range(count)]
    assert [item[0] for item in instructions] == [1, 5, 4, 4, 6, 10]
    assert int.from_bytes(instructions[1][6:8], "big") == 4
    assert int.from_bytes(instructions[4][2:4], "big") == 1
    _firmware_validate(compiled)


def test_loads_bounded_includes_and_compiles_array_backed_group(tmp_path):
    shared = {
        "display": {"definitions": {
            "recipient": {"label": "Recipient", "format": "addressName"}
        }}
    }
    descriptor = {
        "includes": "shared.json",
        "display": {"formats": {
            "batch((address to,uint256 amount)[] items)": {
                "intent": "Batch",
                "fields": [{"path": "items.[]", "label": "Item",
                            "fields": [
                                {"path": "to",
                                 "$ref": "$.display.definitions.recipient"},
                                {"path": "amount", "label": "Amount",
                                 "format": "raw"},
                            ]}],
            }
        }}
    }
    (tmp_path / "shared.json").write_text(json.dumps(shared))
    path = tmp_path / "descriptor.json"
    path.write_text(json.dumps(descriptor))
    loaded = load_descriptor(str(path), str(tmp_path))
    compiled = _unchecked(compile_calldata,
        loaded, "batch((address to,uint256 amount)[] items)", 1,
        "0x1111111111111111111111111111111111111111")
    display = _sections(compiled)[7]
    count = int.from_bytes(display[:2], "big")
    opcodes = [display[2 + i * 8] for i in range(count)]
    assert opcodes == [1, 7, 5, 4, 4, 6, 8, 10]
    _firmware_validate(compiled)


DEVICE_LIMITS = (
    "iterates more than one array",
    "nests deeper than the device supports",
)


# Formats the device can fully sign with this firmware's capability table.
# Each later phase of the ERC-7730 formatter plan raises this number
# (docs/security/HANDOFF-ERC7730-715-FORMATTERS.md in keepkey-firmware).
# Phase 0 signed 92 (raw fields only). Phase A adds tokenAmount, addressName,
# @.from/@.to and signed constants: 812. It refuses addressName and
# tokenAmount over bytes32/uint256 words that pack an address or an encrypted
# amount, rather than reinterpret bytes the calldata does not say are one.
# Phase B adds the interpolated intent, shown as numbered parts: 954.
# Phase C adds amount, nftName, date, duration, unit, enum and @.value: 1138.
# Phase D adds groups, single-array iteration and "optional" fields. The
# reviewed array-binding rule refuses 21 registry programs whose auxiliary
# formatter paths do not walk the displayed item's array: 1273.
# Phase E1 adds embedded calldata, shown under a blind-sign warning. The
# strict formatter rule refuses 29 formerly accepted programs in this phase:
# 1297 remain signable across the 1450 checked registry formats.
# 7.17 runs embedded calls inside an iteration with one callee for every
# element: the eight multicall(bytes[]) formats (Aave lpv3, Serenita
# EthVault, Ekubo Positions, Orders, MEVCaptureRouter, Ve33Periphery,
# Ve33Positions, VeToken): 1305.
# Select the expected target independently of the validator being tested.
# Alpha's extended interpreter can be qualified against the same pinned corpus.
def _registry_target():
    # Alpha's firmware runs the extended interpreter, so it is the default
    # target here; "release" selects the 7.17 release verifier.
    profile = os.environ.get("KK_ERC7730_REGISTRY_TARGET", "embedded-scalar")
    if profile == "release":
        return DEVICE_CAPABILITIES, 1297
    if profile == "embedded-scalar":
        # 1305, and Uniswap's V3 Router02 exactInput / exactOutput, whose
        # tokenPath "params.path.[0:20]" / "[-20:]" the alpha device reads as
        # an end of the packed path (a bytes token; V3_PATH_LAST for the last).
        # Of those 1307 formats, the exact 1inch increaseEpoch program
        # below was withdrawn. Still check the device on all 1450 formats.
        return EXTENDED_CAPABILITIES, 1306
    raise ValueError("unknown ERC-7730 registry target: " + profile)


def test_safe_typed_calls_require_the_target_capability():
    from test_msg_ethereum_erc7730_safe import SAFE_DESCRIPTOR, safe_doc
    doc = safe_doc()
    ordinary = {"display": {"formats": {"SafeTx(": {
        "intent": "Transaction", "fields": [{"path": "to", "label": "To",
                                             "format": "addressName"}]}}}}
    assert device_refusal(compile_eip712(ordinary, doc)) is None
    refusal = "authenticated Safe typed calls are not executed"
    with pytest.raises(DeviceCannotExecute, match=refusal):
        compile_eip712(SAFE_DESCRIPTOR, doc)
    program = compile_eip712(SAFE_DESCRIPTOR, doc, capabilities=EXTENDED_CAPABILITIES)
    assert device_refusal(program) == refusal
    assert device_refusal(program, EXTENDED_CAPABILITIES) is None
    if os.environ.get("ERC7730_FIRMWARE_VALIDATOR"):
        capabilities, _ = _registry_target()
        assert _firmware_accepts(program) == capabilities["safe_typed_calls"]


def test_official_registry_all_calldata_formats_reach_firmware():
    registry = _evidence_input("ERC7730_REGISTRY")
    _evidence_input("ERC7730_FIRMWARE_VALIDATOR")
    import glob
    capabilities, expected_signable = _registry_target()
    failures = []
    unsupported = []
    withdrawn = []
    signable = 0
    checked = 0
    for path in glob.glob(os.path.join(
            registry, "registry", "**", "calldata-*.json"), recursive=True):
        descriptor = load_descriptor(path, registry)
        deployments = descriptor.get("context", {}).get(
            "contract", {}).get("deployments", [])
        if not deployments:
            continue
        deployment = deployments[0]
        if (not isinstance(deployment.get("chainId"), int) or
                not isinstance(deployment.get("address"), str)):
            continue
        for signature in descriptor.get("display", {}).get("formats", {}):
            checked += 1
            try:
                try:
                    program = _unchecked(
                        compile_calldata, descriptor, signature,
                        deployment["chainId"], deployment["address"])
                except ValueError as exc:
                    if any(reason in str(exc) for reason in DEVICE_LIMITS):
                        unsupported.append(signature)
                        continue
                    raise
                # The device verifier and the compiler's capability mirror
                # must agree on every format, in both directions.
                reason = device_refusal(program, capabilities)
                if reason == "revoked catalog program":
                    withdrawn.append((os.path.basename(path), signature,
                                      hashlib.sha256(b"\x00" + program).hexdigest()))
                    with pytest.raises(DeviceCannotExecute, match="revoked catalog program"):
                        compile_calldata(descriptor, signature,
                                         deployment["chainId"], deployment["address"],
                                         capabilities=capabilities)
                executable = reason is None
                if _firmware_accepts(program) != executable:
                    raise AssertionError(
                        "device and compiler disagree: %r" %
                        reason)
                signable += executable
            except Exception as exc:
                failures.append("%s :: %s :: %s" % (
                    os.path.basename(path), signature, exc))
    assert checked == 1450
    assert failures == []
    # Every other format is refused by the compiler for a named device limit:
    # 8 iterate nested arrays, 2 nest their ABI deeper than 8 levels.
    assert len(unsupported) == 10
    # Passing the parser is not signability: only these pass the device's
    # preload capability checks.
    assert signable == expected_signable
    if capabilities is EXTENDED_CAPABILITIES:
        assert withdrawn == [("calldata-AggregationRouterV6.json",
                              "increaseEpoch(uint96 series)",
                              "327d33798712888f2b1eb1a2ed7eea4b8441a0dee379d327c5c1dbab3ce87433")]
    else:
        assert withdrawn == []


def test_compiles_official_uniswap_eip712_fixture_through_firmware():
    registry = _evidence_input("ERC7730_REGISTRY")
    with open(os.path.join(registry, "registry", "uniswap",
                           "eip712-uniswap-permit2.json"), "r") as source:
        descriptor = json.load(source)
    with open(os.path.join(registry, "registry", "uniswap", "testsv2",
                           "eip712-uniswap-permit2.tests.json"), "r") as source:
        fixture = json.load(source)["tests"][0]["data"]
    encoded = eip712_encode_type(fixture["primaryType"], fixture["types"])
    assert encoded == (
        "PermitSingle(PermitDetails details,address spender,uint256 sigDeadline)"
        "PermitDetails(address token,uint160 amount,uint48 expiration,uint48 nonce)")
    compiled = _unchecked(compile_eip712,
        descriptor, fixture,
        token_records=[
            (1, "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", "USDC", 6)
        ], network_records=[(1, "Ethereum", "ETH", 18)])
    assert compiled[7] == 2
    assert compiled[10:18] == (1).to_bytes(8, "big")
    assert compiled[18:38].hex() == "000000000022d473030f116ddee9f6b43ac78ba3"
    assert compiled[38:70] == keccak256(encoded.encode("ascii"))
    sections = _sections(compiled)
    binding = sections[8]
    # deployment + name/chain/contract domain facts + token + network
    assert int.from_bytes(binding[:2], "big") == 6
    _firmware_validate(compiled)


def test_typed_data_reads_only_its_to_container():
    _requires_firmware("7.17.0")  # 7.16 reads no typed-data container
    # @.to in typed data is the domain's verifyingContract; @.from and
    # @.value have no typed-data meaning the device reads.
    typed = {
        "types": {
            "EIP712Domain": [{"name": "chainId", "type": "uint256"},
                             {"name": "verifyingContract", "type": "address"}],
            "Permit": [{"name": "spender", "type": "address"},
                       {"name": "value", "type": "uint256"}]},
        "primaryType": "Permit",
        "domain": {"chainId": 1, "verifyingContract": "0x" + "11" * 20},
        "message": {"spender": "0x" + "22" * 20, "value": 1}}
    for container, refusal in (("@.to", None),
                               ("@.from", "container 1 is not executed")):
        descriptor = {"display": {"formats": {
            "Permit(address spender,uint256 value)": {
                "intent": "Permit", "fields": [
                    {"path": "value", "label": "Amount",
                     "format": "tokenAmount",
                     "params": {"tokenPath": "@.to"}},
                    {"path": container, "label": "Who",
                     "format": "addressName"}]}}}}
        program = _unchecked(compile_eip712, descriptor, typed)
        _firmware_validate(program, refusal)


def test_717_typed_data_iterates_one_array_like_calldata():
    # Seaport's OrderComponents: each offer item is shown once per element,
    # its amount with that element's token. The calldata iteration rules hold:
    # a field reading another array (or a scalar) inside it is refused.
    _requires_firmware("7.17.0")
    # Alpha 7.17 builds before typed iteration report the same version.
    reported = common.device_capabilities()
    if reported is not None and "erc7730-typed-iteration" not in reported:
        pytest.skip("Staged release tree does not yet provide capability: "
                    "erc7730-typed-iteration")
    capabilities, _ = _registry_target()
    typed = {
        "types": {
            "EIP712Domain": [{"name": "chainId", "type": "uint256"},
                             {"name": "verifyingContract", "type": "address"}],
            "Item": [{"name": "token", "type": "address"},
                     {"name": "amount", "type": "uint256"}],
            "Order": [{"name": "offer", "type": "Item[]"},
                      {"name": "other", "type": "Item[]"},
                      {"name": "fallback", "type": "address"}]},
        "primaryType": "Order",
        "domain": {"chainId": 1, "verifyingContract": "0x" + "11" * 20},
        "message": {"offer": [{"token": "0x" + "22" * 20, "amount": 1}],
                    "other": [], "fallback": "0x" + "33" * 20}}
    for token_path, refusal in (
            ("token", None),
            ("#.other.[].token",
             "a field reads another array than its iteration"),
            ("#.fallback", "a field reads another array than its iteration")):
        descriptor = {"display": {"formats": {"Order(": {
            "intent": "Order", "fields": [{
                "path": "offer.[]", "label": "Item", "fields": [
                    {"path": "amount", "label": "Amount",
                     "format": "tokenAmount",
                     "params": {"tokenPath": token_path}}]}]}}}}
        program = _unchecked(compile_eip712, descriptor, typed)
        sections = _sections(program)
        display = sections[7]
        count = int.from_bytes(display[:2], "big")
        assert [display[2 + i * 8] for i in range(count)] == [
            1, 7, 5, 4, 6, 8, 10]
        if not capabilities["typed_iteration"]:
            refusal = "iteration is not executed here"
        _firmware_validate(program, refusal, capabilities)
    # The release interpreter refuses every typed iteration.
    descriptor = {"display": {"formats": {"Order(": {
        "intent": "Order", "fields": [{
            "path": "offer.[].amount", "label": "Amount", "format": "raw"}]}}}}
    assert device_refusal(_unchecked(compile_eip712, descriptor, typed)) == (
        "iteration is not executed here")


def test_trailing_data_flag_is_header_byte_6_for_calldata_only():
    _requires_firmware("7.17.0")  # 7.16 refuses calldata after the arguments
    signature = "deposit(uint256 assets)"
    descriptor = {"display": {"formats": {signature: {
        "intent": "Deposit", "fields": [
            {"path": "assets", "label": "Assets", "format": "raw"}]}}}}
    address = "0x" + "11" * 20
    plain = compile_calldata(descriptor, signature, 1, address)
    tagged = compile_calldata(descriptor, signature, 1, address,
                              trailing_data=True)
    assert plain[6] == 0 and tagged[6] == 1
    assert plain[:6] + plain[7:] == tagged[:6] + tagged[7:]
    _firmware_validate(tagged)
    typed = {
        "types": {"EIP712Domain": [{"name": "chainId", "type": "uint256"}],
                  "Mail": [{"name": "a", "type": "uint256"}]},
        "primaryType": "Mail", "domain": {"chainId": 1},
        "message": {"a": 1}}
    with pytest.raises(ValueError, match="trailing data"):
        compile_eip712({"display": {"formats": {"Mail(uint256 a)": {
            "intent": "Mail", "fields": []}}}}, typed, address=address,
            trailing_data=True)


def test_mirror_refuses_the_header_flags_the_device_refuses():
    # Byte 6 holds TRAILING_DATA alone, and only a calldata program may set
    # it: the mirror refuses every other value as the device does.
    _requires_firmware("7.17.0")  # 7.16 accepts byte 6 = 1 on any kind
    signature = "deposit(uint256 assets)"
    calldata = compile_calldata({"display": {"formats": {signature: {
        "intent": "Deposit", "fields": [
            {"path": "assets", "label": "Assets", "format": "raw"}]}}}},
        signature, 1, "0x" + "11" * 20)
    typed = compile_eip712({"display": {"formats": {"Mail(uint256 a)": {
        "intent": "Mail", "fields": [
            {"path": "a", "label": "A", "format": "raw"}]}}}}, {
        "types": {"EIP712Domain": [{"name": "chainId", "type": "uint256"}],
                  "Mail": [{"name": "a", "type": "uint256"}]},
        "primaryType": "Mail", "domain": {"chainId": 1},
        "message": {"a": 1}}, address="0x" + "11" * 20)
    flagged = lambda program, flags: program[:6] + bytes([flags]) + program[7:]
    refusal = "program header flags are not executed"
    for flags in (2, 3, 0x80):
        _firmware_validate(flagged(calldata, flags), refusal)
    _firmware_validate(typed)
    _firmware_validate(flagged(typed, 1), refusal)


def _formatter_flags_offset(program, index):
    """Where formatter `index`'s flags byte sits in `program`."""
    offset = HEADER_SIZE
    for _ in range(program[178]):
        kind = program[offset]
        length = struct.unpack(">I", program[offset + 1:offset + 5])[0]
        if kind == 6:
            at = offset + 5 + 2
            for _ in range(index):
                at += 3 + 4 * program[at + 2]
            return at + 1
        offset += 5 + length
    raise AssertionError("no formatter table")


def test_717_settlement_roles_are_a_typed_data_opt_in():
    # Each field may name its role in an order ("settlement": type, id,
    # amount, to; an item without "to" is given); any role sets header flag
    # SETTLEMENT, which only typed data may carry, and the device then shows
    # what the signer receives, net of what it gives.
    _requires_firmware("7.17.0")
    reported = common.device_capabilities()
    if reported is not None and "erc7730-typed-settlement" not in reported:
        pytest.skip("Staged release tree does not yet provide capability: "
                    "erc7730-typed-settlement")
    capabilities, _ = _registry_target()
    typed = {
        "types": {
            "EIP712Domain": [{"name": "chainId", "type": "uint256"},
                             {"name": "verifyingContract", "type": "address"}],
            "Item": [{"name": "kind", "type": "uint8"},
                     {"name": "token", "type": "address"},
                     {"name": "id", "type": "uint256"},
                     {"name": "amount", "type": "uint256"},
                     {"name": "to", "type": "address"}],
            "Order": [{"name": "give", "type": "Item[]"},
                      {"name": "get", "type": "Item[]"}]},
        "primaryType": "Order",
        "domain": {"chainId": 1, "verifyingContract": "0x" + "11" * 20},
        "message": {"give": [], "get": []}}

    def descriptor(roles=True, amount_role="amount", give_kind="raw"):
        role = lambda name, params=None: dict(
            params or {}, **({"settlement": name} if roles else {}))
        amount = {"path": "amount", "label": "Amount",
                  "format": "tokenAmount",
                  "params": role(amount_role, {"tokenPath": "token"})}
        return {"metadata": {"enums": {"kind": {"0": "Coin", "1": "Token"}}},
                "display": {"formats": {"Order(": {
                    "intent": "Order", "fields": [
                        {"path": "give.[]", "label": "Give", "fields": [
                            {"path": "kind", "label": "Kind",
                             "format": give_kind,
                             "params": role("type", {
                                 "$ref": "$.metadata.enums.kind"}
                                 if give_kind == "enum" else {})}]},
                        {"path": "get.[]", "label": "Get", "fields": [
                            {"path": "kind", "label": "Kind",
                             "format": "enum", "params": role("type", {
                                 "$ref": "$.metadata.enums.kind"})},
                            {"path": "id", "label": "Id", "format": "raw",
                             "params": role("id")},
                            amount,
                            {"path": "to", "label": "To",
                             "format": "addressName",
                             "params": role("to", {"recipient": True})}]}]}}}}

    program = compile_eip712(descriptor(), typed, capabilities=EXTENDED_CAPABILITIES)
    assert program[6] == SETTLEMENT
    # One formatter per field, in field order; "to" keeps RECIPIENT.
    flags = [program[_formatter_flags_offset(program, i)] for i in range(5)]
    assert flags == [SETTLE_FLAGS["type"], SETTLE_FLAGS["type"],
                     SETTLE_FLAGS["id"], SETTLE_FLAGS["amount"],
                     SETTLE_FLAGS["to"] | 1]
    # A role the kind cannot hold, or an unknown role, does not compile.
    with pytest.raises(ValueError, match="settlement id does not apply"):
        compile_eip712(descriptor(amount_role="id"), typed)
    with pytest.raises(ValueError, match="unknown settlement role"):
        compile_eip712(descriptor(amount_role="price"), typed)
    # "give" is no role: an item without a recipient is given, and the device
    # must read it to net it.
    with pytest.raises(ValueError, match="unknown settlement role"):
        compile_eip712(descriptor(amount_role="give"), typed)
    # Calldata never settles.
    with pytest.raises(ValueError, match="settlement applies to typed data"):
        compile_calldata({"display": {"formats": {"f(uint256 a)": {
            "intent": "F", "fields": [{"path": "a", "label": "A",
                                       "format": "raw",
                                       "params": {"settlement": "id"}}]}}}},
            "f(uint256 a)", 1, "0x" + "11" * 20)
    with pytest.raises(DeviceCannotExecute, match="settlement is not executed"):
        compile_eip712(descriptor(), typed)
    if not capabilities["settlement"]:
        _firmware_validate(program, "settlement is not executed", capabilities)
        return
    _firmware_validate(program, capabilities=capabilities)
    enum_program = compile_eip712(descriptor(give_kind="enum"), typed,
                                  capabilities=capabilities)
    _firmware_validate(enum_program, capabilities=capabilities)
    # No role, no flag: the program is the 7.17 one.
    plain = compile_eip712(descriptor(roles=False), typed, capabilities=capabilities)
    assert plain[6] == 0
    _firmware_validate(plain, capabilities=capabilities)
    # The device refuses a role without the header flag, and two roles on one
    # field; the mirror says why.
    refusal = "a settlement role needs the header flag, one per field"
    _firmware_validate(program[:6] + bytes([0]) + program[7:], refusal, capabilities)
    two = bytearray(program)
    two[_formatter_flags_offset(program, 2)] |= SETTLE_FLAGS["type"]
    _firmware_validate(bytes(two), refusal, capabilities)
    # Flag 4 (an earlier draft's "give") is no flag on any kind.
    four = bytearray(program)
    four[_formatter_flags_offset(program, 0)] = 4
    _firmware_validate(bytes(four), "formatter kind 1 flags are not executed", capabilities)


def test_717_settlement_roles_read_every_element():
    # The device refuses a settlement role whose value path reads one element
    # picked from an array: Seaport's offer.[0] alone would leave every other
    # item given off the settlement screen. The mirror says why.
    _requires_firmware("7.17.0")
    import test_msg_ethereum_erc7730_settlement as settlement
    doc = settlement.MAINNET[0]
    descriptor = settlement.seaport_descriptor()
    program = compile_eip712(descriptor, doc, capabilities=EXTENDED_CAPABILITIES)
    _firmware_validate(program, capabilities=EXTENDED_CAPABILITIES)
    for field in descriptor["display"]["formats"][settlement.ORDER_FORMAT][
            "fields"]:
        if field["path"] == "offer.[]":
            field["path"] = "offer.[0]"
    picked = _unchecked(compile_eip712, descriptor, doc,
                        capabilities=EXTENDED_CAPABILITIES)
    _firmware_validate(picked,
                       "a settlement role reads every element of an array",
                       EXTENDED_CAPABILITIES)
    # Control: the same pick without roles is an ordinary field.
    plain = settlement.seaport_descriptor(roles=False)
    for field in plain["display"]["formats"][settlement.ORDER_FORMAT]["fields"]:
        if field["path"] == "offer.[]":
            field["path"] = "offer.[0]"
    _firmware_validate(compile_eip712(plain, doc,
                                      capabilities=EXTENDED_CAPABILITIES),
                       capabilities=EXTENDED_CAPABILITIES)


def test_mirror_applies_the_devices_abi_and_text_limits():
    # Each shape the device refuses at preload is refused by the mirror too,
    # and a neighbour inside the limit is accepted by both.
    address = "0x" + "11" * 20
    for length, refusal in ((64, None),
                            (65, "an ABI array exceeds the device limit")):
        signature = "f(uint256[%d] a,uint256 b)" % length
        descriptor = {"display": {"formats": {signature: {
            "intent": "F", "fields": [
                {"path": "b", "label": "B", "format": "raw"}]}}}}
        _firmware_validate(_unchecked(compile_calldata, descriptor, signature,
                                      1, address), refusal)
    for label, refusal in (("Line one", None),
                           ("Line\none", "a program string is not printable text"),
                           ("Tab\there", "a program string is not printable text"),
                           ("Del\x7f", "a program string is not printable text")):
        descriptor = {"display": {"formats": {"f(uint256 a)": {
            "intent": "F", "fields": [
                {"path": "a", "label": label, "format": "raw"}]}}}}
        _firmware_validate(_unchecked(compile_calldata, descriptor,
                                      "f(uint256 a)", 1, address), refusal)


def test_signed_enum_keys_are_minimal_twos_complement():
    # -128 fits one byte (0x80); the device refuses a longer encoding.
    for signature, key in (("f(int8 side)", -128), ("f(int16 side)", -32768),
                           ("f(int16 side)", -129), ("f(int8 side)", 127)):
        descriptor = {
            "metadata": {"enums": {"side": {str(key): "Edge", "1": "Long"}}},
            "display": {"formats": {signature: {
                "intent": "F", "fields": [{
                    "path": "side", "label": "Side", "format": "enum",
                    "params": {"$ref": "$.metadata.enums.side"}}]}}}}
        _firmware_validate(compile_calldata(descriptor, signature, 1,
                                            "0x" + "11" * 20), None)

def test_iteration_binds_every_formatter_path_to_its_array():
    signature = (
        "batch((uint256 amount,address token)[] items,address[] other,"
        "address fallback)")
    for token_path, refusal in (
            ("items.[].token", None),
            ("other.[]", "a field reads another array than its iteration"),
            ("fallback", "a field reads another array than its iteration")):
        descriptor = {"display": {"formats": {signature: {
            "intent": "Batch", "fields": [{
                "path": "items.[].amount", "label": "Amount",
                "format": "tokenAmount",
                "params": {"tokenPath": token_path}}]}}}}
        program = _unchecked(compile_calldata, descriptor, signature, 1,
                             "0x" + "11" * 20)
        _firmware_validate(program, refusal)
        if refusal:
            with pytest.raises(DeviceCannotExecute, match=refusal):
                compile_calldata(descriptor, signature, 1, "0x" + "11" * 20)


def test_signer_constant_is_not_an_intent_value():
    signature = "pay(address recipient)"
    descriptor = {"display": {"formats": {signature: {
        "intent": "Pay", "fields": [
            {"value": "Signer claim", "label": "Claim", "format": "raw"}]}}}}
    program = bytearray(_unchecked(compile_calldata, descriptor, signature,
                                  1, "0x" + "11" * 20))
    _firmware_validate(bytes(program))  # a signer-owned field is allowed
    offset = HEADER_SIZE
    while offset < len(program):
        kind = program[offset]
        length = struct.unpack_from(">I", program, offset + 1)[0]
        if kind == 7:
            instruction = offset + 5 + 2 + 8
            assert program[instruction] == 4
            formatter = struct.unpack_from(">H", program, instruction + 4)[0]
            program[instruction:instruction + 8] = struct.pack(
                ">BBHHH", 3, 0, formatter, 0xffff, 0xffff)
            break
        offset += 5 + length
    else:
        pytest.fail("display section missing")
    _firmware_validate(bytes(program),
                       "a signer constant cannot be an intent value")


def test_encode_type_finds_struct_dependency_through_every_array_dimension():
    types = {
        "Group": [{"name": "people", "type": "Person[2][][4]"}],
        "Person": [{"name": "name", "type": "string"}],
    }
    assert eip712_encode_type("Group", types) == (
        "Group(Person[2][][4] people)Person(string name)")


def test_717_embedded_call_in_an_iteration_may_name_one_callee():
    # multicall(bytes[]): every element calls the contract itself (@.to).
    # The callee is one value for every element, not a second array.
    capabilities, _ = _registry_target()
    signature = "multicall(bytes[] data)"
    address = "0x" + "11" * 20
    for callee, refusal in (
            ("@.to", None if capabilities["embedded_scalar_arguments"] else
             "a field reads another array than its iteration"),
            ("calls", "a field reads another array than its iteration")):
        sig = signature if callee == "@.to" else (
            "multicall(bytes[] data,address[] calls)")
        descriptor = {"display": {"formats": {sig: {
            "intent": "Multicall", "fields": [{
                "path": "data.[]", "label": "Call", "format": "calldata",
                "params": {"calleePath": callee if callee == "@.to"
                           else "calls.[]"}}]}}}}
        program = _unchecked(compile_calldata, descriptor, sig, 1, address)
        # A parallel callee array stays refused (D10); only a scalar is new.
        _firmware_validate(program, refusal, capabilities)
        if refusal is None:
            assert compile_calldata(descriptor, sig, 1, address,
                                    capabilities=capabilities) == program
        else:
            with pytest.raises(DeviceCannotExecute):
                compile_calldata(descriptor, sig, 1, address, capabilities=capabilities)
    # Another formatter still may not read a scalar inside an iteration.
    descriptor = {"display": {"formats": {
        "batch(uint256[] amounts,address token)": {
            "intent": "Batch", "fields": [{
                "path": "amounts.[]", "label": "Amount",
                "format": "tokenAmount", "params": {"tokenPath": "token"}}]}}}}
    _firmware_validate(_unchecked(
        compile_calldata, descriptor,
        "batch(uint256[] amounts,address token)", 1, address),
        "a field reads another array than its iteration")


def test_717_constraint_flags_are_formatter_byte_1():
    # "recipient" (addressName) and "equalsTxValue" (amount, calldata only)
    # set formatter flags RECIPIENT (1) and TX_VALUE (2); the device refuses
    # any other flag on any other formatter, as the mirror does.
    _requires_firmware("7.17.0")
    signature = "order(address receiver,uint256 sell)"
    address = "0x" + "11" * 20
    descriptor = {"display": {"formats": {signature: {
        "intent": "Order", "fields": [
            {"path": "receiver", "label": "Receiver", "format": "addressName",
             "params": {"recipient": True}},
            {"path": "sell", "label": "Sell", "format": "amount",
             "params": {"equalsTxValue": True}}]}}}}
    capabilities, _ = _registry_target()
    program = compile_calldata(descriptor, signature, 1, address,
                               capabilities=EXTENDED_CAPABILITIES)
    refusal = None if capabilities["formatter_flags"] else (
        "formatter kind 10 flags are not executed")
    _firmware_validate(program, refusal, capabilities)
    formatters = _sections(program)[6]
    assert formatters[2:5] == bytes([10, 1, 1])
    assert formatters[9:12] == bytes([2, 2, 1])
    # Swap the flags: RECIPIENT on an amount, TX_VALUE on an addressName.
    swapped = bytearray(program)
    at = program.index(formatters)
    swapped[at + 3], swapped[at + 10] = 2, 1
    _firmware_validate(bytes(swapped),
                       "formatter kind 10 flags are not executed", capabilities)
    for bad in ({"path": "receiver", "label": "R", "format": "raw",
                 "params": {"recipient": True}},
                {"path": "sell", "label": "S", "format": "raw",
                 "params": {"equalsTxValue": True}}):
        with pytest.raises(ValueError):
            compile_calldata({"display": {"formats": {signature: {
                "intent": "Order", "fields": [bad]}}}}, signature, 1, address)
    typed = {
        "types": {"EIP712Domain": [{"name": "chainId", "type": "uint256"}],
                  "Mail": [{"name": "a", "type": "uint256"}]},
        "primaryType": "Mail", "domain": {"chainId": 1},
        "message": {"a": 1}}
    with pytest.raises(ValueError, match="equalsTxValue"):
        compile_eip712({"display": {"formats": {"Mail(uint256 a)": {
            "intent": "Mail", "fields": [
                {"path": "a", "label": "A", "format": "amount",
                 "params": {"equalsTxValue": True}}]}}}}, typed,
            address=address)


TWAP_SIGNATURE = (
    "createWithContext((address handler,bytes32 salt,"
    "blob(address sellToken,address buyToken,uint256 partSellAmount) staticInput) params,"
    "address factory,bytes data,bool dispatch)")
TWAP_DESCRIPTOR = {"display": {"formats": {TWAP_SIGNATURE: {
    "intent": "Create CoW TWAP order", "fields": [
        {"path": "params.handler", "label": "Order type", "format": "addressName"},
        {"path": "params.staticInput.buyToken", "label": "Buy token", "format": "addressName"},
        {"path": "params.staticInput.partSellAmount", "label": "Sell per part",
         "format": "tokenAmount", "params": {"tokenPath": "params.staticInput.sellToken"}}]}}}}
COMPOSABLE_COW = bytes.fromhex("fdaFc9d1902f4e0b84f65F49f244b32b31013b74")


def test_a_bytes_blob_is_plain_bytes_in_the_selector_and_a_tuple_in_paths():
    # createWithContext((address,bytes32,bytes),address,bytes,bool)
    program = compile_calldata(TWAP_DESCRIPTOR, TWAP_SIGNATURE, 1, COMPOSABLE_COW,
                               capabilities=EXTENDED_CAPABILITIES)
    assert program[38:42] == bytes.fromhex("0d0d9800")
    assert keccak256(b"createWithContext((address,bytes32,bytes),address,bytes,bool)")[:4] \
        == program[38:42]
    assert device_refusal(program, EXTENDED_CAPABILITIES) is None


def test_a_bytes_blob_needs_the_target_capability():
    with pytest.raises(DeviceCannotExecute, match="bytes-as-ABI blob"):
        compile_calldata(TWAP_DESCRIPTOR, TWAP_SIGNATURE, 1, COMPOSABLE_COW)


def test_a_bytes_blob_holds_only_leaf_words():
    for members in ("(address a,bytes b)", "(address[] a)", "((address a) b)", "()"):
        with pytest.raises(ValueError):
            parse_function_signature("f(blob%s x)" % members)
    with pytest.raises(ValueError):
        parse_function_signature("f(blob(uint256 a)[] x)")


def test_a_bytes_blob_is_decided_by_the_firmware_verifier():
    program = compile_calldata(TWAP_DESCRIPTOR, TWAP_SIGNATURE, 1, COMPOSABLE_COW,
                               capabilities=EXTENDED_CAPABILITIES)
    if os.environ.get("ERC7730_FIRMWARE_VALIDATOR"):
        assert _firmware_accepts(program)
        # The same program with the blob's tuple holding a dynamic member, or
        # with two children, is not a program the device accepts.
        abi = _abi_offset(program)
        nodes = struct.unpack(">H", program[abi:abi + 2])[0]
        kinds = [program[abi + 2 + 9 * i] for i in range(nodes)]
        blob = kinds.index(10)
        tuple_index = struct.unpack(">H", program[abi + 2 + 9 * blob + 3:abi + 2 + 9 * blob + 5])[0]
        first = struct.unpack(">H", program[abi + 2 + 9 * tuple_index + 3:abi + 2 + 9 * tuple_index + 5])[0]
        dynamic = bytearray(program)
        dynamic[abi + 2 + 9 * first] = 6          # a bytes member
        assert not _firmware_accepts(bytes(dynamic))
        two = bytearray(program)
        two[abi + 2 + 9 * blob + 5:abi + 2 + 9 * blob + 7] = (2).to_bytes(2, "big")
        assert not _firmware_accepts(bytes(two))
        # Its child must be a tuple.
        not_tuple = bytearray(program)
        not_tuple[abi + 2 + 9 * tuple_index] = 3
        assert not _firmware_accepts(bytes(not_tuple))


def _abi_offset(program):
    offset = HEADER_SIZE
    for _ in range(program[178]):
        kind = program[offset]
        length = struct.unpack(">I", program[offset + 1:offset + 5])[0]
        if kind == 2:
            return offset + 5
        offset += 5 + length
    raise AssertionError("no ABI section")


V3_EXACT_INPUT = ("exactInput((bytes path,address recipient,uint256 deadline,"
                  "uint256 amountIn,uint256 amountOutMinimum) params)")


def _v3_path_descriptor(fields):
    return {"display": {"formats": {V3_EXACT_INPUT: {
        "intent": "Swap", "fields": fields}}}}


def test_alpha_v3_path_formatter_and_path_end_tokens():
    """uniswapV3Path (kind 16) shows a packed path; a tokenAmount sliced from
    its first or last 20 bytes names that end as its token (a bytes token is
    the first; formatter flag V3_PATH_LAST 128 the last, alpha (EXTENDED))."""
    descriptor = _v3_path_descriptor([
        {"path": "params.path", "label": "Path", "format": "uniswapV3Path"},
        {"path": "params.amountIn", "label": "Spend", "format": "tokenAmount",
         "params": {"tokenPath": "params.path.[0:20]"}},
        {"path": "params.amountOutMinimum", "label": "Receive at least",
         "format": "tokenAmount",
         "params": {"tokenPath": "params.path.[-20:]"}}])
    contract = "0xe592427a0aece92de3edee1f18e0157c05861564"
    program = compile_calldata(descriptor, V3_EXACT_INPUT, 1, contract,
                               capabilities=EXTENDED_CAPABILITIES)
    assert device_refusal(program, EXTENDED_CAPABILITIES) is None
    # The release mirror runs kind 16 but not the path-end flags.
    assert device_refusal(program) == "formatter kind 3 flags are not executed"
    if os.environ.get("ERC7730_FIRMWARE_VALIDATOR"):
        assert _firmware_accepts(program)
    # A slice of anything but a bytes path stays a slice step (not executed).
    other = _v3_path_descriptor([
        {"path": "params.amountIn", "label": "Spend", "format": "tokenAmount",
         "params": {"tokenPath": "params.recipient.[0:20]"}}])
    with pytest.raises(DeviceCannotExecute):
        compile_calldata(other, V3_EXACT_INPUT, 1, contract,
                         capabilities=EXTENDED_CAPABILITIES)
    # uniswapV3Path takes bytes only.
    wrong = _v3_path_descriptor([
        {"path": "params.recipient", "label": "Path", "format": "uniswapV3Path"}])
    with pytest.raises(DeviceCannotExecute):
        compile_calldata(wrong, V3_EXACT_INPUT, 1, contract,
                         capabilities=EXTENDED_CAPABILITIES)
