"""ERC-7730 descriptors for LI.FI Diamond entry points and Relay depository
deposits (alpha bridges-relay-lifi coverage).

Every function here returns an ordinary descriptor for erc7730_compiler: no
signer, no chain data. Signatures come from the LI.FI Diamond's own sources
(github.com/lifinance/contracts, facets' ABIs) and were matched by selector
against the deployed Diamond's DiamondLoupe facets() on each chain.
"""

LIFI_DIAMOND = "0x1231DEB6f5749EF6cE6943a275A1D3E7486F4EaE"
RELAY_DEPOSITORY = "0x4cD00E387622C35bDDB9b4c962C136462338BC31"
NATIVE = "0x0000000000000000000000000000000000000000"

SWAP_DATA = ("(address callTo,address approveTo,address sendingAssetId,"
             "address receivingAssetId,uint256 fromAmount,bytes callData,"
             "bool requiresDeposit)")
BRIDGE_DATA = ("(bytes32 transactionId,string bridge,string integrator,"
               "address referrer,address sendingAssetId,address receiver,"
               "uint256 minAmount,uint256 destinationChainId,"
               "bool hasSourceSwaps,bool hasDestinationCall)")

# LI.FI chain ids that are not EVM chain ids, and the common EVM ones. An enum
# holds at most 16 entries; an id outside it shows as "<id> (unmapped)".
CHAIN_NAMES = {
    "1": "Ethereum", "10": "Optimism", "56": "BNB Chain", "100": "Gnosis",
    "137": "Polygon", "8453": "Base", "42161": "Arbitrum",
    "43114": "Avalanche", "59144": "Linea", "534352": "Scroll",
    "324": "zkSync Era", "81457": "Blast", "1151111081099710": "Solana",
    "20000000000001": "Bitcoin", "9270000000000000": "Sui",
    "999": "HyperEVM",
}

SOURCE = "Wallet pays"


def _sell_token(prefix, fields_extra=()):
    return {"path": prefix + "fromAmount", "label": "Sells",
            "format": "tokenAmount",
            "params": {"tokenPath": prefix + "sendingAssetId",
                       "nativeCurrencyAddress": [NATIVE]}}


def swap_step_group(array):
    """Every swap step is shown: a step may pull its own tokens from the
    wallet (requiresDeposit), so showing only the first would hide them.
    Paths inside the group are relative to the array element."""
    return {"path": array + ".[]", "label": "Swap step", "fields": [
        {"path": "fromAmount", "label": "Sells", "format": "tokenAmount",
         "params": {"tokenPath": "sendingAssetId",
                    "nativeCurrencyAddress": [NATIVE]}},
        {"path": "receivingAssetId", "label": "Buys token (0x0 is native)",
         "format": "addressName"},
        {"path": "requiresDeposit", "label": "Taken from wallet",
         "format": "raw"},
        {"path": "callTo", "label": "Exchange contract",
         "format": "addressName"},
    ]}


def swap_single_fields(array="_swapData"):
    p = array + "."
    return [
        {"path": p + "fromAmount", "label": "Sells", "format": "tokenAmount",
         "params": {"tokenPath": p + "sendingAssetId",
                    "nativeCurrencyAddress": [NATIVE]}},
        {"path": p + "receivingAssetId", "label": "Buys token (0x0 is native)",
         "format": "addressName"},
        {"path": p + "requiresDeposit", "label": "Taken from wallet",
         "format": "raw"},
        {"path": p + "callTo", "label": "Exchange contract",
         "format": "addressName"},
    ]


def lifi_swap(name, multiple, native_in, native_out):
    """GenericSwapFacetV3.swapTokens{Single,Multiple}V3{ERC20,Native}To{...}."""
    arr = "_swapData"
    sig = ("%s(bytes32 _transactionId,string _integrator,string _referrer,"
           "address _receiver,uint256 _minAmountOut,%s _swapData)" %
           (name, SWAP_DATA + ("[]" if multiple else "")))
    fields = []
    if native_in:
        fields.append({"path": "@.value", "label": "Native value attached",
                       "format": "amount"})
    fields.extend([swap_step_group(arr)] if multiple
                  else swap_single_fields(arr))
    last = arr + (".[-1]" if multiple else "")
    if native_out:
        fields.append({"path": "_minAmountOut", "label": "Receives at least",
                       "format": "amount"})
    else:
        fields.append({"path": "_minAmountOut", "label": "Receives at least",
                       "format": "tokenAmount",
                       "params": {"tokenPath": last + ".receivingAssetId",
                                  "nativeCurrencyAddress": [NATIVE]}})
    fields.append({"path": "_receiver", "label": "Receiver",
                   "format": "addressName", "params": {"recipient": True}})
    return sig, {"display": {"formats": {sig: {
        "intent": "Swap on the same chain", "fields": fields}}}}


LIFI_SWAPS = {
    "swapTokensSingleV3ERC20ToERC20": (False, False, False),
    "swapTokensSingleV3ERC20ToNative": (False, False, True),
    "swapTokensSingleV3NativeToERC20": (False, True, False),
    "swapTokensMultipleV3ERC20ToERC20": (True, False, False),
    "swapTokensMultipleV3ERC20ToNative": (True, False, True),
    "swapTokensMultipleV3NativeToERC20": (True, True, False),
}


def lifi_swap_for(name):
    return lifi_swap(name, *LIFI_SWAPS[name])


# ---------------------------------------------------------------- LI.FI bridges
def _split_top(text):
    parts, depth, cur = [], 0, ""
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    if cur:
        parts.append(cur)
    return parts


def _params(signature):
    inner = signature[signature.index("(") + 1:signature.rindex(")")]
    return [p.strip() for p in _split_top(inner)]


def _tuple_fields(param):
    """(type, name) of the direct members of a named tuple parameter, or []."""
    body = param.strip()
    if not body.startswith("("):
        return []
    depth, end = 0, 0
    for i, ch in enumerate(body):
        depth += ch == "("
        depth -= ch == ")"
        if depth == 0:
            end = i
            break
    result = []
    for member in _split_top(body[1:end]):
        member = member.strip()
        kind, _, name = member.rpartition(" ")
        result.append((kind, name))
    return result


def _param_name(param):
    return param.rpartition(" ")[2]


# bytes32 / bytes members of a bridge's own data that name where the funds are
# delivered. They are shown as the raw bytes; a bytes32 also as the Solana
# address those 32 bytes are, because LI.FI bridges to Solana through them.
RECEIVER_MEMBERS = ("nonEVMReceiver", "nonEvmReceiver", "receiverAddress",
                    "recipient", "receiver")


def lifi_bridge(named_signature):
    """Descriptor for startBridgeTokensVia<X>(BridgeData, <X>Data) and
    swapAndStartBridgeTokensVia<X>(BridgeData, SwapData[], <X>Data)."""
    name = named_signature[:named_signature.index("(")]
    params = _params(named_signature)
    swaps = name.startswith("swapAndStart")
    bridge = _param_name(params[0])
    fields = []
    if swaps:
        # Native in: the wallet sends the transaction value.
        fields.append({"path": "@.value", "label": "Native value attached",
                       "format": "amount", "visible": "optional"})
        fields.append(swap_step_group(_param_name(params[1])))
        fields.append({"path": bridge + ".minAmount",
                       "label": "Bridges at least", "format": "tokenAmount",
                       "params": {"tokenPath": bridge + ".sendingAssetId",
                                  "nativeCurrencyAddress": [NATIVE]}})
    else:
        fields.append({"path": bridge + ".minAmount", "label": "Bridges",
                       "format": "tokenAmount",
                       "params": {"tokenPath": bridge + ".sendingAssetId",
                                  "nativeCurrencyAddress": [NATIVE]}})
    fields.append({"path": bridge + ".destinationChainId",
                   "label": "Destination chain", "format": "enum",
                   "params": {"$ref": "$.metadata.enums.chains"}})
    fields.append({"path": bridge + ".receiver", "label": "Receiver",
                   "format": "addressName", "params": {"recipient": True}})
    extra = params[-1] if len(params) > (2 if swaps else 1) else None
    if extra:
        data = _param_name(extra)
        members = [(k, m, data + "." + m) for k, m in _tuple_fields(extra)]
        # one level down: Stargate keeps its receiver in sendParams.to
        for kind, member in _tuple_fields(extra):
            pass
        for k, m in _tuple_fields(extra):
            if k.startswith("(") and not k.endswith("]"):
                sub = _tuple_fields(k + " " + m)
                members += [(sk, sm, data + "." + m + "." + sm)
                            for sk, sm in sub if sm == "to"]
        for kind, member, path in members:
            if member in RECEIVER_MEMBERS or member == "to":
                fields.append({"path": path,
                               "label": "Bridge receiver (raw)",
                               "format": "raw"})
                if kind == "bytes32":
                    fields.append({"path": path,
                                   "label": "Bridge receiver if Solana",
                                   "format": "solanaAddress"})
    fields.append({"path": bridge + ".hasDestinationCall",
                   "label": "Runs a call on arrival", "format": "raw"})
    descriptor = {"metadata": {"enums": {"chains": CHAIN_NAMES}},
                  "display": {"formats": {named_signature: {
                      "intent": "Bridge tokens", "fields": fields}}}}
    return named_signature, descriptor


# ------------------------------------------------------------------- Relay
# RelayDepository (CREATE2: one address on every chain, 8,628 bytes of code on
# 1, 10, 56, 100, 137, 999, 4663, 8453, 42161 and 43114; both selectors are
# in the bytecode). The destination chain and final recipient are NOT in the
# calldata or on chain: they live in Relay's off-chain order, which `id`
# names. The definitions say so on the device.
RELAY_DEPOSITORY_CHAINS = (1, 10, 56, 100, 137, 999, 4663, 8453, 42161, 43114)
RELAY_NATIVE_SIG = "depositNative(address depositor,bytes32 id)"
RELAY_ERC20_SIG = ("depositErc20(address depositor,address token,"
                   "uint256 amount,bytes32 id)")
ORDER_LABEL = "Relay order id (destination not in it)"


def relay_deposit_native():
    return RELAY_NATIVE_SIG, {"display": {"formats": {RELAY_NATIVE_SIG: {
        "intent": "Deposit into Relay for a bridge",
        "fields": [
            {"path": "@.value", "label": "Deposits", "format": "amount"},
            {"path": "depositor", "label": "Credited to",
             "format": "addressName", "params": {"recipient": True}},
            {"path": "id", "label": ORDER_LABEL, "format": "raw"}]}}}}


def relay_deposit_erc20():
    return RELAY_ERC20_SIG, {"display": {"formats": {RELAY_ERC20_SIG: {
        "intent": "Deposit into Relay for a bridge",
        "fields": [
            {"path": "amount", "label": "Deposits", "format": "tokenAmount",
             "params": {"tokenPath": "token",
                        "nativeCurrencyAddress": [NATIVE]}},
            {"path": "depositor", "label": "Credited to",
             "format": "addressName", "params": {"recipient": True}},
            {"path": "id", "label": ORDER_LABEL, "format": "raw"}]}}}}


# Relay router v3 (0x0729..., identical 7,185-byte code on every chain):
# multicall((address to,bool allowFailure,uint256 value,bytes data)[] calls,
# address refundTo,address nftRecipient,bytes metadata). Used when the origin
# needs a swap first (Avalanche and Gnosis native origins in live quotes).
RELAY_ROUTER = "0x0729e2a4716d9f7dd17858d5d504426d228697f7"
RELAY_MULTICALL_SIG = ("multicall((address to,bool allowFailure,uint256 value,"
                       "bytes data)[] calls,address refundTo,"
                       "address nftRecipient,bytes metadata)")


def relay_router_multicall():
    return RELAY_MULTICALL_SIG, {"display": {"formats": {
        RELAY_MULTICALL_SIG: {
            "intent": "Relay router: run these calls",
            "fields": [
                {"path": "calls.[]", "label": "Call", "fields": [
                    {"path": "to", "label": "Calls contract",
                     "format": "addressName"},
                    {"path": "value", "label": "Sends", "format": "amount"},
                    {"path": "allowFailure", "label": "May fail silently",
                     "format": "raw"},
                    {"path": "data", "label": "Call data (not decoded)",
                     "format": "raw"}]},
                {"path": "refundTo", "label": "Refunds to",
                 "format": "addressName", "params": {"recipient": True}},
                {"path": "nftRecipient", "label": "NFTs to",
                 "format": "addressName", "params": {"recipient": True}}]}}}}


# Round 2: the router's calls, each clear-signed as an embedded call (formatter
# 13) against its own definition, nested at most ERC7730_EMBED_MAX_DEPTH deep.
# A call with no definition is refused (fail closed, SRS R-1.4); the host then
# resends without definitions and the device shows its NOT VERIFIED review.
# Router v3.2 0x0729... and v3 0xb92f... share these entry points (sourcify
# RelayRouter / RelayRouterV3); the ApprovalProxy pulls tokens first.
RELAY_ROUTER_V3 = "0xb92fe925dc43a0ecde6c8b1a2709c170ec4fff4f"
RELAY_APPROVAL_PROXY = "0x5567954cd026cebfe486062cb75848e0f1c12e58"
RELAY_SOLVER = "0xf70da97812cb96acdf810712aa562db8dfa3dbef"  # an EOA
KYBER_ROUTER = "0x6131b5fae19ea4f9d964eac0408e4408b66337b5"
EEEE = "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE"  # Kyber's native marker
_CALL = "(address to,bool allowFailure,uint256 value,bytes data)[] calls"
RELAY_MULTICALL_NESTED_SIG = ("multicall(%s,address refundTo,"
                              "address nftRecipient,bytes metadata)" % _CALL)
RELAY_TRANSFER_MULTICALL_SIG = (
    "transferAndMulticall(address[] tokens,uint256[] amounts,%s,"
    "address refundTo,address nftRecipient,bytes metadata)" % _CALL)
RELAY_CLEANUP_NATIVE_SIG = ("cleanupNative(uint256 amount,address recipient,"
                            "bytes metadata)")
RELAY_CLEANUP_ERC20S_SIG = ("cleanupErc20s(address[] tokens,"
                            "address[] recipients,uint256[] amounts,"
                            "bytes metadata)")
KYBER_SWAP_SIG = (
    "swap((address callTarget,address approveTarget,bytes targetData,"
    "(address srcToken,address dstToken,address[] srcReceivers,"
    "uint256[] srcAmounts,address[] feeReceivers,uint256[] feeAmounts,"
    "address dstReceiver,uint256 amount,uint256 minReturnAmount,"
    "uint256 flags,bytes permit) desc,bytes clientData) execution)")
_ROUTER_CALLS = {"path": "calls.[]", "label": "Router call", "fields": [
    {"path": "allowFailure", "label": "Skipped if it fails",
     "format": "raw"},
    {"path": "data", "label": "Router runs", "format": "calldata",
     "params": {"calleePath": "to", "amountPath": "value"}}]}
_ROUTER_TAIL = [
    {"path": "refundTo", "label": "Leftovers refunded to (0x0 = you)",
     "format": "addressName"},
    {"path": "nftRecipient", "label": "NFTs to (0x0 = you)",
     "format": "addressName"},
    {"path": "metadata", "label": "Relay request id", "format": "raw"}]


def relay_router_nested():
    return RELAY_MULTICALL_NESTED_SIG, {"display": {"formats": {
        RELAY_MULTICALL_NESTED_SIG: {
            "intent": "Relay router: run these calls",
            "fields": [_ROUTER_CALLS] + _ROUTER_TAIL}}}}


def relay_transfer_and_multicall():
    return RELAY_TRANSFER_MULTICALL_SIG, {"display": {"formats": {
        RELAY_TRANSFER_MULTICALL_SIG: {
            "intent": "Relay: move tokens to the router, run its calls",
            "fields": [
                {"path": "tokens.[]", "label": "Token taken from you",
                 "format": "addressName"},
                {"path": "amounts.[]", "label": "Base units taken",
                 "format": "raw"},
                _ROUTER_CALLS] + _ROUTER_TAIL}}}}


def relay_cleanup_native():
    return RELAY_CLEANUP_NATIVE_SIG, {"display": {"formats": {
        RELAY_CLEANUP_NATIVE_SIG: {
            "intent": "Router pays out native coin",
            "fields": [
                {"path": "amount", "label": "Pays (0 = all it holds)",
                 "format": "amount"},
                {"path": "recipient", "label": "To (0x0 = the caller)",
                 "format": "addressName", "params": {"recipient": True}},
                {"path": "metadata", "label": "Relay request id",
                 "format": "raw"}]}}}}


def relay_cleanup_erc20s():
    return RELAY_CLEANUP_ERC20S_SIG, {"display": {"formats": {
        RELAY_CLEANUP_ERC20S_SIG: {
            "intent": "Router pays out tokens",
            "fields": [
                {"path": "tokens.[]", "label": "Token", "format": "addressName"},
                {"path": "recipients.[]", "label": "Paid to",
                 "format": "addressName", "params": {"recipient": True}},
                {"path": "amounts.[]",
                 "label": "Base units (0 = all it holds)", "format": "raw"},
                {"path": "metadata", "label": "Relay request id",
                 "format": "raw"}]}}}}


def kyber_swap():
    """KyberSwap MetaAggregationRouterV2.swap. The route (targetData) is not
    shown: the router reverts unless dstReceiver gains at least
    minReturnAmount of dstToken, and it can spend only `amount` of srcToken.
    Fees, if any, are listed."""
    d = "execution.desc."
    return KYBER_SWAP_SIG, {"display": {"formats": {KYBER_SWAP_SIG: {
        "intent": "KyberSwap swap",
        "fields": [
            {"path": "@.value", "label": "Native sent", "format": "amount"},
            {"path": d + "amount", "label": "Sells", "format": "tokenAmount",
             "params": {"tokenPath": d + "srcToken",
                        "nativeCurrencyAddress": [NATIVE, EEEE]}},
            {"path": d + "minReturnAmount", "label": "Receives at least",
             "format": "tokenAmount",
             "params": {"tokenPath": d + "dstToken",
                        "nativeCurrencyAddress": [NATIVE, EEEE]}},
            {"path": d + "dstReceiver", "label": "Output to (0x0 = caller)",
             "format": "addressName", "params": {"recipient": True}},
            {"path": d + "feeReceivers.[]", "label": "Fee receiver",
             "format": "addressName"},
            {"path": d + "feeAmounts.[]", "label": "Fee, base units",
             "format": "raw"},
            {"path": d + "flags", "label": "Kyber flags (raw)",
             "format": "raw"},
            {"path": "execution.callTarget", "label": "Route executor",
             "format": "addressName"}]}}}}


# ----------------------------------------------------- synthetic calldata
def _is_dynamic(node):
    from keepkeylib import erc7730_compiler as C
    if node.kind in (6, 7):
        return True
    if node.kind == 9:
        return node.array_length == C.ABSENT or _is_dynamic(node.children[0])
    if node.kind == 8:
        return any(_is_dynamic(c) for c in node.children)
    return False


def encode_value(node, sample):
    """ABI-encode one value of `node`. `sample(name, node)` supplies leaves."""
    from keepkeylib import erc7730_compiler as C
    if node.kind == 8:
        return encode_values(node.children, sample)
    if node.kind == 9:
        count = 2 if node.array_length == C.ABSENT else node.array_length
        body = encode_values([node.children[0]] * count, sample, names=False)
        return (count.to_bytes(32, "big") + body
                if node.array_length == C.ABSENT else body)
    if node.kind in (6, 7):
        raw = sample(node.name, node)
        return (len(raw).to_bytes(32, "big") + raw +
                bytes(-len(raw) % 32))
    return sample(node.name, node)


def encode_values(nodes, sample, names=True):
    heads, tails = [], []
    head_size = sum(32 if _is_dynamic(n) else _static_size(n) for n in nodes)
    for node in nodes:
        enc = encode_value(node, sample)
        if _is_dynamic(node):
            heads.append(("off", len(b"".join(tails))))
            tails.append(enc)
        else:
            heads.append(("val", enc))
    out = b""
    for kind, value in heads:
        out += (head_size + value).to_bytes(32, "big") if kind == "off" else value
    return out + b"".join(tails)


def _static_size(node):
    if node.kind == 8:
        return sum(_static_size(c) for c in node.children)
    if node.kind == 9:
        return node.array_length * _static_size(node.children[0])
    return 32


def sample_leaf(name, node, overrides=None):
    over = {"minAmount": 25000000, "fromAmount": 25000000,
            "destinationChainId": 42161, "_minAmountOut": 24000000,
            "hasSourceSwaps": 1, "hasDestinationCall": 0,
            "requiresDeposit": 1, "receiver": "7b3e9c1d5f8a2b4e6c0d9a1f3e5b7c9d2a4f6e81",
            "_receiver": "7b3e9c1d5f8a2b4e6c0d9a1f3e5b7c9d2a4f6e81",
            "sendingAssetId": "833589fcd6edb6e08f4c7c32d4f71b54bda02913",
            "receivingAssetId": "833589fcd6edb6e08f4c7c32d4f71b54bda02913",
            "callTo": "de2b920506ee931a6a2abdf566526220214fbbae",
            "approveTo": "de2b920506ee931a6a2abdf566526220214fbbae"}
    if overrides:
        over.update(overrides)
    value = over.get(name)
    if node.kind == 3:
        raw = bytes.fromhex(value) if isinstance(value, str) else \
            bytes.fromhex("a1" * 20)
        return bytes(12) + raw
    if node.kind == 4:
        return int(bool(value)).to_bytes(32, "big")
    if node.kind in (1, 2):
        mask = (1 << node.size) - 1
        return ((int(value) if isinstance(value, int) else 7) & mask
                ).to_bytes(32, "big")
    if node.kind == 5:
        if isinstance(value, bytes):
            return value + bytes(32 - len(value))
        return bytes([0x5a] * node.size) + bytes(32 - node.size)
    if node.kind == 6:
        return bytes.fromhex("deadbeef") + bytes(32)
    if node.kind == 7:
        return b"coverage"
    raise ValueError("leaf kind %r" % node.kind)


def synthetic_calldata(named_signature, overrides=None):
    """Selector + ABI arguments for `named_signature` with plausible leaves.
    Synthetic: it proves a definition parses and renders, not that a live
    bridge produces this shape."""
    from keepkeylib import erc7730_compiler as C
    from keepkeylib.signed_metadata import keccak256
    name, root = C.parse_function_signature(named_signature)
    canonical = name + "(" + ",".join(
        C._canonical_type(c) for c in root.children) + ")"
    args = encode_values(root.children,
                         lambda n, node: sample_leaf(n, node, overrides))
    return keccak256(canonical.encode())[:4] + args
