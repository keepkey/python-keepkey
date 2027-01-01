"""Deterministic compiler for KeepKey's bounded ERC-7730 calldata format.

The compiler intentionally emits the small authenticated instruction set
understood by firmware.  It never decodes transaction values: paths and ABI
types are compiled here, while values are decoded again by the device.
"""

from __future__ import absolute_import

import hashlib
import json
import os
import re
import struct

from .signed_metadata import keccak256


ABSENT = 0xffff
HEADER_SIZE = 179
COMPILER_ID = hashlib.sha256(b"python-keepkey:erc7730-compiler:1").digest()


def _merge_descriptor(base, overlay):
    result = dict(base)
    for key, value in overlay.items():
        if (key in result and isinstance(result[key], dict) and
                isinstance(value, dict)):
            result[key] = _merge_descriptor(result[key], value)
        else:
            result[key] = value
    return result


def load_descriptor(path, root=None, _active=()):
    """Load one descriptor and deterministically merge bounded includes."""
    path = os.path.realpath(path)
    root = os.path.realpath(root or os.path.dirname(path))
    if os.path.commonpath((root, path)) != root:
        raise ValueError("ERC-7730 include escapes registry root")
    if path in _active:
        raise ValueError("cyclic ERC-7730 include")
    if len(_active) >= 16:
        raise ValueError("ERC-7730 include depth exceeds limit")
    with open(path, "r") as source:
        descriptor = json.load(source)
    includes = descriptor.pop("includes", [])
    if isinstance(includes, str):
        includes = [includes]
    if not isinstance(includes, list):
        raise ValueError("invalid ERC-7730 includes")
    merged = {}
    for include in includes:
        if not isinstance(include, str) or not include:
            raise ValueError("invalid ERC-7730 include path")
        merged = _merge_descriptor(
            merged, load_descriptor(
                os.path.join(os.path.dirname(path), include), root,
                _active + (path,)))
    return _merge_descriptor(merged, descriptor)


def _u16(value):
    if value < 0 or value > 0xffff:
        raise ValueError("u16 overflow")
    return struct.pack(">H", value)


def _u32(value):
    if value < 0 or value > 0xffffffff:
        raise ValueError("u32 overflow")
    return struct.pack(">I", value)


def _u64(value):
    if value < 0 or value > 0xffffffffffffffff:
        raise ValueError("u64 overflow")
    return struct.pack(">Q", value)


def _i32(value):
    return struct.pack(">i", value)


def _hex_address(value):
    if not isinstance(value, str) or not value.startswith("0x"):
        raise ValueError("address must be 0x-prefixed")
    raw = bytes.fromhex(value[2:])
    if len(raw) != 20:
        raise ValueError("address must be 20 bytes")
    return raw


def _unsigned_literal(value):
    value = int(value)
    if value < 0 or value >= (1 << 256):
        raise ValueError("unsigned literal out of range")
    width = max(1, (value.bit_length() + 7) // 8)
    return value.to_bytes(width, "big")


class AbiType(object):
    def __init__(self, kind, name="", size=0, children=None,
                 array_length=None):
        self.kind = kind
        self.name = name
        self.size = size
        self.children = list(children or ())
        self.array_length = array_length


class _SignatureParser(object):
    _ident = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")

    def __init__(self, text):
        self.text = text
        self.pos = 0

    def _space(self):
        while self.pos < len(self.text) and self.text[self.pos].isspace():
            self.pos += 1

    def _take(self, token):
        self._space()
        if not self.text.startswith(token, self.pos):
            raise ValueError("expected %s at %d" % (token, self.pos))
        self.pos += len(token)

    def _name(self, required=True):
        self._space()
        match = self._ident.match(self.text, self.pos)
        if not match:
            if required:
                raise ValueError("expected identifier at %d" % self.pos)
            return ""
        self.pos = match.end()
        return match.group(0)

    def type(self):
        self._space()
        if self.pos < len(self.text) and self.text[self.pos] == "(":
            self.pos += 1
            children = []
            self._space()
            if self.pos >= len(self.text) or self.text[self.pos] != ")":
                while True:
                    child = self.type()
                    child.name = self._name(False)
                    children.append(child)
                    self._space()
                    if self.pos < len(self.text) and self.text[self.pos] == ",":
                        self.pos += 1
                        continue
                    break
            self._take(")")
            node = AbiType(8, children=children)
        else:
            token = self._name()
            if token == "blob":
                # blob(<members>): `bytes` whose payload is abi.encode of the
                # members, all of them leaf words (a TWAP's staticInput). On
                # the wire and in a selector it is plain `bytes`.
                members = self.type()
                if members.kind != 8 or not members.children or any(
                        child.kind > 5 for child in members.children):
                    raise ValueError(
                        "a blob holds a tuple of leaf (non-dynamic) members")
                node = AbiType(10, children=[members])
            elif token.startswith("uint"):
                bits = int(token[4:] or "256")
                if bits < 8 or bits > 256 or bits % 8:
                    raise ValueError("invalid uint width")
                node = AbiType(1, size=bits)
            elif token.startswith("int"):
                bits = int(token[3:] or "256")
                if bits < 8 or bits > 256 or bits % 8:
                    raise ValueError("invalid int width")
                node = AbiType(2, size=bits)
            elif token == "address":
                node = AbiType(3)
            elif token == "bool":
                node = AbiType(4)
            elif token == "bytes":
                node = AbiType(6)
            elif token.startswith("bytes"):
                width = int(token[5:])
                if width < 1 or width > 32:
                    raise ValueError("invalid bytes width")
                node = AbiType(5, size=width)
            elif token == "string":
                node = AbiType(7)
            else:
                raise ValueError("unsupported ABI type %s" % token)
        while True:
            self._space()
            if self.pos >= len(self.text) or self.text[self.pos] != "[":
                break
            self.pos += 1
            self._space()
            start = self.pos
            while self.pos < len(self.text) and self.text[self.pos].isdigit():
                self.pos += 1
            length = (ABSENT if self.pos == start
                      else int(self.text[start:self.pos]))
            self._take("]")
            node = AbiType(9, children=[node], array_length=length)
        return node

    def function(self):
        name = self._name()
        self._take("(")
        args = []
        self._space()
        if self.pos >= len(self.text) or self.text[self.pos] != ")":
            while True:
                arg = self.type()
                arg.name = self._name(False)
                args.append(arg)
                self._space()
                if self.pos < len(self.text) and self.text[self.pos] == ",":
                    self.pos += 1
                    continue
                break
        self._take(")")
        self._space()
        if self.pos != len(self.text):
            raise ValueError("trailing function signature text")
        return name, AbiType(8, children=args)


def parse_function_signature(signature):
    return _SignatureParser(signature).function()


def _canonical_type(node):
    names = {1: "uint%d", 2: "int%d", 3: "address", 4: "bool",
             5: "bytes%d", 6: "bytes", 7: "string"}
    if node.kind == 8:
        value = "(" + ",".join(_canonical_type(c) for c in node.children) + ")"
    elif node.kind in (1, 2, 5):
        value = names[node.kind] % node.size
    elif node.kind in names:
        value = names[node.kind]
    elif node.kind == 10:
        value = "bytes"
    elif node.kind == 9:
        suffix = "" if node.array_length == ABSENT else str(node.array_length)
        value = _canonical_type(node.children[0]) + "[" + suffix + "]"
    else:
        raise ValueError("invalid ABI kind")
    return value


def _flatten_abi(root):
    nodes = [None]

    def fill(node, index):
        first = 0
        count = len(node.children)
        if count:
            first = len(nodes)
            nodes.extend([None] * count)
        nodes[index] = (node, first, count)
        for offset, child in enumerate(node.children):
            fill(child, first + offset)

    fill(root, 0)
    if len(nodes) > 64:
        raise ValueError("ABI exceeds firmware node limit")
    return nodes


def _resolve_path(root, expression):
    if not isinstance(expression, str) or not expression:
        raise ValueError("invalid ERC-7730 path")
    if expression == "#":
        return []
    if expression.startswith("#."):
        expression = expression[2:]
    if expression.startswith("@."):
        container = {"from": 1, "to": 2, "value": 3, "chainId": 4,
                     "domain": 5, "primaryType": 6}
        name = expression[2:]
        if name not in container:
            raise ValueError("unknown container path %s" % expression)
        return [("container", container[name])]
    parts = expression.split(".")
    node = root
    steps = []
    for part in parts:
        if part.startswith("[") and part.endswith("]"):
            body = part[1:-1]
            if body == "":
                if node.kind != 9:
                    raise ValueError("array iteration applied to non-array")
                steps.append((2,))
                node = node.children[0]
                continue
            if ":" in body:
                start, end = body.split(":", 1)
                flags = (1 if start else 0) | (2 if end else 0)
                steps.append((3, flags,
                              int(start) if start else None,
                              int(end) if end else None))
                continue
            if node.kind != 9:
                raise ValueError("array index applied to non-array")
            index = int(body)
            steps.append((1, index))
            node = node.children[0]
            continue
        if node.kind == 10:
            # A blob's members follow one tuple step into its payload.
            steps.append((1, 0))
            node = node.children[0]
        if node.kind != 8:
            raise ValueError("field applied to non-tuple")
        matches = [i for i, child in enumerate(node.children)
                   if child.name == part]
        if len(matches) != 1:
            raise ValueError("unknown or ambiguous path component %s" % part)
        index = matches[0]
        steps.append((1, index))
        node = node.children[index]
    if len(steps) > 16:
        raise ValueError("path exceeds firmware limit")
    return steps


def _path_node(root, steps):
    if steps and steps[0][0] == "container":
        # from/to are addresses; value/chainId are unsigned integers. Domain
        # and primaryType are containers and cannot be formatted as leaves.
        kind = 3 if steps[0][1] in (1, 2) else 1
        return AbiType(kind)
    node = root
    for step in steps:
        if step[0] == 1:
            if node.kind in (8, 10):
                node = node.children[step[1]]
            elif node.kind == 9:
                node = node.children[0]
            else:
                raise ValueError("path continues through primitive")
        elif step[0] == 2:
            if node.kind != 9:
                raise ValueError("iteration through non-array")
            node = node.children[0]
        elif step[0] == 3:
            break
    return node


def _condition_literal(node, value):
    if node.kind == 1 and isinstance(value, int) and not isinstance(value, bool):
        return 1, _unsigned_literal(value)
    if node.kind == 2 and isinstance(value, int) and not isinstance(value, bool):
        # Minimal two's complement, as the device requires: -128 is 0x80.
        width = max(1, ((value if value >= 0 else ~value).bit_length() + 8)
                    // 8)
        return 2, value.to_bytes(width, "big", signed=True)
    if node.kind == 3 and isinstance(value, str):
        return 5, _hex_address(value)
    if node.kind == 4 and isinstance(value, bool):
        return 6, bytes([1 if value else 0])
    if node.kind in (5, 6) and isinstance(value, str) and value.startswith("0x"):
        return 3, bytes.fromhex(value[2:])
    if node.kind in (5, 6) and isinstance(value, int) and value >= 0:
        return 3, _unsigned_literal(value)
    raise ValueError("condition value does not match ABI leaf type")


class CalldataCompiler(object):
    """Compile one calldata format and deployment into canonical C773 bytes."""

    FORMAT_KIND = {"raw": 1, "amount": 2, "tokenAmount": 3,
                   "nftName": 4, "date": 5, "duration": 6,
                   "unit": 7, "enum": 8, "chainId": 9,
                   "addressName": 10, "tokenTicker": 11,
                   "interoperableAddress": 12, "calldata": 13,
                   "encrypted": 14, "solanaAddress": 15,
                   "uniswapV3Path": 16}

    def __init__(self, descriptor, signature, chain_id, address,
                 provider_id=1, issuance_epoch=0, revocation_epoch=0,
                 token_records=(), network_records=(), definition_kind=1,
                 primary_type_hash=None, domain_constraints=(),
                 trailing_data=False, any_address=False):
        # Zero header contract: Safe calls at any address; `address` stays
        # as the deployment record (the singleton the ABI came from).
        self.any_address = bool(any_address)
        self.descriptor = descriptor
        self.signature = signature
        self.chain_id = int(chain_id)
        self.address = _hex_address(address) if isinstance(address, str) else bytes(address)
        if len(self.address) != 20:
            raise ValueError("contract address must be 20 bytes")
        self.provider_id = provider_id
        self.issuance_epoch = issuance_epoch
        self.revocation_epoch = revocation_epoch
        self.token_records = list(token_records)
        self.network_records = list(network_records)
        self.definition_kind = definition_kind
        self.primary_type_hash = primary_type_hash
        self.domain_constraints = list(domain_constraints)
        # The signer allows bytes after the ABI-encoded arguments (a referral
        # or integrator tag); the device says they exist. Calldata only.
        self.trailing_data = bool(trailing_data)
        if self.trailing_data and definition_kind != 1:
            raise ValueError("trailing data applies to calldata definitions")
        if definition_kind not in (1, 2):
            raise ValueError("compiler supports calldata or EIP-712 programs")
        if definition_kind == 2 and (primary_type_hash is None or
                                     len(primary_type_hash) != 32):
            raise ValueError("EIP-712 requires a primary type hash")

    def compile(self):
        function_name, root = parse_function_signature(self.signature)
        canonical_signature = function_name + "(" + ",".join(
            _canonical_type(c) for c in root.children) + ")"
        formats = self.descriptor.get("display", {}).get("formats", {})
        selected = formats.get(self.signature)
        if selected is None:
            for candidate, value in formats.items():
                parsed_name, parsed_root = parse_function_signature(candidate)
                candidate_canonical = parsed_name + "(" + ",".join(
                    _canonical_type(c) for c in parsed_root.children) + ")"
                if candidate_canonical == canonical_signature:
                    selected = value
                    break
        if selected is None:
            raise KeyError("signature is not described")

        def descriptor_value(reference):
            if not isinstance(reference, str) or not reference.startswith("$."):
                return reference
            value = self.descriptor
            for component in reference[2:].split("."):
                if not isinstance(value, dict) or component not in value:
                    raise ValueError("unresolved descriptor value %s" % reference)
                value = value[component]
            return value

        def normalized_path(path):
            return path[2:] if isinstance(path, str) and path.startswith("#.") else path

        def resolve_field(field):
            reference = field.get("$ref")
            if not reference:
                return dict(field)
            prefix = "$.display.definitions."
            if not reference.startswith(prefix):
                raise ValueError("unsupported field reference")
            name = reference[len(prefix):]
            base = self.descriptor.get("display", {}).get(
                "definitions", {}).get(name)
            if not isinstance(base, dict):
                raise ValueError("unresolved field reference")
            result = dict(base)
            result.update((key, value) for key, value in field.items()
                          if key != "$ref" and key != "params")
            params = dict(base.get("params", {}))
            params.update(field.get("params", {}))
            if params:
                result["params"] = params
            return result

        field_specs = []
        group_ranges = []

        def join_path(prefix, path):
            if not prefix or (isinstance(path, str) and
                              path.startswith(("#.", "@.", "$."))):
                return path
            if not path:
                return prefix
            return prefix + "." + path

        def flatten_fields(items, prefix=None):
            for item in items:
                if "fields" not in item:
                    field = dict(item)
                    if "path" in field:
                        field["path"] = join_path(prefix, field["path"])
                    if prefix:
                        field["_path_prefix"] = prefix
                    field_specs.append(field)
                    continue
                group_path = join_path(prefix, item.get("path"))
                start = len(field_specs)
                flatten_fields(item.get("fields", ()), group_path)
                end = len(field_specs)
                if end == start:
                    raise ValueError("display group must contain a field")
                group_ranges.append((start, end, item.get("label"), group_path))

        flatten_fields(selected.get("fields", []))

        strings = set([selected.get("intent", selected.get("$id", function_name))])
        for unused_start, unused_end, group_label, unused_path in group_ranges:
            if group_label:
                strings.add(group_label)
        interpolation = selected.get("interpolatedIntent")
        interpolation_tokens = []
        interpolation_values = set()
        if interpolation is not None:
            # The device shows each fragment and value as its own numbered
            # screen and escapes edge spaces, so trim fragments here; a
            # fragment of spaces alone separates nothing and is dropped.
            def add_text(text):
                text = text.strip()
                if text:
                    strings.add(text)
                    interpolation_tokens.append(("text", text))
            cursor = 0
            for match in re.finditer(r"\{([^{}]+)\}", interpolation):
                if match.start() > cursor:
                    add_text(interpolation[cursor:match.start()])
                interpolation_tokens.append(("value", match.group(1)))
                interpolation_values.add(normalized_path(match.group(1)))
                cursor = match.end()
            if cursor < len(interpolation):
                add_text(interpolation[cursor:])
        for record in self.token_records:
            strings.add(record[2])
        for record in self.network_records:
            strings.add(record[1])
            strings.add(record[2])
        for field, value in self.domain_constraints:
            if field in (1, 2):
                strings.add(value)
        fields = []
        for unresolved in field_specs:
            field = resolve_field(unresolved)
            if field.get("visible") == "never":
                if normalized_path(field.get("path")) in interpolation_values:
                    # The compiled protocol requires every interpolated value
                    # to remain independently reviewable as an unconditional
                    # field. Promote registry shorthand that marks the source
                    # field hidden rather than weakening atomic interpolation.
                    field["visible"] = "always"
                else:
                    continue
            label = field.get("label")
            path = field.get("path")
            constant_value = (descriptor_value(field.get("value"))
                              if "value" in field else None)
            kind_name = field.get("format", "raw")
            if (not label or (not path and "value" not in field) or
                    kind_name not in self.FORMAT_KIND):
                raise ValueError("invalid display field")
            strings.add(label)
            if isinstance(constant_value, str) and not constant_value.startswith("0x"):
                strings.add(constant_value)
            params = field.get("params", {})
            prefix = field.get("_path_prefix")
            if prefix:
                params = dict(params)
                for key in ("tokenPath", "collectionPath", "chainIdPath",
                            "calleePath", "selectorPath", "amountPath",
                            "spenderPath"):
                    if key in params:
                        params[key] = join_path(prefix, params[key])
                field["params"] = params
            if kind_name == "enum":
                enum_ref = params.get("$ref")
                prefix = "$.metadata.enums."
                if not isinstance(enum_ref, str) or not enum_ref.startswith(prefix):
                    raise ValueError("enum requires a metadata enum reference")
                enum_values = self.descriptor.get("metadata", {}).get(
                    "enums", {}).get(enum_ref[len(prefix):])
                if not isinstance(enum_values, dict) or not enum_values:
                    raise ValueError("unresolved enum reference")
                for enum_label in enum_values.values():
                    strings.add(enum_label)
            if kind_name == "date":
                strings.add(params.get("encoding", "timestamp"))
            elif kind_name == "unit":
                base = params.get("base")
                if not isinstance(base, str) or not base:
                    raise ValueError("unit requires base")
                strings.add(base)
            elif kind_name == "tokenAmount" and params.get("message"):
                strings.add(params["message"])
            separator = field.get("separator")
            if separator:
                strings.add(separator)
            fields.append((field, (("constant", constant_value),)
                           if "value" in field else _resolve_path(root, path)))
        strings = sorted(s.encode("utf-8") for s in strings)
        if any(not value or len(value) > 128 for value in strings):
            raise ValueError("invalid string length")
        string_index = dict((value.decode("utf-8"), i)
                            for i, value in enumerate(strings))

        paths = []
        path_index = {}
        def intern_path(steps):
            key = tuple(steps)
            if key not in path_index:
                path_index[key] = len(paths)
                paths.append(steps)
            return path_index[key]

        literals = []
        formatters = []
        conditions = []
        optional_condition = None
        displays = [[1, string_index[selected.get("intent", selected.get("$id", function_name))], ABSENT, ABSENT]]
        if interpolation_tokens:
            formatter_by_path = {}
            for index, (field, unused_steps) in enumerate(fields):
                if field.get("visible", "always") == "always":
                    formatter_by_path[normalized_path(field.get("path"))] = index
            for token_kind, token_value in interpolation_tokens:
                if token_kind == "text":
                    displays.append([2, string_index[token_value], ABSENT, ABSENT])
                else:
                    token_value = normalized_path(token_value)
                    if token_value not in formatter_by_path:
                        raise ValueError(
                            "interpolated value must reference an always-visible field")
                    displays.append([3, formatter_by_path[token_value], ABSENT, ABSENT])

        domain_records = []
        for field, value in self.domain_constraints:
            if field in (1, 2):
                literal = (4, _u16(string_index[value]))
            elif field == 3:
                literal = (7, _unsigned_literal(value))
            elif field == 4:
                literal = (5, _hex_address(value) if isinstance(value, str)
                           else bytes(value))
            elif field == 5:
                literal = (3, bytes.fromhex(value[2:])
                           if isinstance(value, str) and value.startswith("0x")
                           else bytes(value))
            else:
                raise ValueError("unknown EIP-712 domain field")
            literals.append(literal)
            domain_records.append((2, bytes([field, 1]) +
                                   _u16(len(literals) - 1)))
        groups_starting = {}
        groups_ending = {}
        for start, end, label, group_path in group_ranges:
            groups_starting.setdefault(start, []).append((end, label, group_path))
            groups_ending.setdefault(end, []).append((start, label, group_path))
        active_group_pcs = []

        for field_number, (field, steps) in enumerate(fields):
            controlled_arrays = 0
            for unused_end, label, group_path in sorted(
                    groups_starting.get(field_number, ()), reverse=True):
                array_pc = None
                if group_path and ".[]" in group_path:
                    array_steps = _resolve_path(root, group_path)
                    array_pc = len(displays)
                    displays.append([7, intern_path(array_steps), ABSENT, 0])
                    controlled_arrays += sum(
                        1 for step in array_steps if step[0] == 2)
                begin_pc = len(displays)
                displays.append([5, string_index[label] if label else ABSENT,
                                 ABSENT, 0])
                active_group_pcs.append((begin_pc, array_pc))
            for start, end, unused_label, group_path in group_ranges:
                if start < field_number < end and group_path and ".[]" in group_path:
                    controlled_arrays += group_path.split(".").count("[]")
            if steps and steps[0][0] == "constant":
                value = descriptor_value(steps[0][1])
                if isinstance(value, bool):
                    literal = (6, bytes([1 if value else 0]))
                elif isinstance(value, int):
                    literal = (1, _unsigned_literal(value))
                elif isinstance(value, str) and value.startswith("0x"):
                    raw = bytes.fromhex(value[2:])
                    literal = (5 if len(raw) == 20 else 3, raw)
                elif isinstance(value, str):
                    literal = (4, _u16(string_index[value]))
                else:
                    raise ValueError("unsupported constant display value")
                literals.append(literal)
                steps = (("literal", len(literals) - 1),)
            value_path = intern_path(steps)
            kind = self.FORMAT_KIND[field.get("format", "raw")]
            arguments = [(1, 1, value_path)]
            params = field.get("params", {})
            v3_path_flag = 0
            v3_path = False
            if kind == 3:
                token = params.get("tokenPath")
                if token is None:
                    token = params.get("token")
                token = descriptor_value(token)
                # KeepKey alpha: a token sliced from a packed V3 path
                # ("path.[0:20]" or "path.[-20:]", as Uniswap's descriptors
                # write it) is the path's first or last token; the device
                # reads the path and takes that end (a bytes token is the
                # first; V3_PATH_LAST the last).
                for suffix, end_flag in ((".[0:20]", 0),
                                         (".[-20:]", FORMATTER_FLAG_V3_PATH_LAST)):
                    if isinstance(token, str) and token.endswith(suffix):
                        base = _resolve_path(root, token[:-len(suffix)])
                        if (self.definition_kind != 1 or
                                _path_node(root, base).kind != 6):
                            break  # another slice: compiled as a slice step
                        arguments.append((2, 1, intern_path(base)))
                        v3_path_flag = end_flag
                        v3_path = True
                        token = None
                        break
                if v3_path:
                    pass
                elif isinstance(token, str) and token.startswith("0x"):
                    raw = _hex_address(token)
                    literals.append((5, raw))
                    literal_path = intern_path((("literal", len(literals) - 1),))
                    arguments.append((2, 1, literal_path))
                elif isinstance(token, str):
                    arguments.append((2, 1, intern_path(_resolve_path(root, token))))
                elif token is not None:
                    raise ValueError("tokenAmount requires token or tokenPath")
                elif any(key in params for key in (
                        "threshold", "message", "chainId", "chainIdPath")):
                    raise ValueError(
                        "unknown token amount cannot use token metadata parameters")
                else:
                    # No token is named, so the device can only show the raw
                    # integer. Its verifier refuses a tokenAmount without a
                    # token argument, so compile the raw formatter it runs.
                    kind = 1
                if "threshold" in params:
                    threshold = descriptor_value(params["threshold"])
                    if isinstance(threshold, str) and threshold.startswith("0x"):
                        threshold = int(threshold, 16)
                    literals.append((1, _unsigned_literal(threshold)))
                    arguments.append((7, 2, len(literals) - 1))
                if params.get("message"):
                    arguments.append((8, 3, string_index[params["message"]]))
                if "chainId" in params:
                    chain = params["chainId"]
                    if isinstance(chain, int):
                        literals.append((7, _unsigned_literal(chain)))
                        arguments.append((11, 2, len(literals) - 1))
                    elif isinstance(chain, str):
                        arguments.append((11, 1,
                                          intern_path(_resolve_path(root, chain))))
                    else:
                        raise ValueError("invalid tokenAmount chainId")
                aliases = params.get("nativeCurrencyAddress", ())
                aliases = descriptor_value(aliases)
                if aliases and token is not None:
                    if isinstance(aliases, str):
                        aliases = [aliases]
                    references = []
                    for alias in aliases:
                        alias = descriptor_value(alias)
                        literals.append((5, _hex_address(alias)))
                        references.append(len(literals) - 1)
                    literals.append((9, _u16(len(references)) + b"".join(
                        _u16(index) for index in references)))
                    arguments.append((22, 2, len(literals) - 1))
            elif kind == 4:
                collection = params.get("collectionPath")
                if collection is None:
                    collection = params.get("collection")
                collection = descriptor_value(collection)
                if isinstance(collection, str) and collection.startswith("0x"):
                    literals.append((5, _hex_address(collection)))
                    collection_path = intern_path(
                        (("literal", len(literals) - 1),))
                elif isinstance(collection, str):
                    collection_path = intern_path(_resolve_path(root, collection))
                else:
                    raise ValueError("nftName requires collection or collectionPath")
                arguments.append((3, 1, collection_path))
                chain = params.get("chainIdPath", params.get("chainId"))
                if chain is not None:
                    chain = descriptor_value(chain)
                    if isinstance(chain, int):
                        literals.append((7, _unsigned_literal(chain)))
                        arguments.append((11, 2, len(literals) - 1))
                    elif isinstance(chain, str):
                        arguments.append((11, 1,
                                          intern_path(_resolve_path(root, chain))))
                    else:
                        raise ValueError("invalid nftName chainId")
            elif kind == 5:
                encoding = params.get("encoding", "timestamp")
                arguments.append((9, 3, string_index[encoding]))
            elif kind == 7:
                decimals = params.get("decimals", 0)
                literals.append((1, _unsigned_literal(decimals)))
                arguments.append((4, 2, len(literals) - 1))
                arguments.append((5, 3, string_index[params["base"]]))
                literals.append((6, bytes([1 if params.get("prefix") else 0])))
                arguments.append((6, 2, len(literals) - 1))
            elif kind == 8:
                enum_ref = params["$ref"]
                enum_values = self.descriptor["metadata"]["enums"][
                    enum_ref[len("$.metadata.enums."):]]
                node = _path_node(root, steps)
                pairs = []
                for raw_key, label in sorted(enum_values.items()):
                    if node.kind == 4:
                        bool_key = raw_key.lower()
                        if bool_key not in ("true", "false", "1", "0"):
                            raise ValueError("boolean enum key must be true or false")
                        key = bool_key in ("true", "1")
                    elif node.kind in (1, 2):
                        key = int(raw_key, 0)
                    elif node.kind == 3:
                        key = raw_key
                    elif node.kind in (5, 6):
                        key = (raw_key if raw_key.startswith("0x")
                               else int(raw_key, 0))
                    else:
                        raise ValueError("enum requires a scalar ABI value")
                    literals.append(_condition_literal(node, key))
                    pairs.append((len(literals) - 1, string_index[label]))
                pairs.sort()
                literals.append((8, _u16(len(pairs)) + b"".join(
                    _u16(key) + _u16(value) for key, value in pairs)))
                arguments.append((10, 2, len(literals) - 1))
            elif kind == 13:
                callee = params.get("calleePath")
                if not callee:
                    raise ValueError("embedded calldata requires calleePath")
                arguments.append((15, 1, intern_path(_resolve_path(root, callee))))
                # 17: the native value the inner call moves; 18: whose
                # authority it runs with.
                for role, key in ((17, "amountPath"), (18, "spenderPath")):
                    if params.get(key):
                        arguments.append((role, 1, intern_path(
                            _resolve_path(root, params[key]))))
            # KeepKey 7.17 constraints, checked on the device against the
            # signed bytes (ERC-7730 has no such parameter): "recipient" on
            # an addressName says when the address is not the signer;
            # "equalsTxValue" on an amount refuses a call whose native value
            # differs from it.
            flags = v3_path_flag
            if params.get("recipient"):
                if kind != 10:
                    raise ValueError("recipient applies to addressName")
                flags |= FORMATTER_FLAG_RECIPIENT
            if params.get("equalsTxValue"):
                if kind != 2 or self.definition_kind != 1:
                    raise ValueError(
                        "equalsTxValue applies to a calldata amount")
                flags |= FORMATTER_FLAG_TX_VALUE
            # KeepKey 7.17 "settlement": the field's role in an order, so
            # the device can say what the signer receives (typed data only;
            # erc7730_settle.h).
            role = params.get("settlement")
            if role is not None:
                if self.definition_kind != 2:
                    raise ValueError("settlement applies to typed data")
                if role not in SETTLE_FLAGS:
                    raise ValueError("unknown settlement role %r" % (role,))
                if not SETTLE_FLAGS[role] & _settle_kinds(kind):
                    raise ValueError("settlement %s does not apply to %s" % (
                        role, field.get("format")))
                flags |= SETTLE_FLAGS[role]
            formatter_index = len(formatters)
            formatters.append((kind, arguments, flags))
            condition = ABSENT
            visibility = field.get("visible")
            if visibility == "optional":
                if optional_condition is None:
                    optional_condition = len(conditions)
                    conditions.append((3, ABSENT, ABSENT))
                condition = optional_condition
            elif isinstance(visibility, dict):
                keys = [key for key in ("ifNotIn", "mustMatch")
                        if key in visibility]
                if len(keys) != 1 or not visibility[keys[0]]:
                    raise ValueError("invalid visibility rule")
                references = []
                node = _path_node(root, steps)
                for value in visibility[keys[0]]:
                    literal = _condition_literal(node, value)
                    literals.append(literal)
                    references.append(len(literals) - 1)
                set_value = _u16(len(references)) + b"".join(
                    _u16(index) for index in references)
                literals.append((9, set_value))
                condition = len(conditions)
                conditions.append((7 if keys[0] == "ifNotIn" else 8,
                                   value_path, len(literals) - 1))
            all_positions = [i for i, step in enumerate(steps)
                             if step[0] == 2]
            all_positions = all_positions[controlled_arrays:]
            if all_positions:
                begins = []
                for position in all_positions:
                    array_path = intern_path(steps[:position + 1])
                    begin = len(displays)
                    begins.append(begin)
                    displays.append([7, array_path, condition, 0])
                displays.append([4, string_index[field["label"]],
                                 formatter_index, ABSENT])
                separator = field.get("separator")
                for depth, begin in enumerate(reversed(begins)):
                    end = len(displays)
                    displays.append([
                        8, begin,
                        (string_index[separator]
                         if separator and depth == len(begins) - 1 else ABSENT),
                        ABSENT])
                    displays[begin][3] = end
            else:
                displays.append([4, string_index[field["label"]],
                                 formatter_index, condition])
            for unused_start, unused_label, unused_path in reversed(
                    groups_ending.get(field_number + 1, ())):
                if not active_group_pcs:
                    raise ValueError("unbalanced display group")
                begin_pc, array_pc = active_group_pcs.pop()
                end_pc = len(displays)
                displays.append([6, begin_pc, ABSENT, ABSENT])
                displays[begin_pc][3] = end_pc
                if array_pc is not None:
                    array_end = len(displays)
                    displays.append([8, array_pc, ABSENT, ABSENT])
                    displays[array_pc][3] = array_end
        if active_group_pcs:
            raise ValueError("unbalanced display group")
        displays.append([10, ABSENT, ABSENT, ABSENT])

        if (len(paths) > 64 or len(formatters) > 64 or len(displays) > 64 or
                len(conditions) > 32):
            raise ValueError("compiled program exceeds table limits")

        sections = []
        payload = _u16(len(strings)) + b"".join(_u16(len(s)) + s for s in strings)
        sections.append((1, payload))
        flat = _flatten_abi(root)
        payload = _u16(len(flat))
        def depth(node):
            return 1 + (max(depth(child) for child in node.children)
                        if node.children else 0)
        max_depth = depth(root)
        # The device's ABI verifier counts the root as depth 1, as depth()
        # does, and refuses a node deeper than ERC7730_ABI_MAX_DEPTH (8).
        if max_depth > 8:
            raise ValueError(
                "ERC-7730 ABI nests deeper than the device supports")
        for node, first, count in flat:
            array_length = node.array_length if node.kind == 9 else 0
            payload += bytes([node.kind]) + _u16(node.size) + _u16(first) + _u16(count) + _u16(array_length or 0)
        sections.append((2, payload))
        payload = _u16(len(paths))
        for steps in paths:
            if steps and steps[0][0] == "literal":
                payload += bytes([3, 0]) + _u16(steps[0][1])
                continue
            if steps and steps[0][0] == "container":
                payload += bytes([2, 0]) + _u16(steps[0][1])
                continue
            # Device captures descend one ABI level per step and refuse
            # ERC7730_ABI_MAX_DEPTH (8) or more steps.
            if len(steps) >= 8:
                raise ValueError(
                    "ERC-7730 path nests deeper than the device supports")
            # The device iterates at most one array per path ("[]" step).
            if sum(1 for step in steps if step[0] == 2) > 1:
                raise ValueError(
                    "ERC-7730 path iterates more than one array; the device "
                    "supports one")
            payload += bytes([1, len(steps)]) + _u16(ABSENT)
            for step in steps:
                if step[0] == 1:
                    payload += bytes([1]) + _i32(step[1])
                elif step[0] == 2:
                    payload += bytes([2])
                else:
                    payload += bytes([3, step[1]])
                    if step[1] & 1:
                        payload += _i32(step[2])
                    if step[1] & 2:
                        payload += _i32(step[3])
        sections.append((3, payload))
        if literals:
            payload = _u16(len(literals)) + b"".join(
                bytes([kind]) + _u16(len(value)) + value
                for kind, value in literals)
            sections.append((4, payload))
        if conditions:
            payload = _u16(len(conditions)) + b"".join(
                bytes([opcode]) + _u16(path) + _u16(literal_set) +
                bytes([0]) + _u16(0)
                for opcode, path, literal_set in conditions)
            sections.append((5, payload))
        payload = _u16(len(formatters))
        for kind, arguments, flags in formatters:
            payload += bytes([kind, flags, len(arguments)])
            for role, source, index in sorted(arguments):
                payload += bytes([role, source]) + _u16(index)
        sections.append((6, payload))
        payload = _u16(len(displays)) + b"".join(
            bytes([op, 0]) + _u16(a) + _u16(b) + _u16(c)
            for op, a, b, c in displays)
        sections.append((7, payload))
        bindings = [(1, _u64(self.chain_id) + self.address)] + domain_records
        for record in self.token_records:
            ticker = record[2]
            if ticker not in string_index:
                raise ValueError("token ticker must be used by display strings")
            bindings.append((3, _u64(record[0]) + _hex_address(record[1]) +
                             _u16(string_index[ticker]) + bytes([record[3]])))
        for record in self.network_records:
            bindings.append((4, _u64(record[0]) +
                             _u16(string_index[record[1]]) +
                             _u16(string_index[record[2]]) +
                             bytes([record[3]])))
        bindings.sort(key=lambda item: (item[0], item[1]))
        payload = _u16(len(bindings)) + b"".join(
            bytes([kind]) + _u16(len(value)) + value for kind, value in bindings)
        sections.append((8, payload))
        display_depth = 0
        display_max_depth = 0
        for instruction in displays:
            if instruction[0] in (5, 7):
                display_depth += 1
                display_max_depth = max(display_max_depth, display_depth)
            elif instruction[0] in (6, 8):
                display_depth -= 1
        if display_depth != 0:
            raise ValueError("unbalanced display program")
        resource = [_u16(len(strings)), _u16(len(flat)), _u16(len(paths)),
                    _u16(len(literals)), _u16(len(conditions)), _u16(len(formatters)),
                    _u16(len(displays)), _u16(len(bindings)),
                    bytes([max_depth,
                           64 if any(step[0] == 2 for path in paths
                                     for step in path) else 0,
                           display_max_depth,
                           1 if any(f[0] == 13 for f in formatters) else 0]),
                    _u16(max([len(s) for s in strings] or [0]))]
        sections.append((9, b"".join(resource)))

        source = json.dumps(self.descriptor, sort_keys=True,
                            separators=(",", ":")).encode("utf-8")
        token_hash = hashlib.sha256(b"".join(value for _, value in bindings
                                             if _ != 1)).digest()
        selector = (keccak256(canonical_signature.encode("ascii"))[:4] + bytes(28)
                    if self.definition_kind == 1 else self.primary_type_hash)
        program_flags = (TRAILING_DATA if self.trailing_data else 0) | (
            SETTLEMENT if any(f[2] & FORMATTER_FLAGS_SETTLE
                              for f in formatters) else 0)
        header = (b"C773" + bytes([1, 2, program_flags,
                                   self.definition_kind]) + _u16(0) +
                  _u64(self.chain_id) +
                  (bytes(20) if self.any_address else self.address) + selector +
                  hashlib.sha256(source).digest() + COMPILER_ID + token_hash +
                  _u32(self.provider_id) + _u32(self.issuance_epoch) +
                  _u32(self.revocation_epoch) + bytes([len(sections)]))
        if len(header) != HEADER_SIZE:
            raise AssertionError("invalid C773 header size")
        return header + b"".join(bytes([kind]) + _u32(len(value)) + value
                                 for kind, value in sections)


# Program header byte 6 (ERC7730_PROGRAM_FLAG_*): TRAILING_DATA for calldata,
# SETTLEMENT (7.17) for typed data whose fields carry a settlement role.
TRAILING_DATA = 1
SETTLEMENT = 2
# Formatter entry byte 1 (ERC7730_FORMATTER_FLAG_*, firmware 7.17).
FORMATTER_FLAG_RECIPIENT = 1
FORMATTER_FLAG_TX_VALUE = 2
# KeepKey alpha: a tokenAmount whose token is the first or last token of a
# packed Uniswap V3 path (bytes) in the calldata.
FORMATTER_FLAG_V3_PATH_LAST = 128   # a bytes token is the first end; this the last
# "settlement" roles, one per field: the type, identifier, amount or
# recipient of an item of the order. An item without a recipient is given
# away, and is read like a payment (the device nets one against the other).
SETTLE_FLAGS = {"type": 8, "id": 16, "amount": 32, "to": 64}
FORMATTER_FLAGS_SETTLE = 0x78


def _settle_kinds(kind):
    """The settlement flags formatter `kind` may carry."""
    return {1: 8 | 16, 3: 32, 8: 8, 10: 64}.get(kind, 0)


# What the device executes: a mirror of keepkey-firmware's
# include/keepkey/firmware/erc7730_capabilities.h. The device refuses every
# program outside it at preload, before the first screen. Widen this only
# together with the firmware table.
_PATH, _LITERAL, _STRING = frozenset((1,)), frozenset((2,)), frozenset((3,))
DEVICE_CAPABILITIES = {
    # 2 and 3 (interpolated intent) only as one run directly after the intent;
    # 5/6 groups; 7/8 one iteration at a time (typed data too: see
    # "typed_iteration")
    "display_opcodes": frozenset((1, 2, 3, 4, 5, 6, 7, 8, 10)),
    # formatter kind -> (argument role -> permitted sources, required roles)
    "formatters": {
        1: ({1: _PATH}, frozenset((1,))),                        # raw
        2: ({1: _PATH}, frozenset((1,))),                        # amount
        3: ({1: _PATH, 2: _PATH, 7: _LITERAL, 8: _STRING,        # tokenAmount
             22: _LITERAL}, frozenset((1, 2))),
        4: ({1: _PATH, 3: _PATH}, frozenset((1, 3))),            # nftName
        5: ({1: _PATH, 9: _STRING}, frozenset((1,))),            # date
        6: ({1: _PATH}, frozenset((1,))),                        # duration
        7: ({1: _PATH, 4: _LITERAL, 5: _STRING, 6: _LITERAL},    # unit
            frozenset((1, 5))),
        8: ({1: _PATH, 10: _LITERAL}, frozenset((1, 10))),       # enum
        10: ({1: _PATH}, frozenset((1,))),                       # addressName
        13: ({1: _PATH, 15: _PATH, 17: _PATH, 18: _PATH},        # calldata
             frozenset((1, 15))),
        15: ({1: _PATH}, frozenset((1,))),                       # solanaAddress
        16: ({1: _PATH}, frozenset((1,))),                       # uniswapV3Path
    },
    "path_sources": frozenset((1, 2, 3)),
    # @.from, @.to and @.value for calldata definitions
    "containers": frozenset((1, 2, 3)),
    # @.to for typed data: the domain's verifyingContract
    "typed_containers": frozenset((2,)),
    # 2: every element, bound to the iteration's current element
    "path_step_opcodes": frozenset((1, 2)),
    # only "optional" (3), which is always shown
    "condition_opcodes": frozenset((3,)),
    "conditions": True,
    "alias_set_max": 4,
    "enum_max": 16,
    # header flag TRAILING_DATA: bytes may follow a call's arguments
    "trailing_data": True,
    # signer text shown inside a value's screen, and unit decimals
    "signer_text_max": 64,
    "unit_decimals_max": 77,
    # The release verifier accepts unflagged formatters, calldata iteration
    # and embedded calldata inside calldata definitions.
    "formatter_flags": {},
    "settlement": False,
    "embedded_scalar_arguments": False,
    "safe_typed_calls": False,
    "typed_iteration": False,
    # ABI node kind 10: bytes holding the ABI words of a tuple of leaves
    "abi_blob": False,
}

# Mirror alpha's firmware-pinned SHA-256(0x00 || program) withdrawals
# (keepkey-firmware f9c5d402c, lib/firmware/erc7730_revoked.inc). A corrected
# program at the same chain, contract and selector has a different leaf.
_ALPHA_REVOKED_LEAVES = frozenset(bytes.fromhex(digest) for digest in (
    "327d33798712888f2b1eb1a2ed7eea4b8441a0dee379d327c5c1dbab3ce87433",
    "9543ffe38e4e88b5a74f032b0bc3c1debf0a002c0485c4536db8f033c0988bb7",
    "94aa13b46e9aae5190641f3a697ffaa5d0fe97f4153684a010ca13734258a5ef",
    "790838b76bd7e22c0ac9d75316a7bbb56dc566f150e2316698028691cbf8666f",
    "e54566a4d180ba78fd95d96607fc1787df5fb36c7fe63322ce4ff901b732844f",
    "9d850cb73567f3064471381e9aa53b7ea77f948205fcb341a288dc8bcd7f60c1",
    "b42eb10deb805c51107b5d102a7dbff016c750b086d0638dbf1847043374b697",
    "c3afc05e223e200429b0274ac977496e163426589b33f9afcacbf1f2a81c4f5e",
    "8d0ae6b6a75976eabd9f1339dea5f2fda5cb35d79cd47f658aa695e1e8ba3153",
    "92cbb0550f51f2fd3a930f3da73fc5d7b13ef3f6a64debb0179bbbd9d15d7a15",
    "b757201d3ad2d9468675f6d9db5e957b804bb2ae9b88163c5a5d103c6140bc0a",
    "f0bb6c3159a8a715c99209324069a992dc720665d1faef28868abd7618a5e611",
    "80155daae79014610480402acb576a42b605ba6617c012709effa81b74c2ccb9",
    "957bbc5354b23ed36f029df2691078bc7e5181da245864ab61d4f62117a78273",
    "493de6271ca8b72d66abe0f588b888c76b3655d434981e7c3389d50f4b256af2",
    "361a62e0ad4e44946f4ada9bca3ed53f8673f5ef0574a2a5ae632e337be52501",
    "3e56a630a79e7932a3c5288134793a2bea05b3f859e52133e2942441deacefb1",
    "d271056d102d529e56c73cb83be5ff006222ab2905145207464ca2be0b3997ea",
))


# Later interpreters also review canonical SafeTx calls, typed array elements
# and settlement roles. Select this target explicitly for those devices.
EXTENDED_CAPABILITIES = dict(
    DEVICE_CAPABILITIES,
    formatter_flags={10: FORMATTER_FLAG_RECIPIENT, 2: FORMATTER_FLAG_TX_VALUE,
                     3: FORMATTER_FLAG_V3_PATH_LAST},
    settlement=True, embedded_scalar_arguments=True, safe_typed_calls=True,
    typed_iteration=True, abi_blob=True, revoked_leaves=_ALPHA_REVOKED_LEAVES,
)
# The verifier's table limits (erc7730_catalog.c).
TABLE_LIMITS = {1: 96, 2: 64, 3: 64, 4: 64, 5: 32, 6: 64, 7: 64, 8: 64}
# Value classes: 1-7 are ABI leaf kinds; literals map to what they hold.
CLASS_FIXED_BYTES = 5
CLASS_BYTES = 6
(CLASS_UINT, CLASS_INT, CLASS_ADDRESS, CLASS_BOOL, CLASS_STRING,
 CLASS_STRING_REF, CLASS_ALIAS_SET, CLASS_UINT_SMALL, CLASS_DATE_ENCODING,
 CLASS_ENUM_MAP, CLASS_FLAG) = 1, 2, 3, 4, 7, 8, 9, 10, 11, 12, 13


def _value_allowed(kind, role, cls):
    """Mirror of erc7730_cap_value()."""
    if not cls:
        return False
    unsigned = (CLASS_UINT, CLASS_UINT_SMALL)
    rules = {
        (1, 1): lambda: cls <= CLASS_STRING_REF or cls == CLASS_UINT_SMALL,
        (10, 1): lambda: cls == CLASS_ADDRESS,
        (2, 1): lambda: cls == CLASS_UINT,
        (6, 1): lambda: cls == CLASS_UINT,
        (3, 1): lambda: cls == CLASS_UINT,
        (3, 7): lambda: cls in unsigned,
        (3, 2): lambda: cls in (CLASS_ADDRESS, CLASS_BYTES),
        (3, 8): lambda: cls in (CLASS_STRING, CLASS_DATE_ENCODING),
        (3, 22): lambda: cls == CLASS_ALIAS_SET,
        (4, 1): lambda: cls == CLASS_UINT,
        (4, 3): lambda: cls == CLASS_ADDRESS,
        (5, 1): lambda: cls == CLASS_UINT,
        (5, 9): lambda: cls == CLASS_DATE_ENCODING,
        (7, 1): lambda: cls == CLASS_UINT,
        (7, 4): lambda: cls == CLASS_UINT_SMALL,
        (7, 5): lambda: cls in (CLASS_STRING, CLASS_DATE_ENCODING),
        (7, 6): lambda: cls == CLASS_FLAG,
        (8, 1): lambda: cls in (CLASS_UINT, CLASS_INT, CLASS_BOOL),
        (8, 10): lambda: cls == CLASS_ENUM_MAP,
        (15, 1): lambda: cls == CLASS_FIXED_BYTES,
        (16, 1): lambda: cls == CLASS_BYTES,
        (13, 1): lambda: cls == CLASS_BYTES,
        (13, 15): lambda: cls == CLASS_ADDRESS,
        (13, 17): lambda: cls == CLASS_UINT,
        (13, 18): lambda: cls == CLASS_ADDRESS,
    }
    rule = rules.get((kind, role))
    return bool(rule and rule())


MAX_ARRAY_ELEMENTS = 64


class DeviceCannotExecute(ValueError):
    """The program is valid ERC-7730 but outside the device's capabilities."""


def _program_sections(program):
    offset = HEADER_SIZE
    sections = {}
    for _ in range(program[178]):
        kind = program[offset]
        length = struct.unpack(">I", program[offset + 1:offset + 5])[0]
        sections[kind] = program[offset + 5:offset + 5 + length]
        offset += 5 + length
    return sections


def _abi_walk(nodes, steps):
    """Mirror of the firmware's preload walk; steps are (opcode, index).
    Returns (refusal, leaf kind or 0 for an iteration path, [] array node)."""
    node = 0
    indexed = False
    array = None
    for opcode, index in steps:
        if node >= len(nodes):
            return "path leaves the ABI", 0, None
        kind, _, first, count, length = nodes[node]
        if kind in (8, 10) and opcode == 1 and count and 0 <= index < count:
            node = first + index
        elif kind == 9 and opcode in (1, 2):
            if opcode == 2:
                if indexed:
                    return "path indexes an array before iterating", 0, None
                array = node
            else:
                indexed = True
            limit = MAX_ARRAY_ELEMENTS if length == ABSENT else length
            if not -limit <= index < limit:
                return "path indexes beyond the array", 0, None
            node = first
        else:
            return "path does not name an ABI member", 0, None
    if node >= len(nodes):
        return "path does not end at a value", 0, None
    if steps and steps[-1][0] == 2:
        # An iteration path: a value too when its element is a leaf.
        leaf = nodes[node][0]
        return None, (leaf if leaf <= 7 else 0), array
    if nodes[node][0] > 7:
        return "path does not end at a value", 0, None
    return None, nodes[node][0], array


def device_refusal(program, capabilities=DEVICE_CAPABILITIES):
    """Why the device would refuse `program` at preload, or None."""
    revoked = capabilities.get("revoked_leaves")
    if revoked and hashlib.sha256(b"\x00" + program).digest() in revoked:
        return "revoked catalog program"
    # Header byte 6 holds flags: TRAILING_DATA for calldata, SETTLEMENT for
    # typed data.
    allowed = {1: TRAILING_DATA, 2: SETTLEMENT}.get(program[7], 0)
    if program[6] & ~allowed:
        return "program header flags are not executed"
    if program[6] & TRAILING_DATA and not capabilities.get("trailing_data"):
        return "trailing data is not executed"
    settlement = bool(program[6] & SETTLEMENT)
    if settlement and not capabilities.get("settlement"):
        return "settlement is not executed"
    sections = _program_sections(program)
    u16 = lambda data, at: struct.unpack(">H", data[at:at + 2])[0]

    abi = sections.get(2, b"\0\0")
    nodes = [struct.unpack(">BHHHH", abi[2 + 9 * i:11 + 9 * i])
             for i in range(u16(abi, 0))]
    # A fixed array holds 1-64 elements (0xffff marks a dynamic one).
    for kind, _, _, _, length in nodes:
        if kind == 9 and (length == 0 or (length > 64 and length != 0xffff)):
            return "an ABI array exceeds the device limit"
        if kind == 10 and not capabilities.get("abi_blob"):
            return "a bytes-as-ABI blob is not executed"

    string_table = sections.get(1, b"\0\0")
    date_strings = set()
    short_strings = set()
    at = 2
    for index in range(u16(string_table, 0)):
        length = u16(string_table, at)
        # Printable ASCII or well-formed UTF-8, never a control character.
        try:
            text = string_table[at + 2:at + 2 + length].decode("utf-8")
        except UnicodeDecodeError:
            return "a program string is not printable text"
        if any(ch < " " or ch == "\x7f" for ch in text):
            return "a program string is not printable text"
        if length <= capabilities.get("signer_text_max", 128):
            short_strings.add(index)
        if string_table[at + 2:at + 2 + length] in (b"timestamp",
                                                    b"blockheight"):
            date_strings.add(index)
        at += 2 + length

    literal_table = sections.get(4, b"\0\0")
    literal_classes = []
    decimals_literals = set()
    at = 2
    for literal_index in range(u16(literal_table, 0)):
        kind, length = literal_table[at], u16(literal_table, at + 1)
        value = literal_table[at + 3:at + 3 + length]
        at += 3 + length
        if (kind == 1 and length == 1 and
                value[0] <= capabilities.get("unit_decimals_max", 255)):
            decimals_literals.add(literal_index)
        if kind == 8:
            for entry in range(u16(value, 0)):
                if u16(value, 4 + 4 * entry) not in short_strings:
                    return "an enum label is longer than the device shows"
        members = u16(value, 0) if kind in (8, 9) else 0
        if kind == 1:
            cls = CLASS_UINT_SMALL if length == 1 else CLASS_UINT
        elif kind == 8:
            cls = (CLASS_ENUM_MAP if 0 < members <= capabilities.get(
                "enum_max", 0) else 0)
        elif kind == 9:
            cls = (CLASS_ALIAS_SET if 0 < members <= capabilities.get(
                "alias_set_max", 0) else 0)
        else:
            cls = {4: CLASS_STRING_REF, 5: CLASS_ADDRESS,
                   6: CLASS_FLAG}.get(kind, 0)
        literal_classes.append(cls)

    def literal_class(index):
        return literal_classes[index] if index < len(literal_classes) else 0

    for kind, limit in TABLE_LIMITS.items():
        if kind in sections and u16(sections[kind], 0) > limit:
            return "program table %d exceeds the device limit" % kind

    calldata = program[7] == 1
    path_classes = []
    path_arrays = []
    iterable = set()
    paths = sections.get(3, b"\0\0")
    at = 2
    for _ in range(u16(paths, 0)):
        source, count, index = paths[at], paths[at + 1], u16(paths, at + 2)
        at += 4
        if source not in capabilities["path_sources"]:
            return "path source %d is not executed" % source
        if source == 2 and index not in capabilities.get(
                "containers" if calldata else "typed_containers", ()):
            return "container %d is not executed" % index
        if source == 3 and index >= 64:
            return "path names a literal beyond the table"
        path_classes.append(
            (CLASS_UINT if index == 3 else CLASS_ADDRESS) if source == 2 else
            ("literal", index) if source == 3 else None)
        path_arrays.append(None)
        steps = []
        for _ in range(count):
            opcode = paths[at]
            at += 1
            if opcode not in capabilities["path_step_opcodes"]:
                return "path step opcode %d is not executed" % opcode
            if opcode == 1:
                steps.append((1, struct.unpack(">i", paths[at:at + 4])[0]))
                at += 4
            elif opcode == 2:
                steps.append((2, 0))
            else:
                flags = paths[at]
                at += 1 + 4 * bin(flags).count("1")
        if source == 1:
            if sum(1 for step in steps if step[0] == 2) > 1:
                return "path iterates more than once"
            reason, leaf, array = _abi_walk(nodes, steps)
            if reason:
                return reason
            path_classes[-1] = leaf
            path_arrays[-1] = array
            if steps and steps[-1][0] == 2:
                iterable.add(len(path_classes) - 1)

    conditions = sections.get(5, b"\0\0")
    if u16(conditions, 0) and not capabilities["conditions"]:
        return "display conditions are not executed"
    for i in range(u16(conditions, 0)):
        if conditions[2 + 8 * i] not in capabilities.get("condition_opcodes",
                                                         ()):
            return "condition opcode %d is not executed" % conditions[2 + 8 * i]

    formatters = sections.get(6, b"\0\0")
    formatter_arrays = []
    at = 2
    for _ in range(u16(formatters, 0)):
        value_array, any_array, mixed_arrays, value_literal = (
            None, False, False, False)
        kind, flags, argc = (formatters[at], formatters[at + 1],
                             formatters[at + 2])
        at += 3
        if kind not in capabilities["formatters"]:
            return "formatter kind %d is not executed" % kind
        allowed_flags = capabilities.get("formatter_flags", {}).get(kind, 0)
        if capabilities.get("settlement"):
            allowed_flags |= _settle_kinds(kind)
        if flags & ~allowed_flags:
            return "formatter kind %d flags are not executed" % kind
        settle = flags & FORMATTER_FLAGS_SETTLE
        if settle and (not settlement or settle & (settle - 1)):
            return "a settlement role needs the header flag, one per field"
        if flags & FORMATTER_FLAG_TX_VALUE and not calldata:
            return "a value check applies to calldata"
        if flags & FORMATTER_FLAG_V3_PATH_LAST and not calldata:
            return "a V3 path token is one end of a calldata path"
        roles, required = capabilities["formatters"][kind]
        seen = set()
        for _ in range(argc):
            role, source = formatters[at], formatters[at + 1]
            index = u16(formatters, at + 2)
            at += 4
            if source not in roles.get(role, ()):
                return "formatter kind %d argument role %d is not executed" % (
                    kind, role)
            if source == 3:
                cls = (CLASS_DATE_ENCODING if index in date_strings else
                       CLASS_STRING)
            else:
                cls = (literal_class(index) if source == 2 else
                       path_classes[index] if index < len(path_classes) else 0)
            if isinstance(cls, tuple):
                cls = literal_class(cls[1])
            if not _value_allowed(kind, role, cls):
                return ("formatter kind %d argument role %d has the wrong "
                        "type" % (kind, role))
            if kind == 3 and role == 2 and (
                    not calldata if cls == CLASS_BYTES else flags & FORMATTER_FLAG_V3_PATH_LAST):
                return "a tokenAmount token is a bytes path only as a V3 path end"
            if source == 3 and role in (5, 8) and index not in short_strings:
                return "signer text is longer than the device shows"
            if kind == 7 and role == 4 and index not in decimals_literals:
                return "unit decimals exceed the device limit"
            constant = (source == 1 and index < len(path_classes) and
                        isinstance(path_classes[index], tuple))
            if constant and kind == 13 and role in (15, 17, 18):
                return ("an embedded call's callee, value and authority must "
                        "come from calldata")
            if constant and role == 1 and kind != 1:
                return "only a raw field may show a signer constant"
            if (role == 1 and source == 1 and index < len(path_classes) and
                    isinstance(path_classes[index], tuple)):
                value_literal = True
            # A settlement role reads every element of an array, never one
            # picked.
            if (role == 1 and settle and index < len(path_arrays) and
                    path_arrays[index] is None):
                return "a settlement role reads every element of an array"
            if source == 1:
                argument_array = path_arrays[index]
                if argument_array is not None:
                    any_array = True
                if role == 1:
                    value_array = argument_array
                elif argument_array != value_array and not (
                        kind == 13 and argument_array is None and
                        capabilities.get("embedded_scalar_arguments")):
                    mixed_arrays = True
            seen.add(role)
        if not required <= seen:
            return "formatter kind %d lacks a required argument" % kind
        if kind == 13 and not calldata and not capabilities.get("safe_typed_calls"):
            return "authenticated Safe typed calls are not executed"
        if kind == 13 and not calldata and program[38:70] != bytes.fromhex(
                "bb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8"):
            return "typed embedded calldata requires canonical SafeTx"
        formatter_arrays.append((value_array, any_array, mixed_arrays,
                                 kind == 13, value_literal))

    displays = sections.get(7, b"\0\0")
    run_closed = False
    iteration = None
    for pc in range(u16(displays, 0)):
        opcode, _, a, b, c = struct.unpack(
            ">BBHHH", displays[2 + 8 * pc:10 + 8 * pc])
        if opcode not in capabilities["display_opcodes"]:
            return "display opcode %d is not executed" % opcode
        if (opcode == 1) != (pc == 0):
            return "the intent must be the first display instruction only"
        if pc and opcode in (2, 3):
            if run_closed:
                return "interpolated intent must directly follow the intent"
        elif pc:
            run_closed = True
        if opcode == 4 and c != ABSENT and not capabilities["conditions"]:
            return "display conditions are not executed"
        if opcode == 7:
            if a not in iterable or iteration is not None or not (
                    calldata or capabilities.get("typed_iteration")):
                return "iteration is not executed here"
            iteration = path_arrays[a]
        elif opcode == 8:
            iteration = None
        elif opcode in (3, 4):
            value_array, any_array, mixed_arrays, embedded, value_literal = (
                formatter_arrays[a if opcode == 3 else b])
            if opcode == 3 and embedded:
                return "an embedded call cannot be an intent value"
            if opcode == 3 and value_literal:
                return "a signer constant cannot be an intent value"
            if opcode == 4 and a not in short_strings:
                return "a field label is longer than the device shows"
            if any_array and iteration is None:
                return "an iterating value outside an iteration"
            if iteration is not None and (value_array != iteration or
                                          mixed_arrays):
                return "a field reads another array than its iteration"
    return None


def _executable(program, executable_only, capabilities):
    if executable_only:
        reason = device_refusal(program, capabilities)
        if reason:
            raise DeviceCannotExecute("device cannot execute: " + reason)
    return program


def compile_calldata(descriptor, signature, chain_id, address,
                     executable_only=True, capabilities=DEVICE_CAPABILITIES, **kwargs):
    """Compile one calldata format. By default only a program the device
    executes is returned; pass executable_only=False to obtain the program
    anyway, for example to prove that the device refuses it. Pass capabilities
    to select another interpreter, such as EXTENDED_CAPABILITIES."""
    return _executable(CalldataCompiler(descriptor, signature, chain_id,
                                        address, **kwargs).compile(),
                       executable_only, capabilities)


def _typed_base(type_name, types, active):
    array = re.match(r"^(.*)\[([0-9]*)\]$", type_name)
    if array:
        child = _typed_base(array.group(1), types, active)
        length = ABSENT if array.group(2) == "" else int(array.group(2))
        return AbiType(9, children=[child], array_length=length)
    if type_name in types:
        if type_name in active:
            raise ValueError("recursive EIP-712 type")
        children = []
        for member in types[type_name]:
            child = _typed_base(member["type"], types, active | {type_name})
            child.name = member["name"]
            children.append(child)
        return AbiType(8, children=children)
    parser = _SignatureParser(type_name)
    node = parser.type()
    parser._space()
    if parser.pos != len(type_name):
        raise ValueError("invalid EIP-712 member type")
    return node


def eip712_encode_type(primary_type, types):
    if primary_type not in types:
        raise ValueError("missing EIP-712 primary type")
    dependencies = set()

    def visit(name):
        for member in types[name]:
            base = re.sub(r"(\[[0-9]*\])+$", "", member["type"])
            if base in types and base != primary_type and base not in dependencies:
                dependencies.add(base)
                visit(base)

    visit(primary_type)
    def declaration(name):
        return name + "(" + ",".join(
            member["type"] + " " + member["name"]
            for member in types[name]) + ")"
    return declaration(primary_type) + "".join(
        declaration(name) for name in sorted(dependencies))


def compile_eip712(descriptor, typed_data, chain_id=None, address=None,
                   executable_only=True, capabilities=DEVICE_CAPABILITIES, **kwargs):
    """Compile the typed-data schema for the release interpreter by default.

    Pass EXTENDED_CAPABILITIES for a target supporting its typed-data features.
    """
    types = typed_data["types"]
    primary = typed_data["primaryType"]
    root = _typed_base(primary, types, set())
    def named(node):
        if node.kind == 8:
            value = "(" + ",".join(
                named(child) + (" " + child.name if child.name else "")
                for child in node.children) + ")"
        elif node.kind == 9:
            suffix = "" if node.array_length == ABSENT else str(node.array_length)
            value = named(node.children[0]) + "[" + suffix + "]"
        else:
            value = _canonical_type(node)
        return value
    signature = primary + "(" + ",".join(
        named(child) + (" " + child.name if child.name else "")
        for child in root.children) + ")"
    formats = descriptor.get("display", {}).get("formats", {})
    selected = None
    for key, value in formats.items():
        if key.startswith(primary + "("):
            selected = value
            break
    if selected is None:
        raise KeyError("primary type is not described")
    synthetic = dict(descriptor)
    synthetic["display"] = dict(descriptor.get("display", {}))
    synthetic["display"]["formats"] = {signature: selected}
    domain = typed_data.get("domain", {})
    if chain_id is None:
        chain_id = domain.get("chainId")
    if address is None:
        address = domain.get("verifyingContract")
    if not chain_id or not address:
        raise ValueError("EIP-712 chain and verifying contract are required")
    constraints = []
    for name, field in (("name", 1), ("version", 2), ("chainId", 3),
                        ("verifyingContract", 4), ("salt", 5)):
        if name in domain:
            constraints.append((field, domain[name]))
    type_hash = keccak256(eip712_encode_type(primary, types).encode("ascii"))
    return _executable(CalldataCompiler(
        synthetic, signature, chain_id, address, definition_kind=2,
        primary_type_hash=type_hash, domain_constraints=constraints,
        **kwargs).compile(), executable_only, capabilities)
