"""Offline wire transcripts for ethereum_sign_tx and sign_tx."""
from unittest.mock import Mock

import pytest

from keepkeylib import client, erc7730, messages_ethereum_pb2 as eth
from keepkeylib import messages_pb2 as messages, types_pb2 as types


TO = bytes.fromhex("11" * 20)
SELECTOR = bytes.fromhex("a9059cbb")
PRIMARY = erc7730.Definition(b"envelope", eth.ERC7730_CALLDATA, 1, TO, SELECTOR)
TX = dict(n=[0], nonce=1, gas_price=2, gas_limit=21000, value=0, to=TO, chain_id=1)
SIGNATURE = eth.EthereumTxRequest(signature_v=37, signature_r=b"r" * 32,
                                  signature_s=b"s" * 32)


def definition_request(item=PRIMARY):
    return eth.EthereumClearSignDefinitionRequest(
        definition_id=item.definition_id, kind=item.kind, chain_id=item.chain_id,
        offset=0, length=1024)


def request(length):
    return eth.EthereumTxRequest(data_length=length)


def scripted_client(*responses, preload=True):
    transport = Mock()
    replies = [messages.Features(vendor="keepkey.com")]
    if preload:
        replies.append(eth.EthereumClearSignDefinitionAck(
            definition_id=PRIMARY.definition_id, next_offset=len(PRIMARY.envelope),
            complete=True))
    transport.read_blocking.side_effect = iter(replies + list(responses))
    device = client.KeepKeyClient(transport)
    transport.reset_mock()  # Ignore the client's Initialize exchange.
    return device


def sent(device):
    return [call[0][0] for call in device.transport.write.call_args_list]


def sign(device, data, **kwargs):
    return device.ethereum_sign_tx(**TX, data=data, erc7730_definition=PRIMARY,
                                   **kwargs)


def test_selector_only():
    device = scripted_client(definition_request(), SIGNATURE)
    assert sign(device, SELECTOR) == (37, b"r" * 32, b"s" * 32)
    preload, start, chunk = sent(device)
    assert isinstance(preload, eth.EthereumClearSignDefinition)
    assert isinstance(start, eth.EthereumSignTx)
    assert start.data_length == 4 and start.data_initial_chunk == SELECTOR
    assert isinstance(chunk, eth.EthereumClearSignDefinitionChunk)
    assert chunk.data == PRIMARY.envelope


@pytest.mark.parametrize("data", [None, b"", b"a", b"ab", b"abc"])
def test_short_calldata_rejected_before_preload(data):
    device = scripted_client()
    with pytest.raises(ValueError, match="selector"):
        sign(device, data)
    assert not sent(device)


def test_one_pass_spans_multiple_chunks():
    args = bytes(range(256)) * 4 + b"tail"
    device = scripted_client(definition_request(), request(1024), request(4), SIGNATURE)
    sign(device, SELECTOR + args)
    _, start, _, first, last = sent(device)
    assert start.data_initial_chunk == SELECTOR
    assert start.data_length == 4 + len(args)
    assert first.data_chunk == args[:1024]
    assert last.data_chunk == args[1024:]


def test_multiple_passes_with_interleaved_definitions():
    args = bytes(range(256)) * 4 + b"tail"
    original = bytearray(SELECTOR + args)
    inner = erc7730.Definition(b"inner", eth.ERC7730_CALLDATA, 1, TO, b"abcd")
    device = scripted_client(
        definition_request(), request(1024), definition_request(inner), request(4),
        request(5), request(1023), definition_request(), request(1024), request(4),
        SIGNATURE)

    def mutate_input(msg):
        if isinstance(msg, eth.EthereumClearSignDefinition):
            original[:] = bytes(len(original))

    device.transport.write.side_effect = mutate_input
    sign(device, original, erc7730_catalog=erc7730.Catalog([inner]))
    wire = sent(device)
    assert wire[1].data_initial_chunk == SELECTOR
    assert wire[1].data_length == 4 + len(args)
    assert [m.data for m in wire if isinstance(m, eth.EthereumClearSignDefinitionChunk)] == [
        PRIMARY.envelope, inner.envelope, PRIMARY.envelope]
    assert [m.data_chunk for m in wire if isinstance(m, eth.EthereumTxAck)] == [
        args[:1024], args[1024:], args[:5], args[5:], args[:1024], args[1024:]]


@pytest.mark.parametrize("length,requests", [
    (0, [1]), (4, [0]), (4, [5]), (4, [2, 3]), (4, [4, 5]), (1025, [1025]),
])
def test_invalid_chunk_never_gets_an_ack(length, requests):
    device = scripted_client(definition_request(), *map(request, requests), SIGNATURE)
    with pytest.raises(ValueError, match="length"):
        sign(device, SELECTOR + bytes(length))
    assert sum(isinstance(m, eth.EthereumTxAck) for m in sent(device)) == len(requests) - 1


@pytest.mark.parametrize("response", [request(1), SIGNATURE])
def test_no_silent_fallback_if_preload_was_lost(response):
    device = scripted_client(response, SIGNATURE)
    with pytest.raises(RuntimeError, match="definition"):
        sign(device, SELECTOR + b"x")
    assert len(sent(device)) == 2


@pytest.mark.parametrize("lengths", [[], [1], [2, 1]])
def test_signature_before_a_complete_pass_is_refused(lengths):
    device = scripted_client(definition_request(), *map(request, lengths), SIGNATURE)
    with pytest.raises(RuntimeError, match="incomplete"):
        sign(device, SELECTOR + b"ab")


def test_signature_cannot_mask_an_invalid_request():
    ambiguous = eth.EthereumTxRequest(signature_v=37, data_length=1)
    device = scripted_client(definition_request(), ambiguous)
    with pytest.raises(ValueError, match="length"):
        sign(device, SELECTOR)


def test_round_limit_counts_definition_and_calldata_requests(monkeypatch):
    monkeypatch.setattr(client, "ERC7730_MAX_ROUND_TRIPS", 2)
    device = scripted_client(definition_request(), request(1), SIGNATURE)
    sign(device, SELECTOR + b"x")
    device = scripted_client(definition_request(), request(1), definition_request(), SIGNATURE)
    with pytest.raises(RuntimeError, match="terminate"):
        sign(device, SELECTOR + b"x")
    assert len(sent(device)) == 4


def test_device_cancellation_ends_session_without_replaying():
    failure = messages.Failure(code=types.Failure_ActionCancelled, message="Cancelled")
    device = scripted_client(definition_request(), request(1), failure)
    with pytest.raises(client.CallException) as exc:
        sign(device, SELECTOR + b"ab")
    assert exc.value.args == (types.Failure_ActionCancelled, "Cancelled")
    assert sent(device)[-1].data_chunk == b"a"
    assert device.transport.session_begin.call_count == device.transport.session_end.call_count


@pytest.mark.parametrize("data", [
    None, b"", b"ab", SELECTOR, bytes(1024), bytes(1025), bytes(range(256)) * 9,
])
def test_plain_transaction_wire_unchanged(data):
    start = eth.EthereumSignTx(address_n=[0], nonce=b"\x01", gas_price=b"\x02",
                               gas_limit=b"\x52\x08", value=b"", to=TO, chain_id=1)
    if data:
        start.data_length = len(data)
        start.data_initial_chunk = data[:1024]
    chunks = [data[i:i + 1024] for i in range(1024, len(data or b""), 1024)]
    device = scripted_client(*(request(len(c)) for c in chunks), SIGNATURE, preload=False)
    assert device.ethereum_sign_tx(**TX, data=data) == (37, b"r" * 32, b"s" * 32)
    expected = [start] + [eth.EthereumTxAck(data_chunk=c) for c in chunks]
    assert [m.SerializeToString() for m in sent(device)] == [
        m.SerializeToString() for m in expected]


def test_catalog_alone_does_not_enable_clear_signing():
    device = scripted_client(SIGNATURE, preload=False)
    device.ethereum_sign_tx(**TX, data=b"x", erc7730_catalog=erc7730.Catalog([PRIMARY]))
    start, = sent(device)
    assert isinstance(start, eth.EthereumSignTx)
    assert start.data_initial_chunk == b"x" and start.data_length == 1


@pytest.mark.parametrize("asked", ["parent", "other"])
def test_only_a_parent_of_an_input_is_fetched(asked):
    parent, other = b"\x01" * 32, b"\x02" * 32
    fetch = messages.TxRequest(request_type=types.TXMETA)
    fetch.details.tx_hash = parent if asked == "parent" else other
    finished = messages.TxRequest(request_type=types.TXFINISHED)
    finished.serialized.signature_index = 0
    finished.serialized.signature = b"s"
    device = scripted_client(fetch, finished, preload=False)
    device.tx_api = Mock()
    device.tx_api.get_tx.return_value = types.TransactionType(version=1, lock_time=0)
    source = types.TxInputType(address_n=[0], prev_hash=parent, prev_index=0,
                               script_type=types.SPENDWITNESS)
    if asked == "parent":
        assert device.sign_tx("Bitcoin", [source], [])[0] == [b"s"]
        device.tx_api.get_tx.assert_called_once_with("01" * 32)
    else:
        with pytest.raises(Exception, match="not the parent of any input"):
            device.sign_tx("Bitcoin", [source], [])
        device.tx_api.get_tx.assert_not_called()
