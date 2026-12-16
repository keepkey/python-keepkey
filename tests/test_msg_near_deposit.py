"""1Click public, unfunded quotes, captured 2026-12-16 for the emulator.

Historical proofs exercise the offline verifier. Never fund the fixtures.
The host must check expiries and order status before using a live quote.
"""
import json
import struct
from pathlib import Path
from unittest.mock import patch

import common
from keepkeylib import messages_ethereum_pb2 as eth
from keepkeylib import messages_pb2 as proto
from keepkeylib import types_pb2 as types
from keepkeylib.client import CallException
from keepkeylib.tools import b58decode


PATH = [0x8000002c, 0x8000003c, 0x80000000, 0, 0]
ACCOUNT = bytes.fromhex("73d0385f4d8e00c5e6504c6030f47bf6212736a8")
USDT = bytes.fromhex("dac17f958d2ee523a2206206994597c13d831ec7")
QUOTES = json.loads((Path(__file__).parent / "fixtures" / "near-1click.json").read_text())
MAX_NONCE = 9007199254740991


def be(n):
    return n.to_bytes((n.bit_length() + 7) // 8, 'big')


def request(asset="eth", kind=0, nonce=0):
    q = QUOTES[asset]
    # Independent SDK 0.1.26 projection for the two captured responses.
    terms = dict(q["quoteRequest"])
    for key in ("depositMode", "confidentiality", "quoteWaitingTimeMs", "insured", "appFees"):
        del terms[key]
    terms.update(q["quote"], timestamp=q["timestamp"])
    projection = json.dumps(terms, sort_keys=True, separators=(',', ':')).encode("ascii")
    deposit = bytes.fromhex(terms["depositAddress"][2:])
    amount = int(terms["amountIn"])
    tx = eth.EthereumSignTx(chain_id=1, type=kind, nonce=be(nonce),
                            gas_limit=be(21000), to=deposit, value=be(amount))
    if kind == 2:
        tx.max_fee_per_gas = be(2000000000)
        tx.max_priority_fee_per_gas = be(1000000000)
    else:
        tx.gas_price = be(2000000000)
    if asset == "usdt":
        tx.gas_limit = be(80000)
        tx.to = USDT
        tx.value = b''
        tx.data_initial_chunk = (bytes.fromhex("a9059cbb") + bytes(12) +
                                 deposit + amount.to_bytes(32, 'big'))
        tx.data_length = 68
    return eth.EthereumSignNearDeposit(
        version=1, address_n=PATH, payment=tx, quote_projection=projection,
        manager_signature=b58decode(q["signature"].split(':')[1], 64))


def changed(data, index):
    result = bytearray(data)
    result[index] ^= 1
    return bytes(result)


class TestNearDeposit(common.KeepKeyTest):
    def setUp(self):
        super().setUp()
        self.requires_fullFeature()
        self.requires_firmware("7.17.0")
        self.requires_release_capability("near-1click-evm-v1")

    def sign(self, msg):
        return self.client.ethereum_sign_near_deposit(
            PATH, msg.payment, msg.quote_projection, msg.manager_signature)

    def check_signature(self, tx, response):
        import rlp
        from eth_keys import keys
        from eth_utils import keccak

        payload = [tx.gas_limit, tx.to, tx.value, tx.data_initial_chunk]
        if tx.type == 2:
            fields = [b'\x01', tx.nonce, tx.max_priority_fee_per_gas, tx.max_fee_per_gas]
            digest = keccak(b'\x02' + rlp.encode(fields + payload + [[]]))
            v = response.signature_v
        else:
            digest = keccak(rlp.encode([tx.nonce, tx.gas_price] + payload + [b'\x01', b'', b'']))
            v = response.signature_v - 37
        self.assertEqual(response.hash, digest)
        sig = keys.Signature(vrs=(v, int.from_bytes(response.signature_r, 'big'),
                                  int.from_bytes(response.signature_s, 'big')))
        self.assertEqual(sig.recover_public_key_from_msg_hash(digest).to_canonical_address(),
                         ACCOUNT)

    def review(self, asset, kind, nonce, pay, minimum, fees, destination, gas):
        self.setup_mnemonic_allallall()
        pages = []
        original = self.client.callback_ButtonRequest

        def capture(btn):
            pages.append((btn.code,) + self.client.debug.read_confirm_text())
            return original(btn)

        msg = request(asset, kind, nonce)
        with patch.object(self.client, "callback_ButtonRequest", capture):
            response = self.sign(msg)
        review = types.ButtonRequest_ConfirmOutput
        self.assertEqual(pages, [
            (review, "NEAR 1CLICK / ETHEREUM",
             "Pay %s\nMin %s\nPayout + refund 44'/60'/0'/0/0" % (pay, minimum)),
            (review, "1CLICK QUOTE FEES", fees),
            (review, "DEPOSIT NONCE %d" % nonce, destination + "\nDeadline 2026-12-19 04:15:05Z"),
            (types.ButtonRequest_SignTx, "HOLD TO SIGN 1CLICK",
             "Pay %s\nMax gas %s ETH\nInactive 2026-12-19 04:15:05Z" % (pay, gas)),
        ])
        self.check_signature(msg.payment, response)

    def review_eth(self, kind, nonce):
        self.review("eth", kind, nonce, "0.03 ETH", "41.285018 USDT",
                    "Withdraw 0.3 USDT\nRefund 0.000035 ETH\nQuoted 2026-12-16 04:00:13.809Z",
                    "0xd2deb98CA65697bCd0B5\nE64FA6263545E6De9c18", "0.000042")

    def review_usdt(self, kind, nonce):
        self.review("usdt", kind, nonce, "40 USDT", "0.028062905719096096 ETH",
                    "Withdraw 0.000035 ETH\nRefund 0.3 USDT\nQuoted 2026-12-16 04:00:14.656Z",
                    "0x8E6c87bA45c5e1Ab8eb9\n596C6B604B2e41E9e59F", "0.00016")

    def test_eth_legacy(self):
        self.review_eth(0, 0)

    def test_eth_eip1559(self):
        self.review_eth(2, MAX_NONCE)

    def test_usdt_legacy(self):
        self.review_usdt(0, 128)

    def test_usdt_eip1559(self):
        self.review_usdt(2, MAX_NONCE)

    def refused(self, msg):
        result = self.client.call_raw(msg)
        self.assertIsInstance(result, proto.Failure)

    def test_wrong_wallet(self):
        self.setup_mnemonic_nopin_nopassphrase()
        for asset in QUOTES:
            self.refused(request(asset))

    def test_active_wallet_and_pin(self):
        self.client.load_device_by_mnemonic(
            mnemonic=self.mnemonic_all, pin=self.pin4, passphrase_protection=True,
            label='test', language='english')
        # LoadDevice leaves the PIN cached. Start the operation locked.
        self.client.clear_session()
        self.assertIsInstance(self.client.call_raw(request()), proto.PinMatrixRequest)
        self.refused(proto.Cancel())
        self.client.set_passphrase("different emulator account")
        with self.assertRaises(CallException) as failure:
            self.sign(request())
        self.assertEqual(failure.exception.args[0], types.Failure_SyntaxError)

    def test_proof_and_account_are_mandatory(self):
        self.setup_mnemonic_allallall()
        for field, value in (
                ("version", 2), ("quote_projection", b''), ("quote_projection", bytes(1537)),
                ("manager_signature", bytes(63)), ("manager_signature", bytes(65)),
                ("manager_signature", request("usdt").manager_signature),
                ("manager_signature", changed(request().manager_signature, 63)),
                ("quote_projection", changed(request().quote_projection, 20)),
                ("quote_projection", request().quote_projection + b'\x00')):
            msg = request()
            setattr(msg, field, value)
            self.refused(msg)
        for path in ([], PATH[:-1], PATH[:-1] + [1], PATH + [0]):
            msg = request()
            msg.address_n[:] = path
            self.refused(msg)

    def test_payment_and_fees_are_bound(self):
        self.setup_mnemonic_allallall()
        for field, value in (
                ("chain_id", 0), ("chain_id", 10), ("type", 1), ("tx_type", 0),
                ("nonce", b'\0'), ("nonce", be(MAX_NONCE + 1)), ("gas_limit", be(22000)),
                ("gas_price", b''), ("gas_price", be(10**12)), ("gas_price", bytes(9)),
                ("value", b'\0' + request().payment.value),
                ("value", changed(request().payment.value, -1)), ("to", ACCOUNT),
                ("data_length", 0), ("data_initial_chunk", b''),
                ("token_shortcut", "USDT"), ("token_to", ACCOUNT), ("token_value", b'\1'),
                ("address_type", types.TRANSFER), ("max_fee_per_gas", be(1))):
            with self.subTest(field=field, value=value):
                msg = request()
                setattr(msg.payment, field, value)
                self.refused(msg)
        for field in ("chain_id", "nonce", "type", "gas_price", "to", "gas_limit", "value"):
            msg = request()
            msg.payment.ClearField(field)
            self.refused(msg)
        for field in ("address_n", "to_address_n"):
            msg = request()
            getattr(msg.payment, field).extend(PATH)
            self.refused(msg)
        for field, value in (("max_priority_fee_per_gas", be(3000000000)), ("gas_price", be(1))):
            msg = request("eth", 2)
            setattr(msg.payment, field, value)
            self.refused(msg)

    def test_only_exact_usdt_transfer(self):
        self.setup_mnemonic_allallall()
        data = request("usdt").payment.data_initial_chunk
        for field, value in (
                ("value", b'\1'), ("to", ACCOUNT), ("gas_limit", be(44999)),
                ("gas_limit", be(200001)), ("data_length", 69), ("data_length", 67),
                ("data_initial_chunk", data[:67]), ("data_initial_chunk", data + b'\0'),
                ("data_initial_chunk", bytes.fromhex("095ea7b3") + data[4:])):
            msg = request("usdt")
            setattr(msg.payment, field, value)
            self.refused(msg)
        for offset in (0, 4, 15, 16, 35, 36, 59, 60, 67):
            msg = request("usdt")
            msg.payment.data_initial_chunk = changed(data, offset)
            self.refused(msg)

    def test_noncanonical_frames(self):
        self.setup_mnemonic_allallall()
        msg = request()
        data = msg.SerializeToString()
        payment = msg.payment.SerializeToString()
        self.assertTrue(data.endswith(b'\x2a' + bytes([len(payment)]) + payment))
        start = data[:-len(payment)-1]
        for raw in (data + b'\x08\x01', data + b'\x30\x01', b'\x08\x81\x00' + data[2:],
                    data[2:] + data[:2], data[:-1], data + b'\x00',
                    start + bytes([len(payment) + 2]) + payment + b'\x60\x01',
                    start + bytes([len(payment) + 2]) + payment + b'\x58\x01'):
            frame = b'##' + struct.pack(">HL", 1713, len(raw)) + raw
            self.client.transport._write(frame, msg)
            self.assertIsInstance(self.client.transport.read_blocking(), proto.Failure)
        self.assertEqual(self.client.call(proto.Ping(message="ok")).message, "ok")

    def test_cancel_each_page_and_forget_review(self):
        self.setup_mnemonic_allallall()
        for index in range(4):
            response = self.client.call_raw(request("usdt", 2))
            for page in range(index + 1):
                self.assertIsInstance(response, proto.ButtonRequest)
                self.client.debug.press_button(page != index)
                response = self.client.call_raw(proto.ButtonAck())
            self.assertIsInstance(response, proto.Failure)
            self.assertEqual(response.code, types.Failure_ActionCancelled)
            self.refused(eth.EthereumTxAck(data_chunk=b'\0'))
        self.assertIsInstance(self.client.call_raw(request()), proto.ButtonRequest)
        self.refused(proto.Cancel())
        ordinary = request().payment
        ordinary.address_n.extend(PATH)
        self.assertIsInstance(self.client.call_raw(ordinary), proto.ButtonRequest)
        self.assertNotIn("1CLICK", self.client.debug.read_confirm_text()[0])
        self.client.debug.press_no()
        self.refused(proto.ButtonAck())

    def test_interrupted_review_is_terminal(self):
        self.setup_mnemonic_allallall()
        for interruption in (proto.Ping(message="interrupt"), eth.EthereumTxAck(data_chunk=b'1')):
            self.assertIsInstance(self.client.call_raw(request()), proto.ButtonRequest)
            self.refused(interruption)
            self.assertEqual(self.client.call(proto.Ping(message="ok")).message, "ok")
            self.refused(eth.EthereumTxAck(data_chunk=b'1'))
        self.assertIsInstance(self.client.call_raw(request()), proto.ButtonRequest)
        self.assertIsInstance(self.client.call_raw(proto.Initialize()), proto.Features)
        self.refused(eth.EthereumTxAck(data_chunk=b'1'))

    def test_client_never_downgrades_or_streams(self):
        msg = request()
        with patch.object(self.client, "call") as call:
            with patch.object(self.client, "features", proto.Features()):
                with self.assertRaises(RuntimeError):
                    self.sign(msg)
            call.assert_not_called()
            for reply in (proto.Success(), eth.EthereumTxRequest(data_length=1),
                          eth.EthereumTxRequest(signature_v=37),
                          eth.EthereumTxRequest(signature_v=0, signature_r=bytes(32),
                                                signature_s=bytes(32), hash=bytes(32))):
                call.reset_mock()
                call.return_value = reply
                with self.assertRaises(RuntimeError):
                    self.sign(msg)
                call.assert_called_once_with(msg)
