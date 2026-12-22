# This file is part of the TREZOR project.
#
# Copyright (C) 2012-2016 Marek Palatinus <slush@satoshilabs.com>
# Copyright (C) 2012-2016 Pavol Rusnak <stick@satoshilabs.com>
# Copyright (C) 2016      Jochen Hoenicke <hoenicke@gmail.com>
#
# This library is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This library is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Lesser General Public License for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with this library.  If not, see <http://www.gnu.org/licenses/>.

import binascii
from decimal import Decimal
import requests
import json
import os
import struct

from . import types_pb2 as proto_types

cache_dir = None
offline_only = False


class OfflineFixtureError(Exception):
    """An authoritative transaction fixture is missing or malformed."""


def configure_offline_fixtures(path):
    """Make transaction lookup fail closed against a fixed fixture tree."""
    global cache_dir, offline_only
    cache_dir = os.path.abspath(path)
    offline_only = True


def pack_varint(n):
    if n < 253:
        return struct.pack("<B", n)
    elif n <= 0xFFFF:
        return struct.pack("<BH", 253, n)
    elif n <= 0xFFFFFFFF:
        return struct.pack("<BL", 254, n)
    else:
        return struct.pack("<BQ", 255, n)


class TxApi(object):

    def __init__(self, network, url):
        self.network = network
        self.url = url

    def fetch_json(self, url, resource, resourceid):
        global cache_dir, offline_only
        # An API without a URL is cache-only: it never falls back to HTTP.
        strict = offline_only or self.url is None
        cache_file = None
        if cache_dir:
            fixture_name = '%s_%s_%s.json' % (
                self.network, resource, resourceid)
            if os.path.basename(fixture_name) != fixture_name:
                raise OfflineFixtureError(
                    'Invalid fixture key: network=%s resource=%s id=%s' %
                    (self.network, resource, resourceid))
            cache_file = os.path.join(cache_dir, fixture_name)
            try:  # looking into cache first
                with open(cache_file) as f:
                    return json.load(f)
            except OSError as exc:
                if strict:
                    raise OfflineFixtureError(
                        'Missing offline transaction fixture: '
                        'network=%s resource=%s id=%s path=%s' %
                        (self.network, resource, resourceid, cache_file)
                    ) from exc
            except (TypeError, ValueError) as exc:
                if strict:
                    raise OfflineFixtureError(
                        'Invalid offline transaction fixture: '
                        'network=%s resource=%s id=%s path=%s' %
                        (self.network, resource, resourceid, cache_file)
                    ) from exc
        if strict:
            raise OfflineFixtureError(
                'Offline transaction fixtures are enabled without a fixture '
                'directory: network=%s resource=%s id=%s' %
                (self.network, resource, resourceid))
        try:
            # print('request %s/%s/%s' % (self.url, resource, resourceid))
            r = requests.get('%s/%s/%s' % (self.url, resource, resourceid), headers={'User-agent': 'Mozilla/5.0'})
            r.raise_for_status()  # raises exception when not a 2xx response
            if r.status_code != 204:
              return r.json()
            j = r.json()

        except:
            raise Exception('URL error: %s' % url)
        if cache_file:
            try: # saving into cache
                json.dump(j, open(cache_file, 'w'))
            except:
                pass
        return j

    def get_tx(self, txhash):
        raise NotImplementedError


class TxApiInsight(TxApi):

    def __init__(self, network, url, zcash=None):
        super(TxApiInsight, self).__init__(network, url)
        self.zcash = zcash

    def get_tx(self, txhash):
        data = self.fetch_json(self.url, 'tx', txhash)
        # print(json.dumps(data, indent=2))


        t = proto_types.TransactionType()
        t.version = data['version']
        t.lock_time = data['locktime']

        for vin in data['vin']:
            i = t.inputs.add()
            if 'coinbase' in vin.keys():
                i.prev_hash = b"\0"*32
                i.prev_index = 0xffffffff # signed int -1
                i.script_sig = binascii.unhexlify(vin['coinbase'])
                i.sequence = vin['sequence']

            else:
                i.prev_hash = binascii.unhexlify(vin['txid'])
                i.prev_index = vin['vout']
                i.script_sig = binascii.unhexlify(vin['scriptSig']['hex'])
                i.sequence = vin['sequence']

        for vout in data['vout']:
            o = t.bin_outputs.add()
            o.amount = int(Decimal(str(vout['value'])) * 100000000)
            o.script_pubkey = binascii.unhexlify(vout['scriptPubKey']['hex'])

        if self.zcash:
            if (t.version & 0x7fffffff) in (3, 4):
                raw = binascii.unhexlify(self.fetch_json(self.url, 'rawtx', txhash)['rawtx'])
                # TXEXTRADATA starts after locktime, including expiry and shielded data.
                def size(n):
                    return len(pack_varint(n))
                offset = 8 + size(len(t.inputs)) + size(len(t.bin_outputs)) + 4
                offset += sum(40 + size(len(i.script_sig)) + len(i.script_sig) for i in t.inputs)
                offset += sum(8 + size(len(o.script_pubkey)) + len(o.script_pubkey) for o in t.bin_outputs)
                t.expiry, = struct.unpack_from('<I', raw, offset)
                t.extra_data = raw[offset:]
            elif t.version == 2:
                joinsplit_cnt = len(data['vjoinsplit'])
                if joinsplit_cnt == 0:
                    t.extra_data =b'\x00'
                else:
                    if joinsplit_cnt >= 253:
                        # we assume cnt < 253, so we can treat varIntLen(cnt) as 1
                        raise ValueError('Too many joinsplits')
                    extra_data_len = 1 + joinsplit_cnt * 1802 + 32 + 64
                    raw = self.fetch_json(self.url, 'rawtx', txhash)
                    raw = binascii.unhexlify(raw['rawtx'])
                    t.extra_data = raw[-extra_data_len:]

        if "_dash" in self.network:
            dip2_type = data.get("type", 0)

            if t.version == 3 and dip2_type != 0:
                # It's a DIP2 special TX with payload

                if "extraPayloadSize" not in data or "extraPayload" not in data:
                    raise ValueError("Payload data missing in DIP2 transaction")

                if data["extraPayloadSize"] * 2 != len(data["extraPayload"]):
                    raise ValueError("length mismatch")
                t.extra_data = pack_varint(data["extraPayloadSize"]) + binascii.unhexlify(
                    data["extraPayload"]
                )

            # Trezor (and therefore KeepKey) firmware doesn't understand the
            # split of version and type, so let's mimic the old serialization
            # format
            t.version |= dip2_type << 16

        return t

    def get_raw_tx(self, txhash):
        data = self.fetch_json(self.url, 'rawtx', txhash)['rawtx']
        return data

class TxApiBs(TxApi):
  # parser for blockstream.info api

    def __init__(self, network, url, zcash=None):
        super(TxApiBs, self).__init__(network, url)
        self.zcash = zcash

    def get_tx(self, txhash):
        data = self.fetch_json(self.url, 'tx', txhash)
        print(json.dumps(data, indent=2))


        t = proto_types.TransactionType()
        t.version = data['version']
        t.lock_time = data['locktime']

        for vin in data['vin']:
            i = t.inputs.add()
            if 'coinbase' in vin.keys():
                i.prev_hash = b"\0"*32
                i.prev_index = 0xffffffff # signed int -1
                i.script_sig = binascii.unhexlify(vin['coinbase'])
                i.sequence = vin['sequence']

            else:
                i.prev_hash = binascii.unhexlify(vin['txid'])
                i.prev_index = vin['vout']
                # i.script_sig = binascii.unhexlify(vin['scriptsig'])
                i.script_sig = bytes.fromhex(vin['scriptsig'])
                i.sequence = vin['sequence']

        for vout in data['vout']:
            o = t.bin_outputs.add()
            o.amount = int(Decimal(str(vout['value'])) * 100000000)
            o.script_pubkey = bytes.fromhex(vout['scriptpubkey'])

        if self.zcash:
            if t.version == 2:
                joinsplit_cnt = len(data['vjoinsplit'])
                if joinsplit_cnt == 0:
                    t.extra_data =b'\x00'
                else:
                    if joinsplit_cnt >= 253:
                        # we assume cnt < 253, so we can treat varIntLen(cnt) as 1
                        raise ValueError('Too many joinsplits')
                    extra_data_len = 1 + joinsplit_cnt * 1802 + 32 + 64
                    raw = self.fetch_json(self.url, 'rawtx', txhash)
                    raw = binascii.unhexlify(raw['rawtx'])
                    t.extra_data = raw[-extra_data_len:]

        if "_dash" in self.network:
            dip2_type = data.get("type", 0)

            if t.version == 3 and dip2_type != 0:
                # It's a DIP2 special TX with payload

                if "extrapayloadsize" not in data or "extrapayload" not in data:
                    raise ValueError("Payload data missing in DIP2 transaction")

                if data["extrapayloadsize"] * 2 != len(data["extrasayload"]):
                    raise ValueError("length mismatch")
                t.extra_data = pack_varint(data["extrapayloadsize"]) + binascii.unhexlify(
                    data["extrapayload"]
                )

            # Trezor (and therefore KeepKey) firmware doesn't understand the
            # split of version and type, so let's mimic the old serialization
            # format
            t.version |= dip2_type << 16

        return t

    def get_raw_tx(self, txhash):
        data = self.fetch_json(self.url, 'rawtx', txhash)['rawtx']
        return data


TxApiBitcoin = TxApiInsight(network='insight_bitcoin', url='https://btc.coinquery.com/api')
TxApiTestnet = TxApiInsight(network='insight_testnet', url='https://test-insight.bitpay.com/api')
# TxApiTestnet = TxApiBs(network='blockstream_testnet', url='https://blockstream.info/testnet/api')
TxApiZcashTestnet = TxApiInsight(network='insight_zcashtestnet', url='https://explorer.testnet.z.cash/api', zcash=True)
TxApiBitcoinGold = TxApiInsight(network='insight_bitcoingold', url='https://btg.coinquery.com/api')
TxApiGroestlcoin = TxApiInsight(network='insight_groestlcoin', url='https://groestlsight.groestlcoin.org/api')
TxApiGroestlcoinTestnet = TxApiInsight(network='insight_groestlcoin_testnet', url='https://groestlsight-test.groestlcoin.org/api')
TxApiDash = TxApiInsight(network='insight_dash', url='https://dash.coinquery.com/api')
# Cache only: the DigiDollar fixtures are regtest transactions no public explorer has, so a miss fails
TxApiDigiByte = TxApiInsight(network='insight_digibyte', url=None)
