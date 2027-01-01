"""Check the public Safe inputs without an emulator or a developer checkout."""
import hashlib
import json
from pathlib import Path
import unittest

from keepkeylib.signed_metadata import keccak256


ROOT = Path(__file__).resolve().parent / 'fixtures' / 'safe'


def _struct(name, types, values):
    fields = types[name]
    schema = name + '(' + ','.join(f["type"] + ' ' + f["name"] for f in fields) + ')'
    encoded = keccak256(schema.encode('ascii'))
    for field in fields:
        kind, value = field['type'], values[field['name']]
        if kind == 'bytes':
            encoded += keccak256(bytes.fromhex(value[2:]))
        elif kind == 'address':
            encoded += bytes.fromhex(value[2:]).rjust(32, b'\0')
        elif kind in ('uint8', 'uint256'):
            encoded += int(value).to_bytes(32, 'big')
        else:
            raise ValueError(kind)
    return keccak256(encoded)


class SafeFixtureIntegrity(unittest.TestCase):
    def test_public_safe_transaction_hashes(self):
        for name in ('eth-owner-rotation', 'eth-add-owner', 'eth-swap-owner',
                     'eth-native-send', 'eth-rejection', 'base-multisend-usdc-aave',
                     'base-multisend-permit2-swap'):
            with self.subTest(name=name):
                fixture = json.loads((ROOT / (name + '.json')).read_text())
                doc = fixture['typedData']
                self.assertEqual(doc['primaryType'], 'SafeTx')
                domain = _struct('EIP712Domain', doc['types'], doc['domain'])
                message = _struct('SafeTx', doc['types'], doc['message'])
                digest = keccak256(b'\x19\x01' + domain + message)
                self.assertEqual('0x' + digest.hex(), fixture['safeTxHash'])

    def test_public_program_hashes(self):
        entries = json.loads((ROOT / 'batch8.json').read_text())['entries']
        self.assertCountEqual([e['scope'] for e in entries], [1, 8453])
        for entry in entries:
            programs = entry['programs']
            self.assertEqual(len(programs), 13)
            self.assertEqual(len({p['selector_or_type_hash'][:8] for p in programs}), 13)
            for p in programs:
                digest = hashlib.sha256(bytes.fromhex(p['program_hex'])).hexdigest()
                self.assertEqual(digest, p['program_sha256'])
