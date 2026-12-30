import unittest
from keepkeylib import eos

class AssetToNumber(unittest.TestCase):

    def test_amount_without_decimal_point(self):
        for asset, amount in [
            ("10 EOS", 10),
            ("0 EOS", 0),
            ("-10 EOS", -10),
        ]:
            with self.subTest(asset=asset):
                self.assertEqual(
                    eos.asset_to_number(asset),
                    (amount, eos.symbol_from_string(0, "EOS")))

    def test_amount_with_decimal_point(self):
        for asset, amount in [
            ("10.0000 EOS", 100000),
            ("0.0001 EOS", 1),
            ("-1.5000 EOS", -15000),
        ]:
            with self.subTest(asset=asset):
                self.assertEqual(
                    eos.asset_to_number(asset),
                    (amount, eos.symbol_from_string(4, "EOS")))

    def test_malformed_amounts_are_rejected(self):
        for asset in ["EOS", " EOS", "10. EOS", "ten EOS", "10EOS"]:
            with self.subTest(asset=asset):
                with self.assertRaises(ValueError):
                    eos.asset_to_number(asset)

if __name__ == "__main__":
    unittest.main()
