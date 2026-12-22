"""Cross-check only the public BIP39 fixture used by TRI7 wallet::seed_tests."""

import unittest

from hdwallet import HDWallet
from hdwallet.derivations import BIP44Derivation
from hdwallet.hds import BIP32HD
from hdwallet.mnemonics import BIP39Mnemonic

from hdwallet.cryptocurrencies import CRYPTOCURRENCIES, Triangles, get_cryptocurrency
from hdwallet.symbols import TRI

MN12 = "abandon " * 11 + "about"


class TrianglesTests(unittest.TestCase):
    def test_registry(self):
        self.assertIs(get_cryptocurrency(TRI), Triangles)
        self.assertIs(CRYPTOCURRENCIES.cryptocurrency('Triangles'), Triangles)
        self.assertEqual(Triangles.COIN_TYPE, 2223)

    def test_receiving_addresses(self):
        for coin, index, phrase, expected in (
            (2223, 0, "", "TWrw4PfBWQkanfBfEVrAhLkhjyJaMQLNE6"),
            (2223, 1, "", "TBJZfB8YUHdo1iXSa1TRtoycL8rHAmiUPk"),
            (2223, 2, "25th word", "TVV38ypCEuAZVcvbE3WFMgKcqdUxAzSnVr"),
            (2222, 0, "", "TDrHzzu8pwHh1i4p2UwCFcQi3ktsBXpDDy"),
            (2222, 1, "", "TTnL9domAvoj5jbEdFdWegx3J9GpguXeKs"),
            (2222, 2, "25th word", "TSp4ApzLKoZ3SdHCHT6nTL6WP4Nhxdnpds"),
        ):
            with self.subTest(coin=coin, index=index):
                wallet = HDWallet(cryptocurrency=Triangles, hd=BIP32HD, passphrase=phrase)
                wallet.from_mnemonic(mnemonic=BIP39Mnemonic(mnemonic=MN12))
                wallet.from_derivation(BIP44Derivation(coin_type=coin, address=index))
                self.assertEqual(wallet.path(), f"m/44'/{coin}'/0'/0/{index}")
                self.assertEqual(wallet.address(), expected)

    def test_default_is_current(self):
        wallet = HDWallet(cryptocurrency=Triangles)
        wallet.from_mnemonic(mnemonic=BIP39Mnemonic(mnemonic=MN12))
        self.assertEqual(wallet.path(), "m/44'/2223'/0'/0/0")
        self.assertEqual(wallet.address(), "TWrw4PfBWQkanfBfEVrAhLkhjyJaMQLNE6")

    def test_public_key_only(self):
        public_key = "03a6212cad0d8dd17792309c23668ba37aceaf38bbe7e4e6f67e0f4dfeb18579a1"
        wallet = HDWallet(cryptocurrency=Triangles).from_public_key(public_key=public_key)
        self.assertEqual(wallet.address(), "TWrw4PfBWQkanfBfEVrAhLkhjyJaMQLNE6")
        self.assertIsNone(wallet.private_key())
