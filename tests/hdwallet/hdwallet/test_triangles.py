#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

from hdwallet import HDWallet
from hdwallet.cryptocurrencies import CRYPTOCURRENCIES, Triangles, get_cryptocurrency
from hdwallet.derivations import BIP44Derivation
from hdwallet.mnemonics import BIP39Mnemonic
from hdwallet.symbols import TRI


MNEMONIC: str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

# (passphrase, address index, address, wif) at m/44'/2223'/0'/0/{index}, addresses checked with bip_utils
WALLET_VECTORS: list = [
    ("", 0, "TWrw4PfBWQkanfBfEVrAhLkhjyJaMQLNE6", "VcyL8QyEZ662TMq8TTDoHMkA9pKBUMUpjg7iteNVNVN8jSe5gCqs"),
    ("", 1, "TBJZfB8YUHdo1iXSa1TRtoycL8rHAmiUPk", "Vb1mTyZ2RYDZWQPACkATbZpbvB5AHkB4HSxiw9mA2hPJcT2b9uzV"),
    ("25th word", 2, "TVV38ypCEuAZVcvbE3WFMgKcqdUxAzSnVr", "Veyp7ST8cGTcyFWKY2GHCb5TsmpK5nYqe7pcXzeU6qarwERNfjK8")
]


def test_triangles_registry():

    assert get_cryptocurrency(TRI) is Triangles
    assert CRYPTOCURRENCIES.cryptocurrency("Triangles") is Triangles
    assert Triangles.COIN_TYPE == 2223
    assert Triangles.SUPPORT_BIP38


def test_triangles_addresses():

    for passphrase, index, address, wif in WALLET_VECTORS:
        hdwallet: HDWallet = HDWallet(
            cryptocurrency=Triangles, passphrase=passphrase
        ).from_mnemonic(
            mnemonic=BIP39Mnemonic(mnemonic=MNEMONIC)
        ).from_derivation(
            derivation=BIP44Derivation(coin_type=Triangles.COIN_TYPE, address=index)
        )
        assert hdwallet.path() == f"m/44'/2223'/0'/0/{index}"
        assert hdwallet.address() == address
        assert hdwallet.wif() == wif


def test_triangles_default_path():

    hdwallet: HDWallet = HDWallet(cryptocurrency=Triangles).from_mnemonic(
        mnemonic=BIP39Mnemonic(mnemonic=MNEMONIC)
    )
    assert hdwallet.path() == "m/44'/2223'/0'/0/0"
    assert hdwallet.address() == WALLET_VECTORS[0][2]


def test_triangles_from_public_key():

    hdwallet: HDWallet = HDWallet(cryptocurrency=Triangles).from_public_key(
        public_key="03a6212cad0d8dd17792309c23668ba37aceaf38bbe7e4e6f67e0f4dfeb18579a1"
    )
    assert hdwallet.address() == WALLET_VECTORS[0][2]
    assert hdwallet.private_key() is None
