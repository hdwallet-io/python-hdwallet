#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import pytest

from hdwallet import HDWallet
from hdwallet.cryptocurrencies import Bismuth
from hdwallet.exceptions import AddressError
from hdwallet.hds import (
    BIP32HD, BIP44HD
)
from hdwallet.mnemonics import BIP39Mnemonic


# Private key and ECDSA addresses from the official Bismuth polysign test vectors:
# https://github.com/bismuthfoundation/polysign/blob/master/tests/test_addresses.py
PRIVATE_KEY: str = "e5b42f3c3fe02e161d42ff4707a174a5715b2badc7d4d3aebbea9081bd9123d5"
VECTORS: dict = {
    "mainnet": {
        "address": "Bis1SAk19HCWpDAThwFiaP9xA6zWjzsga7Hog",
        "wif": "L4vE1dNdgKY8bhnVkAd4abAynRfvLoM2f2wPkQsfRRhqpm2a8kCU"
    },
    "testnet": {
        "address": "tBisH4YbEridY7Xw2Dv5sP727VA7tV2j5fTk7",
        "wif": "cVHDUYNV7PEPm9Fm8aSBwug3QeyL1FSij55rrqLAvYMr5W7treVD"
    }
}
MNEMONIC: str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"


def test_bismuth_cryptocurrency():

    assert Bismuth.NAME == "Bismuth"
    assert Bismuth.SYMBOL == "BIS"
    assert Bismuth.COIN_TYPE == 209
    assert Bismuth.SUPPORT_BIP38
    assert Bismuth.DEFAULT_PATH == "m/44'/209'/0'/0/0"
    assert Bismuth.ADDRESSES.get_addresses() == ["P2PKH"]
    assert Bismuth.NETWORKS.MAINNET.PUBLIC_KEY_ADDRESS_PREFIX == 0x4f545b
    assert Bismuth.NETWORKS.TESTNET.PUBLIC_KEY_ADDRESS_PREFIX == 0x017ab685


@pytest.mark.parametrize("network", ["mainnet", "testnet"])
def test_bismuth_from_private_key(network):

    hdwallet: HDWallet = HDWallet(
        cryptocurrency=Bismuth, hd=BIP32HD, network=network
    ).from_private_key(private_key=PRIVATE_KEY)

    assert hdwallet.address() == VECTORS[network]["address"]
    assert hdwallet.wif() == VECTORS[network]["wif"]
    assert hdwallet.dump(exclude={"root"})["address"] == VECTORS[network]["address"]


@pytest.mark.parametrize("network", ["mainnet", "testnet"])
def test_bismuth_from_wif(network):

    hdwallet: HDWallet = HDWallet(
        cryptocurrency=Bismuth, hd=BIP32HD, network=network
    ).from_wif(wif=VECTORS[network]["wif"])

    assert hdwallet.private_key() == PRIVATE_KEY
    assert hdwallet.address() == VECTORS[network]["address"]


def test_bismuth_from_mnemonic():

    hdwallet: HDWallet = HDWallet(
        cryptocurrency=Bismuth, hd=BIP44HD, network="mainnet"
    ).from_mnemonic(mnemonic=BIP39Mnemonic(mnemonic=MNEMONIC))

    assert hdwallet.path() == "m/44'/209'/0'/0/0"
    assert hdwallet.address() == "Bis1LenEHPex4WwY3BLxFGRmxNtsvKqgxkSbh"

    with pytest.raises(AddressError):
        hdwallet.address(address="P2SH")
