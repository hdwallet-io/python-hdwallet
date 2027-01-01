#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import pytest

from hdwallet import HDWallet
from hdwallet.cryptocurrencies import (
    Artax, BitcoinGreen, BitcoinPlus, Bitcore, Digitalcoin, Divi, Einsteinium, Gulden, Smileycoin, Stratis
)
from hdwallet.hds import BIP32HD


# Private key 1, its public key is the one of the BIP173 examples. The prefixes are from chainparams.cpp of each node:
# https://github.com/artax-committee/Artax/blob/master/src/chainparams.cpp
# https://github.com/bitcoin-green/bitcoingreen/blob/master/src/chainparams.cpp
# https://github.com/bitcore-btx/BitCore/blob/master/src/chainparams.cpp
# https://github.com/DiviProject/Divi/blob/master/divi/src/chainparams.cpp
# https://github.com/bitcoinplusorg/xbcwalletsource/blob/master/src/chainparams.cpp
# https://github.com/stratisproject/stratisX/blob/master/src/chainparams.cpp
# https://github.com/emc2foundation/einsteinium/blob/0.13_master_EMC2/src/chainparams.cpp
# https://github.com/Gulden/gulden-official/blob/master/src/chainparams.cpp
# https://github.com/tutor-web/smileyCoin/blob/master/src/chainparams.cpp
PRIVATE_KEY: str = "0000000000000000000000000000000000000000000000000000000000000001"

ADDRESSES: list = [
    (Artax, "mainnet", "P2SH", "8ZpLv9Wx9kDpG24FkWJcWHxQ8d16g8ud3h"),
    (BitcoinGreen, "mainnet", "P2SH", "3jm76qwVdafJSpPDTUJngngxaZunEGpcqP"),
    (Bitcore, "mainnet", "P2WPKH", "btx1qw508d6qejxtdg4y5r3zarvary0c5xw7kyj28y2"),
    (Divi, "testnet", "P2PKH", "y7f7RFKf49GYpZa2d6QdEHFLcEFfuoNcer"),
    (Divi, "testnet", "P2SH", "8y9wuFpErvgh5TCLmvdvzREBm8G3NtScZu"),
    (BitcoinPlus, "mainnet", "P2SH", "bXTktRVFiqGX44Q4PccxzhC7JRGJNCsbMx"),
    (Stratis, "testnet", "P2SH", "2NByiBUaEXrhmqAsg7BbLpcQSAQs1EDwt5w")
]

WIFS: list = [
    (Divi, "testnet", "91avARGdfge8E4tZfYLoxeJ5sGBdNJQH4kvjJoQFacbgwmaKkrx", "wif"),
    (Divi, "testnet", "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA", "wif-compressed"),
    (Einsteinium, "mainnet", "6u823ozcyt2rjPH8Z2ErsSXJB5PPQwK7VVTwwN4mxLBFrao69XQ", "wif"),
    (Einsteinium, "mainnet", "T33ydQRKp4FCW5LCLLUB7deioUMoveiwekdwUwyfRDeGZm76aUjV", "wif-compressed"),
    (Gulden, "mainnet", "6ZgaHVWJTdGbPBU5VE2sLEXZ1wECuttMd6ksVsBp1n7NvQVHraN", "wif"),
    (Gulden, "mainnet", "RZFfunpL4X5pkuCWoaXF9thrK8MHaU1g2LQdtQWiWS79kT3T8GCa", "wif-compressed"),
    (Smileycoin, "mainnet", "68QtzUftP6UedWuuhgxsw4jV7TDsTjvyPnqUKvFA6G2LWKcvPjM", "wif"),
    (Smileycoin, "mainnet", "PdiUUh8dnXB36B2XcbPdodUX5Ujoj2VDubJwcW1V8DJu69XHZWGg", "wif-compressed"),
    (Stratis, "testnet", "7UAg3kdAU7Xi2LA7xsnr5tiTk1rbTudzsMfn5um1rUHrF8oECmq", "wif"),
    (Stratis, "testnet", "VYuhM9YcnfpY4sZFjdBMebG12rmu7mLJRGE9zfsGmMTNMPU8232D", "wif-compressed")
]

# BIP32 test vector 1, chain m. Digitalcoin has the same versions as Bitcoin:
# https://github.com/lomtax/digitalcoin/blob/master/src/chainparams.cpp
ROOT_XPRIVATE_KEY: str = (
    "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
)
ROOT_XPUBLIC_KEY: str = (
    "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"
)


@pytest.mark.parametrize("cryptocurrency, network, address_type, address", ADDRESSES)
def test_address_prefixes(cryptocurrency, network, address_type, address):

    hdwallet: HDWallet = HDWallet(
        cryptocurrency=cryptocurrency, hd=BIP32HD, network=network
    ).from_private_key(private_key=PRIVATE_KEY)

    assert hdwallet.address(address=address_type) == address


@pytest.mark.parametrize("cryptocurrency, network, wif, wif_type", WIFS)
def test_wif_prefixes(cryptocurrency, network, wif, wif_type):

    hdwallet: HDWallet = HDWallet(
        cryptocurrency=cryptocurrency, hd=BIP32HD, network=network
    ).from_wif(wif=wif)

    assert hdwallet.private_key() == PRIVATE_KEY
    assert hdwallet.wif(wif_type=wif_type) == wif


def test_digitalcoin_extended_keys():

    hdwallet: HDWallet = HDWallet(
        cryptocurrency=Digitalcoin, hd=BIP32HD
    ).from_xprivate_key(xprivate_key=ROOT_XPRIVATE_KEY)

    assert hdwallet.root_xpublic_key() == ROOT_XPUBLIC_KEY

    hdwallet = HDWallet(
        cryptocurrency=Digitalcoin, hd=BIP32HD
    ).from_xpublic_key(xpublic_key=ROOT_XPUBLIC_KEY)

    assert hdwallet.root_xpublic_key() == ROOT_XPUBLIC_KEY
