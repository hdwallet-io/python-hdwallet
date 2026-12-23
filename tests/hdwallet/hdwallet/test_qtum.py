#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import pytest

from hdwallet import HDWallet
from hdwallet.addresses import (
    P2TRAddress, P2WPKHAddress, P2WSHAddress
)
from hdwallet.cryptocurrencies import Qtum
from hdwallet.hds import BIP32HD


# (address class, address, witness program) from the test data of Qtum Core:
# https://github.com/qtumproject/qtum/blob/master/src/test/data/key_io_valid.json
VECTORS: dict = {
    "mainnet": [
        (P2WPKHAddress, "qc1qvyq0cc6rahyvsazfdje0twl7ez82ndmu3tfnhk", "6100fc6343edc8c874496cb2f5bbfec88ea9b77c"),
        (
            P2WSHAddress, "qc1qyucykdlhp62tezs0hagqury402qwhk589q80tqs5myh3rxq34nwqyr4y7j",
            "27304b37f70e94bc8a0fbf500e0c957a80ebda87280ef58214d92f119811acdc"
        ),
        (
            P2TRAddress, "qc1p83n3au0rjylefxq2nc2xh2y4jzz4pm6zxj4mw5pagdjjr2a9f36sf82qps",
            "3c671ef1e3913f94980a9e146ba895908550ef4234abb7503d436521aba54c75"
        )
    ],
    "testnet": [
        (P2WPKHAddress, "tq1qcrh3yqn4nlleplcez2yndq2ry8h9ncg3y58j76", "c0ef1202759fff90ff19128936814321ee59e111"),
        (
            P2WSHAddress, "tq1quyl9ujpgwr2chdzdnnalen48sup245vdfnh2jxhsuq3yx80rrwlq8l8vyu",
            "e13e5e482870d58bb44d9cfbfccea78702aad18d4ceea91af0e022431de31bbe"
        ),
        (
            P2TRAddress, "tq1p35n52jy6xkm4wd905tdy8qtagrn73kqdz73xe4zxpvq9t3fp50aq9ehl4t",
            "8d2745489a35b75734afa2da43817d40e7e8d80d17a26cd4460b0055c521a3fa"
        )
    ]
}


@pytest.mark.parametrize("network", ["mainnet", "testnet"])
def test_qtum_segwit_address_decode(network):

    for address_cls, address, witness_program in VECTORS[network]:
        assert address_cls.decode(address, hrp=Qtum.NETWORKS.get_network(network).HRP) == witness_program


def test_qtum_segwit_address():

    # From the tests of Trust Wallet Core:
    # https://github.com/trustwallet/wallet-core/blob/master/swift/Tests/Blockchains/QtumTests.swift
    hdwallet: HDWallet = HDWallet(cryptocurrency=Qtum, hd=BIP32HD).from_private_key(
        private_key="55f9cbb0376c422946fa28397c1219933ac60b312ede41bfacaf701ecd546625"
    )

    assert hdwallet.address(address="P2WPKH") == "qc1qytnqzjknvv03jwfgrsmzt0ycmwqgl0as6uywkk"
