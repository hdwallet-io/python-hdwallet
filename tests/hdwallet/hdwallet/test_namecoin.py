#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import json

from hdwallet import HDWallet
from hdwallet.cli.__main__ import cli_main
from hdwallet.cryptocurrencies import Namecoin
from hdwallet.hds import BIP44HD


# Address and wif from the tests of iancoleman/bip39, and the same key encrypted with BIP38:
# https://github.com/iancoleman/bip39/blob/master/tests/spec/tests.js
PRIVATE_KEY: str = "cf05e2029714b97f03e7c3993f80e146b0c3bc2c98f1ef6115f79b91835226f7"
ADDRESS: str = "Mw2vK2Bvex1yYtYF6sfbEg2YGoUc98YUD2"
WIF: str = "TkJvbqVdNnGsCtFaV2nE8x3qqhYnYriRkGAB4747cEDRg9VUKKiz"
ENCRYPTED_WIF: str = "6PYSUGurpyuE26STqQjBwp9JNmmP8Ya4YsuHo7w6KneA99StqqHXkmqTHb"
PASSPHRASE: str = "TestingOneTwoThree"


def test_namecoin_from_private_key():

    hdwallet: HDWallet = HDWallet(
        cryptocurrency=Namecoin, hd=BIP44HD
    ).from_private_key(private_key=PRIVATE_KEY)

    assert hdwallet.address() == ADDRESS
    assert hdwallet.wif() == WIF


def test_namecoin_from_wif():

    hdwallet: HDWallet = HDWallet(
        cryptocurrency=Namecoin, hd=BIP44HD
    ).from_wif(wif=WIF)

    assert hdwallet.private_key() == PRIVATE_KEY
    assert hdwallet.address() == ADDRESS


def test_namecoin_cli_bip38(cli_tester):

    cli = cli_tester.invoke(cli_main, [
        "dump", "--symbol", "NMC", "--wif", ENCRYPTED_WIF, "--bip38", "true", "--passphrase", PASSPHRASE
    ])

    assert json.loads(cli.output)["derivation"]["wif"] == WIF
