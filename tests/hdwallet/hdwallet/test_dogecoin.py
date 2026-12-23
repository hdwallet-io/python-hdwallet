#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import json
import pytest

from hdwallet import HDWallet
from hdwallet.cli.__main__ import cli_main
from hdwallet.cryptocurrencies import Dogecoin
from hdwallet.hds import BIP44HD


# (private key, wif) from the test data of Dogecoin Core, and the same key encrypted with BIP38:
# https://github.com/dogecoin/dogecoin/blob/master/src/test/data/base58_keys_valid.json
PASSPHRASE: str = "TestingOneTwoThree"
VECTORS: dict = {
    "mainnet": {
        "wif": (
            "81517fd848ebfeda7e2c684e7a3f5ebbb28b15d52d33d8a201d8873a0cdaf761",
            "6K7a8wZW8A1oZxNd7wZz8PhgAAaDxybkzNpD1sGVvmSaBmc3Hg2",
            "6PRMLGib3Mzj5dkzdEBCLhSxoxRrWHbhSx6JZc5ULGeuFuoczGtdxWd2hz"
        ),
        "wif-compressed": (
            "0e017cc6ad98c6646a1139114e8dcd9bf2537f3e0306a2f43dea03f91fea370a",
            "QP5rQxpaP8HHPEdCEqxTjiHGWRvsyPvzZJeJ9BCxpfT13FN9VesQ",
            "6PYVzmXj7TGYrc3qtmvSmhQBwMi4ZEFs6DA7FBKBKiaS9xcMzb3BVzaue3"
        )
    },
    "testnet": {
        "wif": (
            "73423bf1fa6526ee571f3b4b4ad19799c81d40ce5c18a37d87dc38b55746627d",
            "96MAePnF8ppQm8165ABvzSEShnNy3vgxjmMhcqEkQVZ9FtPV2XL",
            "6PRJpygM7aBfqXEoPTkNv8sapB8E5WVWag4LHk5jZeRuK39AF1x1HaKdPz"
        ),
        "wif-compressed": (
            "ae03398655b29f80badf1e6909e75ccf9bcdb6062e8886d0aca4b3d46a82aa83",
            "ckaDjxhDsVyZTHLUF7uoojCXVYcciUGeEk53VFzKUJsKUKhnbUnZ",
            "6PYVK9UTFSRi4CEPZzszV9yevSa9YKpFrnVwxFwVigSGmv1jwfzr2xDMXq"
        )
    }
}


@pytest.mark.parametrize("network", ["mainnet", "testnet"])
def test_dogecoin_from_private_key(network):

    for wif_type, (private_key, wif, _) in VECTORS[network].items():
        hdwallet: HDWallet = HDWallet(
            cryptocurrency=Dogecoin, hd=BIP44HD, network=network
        ).from_private_key(private_key=private_key)

        assert hdwallet.wif(wif_type=wif_type) == wif


@pytest.mark.parametrize("network", ["mainnet", "testnet"])
def test_dogecoin_from_wif(network):

    for wif_type, (private_key, wif, _) in VECTORS[network].items():
        hdwallet: HDWallet = HDWallet(
            cryptocurrency=Dogecoin, hd=BIP44HD, network=network
        ).from_wif(wif=wif)

        assert hdwallet.private_key() == private_key
        assert hdwallet.wif_type() == wif_type


@pytest.mark.parametrize("network", ["mainnet", "testnet"])
def test_dogecoin_cli_bip38(cli_tester, network):

    for private_key, wif, encrypted_wif in VECTORS[network].values():
        args: list = [
            "--symbol", "DOGE", "--network", network,
            "--wif", encrypted_wif, "--bip38", "true", "--passphrase", PASSPHRASE
        ]
        derivation: dict = json.loads(cli_tester.invoke(cli_main, ["dump", *args]).output)["derivation"]
        assert derivation["private_key"] == private_key
        assert derivation["wif"] == wif

        # A single key has no derivations to list, so any output is an error
        assert cli_tester.invoke(cli_main, ["dumps", *args]).output == ""
