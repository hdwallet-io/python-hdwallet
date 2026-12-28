#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import pytest

from hdwallet import HDWallet
from hdwallet.cryptocurrencies import (
    Evrmore, Foxdcoin, Ravencoin
)
from hdwallet.hds import BIP32HD
from hdwallet.seeds import BIP39Seed


# Testnet keys from src/test/data/base58_keys_valid.json, the same file in all three nodes:
# https://github.com/RavenProject/Ravencoin/blob/master/src/test/data/base58_keys_valid.json
TESTNET_WIFS: list = [
    ("9213qJab2HNEpMpYNBa7wHGFKKbkDn24jpANDs2huN3yi4J11ko", "36cb93b9ab1bdabf7fb9f2c04f1b9cc879933530ae7842398eef5a63a56800c2", "wif"),
    ("cTpB4YiyKiBcPxnefsDpbnDxFDffjqJob8wGCEDXxgQ7zQoMXJdH", "b9f4892c9e8282028fea1d2667c4dc5213564d41fc5783896a0d843fc15089f3", "wif-compressed")
]

# Testnet root keys (tprv / tpub) of the BIP39 mnemonic "abandon abandon ... about"
SEED: str = (
    "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1"
    "9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4"
)
ROOT_XPRIVATE_KEY: str = (
    "tprv8ZgxMBicQKsPe5YMU9gHen4Ez3ApihUfykaqUorj9t6FDqy3nP6eoXiAo2ssvpAjoLroQxHqr3R5nE3a5dU3DHTjTgJDd7zrbniJr6nrCzd"
)
ROOT_XPUBLIC_KEY: str = (
    "tpubD6NzVbkrYhZ4XYa9MoLt4BiMZ4gkt2faZ4BcmKu2a9te4LDpQmvEz2L2yDERivHxFPnxXXhqDRkUNnQCpZggCyEZLBktV7VaSmwayqMJy1s"
)


@pytest.mark.parametrize("cryptocurrency", [Ravencoin, Evrmore, Foxdcoin])
@pytest.mark.parametrize("wif, private_key, wif_type", TESTNET_WIFS)
def test_testnet_wif(cryptocurrency, wif, private_key, wif_type):

    hdwallet: HDWallet = HDWallet(
        cryptocurrency=cryptocurrency, hd=BIP32HD, network="testnet"
    ).from_wif(wif=wif)

    assert hdwallet.private_key() == private_key
    assert hdwallet.wif(wif_type=wif_type) == wif


@pytest.mark.parametrize("cryptocurrency", [Ravencoin, Evrmore, Foxdcoin])
def test_testnet_extended_keys(cryptocurrency):

    hdwallet: HDWallet = HDWallet(
        cryptocurrency=cryptocurrency, hd=BIP32HD, network="testnet"
    ).from_seed(seed=BIP39Seed(seed=SEED))

    assert hdwallet.root_xprivate_key() == ROOT_XPRIVATE_KEY
    assert hdwallet.root_xpublic_key() == ROOT_XPUBLIC_KEY

    hdwallet = HDWallet(
        cryptocurrency=cryptocurrency, hd=BIP32HD, network="testnet"
    ).from_xprivate_key(xprivate_key=ROOT_XPRIVATE_KEY)

    assert hdwallet.root_xpublic_key() == ROOT_XPUBLIC_KEY
