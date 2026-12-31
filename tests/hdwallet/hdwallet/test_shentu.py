#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

from hdwallet import HDWallet
from hdwallet.addresses import CosmosAddress
from hdwallet.cryptocurrencies import Shentu
from hdwallet.hds import BIP44HD


# Public key and address of account 17401 on shentu-2.2:
# https://rest.cosmos.directory/shentu/cosmos/auth/v1beta1/accounts/shentu1qqqfud66y7v0ss5n38jz8xa0eaa0twmqunadpy
PUBLIC_KEY: str = "03c87596f6e588d48ccd95fadd1c9e465df836396ee7977f98d6d3a417d80ab303"
ADDRESS: str = "shentu1qqqfud66y7v0ss5n38jz8xa0eaa0twmqunadpy"


def test_shentu_address():

    hdwallet: HDWallet = HDWallet(
        cryptocurrency=Shentu, hd=BIP44HD
    ).from_public_key(public_key=PUBLIC_KEY)

    assert hdwallet.address() == ADDRESS
    assert CosmosAddress.decode(
        ADDRESS, hrp=Shentu.NETWORKS.MAINNET.HRP
    ) == hdwallet.hash()
