#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

from ..slip44 import CoinTypes
from ..eccs import SLIP10Ed25519ECC
from ..consts import (
    Info, Entropies, Mnemonics, Seeds, HDs, Addresses, Networks, Params, XPrivateKeyVersions, XPublicKeyVersions
)
from .icryptocurrency import (
    ICryptocurrency, INetwork
)


class Mainnet(INetwork):

    NAME = "mainnet"
    XPRIVATE_KEY_VERSIONS = XPrivateKeyVersions({
        "P2PKH": 0x0488ade4
    })
    XPUBLIC_KEY_VERSIONS = XPublicKeyVersions({
        "P2PKH": 0x0488b21e
    })


class Testnet(INetwork):

    NAME = "testnet"
    XPRIVATE_KEY_VERSIONS = XPrivateKeyVersions({
        "P2PKH": 0x04358394
    })
    XPUBLIC_KEY_VERSIONS = XPublicKeyVersions({
        "P2PKH": 0x043587cf
    })


class TheOpenNetwork(ICryptocurrency):

    NAME = "The-Open-Network"
    SYMBOL = "TON"
    INFO = Info({
        "SOURCE_CODE": "https://github.com/ton-blockchain/ton",
        "WHITEPAPER": "https://docs.ton.org/ton.pdf",
        "WEBSITES": [
            "https://ton.org"
        ]
    })
    ECC = SLIP10Ed25519ECC
    COIN_TYPE = CoinTypes.TheOpenNetwork
    SUPPORT_BIP38 = False
    NETWORKS = Networks({
        "MAINNET": Mainnet, "TESTNET": Testnet
    })
    DEFAULT_NETWORK = NETWORKS.MAINNET
    ENTROPIES = Entropies((
        "BIP39", "SLIP39"
    ))
    MNEMONICS = Mnemonics((
        "BIP39", "SLIP39"
    ))
    SEEDS = Seeds((
        "BIP39", "SLIP39"
    ))
    HDS = HDs({
        "BIP32", "BIP44"
    })
    DEFAULT_HD = HDS.BIP32
    # Path of TON wallets that use BIP39 mnemonics, such as Trust Wallet. It isn't applied
    # automatically; derive it with CustomDerivation(path=TheOpenNetwork.DEFAULT_PATH) on the BIP32 HD.
    DEFAULT_PATH = f"m/44'/{COIN_TYPE}'/0'"
    ADDRESSES = Addresses({
        "THE_OPEN_NETWORK": "The-Open-Network"
    })
    DEFAULT_ADDRESS = ADDRESSES.THE_OPEN_NETWORK
    SEMANTICS = [
        "p2pkh"
    ]
    DEFAULT_SEMANTIC = "p2pkh"
    PARAMS = Params({
        "BOUNCEABLE_TAG": 0x11,
        "NON_BOUNCEABLE_TAG": 0x51,
        "TESTNET_FLAG": 0x80,
        "WORKCHAIN": 0,
        "WALLET_ID": 698983191,
        "MAINNET_GLOBAL_ID": -239,
        "TESTNET_GLOBAL_ID": -3,
        "DEFAULT_WALLET_VERSION": "v4r2",
        "DEFAULT_BOUNCEABLE": False
    })
