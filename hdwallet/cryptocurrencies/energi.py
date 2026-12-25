#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

from ..slip44 import CoinTypes
from ..eccs import SLIP10Secp256k1ECC
from ..consts import (
    Info, Entropies, Mnemonics, Seeds, HDs, Addresses, Networks, XPrivateKeyVersions, XPublicKeyVersions
)
from .icryptocurrency import (
    ICryptocurrency, INetwork
)


class Mainnet(INetwork):

    NAME = "mainnet"
    PUBLIC_KEY_ADDRESS_PREFIX = 0x21
    SCRIPT_ADDRESS_PREFIX = 0x35
    XPRIVATE_KEY_VERSIONS = XPrivateKeyVersions({
        "P2PKH": 0xd7dc6e9f,
        "P2SH": 0xd7dc6e9f
    })
    XPUBLIC_KEY_VERSIONS = XPublicKeyVersions({
        "P2PKH": 0x3b8c856,
        "P2SH": 0x3b8c856
    })
    MESSAGE_PREFIX = "DarkCoin Signed Message:\n"
    WIF_PREFIX = 0x6a


class Energi(ICryptocurrency):

    NAME = "Energi"
    SYMBOL = "NRG"
    INFO = Info({
        "SOURCE_CODE": "https://github.com/energicryptocurrency/go-energi",
        "WHITEPAPER": "https://www.energi.world/whitepaper",
        "WEBSITES": [
            "https://energi.world",
            "https://www.energiswap.exchange"
        ]
    })
    ECC = SLIP10Secp256k1ECC
    COIN_TYPE = CoinTypes.Energi
    SUPPORT_BIP38 = True
    NETWORKS = Networks({
        "MAINNET": Mainnet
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
    DEFAULT_HD = HDS.BIP44
    DEFAULT_PATH = f"m/44'/{COIN_TYPE}'/0'/0/0"
    ADDRESSES = Addresses({
        "P2PKH", "P2SH"
    })
    DEFAULT_ADDRESS = ADDRESSES.P2PKH
    SEMANTICS = [
        "p2pkh", "p2sh"
    ]
    DEFAULT_SEMANTIC = "p2pkh"
