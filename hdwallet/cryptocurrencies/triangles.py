#!/usr/bin/env python3

# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

from ..consts import (
    Addresses, Entropies, HDs, Info, Mnemonics, Networks, Seeds,
    XPrivateKeyVersions, XPublicKeyVersions,
)
from .icryptocurrency import ICryptocurrency, INetwork
from ..eccs import SLIP10Secp256k1ECC


from ..slip44 import CoinTypes


class Mainnet(INetwork):
    NAME = "mainnet"
    # triangles_v5/src/base58.h
    PUBLIC_KEY_ADDRESS_PREFIX = 65
    SCRIPT_ADDRESS_PREFIX = 28
    WIF_PREFIX = 128 + PUBLIC_KEY_ADDRESS_PREFIX
    # Standard BIP32 serialization, as in contrib/upstream/triangles/bitcoinlib.
    XPRIVATE_KEY_VERSIONS = XPrivateKeyVersions({"P2PKH": 0x0488ADE4})
    XPUBLIC_KEY_VERSIONS = XPublicKeyVersions({"P2PKH": 0x0488B21E})
    MESSAGE_PREFIX = None


class Triangles(ICryptocurrency):
    NAME = "Triangles"
    SYMBOL = "TRI"
    INFO = Info({"SOURCE_CODE": "https://github.com/SamiAhmed7777/tri7"})
    ECC = SLIP10Secp256k1ECC
    COIN_TYPE = CoinTypes.Triangles
    SUPPORT_BIP38 = False
    NETWORKS = Networks({"MAINNET": Mainnet})
    DEFAULT_NETWORK = NETWORKS.MAINNET
    ENTROPIES = Entropies({"BIP39"})
    MNEMONICS = Mnemonics({"BIP39"})
    SEEDS = Seeds({"BIP39"})
    HDS = HDs({"BIP32", "BIP44"})
    DEFAULT_HD = HDS.BIP44
    DEFAULT_PATH = f"m/44'/{COIN_TYPE}'/0'/0/0"
    ADDRESSES = Addresses(("P2PKH",))
    DEFAULT_ADDRESS = ADDRESSES.P2PKH
    SEMANTICS = ["p2pkh"]
    DEFAULT_SEMANTIC = "p2pkh"
