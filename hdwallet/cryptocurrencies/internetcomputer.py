#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

from ..slip44 import CoinTypes
from ..eccs import SLIP10Secp256k1ECC
from ..consts import (
    Info, Entropies, Mnemonics, Seeds, HDs, Addresses, AddressTypes, Networks, Params, XPrivateKeyVersions, XPublicKeyVersions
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
    WIF_PREFIX = 0x80


class InternetComputer(ICryptocurrency):

    NAME = "Internet-Computer"
    SYMBOL = "ICP"
    INFO = Info({
        "SOURCE_CODE": "https://github.com/dfinity/ic",
        "WHITEPAPER": "https://internetcomputer.org/whitepaper.pdf",
        "WEBSITES": [
            "https://internetcomputer.org"
        ]
    })
    ECC = SLIP10Secp256k1ECC
    COIN_TYPE = CoinTypes.InternetComputer
    SUPPORT_BIP38 = False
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
        "INTERNET_COMPUTER": "Internet-Computer"
    })
    DEFAULT_ADDRESS = ADDRESSES.INTERNET_COMPUTER
    # The account identifier is what Trust Wallet and exchanges show, the principal is
    # what the NNS dapp shows; both are made from the same public key
    ADDRESS_TYPES = AddressTypes({
        "ACCOUNT_ID": "account-id",
        "PRINCIPAL": "principal"
    })
    DEFAULT_ADDRESS_TYPE = ADDRESS_TYPES.ACCOUNT_ID
    SEMANTICS = [
        "p2pkh"
    ]
    DEFAULT_SEMANTIC = "p2pkh"
    PARAMS = Params({
        # DER prefix of a secp256k1 SubjectPublicKeyInfo, followed by the 65-byte uncompressed public key
        "DER_PUBLIC_KEY_PREFIX": "3056301006072a8648ce3d020106052b8104000a034200",
        "SELF_AUTHENTICATING_TAG": 0x02,
        "ACCOUNT_ID_DOMAIN_SEPARATOR": "\x0aaccount-id"
    })
