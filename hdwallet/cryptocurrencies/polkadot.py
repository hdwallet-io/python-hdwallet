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
    PUBLIC_KEY_ADDRESS_PREFIX = 0  # SS58 address format
    XPRIVATE_KEY_VERSIONS = XPrivateKeyVersions({
        "P2PKH": 0x0488ade4
    })
    XPUBLIC_KEY_VERSIONS = XPublicKeyVersions({
        "P2PKH": 0x0488b21e
    })


class Polkadot(ICryptocurrency):

    NAME = "Polkadot"
    SYMBOL = "DOT"
    INFO = Info({
        "SOURCE_CODE": "https://github.com/paritytech/polkadot-sdk",
        "WHITEPAPER": "https://polkadot.com/papers/Polkadot-whitepaper.pdf",
        "WEBSITES": [
            "https://polkadot.com"
        ]
    })
    ECC = SLIP10Ed25519ECC
    COIN_TYPE = CoinTypes.Polkadot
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
    # SLIP-0010 Ed25519 only defines hardened derivation, and the change and address levels of the
    # BIP44 HD are never hardened, so it would derive addresses that no other wallet can restore.
    HDS = HDs({
        "BIP32"
    })
    DEFAULT_HD = HDS.BIP32
    # Path of Ed25519 wallets that use BIP39 seeds, such as Trust Wallet. It isn't applied
    # automatically; derive it with CustomDerivation(path=Polkadot.DEFAULT_PATH) on the BIP32 HD.
    DEFAULT_PATH = f"m/44'/{COIN_TYPE}'/0'/0'/0'"
    ADDRESSES = Addresses({
        "POLKADOT": "Polkadot"
    })
    DEFAULT_ADDRESS = ADDRESSES.POLKADOT
    SEMANTICS = [
        "p2pkh"
    ]
    DEFAULT_SEMANTIC = "p2pkh"
    PARAMS = Params({
        "CHECKSUM_PREFIX": "SS58PRE",
        "CHECKSUM_LENGTH": 2
    })
