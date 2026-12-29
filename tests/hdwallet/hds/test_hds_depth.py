#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import pytest

from hdwallet import HDWallet
from hdwallet.cryptocurrencies import (
    Algorand, Bitcoin, Cardano
)
from hdwallet.derivations import CustomDerivation
from hdwallet.exceptions import DerivationError
from hdwallet.hds import (
    AlgorandHD, BIP32HD, CardanoHD
)
from hdwallet.mnemonics import BIP39Mnemonic


MNEMONIC: str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
# BIP32 serializes the depth as a single byte, so 255 is the deepest serializable extended key
MAX_DEPTH: int = 255


def hdwallet(cryptocurrency, hd) -> HDWallet:
    return HDWallet(
        cryptocurrency=cryptocurrency, hd=hd, network="mainnet", cardano_type=Cardano.TYPES.SHELLEY_ICARUS
    ).from_mnemonic(
        mnemonic=BIP39Mnemonic(mnemonic=MNEMONIC)
    )


@pytest.mark.parametrize("cryptocurrency, hd, level", [
    (Bitcoin, BIP32HD, "/0'"), (Cardano, CardanoHD, "/0'")
], ids=["BIP32", "Cardano"])
def test_hds_max_depth(cryptocurrency, hd, level):

    max_depth_hdwallet: HDWallet = hdwallet(cryptocurrency, hd).from_derivation(
        derivation=CustomDerivation(path="m" + level * MAX_DEPTH)
    )
    assert max_depth_hdwallet.depth() == MAX_DEPTH
    assert max_depth_hdwallet.xprivate_key()
    assert max_depth_hdwallet.xpublic_key()

    with pytest.raises(DerivationError, match="Derivation depth can't exceed 255"):
        hdwallet(cryptocurrency, hd).from_derivation(
            derivation=CustomDerivation(path="m" + level * (MAX_DEPTH + 1))
        )


def test_hds_max_depth_from_xpublic_key():

    xpublic_key: str = hdwallet(Bitcoin, BIP32HD).from_derivation(
        derivation=CustomDerivation(path="m" + "/0" * MAX_DEPTH)
    ).xpublic_key()

    xpublic_key_hdwallet: HDWallet = HDWallet(
        cryptocurrency=Bitcoin, hd=BIP32HD, network="mainnet"
    ).from_xpublic_key(xpublic_key=xpublic_key, strict=False)
    assert xpublic_key_hdwallet.depth() == MAX_DEPTH

    with pytest.raises(DerivationError, match="Derivation depth can't exceed 255"):
        xpublic_key_hdwallet.from_derivation(
            derivation=CustomDerivation(path="m/0")
        )


def test_hds_max_depth_algorand():

    # Algorand private keys exceed the Ed25519 scalar limit after 19 levels, hardened or not
    with pytest.raises(DerivationError, match="exceeds Ed25519 scalar limit"):
        hdwallet(Algorand, AlgorandHD).from_derivation(
            derivation=CustomDerivation(path="m" + "/0" * 20)
        )

    # A watch-only wallet (xpub) has no such limit, so it reaches the maximum depth
    xpublic_key_hdwallet: HDWallet = HDWallet(
        cryptocurrency=Algorand, hd=AlgorandHD, network="mainnet"
    ).from_xpublic_key(xpublic_key=hdwallet(Algorand, AlgorandHD).xpublic_key(), strict=False)

    max_depth_hdwallet: HDWallet = xpublic_key_hdwallet.from_derivation(
        derivation=CustomDerivation(path="m" + "/0" * MAX_DEPTH)
    )
    assert max_depth_hdwallet.depth() == MAX_DEPTH
    assert max_depth_hdwallet.xpublic_key()

    with pytest.raises(DerivationError, match="Derivation depth can't exceed 255"):
        HDWallet(
            cryptocurrency=Algorand, hd=AlgorandHD, network="mainnet"
        ).from_xpublic_key(xpublic_key=hdwallet(Algorand, AlgorandHD).xpublic_key(), strict=False).from_derivation(
            derivation=CustomDerivation(path="m" + "/0" * (MAX_DEPTH + 1))
        )
