#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

from hdwallet import HDWallet
from hdwallet.cryptocurrencies import Solana
from hdwallet.derivations import CustomDerivation
from hdwallet.hds import HDS
from hdwallet.mnemonics import BIP39Mnemonic


def test_solana_default_path():
    # Solana wallets derive accounts at m/44'/501'/<index>'/0', hardened only
    assert Solana.DEFAULT_HD == "BIP32"
    assert Solana.DEFAULT_PATH == "m/44'/501'/0'/0'"

    hdwallet: HDWallet = HDWallet(
        cryptocurrency=Solana, hd=HDS.hd(Solana.DEFAULT_HD)
    ).from_mnemonic(
        mnemonic=BIP39Mnemonic(mnemonic="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about")
    ).from_derivation(
        derivation=CustomDerivation(path=Solana.DEFAULT_PATH)
    )

    assert hdwallet.path() == "m/44'/501'/0'/0'"
    assert hdwallet.address() == "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk"
