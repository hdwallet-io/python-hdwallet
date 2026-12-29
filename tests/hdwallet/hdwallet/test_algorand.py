#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import pytest

from hdwallet import HDWallet
from hdwallet.cryptocurrencies import Algorand
from hdwallet.derivations import CustomDerivation
from hdwallet.eccs import KholawEd25519PrivateKey
from hdwallet.hds import AlgorandHD
from hdwallet.mnemonics import BIP39Mnemonic


MNEMONIC: str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"


def wallet(path: str) -> HDWallet:
    return HDWallet(cryptocurrency=Algorand, hd=AlgorandHD).from_mnemonic(
        mnemonic=BIP39Mnemonic(mnemonic=MNEMONIC)
    ).from_derivation(derivation=CustomDerivation(path=path))


@pytest.mark.parametrize("path", [
    "m/44'/283'/0'", "m/44'/283'/0'/0'", "m/44'/283'/0'/0", "m/44'/283'/0'/0/0", "m/44'/283'/0'/1/7", "m/0'/0"
])
def test_algorand_private_key_matches_address(path):
    # The private key must belong to the public key and address, also on non-hardened levels
    hd_wallet: HDWallet = wallet(path)
    public_key: str = KholawEd25519PrivateKey.from_bytes(
        bytes.fromhex(hd_wallet.private_key())
    ).public_key().raw_compressed().hex()
    assert public_key == hd_wallet.public_key()

    restored: HDWallet = HDWallet(cryptocurrency=Algorand, hd=AlgorandHD).from_xprivate_key(
        xprivate_key=hd_wallet.xprivate_key(), strict=False
    )
    assert restored.address() == hd_wallet.address()


def test_algorand_default_path():
    # m/44'/283'/0'/0/0 gives the same address from the private key and from the watch-only parent xpub
    hd_wallet: HDWallet = wallet(Algorand.DEFAULT_PATH)
    assert hd_wallet.address() == "ACJDJWM7GWMKJFROZP2VSWZBP5FLSSMMMFXL5MPLZQRPQFARUKKRLAZ53E"

    watch_only: HDWallet = HDWallet(cryptocurrency=Algorand, hd=AlgorandHD).from_xpublic_key(
        xpublic_key=wallet("m/44'/283'/0'").xpublic_key(), strict=False
    ).from_derivation(derivation=CustomDerivation(path="m/0/0"))
    assert watch_only.address() == hd_wallet.address()
