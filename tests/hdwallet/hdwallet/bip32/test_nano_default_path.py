#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

from hdwallet import HDWallet
from hdwallet.cryptocurrencies import Nano
from hdwallet.derivations import CustomDerivation
from hdwallet.hds import HDS
from hdwallet.mnemonics import BIP39Mnemonic


# Test vector of the Nano docs: https://docs.nano.org/integration-guides/key-management/
MNEMONIC: str = (
    "edge defense waste choose enrich upon flee junk siren film clown finish "
    "luggage leader kid quick brick print evidence swap drill paddle truly occur"
)


def test_nano_default_path():
    # Nano wallets (Ledger, Nault, Natrium) derive accounts at m/44'/165'/<index>', hardened only
    assert Nano.DEFAULT_HD == "BIP32"
    assert Nano.DEFAULT_PATH == "m/44'/165'/0'"

    hdwallet: HDWallet = HDWallet(
        cryptocurrency=Nano, hd=HDS.hd(Nano.DEFAULT_HD), passphrase="some password"
    ).from_mnemonic(
        mnemonic=BIP39Mnemonic(mnemonic=MNEMONIC)
    ).from_derivation(
        derivation=CustomDerivation(path=Nano.DEFAULT_PATH)
    )

    assert hdwallet.path() == "m/44'/165'/0'"
    assert hdwallet.private_key() == "3be4fc2ef3f3b7374e6fc4fb6e7bb153f8a2998b3b3dab50853eabe128024143"
    assert hdwallet.address() == "nano_1pu7p5n3ghq1i1p4rhmek41f5add1uh34xpb94nkbxe8g4a6x1p69emk8y1d"
