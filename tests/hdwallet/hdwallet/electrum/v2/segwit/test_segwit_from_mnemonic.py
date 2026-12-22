#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
#             2024, Eyoel Tadesse <eyoel_tadesse@proton.me>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

from hdwallet import HDWallet
from hdwallet.cryptocurrencies import CRYPTOCURRENCIES, Bitcoin
from hdwallet.derivations import DERIVATIONS, ElectrumDerivation
from hdwallet.mnemonics import ElectrumV2Mnemonic, ELECTRUM_V2_MNEMONIC_TYPES
from hdwallet.consts import MODES, PUBLIC_KEY_TYPES
from hdwallet.hds import HDS, ElectrumV2HD


def test_segiwt_from_mnemonic(data):

    cryptocurrency = CRYPTOCURRENCIES.cryptocurrency(
        data["hdwallet"]["Electrum-V2"]["segwit"]["cryptocurrency"]
    )
    hdwallet: HDWallet = HDWallet(
        cryptocurrency=cryptocurrency,
        hd=HDS.hd(
            data["hdwallet"]["Electrum-V2"]["segwit"]["hd"]
        ),
        network=data["hdwallet"]["Electrum-V2"]["segwit"]["network"],
        language=data["hdwallet"]["Electrum-V2"]["segwit"]["language"].lower(),
        mnemonic_type=data["hdwallet"]["Electrum-V2"]["segwit"]["mnemonic_type"],
        mode=data["hdwallet"]["Electrum-V2"]["segwit"]["mode"],
        public_key_type=data["hdwallet"]["Electrum-V2"]["segwit"]["public_key_type"]
    ).from_mnemonic(
        mnemonic=ElectrumV2Mnemonic(
            mnemonic=data["hdwallet"]["Electrum-V2"]["segwit"]["mnemonic"],
            mnemonic_type=data["hdwallet"]["Electrum-V2"]["segwit"]["mnemonic_type"]
        )
    ).from_derivation(
        derivation=DERIVATIONS.derivation(data["hdwallet"]["Electrum-V1"]["derivation"]["name"])(
            **data["hdwallet"]["Electrum-V1"]["derivation"]["args"]
        )
    )

    assert hdwallet.cryptocurrency() == data["hdwallet"]["Electrum-V2"]["segwit"]["cryptocurrency"]
    assert hdwallet.symbol() == data["hdwallet"]["Electrum-V2"]["segwit"]["symbol"]
    assert hdwallet.network() == data["hdwallet"]["Electrum-V2"]["segwit"]["network"]
    assert hdwallet.coin_type() == data["hdwallet"]["Electrum-V2"]["segwit"]["coin_type"]
    assert hdwallet.entropy() == data["hdwallet"]["Electrum-V2"]["segwit"]["entropy"]
    assert hdwallet.strength() == data["hdwallet"]["Electrum-V2"]["segwit"]["strength"]
    assert hdwallet.mnemonic() == data["hdwallet"]["Electrum-V2"]["segwit"]["mnemonic"]
    assert hdwallet.language() == data["hdwallet"]["Electrum-V2"]["segwit"]["language"]
    assert hdwallet.seed() ==  data["hdwallet"]["Electrum-V2"]["segwit"]["seed"]
    assert hdwallet.ecc() == data["hdwallet"]["Electrum-V2"]["segwit"]["ecc"]
    assert hdwallet.hd() == data["hdwallet"]["Electrum-V2"]["segwit"]["hd"]
    assert hdwallet.master_private_key() == data["hdwallet"]["Electrum-V2"]["segwit"]["master_private_key"]
    assert hdwallet.master_wif() == data["hdwallet"]["Electrum-V2"]["segwit"]["master_wif"]
    assert hdwallet.master_public_key() == data["hdwallet"]["Electrum-V2"]["segwit"]["master_public_key"]
    assert hdwallet.public_key_type() == data["hdwallet"]["Electrum-V2"]["segwit"]["public_key_type"]
    assert hdwallet.wif_type() == data["hdwallet"]["Electrum-V2"]["segwit"]["wif_type"]

    assert hdwallet.private_key() == data["hdwallet"]["Electrum-V2"]["segwit"]["derivations"][-1]["private_key"]
    assert hdwallet.wif() == data["hdwallet"]["Electrum-V2"]["segwit"]["derivations"][-1]["wif"]
    assert hdwallet.public_key() == data["hdwallet"]["Electrum-V2"]["segwit"]["derivations"][-1]["public_key"]
    assert hdwallet.uncompressed() == data["hdwallet"]["Electrum-V2"]["segwit"]["derivations"][-1]["uncompressed"]
    assert hdwallet.compressed() == data["hdwallet"]["Electrum-V2"]["segwit"]["derivations"][-1]["compressed"]

    assert hdwallet.address() == data["hdwallet"]["Electrum-V2"]["segwit"]["derivations"][-1]["address"]
    assert hdwallet.dumps() == data["hdwallet"]["Electrum-V2"]["segwit"]

    dump = data["hdwallet"]["Electrum-V2"]["segwit"].copy()
    del dump["derivations"]
    dump["derivation"] = data["hdwallet"]["Electrum-V2"]["segwit"]["derivations"][-1].copy()
    assert hdwallet.dump() == dump


def test_segwit_from_mnemonic_also_valid_bip39():

    # Electrum's tests/test_commands.py (test_getprivatekeyforpath) restores this
    # segwit mnemonic, which is also a valid BIP39 mnemonic, and gets this key at m/0/10000
    hdwallet: HDWallet = HDWallet(
        cryptocurrency=Bitcoin,
        hd=ElectrumV2HD,
        network=Bitcoin.NETWORKS.TESTNET,
        mnemonic_type=ELECTRUM_V2_MNEMONIC_TYPES.SEGWIT,
        mode=MODES.SEGWIT,
        public_key_type=PUBLIC_KEY_TYPES.COMPRESSED
    ).from_mnemonic(
        mnemonic=ElectrumV2Mnemonic(
            mnemonic="north rent dawn bunker hamster invest wagon market romance pig either squeeze",
            mnemonic_type=ELECTRUM_V2_MNEMONIC_TYPES.SEGWIT
        )
    ).from_derivation(
        derivation=ElectrumDerivation(change=0, address=10000)
    )

    assert hdwallet.wif() == "cUzm7zPpWgLYeURgff4EsoMjhskCpsviBH4Y3aZcrBX8UJSRPjC2"
