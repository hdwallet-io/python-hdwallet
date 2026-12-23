#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

from hdwallet import HDWallet
from hdwallet.consts import PUBLIC_KEY_TYPES
from hdwallet.cryptocurrencies import Bitcoin
from hdwallet.derivations import ElectrumDerivation
from hdwallet.hds import ElectrumV2HD
from hdwallet.mnemonics import ElectrumV2Mnemonic
from hdwallet.seeds import ElectrumV2Seed


# Test vector from https://github.com/spesmilo/electrum/blob/master/tests/test_wallet_vertical.py
MNEMONIC: str = "bitter grass shiver impose acquire brush forget axis eager alone wine silver"
ADDRESS: str = "bc1q3g5tmkmlvxryhh843v4dz026avatc0zzr6h3af"


def electrum_v2_hd(**kwargs) -> ElectrumV2HD:
    return ElectrumV2HD(**kwargs).from_seed(
        seed=ElectrumV2Seed.from_mnemonic(mnemonic=MNEMONIC, mnemonic_type="segwit")
    ).from_derivation(
        derivation=ElectrumDerivation(change=0, address=0)
    )


def test_electrum_v2_segwit_default_matches_electrum():

    hd: ElectrumV2HD = electrum_v2_hd(mode="segwit")
    assert hd.public_key_type() == PUBLIC_KEY_TYPES.COMPRESSED
    assert hd.address() == ADDRESS

    hdwallet: HDWallet = HDWallet(
        cryptocurrency=Bitcoin, hd=ElectrumV2HD, mode="segwit", mnemonic_type="segwit"
    ).from_mnemonic(
        mnemonic=ElectrumV2Mnemonic(mnemonic=MNEMONIC, mnemonic_type="segwit")
    ).from_derivation(
        derivation=ElectrumDerivation(change=0, address=0)
    )
    assert hdwallet.public_key_type() == PUBLIC_KEY_TYPES.COMPRESSED
    assert hdwallet.address() == ADDRESS


def test_electrum_v2_other_public_key_types_are_unchanged():

    assert electrum_v2_hd(mode="standard").public_key_type() == PUBLIC_KEY_TYPES.UNCOMPRESSED
    assert electrum_v2_hd(
        mode="segwit", public_key_type=PUBLIC_KEY_TYPES.UNCOMPRESSED
    ).address() == "bc1q88hm4ep4y2phhfntq9cayvvxprqzzp5auzupqc"
