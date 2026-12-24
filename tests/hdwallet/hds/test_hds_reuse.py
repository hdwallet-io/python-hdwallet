#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import pytest

from hdwallet.cryptocurrencies import Cardano
from hdwallet.derivations import CustomDerivation
from hdwallet.eccs import SLIP10Secp256k1ECC
from hdwallet.exceptions import SeedError
from hdwallet.hds import (
    AlgorandHD, BIP32HD, CardanoHD, ElectrumV1HD
)


SEED: str = "000102030405060708090a0b0c0d0e0f"
OTHER_SEED: str = "ff" * 16
# m/0' and m/0'/1 of SEED, from BIP32 test vector 1
XPRIVATE_KEY: str = (
    "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7"
)
XPUBLIC_KEY: str = (
    "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw"
)
CHILD_XPUBLIC_KEY: str = (
    "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ"
)


def bip32() -> BIP32HD:
    return BIP32HD(ecc=SLIP10Secp256k1ECC)


def test_clean_derivation_restores_imported_xprivate_key():

    hd: BIP32HD = bip32().from_xprivate_key(xprivate_key=XPRIVATE_KEY)
    assert hd.root_xprivate_key() == XPRIVATE_KEY
    assert hd.root_xpublic_key() == XPUBLIC_KEY

    hd.from_derivation(derivation=CustomDerivation(path="m/1"))
    assert hd.xpublic_key() == CHILD_XPUBLIC_KEY

    hd.clean_derivation()
    assert hd.xprivate_key() == XPRIVATE_KEY
    assert hd.xpublic_key() == XPUBLIC_KEY
    assert hd.depth() == 1

    hd.update_derivation(derivation=CustomDerivation(path="m/1"))
    assert hd.xpublic_key() == CHILD_XPUBLIC_KEY


def test_clean_derivation_restores_imported_xpublic_key():

    hd: BIP32HD = bip32().from_xpublic_key(xpublic_key=XPUBLIC_KEY)
    assert hd.root_xpublic_key() == XPUBLIC_KEY

    hd.update_derivation(derivation=CustomDerivation(path="m/1"))
    assert hd.xpublic_key() == CHILD_XPUBLIC_KEY
    hd.clean_derivation()
    assert hd.xpublic_key() == XPUBLIC_KEY


def test_clean_derivation_restores_index():

    hd: BIP32HD = bip32().from_seed(seed=SEED)
    xprivate_key: str = hd.xprivate_key()

    hd.from_derivation(derivation=CustomDerivation(path="m/0'/1"))
    hd.clean_derivation()
    assert hd.index() == 0
    assert hd.xprivate_key() == xprivate_key == hd.root_xprivate_key()


def test_reuse_from_xpublic_key():

    hd: BIP32HD = bip32().from_seed(seed=OTHER_SEED)
    hd.from_xpublic_key(xpublic_key=XPUBLIC_KEY)
    assert hd.seed() is None
    assert hd.root_private_key() is None
    assert hd.private_key() is None
    assert hd.xpublic_key() == XPUBLIC_KEY

    hd.from_derivation(derivation=CustomDerivation(path="m/1"))
    assert hd.private_key() is None
    assert hd.xpublic_key() == CHILD_XPUBLIC_KEY


def test_reuse_from_private_key_and_public_key():

    other: BIP32HD = bip32().from_seed(seed=OTHER_SEED)

    hd: BIP32HD = bip32().from_seed(seed=SEED)
    hd.from_private_key(private_key=other.private_key())
    assert hd.private_key() == other.private_key()
    assert hd.root_private_key() is None
    assert hd.xprivate_key() is None

    hd = bip32().from_seed(seed=SEED)
    hd.from_public_key(public_key=other.public_key())
    assert hd.public_key() == other.public_key()
    assert hd.private_key() is None
    assert hd.xpublic_key() is None


@pytest.mark.parametrize("hd_factory", [
    bip32,
    lambda: AlgorandHD(),
    lambda: CardanoHD(cardano_type=Cardano.TYPES.SHELLEY_ICARUS)
], ids=["BIP32", "Algorand", "Cardano"])
def test_reuse_from_seed(hd_factory):

    expected = hd_factory().from_seed(seed=SEED)
    hd = hd_factory().from_seed(seed=OTHER_SEED).from_derivation(
        derivation=CustomDerivation(path="m/44'/0'")
    )
    hd.from_seed(seed=SEED).clean_derivation()
    assert hd.xprivate_key() == expected.xprivate_key()

    hd = hd_factory().from_seed(seed=OTHER_SEED)
    hd.from_xpublic_key(xpublic_key=expected.xpublic_key())
    assert hd.private_key() is None
    assert hd.xpublic_key() == expected.xpublic_key()


def test_invalid_seed_keeps_state():

    hd: BIP32HD = bip32().from_seed(seed=SEED)
    xprivate_key: str = hd.xprivate_key()
    with pytest.raises(SeedError):
        hd.from_seed(seed="zz")
    assert hd.xprivate_key() == xprivate_key


def test_reuse_electrum_v1_from_public_key():

    other: ElectrumV1HD = ElectrumV1HD().from_seed(seed="11" * 32)
    expected: ElectrumV1HD = ElectrumV1HD().from_public_key(public_key=other.master_public_key())

    hd: ElectrumV1HD = ElectrumV1HD().from_seed(seed=SEED * 2)
    hd.from_public_key(public_key=other.master_public_key())
    assert hd.seed() is None
    assert hd.master_private_key() is None
    assert hd.private_key() is None
    assert hd.public_key() == expected.public_key() == other.public_key()
