#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import pytest

from hdwallet import HDWallet
from hdwallet.cryptocurrencies import (
    Bitcoin, Cardano
)
from hdwallet.exceptions import Error
from hdwallet.hds import (
    BIP32HD, CardanoHD
)


SEED: str = "000102030405060708090a0b0c0d0e0f"


def hdwallet(cryptocurrency, hd) -> HDWallet:
    return HDWallet(
        cryptocurrency=cryptocurrency, hd=hd, network="mainnet", cardano_type=Cardano.TYPES.SHELLEY_ICARUS
    )


@pytest.mark.parametrize("cryptocurrency, hd", [
    (Bitcoin, BIP32HD), (Cardano, CardanoHD)
], ids=["BIP32", "Cardano"])
def test_hex_xkeys_round_trip(cryptocurrency, hd):

    source = hdwallet(cryptocurrency, hd)._hd.from_seed(seed=SEED)

    xprivate_key: str = source.xprivate_key(encoded=False)
    wallet: HDWallet = hdwallet(cryptocurrency, hd).from_xprivate_key(xprivate_key=xprivate_key, encoded=False)
    assert wallet.xprivate_key() == source.xprivate_key()

    xpublic_key: str = source.xpublic_key(encoded=False)
    wallet = hdwallet(cryptocurrency, hd).from_xpublic_key(xpublic_key=xpublic_key, encoded=False)
    assert wallet.xpublic_key() == source.xpublic_key()


def test_hex_xkeys_invalid_length():

    source = hdwallet(Bitcoin, BIP32HD)._hd.from_seed(seed=SEED)

    with pytest.raises(Error):
        hdwallet(Bitcoin, BIP32HD).from_xprivate_key(source.xprivate_key(encoded=False) + "00", encoded=False)
    with pytest.raises(Error):
        hdwallet(Bitcoin, BIP32HD).from_xpublic_key(source.xpublic_key(encoded=False)[:-2], encoded=False)
