#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import pytest

from hdwallet import HDWallet
from hdwallet.cryptocurrencies import Bitcoin
from hdwallet.exceptions import WIFError
from hdwallet.hds import BIP32HD
from hdwallet.libs.base58 import (
    check_encode, encode
)
from hdwallet.wif import (
    decode_wif, private_key_to_wif, wif_to_private_key
)


PRIVATE_KEY: str = "0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d"
WIF: str = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ"
WIF_COMPRESSED: str = "KwdMAjGmerYanjeui5SHS7JkmpZvVipYvB2LJGU1ZxJwYvP98617"


@pytest.mark.parametrize("wif, wif_type", [
    (WIF, "wif"), (WIF_COMPRESSED, "wif-compressed")
])
def test_wif_round_trip(wif, wif_type):

    assert private_key_to_wif(PRIVATE_KEY, wif_type=wif_type) == wif
    assert wif_to_private_key(wif) == PRIVATE_KEY
    assert decode_wif(wif)[1] == wif_type


@pytest.mark.parametrize("wif", [WIF, WIF_COMPRESSED])
def test_wif_invalid_checksum(wif):

    # One mistyped character must not silently import another private key
    for position in range(10, len(wif)):
        typo: str = wif[:position] + ("A" if wif[position] != "A" else "B") + wif[position + 1:]
        with pytest.raises(WIFError):
            wif_to_private_key(typo)
        with pytest.raises(WIFError):
            HDWallet(cryptocurrency=Bitcoin, hd=BIP32HD).from_wif(wif=typo)


def test_wif_invalid_compressed_suffix():

    payload: bytes = bytes.fromhex("80" + PRIVATE_KEY)
    assert decode_wif(check_encode(payload + b"\x01"))[1] == "wif-compressed"
    with pytest.raises(WIFError):
        decode_wif(check_encode(payload + b"\x55"))


def test_wif_missing_checksum():

    with pytest.raises(WIFError):
        decode_wif(encode(bytes.fromhex("80" + PRIVATE_KEY + "00000000")))
