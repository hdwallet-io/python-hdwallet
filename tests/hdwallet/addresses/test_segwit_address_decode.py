#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import pytest

from hdwallet.addresses import (
    P2WPKHAddress, P2WSHAddress
)


# Valid SegWit addresses of BIP-350 (which extends the list of BIP-173), see:
# https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki#test-vectors-for-v0-v16-native-segregated-witness-addresses
P2WPKH_ADDRESS: tuple = ("bc", "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", "751e76e8199196d454941c45d1b3a323f1433bd6")
P2WSH_ADDRESSES: list = [
    ("tb", "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7", "1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"),
    ("tb", "tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy", "000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433"),
]
OTHER_WITNESS_VERSION_ADDRESSES: list = [
    ("bc", "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y"),  # Version 1, 40 bytes
    ("bc", "BC1SW50QGDZ25J"),  # Version 16, 2 bytes
    ("bc", "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs"),  # Version 2, 16 bytes
    ("tb", "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c"),  # Version 1, 32 bytes
    ("bc", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"),  # Version 1, 32 bytes
]


def test_segwit_v0_address_decode():

    hrp, address, witness_program = P2WPKH_ADDRESS
    assert P2WPKHAddress.decode(address, hrp=hrp) == witness_program
    for hrp, address, witness_program in P2WSH_ADDRESSES:
        assert P2WSHAddress.decode(address, hrp=hrp) == witness_program


@pytest.mark.parametrize("address_cls", [P2WPKHAddress, P2WSHAddress])
@pytest.mark.parametrize("hrp, address", OTHER_WITNESS_VERSION_ADDRESSES)
def test_segwit_v0_address_decode_other_witness_version(address_cls, hrp, address):

    with pytest.raises(ValueError, match="Invalid witness version"):
        address_cls.decode(address, hrp=hrp)


def test_segwit_v0_address_decode_other_length():

    hrp, address, _ = P2WPKH_ADDRESS
    with pytest.raises(ValueError, match="Invalid length \\(expected: 32, got: 20\\)"):
        P2WSHAddress.decode(address, hrp=hrp)
    for hrp, address, _ in P2WSH_ADDRESSES:
        with pytest.raises(ValueError, match="Invalid length \\(expected: 20, got: 32\\)"):
            P2WPKHAddress.decode(address, hrp=hrp)
