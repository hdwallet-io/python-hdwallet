#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import pytest

from hdwallet.addresses import MoneroAddress
from hdwallet.derivations import MoneroDerivation
from hdwallet.exceptions import (
    AddressError, DerivationError, Error
)
from hdwallet.hds import MoneroHD


def test_monero_integrated_address_decode(data):

    monero: dict = data["hds"]["Monero"]
    address: str = monero["integrated-address"]
    payment_id: bytes = bytes.fromhex(monero["payment-id"])

    assert MoneroAddress.decode(
        address=address, address_type="integrated", payment_id=payment_id
    ) == (monero["spend-public-key"], monero["view-public-key"])

    with pytest.raises(Error, match="Invalid payment ID"):
        MoneroAddress.decode(address=address, address_type="integrated")

    with pytest.raises(Error) as error:
        MoneroAddress.decode(address=address, address_type="integrated", payment_id=bytes(8))
    assert bytes(8).hex() in str(error.value)
    assert payment_id.hex() in str(error.value)


def test_monero_address_decode_invalid_length(data):

    monero: dict = data["hds"]["Monero"]

    # A standard version byte followed by a payment id, and an integrated version byte without one
    with pytest.raises(AddressError, match="Invalid length"):
        MoneroAddress.decode(address=MoneroAddress.encode(
            spend_public_key=monero["spend-public-key"], view_public_key=monero["view-public-key"],
            payment_id=bytes(8)
        ))
    with pytest.raises(AddressError, match="Invalid length"):
        MoneroAddress.decode(address=MoneroAddress.encode(
            spend_public_key=monero["spend-public-key"], view_public_key=monero["view-public-key"],
            address_type="integrated"
        ), address_type="integrated", payment_id=bytes(8))


@pytest.mark.parametrize("indexes", [
    {"minor": 0}, {"major": 0}, {"minor": 1}, {"major": 1}
])
def test_monero_sub_address_requires_both_indexes(data, indexes):

    hd: MoneroHD = MoneroHD().from_seed(seed=data["hds"]["Monero"]["seed"]).from_derivation(
        derivation=MoneroDerivation(minor=1, major=0)
    )
    with pytest.raises(DerivationError, match="Both minor and major indexes are required"):
        hd.sub_address(**indexes)
