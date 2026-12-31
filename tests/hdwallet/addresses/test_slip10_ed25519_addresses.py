#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
#             2024, Eyoel Tadesse <eyoel_tadesse@proton.me>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import json
import os
import pytest

from hdwallet.addresses.algorand import AlgorandAddress
from hdwallet.addresses.aptos import AptosAddress
from hdwallet.addresses.multiversx import MultiversXAddress
from hdwallet.addresses.near import NearAddress
from hdwallet.addresses.polkadot import PolkadotAddress
from hdwallet.addresses.solana import SolanaAddress
from hdwallet.addresses.stellar import StellarAddress
from hdwallet.addresses.the_open_network import TheOpenNetworkAddress
from hdwallet.addresses.tezos import TezosAddress
from hdwallet.addresses.sui import SuiAddress


def test_algorand_address(data):

    assert AlgorandAddress.name() == data["addresses"]["SLIP10-Ed25519"]["addresses"]["Algorand"]["name"]
    assert AlgorandAddress.encode(
        public_key=data["addresses"]["SLIP10-Ed25519"]["public-key"]
    ) == data["addresses"]["SLIP10-Ed25519"]["addresses"]["Algorand"]["encode"]

    assert AlgorandAddress.decode(
        address=data["addresses"]["SLIP10-Ed25519"]["addresses"]["Algorand"]["encode"]
    ) == data["addresses"]["SLIP10-Ed25519"]["addresses"]["Algorand"]["decode"]


def test_multiversx_address(data):

    assert MultiversXAddress.name() == data["addresses"]["SLIP10-Ed25519"]["addresses"]["MultiversX"]["name"]
    assert MultiversXAddress.encode(
        public_key=data["addresses"]["SLIP10-Ed25519"]["public-key"]
    ) == data["addresses"]["SLIP10-Ed25519"]["addresses"]["MultiversX"]["encode"]

    assert MultiversXAddress.decode(
        address=data["addresses"]["SLIP10-Ed25519"]["addresses"]["MultiversX"]["encode"]
    ) == data["addresses"]["SLIP10-Ed25519"]["addresses"]["MultiversX"]["decode"]


def test_polkadot_address(data):

    assert PolkadotAddress.name() == data["addresses"]["SLIP10-Ed25519"]["addresses"]["Polkadot"]["name"]
    assert PolkadotAddress.encode(
        public_key=data["addresses"]["SLIP10-Ed25519"]["public-key"]
    ) == data["addresses"]["SLIP10-Ed25519"]["addresses"]["Polkadot"]["encode"]

    assert PolkadotAddress.decode(
        address=data["addresses"]["SLIP10-Ed25519"]["addresses"]["Polkadot"]["encode"]
    ) == data["addresses"]["SLIP10-Ed25519"]["addresses"]["Polkadot"]["decode"]


def test_solana_address(data):

    assert SolanaAddress.name() == data["addresses"]["SLIP10-Ed25519"]["addresses"]["Solana"]["name"]
    assert SolanaAddress.encode(
        public_key=data["addresses"]["SLIP10-Ed25519"]["public-key"]
    ) == data["addresses"]["SLIP10-Ed25519"]["addresses"]["Solana"]["encode"]

    assert SolanaAddress.decode(
        address=data["addresses"]["SLIP10-Ed25519"]["addresses"]["Solana"]["encode"]
    ) == data["addresses"]["SLIP10-Ed25519"]["addresses"]["Solana"]["decode"]


def test_stellar_address(data):

    assert StellarAddress.name() == data["addresses"]["SLIP10-Ed25519"]["addresses"]["Stellar"]["name"]
    assert StellarAddress.encode(
        public_key=data["addresses"]["SLIP10-Ed25519"]["public-key"]
    ) == data["addresses"]["SLIP10-Ed25519"]["addresses"]["Stellar"]["encode"]

    assert StellarAddress.decode(
        address=data["addresses"]["SLIP10-Ed25519"]["addresses"]["Stellar"]["encode"]
    ) == data["addresses"]["SLIP10-Ed25519"]["addresses"]["Stellar"]["decode"]


def test_the_open_network_address(data):

    assert TheOpenNetworkAddress.name() == data["addresses"]["SLIP10-Ed25519"]["addresses"]["The-Open-Network"]["name"]
    assert TheOpenNetworkAddress.encode(
        public_key=data["addresses"]["SLIP10-Ed25519"]["public-key"]
    ) == data["addresses"]["SLIP10-Ed25519"]["addresses"]["The-Open-Network"]["encode"]

    assert TheOpenNetworkAddress.decode(
        address=data["addresses"]["SLIP10-Ed25519"]["addresses"]["The-Open-Network"]["encode"]
    ) == data["addresses"]["SLIP10-Ed25519"]["addresses"]["The-Open-Network"]["decode"]


def test_tezos_address(data):

    assert TezosAddress.name() == data["addresses"]["SLIP10-Ed25519"]["addresses"]["Tezos"]["name"]
    assert TezosAddress.encode(
        public_key=data["addresses"]["SLIP10-Ed25519"]["public-key"]
    ) == data["addresses"]["SLIP10-Ed25519"]["addresses"]["Tezos"]["encode"]

    assert TezosAddress.decode(
        address=data["addresses"]["SLIP10-Ed25519"]["addresses"]["Tezos"]["encode"]
    ) == data["addresses"]["SLIP10-Ed25519"]["addresses"]["Tezos"]["decode"]


def test_sui_address(data):

    assert SuiAddress.name() == data["addresses"]["SLIP10-Ed25519"]["addresses"]["Sui"]["name"]
    assert SuiAddress.encode(
        public_key=data["addresses"]["SLIP10-Ed25519"]["public-key"]
    ) == data["addresses"]["SLIP10-Ed25519"]["addresses"]["Sui"]["encode"]

    assert SuiAddress.decode(
        address=data["addresses"]["SLIP10-Ed25519"]["addresses"]["Sui"]["encode"]
    ) == data["addresses"]["SLIP10-Ed25519"]["addresses"]["Sui"]["decode"]


def test_aptos_address(data):

    assert AptosAddress.name() == data["addresses"]["SLIP10-Ed25519"]["addresses"]["Aptos"]["name"]
    assert AptosAddress.encode(
        public_key=data["addresses"]["SLIP10-Ed25519"]["public-key"]
    ) == data["addresses"]["SLIP10-Ed25519"]["addresses"]["Aptos"]["encode"]

    assert AptosAddress.decode(
        address=data["addresses"]["SLIP10-Ed25519"]["addresses"]["Aptos"]["encode"]
    ) == data["addresses"]["SLIP10-Ed25519"]["addresses"]["Aptos"]["decode"]


def test_aptos_address_leading_zeros():

    # Addresses from AccountAddress.from_key of the official aptos-sdk
    for public_key, address in [
        (
            "42a7cbe55b06f2e541aa9c5238fa61b858135156335deb057f1e45972d065b4a",
            "0x0561a326d10def25bf9baa06475eaea10a8091d6f17236a7d5eb7356d988a069"
        ),
        (
            "7cd91bd3e94ce2cf4d5c6126be7934ce4cef6ea66b51387490642a36fc08fa6a",
            "0x0388810c20163f8744eb4407176efb9aadbee3b295a171a46feeb8251cb16d4b"
        )
    ]:
        assert AptosAddress.encode(public_key=public_key) == address
        assert AptosAddress.decode(address=address) == address[2:]
        # Addresses without the leading zeros, as in earlier versions
        assert AptosAddress.decode(address="0x" + address[2:].lstrip("0")) == address[2:]


def test_near_address(data):

    assert NearAddress.name() == data["addresses"]["SLIP10-Ed25519"]["addresses"]["Near"]["name"]
    assert NearAddress.encode(
        public_key=data["addresses"]["SLIP10-Ed25519"]["public-key"]
    ) == data["addresses"]["SLIP10-Ed25519"]["addresses"]["Near"]["encode"]

    assert NearAddress.decode(
        address=data["addresses"]["SLIP10-Ed25519"]["addresses"]["Near"]["encode"]
    ) == data["addresses"]["SLIP10-Ed25519"]["addresses"]["Near"]["decode"]


@pytest.mark.parametrize("address", [
    "0x" + "z" * 64,
    "0x" + "g" * 64,
    "0xdff86ae2063acd23c139b94598d8b4b7347bd9794c301bbaeeea12fe6b33017!",
])
def test_sui_address_rejects_non_hex(address):
    with pytest.raises(ValueError):
        SuiAddress.decode(address=address)


@pytest.mark.parametrize("address", [
    "0x",
    "0xzz",
    "0x007d39ce271d420c8ae8fe93c07a2fbbfa733eec1c6d1fa4899058cbd48c433z",
    "0x" + "0" * 65,
])
def test_aptos_address_rejects_invalid(address):
    with pytest.raises(ValueError):
        AptosAddress.decode(address=address)


def test_aptos_address_short_form():
    assert AptosAddress.decode(address="0x1") == "0" * 63 + "1"


@pytest.mark.parametrize("suffix", [" ", "\n", "\t"])
def test_near_address_rejects_whitespace(data, suffix):
    address = data["addresses"]["SLIP10-Ed25519"]["addresses"]["Near"]["encode"]
    with pytest.raises(ValueError):
        NearAddress.decode(address=address + suffix)
    with pytest.raises(ValueError):
        NearAddress.decode(address=address[:2] + suffix + address[2:])
