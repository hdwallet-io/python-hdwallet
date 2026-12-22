#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import pytest

from hdwallet import HDWallet
from hdwallet.addresses import InternetComputerAddress
from hdwallet.cryptocurrencies import InternetComputer, get_cryptocurrency
from hdwallet.eccs import SLIP10Secp256k1PrivateKey
from hdwallet.exceptions import AddressError
from hdwallet.mnemonics import BIP39Mnemonic
from hdwallet.symbols import ICP


def public_key(private_key: str):
    return SLIP10Secp256k1PrivateKey.from_bytes(bytes.fromhex(private_key)).public_key()


def test_internet_computer_registry():

    assert get_cryptocurrency(ICP) is InternetComputer
    assert InternetComputer.COIN_TYPE == 223
    assert InternetComputer.DEFAULT_PATH == "m/44'/223'/0'/0/0"


def test_internet_computer_wallet():

    # https://github.com/trustwallet/wallet-core/blob/master/swift/Tests/CoinAddressDerivationTests.swift
    hdwallet: HDWallet = HDWallet(cryptocurrency=InternetComputer).from_mnemonic(
        mnemonic=BIP39Mnemonic(
            mnemonic="shoot island position soft burden budget tooth cruel issue economy destroy above"
        )
    )
    assert hdwallet.path() == "m/44'/223'/0'/0/0"
    assert hdwallet.address() == "6f8e568160a3c8362789848dc0fa52891964473c045cc25208a305fb35b7c4ab"
    assert hdwallet.address(address_type="principal") == (
        "yp2or-rd5pz-rb6ze-jc7ox-bgzsw-bdzl6-kw7hx-waxlv-opogo-csipn-yqe"
    )
    assert hdwallet.dump()["derivation"]["addresses"] == {
        "account-id": "6f8e568160a3c8362789848dc0fa52891964473c045cc25208a305fb35b7c4ab",
        "principal": "yp2or-rd5pz-rb6ze-jc7ox-bgzsw-bdzl6-kw7hx-waxlv-opogo-csipn-yqe"
    }

    hdwallet: HDWallet = HDWallet(cryptocurrency=InternetComputer, address_type="principal").from_mnemonic(
        mnemonic=BIP39Mnemonic(
            mnemonic="shoot island position soft burden budget tooth cruel issue economy destroy above"
        )
    )
    assert hdwallet.address() == "yp2or-rd5pz-rb6ze-jc7ox-bgzsw-bdzl6-kw7hx-waxlv-opogo-csipn-yqe"


def test_internet_computer_account_id():

    # https://github.com/trustwallet/wallet-core/blob/master/rust/chains/tw_internet_computer/src/address.rs
    address: str = InternetComputerAddress.encode(
        public_key=public_key("ee42eaada903e20ef6e5069f0428d552475c1ea7ed940842da6448f6ef9d48e7")
    )
    assert address == "2f25874478d06cf68b9833524a6390d0ba69c566b02f46626979a3d6a4153211"
    assert InternetComputerAddress.decode(address=address) == "78d06cf68b9833524a6390d0ba69c566b02f46626979a3d6a4153211"

    for address in [
        "fb257577279ecac604d4780214af95aa6adc3a814f6f3d6d7ac844d1deca500a",
        "e90c48d54847f4758f1d6b589a1db2500757a49a6722d4f775e050107b4b752d",
        "a7c5baf393aed527ef6fb3869fbf84dd4e562edf9b04bd8f9bfbd6b8e6a22776",
        "bb3357cba483f268d044d4bbd4639f82c16028a76eebdf62c51bc11fc918d278"
    ]:
        assert InternetComputerAddress.decode(address=address) == address[8:]

    with pytest.raises(ValueError, match="Invalid length"):
        InternetComputerAddress.decode(address="3357cba483f268d044d4bbd4639f82c16028a76eebdf62c51bc11fc918d278b")
    with pytest.raises(ValueError, match="Invalid length"):
        InternetComputerAddress.decode(address="3357cba483f268d044d4bbd4639f82c16028a76eebdf62c51bc11fc918d278bce")
    with pytest.raises(ValueError, match="Invalid checksum"):
        InternetComputerAddress.decode(address="553357cba483f268d044d4bbd4639f82c16028a76eebdf62c51bc11fc918d278")
    with pytest.raises(ValueError, match="not a hex string"):
        InternetComputerAddress.decode(address="zz3357cba483f268d044d4bbd4639f82c16028a76eebdf62c51bc11fc918d278")


def test_internet_computer_principal():

    # https://github.com/trustwallet/wallet-core/blob/master/rust/chains/tw_internet_computer/src/protocol/identity.rs
    principal: str = InternetComputerAddress.encode(
        public_key=public_key("227102911bb99ce7285a55f952800912b7d22ebeeeee59d77fc33a5d7c7080be"),
        address_type="principal"
    )
    assert principal == "hpikg-6exdt-jn33w-ndty3-fc7jc-tl2lr-buih3-cs3y7-tftkp-sfp62-gqe"
    assert InternetComputerAddress.decode(address=principal, address_type="principal") == (
        "971cd2ddeecd1cf1b28be914d7a5c43441f6296f1f9966a7c8aff68d"
    )

    with pytest.raises(ValueError, match="not lowercase groups of five"):
        InternetComputerAddress.decode(address=principal.upper(), address_type="principal")
    with pytest.raises(ValueError, match="not lowercase groups of five"):
        InternetComputerAddress.decode(address=principal.replace("-", ""), address_type="principal")
    with pytest.raises(ValueError, match="Invalid checksum"):
        InternetComputerAddress.decode(address=principal[:-1] + "a", address_type="principal")
    with pytest.raises(ValueError, match="Invalid length"):
        InternetComputerAddress.decode(address="aaaaa-aa", address_type="principal")
    with pytest.raises(AddressError, match="Invalid Internet-Computer address type"):
        InternetComputerAddress.encode(public_key=public_key("01" * 32), address_type="legacy")
