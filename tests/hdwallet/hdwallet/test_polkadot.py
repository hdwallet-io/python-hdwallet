#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import pytest

from hdwallet import HDWallet
from hdwallet.addresses.polkadot import PolkadotAddress
from hdwallet.cryptocurrencies import Polkadot
from hdwallet.derivations import CustomDerivation
from hdwallet.exceptions import CryptocurrencyError
from hdwallet.hds import BIP44HD
from hdwallet.mnemonics import BIP39Mnemonic


# (mnemonic, address index, address) at m/44'/354'/0'/0'/{index}'
WALLET_VECTORS: list = [
    # https://github.com/trustwallet/wallet-core/blob/master/swift/Tests/CoinAddressDerivationTests.swift
    (
        "shoot island position soft burden budget tooth cruel issue economy destroy above",
        0, "13nN6BGAoJwd7Nw1XxeBCx5YcBXuYnL94Mh7i3xBprqVSsFk"
    )
] + [
    # https://github.com/ebellocchia/bip_utils/blob/master/tests/bip/bip44/test_bip44.py
    (
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        index, address
    ) for index, address in enumerate([
        "14E9StbjYhJiAfsNMEcq5tETq79Q6EqaGyebdziY214hNWDH",
        "12t8DsmWZSwJHSjNkLoku3boNVPjfxEzR31TFAk3R8Ps5JD8",
        "12KJdAGdZbuxkdjreWgAYyPJ7pUxZaiSqEPB5feaEmaSr1v",
        "16Rj6LBHXcy7VPU3RuueZ1SHS6orLXxQs1jLXMnakFX9326p",
        "1f96jQiJ3W5A6zYSHJkUeAhodj1c4no4PwPtH9EF5yjFJsf"
    ])
]

# (public key, SS58 address format, address) of Ed25519 accounts, addresses checked with scalecodec; the
# format 2 vector is from https://github.com/ebellocchia/bip_utils/blob/master/tests/addr/test_substrate_addr.py
# (its other public keys are not in the Ed25519 prime-order subgroup, so they are not Ed25519 public keys)
ADDRESS_VECTORS: list = [
    ("bc9bc9991e2ef95c835ef44b9b1b6b5e2615e29d1f8457b0e46394fe8a9c5dd5", 0, "15GJHHsLuGzbo5EXwKkn6fbwuaWbdzPCiwgoX7VqA2c4eeCH"),
    ("8ebb52da3030f06e0c0c5f7d0fbacf6a22cedb1229bb4824a230fbe84bf89304", 2, "FoTxsgYKH4AUngJAJNsqgmK85RzCc6cerkrsN18wiFfwBrn"),
    ("c8d35b9ba5791e02eb437b926f7ac9cb6b335132a07f4fbc0d8964831fc6dc39", 42, "5Gc2DjzzF21Uddk3aYYwjBRsjxVwgudDNnKzn9UzHFJp8gKJ"),
    ("2bf6deb9b2f60ec281497eb01c005515c8123d50c52ab572f72f384acfb77357", 70, "ctps9QwSgf32DV7a4PpDXWfBH2boVpSvbNTHL9vBS2K8p1bZX")
]


@pytest.mark.parametrize("mnemonic, index, address", WALLET_VECTORS)
def test_polkadot_from_mnemonic(mnemonic, index, address):

    hdwallet: HDWallet = HDWallet(cryptocurrency=Polkadot).from_mnemonic(
        mnemonic=BIP39Mnemonic(mnemonic=mnemonic)
    ).from_derivation(
        derivation=CustomDerivation(path=f"m/44'/354'/0'/0'/{index}'")
    )
    assert hdwallet.hd() == "BIP32"
    assert hdwallet.address() == address
    assert PolkadotAddress.decode(address) == hdwallet.public_key()[2:]


def test_polkadot_default_path():

    assert Polkadot.DEFAULT_PATH == "m/44'/354'/0'/0'/0'"


def test_polkadot_bip44_hd_not_supported():

    # BIP44HD can't harden the change and address levels, which SLIP-0010 Ed25519 requires
    with pytest.raises(CryptocurrencyError):
        HDWallet(cryptocurrency=Polkadot, hd=BIP44HD)


@pytest.mark.parametrize("public_key, prefix, address", ADDRESS_VECTORS)
def test_polkadot_address_formats(public_key, prefix, address):

    assert PolkadotAddress.encode(public_key, public_key_address_prefix=prefix) == address
    assert PolkadotAddress.decode(address, public_key_address_prefix=prefix) == public_key


@pytest.mark.parametrize("address, error", [
    ("12bzRJfh7arnnfPPUZHeJUaE62QLEwhK48QnH9LXeK2m1iZV", "checksum"),
    ("FoTxsgYKH4AUngJAJNsqgmK85RzCc6cerkrsN18wiFfwBrn", "prefix"),  # Kusama
    ("12bzRJfh7arnnfPPUZHeJUaE62QLEwhK48QnH9LXeK2m1i", "length"),
    ("12bzRJfh7arnnfPPUZHeJUaE62QLEwhK48QnH9LXeK2m1iZ0", "Base58"),
    ("", "length")
])
def test_polkadot_address_decode_invalid(address, error):

    with pytest.raises(ValueError, match=error):
        PolkadotAddress.decode(address)


@pytest.mark.parametrize("prefix", [-1, 46, 47, 16384])
def test_polkadot_address_encode_invalid_format(prefix):

    with pytest.raises(ValueError, match="SS58 address format"):
        PolkadotAddress.encode(ADDRESS_VECTORS[0][0], public_key_address_prefix=prefix)
