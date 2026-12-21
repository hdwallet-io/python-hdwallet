#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
#             2024, Eyoel Tadesse <eyoel_tadesse@proton.me>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import pytest

from hdwallet import HDWallet
from hdwallet.cryptocurrencies import Bitcoin as Cryptocurrency
from hdwallet.derivations import CustomDerivation
from hdwallet.exceptions import (
    Error, XPrivateKeyError, XPublicKeyError
)
from hdwallet.hds import BIP32HD


def test_bip32_hd(data):
    bip32_hd: BIP32HD = BIP32HD(
        ecc=Cryptocurrency.ECC, wif_prefix = Cryptocurrency.NETWORKS.MAINNET.WIF_PREFIX

    )

    bip32_hd.from_seed(
        seed=data["hds"]["BIP32"]["seed"]
    )

    assert isinstance(bip32_hd, BIP32HD)

    assert bip32_hd.name() == data["hds"]["BIP32"]["name"]
    assert bip32_hd.seed() == data["hds"]["BIP32"]["seed"]

    assert bip32_hd.root_xprivate_key(
        version=Cryptocurrency.NETWORKS.MAINNET.XPRIVATE_KEY_VERSIONS.P2PKH
    ) == data["hds"]["BIP32"]["root-xprivate-key"]
    assert bip32_hd.root_xpublic_key(
        version=Cryptocurrency.NETWORKS.MAINNET.XPUBLIC_KEY_VERSIONS.P2PKH
    ) == data["hds"]["BIP32"]["root-xpublic-key"]
    assert bip32_hd.root_private_key() == data["hds"]["BIP32"]["root-private-key"]
    assert bip32_hd.root_public_key() == data["hds"]["BIP32"]["root-public-key"]
    assert bip32_hd.root_chain_code() == data["hds"]["BIP32"]["root-chain-code"]

    bip32_hd.from_derivation(
        derivation= CustomDerivation(
            path=data["hds"]["BIP32"]["derivation"]["path"]
        )
    )
    assert bip32_hd.xprivate_key(
        version=Cryptocurrency.NETWORKS.MAINNET.XPRIVATE_KEY_VERSIONS.P2PKH
    ) == data["hds"]["BIP32"]["derivation"]["xprivate-key"]
    assert bip32_hd.xpublic_key(
        version=Cryptocurrency.NETWORKS.MAINNET.XPUBLIC_KEY_VERSIONS.P2PKH
    ) == data["hds"]["BIP32"]["derivation"]["xpublic-key"]
    assert bip32_hd.private_key() == data["hds"]["BIP32"]["derivation"]["private-key"]
    assert bip32_hd.wif() == data["hds"]["BIP32"]["derivation"]["wif"]
    assert bip32_hd.chain_code() == data["hds"]["BIP32"]["derivation"]["chain-code"]
    assert bip32_hd.public_key() == data["hds"]["BIP32"]["derivation"]["public-key"]
    assert bip32_hd.uncompressed() == data["hds"]["BIP32"]["derivation"]["uncompressed"]
    assert bip32_hd.compressed() == data["hds"]["BIP32"]["derivation"]["compressed"]
    assert bip32_hd.hash() == data["hds"]["BIP32"]["derivation"]["hash"]
    assert bip32_hd.depth() == data["hds"]["BIP32"]["derivation"]["depth"]
    assert bip32_hd.path() == data["hds"]["BIP32"]["derivation"]["path"]
    assert bip32_hd.index() == data["hds"]["BIP32"]["derivation"]["index"]
    assert bip32_hd.indexes() == data["hds"]["BIP32"]["derivation"]["indexes"]
    assert bip32_hd.fingerprint() == data["hds"]["BIP32"]["derivation"]["fingerprint"]
    assert bip32_hd.parent_fingerprint() == data["hds"]["BIP32"]["derivation"]["parent-fingerprint"]

    assert bip32_hd.address(
        address=Cryptocurrency.ADDRESSES.P2PKH,
        public_key_address_prefix=Cryptocurrency.NETWORKS.MAINNET.PUBLIC_KEY_ADDRESS_PREFIX
    ) == data["hds"]["BIP32"]["derivation"]["addresses"]["p2pkh"]
    assert bip32_hd.address(
        address=Cryptocurrency.ADDRESSES.P2SH,
        script_address_prefix=Cryptocurrency.NETWORKS.MAINNET.SCRIPT_ADDRESS_PREFIX
    ) == data["hds"]["BIP32"]["derivation"]["addresses"]["p2sh"]
    assert bip32_hd.address(
        address=Cryptocurrency.ADDRESSES.P2TR,
        hrp=Cryptocurrency.NETWORKS.MAINNET.HRP,
        witness_version=Cryptocurrency.NETWORKS.MAINNET.WITNESS_VERSIONS.P2TR
    ) == data["hds"]["BIP32"]["derivation"]["addresses"]["p2tr"]
    assert bip32_hd.address(
        address=Cryptocurrency.ADDRESSES.P2WPKH,
        hrp=Cryptocurrency.NETWORKS.MAINNET.HRP,
        witness_version=Cryptocurrency.NETWORKS.MAINNET.WITNESS_VERSIONS.P2WPKH
    ) == data["hds"]["BIP32"]["derivation"]["addresses"]["p2wpkh"]
    assert bip32_hd.address(
        address=Cryptocurrency.ADDRESSES.P2WPKH_IN_P2SH,
        script_address_prefix=Cryptocurrency.NETWORKS.MAINNET.SCRIPT_ADDRESS_PREFIX
    ) == data["hds"]["BIP32"]["derivation"]["addresses"]["p2wpkh-in-p2sh"]
    assert bip32_hd.address(
        address=Cryptocurrency.ADDRESSES.P2WSH,
        hrp=Cryptocurrency.NETWORKS.MAINNET.HRP,
        witness_version=Cryptocurrency.NETWORKS.MAINNET.WITNESS_VERSIONS.P2WSH
    ) == data["hds"]["BIP32"]["derivation"]["addresses"]["p2wsh"]
    assert bip32_hd.address(
        address=Cryptocurrency.ADDRESSES.P2WSH_IN_P2SH,
        script_address_prefix=Cryptocurrency.NETWORKS.MAINNET.SCRIPT_ADDRESS_PREFIX
    ) == data["hds"]["BIP32"]["derivation"]["addresses"]["p2wsh-in-p2sh"]


# Test vector 5 of BIP32: invalid extended keys, see:
# https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki#test-vector-5
INVALID_EXTENDED_KEYS: list = [
    ("xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6LBpB85b3D2yc8sfvZU521AAwdZafEz7mnzBBsz4wKY5fTtTQBm", "pubkey version / prvkey mismatch"),
    ("xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGTQQD3dC4H2D5GBj7vWvSQaaBv5cxi9gafk7NF3pnBju6dwKvH", "prvkey version / pubkey mismatch"),
    ("xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Txnt3siSujt9RCVYsx4qHZGc62TG4McvMGcAUjeuwZdduYEvFn", "invalid pubkey prefix 04"),
    ("xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGpWnsj83BHtEy5Zt8CcDr1UiRXuWCmTQLxEK9vbz5gPstX92JQ", "invalid prvkey prefix 04"),
    ("xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6N8ZMMXctdiCjxTNq964yKkwrkBJJwpzZS4HS2fxvyYUA4q2Xe4", "invalid pubkey prefix 01"),
    ("xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD9y5gkZ6Eq3Rjuahrv17fEQ3Qen6J", "invalid prvkey prefix 01"),
    ("xprv9s2SPatNQ9Vc6GTbVMFPFo7jsaZySyzk7L8n2uqKXJen3KUmvQNTuLh3fhZMBoG3G4ZW1N2kZuHEPY53qmbZzCHshoQnNf4GvELZfqTUrcv", "zero depth with non-zero parent fingerprint"),
    ("xpub661no6RGEX3uJkY4bNnPcw4URcQTrSibUZ4NqJEw5eBkv7ovTwgiT91XX27VbEXGENhYRCf7hyEbWrR3FewATdCEebj6znwMfQkhRYHRLpJ", "zero depth with non-zero parent fingerprint"),
    ("xprv9s21ZrQH4r4TsiLvyLXqM9P7k1K3EYhA1kkD6xuquB5i39AU8KF42acDyL3qsDbU9NmZn6MsGSUYZEsuoePmjzsB3eFKSUEh3Gu1N3cqVUN", "zero depth with non-zero index"),
    ("xpub661MyMwAuDcm6CRQ5N4qiHKrJ39Xe1R1NyfouMKTTWcguwVcfrZJaNvhpebzGerh7gucBvzEQWRugZDuDXjNDRmXzSZe4c7mnTK97pTvGS8", "zero depth with non-zero index"),
    ("DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHGMQzT7ayAmfo4z3gY5KfbrZWZ6St24UVf2Qgo6oujFktLHdHY4", "unknown extended key version"),
    ("DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHPmHJiEDXkTiJTVV9rHEBUem2mwVbbNfvT2MTcAqj3nesx8uBf9", "unknown extended key version"),
    ("xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzF93Y5wvzdUayhgkkFoicQZcP3y52uPPxFnfoLZB21Teqt1VvEHx", "private key 0 not in 1..n-1"),
    ("xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD5SDKr24z3aiUvKr9bJpdrcLg1y3G", "private key n not in 1..n-1"),
    ("xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Q5JXayek4PRsn35jii4veMimro1xefsM58PgBMrvdYre8QyULY", "invalid pubkey 020000000000000000000000000000000000000000000000000000000000000007"),
    ("xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHL", "invalid checksum"),
]


def load_extended_key(hd, extended_key: str):
    if extended_key.startswith("xpub"):
        return hd.from_xpublic_key(xpublic_key=extended_key)
    return hd.from_xprivate_key(xprivate_key=extended_key)


@pytest.mark.parametrize("extended_key, reason", INVALID_EXTENDED_KEYS, ids=[
    f"{index}-{reason}" for index, (_, reason) in enumerate(INVALID_EXTENDED_KEYS)
])
def test_bip32_hd_rejects_invalid_extended_keys(extended_key, reason):

    with pytest.raises((Error, ValueError)):
        load_extended_key(
            HDWallet(cryptocurrency=Cryptocurrency, hd=BIP32HD, network="mainnet"), extended_key
        )


@pytest.mark.parametrize("extended_key, reason", [
    (extended_key, reason) for extended_key, reason in INVALID_EXTENDED_KEYS
    if reason.startswith(("prvkey version", "invalid prvkey prefix", "zero depth"))
])
def test_bip32_hd_rejects_invalid_key_data_without_network(extended_key, reason):

    with pytest.raises((XPrivateKeyError, XPublicKeyError), match="Invalid extended\\(x\\)"):
        load_extended_key(BIP32HD(ecc=Cryptocurrency.ECC), extended_key)


# Test vector 1 of BIP32: chain m and m/0H/1, both still load as before
@pytest.mark.parametrize("xprivate_key, xpublic_key", [
    (
        "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
        "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"
    ),
    (
        "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs",
        "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ"
    ),
], ids=["m", "m/0H/1"])
def test_bip32_hd_loads_valid_extended_keys(xprivate_key, xpublic_key):

    xprivate_key_hd: BIP32HD = BIP32HD(ecc=Cryptocurrency.ECC).from_xprivate_key(xprivate_key=xprivate_key)
    assert xprivate_key_hd.xprivate_key() == xprivate_key
    assert xprivate_key_hd.xpublic_key() == xpublic_key

    xpublic_key_hd: BIP32HD = BIP32HD(ecc=Cryptocurrency.ECC).from_xpublic_key(xpublic_key=xpublic_key)
    assert xpublic_key_hd.xpublic_key() == xpublic_key
