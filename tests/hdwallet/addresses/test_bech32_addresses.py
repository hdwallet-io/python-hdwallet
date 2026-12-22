#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import pytest

from hdwallet.addresses import (
    P2WPKHAddress, P2WSHAddress, P2TRAddress, CosmosAddress, AvalancheAddress,
    InjectiveAddress, ZilliqaAddress, MultiversXAddress, CardanoAddress
)
from hdwallet.exceptions import AddressError
from hdwallet.libs.bech32 import (
    base_bech32_encode, convertbits
)


SECP256K1_PUBLIC_KEY: str = "0374a436044b4904bbd7a074b098d65fad39fc5b66f28da8440f10dbcf86568429"
ED25519_PUBLIC_KEY: str = "00d14696583ee9144878635b557d515a502b04366818dfe7765737746b4f57978d"

# Invalid SegWit addresses of BIP-350 (which extends the list of BIP-173), see:
# https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki#test-vectors-for-v0-v16-native-segregated-witness-addresses
INVALID_SEGWIT_ADDRESSES: list = [
    "tc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq5zuyut",  # Invalid human-readable part
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",  # Bech32 instead of Bech32m
    "tb1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqglt7rf",  # Bech32 instead of Bech32m
    "BC1S0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ54WELL",  # Bech32 instead of Bech32m
    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh",  # Bech32m instead of Bech32
    "tb1q0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq24jc47",  # Bech32m instead of Bech32
    "bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4",  # Invalid character in checksum
    "BC130XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ7ZWS8R",  # Invalid witness version
    "bc1pw5dgrnzv",  # Invalid program length (1 byte)
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav253zgeav",  # Invalid program length (41 bytes)
    "BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P",  # Invalid program length for witness version 0
    "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47Zagq",  # Mixed case
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v07qwwzcrf",  # Zero padding of more than 4 bits
    "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vpggkg4j",  # Non-zero padding in 8-to-5 conversion
    "bc1gmk9yu",  # Empty data section
]


def _invalid_checksum(address: str) -> str:
    return address[:-1] + ("q" if address[-1] != "q" else "p")


@pytest.mark.parametrize("address_cls", [P2WPKHAddress, P2WSHAddress, P2TRAddress])
@pytest.mark.parametrize("address", INVALID_SEGWIT_ADDRESSES)
def test_segwit_address_decode_invalid(address_cls, address):

    for hrp in ("bc", "tb"):
        with pytest.raises(ValueError, match="Invalid SegWit address"):
            address_cls.decode(address, hrp=hrp)


@pytest.mark.parametrize("address_cls, public_key", [
    (P2WPKHAddress, SECP256K1_PUBLIC_KEY),
    (P2WSHAddress, SECP256K1_PUBLIC_KEY),
    (P2TRAddress, SECP256K1_PUBLIC_KEY),
    (CosmosAddress, SECP256K1_PUBLIC_KEY),
    (AvalancheAddress, SECP256K1_PUBLIC_KEY),
    (InjectiveAddress, SECP256K1_PUBLIC_KEY),
    (ZilliqaAddress, SECP256K1_PUBLIC_KEY),
    (MultiversXAddress, ED25519_PUBLIC_KEY),
])
def test_bech32_address_decode_invalid_checksum(address_cls, public_key):

    address: str = address_cls.encode(public_key)
    assert address_cls.decode(address)
    with pytest.raises(ValueError, match="Invalid (Bech32|SegWit) address"):
        address_cls.decode(_invalid_checksum(address))


def test_bech32_address_decode_invalid():

    address: str = CosmosAddress.encode(SECP256K1_PUBLIC_KEY)
    data: list = convertbits(bytes.fromhex(CosmosAddress.decode(address)), 8, 5)

    for invalid_address in [
        address.replace("cosmos", "osmo", 1),  # Another human-readable part
        CosmosAddress.encode(SECP256K1_PUBLIC_KEY, hrp="osmo"),  # Valid, but with another human-readable part
        address[:-1] + address[-1].upper(),  # Mixed case
        base_bech32_encode("cosmos", data + [1]),  # Non-zero padding
        base_bech32_encode("cosmos", []),  # Empty data
    ]:
        with pytest.raises(ValueError, match="Invalid Bech32 address"):
            CosmosAddress.decode(invalid_address)


def test_cardano_shelley_address_decode_invalid_checksum():

    address: str = "addr1qy56fgzsfwpftatef0sxma2sksyxm7wf9husxazh0ph7n30zmrqdt7aqd5mfa0fs69dzs30svnqrc6v3s62l2nmg0c7q0d0m7j"
    staking_address: str = "stake1uy56fgzsfwpftatef0sxma2sksyxm7wf9husxazh0ph7n3g5jc0qy"
    assert CardanoAddress.decode_shelley(address)
    assert CardanoAddress.decode_shelley_staking(staking_address)

    with pytest.raises(AddressError, match="Invalid Bech32 address"):
        CardanoAddress.decode_shelley(_invalid_checksum(address))
    with pytest.raises(AddressError, match="Invalid Bech32 address"):
        CardanoAddress.decode_shelley_staking(_invalid_checksum(staking_address))
