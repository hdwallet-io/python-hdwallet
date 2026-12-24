#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import pytest

from hdwallet.addresses import (
    AlgorandAddress, FilecoinAddress, InternetComputerAddress, NanoAddress
)
from hdwallet.libs.base32 import (
    decode, encode, encode_no_padding
)


# Filecoin, TestTrailingBits: https://github.com/filecoin-project/go-address/blob/master/address_test.go
FILECOIN_ADDRESS: str = "f1xpbyy4tkdx5si2bgo37dubc2xwv6fum5tk57mia"
# Algorand, TestAddressChecksumCanonical: https://github.com/algorand/go-algorand/blob/master/data/basics/address_test.go
ALGORAND_ADDRESS: str = "J5YDZLPOHWB5O6MVRHNFGY4JXIQAYYM6NUJWPBSYBBIXH5ENQ4Z5LTJELU"
# Nano: https://github.com/nanocurrency/nano-docs/blob/main/docs/integration-guides/key-management.md
NANO_ADDRESS: str = "nano_1pu7p5n3ghq1i1p4rhmek41f5add1uh34xpb94nkbxe8g4a6x1p69emk8y1d"
# Internet Computer principal of tests/hdwallet/hdwallet/test_internet_computer.py
ICP_PRINCIPAL: str = "hpikg-6exdt-jn33w-ndty3-fc7jc-tl2lr-buih3-cs3y7-tftkp-sfp62-gqe"


@pytest.mark.parametrize("address_class, address, kwargs", [
    (FilecoinAddress, FILECOIN_ADDRESS, {"address_type": "secp256k1"}),
    (AlgorandAddress, ALGORAND_ADDRESS, {}),
    (InternetComputerAddress, ICP_PRINCIPAL, {"address_type": "principal"}),
    (NanoAddress, NANO_ADDRESS, {})
], ids=["Filecoin", "Algorand", "Internet-Computer", "Nano"])
def test_base32_canonical_address(address_class, address, kwargs):

    assert address_class.decode(address, **kwargs)


@pytest.mark.parametrize("address_class, address, kwargs", [
    # The unused low bits of the last character are not zero
    (FilecoinAddress, FILECOIN_ADDRESS[:-1] + "d", {"address_type": "secp256k1"}),
    (AlgorandAddress, ALGORAND_ADDRESS[:-1] + "V", {}),
    (InternetComputerAddress, ICP_PRINCIPAL[:-1] + "f", {"address_type": "principal"}),
    # Upper case letters are not in the Filecoin alphabet
    (FilecoinAddress, "f1" + FILECOIN_ADDRESS[2:].upper(), {"address_type": "secp256k1"}),
    # "S" is not in the Nano alphabet, and was read as "k"
    (NanoAddress, NANO_ADDRESS.replace("k", "S"), {})
], ids=[
    "Filecoin-trailing-bits", "Algorand-trailing-bits", "Internet-Computer-trailing-bits",
    "Filecoin-upper-case", "Nano-alphabet"
])
def test_base32_non_canonical_address(address_class, address, kwargs):

    with pytest.raises(ValueError, match="Invalid Base32 string|not lowercase base32"):
        address_class.decode(address, **kwargs)


@pytest.mark.parametrize("custom_alphabet", [None, "13456789abcdefghijkmnopqrstuwxyz"], ids=["RFC-4648", "Nano"])
def test_base32_decode_with_and_without_padding(custom_alphabet):

    for length in range(1, 41):
        data: str = bytes(range(length)).hex()
        assert decode(encode(data, custom_alphabet), custom_alphabet) == data
        assert decode(encode_no_padding(data, custom_alphabet), custom_alphabet) == data
