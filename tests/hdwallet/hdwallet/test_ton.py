#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import pytest

from hdwallet import HDWallet
from hdwallet.addresses.ton import TonAddress
from hdwallet.cryptocurrencies import Ton
from hdwallet.derivations import CustomDerivation
from hdwallet.mnemonics import BIP39Mnemonic


# BIP39 mnemonic and v4r2 address of the Trust Wallet Core TON test vector:
# https://github.com/trustwallet/wallet-core/blob/master/tests/chains/TheOpenNetwork/TWAnyAddressTests.cpp
MNEMONIC: str = "stuff diamond cycle federal scan spread pigeon people engage teach snack grain"
TRUST_WALLET_ADDRESS: str = "UQDYW_1eScJVxtitoBRksvoV9cCYo4uKGWLVNIHB1JqRRyQx"

# Addresses of the official TON SDK (@ton/ton WalletContractV4 and WalletContractV5R1)
PUBLIC_KEY: str = "00d14696583ee9144878635b557d515a502b04366818dfe7765737746b4f57978d"
SDK_ADDRESSES: list = [
    ("v4r2", "mainnet", False, "UQAdGH9zh3uTnsckECChKLGOEmHbOqBJM6P3d2GPHhAtuzS2"),
    ("v4r2", "mainnet", True, "EQAdGH9zh3uTnsckECChKLGOEmHbOqBJM6P3d2GPHhAtu2lz"),
    ("v4r2", "testnet", False, "0QAdGH9zh3uTnsckECChKLGOEmHbOqBJM6P3d2GPHhAtu488"),
    ("v5r1", "mainnet", False, "UQCZg4OctGv75Ptul9SXbSOpNTefD-Gr_K08996YRvu02udK"),
    ("v5r1", "testnet", False, "0QDZ-LRq0Tu3sJxVxCOVQO6f2rk-XLk9uwnrb2nkbGsr2J3D")
]


def test_ton_from_mnemonic():

    hdwallet: HDWallet = HDWallet(cryptocurrency=Ton).from_mnemonic(
        mnemonic=BIP39Mnemonic(mnemonic=MNEMONIC)
    ).from_derivation(
        derivation=CustomDerivation(path=Ton.DEFAULT_PATH)
    )
    assert hdwallet.hd() == "BIP32"
    assert hdwallet.path() == "m/44'/607'/0'"
    assert hdwallet.depth() == 3
    assert hdwallet.address() == TRUST_WALLET_ADDRESS
    assert hdwallet.address(wallet_version="v4r2", bounceable=False) == TRUST_WALLET_ADDRESS

    addresses: dict = hdwallet.dumps(exclude={"root"})[0]["addresses"]
    assert addresses["v4r2"] == TRUST_WALLET_ADDRESS
    assert addresses["v5r1"] == hdwallet.address(wallet_version="v5r1")


@pytest.mark.parametrize("wallet_version, network, bounceable, address", SDK_ADDRESSES)
def test_ton_address_sdk_vectors(wallet_version, network, bounceable, address):

    assert TonAddress.encode(
        PUBLIC_KEY, wallet_version=wallet_version, network_type=network, bounceable=bounceable
    ) == address
    assert TonAddress.decode(address, network_type=network) == TonAddress.account_id(
        public_key=bytes.fromhex(PUBLIC_KEY[2:]), wallet_version=wallet_version, workchain=0, network_type=network
    ).hex()


@pytest.mark.parametrize("address, network, error", [
    ("UQAdGH9zh3uTnsckECChKLGOEmHbOqBJM6P3d2GPHhAtuzS3", "mainnet", "checksum"),
    ("0QAdGH9zh3uTnsckECChKLGOEmHbOqBJM6P3d2GPHhAtu488", "mainnet", "network"),
    ("UQAdGH9zh3uTnsckECChKLGOEmHbOqBJM6P3d2GPHhAtuzS2", "testnet", "network"),
    ("UQAdGH9zh3uTnsckECChKLGOEmHbOqBJM6P3d2GPHhAtuz", "mainnet", "length")
])
def test_ton_address_decode_invalid(address, network, error):

    with pytest.raises(ValueError, match=error):
        TonAddress.decode(address, network_type=network)


def test_ton_address_encode_invalid():

    with pytest.raises(ValueError, match="wallet version"):
        TonAddress.encode(PUBLIC_KEY, wallet_version="v3r2")
    with pytest.raises(ValueError, match="workchain"):
        TonAddress.encode(PUBLIC_KEY, workchain=1)
