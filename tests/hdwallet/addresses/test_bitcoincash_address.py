#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import pytest

from hdwallet import HDWallet
from hdwallet.addresses.bitcoincash import BitcoinCashAddress
from hdwallet.cryptocurrencies import (
    BitcoinCash, BitcoinCashSLP, eCash
)
from hdwallet.entropies import BIP39Entropy
from hdwallet.exceptions import AddressError
from hdwallet.hds import BIP44HD
from hdwallet.libs.cashaddr import (
    HASH_SIZES, cashaddr_encode, cashaddr_decode
)


# CashAddr test vectors of the CashAddr specification, extended with the token-aware
# address types of the CashTokens specification (public domain), see tests/data/json/cashaddr.json:
# https://github.com/cashtokens/cashtokens/blob/master/test-vectors/cashaddr.json

ADDRESS: str = "bitcoincash:qr6m7j9njldwwzlg9v7v53unlr4jkmx6eylep8ekg2"

PUBLIC_KEY_HASH: str = "d0922970a0d10b34833d306246258260cc51ffbb"
CASHADDRS: dict = {
    (BitcoinCash, "mainnet"): (
        "bitcoincash:qrgfy2ts5rgskdyr85cxy339sfsvc50lhv53p906xq",
        "bitcoincash:zrgfy2ts5rgskdyr85cxy339sfsvc50lhvnmjmpuen"
    ),
    (BitcoinCash, "testnet"): (
        "bchtest:qrgfy2ts5rgskdyr85cxy339sfsvc50lhvsr9zddpu",
        "bchtest:zrgfy2ts5rgskdyr85cxy339sfsvc50lhvhfkurt70"
    ),
    (BitcoinCash, "regtest"): (
        "bchreg:qrgfy2ts5rgskdyr85cxy339sfsvc50lhv2lnrw7z6",
        "bchreg:zrgfy2ts5rgskdyr85cxy339sfsvc50lhvd4qaqcaf"
    ),
    (BitcoinCashSLP, "mainnet"): ("simpleledger:qrgfy2ts5rgskdyr85cxy339sfsvc50lhvc22766c7", None),
    (BitcoinCashSLP, "testnet"): ("slptest:qrgfy2ts5rgskdyr85cxy339sfsvc50lhvthzeh6np", None),
    (eCash, "mainnet"): ("ecash:qrgfy2ts5rgskdyr85cxy339sfsvc50lhvdu4w5qqh", None),
    (eCash, "testnet"): ("ectest:qrgfy2ts5rgskdyr85cxy339sfsvc50lhvthtwndrx", None)
}


def test_cashaddr_vectors(data):

    assert len(data["cashaddr"]) == 67
    for vector in data["cashaddr"]:
        prefix, address = vector["cashaddr"].split(":")
        version: int = (vector["type"] << 3) | HASH_SIZES.index(vector["payloadSize"])
        payload: bytes = bytes.fromhex(vector["payload"])

        assert cashaddr_encode(prefix, version, payload) == vector["cashaddr"]
        assert cashaddr_decode(vector["cashaddr"]) == (prefix, version, payload)
        assert cashaddr_decode(address, prefix) == (prefix, version, payload)
        assert cashaddr_decode(vector["cashaddr"].upper()) == (prefix, version, payload)


@pytest.mark.parametrize("address, prefix, error", [
    ("bitcoincash:qr6m7j9njldwwzlg9v7v53unlr4jkmx6eylEP8ekg2", None, "mixed upper and lower case"),
    ("bitcoincash:qr6m7j9njldwwzlg9v7v53unlr4jkmx6eylep8ekgq", None, "checksum"),
    ("qr6m7j9njldwwzlg9v7v53unlr4jkmx6eylep8ekgq", "bitcoincash", "checksum"),
    ("qr6m7j9njldwwzlg9v7v53unlr4jkmx6eylep8ekg2", "bchtest", "checksum"),
    (ADDRESS, "bchtest", "prefix"),
    ("qr6m7j9njldwwzlg9v7v53unlr4jkmx6eylep8ekg2", None, "needs the expected prefix"),
    ("bitcoincash:qr6m7j9njldwwzlg9v7v53unlr4jkmx6eylep8ekgb", None, "characters"),
    ("bitcoincash:", None, "characters")
])
def test_cashaddr_decode_invalid(address, prefix, error):

    with pytest.raises(ValueError, match=error):
        cashaddr_decode(address, prefix)


def test_cashaddr_encode_invalid():

    with pytest.raises(ValueError, match="reserved"):
        cashaddr_encode("bitcoincash", 0x80, bytes(20))
    with pytest.raises(ValueError, match="hash size"):
        cashaddr_encode("bitcoincash", 0x00, bytes(32))


def test_bitcoincash_address(data):

    public_key: str = data["addresses"]["SLIP10-Secp256k1"]["compressed-public-key"]

    assert BitcoinCashAddress.name() == "BitcoinCash"
    for (cryptocurrency, network), (address, token_address) in CASHADDRS.items():
        network = getattr(cryptocurrency.NETWORKS, network.upper())

        assert BitcoinCashAddress.encode(
            public_key, hrp=network.HRP, public_key_address_prefix=network.STD_PUBLIC_KEY_ADDRESS_PREFIX
        ) == address
        assert BitcoinCashAddress.decode(
            address, hrp=network.HRP, public_key_address_prefix=network.STD_PUBLIC_KEY_ADDRESS_PREFIX
        ) == PUBLIC_KEY_HASH
        assert BitcoinCashAddress.decode(
            address.split(":")[1], hrp=network.HRP, public_key_address_prefix=network.STD_PUBLIC_KEY_ADDRESS_PREFIX
        ) == PUBLIC_KEY_HASH

        if token_address is None:
            assert not hasattr(network, "TOKEN_PUBLIC_KEY_ADDRESS_PREFIX")
            continue
        assert BitcoinCashAddress.encode(
            public_key, hrp=network.HRP, public_key_address_prefix=network.TOKEN_PUBLIC_KEY_ADDRESS_PREFIX
        ) == token_address
        assert BitcoinCashAddress.decode(
            token_address, hrp=network.HRP, public_key_address_prefix=network.TOKEN_PUBLIC_KEY_ADDRESS_PREFIX
        ) == PUBLIC_KEY_HASH


def test_bitcoincash_address_decode_invalid():

    mainnet, token_mainnet = CASHADDRS[(BitcoinCash, "mainnet")]
    testnet, _ = CASHADDRS[(BitcoinCash, "testnet")]

    with pytest.raises(ValueError, match="prefix"):
        BitcoinCashAddress.decode(testnet)
    with pytest.raises(ValueError, match="prefix"):
        BitcoinCashAddress.decode(mainnet, hrp="bchtest")
    with pytest.raises(ValueError, match="version byte"):
        BitcoinCashAddress.decode(token_mainnet)
    with pytest.raises(ValueError, match="version byte"):
        BitcoinCashAddress.decode(mainnet, public_key_address_prefix=0x10)
    with pytest.raises(ValueError, match="version byte"):  # P2SH CashAddr
        BitcoinCashAddress.decode(cashaddr_encode("bitcoincash", 0x08, bytes(20)))
    with pytest.raises(ValueError, match="P2PKH version byte"):
        BitcoinCashAddress.encode(
            "0374a436044b4904bbd7a074b098d65fad39fc5b66f28da8440f10dbcf86568429", public_key_address_prefix=0x6f
        )


def test_hdwallet_bitcoincash_token_address():

    hdwallet: HDWallet = HDWallet(
        cryptocurrency=BitcoinCash, hd=BIP44HD, network="mainnet"
    ).from_entropy(entropy=BIP39Entropy(entropy="00000000000000000000000000000000"))

    assert hdwallet.address() == "bitcoincash:qqyx49mu0kkn9ftfj6hje6g2wfer34yfnq5tahq3q6"
    assert hdwallet.address(address_type="token") == "bitcoincash:zqyx49mu0kkn9ftfj6hje6g2wfer34yfnqnpwfwhlf"
    assert HDWallet(
        cryptocurrency=BitcoinCash, hd=BIP44HD, network="mainnet", address_type="token"
    ).from_entropy(
        entropy=BIP39Entropy(entropy="00000000000000000000000000000000")
    ).address() == "bitcoincash:zqyx49mu0kkn9ftfj6hje6g2wfer34yfnqnpwfwhlf"

    addresses: dict = hdwallet.dumps(exclude={"root"})[0]["addresses"]
    assert addresses["std-bitcoincash"] == "bitcoincash:qqyx49mu0kkn9ftfj6hje6g2wfer34yfnq5tahq3q6"
    assert addresses["token-bitcoincash"] == "bitcoincash:zqyx49mu0kkn9ftfj6hje6g2wfer34yfnqnpwfwhlf"
    assert "token-p2pkh" not in addresses and "token-p2sh" not in addresses

    with pytest.raises(AddressError, match="Token-aware addresses are only available as CashAddr"):
        hdwallet.address(address="P2PKH", address_type="token")


def test_hdwallet_ecash_and_slp_have_no_token_address():

    for cryptocurrency in [eCash, BitcoinCashSLP]:
        hdwallet: HDWallet = HDWallet(
            cryptocurrency=cryptocurrency, hd=BIP44HD, network="mainnet"
        ).from_entropy(entropy=BIP39Entropy(entropy="00000000000000000000000000000000"))

        assert "token" not in cryptocurrency.ADDRESS_TYPES.get_address_types()
        assert not any(key.startswith("token-") for key in hdwallet.dumps(exclude={"root"})[0]["addresses"])
        with pytest.raises(AddressError, match="address type"):
            hdwallet.address(address="BitcoinCash", address_type="token")
