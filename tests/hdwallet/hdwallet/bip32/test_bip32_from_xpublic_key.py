#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
#             2024, Eyoel Tadesse <eyoel_tadesse@proton.me>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import pytest

from hdwallet import HDWallet
from hdwallet.cryptocurrencies import CRYPTOCURRENCIES
from hdwallet.derivations import (
    DERIVATIONS, CustomDerivation
)
from hdwallet.exceptions import DerivationError
from hdwallet.hds import HDS
from hdwallet.seeds import BIP39Seed


def test_bip32_from_xpublic_key_compressed(data):

    cryptocurrency = CRYPTOCURRENCIES.cryptocurrency(
        data["hdwallet"]["BIP32"]["compressed"]["cryptocurrency"]
    )
    hdwallet: HDWallet = HDWallet(
        cryptocurrency=cryptocurrency,
        hd=HDS.hd(
            data["hdwallet"]["BIP32"]["compressed"]["hd"]
        ),
        network=data["hdwallet"]["BIP32"]["compressed"]["network"],
        public_key_type=data["hdwallet"]["BIP32"]["compressed"]["public_key_type"]
    ).from_xpublic_key(
        xpublic_key=data["hdwallet"]["BIP32"]["compressed"]["root_xpublic_key"],
        strict=data["hdwallet"]["BIP32"]["compressed"]["strict"]
    ).from_derivation(
        derivation=DERIVATIONS.derivation(data["hdwallet"]["BIP32"]["derivation"]["name"])(
            **data["hdwallet"]["BIP32"]["derivation"]["args"]
        )
    )

    dump = data["hdwallet"]["BIP32"]["compressed"].copy()
    dump.update({
        "entropy": None,
        "strength": None,
        "mnemonic": None,
        "passphrase": None,
        "language": None,
        "seed": None,
        "root_xprivate_key": None,
        "root_private_key": None,
        "root_wif": None,
        "wif_type": None
    })

    derivation_dump = {
        "xprivate_key": None,
        "private_key": None,
        "wif": None
    }

    dump["derivations"][0].update(derivation_dump)
    dump["derivations"][1].update(derivation_dump)

    assert hdwallet.dumps() == dump

    del dump["derivations"]
    dump["derivation"] = data["hdwallet"]["BIP32"]["compressed"]["derivations"][-1].copy()

    assert hdwallet.dump() == dump

    assert hdwallet.cryptocurrency() == dump["cryptocurrency"]
    assert hdwallet.symbol() == dump["symbol"]
    assert hdwallet.network() == dump["network"]
    assert hdwallet.coin_type() == dump["coin_type"]
    assert hdwallet.entropy() == dump["entropy"]
    assert hdwallet.strength() == dump["strength"]
    assert hdwallet.mnemonic() == dump["mnemonic"]
    assert hdwallet.language() == dump["language"]
    assert hdwallet.seed() ==  dump["seed"]
    assert hdwallet.ecc() == dump["ecc"]
    assert hdwallet.hd() == dump["hd"]
    assert hdwallet.root_xprivate_key() == dump["root_xprivate_key"]
    assert hdwallet.root_xpublic_key() == dump["root_xpublic_key"]
    assert hdwallet.root_private_key() == dump["root_private_key"]
    assert hdwallet.root_wif() == dump["root_wif"]
    assert hdwallet.root_chain_code() == dump["root_chain_code"]
    assert hdwallet.root_public_key() == dump["root_public_key"]
    assert hdwallet.strict() == dump["strict"]
    assert hdwallet.public_key_type() == dump["public_key_type"]
    assert hdwallet.wif_type() == dump["wif_type"]

    assert hdwallet.xprivate_key() == dump["derivation"]["xprivate_key"]
    assert hdwallet.xpublic_key() == dump["derivation"]["xpublic_key"]
    assert hdwallet.private_key() == dump["derivation"]["private_key"]
    assert hdwallet.wif() == dump["derivation"]["wif"]
    assert hdwallet.chain_code() == dump["derivation"]["chain_code"]
    assert hdwallet.public_key() == dump["derivation"]["public_key"]
    assert hdwallet.uncompressed() == dump["derivation"]["uncompressed"]
    assert hdwallet.compressed() == dump["derivation"]["compressed"]
    assert hdwallet.hash() == dump["derivation"]["hash"]
    assert hdwallet.fingerprint() == dump["derivation"]["fingerprint"]
    assert hdwallet.parent_fingerprint() == dump["derivation"]["parent_fingerprint"]

    assert hdwallet.address(
        address=cryptocurrency.ADDRESSES.P2PKH,
        public_key_address_prefix=cryptocurrency.NETWORKS.MAINNET.PUBLIC_KEY_ADDRESS_PREFIX
    ) == dump["derivation"]["addresses"]["p2pkh"]
    assert hdwallet.address(
        address=cryptocurrency.ADDRESSES.P2SH,
        script_address_prefix=cryptocurrency.NETWORKS.MAINNET.SCRIPT_ADDRESS_PREFIX
    ) == dump["derivation"]["addresses"]["p2sh"]
    assert hdwallet.address(
        address=cryptocurrency.ADDRESSES.P2TR,
        hrp=cryptocurrency.NETWORKS.MAINNET.HRP,
        witness_version=cryptocurrency.NETWORKS.MAINNET.WITNESS_VERSIONS.P2TR
    ) == dump["derivation"]["addresses"]["p2tr"]
    assert hdwallet.address(
        address=cryptocurrency.ADDRESSES.P2WPKH,
        hrp=cryptocurrency.NETWORKS.MAINNET.HRP,
        witness_version=cryptocurrency.NETWORKS.MAINNET.WITNESS_VERSIONS.P2WPKH
    ) == dump["derivation"]["addresses"]["p2wpkh"]
    assert hdwallet.address(
        address=cryptocurrency.ADDRESSES.P2WPKH_IN_P2SH,
        script_address_prefix=cryptocurrency.NETWORKS.MAINNET.SCRIPT_ADDRESS_PREFIX
    ) == dump["derivation"]["addresses"]["p2wpkh_in_p2sh"]
    assert hdwallet.address(
        address=cryptocurrency.ADDRESSES.P2WSH,
        hrp=cryptocurrency.NETWORKS.MAINNET.HRP,
        witness_version=cryptocurrency.NETWORKS.MAINNET.WITNESS_VERSIONS.P2WSH
    ) == dump["derivation"]["addresses"]["p2wsh"]
    assert hdwallet.address(
        address=cryptocurrency.ADDRESSES.P2WSH_IN_P2SH,
        script_address_prefix=cryptocurrency.NETWORKS.MAINNET.SCRIPT_ADDRESS_PREFIX
    ) == dump["derivation"]["addresses"]["p2wsh_in_p2sh"]


def test_bip32_from_xpublic_key_uncompressed(data):

    cryptocurrency = CRYPTOCURRENCIES.cryptocurrency(
        data["hdwallet"]["BIP32"]["uncompressed"]["cryptocurrency"]
    )
    hdwallet: HDWallet = HDWallet(
        cryptocurrency=cryptocurrency,
        hd=HDS.hd(
            data["hdwallet"]["BIP32"]["uncompressed"]["hd"]
        ),
        network=data["hdwallet"]["BIP32"]["uncompressed"]["network"],
        public_key_type=data["hdwallet"]["BIP32"]["uncompressed"]["public_key_type"]
    ).from_xpublic_key(
        xpublic_key=data["hdwallet"]["BIP32"]["uncompressed"]["root_xpublic_key"],
        strict=data["hdwallet"]["BIP32"]["uncompressed"]["strict"]
    ).from_derivation(
        derivation=DERIVATIONS.derivation(data["hdwallet"]["BIP32"]["derivation"]["name"])(
            **data["hdwallet"]["BIP32"]["derivation"]["args"]
        )
    )

    dump = data["hdwallet"]["BIP32"]["uncompressed"].copy()
    dump.update({
        "entropy": None,
        "strength": None,
        "mnemonic": None,
        "passphrase": None,
        "language": None,
        "seed": None,
        "root_xprivate_key": None,
        "root_private_key": None,
        "root_wif": None,
        "wif_type": None
    })

    derivation_dump = {
        "xprivate_key": None,
        "private_key": None,
        "wif": None
    }

    dump["derivations"][0].update(derivation_dump)
    dump["derivations"][1].update(derivation_dump)

    assert hdwallet.dumps() == dump

    del dump["derivations"]
    dump["derivation"] = data["hdwallet"]["BIP32"]["uncompressed"]["derivations"][-1].copy()

    assert hdwallet.dump() == dump

    assert hdwallet.cryptocurrency() == dump["cryptocurrency"]
    assert hdwallet.symbol() == dump["symbol"]
    assert hdwallet.network() == dump["network"]
    assert hdwallet.coin_type() == dump["coin_type"]
    assert hdwallet.entropy() == dump["entropy"]
    assert hdwallet.strength() == dump["strength"]
    assert hdwallet.mnemonic() == dump["mnemonic"]
    assert hdwallet.language() == dump["language"]
    assert hdwallet.seed() ==  dump["seed"]
    assert hdwallet.ecc() == dump["ecc"]
    assert hdwallet.hd() == dump["hd"]
    assert hdwallet.root_xprivate_key() == dump["root_xprivate_key"]
    assert hdwallet.root_xpublic_key() == dump["root_xpublic_key"]
    assert hdwallet.root_private_key() == dump["root_private_key"]
    assert hdwallet.root_wif() == dump["root_wif"]
    assert hdwallet.root_chain_code() == dump["root_chain_code"]
    assert hdwallet.root_public_key() == dump["root_public_key"]
    assert hdwallet.strict() == dump["strict"]
    assert hdwallet.public_key_type() == dump["public_key_type"]
    assert hdwallet.wif_type() == dump["wif_type"]

    assert hdwallet.xprivate_key() == dump["derivation"]["xprivate_key"]
    assert hdwallet.xpublic_key() == dump["derivation"]["xpublic_key"]
    assert hdwallet.private_key() == dump["derivation"]["private_key"]
    assert hdwallet.wif() == dump["derivation"]["wif"]
    assert hdwallet.chain_code() == dump["derivation"]["chain_code"]
    assert hdwallet.public_key() == dump["derivation"]["public_key"]
    assert hdwallet.uncompressed() == dump["derivation"]["uncompressed"]
    assert hdwallet.compressed() == dump["derivation"]["compressed"]
    assert hdwallet.hash() == dump["derivation"]["hash"]
    assert hdwallet.fingerprint() == dump["derivation"]["fingerprint"]
    assert hdwallet.parent_fingerprint() == dump["derivation"]["parent_fingerprint"]

    assert hdwallet.address(
        address=cryptocurrency.ADDRESSES.P2PKH,
        public_key_address_prefix=cryptocurrency.NETWORKS.MAINNET.PUBLIC_KEY_ADDRESS_PREFIX
    ) == dump["derivation"]["addresses"]["p2pkh"]
    assert hdwallet.address(
        address=cryptocurrency.ADDRESSES.P2SH,
        script_address_prefix=cryptocurrency.NETWORKS.MAINNET.SCRIPT_ADDRESS_PREFIX
    ) == dump["derivation"]["addresses"]["p2sh"]
    assert hdwallet.address(
        address=cryptocurrency.ADDRESSES.P2TR,
        hrp=cryptocurrency.NETWORKS.MAINNET.HRP,
        witness_version=cryptocurrency.NETWORKS.MAINNET.WITNESS_VERSIONS.P2TR
    ) == dump["derivation"]["addresses"]["p2tr"]
    assert hdwallet.address(
        address=cryptocurrency.ADDRESSES.P2WPKH,
        hrp=cryptocurrency.NETWORKS.MAINNET.HRP,
        witness_version=cryptocurrency.NETWORKS.MAINNET.WITNESS_VERSIONS.P2WPKH
    ) == dump["derivation"]["addresses"]["p2wpkh"]
    assert hdwallet.address(
        address=cryptocurrency.ADDRESSES.P2WPKH_IN_P2SH,
        script_address_prefix=cryptocurrency.NETWORKS.MAINNET.SCRIPT_ADDRESS_PREFIX
    ) == dump["derivation"]["addresses"]["p2wpkh_in_p2sh"]
    assert hdwallet.address(
        address=cryptocurrency.ADDRESSES.P2WSH,
        hrp=cryptocurrency.NETWORKS.MAINNET.HRP,
        witness_version=cryptocurrency.NETWORKS.MAINNET.WITNESS_VERSIONS.P2WSH
    ) == dump["derivation"]["addresses"]["p2wsh"]
    assert hdwallet.address(
        address=cryptocurrency.ADDRESSES.P2WSH_IN_P2SH,
        script_address_prefix=cryptocurrency.NETWORKS.MAINNET.SCRIPT_ADDRESS_PREFIX
    ) == dump["derivation"]["addresses"]["p2wsh_in_p2sh"]


def test_bip32_from_xpublic_key_hardened_derivation(data):

    # An xpublic key can't derive hardened indexes (BIP32), but derives the
    # same non-hardened public keys as its xprivate key
    _data: dict = data["hdwallet"]["BIP32"]["compressed"]
    cryptocurrency = CRYPTOCURRENCIES.cryptocurrency(_data["cryptocurrency"])

    def hdwallet() -> HDWallet:
        return HDWallet(
            cryptocurrency=cryptocurrency, hd=HDS.hd(_data["hd"]), network=_data["network"]
        )

    with pytest.raises(DerivationError, match="Hardened derivation path is invalid for xpublic key"):
        hdwallet().from_xpublic_key(xpublic_key=_data["root_xpublic_key"]).from_derivation(
            derivation=CustomDerivation(path="m/0'/0")
        )

    xpublic_hdwallet: HDWallet = hdwallet().from_xpublic_key(
        xpublic_key=_data["root_xpublic_key"]
    ).from_derivation(derivation=CustomDerivation(path="m/0/1"))
    xprivate_hdwallet: HDWallet = hdwallet().from_xprivate_key(
        xprivate_key=_data["root_xprivate_key"]
    ).from_derivation(derivation=CustomDerivation(path="m/0/1"))

    assert xpublic_hdwallet.xprivate_key() is None
    assert xpublic_hdwallet.public_key() == xprivate_hdwallet.public_key()
    assert xpublic_hdwallet.xpublic_key() == xprivate_hdwallet.xpublic_key()
    assert xpublic_hdwallet.address() == xprivate_hdwallet.address()
