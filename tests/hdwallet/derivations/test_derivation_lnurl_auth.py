#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import pytest

from hdwallet import HDWallet
from hdwallet.cryptocurrencies import Bitcoin
from hdwallet.derivations import DERIVATIONS
from hdwallet.derivations.lnurl_auth import LNURLAuthDerivation
from hdwallet.exceptions import DerivationError
from hdwallet.hds import BIP32HD
from hdwallet.seeds import BIP39Seed


def test_lnurl_auth_derivation(data):

    _data = data["derivations"]["LNURL-Auth"]

    assert DERIVATIONS.derivation(_data["default"]["name"]) is LNURLAuthDerivation

    derivation = LNURLAuthDerivation()
    assert derivation.name() == _data["default"]["name"]
    assert derivation.purpose() == _data["default"]["purpose"]
    assert derivation.path() == _data["default"]["path"]
    assert derivation.indexes() == _data["default"]["indexes"]
    assert derivation.depth() == _data["default"]["depth"]
    assert LNURLAuthDerivation.hashing_key_path() == _data["default"]["path"]

    # Test vector of the LUD-05 specification
    derivation = LNURLAuthDerivation(
        hashing_key=_data["lud-05"]["hashing-key"], domain=_data["lud-05"]["domain"]
    )
    assert derivation.indexes()[1:] == _data["lud-05"]["path-suffix"]
    assert derivation.path() == _data["lud-05"]["path"]

    for _from in _data["from"]:

        derivation = LNURLAuthDerivation(
            hashing_key=_data["hashing-key"], domain=_from["domain"]
        )
        assert derivation.path() == _from["path"]
        assert derivation.indexes() == _from["indexes"]
        assert derivation.depth() == _from["depth"]

        assert LNURLAuthDerivation().from_hashing_key(
            hashing_key=bytes.fromhex(_data["hashing-key"]), domain=_from["domain"]
        ).path() == _from["path"]

        derivation = LNURLAuthDerivation(path=_from["path"])
        assert derivation.indexes() == _from["indexes"]

        derivation.clean()
        assert derivation.path() == _data["default"]["path"]
        assert derivation.indexes() == _data["default"]["indexes"]

    with pytest.raises(DerivationError, match="Bad LNURL-auth derivation purpose"):
        LNURLAuthDerivation(path="m/44'/0")

    with pytest.raises(DerivationError, match="Path can't be used together with hashing key and domain"):
        LNURLAuthDerivation(
            hashing_key=_data["hashing-key"], domain="site.com", path=_data["default"]["path"]
        )

    with pytest.raises(DerivationError, match="Bad hashing key instance"):
        LNURLAuthDerivation(domain="site.com")

    with pytest.raises(DerivationError, match="Bad domain instance"):
        LNURLAuthDerivation(hashing_key=_data["hashing-key"])

    with pytest.raises(DerivationError, match="Domain name is required"):
        LNURLAuthDerivation(hashing_key=_data["hashing-key"], domain="")

    with pytest.raises(DerivationError, match="Bad hashing key, it must be a hex string or bytes"):
        LNURLAuthDerivation(hashing_key="FAKE_HASHING_KEY", domain="site.com")

    with pytest.raises(DerivationError, match="Bad hashing key length"):
        LNURLAuthDerivation(hashing_key=_data["hashing-key"][2:], domain="site.com")


def test_lnurl_auth_linking_key(data):

    _data = data["derivations"]["LNURL-Auth"]

    hdwallet: HDWallet = HDWallet(
        cryptocurrency=Bitcoin, hd=BIP32HD
    ).from_seed(
        seed=BIP39Seed(seed=_data["seed"])
    ).from_derivation(
        derivation=LNURLAuthDerivation()
    )
    hashing_key: str = hdwallet.private_key()
    assert hashing_key == _data["hashing-key"]

    for _from in _data["from"]:

        hdwallet.update_derivation(
            derivation=LNURLAuthDerivation(
                hashing_key=hashing_key, domain=_from["domain"]
            )
        )
        assert hdwallet.path() == _from["path"]
        assert hdwallet.private_key() == _from["private-key"]
        assert hdwallet.public_key() == _from["public-key"]

        dumps: list = hdwallet.dumps(exclude={"root"})
        assert len(dumps) == 1
        assert dumps[0]["at"]["path"] == _from["path"]
        assert dumps[0]["public_key"] == _from["public-key"]

    hdwallet.clean_derivation()
    assert hdwallet.path() == _data["default"]["path"]
