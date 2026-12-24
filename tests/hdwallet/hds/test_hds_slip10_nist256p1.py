#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import pytest

from hdwallet.derivations import CustomDerivation
from hdwallet.eccs import (
    SLIP10Nist256p1ECC, SLIP10Secp256k1ECC
)
from hdwallet.exceptions import DerivationError
from hdwallet.hds import BIP32HD
from hdwallet.hds import bip32


# Test vectors from https://github.com/satoshilabs/slips/blob/master/slip-0010.md
DERIVATION_RETRY_SEED: str = "000102030405060708090a0b0c0d0e0f"
SEED_RETRY_SEED: str = "a7305bc8df8d0951f0cb224c0e95d7707cbdf2c6ce7e8d481fec69c7ff5e9446"


def test_slip10_nist256p1_derivation_retry():

    hd: BIP32HD = BIP32HD(ecc=SLIP10Nist256p1ECC).from_seed(seed=DERIVATION_RETRY_SEED)

    hd.from_derivation(derivation=CustomDerivation(path="m/28578'"))
    assert hd.chain_code() == "e94c8ebe30c2250a14713212f6449b20f3329105ea15b652ca5bdfc68f6c65c2"
    assert hd.private_key() == "06f0db126f023755d0b8d86d4591718a5210dd8d024e3e14b6159d63f53aa669"
    assert hd.public_key() == "02519b5554a4872e8c9c1c847115363051ec43e93400e030ba3c36b52a3e70a5b7"

    hd.update_derivation(derivation=CustomDerivation(path="m/28578'/33941"))
    assert hd.depth() == 2
    assert hd.parent_fingerprint() == "3e2b7bc6"
    assert hd.chain_code() == "9e87fe95031f14736774cd82f25fd885065cb7c358c1edf813c72af535e83071"
    assert hd.private_key() == "092154eed4af83e078ff9b84322015aefe5769e31270f62c3f66c33888335f3a"
    assert hd.public_key() == "0235bfee614c0d5b2cae260000bb1d0d84b270099ad790022c1ae0b2e782efe120"


def test_slip10_nist256p1_derivation_retry_from_xpublic_key():

    xpublic_key: str = BIP32HD(ecc=SLIP10Nist256p1ECC).from_seed(
        seed=DERIVATION_RETRY_SEED
    ).from_derivation(
        derivation=CustomDerivation(path="m/28578'")
    ).xpublic_key()

    hd: BIP32HD = BIP32HD(ecc=SLIP10Nist256p1ECC).from_xpublic_key(xpublic_key=xpublic_key)
    hd.from_derivation(derivation=CustomDerivation(path="m/33941"))
    assert hd.chain_code() == "9e87fe95031f14736774cd82f25fd885065cb7c358c1edf813c72af535e83071"
    assert hd.public_key() == "0235bfee614c0d5b2cae260000bb1d0d84b270099ad790022c1ae0b2e782efe120"


def test_slip10_nist256p1_seed_retry():

    hd: BIP32HD = BIP32HD(ecc=SLIP10Nist256p1ECC).from_seed(seed=SEED_RETRY_SEED)
    assert hd.chain_code() == "7762f9729fed06121fd13f326884c82f59aa95c57ac492ce8c9654e60efd130c"
    assert hd.private_key() == "3b8c18469a4634517d6d0b65448f8e6c62091b45540a1743c5846be55d47d88f"


def test_bip32_secp256k1_invalid_index_is_not_skipped(monkeypatch):

    hd: BIP32HD = BIP32HD(ecc=SLIP10Secp256k1ECC).from_seed(seed=DERIVATION_RETRY_SEED)

    # No known seed reaches this case, so the HMAC output is replaced by one with a left half equal to the order
    order: bytes = SLIP10Secp256k1ECC.ORDER.to_bytes(32, "big")
    monkeypatch.setattr(bip32, "hmac_sha512", lambda key, data: order + bytes(32))
    with pytest.raises(DerivationError, match="Computed child key is not valid"):
        hd.from_derivation(derivation=CustomDerivation(path="m/0"))
