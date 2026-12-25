#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import pytest

from hdwallet.mnemonics import BIP39Mnemonic, SLIP39Mnemonic
from hdwallet.seeds import SEEDS, SLIP39Seed
from hdwallet.exceptions import Error


def test_slip39_seed_vectors(data):

    for description, shares, master_secret, _ in data["slip39-vectors"]:
        if master_secret:
            assert SLIP39Seed.from_mnemonic(shares, passphrase="TREZOR") == master_secret, description
            assert SLIP39Seed.from_mnemonic(SLIP39Mnemonic(shares), passphrase="TREZOR") == master_secret
            assert SLIP39Seed.from_mnemonic("\n".join(shares), passphrase="TREZOR") == master_secret


def test_slip39_seed():

    assert SEEDS.seed("SLIP39") is SLIP39Seed
    seed = SLIP39Seed(seed="00" * 16)
    assert seed.name() == "SLIP39"
    assert seed.seed() == "00" * 16
    for length in [16, 20, 24, 28, 32, 64]:
        assert SLIP39Seed.is_valid("ab" * length)
    for length in [15, 33, 65]:
        assert not SLIP39Seed.is_valid("ab" * length)


def test_slip39_seed_passphrase():
    # The passphrase must reach the SLIP39 recovery (PR #120 dropped it)
    shares = SLIP39Mnemonic.from_entropy(entropy="00" * 16, passphrase="hdwallet")
    assert SLIP39Seed.from_mnemonic(shares, passphrase="hdwallet") == "00" * 16
    assert SLIP39Seed.from_mnemonic(shares) != "00" * 16


def test_slip39_seed_rejects_bip39():

    with pytest.raises(Error):
        SLIP39Seed.from_mnemonic(BIP39Mnemonic(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
        ))
