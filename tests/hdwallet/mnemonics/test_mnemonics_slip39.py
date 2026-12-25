#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import pytest

from hdwallet.mnemonics import MNEMONICS, BIP39Mnemonic
from hdwallet.mnemonics.slip39 import (
    SLIP39Mnemonic, SLIP39_MNEMONIC_WORDS, SLIP39_MNEMONIC_LANGUAGES
)
from hdwallet.exceptions import EntropyError, MnemonicError


BIP39_WORDS = (
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
)


def test_slip39_vectors(data):
    # Official SLIP-0039 test vectors from trezor/python-shamir-mnemonic, passphrase "TREZOR"
    for description, shares, master_secret, _ in data["slip39-vectors"]:
        if master_secret:
            assert SLIP39Mnemonic.is_valid(shares, passphrase="TREZOR"), description
            assert SLIP39Mnemonic.decode(shares, passphrase="TREZOR") == master_secret, description
            assert SLIP39Mnemonic(shares).shares() == shares, description
        else:
            assert not SLIP39Mnemonic.is_valid(shares, passphrase="TREZOR"), description
            with pytest.raises(MnemonicError):
                SLIP39Mnemonic.decode(shares, passphrase="TREZOR")


def test_slip39_mnemonic_constants():

    assert SLIP39_MNEMONIC_WORDS.TWENTY == 20
    assert SLIP39_MNEMONIC_WORDS.TWENTY_THREE == 23
    assert SLIP39_MNEMONIC_WORDS.TWENTY_SEVEN == 27
    assert SLIP39_MNEMONIC_WORDS.THIRTY == 30
    assert SLIP39_MNEMONIC_WORDS.THIRTY_THREE == 33
    assert SLIP39_MNEMONIC_WORDS.FIFTY_NINE == 59
    assert SLIP39_MNEMONIC_LANGUAGES.ENGLISH == "english"
    assert MNEMONICS.mnemonic("SLIP39") is SLIP39Mnemonic
    assert len(SLIP39Mnemonic.get_words_list_by_language("english")) == 1024


@pytest.mark.parametrize("words", [20, 23, 27, 30, 33, 59])
def test_slip39_from_words(words):

    shares = SLIP39Mnemonic.from_words(words=words, language="english")
    mnemonic = SLIP39Mnemonic(shares)
    assert mnemonic.name() == "SLIP39"
    assert mnemonic.words() == words
    assert mnemonic.language() == "english"
    assert len(SLIP39Mnemonic.decode(shares)) == SLIP39Mnemonic.words_to_entropy_strength[words] // 4


def test_slip39_groups_and_passphrase():

    entropy = "00" * 16
    shares = SLIP39Mnemonic.from_entropy(
        entropy=entropy, group_threshold=2, groups="2/3,3/5", passphrase="hdwallet"
    ).splitlines()
    assert len(shares) == 8
    group1, group2 = shares[:3], shares[3:]

    # Every share together, exactly the thresholds, and comma-separated shares all recover it
    assert SLIP39Mnemonic.decode(shares, passphrase="hdwallet") == entropy
    assert SLIP39Mnemonic.decode(group1[1:] + group2[:3], passphrase="hdwallet") == entropy
    assert SLIP39Mnemonic.decode(", ".join(group1[:2] + group2[2:]), passphrase="hdwallet") == entropy
    # Any passphrase opens a valid but different secret
    assert SLIP39Mnemonic.decode(shares) != entropy
    # One complete group is not enough when two groups are needed
    assert not SLIP39Mnemonic.is_valid(group1)
    assert not SLIP39Mnemonic.is_valid(group1 + group2[:2])
    # A single share is still a valid share on its own
    assert all(SLIP39Mnemonic.is_valid_share(share) for share in shares)
    with pytest.raises(MnemonicError):
        SLIP39Mnemonic(group1)


def test_slip39_bip39_backup():

    shares = SLIP39Mnemonic.from_bip39(BIP39_WORDS, groups="2/3").splitlines()
    assert len(shares) == 3
    assert SLIP39Mnemonic.to_bip39(shares[:2]) == BIP39_WORDS
    assert SLIP39Mnemonic.to_bip39([shares[0], shares[2]]) == BIP39_WORDS
    assert SLIP39Mnemonic.to_bip39(shares) == BIP39_WORDS
    assert SLIP39Mnemonic.decode(shares[1:]) == BIP39Mnemonic.decode(BIP39_WORDS)

    shares = SLIP39Mnemonic.from_bip39(BIP39Mnemonic(BIP39_WORDS), passphrase="hdwallet")
    assert SLIP39Mnemonic.to_bip39(shares, passphrase="hdwallet") == BIP39_WORDS
    assert SLIP39Mnemonic.to_bip39(shares) != BIP39_WORDS

    with pytest.raises(MnemonicError):
        SLIP39Mnemonic.from_bip39("abandon " * 11 + "abandon")


def test_slip39_parse_groups():

    assert SLIP39Mnemonic.parse_groups("2/3") == [(2, 3)]
    assert SLIP39Mnemonic.parse_groups("2/3, 3/5") == [(2, 3), (3, 5)]
    assert SLIP39Mnemonic.parse_groups([(1, 1), [2, 3]]) == [(1, 1), (2, 3)]
    for groups in ["3/2", "0/1", "2", "a/b", ""]:
        with pytest.raises(MnemonicError):
            SLIP39Mnemonic.parse_groups(groups)


def test_slip39_invalid():

    with pytest.raises(MnemonicError):
        SLIP39Mnemonic.from_words(words=24)
    with pytest.raises((MnemonicError, EntropyError)):
        SLIP39Mnemonic.from_entropy(entropy="00" * 17)  # 136 bits
    with pytest.raises(MnemonicError):
        SLIP39Mnemonic("abandon " * 19 + "about")
    assert not SLIP39Mnemonic.is_valid_share("abandon " * 19 + "about")
