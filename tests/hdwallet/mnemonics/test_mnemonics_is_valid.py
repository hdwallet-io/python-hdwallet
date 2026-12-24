#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import pytest

from hdwallet.exceptions import MnemonicError
from hdwallet.mnemonics import (
    AlgorandMnemonic, ElectrumV1Mnemonic, MoneroMnemonic
)


@pytest.mark.parametrize("mnemonic_class, words", [
    (AlgorandMnemonic, 25), (MoneroMnemonic, 13), (MoneroMnemonic, 25)
], ids=["Algorand-25", "Monero-13", "Monero-25"])
def test_is_valid_wrong_checksum(mnemonic_class, words):

    mnemonic: list = mnemonic_class.from_words(words=words, language="english").split()
    assert mnemonic_class.is_valid(mnemonic=mnemonic)

    # Replace the checksum word by another word of the list
    words_list: list = mnemonic_class.get_words_list_by_language(language="english")
    mnemonic[-1] = next(word for word in words_list if word not in mnemonic)
    assert mnemonic_class.is_valid(mnemonic=mnemonic) is False
    with pytest.raises(MnemonicError, match="Invalid mnemonic words"):
        mnemonic_class(mnemonic=mnemonic)


@pytest.mark.parametrize("mnemonic_class", [
    ElectrumV1Mnemonic, MoneroMnemonic
], ids=["Electrum-V1", "Monero"])
def test_is_valid_words_out_of_range(mnemonic_class):

    # Three words can encode 1626 ** 3 values, more than the 2 ** 32 values of a four byte chunk
    words_list: list = mnemonic_class.get_words_list_by_language(language="english")
    mnemonic: list = [words_list[-1], words_list[-2], words_list[-3]] * 4
    assert mnemonic_class.is_valid(mnemonic=mnemonic) is False
    with pytest.raises(MnemonicError, match="Invalid mnemonic words"):
        mnemonic_class(mnemonic=mnemonic)
