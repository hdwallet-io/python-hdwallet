#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import pytest

from hdwallet.mnemonics import MoneroMnemonic


ENTROPY: str = "2274b3f925efd9c03a8d66494582ce0f1ab96e3aebfce1014e3bdddeeb7510c1"


# Expected words computed with the word lists, prefix lengths and algorithm of
# https://github.com/monero-project/monero/tree/master/src/mnemonics
@pytest.mark.parametrize("language, checksum_word", [
    ("chinese-simplified", "制"),
    ("dutch", "lieten"),
    ("english", "lodge"),
    ("french", "moral"),
    ("german", "Brett"),
    ("italian", "adottare"),
    ("japanese", "いせき"),
    ("portuguese", "jaqueta"),
    ("russian", "ожог"),
    ("spanish", "rifa")
])
def test_monero_checksum_word(language, checksum_word):

    mnemonic: str = MoneroMnemonic.from_entropy(entropy=ENTROPY, language=language, checksum=True)
    assert mnemonic.split()[-1] == MoneroMnemonic.normalize(checksum_word)[0]
    assert MoneroMnemonic.decode(mnemonic=mnemonic) == ENTROPY


def test_monero_german_word_list():

    words_list: list = MoneroMnemonic.get_words_list_by_language(language="german")
    assert len(set(words_list)) == 1626
    for word in [
        "Anbau", "Dammbau", "Efeu", "Erzbau", "Flachbau", "Gebräu", "Känguru", "Kanu",
        "Mauerbau", "Nestbau", "Neubau", "Pfau", "Satzbau", "Tagebau", "Umbau"
    ]:
        assert word in words_list
