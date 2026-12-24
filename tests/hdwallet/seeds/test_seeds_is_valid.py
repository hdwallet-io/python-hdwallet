#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import pytest

from hdwallet.cryptocurrencies import Cardano
from hdwallet.mnemonics import (
    BIP39Mnemonic, MoneroMnemonic
)
from hdwallet.seeds import (
    CardanoSeed, MoneroSeed
)


@pytest.mark.parametrize("words", [12, 15, 18, 21, 24])
@pytest.mark.parametrize("cardano_type", Cardano.TYPES.get_cardano_types())
def test_cardano_seed_is_valid(cardano_type, words):

    seed: str = CardanoSeed.from_mnemonic(
        mnemonic=BIP39Mnemonic.from_words(words=words, language="english"), cardano_type=cardano_type
    )
    assert CardanoSeed.is_valid(seed=seed, cardano_type=cardano_type)
    assert not CardanoSeed.is_valid(seed=seed + "00", cardano_type=Cardano.TYPES.BYRON_LEDGER)
    assert not CardanoSeed.is_valid(seed=seed[:-1], cardano_type=cardano_type)


@pytest.mark.parametrize("words", [12, 13, 24, 25])
def test_monero_seed_is_valid(words):

    seed: str = MoneroSeed.from_mnemonic(
        mnemonic=MoneroMnemonic.from_words(words=words, language="english")
    )
    assert MoneroSeed.is_valid(seed=seed)
    assert not MoneroSeed.is_valid(seed=seed[:-2])
    assert not MoneroSeed.is_valid(seed="zz" + seed[2:])
