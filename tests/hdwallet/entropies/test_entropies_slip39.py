#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import pytest

from hdwallet.entropies import ENTROPIES
from hdwallet.entropies.slip39 import (
    SLIP39Entropy, SLIP39_ENTROPY_STRENGTHS
)
from hdwallet.exceptions import EntropyError


STRENGTHS = [128, 160, 192, 224, 256, 512]


def test_slip39_entropy_strengths():

    assert SLIP39_ENTROPY_STRENGTHS.ONE_HUNDRED_TWENTY_EIGHT == 128
    assert SLIP39_ENTROPY_STRENGTHS.ONE_HUNDRED_SIXTY == 160
    assert SLIP39_ENTROPY_STRENGTHS.ONE_HUNDRED_NINETY_TWO == 192
    assert SLIP39_ENTROPY_STRENGTHS.TWO_HUNDRED_TWENTY_FOUR == 224
    assert SLIP39_ENTROPY_STRENGTHS.TWO_HUNDRED_FIFTY_SIX == 256
    assert SLIP39_ENTROPY_STRENGTHS.FIVE_HUNDRED_TWELVE == 512
    assert SLIP39Entropy.strengths == STRENGTHS


@pytest.mark.parametrize("strength", STRENGTHS)
def test_slip39_entropy_generate(strength):

    entropy = SLIP39Entropy(entropy=SLIP39Entropy.generate(strength=strength))
    assert entropy.name() == "SLIP39"
    assert entropy.strength() == strength
    assert len(entropy.entropy()) == strength // 4
    assert SLIP39Entropy.is_valid_strength(strength=strength)
    assert SLIP39Entropy.is_valid_bytes_strength(bytes_strength=strength // 8)


def test_slip39_entropy_registry():

    assert ENTROPIES.is_entropy("SLIP39")
    assert ENTROPIES.entropy("SLIP39") is SLIP39Entropy


@pytest.mark.parametrize("strength", [64, 136, 384, 520])
def test_slip39_entropy_invalid_strength(strength):

    assert not SLIP39Entropy.is_valid_strength(strength=strength)
    with pytest.raises(EntropyError):
        SLIP39Entropy(entropy="00" * (strength // 8))
