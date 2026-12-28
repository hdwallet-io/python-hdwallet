#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import random
import secrets
import pytest

from hdwallet import utils as hdwallet_utils
from hdwallet.exceptions import DerivationError
from hdwallet.utils import (
    generate_passphrase,
    indexes_to_path,
    normalize_derivation,
    path_to_indexes,
)


def test_generate_passphrase():

    # Passphrases come from the operating system CSPRNG, not the predictable random module
    assert hdwallet_utils.choice is secrets.choice
    random.seed(0)
    first: str = generate_passphrase()
    random.seed(0)
    assert generate_passphrase() != first
    assert len(first) == 32 and first.isalnum()
    assert len(generate_passphrase(length=64)) == 64


@pytest.mark.parametrize(
    "bad_path",
    [
        "m/0/2147483648",
        "m/0/2147483648'",
        "m/0/4294967296",
        "m/0/0-2147483648",
        "m/0/0-2147483648'",
        "m////0",
        "m/m/0",
        "m/0//1",
        "m/0/",
        "m/0'1",
        "m/0/-1",
    ],
)
def test_normalize_derivation_rejects_invalid_paths(bad_path):
    with pytest.raises(DerivationError):
        normalize_derivation(path=bad_path)


@pytest.mark.parametrize(
    "bad_path",
    [
        "m/0/2147483648",
        "m/0/2147483648'",
        "m/0/4294967296",
        "m////0",
        "m/m/0",
        "m/0'1",
        "m/0/-1",
    ],
)
def test_path_to_indexes_rejects_invalid_paths(bad_path):
    with pytest.raises(DerivationError):
        path_to_indexes(bad_path)


def test_derivation_boundary_indices():
    path, indexes, derivations = normalize_derivation(path="m/2147483647/2147483647'")
    assert path == "m/2147483647/2147483647'"
    assert indexes == [0x7FFFFFFF, 0xFFFFFFFF]
    assert derivations == [(0x7FFFFFFF, False), (0x7FFFFFFF, True)]
    assert path_to_indexes("m/2147483647/2147483647'") == [0x7FFFFFFF, 0xFFFFFFFF]
    assert indexes_to_path([0x7FFFFFFF, 0xFFFFFFFF]) == "m/2147483647/2147483647'"

    with pytest.raises(DerivationError):
        indexes_to_path([-1])
    with pytest.raises(DerivationError):
        indexes_to_path([0x100000000])
