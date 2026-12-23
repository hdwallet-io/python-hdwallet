#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import random
import secrets

from hdwallet import utils as hdwallet_utils
from hdwallet.utils import generate_passphrase


def test_generate_passphrase():

    # Passphrases come from the operating system CSPRNG, not the predictable random module
    assert hdwallet_utils.choice is secrets.choice
    random.seed(0)
    first: str = generate_passphrase()
    random.seed(0)
    assert generate_passphrase() != first
    assert len(first) == 32 and first.isalnum()
    assert len(generate_passphrase(length=64)) == 64
