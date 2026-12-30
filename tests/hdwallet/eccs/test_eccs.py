#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

from hdwallet import eccs


def test_all_names_exist():
    assert [name for name in eccs.__all__ if not hasattr(eccs, name)] == []
