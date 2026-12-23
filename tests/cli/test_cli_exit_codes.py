#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import pytest

from hdwallet.cli.__main__ import cli_main


SEED: str = "000102030405060708090a0b0c0d0e0f"


@pytest.mark.parametrize("arguments", [
    ["dump", "--symbol", "XXX", "--seed", SEED],
    ["dump", "--symbol", "BTC", "--hd", "XXX", "--seed", SEED],
    ["dump", "--symbol", "BTC", "--seed", "zz"],
    ["dumps", "--symbol", "XXX", "--seed", SEED],
    ["dumps", "--symbol", "BTC", "--hd", "XXX", "--seed", SEED],
    ["generate", "entropy", "--client", "XXX"],
    ["generate", "mnemonic", "--client", "XXX"],
    ["generate", "mnemonic", "--client", "BIP39", "--words", "13"],
    ["generate", "seed", "--client", "XXX", "--mnemonic", "abandon"],
    ["generate", "seed", "--client", "BIP39", "--mnemonic", "abandon"]
], ids=lambda arguments: " ".join(arguments))
def test_cli_errors_exit_with_non_zero_code(cli_tester, arguments):

    cli = cli_tester.invoke(cli_main, arguments)
    assert cli.exit_code == 1
    assert cli.output.strip()
