#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import json

import pytest

from hdwallet.cli.__main__ import cli_main


ARGUMENTS: list = [
    "--symbol", "BTC", "--hd", "BIP32", "--seed", "000102030405060708090a0b0c0d0e0f"
]


def test_cli_dump_hdw_derivation(cli_tester):

    cli = cli_tester.invoke(cli_main, [
        "dump", *ARGUMENTS, "--derivation", "HDW", "--account", "5", "--ecc", "0", "--address", "7"
    ])
    assert cli.exit_code == 0
    derivation: dict = json.loads(cli.output)["derivation"]
    assert derivation["at"]["path"] == "m/5'/0/7"


@pytest.mark.parametrize("indexes", [
    "44',0',0',0,1", "2147483692,2147483648,2147483648,0,1"
])
def test_cli_indexes(cli_tester, indexes):

    cli = cli_tester.invoke(cli_main, [
        "dump", *ARGUMENTS, "--derivation", "Custom", "--indexes", indexes
    ])
    assert cli.exit_code == 0
    derivation: dict = json.loads(cli.output)["derivation"]
    assert derivation["at"]["path"] == "m/44'/0'/0'/0/1"

    cli = cli_tester.invoke(cli_main, [
        "dumps", *ARGUMENTS, "--derivation", "Custom", "--indexes", indexes, "--include", "at:path"
    ])
    assert cli.exit_code == 0
    assert "m/44'/0'/0'/0/1" in cli.output


@pytest.mark.parametrize("indexes", ["44,x", "4294967296", "2147483648'", "-1", "-1'", "1_0", "1,,2"])
def test_cli_invalid_indexes(cli_tester, indexes):

    cli = cli_tester.invoke(cli_main, [
        "dump", *ARGUMENTS, "--derivation", "Custom", "--indexes", indexes
    ])
    assert cli.exit_code == 2
    assert "Invalid value for '-i' / '--indexes'" in cli.output
