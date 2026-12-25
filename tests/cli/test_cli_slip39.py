#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import json

from hdwallet.cli.__main__ import cli_main
from hdwallet.mnemonics import SLIP39Mnemonic


BIP39_WORDS = (
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
)
TREZOR_ADDRESS = "bc1qsqs4ja3sm84vhtc7k3palld0nwga7tf47azjsq"


def run(cli_tester, args) -> dict:
    cli = cli_tester.invoke(cli_main, args)
    assert cli.exit_code == 0, cli.output
    return json.loads(cli.output)


def test_cli_slip39_entropy(cli_tester):

    output = run(cli_tester, ["generate", "entropy", "--client", "SLIP39"])
    assert output["client"] == "SLIP39"
    assert output["strength"] == 128
    output = run(cli_tester, ["generate", "entropy", "--client", "SLIP39", "--strength", "512"])
    assert len(output["entropy"]) == 128


def test_cli_slip39_mnemonic(cli_tester):

    output = run(cli_tester, ["generate", "mnemonic", "--client", "SLIP39"])
    assert output["client"] == "SLIP39"
    assert output["words"] == 20
    assert len(output["mnemonic"]) == 1

    output = run(cli_tester, [
        "generate", "mnemonic", "--client", "SLIP39", "--entropy", "00" * 16,
        "--group-threshold", "2", "--groups", "2/3,3/5", "--passphrase", "hdwallet"
    ])
    assert len(output["mnemonic"]) == 8
    assert output["group_threshold"] == 2
    assert output["groups"] == [[2, 3], [3, 5]]
    assert SLIP39Mnemonic.decode(output["mnemonic"], passphrase="hdwallet") == "00" * 16

    output = run(cli_tester, ["generate", "mnemonic", "--client", "SLIP39", "--words", "33"])
    assert output["words"] == 33

    output = run(cli_tester, ["generate", "mnemonic", "--client", "SLIP39", "--bip39", BIP39_WORDS, "--groups", "2/3"])
    assert SLIP39Mnemonic.to_bip39(output["mnemonic"][1:]) == BIP39_WORDS

    cli = cli_tester.invoke(cli_main, ["generate", "mnemonic", "--client", "SLIP39", "--groups", "3/2"])
    assert cli.exit_code != 0


def test_cli_slip39_seed_and_dump(cli_tester):

    shares = SLIP39Mnemonic.from_entropy(entropy="00" * 16, groups="2/3", passphrase="hdwallet").splitlines()
    mnemonic = ", ".join(shares[:2])

    output = run(cli_tester, [
        "generate", "seed", "--client", "SLIP39", "--mnemonic", mnemonic, "--passphrase", "hdwallet"
    ])
    assert output == {"client": "SLIP39", "seed": "00" * 16}

    output = run(cli_tester, [
        "dump", "--symbol", "BTC", "--hd", "BIP84", "--derivation", "BIP84",
        "--entropy-client", "SLIP39", "--mnemonic-client", "SLIP39", "--seed-client", "SLIP39",
        "--mnemonic", mnemonic, "--passphrase", "hdwallet"
    ])
    assert output["entropy"] == "00" * 16
    assert output["seed"] == "00" * 16
    assert output["derivation"]["address"] == TREZOR_ADDRESS
