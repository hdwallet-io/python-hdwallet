#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
#             2024, Eyoel Tadesse <eyoel_tadesse@proton.me>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import json
import os
import pytest

from hdwallet.cryptocurrencies import Bitcoin
from hdwallet.exceptions import MnemonicError
from hdwallet.hds import BIP32HD
from hdwallet.mnemonics import BIP39Mnemonic
from hdwallet.seeds.bip39 import BIP39Seed


def test_bip39_seeds(data):
    
    for words in data["seeds"]["BIP39"].keys():
        for lang in data["seeds"]["BIP39"][words].keys():
            assert BIP39Seed.from_mnemonic(
                mnemonic= data["seeds"]["BIP39"][words][lang]["mnemonic"]
            ) == data["seeds"]["BIP39"][words][lang]["non-passphrase-seed"]

            for passphrase in data["seeds"]["BIP39"][words][lang]["passphrases"].keys():
                assert BIP39Seed.from_mnemonic(
                    mnemonic= data["seeds"]["BIP39"][words][lang]["mnemonic"], passphrase=passphrase
                ) == data["seeds"]["BIP39"][words][lang]["passphrases"][passphrase]

                assert BIP39Seed.from_mnemonic(
                    mnemonic= data["seeds"]["BIP39"][words][lang]["mnemonic"], passphrase=passphrase
                ) == data["seeds"]["BIP39"][words][lang]["passphrases"][passphrase]


def test_bip39_seed_japanese_vector():
    # vector 0 of test_JP_BIP39.json (linked from BIP39), words separated by U+3000
    mnemonic = "\u3000".join(["あいこくしん"] * 11 + ["あおぞら"])
    seed = BIP39Seed.from_mnemonic(mnemonic=mnemonic, passphrase="㍍ガバヴァぱばぐゞちぢ十人十色")
    assert seed == (
        "a262d6fb6122ecf45be09c50492b31f92e9beb7d9a845987a02cefda57a15f9c"
        "467a17872029a9e92299b5cbdf306e3a0ee620245cbd508959b6cb7ca637bd55"
    )
    assert BIP32HD(ecc=Bitcoin.ECC).from_seed(seed=seed).root_xprivate_key() == (
        "xprv9s21ZrQH143K258jAiWPAM6JYT9hLA91MV3AZUKfxmLZJCjCHeSjBvMbDy8C1mJ2FL5ytExyS97FAe6pQ6SD5Jt9SwHaLorA8i5Eojokfo1"
    )


def test_bip39_seed_same_words_same_seed():
    # composed accents, as most keyboards type them, must give the seed of the NFKD words
    french = "implorer visage sonnette voyage v\u00e9loce pourpre volaille tribunal implorer visage sonnette voyelle"
    assert BIP39Seed.from_mnemonic(mnemonic=french) == BIP39Seed.from_mnemonic(mnemonic=BIP39Mnemonic(french))

    english = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    seed = BIP39Seed.from_mnemonic(mnemonic=english, passphrase="TREZOR")
    assert seed.startswith("c55257c360c07c72")
    assert BIP39Seed.from_mnemonic(mnemonic="  " + english.upper().replace(" ", "  "), passphrase="TREZOR") == seed


def test_bip39_seed_invalid_checksum():
    with pytest.raises(MnemonicError, match="Invalid BIP39 mnemonic words"):
        BIP39Seed.from_mnemonic(mnemonic="\u3000".join(["あいこくしん"] * 12))
