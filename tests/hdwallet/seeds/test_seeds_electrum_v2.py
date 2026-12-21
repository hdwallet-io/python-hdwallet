#!/usr/bin/env python3

# Copyright © 2020-2026, Meheret Tesfaye Batu <meherett.batu@gmail.com>
#             2024, Eyoel Tadesse <eyoel_tadesse@proton.me>
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit

import json
import os
import pytest
import unicodedata

from hdwallet.seeds.electrum.v2 import ElectrumV2Seed
from hdwallet.mnemonics.electrum.v2.mnemonic import ElectrumV2Mnemonic
from hdwallet.exceptions import MnemonicError


def test_electrum_v2_seeds(data):
    
    for words in data["seeds"]["Electrum-V2"].keys():
        for mnemonic_type in data["seeds"]["Electrum-V2"][words].keys():

            for lang in data["seeds"]["Electrum-V2"][words][mnemonic_type].keys():
                assert ElectrumV2Seed.from_mnemonic(
                    mnemonic= data["seeds"]["Electrum-V2"][words][mnemonic_type][lang]["mnemonic"], mnemonic_type=mnemonic_type
                ) == data["seeds"]["Electrum-V2"][words][mnemonic_type][lang]["non-passphrase-seed"]

                for passphrase in data["seeds"]["Electrum-V2"][words][mnemonic_type][lang]["passphrases"].keys():
                    assert ElectrumV2Seed.from_mnemonic(
                        mnemonic=data["seeds"]["Electrum-V2"][words][mnemonic_type][lang]["mnemonic"],
                        passphrase=passphrase,
                        mnemonic_type=mnemonic_type
                    ) == data["seeds"]["Electrum-V2"][words][mnemonic_type][lang]["passphrases"][passphrase]

                    assert ElectrumV2Seed.from_mnemonic(
                        mnemonic=data["seeds"]["Electrum-V2"][words][mnemonic_type][lang]["mnemonic"],
                        passphrase=passphrase,
                        mnemonic_type=mnemonic_type
                    ) == data["seeds"]["Electrum-V2"][words][mnemonic_type][lang]["passphrases"][passphrase]


# Vectors from SEED_TEST_CASES in Electrum's tests/test_mnemonic.py
ELECTRUM_SEED_VECTORS = [
    (
        "wild father tree among universe such mobile favorite target dynamic credit identify",
        None, "segwit",
        "aac2a6302e48577ab4b46f23dbae0774e2e62c796f797d0a1b5faeb528301e3064342dafb79069e7c4c6b8c38ae11d7a973bec0d4f70626f8cc5184a8d0b0756"
    ),
    (
        "wild father tree among universe such mobile favorite target dynamic credit identify",
        "Did you ever hear the tragedy of Darth Plagueis the Wise?", "segwit",
        "4aa29f2aeb0127efb55138ab9e7be83b36750358751906f86c662b21a1ea1370f949e6d1a12fa56d3d93cadda93038c76ac8118597364e46f5156fde6183c82f"
    ),
    (
        "almíbar tibio superar vencer hacha peatón príncipe matar consejo polen vehículo odisea",
        None, "standard",
        "18bffd573a960cc775bbd80ed60b7dc00bc8796a186edebe7fc7cf1f316da0fe937852a969c5c79ded8255cdf54409537a16339fbe33fb9161af793ea47faa7a"
    ),
    (
        "almíbar tibio superar vencer hacha peatón príncipe matar consejo polen vehículo odisea",
        "araña difícil solución término cárcel", "standard",
        "363dec0e575b887cfccebee4c84fca5a3a6bed9d0e099c061fa6b85020b031f8fe3636d9af187bf432d451273c625e20f24f651ada41aae2c4ea62d87e9fa44c"
    ),
    (
        "equipo fiar auge langosta hacha calor trance cubrir carro pulmón oro áspero",
        None, "segwit",
        "001ebce6bfde5851f28a0d44aae5ae0c762b600daf3b33fc8fc630aee0d207646b6f98b18e17dfe3be0a5efe2753c7cdad95860adbbb62cecad4dedb88e02a64"
    ),
    (
        "眼 悲 叛 改 节 跃 衡 响 疆 股 遂 冬",
        None, "segwit",
        "0b9077db7b5a50dbb6f61821e2d35e255068a5847e221138048a20e12d80b673ce306b6fe7ac174ebc6751e11b7037be6ee9f17db8040bb44f8466d519ce2abf"
    ),
    (
        "眼 悲 叛 改 节 跃 衡 响 疆 股 遂 冬",
        "给我一些测试向量谷歌", "segwit",
        "6c03dd0615cf59963620c0af6840b52e867468cc64f20a1f4c8155705738e87b8edb0fc8a6cee4085776cb3a629ff88bb1a38f37085efdbf11ce9ec5a7fa5f71"
    ),
]


def test_electrum_v2_seeds_electrum_vectors():

    for mnemonic, passphrase, mnemonic_type, seed in ELECTRUM_SEED_VECTORS:
        assert ElectrumV2Mnemonic.is_valid(mnemonic=mnemonic, mnemonic_type=mnemonic_type)
        assert ElectrumV2Seed.from_mnemonic(
            mnemonic=mnemonic, passphrase=passphrase, mnemonic_type=mnemonic_type
        ) == seed
        assert ElectrumV2Seed.from_mnemonic(
            mnemonic=ElectrumV2Mnemonic(mnemonic=mnemonic, mnemonic_type=mnemonic_type),
            passphrase=passphrase,
            mnemonic_type=mnemonic_type
        ) == seed


def test_electrum_v2_seeds_normalized_like_electrum():

    mnemonic, passphrase, mnemonic_type, seed = ELECTRUM_SEED_VECTORS[3]
    for form in ("NFC", "NFKD"):
        assert ElectrumV2Seed.from_mnemonic(
            mnemonic=unicodedata.normalize(form, mnemonic.upper().replace(" ", "  ")),
            passphrase=unicodedata.normalize(form, passphrase.upper()),
            mnemonic_type=mnemonic_type
        ) == seed

    assert ElectrumV2Mnemonic.normalize_text("眼 悲 叛　改") == "眼悲叛改"
    assert ElectrumV2Mnemonic.normalize_text("  Pulmón   ÁSPERO ") == "pulmon aspero"

    with pytest.raises(MnemonicError, match="Invalid Electrum-V2 mnemonic words"):
        ElectrumV2Seed.from_mnemonic(mnemonic=ELECTRUM_SEED_VECTORS[4][0], mnemonic_type="standard")
