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


# Made by hdwallet v3.7.1 from the entropy e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35
# with the passphrase "Señor", when Electrum-V2 mnemonics were normalized with NFKD only
LEGACY_SEED_VECTORS = [
    (
        "lección anís temor moho canica luz líquido rostro acoso regalo altar flota morsa burla imán paso freír asiento laico sutil tenaz roce dueño abrazo",
        "spanish", "standard",
        "4c14728b560402566449735fbd53b82f16b7d9f9bc5a7c3ea40a4447ddc2ffba859d43cf15fd0dee8cf5216e5886a888ef807c6fd51f00e1aaef7e5819917ba0"
    ),
    (
        "ozono anís temor moho canica luz líquido rostro acoso regalo altar flota morsa burla imán paso freír asiento laico sutil tenaz roce dueño abrazo",
        "spanish", "segwit",
        "403ea62f522248b826a3bec79a0c5307a6b36669daf5f0d692acbeda5b67aacd06db951f62e30eefab0626079349d14fe930a7ae8c6c03d9fd9582606ebf9f5b"
    ),
    (
        "松 因 鼻 综 走 遇 欧 冒 们 橡 二 皮 纷 什 督 绳 激 结 零 疾 纶 悉 紧 和",
        "chinese-simplified", "standard",
        "6bb825fa611ef6cd223079d11ec0e26a7cd3240f82b39865c3da3151cce2aa6dae83900897187ef602999b5497075725d26eb31ca6893e476f7806b2901aeb0f"
    ),
    (
        "兰 由 鼻 综 走 遇 欧 冒 们 橡 二 皮 纷 什 督 绳 激 结 零 疾 纶 悉 紧 和",
        "chinese-simplified", "segwit",
        "d83f061a6f7151dfef8ffd58c9d863228815118f4f8d1ff3a5425cbcc15afaca20a85d403748972b0699e7ede1b65513119af587f4651c073c1879f653c96ed8"
    ),
]


def test_electrum_v2_seeds_legacy():

    entropy = "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35"
    for mnemonic, language, mnemonic_type, seed in LEGACY_SEED_VECTORS:
        # The legacy option generates and opens them as before
        assert ElectrumV2Mnemonic.from_entropy(
            entropy=entropy, language=language, mnemonic_type=mnemonic_type, legacy=True
        ) == unicodedata.normalize("NFKD", mnemonic)
        assert ElectrumV2Mnemonic.is_valid(mnemonic=mnemonic, mnemonic_type=mnemonic_type, legacy=True)
        assert ElectrumV2Mnemonic.encode(
            entropy=ElectrumV2Mnemonic.decode(mnemonic=mnemonic, mnemonic_type=mnemonic_type, legacy=True),
            language=language, mnemonic_type=mnemonic_type, legacy=True
        ) == unicodedata.normalize("NFKD", mnemonic)
        assert ElectrumV2Seed.from_mnemonic(
            mnemonic=mnemonic, passphrase="Señor", mnemonic_type=mnemonic_type, legacy=True
        ) == seed
        # An ElectrumV2Mnemonic made with legacy=True carries it to the seed
        legacy_mnemonic = ElectrumV2Mnemonic(mnemonic=mnemonic, mnemonic_type=mnemonic_type, legacy=True)
        assert legacy_mnemonic.legacy()
        assert ElectrumV2Seed.from_mnemonic(
            mnemonic=legacy_mnemonic, passphrase="Señor", mnemonic_type=mnemonic_type
        ) == seed

        # Electrum's normalization gives a different mnemonic and seed for the same entropy
        assert ElectrumV2Mnemonic.from_entropy(
            entropy=entropy, language=language, mnemonic_type=mnemonic_type
        ) != unicodedata.normalize("NFKD", mnemonic)
        if ElectrumV2Mnemonic.is_valid(mnemonic=mnemonic, mnemonic_type=mnemonic_type):
            assert ElectrumV2Seed.from_mnemonic(
                mnemonic=mnemonic, passphrase="Señor", mnemonic_type=mnemonic_type
            ) != seed
        else:
            with pytest.raises(MnemonicError, match="Invalid Electrum-V2 mnemonic words"):
                ElectrumV2Seed.from_mnemonic(mnemonic=mnemonic, passphrase="Señor", mnemonic_type=mnemonic_type)

    # legacy=False is Electrum's normalization, the default
    mnemonic, passphrase, mnemonic_type, seed = ELECTRUM_SEED_VECTORS[3]
    assert ElectrumV2Seed.from_mnemonic(
        mnemonic=mnemonic, passphrase=passphrase, mnemonic_type=mnemonic_type, legacy=False
    ) == seed
