#!/usr/bin/env python3

import pytest

from hdwallet.entropies.bip39 import BIP39Entropy
from hdwallet.mnemonics.bip39 import BIP39Mnemonic


def test_mnemonic_type_not_implemented():
    mnemonic = BIP39Mnemonic(
        "abandon abandon abandon abandon abandon abandon "
        "abandon abandon abandon abandon abandon about"
    )
    with pytest.raises(NotImplementedError):
        mnemonic.mnemonic_type()


def test_are_entropy_bits_enough_not_implemented():
    entropy = BIP39Entropy("00000000000000000000000000000000")
    with pytest.raises(NotImplementedError):
        entropy.are_entropy_bits_enough(entropy.entropy())
