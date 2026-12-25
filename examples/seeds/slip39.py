#!/usr/bin/env python3

from hdwallet.mnemonics import SLIP39Mnemonic
from hdwallet.seeds import SEEDS, SLIP39Seed

entropy: str = "ffffffffffffffffffffffffffffffff"
shares: list = SLIP39Mnemonic.from_entropy(entropy=entropy, groups="2/3", passphrase="meherett").splitlines()

# The SLIP39 seed is the recovered master secret, used directly as the BIP32 seed (like Trezor)
seed: str = SLIP39Seed.from_mnemonic(mnemonic=shares[:2], passphrase="meherett")

print(
    seed == entropy,
    SEEDS.seed("SLIP39").from_mnemonic(SLIP39Mnemonic(shares[1:]), passphrase="meherett") == entropy,
    SLIP39Seed(seed).name() == "SLIP39",
    SLIP39Seed.from_mnemonic(mnemonic=shares[:2]) != entropy  # Without the passphrase
)
