#!/usr/bin/env python3

from hdwallet.mnemonics import SLIP39Mnemonic, BIP39Mnemonic

entropy: str = "ffffffffffffffffffffffffffffffff"

# Split the entropy (master secret) into two groups: 2 of 3 shares, and 3 of 5 shares,
# where both groups are needed (group threshold 2), protected with a passphrase
shares: list = SLIP39Mnemonic.from_entropy(
    entropy=entropy, group_threshold=2, groups="2/3,3/5", passphrase="meherett"
).splitlines()
first_group, second_group = shares[:3], shares[3:]

for share in shares:
    print("Share:", share)

# Any 2 shares of the first group and any 3 shares of the second group recover it
print(
    SLIP39Mnemonic.decode(first_group[1:] + second_group[:3], passphrase="meherett") == entropy,
    SLIP39Mnemonic.decode(shares, passphrase="meherett") == entropy,  # Extra shares are ignored
    SLIP39Mnemonic.decode(first_group[:2] + second_group[2:], passphrase="wrong") != entropy,
    not SLIP39Mnemonic.is_valid(first_group),  # One group is not enough
    SLIP39Mnemonic(first_group[:2] + second_group[:3]).words() == 20
)

# Back up an existing BIP39 mnemonic as SLIP39 shares (2 of 3), then recover the same words
mnemonic: str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
backup: list = SLIP39Mnemonic.from_bip39(mnemonic=mnemonic, groups="2/3").splitlines()

print(
    SLIP39Mnemonic.to_bip39(backup[:2]) == mnemonic,
    SLIP39Mnemonic.to_bip39([backup[0], backup[2]]) == mnemonic,
    BIP39Mnemonic.is_valid(SLIP39Mnemonic.to_bip39(backup[1:]))
)
