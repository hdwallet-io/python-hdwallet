#!/usr/bin/env python3

from hdwallet import HDWallet
from hdwallet.mnemonics import (
    BIP39Mnemonic, SLIP39Mnemonic
)
from hdwallet.cryptocurrencies import Bitcoin as Cryptocurrency
from hdwallet.derivations import (
    BIP84Derivation, CHANGES
)
from hdwallet.hds import BIP84HD

import json


# Back up an existing BIP39 mnemonic as SLIP39 shares: 2 of 3 shares recover it
mnemonic: str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
shares: list = SLIP39Mnemonic.from_bip39(mnemonic=mnemonic, groups="2/3").splitlines()
for index, share in enumerate(shares):
    print(f"Share {index + 1}:", share)

# Later, recover the same BIP39 words from any 2 shares, and use them as before
# (in any BIP39 wallet, on every BIP39 cryptocurrency)
words: str = SLIP39Mnemonic.to_bip39(mnemonic=[shares[0], shares[2]])
print("Recovered BIP39 mnemonic:", words)

hdwallet: HDWallet = HDWallet(
    cryptocurrency=Cryptocurrency,
    hd=BIP84HD,
    network=Cryptocurrency.NETWORKS.MAINNET
).from_mnemonic(
    mnemonic=BIP39Mnemonic(mnemonic=words)
).from_derivation(
    derivation=BIP84Derivation(
        coin_type=Cryptocurrency.COIN_TYPE,
        account=0,
        change=CHANGES.EXTERNAL_CHAIN,
        address=0
    )
)

# The same address as the original BIP39 wallet: bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu
print("Address:", hdwallet.address())
# print(json.dumps(hdwallet.dump(exclude={"indexes"}), indent=4, ensure_ascii=False))
