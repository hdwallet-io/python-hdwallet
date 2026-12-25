#!/usr/bin/env python3

from hdwallet import HDWallet
from hdwallet.mnemonics import SLIP39Mnemonic
from hdwallet.cryptocurrencies import Bitcoin as Cryptocurrency
from hdwallet.derivations import (
    BIP84Derivation, CHANGES
)
from hdwallet.hds import BIP84HD

import json


# Any 2 of the 3 shares made with SLIP39Mnemonic.from_entropy(
#     entropy="00000000000000000000000000000000", groups="2/3", passphrase="meherett"
# )
shares: list = SLIP39Mnemonic.from_entropy(
    entropy="00000000000000000000000000000000", groups="2/3", passphrase="meherett"
).splitlines()

hdwallet: HDWallet = HDWallet(
    cryptocurrency=Cryptocurrency,
    hd=BIP84HD,
    network=Cryptocurrency.NETWORKS.MAINNET,
    passphrase="meherett"  # The SLIP39 passphrase used when the shares were made
).from_mnemonic(
    mnemonic=SLIP39Mnemonic(mnemonic=[shares[0], shares[2]])
).from_derivation(
    derivation=BIP84Derivation(
        coin_type=Cryptocurrency.COIN_TYPE,
        account=0,
        change=CHANGES.EXTERNAL_CHAIN,
        address=0
    )
)

# The master secret is the BIP32 seed, so this is the same address as a Trezor wallet
print(hdwallet.address() == "bc1qsqs4ja3sm84vhtc7k3palld0nwga7tf47azjsq")
print(json.dumps(hdwallet.dump(exclude={"indexes"}), indent=4, ensure_ascii=False))
