#!/usr/bin/env python3

from hdwallet import HDWallet
from hdwallet.entropies import (
    SLIP39Entropy, SLIP39_ENTROPY_STRENGTHS
)
from hdwallet.cryptocurrencies import Ethereum as Cryptocurrency
from hdwallet.derivations import (
    BIP44Derivation, CHANGES
)
from hdwallet.hds import BIP44HD

import json


# A new random master secret; the wallet's mnemonic is a single (1-of-1) SLIP39 share.
# To split a master secret into more shares, use SLIP39Mnemonic.from_entropy(...,
# group_threshold=..., groups="2/3,3/5") and pass the shares to from_mnemonic.
hdwallet: HDWallet = HDWallet(
    cryptocurrency=Cryptocurrency,
    hd=BIP44HD,
    network=Cryptocurrency.NETWORKS.MAINNET,
    passphrase="hdwallet"
).from_entropy(
    entropy=SLIP39Entropy(
        entropy=SLIP39Entropy.generate(
            strength=SLIP39_ENTROPY_STRENGTHS.TWO_HUNDRED_FIFTY_SIX
        )
    )
).from_derivation(
    derivation=BIP44Derivation(
        coin_type=Cryptocurrency.COIN_TYPE,
        account=0,
        change=CHANGES.EXTERNAL_CHAIN,
        address=(0, 2)
    )
)

# print(json.dumps(hdwallet.dump(exclude={"indexes"}), indent=4, ensure_ascii=False))
print(json.dumps(hdwallet.dumps(exclude={"indexes"}), indent=4, ensure_ascii=False))

# print("Cryptocurrency:", hdwallet.cryptocurrency())
# print("Symbol:", hdwallet.symbol())
# print("Network:", hdwallet.network())
# print("Coin Type:", hdwallet.coin_type())
# print("Entropy:", hdwallet.entropy())
# print("Strength:", hdwallet.strength())
# print("Mnemonic:", hdwallet.mnemonic())
# print("Passphrase:", hdwallet.passphrase())
# print("Language:", hdwallet.language())
# print("Seed:", hdwallet.seed())
# print("ECC:", hdwallet.ecc())
# print("HD:", hdwallet.hd())
# print("Root XPrivate Key:", hdwallet.root_xprivate_key())
# print("Root XPublic Key:", hdwallet.root_xpublic_key())
# print("Path:", hdwallet.path())
# print("Private Key:", hdwallet.private_key())
# print("WIF:", hdwallet.wif())
# print("Public Key:", hdwallet.public_key())
# print("Address:", hdwallet.address())
