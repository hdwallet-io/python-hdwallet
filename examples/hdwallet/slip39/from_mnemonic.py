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
#     entropy="ffffffffffffffffffffffffffffffff", groups="2/3", passphrase="hdwallet"
# ), as a list, one per line, or separated by commas (extra shares are ignored)
shares: list = [
    "change industry academic acid cowboy duration alpha center kitchen alien mountain educate herd glen elephant shadow craft vegan flip ending",
    "change industry academic always boundary slow kernel ting airport duration style average depart believe deadline liberty camera preach genuine judicial"
]

hdwallet: HDWallet = HDWallet(
    cryptocurrency=Cryptocurrency,
    hd=BIP84HD,
    network=Cryptocurrency.NETWORKS.MAINNET,
    passphrase="hdwallet"  # The SLIP39 passphrase used when the shares were made
).from_mnemonic(
    mnemonic=SLIP39Mnemonic(mnemonic=shares)
).from_derivation(
    derivation=BIP84Derivation(
        coin_type=Cryptocurrency.COIN_TYPE,
        account=0,
        change=CHANGES.EXTERNAL_CHAIN,
        address=0
    )
)

# The recovered master secret is the BIP32 seed (like Trezor), so a Trezor wallet
# restored from these shares and passphrase shows the same addresses
print(json.dumps(hdwallet.dump(exclude={"indexes"}), indent=4, ensure_ascii=False))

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
